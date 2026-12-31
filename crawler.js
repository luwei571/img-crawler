'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');
const cheerio = require('cheerio');
const sizeOf = require('image-size');

const USER_AGENT_DEFAULT = 'Mozilla/5.0 (compatible; ImgCrawlerLocal/1.1; +local-tool)';
const MAX_PAGE_BYTES = 5 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const REQUEST_TIMEOUT_MS = 20000;

const TRACKING_PARAMS = new Set([
  'fbclid', 'gclid', 'dclid', 'msclkid', 'yclid', 'igshid', 'mc_cid', 'mc_eid',
  '_ga', 'spm', 'scm', 'from', 'share_source', 'share_medium'
]);

const EXT_BY_FORMAT = {
  jpg: '.jpg',
  jpeg: '.jpg',
  png: '.png',
  gif: '.gif',
  webp: '.webp',
  svg: '.svg',
  bmp: '.bmp',
  ico: '.ico',
  avif: '.avif',
  tif: '.tif',
  tiff: '.tiff',
  heic: '.heic'
};

function rootHost(input) {
  try {
    return new URL(input).host.toLowerCase();
  } catch {
    return '';
  }
}

function hostKey(input) {
  try {
    return new URL(input).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return '';
  }
}

function canonicalUrl(rawUrl, baseUrl) {
  try {
    const u = new URL(rawUrl, baseUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.hash = '';
    u.hostname = u.hostname.toLowerCase();
    const keep = [];
    for (const [k, v] of u.searchParams.entries()) {
      const lk = k.toLowerCase();
      if (lk.startsWith('utm_') || TRACKING_PARAMS.has(lk)) continue;
      keep.push([k, v]);
    }
    keep.sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
    u.search = '';
    for (const [k, v] of keep) u.searchParams.append(k, v);
    return u.href;
  } catch {
    return null;
  }
}

function pageKey(rawUrl, baseUrl) {
  const c = canonicalUrl(rawUrl, baseUrl);
  if (!c) return null;
  try {
    const u = new URL(c);
    if ((u.protocol === 'http:' && u.port === '80') || (u.protocol === 'https:' && u.port === '443')) u.port = '';
    if (u.hostname.startsWith('www.')) u.hostname = u.hostname.slice(4);
    return u.href;
  } catch {
    return c;
  }
}

function normalizeFormat(raw) {
  const s = String(raw || '').toLowerCase().trim();
  if (!s) return '';
  if (s === 'jpeg' || s === 'jpg') return 'jpg';
  if (s === 'svg+xml' || s === 'svg') return 'svg';
  if (s === 'x-icon' || s === 'vnd.microsoft.icon' || s === 'ico') return 'ico';
  if (s === 'tif' || s === 'tiff') return 'tiff';
  return s.replace(/^image\//, '').replace(/[^a-z0-9]/g, '').replace('jpeg', 'jpg');
}

function sniffFormat(buffer) {
  if (!buffer || buffer.length < 4) return '';
  const b = buffer;
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'png';
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpg';
  if (b.slice(0, 6).toString('ascii').startsWith('GIF8')) return 'gif';
  if (b.length >= 12 && b.slice(0, 4).toString('ascii') === 'RIFF' && b.slice(8, 12).toString('ascii') === 'WEBP') return 'webp';
  if (b[0] === 0x42 && b[1] === 0x4d) return 'bmp';
  if (b[0] === 0x00 && b[1] === 0x00 && b[2] === 0x01 && b[3] === 0x00) return 'ico';
  if (b.length >= 12 && b.slice(4, 8).toString('ascii') === 'ftyp') {
    const brand = b.slice(8, Math.min(b.length, 32)).toString('ascii');
    if (brand.includes('avif') || brand.includes('avis')) return 'avif';
    if (brand.includes('heic') || brand.includes('heix') || brand.includes('mif1')) return 'heic';
  }
  const head = b.slice(0, Math.min(b.length, 512)).toString('utf8').trimStart().toLowerCase();
  if (head.startsWith('<svg') || (head.startsWith('<?xml') && head.includes('<svg'))) return 'svg';
  return '';
}

function sanitizeBaseName(name) {
  const s = String(name || '').replace(/\.[a-z0-9]{1,8}$/i, '').replace(/[^a-zA-Z0-9\u4e00-\u9fa5_-]+/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '');
  return (s || 'image').slice(0, 80);
}

// ---------- SSRF protection ----------
function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function isPrivateIPv4(ip) {
  const n = ipv4ToInt(ip);
  if (n === null) return true;
  const ranges = [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
    ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
    ['224.0.0.0', 4], ['240.0.0.0', 4]
  ];
  for (const [base, bits] of ranges) {
    const b = ipv4ToInt(base);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    if ((n & mask) === (b & mask)) return true;
  }
  return false;
}

function parseIPv6ToBigInt(raw) {
  let addr = String(raw || '').toLowerCase().trim();
  if (addr.startsWith('[') && addr.endsWith(']')) addr = addr.slice(1, -1);
  if (addr.includes('%')) addr = addr.split('%')[0];
  if (!net.isIPv6(addr)) return null;
  let tailV4 = null;
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!net.isIPv4(tail)) return null;
    const v4 = ipv4ToInt(tail);
    tailV4 = [(v4 >>> 16) & 0xffff, v4 & 0xffff];
    addr = addr.slice(0, lastColon + 1) + '0:0';
  }
  const parts = addr.split('::');
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(':').filter((x) => x !== '') : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter((x) => x !== '') : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (parts.length === 1 && missing !== 0)) return null;
  const groups = [...left, ...Array(parts.length === 2 ? missing : 0).fill('0'), ...right].map((x) => parseInt(x, 16));
  if (groups.length !== 8 || groups.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  if (tailV4) {
    groups[6] = tailV4[0];
    groups[7] = tailV4[1];
  }
  let out = 0n;
  for (const g of groups) out = (out << 16n) | BigInt(g);
  return out;
}

function isPrivateIPv6(addr) {
  const n = parseIPv6ToBigInt(addr);
  if (n === null) return true;
  if (n === 0n || n === 1n) return true; // :: and ::1
  // fc00::/7
  if (n >= 0xfc000000000000000000000000000000n && n <= 0xfdffffffffffffffffffffffffffffffn) return true;
  // fe80::/10
  if (n >= 0xfe800000000000000000000000000000n && n <= 0xfebfffffffffffffffffffffffffffffn) return true;
  // ff00::/8
  if ((n >> 120n) === 0xffn) return true;
  // 2001:db8::/32
  if ((n >> 96n) === 0x20010db8n) return true;
  if ((n >> 32n) === 0xffffn) {
    const v4 = Number(n & 0xffffffffn);
    return isPrivateIPv4(`${(v4 >>> 24) & 255}.${(v4 >>> 16) & 255}.${(v4 >>> 8) & 255}.${v4 & 255}`);
  }
  if ((n >> 32n) === 0n && (n & 0xffffffffn) > 1n) {
    const v4 = Number(n & 0xffffffffn);
    return isPrivateIPv4(`${(v4 >>> 24) & 255}.${(v4 >>> 16) & 255}.${(v4 >>> 8) & 255}.${v4 & 255}`);
  }
  return false;
}

function isPrivateIp(ip) {
  let addr = String(ip || '').trim().toLowerCase();
  if (addr.startsWith('[') && addr.endsWith(']')) addr = addr.slice(1, -1);
  const zone = addr.indexOf('%');
  if (zone !== -1) addr = addr.slice(0, zone);
  if (net.isIPv4(addr)) return isPrivateIPv4(addr);
  if (net.isIPv6(addr)) return isPrivateIPv6(addr);
  return true;
}

async function validateUrlTarget(rawUrl, allowPrivate) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error('URL 格式无效');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('仅支持 http/https 协议');
  }
  if (!u.hostname) throw new Error('URL 缺少主机名');
  if (allowPrivate) return u.href;
  const hostname = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    throw new Error('禁止访问本机地址');
  }
  let ips = [];
  if (net.isIP(hostname)) {
    ips = [hostname];
  } else {
    let resolved;
    try {
      resolved = await dns.lookup(hostname, { all: true, verbatim: true });
    } catch {
      throw new Error('域名解析失败');
    }
    ips = resolved.map((x) => x.address);
  }
  if (!ips.length) throw new Error('域名解析失败');
  for (const ip of ips) {
    if (isPrivateIp(ip)) throw new Error('禁止访问内网、回环或链路本地地址');
  }
  return u.href;
}

// ---------- robots.txt ----------
function parseRobotsForAgent(text, agent) {
  const groups = [];
  let cur = null;
  let lastAgent = false;
  const lines = String(text || '').split(/\r?\n/);
  for (let line of lines) {
    const idx = line.indexOf('#');
    if (idx !== -1) line = line.slice(0, idx);
    line = line.trim();
    if (!line) continue;
    const c = line.indexOf(':');
    if (c === -1) continue;
    const key = line.slice(0, c).trim().toLowerCase();
    const val = line.slice(c + 1).trim();
    if (key === 'user-agent') {
      if (!lastAgent || !cur) {
        cur = { agents: [], rules: [] };
        groups.push(cur);
      }
      cur.agents.push(val.toLowerCase());
      lastAgent = true;
    } else {
      lastAgent = false;
      if (!cur) continue;
      if (key === 'allow' || key === 'disallow') {
        if (val === '') continue;
        cur.rules.push({ allow: key === 'allow', pattern: val });
      }
    }
  }
  const agentLower = String(agent || '').toLowerCase();
  const token = 'imgcrawlerlocal';
  let specific = groups.filter((g) => g.agents.some((a) => a !== '*' && (a.includes(token) || agentLower.includes(a))));
  let chosen;
  if (specific.length) chosen = specific;
  else chosen = groups.filter((g) => g.agents.includes('*'));
  const rules = [];
  for (const g of chosen) rules.push(...g.rules);
  return {
    rules,
    isAllowed(rawUrl) {
      try {
        const u = new URL(rawUrl);
        const p = u.pathname + (u.search || '');
        let best = null;
        for (const r of rules) {
          let pattern = r.pattern;
          if (!pattern.startsWith('/') && !pattern.startsWith('*')) pattern = '/' + pattern;
          let matched = false;
          if (pattern.includes('*') || pattern.endsWith('$')) {
            const reStr = '^' + pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\\\$$/, '$');
            try { matched = new RegExp(reStr).test(p); } catch { matched = p.startsWith(pattern); }
          } else {
            matched = p.startsWith(pattern);
          }
          if (matched) {
            if (!best || pattern.length > best.pattern.length || (pattern.length === best.pattern.length && r.allow && !best.allow)) {
              best = { pattern, allow: r.allow };
            }
          }
        }
        return best ? best.allow : true;
      } catch {
        return true;
      }
    }
  };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeNumber(value, def, min, max) {
  const n = Number(value);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, n));
}

function normalizePatterns(value) {
  if (Array.isArray(value)) return value.map((x) => String(x).trim()).filter(Boolean);
  if (typeof value === 'string') return value.split(/[\n,;]+/).map((x) => x.trim()).filter(Boolean);
  return [];
}

function patternToRegex(pattern) {
  let p = String(pattern || '').trim();
  if (!p) return null;
  if (!p.startsWith('/') && !p.startsWith('*') && !p.includes('*') && !p.includes('?')) {
    p = '*' + p + '*';
  } else if (p.startsWith('/') && !p.includes('*') && !p.includes('?')) {
    p = p + '*';
  }
  const escaped = p
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  try { return new RegExp('^' + escaped + '$', 'i'); } catch { return null; }
}

function normalizeConfig(options) {
  const src = options || {};
  const legacySame = src.sameSite === undefined ? true : Boolean(src.sameSite);
  const cfg = {
    seedUrl: String(src.url || src.seedUrl || '').trim(),
    depth: Math.floor(normalizeNumber(src.depth, 1, 0, 5)),
    concurrency: Math.floor(normalizeNumber(src.concurrency, 4, 1, 10)),
    delayMs: Math.floor(normalizeNumber(src.delayMs, 120, 0, 5000)),
    sameSitePages: src.sameSitePages === undefined ? legacySame : Boolean(src.sameSitePages),
    sameSiteImages: src.sameSiteImages === undefined ? legacySame : Boolean(src.sameSiteImages),
    allowedImageHosts: [],
    respectRobots: src.respectRobots === undefined ? true : Boolean(src.respectRobots),
    userAgent: String(src.userAgent || USER_AGENT_DEFAULT).trim().slice(0, 500) || USER_AGENT_DEFAULT,
    referer: String(src.referer || '').trim().slice(0, 1000),
    maxPages: Math.floor(normalizeNumber(src.maxPages, 500, 1, 20000)),
    maxImages: Math.floor(normalizeNumber(src.maxImages, 2000, 1, 50000)),
    maxDurationSec: Math.floor(normalizeNumber(src.maxDurationSec, 1800, 5, 86400)),
    maxImageMB: normalizeNumber(src.maxImageMB, 30, 0.1, 500),
    minImageBytes: Math.floor(normalizeNumber(src.minImageBytes, 0, 0, 500 * 1024 * 1024)),
    minWidth: Math.floor(normalizeNumber(src.minWidth, 0, 0, 50000)),
    minHeight: Math.floor(normalizeNumber(src.minHeight, 0, 0, 50000)),
    allowedFormats: [],
    includePaths: normalizePatterns(src.includePaths),
    excludePaths: normalizePatterns(src.excludePaths),
    maxRetries: Math.floor(normalizeNumber(src.maxRetries, 2, 0, 5)),
    retryBaseMs: Math.floor(normalizeNumber(src.retryBaseMs, 500, 100, 5000))
  };
  const hosts = src.allowedImageHosts;
  if (Array.isArray(hosts)) {
    cfg.allowedImageHosts = hosts.map((x) => String(x).trim().toLowerCase().replace(/^www\./, '')).filter(Boolean);
  } else if (typeof hosts === 'string') {
    cfg.allowedImageHosts = hosts.split(/[\s,;]+/).map((x) => x.trim().toLowerCase().replace(/^www\./, '')).filter(Boolean);
  }
  const formats = src.allowedFormats;
  if (Array.isArray(formats)) {
    cfg.allowedFormats = formats.map(normalizeFormat).filter(Boolean);
  } else if (typeof formats === 'string') {
    cfg.allowedFormats = formats.split(/[\s,;]+/).map(normalizeFormat).filter(Boolean);
  }
  return cfg;
}

class Crawler {
  constructor(options) {
    const src = options || {};
    this.config = normalizeConfig(src);
    this.cookie = String(src.cookie || '').trim();
    this.outDir = String(src.outDir || path.join(process.cwd(), 'downloads', 'task'));
    this.imagesDir = path.join(this.outDir, 'images');
    this.metaFile = path.join(this.outDir, 'meta.json');
    this.progressFile = path.join(this.outDir, 'progress.json');
    this.logFile = path.join(this.outDir, 'crawl.log');
    this._allowPrivate = src.allowPrivateNetwork === true || process.env.ALLOW_PRIVATE_NETWORK === '1';
    this.retryOf = src.retryOf || null;
    this._retryItems = Array.isArray(src.retryItems) ? src.retryItems : null;

    this.state = 'idle';
    this.stats = {
      pagesVisited: 0,
      pagesQueued: 0,
      imagesFound: 0,
      imagesSaved: 0,
      imagesFailed: 0,
      imagesSkipped: 0,
      bytesSaved: 0
    };
    this.images = [];
    this.failed = [];
    this.startedAt = null;
    this.finishedAt = null;
    this.error = null;
    this.limitReached = null;

    this._pageQueue = [];
    this._imageQueue = [];
    this._inflightPages = [];
    this._inflightImages = [];
    this._seenPages = new Set();
    this._seenImages = new Set();
    this._usedFiles = new Set();
    this._hashes = new Set();
    this._robotsCache = new Map();
    this._hostNext = new Map();
    this._stopAbort = new AbortController();
    this._userStopped = false;
    this._lastPersist = 0;
    this._logLines = 0;

    const resume = src.resumeData;
    if (resume && typeof resume === 'object') {
      if (resume.config && typeof resume.config === 'object') {
        // Merge stored config for fields not explicitly supplied by the caller.
        const merged = { ...resume.config };
        for (const key of Object.keys(src)) {
          if (src[key] !== undefined) merged[key] = src[key];
        }
        this.config = normalizeConfig(merged);
      }
      this.stats = { ...this.stats, ...(resume.stats || {}) };
      this.images = Array.isArray(resume.images) ? resume.images : [];
      this.failed = Array.isArray(resume.failed) ? resume.failed : [];
      this.startedAt = resume.startedAt || Date.now();
      this.finishedAt = null;
      this.error = null;
      this.limitReached = null;
      this._pageQueue = Array.isArray(resume.pageQueue) ? resume.pageQueue : [];
      this._imageQueue = Array.isArray(resume.imageQueue) ? resume.imageQueue : [];
      const inflightPages = Array.isArray(resume.inflightPages) ? resume.inflightPages : [];
      const inflightImages = Array.isArray(resume.inflightImages) ? resume.inflightImages : [];
      if (inflightPages.length) {
        const restored = [];
        for (const item of [...inflightPages, ...this._pageQueue]) {
          if (!restored.some((x) => x.url === item.url && x.depth === item.depth)) restored.push(item);
        }
        this._pageQueue = restored;
      }
      if (inflightImages.length) {
        const restored = [];
        for (const job of [...inflightImages, ...this._imageQueue]) {
          if (!restored.some((x) => x.url === job.url)) restored.push(job);
        }
        this._imageQueue = restored;
      }
      this._inflightPages = [];
      this._inflightImages = [];
      this._seenPages = new Set(resume.seenPages || []);
      this._seenImages = new Set(resume.seenImages || []);
      this._usedFiles = new Set(resume.usedFiles || []);
      this._hashes = new Set(resume.hashes || []);
      // 续采时队列已包含剩余项，不再重新装载原始 retryItems
      this._retryItems = null;
      if (resume.retryOf) this.retryOf = resume.retryOf;
    }

    fs.mkdirSync(this.imagesDir, { recursive: true });
  }

  publicConfig() {
    const c = { ...this.config };
    return { ...c, hasCookie: Boolean(this.cookie) };
  }

  _getPublicConfig() {
    return this.publicConfig();
  }

  _log(level, message) {
    const line = `${new Date().toISOString()} [${level}] ${message}`;
    try {
      fs.appendFileSync(this.logFile, line + '\n');
      this._logLines++;
    } catch {
      // 日志失败不影响主流程
    }
  }

  _writeMeta() {
    const meta = {
      taskId: path.basename(this.outDir),
      version: 2,
      state: this.state,
      config: this.publicConfig(),
      stats: this.stats,
      startedAt: this.startedAt,
      finishedAt: this.finishedAt,
      error: this.error,
      limitReached: this.limitReached,
      imageCount: this.images.length,
      failedCount: this.failed.length,
      canResume: this._pageQueue.length + this._inflightPages.length + this._imageQueue.length + this._inflightImages.length > 0,
      retryOf: this.retryOf
    };
    try {
      fs.writeFileSync(this.metaFile, JSON.stringify(meta, null, 2));
    } catch {
      // 忽略持久化错误
    }
  }

  _persist(force) {
    const now = Date.now();
    if (!force && now - this._lastPersist < 1000) return;
    this._lastPersist = now;
    this.stats.pagesQueued = this._pageQueue.length;
    const progress = {
      taskId: path.basename(this.outDir),
      version: 2,
      state: this.state,
      config: this.publicConfig(),
      stats: this.stats,
      images: this.images,
      failed: this.failed,
      pageQueue: this._pageQueue,
      imageQueue: this._imageQueue,
      inflightPages: this._inflightPages,
      inflightImages: this._inflightImages,
      seenPages: [...this._seenPages],
      seenImages: [...this._seenImages],
      usedFiles: [...this._usedFiles],
      hashes: [...this._hashes],
      startedAt: this.startedAt,
      finishedAt: this.finishedAt,
      error: this.error,
      limitReached: this.limitReached,
      retryOf: this.retryOf,
      retryItems: this._retryItems || []
    };
    try {
      fs.writeFileSync(this.progressFile, JSON.stringify(progress));
    } catch {
      // 忽略持久化错误
    }
  }

  _isStopOrLimit() {
    return this._userStopped || Boolean(this.limitReached);
  }

  _isHardStop() {
    return this._userStopped || this.limitReached === 'maxDuration';
  }

  _checkDurationLimit() {
    if (!this.limitReached && this.startedAt && this.config.maxDurationSec > 0) {
      if (Date.now() - this.startedAt >= this.config.maxDurationSec * 1000) {
        this._setLimit('maxDuration');
      }
    }
  }

  _setLimit(reason) {
    if (this.limitReached) return;
    this.limitReached = reason;
    this._log('warn', `达到限制: ${reason}`);
    if (reason === 'maxDuration') {
      try { this._stopAbort.abort(); } catch {}
    }
  }

  _isAbortError(err) {
    return Boolean(err) && (err.name === 'AbortError' || err.name === 'TimeoutError' || err.code === 'ABORT_ERR');
  }

  stop() {
    if (this._userStopped) return;
    this._userStopped = true;
    this._log('info', '收到停止请求，正在取消进行中的请求');
    try { this._stopAbort.abort(); } catch {}
  }

  _pageHostAllowed(url) {
    if (!this.config.sameSitePages) return true;
    return hostKey(url) === hostKey(this.config.seedUrl);
  }

  _pathAllowed(url) {
    let pathAndQuery;
    try {
      const u = new URL(url);
      pathAndQuery = u.pathname + (u.search || '');
    } catch {
      return false;
    }
    const excludes = (this.config.excludePaths || []).map(patternToRegex).filter(Boolean);
    for (const re of excludes) {
      if (re.test(pathAndQuery)) return false;
    }
    const includes = (this.config.includePaths || []).map(patternToRegex).filter(Boolean);
    if (includes.length) {
      return includes.some((re) => re.test(pathAndQuery));
    }
    return true;
  }

  _imageHostAllowed(url) {
    const key = hostKey(url);
    if (this.config.allowedImageHosts.length && this.config.allowedImageHosts.includes(key)) return true;
    if (!this.config.sameSiteImages) return true;
    return key === hostKey(this.config.seedUrl);
  }

  _queuePage(url, depth, fromKeyBase) {
    const clean = canonicalUrl(url, fromKeyBase || this.config.seedUrl);
    if (!clean) return;
    if (!this._pageHostAllowed(clean)) return;
    if (depth > 0 && !this._pathAllowed(clean)) return;
    const key = pageKey(clean, this.config.seedUrl);
    if (!key || this._seenPages.has(key)) return;
    if (this.stats.pagesVisited + this._pageQueue.length >= this.config.maxPages) {
      this._setLimit('maxPages');
      return;
    }
    this._seenPages.add(key);
    this._pageQueue.push({ url: clean, depth });
    this.stats.pagesQueued = this._pageQueue.length;
  }

  async _robotsAllowed(url) {
    if (!this.config.respectRobots) return true;
    let origin;
    try { origin = new URL(url).origin; } catch { return true; }
    if (!this._robotsCache.has(origin)) {
      this._robotsCache.set(origin, this._loadRobots(origin));
    }
    const parser = await this._robotsCache.get(origin);
    const ok = parser.isAllowed(url);
    if (!ok) this._log('info', `robots 禁止: ${url}`);
    return ok;
  }

  async _loadRobots(origin) {
    try {
      const { res } = await this._fetchRaw(origin + '/robots.txt', { type: 'robots', referer: '' });
      if (!res.ok) {
        if (res.body) res.body.cancel().catch(() => {});
        return parseRobotsForAgent('', this.config.userAgent);
      }
      const text = await res.text();
      this._log('info', `robots.txt 已读取: ${origin}`);
      return parseRobotsForAgent(text, this.config.userAgent);
    } catch (err) {
      this._log('warn', `robots.txt 读取失败，按允许处理 (${origin}): ${err.message}`);
      return parseRobotsForAgent('', this.config.userAgent);
    }
  }

  async _throttle(url) {
    const delay = this.config.delayMs;
    if (!delay) return;
    let key;
    try { key = new URL(url).hostname.toLowerCase(); } catch { key = ''; }
    const now = Date.now();
    const next = this._hostNext.get(key) || 0;
    const wait = Math.max(0, next - now);
    this._hostNext.set(key, Math.max(now, next) + delay);
    if (wait > 0) await sleep(wait);
  }

  async _fetchRaw(rawUrl, opts = {}) {
    const type = opts.type || 'page';
    let current = canonicalUrl(rawUrl, this.config.seedUrl) || rawUrl;
    let lastErr;
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      await validateUrlTarget(current, this._allowPrivate);
      await this._throttle(current);
      const headers = {
        'User-Agent': this.config.userAgent,
        'Accept': type === 'image' ? 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8' : 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8'
      };
      if (type === 'page' || type === 'robots') headers['Accept'] = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';
      const referer = this.config.referer || (type === 'image' && opts.referer ? opts.referer : '');
      if (referer) headers['Referer'] = referer;
      if (this.cookie) headers['Cookie'] = this.cookie;

      const timeoutSignal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
      const signal = AbortSignal.any([this._stopAbort.signal, timeoutSignal]);
      try {
        const res = await fetch(current, { method: 'GET', redirect: 'manual', headers, signal });
        if ([301, 302, 303, 307, 308].includes(res.status)) {
          if (hop >= MAX_REDIRECTS) {
            if (res.body) res.body.cancel().catch(() => {});
            throw new Error('重定向次数过多');
          }
          const loc = res.headers.get('location');
          if (!loc) throw new Error('重定向缺少 Location');
          const nextUrl = new URL(loc, current).href;
          if (res.body) res.body.cancel().catch(() => {});
          current = canonicalUrl(nextUrl, current) || nextUrl;
          this._log('info', `重定向 ${res.status}: ${current}`);
          continue;
        }
        return { res, finalUrl: current };
      } catch (err) {
        if (this._isAbortError(err) && this._isHardStop()) throw err;
        lastErr = err;
        if (err && /^(ERR_|ECONN|ENOTFOUND|ETIMEDOUT|EAI_)/.test(err.code || '')) {
          // 网络错误交给上层重试
          throw err;
        }
        throw err;
      }
    }
    throw lastErr || new Error('请求失败');
  }

  async _fetchWithRetry(url, opts = {}) {
    const maxRetries = this.config.maxRetries;
    let lastErr;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (this._isHardStop()) throw Object.assign(new Error('任务已停止'), { name: 'AbortError' });
      try {
        const { res, finalUrl } = await this._fetchRaw(url, opts);
        if ((res.status === 429 || res.status >= 500) && attempt < maxRetries) {
          if (res.body) res.body.cancel().catch(() => {});
          const wait = Math.min(8000, this.config.retryBaseMs * Math.pow(2, attempt));
          this._log('warn', `HTTP ${res.status}，${wait}ms 后重试 (${attempt + 1}/${maxRetries}): ${url}`);
          await sleep(wait);
          continue;
        }
        if (res.status === 429 || res.status >= 500) {
          return { res, finalUrl };
        }
        return { res, finalUrl };
      } catch (err) {
        if (this._isAbortError(err) && this._isHardStop()) throw err;
        lastErr = err;
        if (attempt >= maxRetries) throw err;
        const wait = Math.min(8000, this.config.retryBaseMs * Math.pow(2, attempt));
        this._log('warn', `请求失败，${wait}ms 后重试 (${attempt + 1}/${maxRetries}) ${url}: ${err.message}`);
        await sleep(wait);
      }
    }
    throw lastErr || new Error('请求失败');
  }

  async _readLimited(res, maxBytes) {
    const cl = Number(res.headers.get('content-length') || 0);
    if (cl && cl > maxBytes) {
      if (res.body) res.body.cancel().catch(() => {});
      throw new Error(`超过大小限制 (${cl} > ${maxBytes})`);
    }
    if (!res.body) {
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > maxBytes) throw new Error(`超过大小限制 (${buf.length} > ${maxBytes})`);
      return buf;
    }
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error(`超过大小限制 (${total} > ${maxBytes})`);
        }
        chunks.push(Buffer.from(value));
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    return Buffer.concat(chunks, total);
  }

  _extractLinks($, pageUrl) {
    const links = [];
    $('a[href]').each((_, el) => {
      const href = $(el).attr('href');
      if (!href) return;
      const clean = canonicalUrl(href, pageUrl);
      if (clean) links.push(clean);
    });
    return links;
  }

  _extractImages($, pageUrl) {
    const found = [];
    const add = (raw) => {
      if (!raw) return;
      const clean = canonicalUrl(String(raw).trim(), pageUrl);
      if (clean) found.push(clean);
    };
    $('img').each((_, el) => {
      const $el = $(el);
      for (const attr of ['src', 'data-src', 'data-original', 'data-lazy-src', 'data-lazy', 'data-url', 'data-actualsrc']) {
        add($el.attr(attr));
      }
      for (const attr of ['srcset', 'data-srcset']) {
        const val = $el.attr(attr);
        if (!val) continue;
        for (const part of val.split(',')) {
          const u = part.trim().split(/\s+/)[0];
          add(u);
        }
      }
    });
    $('source').each((_, el) => {
      const $el = $(el);
      add($el.attr('src'));
      add($el.attr('data-src'));
      const val = $el.attr('srcset');
      if (val) {
        for (const part of val.split(',')) add(part.trim().split(/\s+/)[0]);
      }
    });
    $('[style]').each((_, el) => {
      const style = $(el).attr('style') || '';
      const re = /url\(\s*['"]?([^'")]+)['"]?\s*\)/gi;
      let m;
      while ((m = re.exec(style))) add(m[1]);
    });
    $('style').each((_, el) => {
      const css = $(el).text() || '';
      const re = /url\(\s*['"]?([^'")]+)['"]?\s*\)/gi;
      let m;
      while ((m = re.exec(css))) add(m[1]);
    });
    return found;
  }

  async _processPage(url, depth) {
    const started = Date.now();
    if (await this._robotsAllowed(url) === false) {
      this._log('info', `跳过页面 (robots): ${url}`);
      return;
    }
    let res, finalUrl;
    try {
      const result = await this._fetchWithRetry(url, { type: 'page' });
      res = result.res;
      finalUrl = result.finalUrl;
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const buf = await this._readLimited(res, MAX_PAGE_BYTES);
      const html = buf.toString('utf8');
      this.stats.pagesVisited++;
      const ms = Date.now() - started;
      this._log('info', `页面 200 ${ms}ms ${buf.length}B ${url}`);
      const $ = cheerio.load(html, { decodeEntities: false });
      const baseUrl = $('base[href]').attr('href') ? new URL($('base[href]').attr('href'), finalUrl).href : finalUrl;

      if (depth < this.config.depth) {
        for (const link of this._extractLinks($, baseUrl)) {
          if (this._isStopOrLimit()) break;
          this._queuePage(link, depth + 1, baseUrl);
        }
      }

      for (const imgUrl of this._extractImages($, baseUrl)) {
        if (this._isStopOrLimit()) break;
        if (!this._imageHostAllowed(imgUrl)) continue;
        if (this._seenImages.has(imgUrl)) continue;
        if (this.stats.imagesFound >= this.config.maxImages) {
          this._setLimit('maxImages');
          break;
        }
        this._seenImages.add(imgUrl);
        this.stats.imagesFound++;
        this._imageQueue.push({ url: imgUrl, pageUrl: url });
      }
    } catch (err) {
      this._checkDurationLimit();
      const aborted = this._isAbortError(err) && this._isHardStop();
      if (aborted || this._isStopOrLimit()) {
        if (aborted) {
          // 用户停止或达到运行时长上限时把未完成页面放回队列，便于断点续采
          if (!this._pageQueue.some((x) => x.url === url && x.depth === depth)) {
            this._pageQueue.unshift({ url, depth });
          }
        }
        return;
      }
      const reason = err.message || String(err);
      this.failed.push({ type: 'page', url, depth, reason });
      this.stats.pagesVisited++;
      this._log('error', `页面失败 ${Date.now() - started}ms ${url}: ${reason}`);
    }
  }

  async _downloadImage(job) {
    const started = Date.now();
    try {
      if (await this._robotsAllowed(job.url) === false) {
        this.stats.imagesSkipped++;
        this._log('info', `跳过图片 (robots): ${job.url}`);
        return;
      }
      const { res, finalUrl } = await this._fetchWithRetry(job.url, { type: 'image', referer: job.pageUrl });
      if (!res.ok) {
        if (res.body) res.body.cancel().catch(() => {});
        throw new Error(`HTTP ${res.status}`);
      }
      const contentType = String(res.headers.get('content-type') || '').toLowerCase();
      const maxBytes = Math.floor(this.config.maxImageMB * 1024 * 1024);
      const buf = await this._readLimited(res, maxBytes);
      if (buf.length < this.config.minImageBytes) {
        this.stats.imagesSkipped++;
        this._log('info', `跳过图片 (小于 ${this.config.minImageBytes}B): ${job.url}`);
        return;
      }
      let info = {};
      try { info = sizeOf(buf) || {}; } catch { info = {}; }
      let format = normalizeFormat(info.type || sniffFormat(buf) || contentType.split(';')[0]);
      if (!format) format = sniffFormat(buf);
      if (!format) {
        if (!contentType.startsWith('image/')) throw new Error('返回内容不是图片');
        format = normalizeFormat(contentType);
      }
      const knownImage = ['jpg', 'png', 'gif', 'webp', 'svg', 'bmp', 'ico', 'avif', 'tiff', 'heic'];
      if (!knownImage.includes(format) && !contentType.startsWith('image/')) {
        throw new Error(`无法识别的图片格式 (${format || 'unknown'})`);
      }
      if (this.config.allowedFormats.length && !this.config.allowedFormats.includes(format)) {
        this.stats.imagesSkipped++;
        this._log('info', `跳过图片 (格式 ${format}): ${job.url}`);
        return;
      }
      const width = Number(info.width || 0) || 0;
      const height = Number(info.height || 0) || 0;
      if (this.config.minWidth > 0 && (!width || width < this.config.minWidth)) {
        this.stats.imagesSkipped++;
        this._log('info', `跳过图片 (宽度 ${width || '未知'}): ${job.url}`);
        return;
      }
      if (this.config.minHeight > 0 && (!height || height < this.config.minHeight)) {
        this.stats.imagesSkipped++;
        this._log('info', `跳过图片 (高度 ${height || '未知'}): ${job.url}`);
        return;
      }
      const hash = crypto.createHash('sha256').update(buf).digest('hex');
      if (this._hashes.has(hash)) {
        this.stats.imagesSkipped++;
        this._log('info', `跳过图片 (内容重复): ${job.url}`);
        return;
      }

      let baseName = '';
      try {
        const u = new URL(finalUrl || job.url);
        baseName = sanitizeBaseName(path.posix.basename(u.pathname));
      } catch {
        baseName = 'image';
      }
      const ext = EXT_BY_FORMAT[format] || '.bin';
      let fileName = `${baseName}${ext}`;
      let counter = 1;
      while (this._usedFiles.has(fileName) || fs.existsSync(path.join(this.imagesDir, fileName))) {
        fileName = `${baseName}_${counter}${ext}`;
        counter++;
      }
      fs.writeFileSync(path.join(this.imagesDir, fileName), buf);
      this._usedFiles.add(fileName);
      this._hashes.add(hash);
      this.images.push({
        localFile: fileName,
        sourceUrl: job.url,
        finalUrl: finalUrl || job.url,
        pageUrl: job.pageUrl,
        bytes: buf.length,
        width: width || null,
        height: height || null,
        format,
        sha256: hash
      });
      this.stats.imagesSaved++;
      this.stats.bytesSaved += buf.length;
      this._log('info', `图片保存 ${Date.now() - started}ms ${buf.length}B ${width || '?'}x${height || '?'} ${format} ${job.url}`);
    } catch (err) {
      if (this._isAbortError(err) && this._isHardStop()) {
        // 停止或达到运行时长上限时放回队列，便于续采
        if (!this._imageQueue.some((x) => x.url === job.url)) this._imageQueue.unshift(job);
        return;
      }
      if (this._isHardStop()) return;
      const reason = err.message || String(err);
      this.stats.imagesFailed++;
      this.failed.push({ type: 'image', url: job.url, pageUrl: job.pageUrl, reason });
      this._log('error', `图片失败 ${Date.now() - started}ms ${job.url}: ${reason}`);
    }
  }

  async _runCrawl() {
    let pageWorkersDone = false;
    let activePages = 0;

    const pageWorker = async () => {
      while (true) {
        this._checkDurationLimit();
        if (this._isStopOrLimit()) break;
        if (this._pageQueue.length) {
          if (this.stats.pagesVisited + activePages >= this.config.maxPages) {
            this._setLimit('maxPages');
            break;
          }
          const item = this._pageQueue.shift();
          this._inflightPages.push(item);
          activePages++;
          this.stats.pagesQueued = this._pageQueue.length + activePages;
          try {
            await this._processPage(item.url, item.depth);
          } finally {
            activePages--;
            const idx = this._inflightPages.indexOf(item);
            if (idx !== -1) this._inflightPages.splice(idx, 1);
            this.stats.pagesQueued = this._pageQueue.length + activePages;
            this._persist();
          }
        } else if (activePages === 0) {
          break;
        } else {
          await sleep(30);
        }
      }
    };

    const imageWorker = async () => {
      while (true) {
        this._checkDurationLimit();
        if (this._isHardStop()) break;
        if (this._imageQueue.length) {
          const job = this._imageQueue.shift();
          this._inflightImages.push(job);
          try {
            await this._downloadImage(job);
          } finally {
            const idx = this._inflightImages.indexOf(job);
            if (idx !== -1) this._inflightImages.splice(idx, 1);
            this._persist();
          }
        } else if (pageWorkersDone) {
          break;
        } else {
          await sleep(30);
        }
      }
    };

    const pageWorkers = Array.from({ length: this.config.concurrency }, () => pageWorker());
    const imageWorkers = Array.from({ length: this.config.concurrency }, () => imageWorker());

    await Promise.all(pageWorkers);
    pageWorkersDone = true;
    await Promise.all(imageWorkers);
  }

  async run() {
    if (this.state === 'running') return;
    this.state = 'running';
    if (!this.startedAt) this.startedAt = Date.now();
    this.finishedAt = null;
    this.error = null;
    this._log('info', `任务开始 ${this.config.seedUrl}`);
    this._writeMeta();
    this._persist(true);

    try {
      if (this._retryItems && this._retryItems.length) {
        // 失败重试任务：直接装载失败项，不添加种子页面
        for (const item of this._retryItems) {
          if (!item || !item.url) continue;
          if (item.type === 'page') {
            this._queuePage(item.url, Number(item.depth || 0));
          } else if (item.type === 'image') {
            if (this.stats.imagesFound >= this.config.maxImages) {
              this._setLimit('maxImages');
              break;
            }
            if (!this._seenImages.has(item.url)) {
              this._seenImages.add(item.url);
              this.stats.imagesFound++;
              this._imageQueue.push({ url: item.url, pageUrl: item.pageUrl || this.config.seedUrl });
            }
          }
        }
      } else {
        if (!this._pageQueue.length && !this._seenPages.size) {
          this._queuePage(this.config.seedUrl, 0);
          if (!this._seenPages.size) throw new Error('起始 URL 无效');
        }
      }

      if (this._seenPages.size === 0 && this._imageQueue.length === 0 && this._retryItems) {
        throw new Error('没有可重试的项目');
      }
      // 队列建好后立即落盘一次，确保首次慢请求期间崩溃也能恢复种子/重试队列
      this._writeMeta();
      this._persist(true);
      await this._runCrawl();
      this.state = this._userStopped ? 'stopped' : 'done';
      if (this.limitReached) this._log('warn', `任务结束（触发限制 ${this.limitReached}）`);
    } catch (err) {
      if (this._userStopped) {
        this.state = 'stopped';
      } else {
        this.state = 'error';
        this.error = err.message || String(err);
        this._log('error', `任务失败: ${this.error}`);
      }
    }
    this.finishedAt = Date.now();
    try { this._stopAbort.abort(); } catch {}
    this._writeMeta();
    this._persist(true);
    this._log('info', `任务结束 state=${this.state} pages=${this.stats.pagesVisited} images=${this.stats.imagesSaved} failed=${this.stats.imagesFailed}`);
  }
}

module.exports = {
  Crawler,
  rootHost,
  canonicalUrl,
  validateUrlTarget,
  isPrivateIp
};
