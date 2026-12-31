'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const AdmZip = require('adm-zip');
const { Crawler, rootHost, validateUrlTarget } = require('./crawler');

const PORT = Number(process.env.PORT || 8091);
const HOST = process.env.HOST || '127.0.0.1';
const ROOT_DIR = __dirname;
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const DOWNLOAD_DIR = path.join(ROOT_DIR, 'downloads');
const API_TOKEN = process.env.API_TOKEN || '';
const TASK_ID_RE = /^[A-Za-z0-9]{4,40}$/;

fs.mkdirSync(DOWNLOAD_DIR, { recursive: true });

let currentTask = null;
let starting = false;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.bmp': 'image/bmp',
  '.ico': 'image/x-icon',
  '.avif': 'image/avif',
  '.txt': 'text/plain; charset=utf-8',
  '.log': 'text/plain; charset=utf-8',
  '.zip': 'application/zip'
};

function sendJson(req, res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(req, res, code, text, contentType) {
  const buf = Buffer.isBuffer(text) ? text : Buffer.from(String(text == null ? '' : text), 'utf8');
  res.writeHead(code, {
    'Content-Type': contentType || 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': buf.length
  });
  res.end(buf);
}

function readBody(req, limit = 256 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error('JSON 格式无效'));
      }
    });
    req.on('error', reject);
  });
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  try { return crypto.timingSafeEqual(ba, bb); } catch { return false; }
}

function checkApiAccess(req) {
  const origin = req.headers.origin;
  if (origin) {
    const host = req.headers.host || '';
    const ok = origin === `http://${host}` || origin === `https://${host}`;
    if (!ok) return { ok: false, status: 403, error: '禁止跨域访问 API' };
  }
  if (API_TOKEN) {
    let supplied = req.headers['x-api-token'] || '';
    const auth = String(req.headers.authorization || '');
    if (!supplied && /^Bearer\s+/i.test(auth)) supplied = auth.replace(/^Bearer\s+/i, '');
    if (!safeEqual(supplied, API_TOKEN)) {
      return { ok: false, status: 401, error: '需要有效的 API Token' };
    }
  }
  return { ok: true };
}

function newTaskId() {
  return Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
}

function taskDir(id) {
  if (!TASK_ID_RE.test(String(id || ''))) return null;
  const dir = path.resolve(DOWNLOAD_DIR, id);
  const base = path.resolve(DOWNLOAD_DIR);
  if (dir !== base && !dir.startsWith(base + path.sep)) return null;
  return dir;
}

function readJsonFile(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function loadStoredTaskData(id) {
  const dir = taskDir(id);
  if (!dir || !fs.existsSync(dir)) return null;
  const progress = readJsonFile(path.join(dir, 'progress.json'));
  if (progress) return { ...progress, id, config: progress.config || {} };
  const meta = readJsonFile(path.join(dir, 'meta.json'));
  if (meta) return { ...meta, id, config: meta.config || {}, images: [], failed: [] };
  return null;
}

function crawlerStatus(task) {
  const c = task.crawler;
  return {
    id: task.id,
    state: c.state,
    config: c.publicConfig(),
    stats: c.stats,
    imageCount: c.images.length,
    failedCount: c.failed.length,
    startedAt: c.startedAt,
    finishedAt: c.finishedAt,
    error: c.error,
    limitReached: c.limitReached || null,
    canResume: (c._pageQueue.length + c._inflightPages.length + c._imageQueue.length + c._inflightImages.length) > 0,
    retryOf: c.retryOf || null
  };
}

function idleStatus() {
  return {
    id: null,
    state: 'idle',
    config: null,
    stats: { pagesVisited: 0, pagesQueued: 0, imagesFound: 0, imagesSaved: 0, imagesFailed: 0, imagesSkipped: 0, bytesSaved: 0 },
    imageCount: 0,
    failedCount: 0,
    startedAt: null,
    finishedAt: null,
    error: null,
    limitReached: null,
    canResume: false
  };
}

function currentStatus() {
  return currentTask ? crawlerStatus(currentTask) : idleStatus();
}

function summaryToStatus(id, data) {
  if (!data) return null;
  const hasImages = Array.isArray(data.images);
  const hasFailed = Array.isArray(data.failed);
  const queueLen = (Array.isArray(data.pageQueue) ? data.pageQueue.length : 0)
    + (Array.isArray(data.imageQueue) ? data.imageQueue.length : 0)
    + (Array.isArray(data.inflightPages) ? data.inflightPages.length : 0)
    + (Array.isArray(data.inflightImages) ? data.inflightImages.length : 0);
  return {
    id,
    state: data.state || 'unknown',
    config: data.config || {},
    stats: data.stats || {},
    imageCount: hasImages ? data.images.length : Number(data.imageCount || 0),
    failedCount: hasFailed ? data.failed.length : Number(data.failedCount || 0),
    startedAt: data.startedAt || null,
    finishedAt: data.finishedAt || null,
    error: data.error || null,
    limitReached: data.limitReached || null,
    canResume: data.canResume != null ? Boolean(data.canResume) : queueLen > 0,
    retryOf: data.retryOf || null
  };
}

function getTaskImages(taskId) {
  if (currentTask && currentTask.id === taskId) return currentTask.crawler.images;
  const data = loadStoredTaskData(taskId);
  if (!data) return null;
  return Array.isArray(data.images) ? data.images : [];
}

function getTaskFailed(taskId) {
  if (currentTask && currentTask.id === taskId) return currentTask.crawler.failed;
  const data = loadStoredTaskData(taskId);
  if (!data) return null;
  return Array.isArray(data.failed) ? data.failed : [];
}

function getTaskDetail(taskId) {
  if (currentTask && currentTask.id === taskId) return crawlerStatus(currentTask);
  const dir = taskDir(taskId);
  if (!dir || !fs.existsSync(dir)) return null;
  const data = loadStoredTaskData(taskId);
  if (!data) return null;
  return summaryToStatus(taskId, data);
}

function listTasks() {
  let names = [];
  try {
    names = fs.readdirSync(DOWNLOAD_DIR, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name);
  } catch {
    return [];
  }
  const out = [];
  for (const name of names) {
    if (!TASK_ID_RE.test(name)) continue;
    const dir = path.join(DOWNLOAD_DIR, name);
    const meta = readJsonFile(path.join(dir, 'meta.json'));
    if (!meta) continue;
    const active = currentTask && currentTask.id === name;
    const st = active ? crawlerStatus(currentTask) : { ...meta, id: name };
    out.push({
      id: name,
      state: st.state,
      stats: st.stats || {},
      config: st.config || {},
      startedAt: st.startedAt || null,
      finishedAt: st.finishedAt || null,
      error: st.error || null,
      limitReached: st.limitReached || null,
      imageCount: st.imageCount != null ? st.imageCount : (meta.imageCount || 0),
      failedCount: st.failedCount != null ? st.failedCount : (meta.failedCount || 0),
      canResume: st.canResume != null ? Boolean(st.canResume) : Boolean(meta.canResume),
      retryOf: st.retryOf || meta.retryOf || null
    });
  }
  out.sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0));
  return out;
}

function maskConfigForList(config) {
  if (!config) return {};
  const { cookie, ...rest } = config;
  return rest;
}

function parsePositiveInt(value, def, min, max) {
  const n = Math.floor(Number(value));
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, n));
}

function serveStatic(req, res, pathname) {
  let filePath;
  if (pathname.startsWith('/files/')) {
    const rest = pathname.slice('/files/'.length);
    const slash = rest.indexOf('/');
    if (slash === -1) return sendText(req, res, 404, 'Not Found');
    const id = rest.slice(0, slash);
    let sub = rest.slice(slash + 1);
    try { sub = decodeURIComponent(sub); } catch { return sendText(req, res, 400, 'Bad Request'); }
    const dir = taskDir(id);
    if (!dir) return sendText(req, res, 403, 'Forbidden');
    const base = path.resolve(dir);
    filePath = path.resolve(base, sub);
    if (filePath !== base && !filePath.startsWith(base + path.sep)) return sendText(req, res, 403, 'Forbidden');
  } else {
    let rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    try { rel = decodeURIComponent(rel); } catch { return sendText(req, res, 400, 'Bad Request'); }
    const base = path.resolve(PUBLIC_DIR);
    filePath = path.resolve(base, rel);
    if (filePath !== base && !filePath.startsWith(base + path.sep)) return sendText(req, res, 403, 'Forbidden');
  }
  fs.stat(filePath, (err, stat) => {
    if (err || !stat.isFile()) return sendText(req, res, 404, 'Not Found');
    const ext = path.extname(filePath).toLowerCase();
    const mime = MIME[ext] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': stat.size,
      'Cache-Control': pathname.startsWith('/files/') ? 'public, max-age=60' : 'no-cache'
    });
    fs.createReadStream(filePath).pipe(res);
  });
}

async function handleApi(req, res, pathname, query) {
  const method = req.method || 'GET';

  if (method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  if (pathname === '/api/health') {
    return sendJson(req, res, 200, { ok: true });
  }

  const access = checkApiAccess(req);
  if (!access.ok) return sendJson(req, res, access.status, { error: access.error });

  if (method === 'GET' && pathname === '/api/status') {
    return sendJson(req, res, 200, currentStatus());
  }

  if (method === 'GET' && pathname === '/api/tasks') {
    const tasks = listTasks().map((t) => ({ ...t, config: maskConfigForList(t.config) }));
    return sendJson(req, res, 200, { tasks });
  }

  if (method === 'GET' && pathname === '/api/images') {
    const id = query.get('taskId') || (currentTask && currentTask.id);
    if (!id || !TASK_ID_RE.test(id)) return sendJson(req, res, 400, { error: '缺少有效的 taskId' });
    const images = getTaskImages(id);
    if (images === null) return sendJson(req, res, 404, { error: '任务不存在' });
    const pageSize = parsePositiveInt(query.get('pageSize'), 24, 1, 100);
    const total = images.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, parsePositiveInt(query.get('page'), 1, 1, 1000000));
    const start = (page - 1) * pageSize;
    const items = images.slice(start, start + pageSize).map((im) => ({
      localFile: im.localFile,
      sourceUrl: im.sourceUrl,
      finalUrl: im.finalUrl || im.sourceUrl,
      pageUrl: im.pageUrl,
      bytes: im.bytes,
      width: im.width,
      height: im.height,
      format: im.format,
      sha256: im.sha256,
      url: `/files/${id}/images/${encodeURIComponent(im.localFile)}`
    }));
    return sendJson(req, res, 200, { taskId: id, items, page, pageSize, total, totalPages });
  }

  if (method === 'GET' && pathname === '/api/failed') {
    const id = query.get('taskId') || (currentTask && currentTask.id);
    if (!id || !TASK_ID_RE.test(id)) return sendJson(req, res, 400, { error: '缺少有效的 taskId' });
    const failed = getTaskFailed(id);
    if (failed === null) return sendJson(req, res, 404, { error: '任务不存在' });
    return sendJson(req, res, 200, { taskId: id, total: failed.length, failed: failed.slice(0, 1000) });
  }

  if (method === 'POST' && pathname === '/api/start') {
    let body;
    try { body = await readBody(req); } catch (err) { return sendJson(req, res, 400, { error: err.message }); }
    if (starting || (currentTask && currentTask.crawler.state === 'running')) {
      return sendJson(req, res, 409, { error: '当前已有采集任务正在运行' });
    }
    if (!body || typeof body.url !== 'string' || !body.url.trim()) {
      return sendJson(req, res, 400, { error: '请输入起始 URL' });
    }
    let parsedUrl;
    try {
      parsedUrl = new URL(body.url.trim());
    } catch {
      return sendJson(req, res, 400, { error: 'URL 格式无效' });
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return sendJson(req, res, 400, { error: '仅支持 http/https URL' });
    }
    starting = true;
    try {
      const allowPrivate = process.env.ALLOW_PRIVATE_NETWORK === '1';
      try {
        await validateUrlTarget(body.url.trim(), allowPrivate);
      } catch (err) {
        return sendJson(req, res, 400, { error: err.message });
      }
      if (currentTask && currentTask.crawler.state === 'running') {
        return sendJson(req, res, 409, { error: '当前已有采集任务正在运行' });
      }
      const id = newTaskId();
      const dir = taskDir(id);
      fs.mkdirSync(dir, { recursive: true });
      const crawler = new Crawler({
        ...body,
        url: body.url.trim(),
        outDir: dir,
        allowPrivateNetwork: allowPrivate
      });
      currentTask = { id, crawler };
      crawler.run().catch((err) => {
        console.error('任务运行异常:', err && err.message ? err.message : err);
      });
      return sendJson(req, res, 200, { ok: true, ...crawlerStatus(currentTask) });
    } finally {
      starting = false;
    }
  }

  if (method === 'POST' && pathname === '/api/stop') {
    try { await readBody(req); } catch {}
    if (currentTask && currentTask.crawler.state === 'running') {
      currentTask.crawler.stop();
      return sendJson(req, res, 200, { ok: true, ...crawlerStatus(currentTask) });
    }
    return sendJson(req, res, 200, { ok: true, ...currentStatus() });
  }

  if (method === 'POST' && pathname === '/api/images/delete') {
    let body;
    try { body = await readBody(req); } catch (err) { return sendJson(req, res, 400, { error: err.message }); }
    const id = body.taskId || (currentTask && currentTask.id);
    if (!id || !TASK_ID_RE.test(id)) return sendJson(req, res, 400, { error: '缺少有效的 taskId' });
    if (currentTask && currentTask.id === id && currentTask.crawler.state === 'running') {
      return sendJson(req, res, 409, { error: '任务运行中，请先停止再删除图片' });
    }
    const files = Array.isArray(body.files) ? body.files : [];
    if (!files.length) return sendJson(req, res, 400, { error: '缺少要删除的文件' });
    if (files.length > 1000) return sendJson(req, res, 400, { error: '单次最多删除 1000 张' });
    const dir = taskDir(id);
    if (!dir || !fs.existsSync(dir)) return sendJson(req, res, 404, { error: '任务不存在' });
    const imagesDir = path.resolve(dir, 'images');
    const validFiles = [];
    for (const f of files) {
      const name = String(f || '');
      if (!name || name !== path.basename(name) || name.includes('..')) continue;
      const target = path.resolve(imagesDir, name);
      if (!target.startsWith(imagesDir + path.sep)) continue;
      if (fs.existsSync(target)) {
        try { fs.unlinkSync(target); } catch {}
      }
      validFiles.push(name);
    }
    const active = currentTask && currentTask.id === id;
    if (active) {
      const c = currentTask.crawler;
      let removedBytes = 0;
      c.images = c.images.filter((im) => {
        if (validFiles.includes(im.localFile)) {
          removedBytes += Number(im.bytes || 0);
          c._usedFiles.delete(im.localFile);
          return false;
        }
        return true;
      });
      c.stats.imagesSaved = Math.max(0, c.stats.imagesSaved - validFiles.length);
      c.stats.bytesSaved = Math.max(0, c.stats.bytesSaved - removedBytes);
      c._writeMeta();
      c._persist(true);
    } else {
      const data = loadStoredTaskData(id);
      if (data) {
        let removedBytes = 0;
        let removedCount = 0;
        data.images = (data.images || []).filter((im) => {
          if (validFiles.includes(im.localFile)) {
            removedCount++;
            removedBytes += Number(im.bytes || 0);
            return false;
          }
          return true;
        });
        if (data.stats) {
          data.stats.imagesSaved = Math.max(0, Number(data.stats.imagesSaved || 0) - removedCount);
          data.stats.bytesSaved = Math.max(0, Number(data.stats.bytesSaved || 0) - removedBytes);
        }
        const progressPath = path.join(dir, 'progress.json');
        if (fs.existsSync(progressPath)) {
          const { id: _id, ...rest } = data;
          fs.writeFileSync(progressPath, JSON.stringify(rest));
        }
        const metaPath = path.join(dir, 'meta.json');
        const meta = readJsonFile(metaPath);
        if (meta) {
          meta.imageCount = data.images.length;
          if (data.stats) meta.stats = data.stats;
          fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2));
        }
      }
    }
    return sendJson(req, res, 200, { ok: true, removed: validFiles.length });
  }

  if (method === 'POST' && pathname === '/api/clear-all') {
    let body;
    try { body = await readBody(req); } catch (err) { return sendJson(req, res, 400, { error: err.message }); }
    if (body.confirm !== 'CLEAR_ALL') return sendJson(req, res, 400, { error: '需要确认参数 CLEAR_ALL' });
    if (currentTask && currentTask.crawler.state === 'running') {
      return sendJson(req, res, 409, { error: '当前有任务运行中，请先停止' });
    }
    currentTask = null;
    let names = [];
    try { names = fs.readdirSync(DOWNLOAD_DIR); } catch {}
    for (const name of names) {
      if (name === 'clear-all.log') continue;
      const target = path.resolve(DOWNLOAD_DIR, name);
      if (target.startsWith(path.resolve(DOWNLOAD_DIR) + path.sep)) {
        try { fs.rmSync(target, { recursive: true, force: true }); } catch {}
      }
    }
    try { fs.writeFileSync(path.join(DOWNLOAD_DIR, 'clear-all.log'), `cleared at ${new Date().toISOString()}\n`); } catch {}
    return sendJson(req, res, 200, { ok: true });
  }

  const m = pathname.match(/^\/api\/task\/([A-Za-z0-9]{4,40})(?:\/(export\.zip|failed\.txt|log|resume|retry-failed))?$/);
  if (m) {
    const id = m[1];
    const action = m[2] || '';
    const dir = taskDir(id);
    if (!dir || !fs.existsSync(dir)) return sendJson(req, res, 404, { error: '任务不存在' });

    if (!action) {
      if (method === 'GET') {
        const detail = getTaskDetail(id);
        if (!detail) return sendJson(req, res, 404, { error: '任务不存在' });
        return sendJson(req, res, 200, detail);
      }
      if (method === 'DELETE') {
        if (currentTask && currentTask.id === id && currentTask.crawler.state === 'running') {
          return sendJson(req, res, 409, { error: '任务运行中，请先停止再删除' });
        }
        if (currentTask && currentTask.id === id) currentTask = null;
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch (err) {
          return sendJson(req, res, 500, { error: '删除任务失败' });
        }
        return sendJson(req, res, 200, { ok: true });
      }
    }

    if (action === 'log' && method === 'GET') {
      const logPath = path.join(dir, 'crawl.log');
      const text = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : '';
      return sendText(req, res, 200, text, 'text/plain; charset=utf-8');
    }

    if (action === 'failed.txt' && method === 'GET') {
      const failed = getTaskFailed(id) || [];
      const lines = failed.map((f) => `[${f.type || 'unknown'}] ${f.url}${f.pageUrl ? ` (来源: ${f.pageUrl})` : ''}\t${f.reason || ''}`);
      return sendText(req, res, 200, lines.join('\n') + (lines.length ? '\n' : ''), 'text/plain; charset=utf-8');
    }

    if (action === 'export.zip' && method === 'GET') {
      try {
        const zip = new AdmZip();
        zip.addLocalFolder(dir);
        const buf = zip.toBuffer();
        res.writeHead(200, {
          'Content-Type': 'application/zip',
          'Content-Disposition': `attachment; filename="img-crawler-${id}.zip"`,
          'Content-Length': buf.length,
          'Cache-Control': 'no-store'
        });
        res.end(buf);
        return;
      } catch (err) {
        return sendJson(req, res, 500, { error: '导出 ZIP 失败' });
      }
    }

    if (action === 'resume' && method === 'POST') {
      try { await readBody(req); } catch {}
      if (currentTask && currentTask.crawler.state === 'running') {
        return sendJson(req, res, 409, { error: '当前已有采集任务正在运行' });
      }
      const progressPath = path.join(dir, 'progress.json');
      const progress = readJsonFile(progressPath);
      if (!progress) return sendJson(req, res, 400, { error: '没有可恢复的进度文件' });
      if (!progress.pageQueue?.length && !progress.imageQueue?.length && !progress.inflightPages?.length && !progress.inflightImages?.length) {
        return sendJson(req, res, 400, { error: '没有剩余队列可恢复' });
      }
      try {
        const savedConfig = progress.config || {};
        const crawler = new Crawler({
          ...savedConfig,
          seedUrl: savedConfig.seedUrl || '',
          url: savedConfig.seedUrl || '',
          outDir: dir,
          resumeData: progress,
          allowPrivateNetwork: process.env.ALLOW_PRIVATE_NETWORK === '1'
        });
        currentTask = { id, crawler };
        crawler.run().catch((err) => {
          console.error('恢复任务异常:', err && err.message ? err.message : err);
        });
        return sendJson(req, res, 200, { ok: true, ...crawlerStatus(currentTask) });
      } catch (err) {
        return sendJson(req, res, 500, { error: '恢复任务失败: ' + (err.message || err) });
      }
    }

    if (action === 'retry-failed' && method === 'POST') {
      try { await readBody(req); } catch {}
      if (currentTask && currentTask.crawler.state === 'running') {
        return sendJson(req, res, 409, { error: '当前已有采集任务正在运行' });
      }
      const data = loadStoredTaskData(id);
      if (!data) return sendJson(req, res, 404, { error: '任务不存在' });
      const failed = (data.failed || []).filter((x) => x && x.url);
      if (!failed.length) return sendJson(req, res, 400, { error: '没有失败项可重试' });
      const newId = newTaskId();
      const newDir = taskDir(newId);
      fs.mkdirSync(newDir, { recursive: true });
      const savedConfig = data.config || {};
      const crawler = new Crawler({
        ...savedConfig,
        seedUrl: savedConfig.seedUrl || '',
        url: savedConfig.seedUrl || '',
        outDir: newDir,
        retryItems: failed,
        retryOf: id,
        allowPrivateNetwork: process.env.ALLOW_PRIVATE_NETWORK === '1'
      });
      currentTask = { id: newId, crawler };
      crawler.run().catch((err) => {
        console.error('重试任务异常:', err && err.message ? err.message : err);
      });
      return sendJson(req, res, 200, { ok: true, taskId: newId, ...crawlerStatus(currentTask) });
    }
  }

  return sendJson(req, res, 404, { error: 'API 不存在' });
}

const server = http.createServer(async (req, res) => {
  let pathname;
  let query;
  try {
    const u = new URL(req.url, 'http://localhost');
    pathname = u.pathname;
    query = u.searchParams;
  } catch {
    return sendText(req, res, 400, 'Bad Request');
  }
  try {
    if (pathname.startsWith('/api/')) {
      await handleApi(req, res, pathname, query);
    } else if (req.method === 'GET' || req.method === 'HEAD') {
      serveStatic(req, res, pathname);
    } else {
      sendText(req, res, 405, 'Method Not Allowed');
    }
  } catch (err) {
    console.error('请求处理异常:', err && err.stack ? err.stack : err);
    if (!res.headersSent) sendJson(req, res, 500, { error: '服务器内部错误' });
    else try { res.end(); } catch {}
  }
});

server.listen(PORT, HOST, () => {
  console.log(`img-crawler 已启动: http://${HOST}:${PORT}/`);
  if (!API_TOKEN) console.log('提示: 未设置 API_TOKEN，仅依赖同源校验保护本机 API。');
});
