const $ = (id) => document.getElementById(id);
const API_PREFIX = (typeof window !== 'undefined' && window.__IMG_API_PREFIX) ? window.__IMG_API_PREFIX : '';
const api = (u) => API_PREFIX + u;
const PAGE_SIZE = 24;

const stateText = { idle: '空闲', running: '采集中', done: '已完成', stopped: '已停止', error: '出错' };
const limitText = { maxPages: '页面上限', maxImages: '图片上限', maxDuration: '运行时长上限' };

let globalStatus = null;
let viewingHistory = '';
let detailData = null;
let galleryPage = 1;
let pageImages = [];
let pageInfo = { page: 1, totalPages: 1, total: 0 };
let selected = new Set();
let lastGalleryKey = '';
let lastImagesKey = '';
let lastFailedCount = -1;
let lastGlobalKey = '';
let pollBusy = false;
let pollTick = 0;

function getToken() {
  try { return localStorage.getItem('imgCrawlerToken') || ''; } catch { return ''; }
}

async function apiFetch(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  const token = getToken();
  if (token) headers['X-API-Token'] = token;
  if (opts.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  return fetch(api(url), { ...opts, headers });
}

async function apiJson(url, opts = {}) {
  const res = await apiFetch(url, opts);
  let data = {};
  try { data = await res.json(); } catch {}
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function fmtBytes(n) {
  if (!n) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + ' ' + units[i];
}

function fmtTime(ms) {
  if (ms == null) return '—';
  const s = Math.floor(ms / 1000);
  if (s < 60) return s + ' 秒';
  const m = Math.floor(s / 60);
  return m + ' 分 ' + (s % 60) + ' 秒';
}

function activeTaskId() {
  return viewingHistory || (globalStatus && globalStatus.id) || '';
}

function activeDetail() {
  return viewingHistory ? detailData : globalStatus;
}

function renderStats(data) {
  const d = data || { state: 'idle', stats: {} };
  const badge = $('state-badge');
  badge.textContent = stateText[d.state] || d.state || '空闲';
  badge.className = 'badge ' + (d.state || 'idle');

  const stats = d.stats || {};
  $('stat-pages').textContent = stats.pagesVisited || 0;
  $('stat-queued').textContent = stats.pagesQueued || 0;
  $('stat-found').textContent = stats.imagesFound || 0;
  $('stat-saved').textContent = stats.imagesSaved || 0;
  $('stat-skipped').textContent = stats.imagesSkipped || 0;
  $('stat-failed').textContent = stats.imagesFailed || 0;
  $('stat-bytes').textContent = fmtBytes(stats.bytesSaved || 0);
  $('stat-limit').textContent = d.limitReached ? (limitText[d.limitReached] || d.limitReached) : '—';

  const end = d.finishedAt || (d.state === 'running' ? Date.now() : d.finishedAt);
  $('stat-time').textContent = d.startedAt ? fmtTime((end || Date.now()) - d.startedAt) : '—';
}

function renderHistoryMeta(data) {
  const el = $('history-meta');
  if (!data || !data.id) {
    el.textContent = '';
    return;
  }
  const c = data.config || {};
  let text = `目标：${c.seedUrl || ''}\n深度：${c.depth ?? '—'}　并发：${c.concurrency ?? '—'}\n状态：${stateText[data.state] || data.state}`;
  if (data.limitReached) text += `　限制：${limitText[data.limitReached] || data.limitReached}`;
  if (data.error) text += `\n错误：${data.error}`;
  if (c.hasCookie) text += '\nCookie：仅本次内存使用（不落盘）';
  el.textContent = text;
}

function updateGlobalButtons() {
  const running = Boolean(globalStatus && globalStatus.state === 'running');
  $('start-btn').disabled = running;
  $('stop-btn').disabled = !running;
}

function updateTaskActions() {
  const box = $('task-actions');
  const id = activeTaskId();
  const d = activeDetail();
  if (!id || !d) {
    box.style.display = 'none';
    return;
  }
  box.style.display = 'flex';
  const globalRunning = Boolean(globalStatus && globalStatus.state === 'running');
  const isThisRunning = globalRunning && globalStatus.id === id;

  const resumeBtn = $('resume-btn');
  resumeBtn.style.display = d.canResume ? '' : 'none';
  resumeBtn.disabled = globalRunning;

  const retryBtn = $('retry-btn');
  retryBtn.style.display = (Number(d.failedCount || 0) > 0) ? '' : 'none';
  retryBtn.disabled = globalRunning;

  const deleteBtn = $('delete-task-btn');
  deleteBtn.disabled = isThisRunning;

  $('export-zip-link').href = api(`/api/task/${id}/export.zip`);
  $('log-link').href = api(`/api/task/${id}/log`);
  const failedLink = $('failed-txt-link');
  failedLink.href = api(`/api/task/${id}/failed.txt`);
  failedLink.style.display = (Number(d.failedCount || 0) > 0) ? '' : 'none';
}

function renderGallery() {
  const gallery = $('gallery');
  const taskId = activeTaskId();
  const key = `${taskId}|${galleryPage}|${pageImages.map((im) => im.localFile || '').join('|')}`;
  if (key === lastGalleryKey) {
    updateBatchBar();
    return;
  }
  lastGalleryKey = key;
  gallery.innerHTML = '';
  pageImages.forEach((im) => {
    const card = document.createElement('div');
    card.className = 'card' + (selected.has(im.localFile) ? ' selected' : '');
    const img = document.createElement('img');
    img.src = api(im.url);
    img.loading = 'lazy';
    img.alt = im.sourceUrl || '';
    img.onerror = () => { card.style.background = '#fdecec'; };
    const ov = document.createElement('div');
    ov.className = 'overlay';
    ov.textContent = im.pageUrl || im.sourceUrl || '';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.className = 'card-select';
    cb.checked = selected.has(im.localFile);
    cb.title = '选择这张图片';
    cb.addEventListener('click', (e) => e.stopPropagation());
    cb.addEventListener('change', () => {
      if (cb.checked) selected.add(im.localFile); else selected.delete(im.localFile);
      card.classList.toggle('selected', cb.checked);
      updateBatchBar();
    });
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'card-delete';
    del.textContent = '×';
    del.title = '删除这张图片';
    del.addEventListener('click', (e) => {
      e.stopPropagation();
      deleteImages([im.localFile], true);
    });
    card.appendChild(img);
    card.appendChild(ov);
    card.appendChild(cb);
    card.appendChild(del);
    card.title = im.sourceUrl || '';
    card.addEventListener('click', () => { if (im.sourceUrl) window.open(im.sourceUrl, '_blank'); });
    gallery.appendChild(card);
  });
  updateBatchBar();
}

function updateBatchBar() {
  const btn = $('delete-selected');
  if (btn) {
    btn.disabled = selected.size === 0;
    btn.textContent = `删除选中 (${selected.size})`;
  }
  const all = $('select-all-page');
  if (!all) return;
  const onPage = pageImages.filter((im) => selected.has(im.localFile)).length;
  all.disabled = pageImages.length === 0;
  all.checked = pageImages.length > 0 && onPage === pageImages.length;
  all.indeterminate = onPage > 0 && onPage < pageImages.length;
}

function renderPager() {
  const pager = $('pager');
  pager.innerHTML = '';
  if (!pageInfo.total) return;
  const totalPages = Math.max(1, pageInfo.totalPages || 1);

  const addButton = (label, page, active, disabled) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = label;
    btn.disabled = !!disabled;
    if (active) btn.className = 'active';
    if (!disabled && !active) {
      btn.addEventListener('click', () => gotoPage(page));
    }
    pager.appendChild(btn);
  };

  addButton('上一页', galleryPage - 1, false, galleryPage <= 1);

  let dots = false;
  for (let i = 1; i <= totalPages; i++) {
    const show = totalPages <= 9 || i === 1 || i === totalPages || Math.abs(i - galleryPage) <= 2;
    if (!show) {
      if (!dots) {
        const span = document.createElement('span');
        span.className = 'pager-info';
        span.textContent = '…';
        pager.appendChild(span);
        dots = true;
      }
      continue;
    }
    addButton(String(i), i, i === galleryPage, false);
    dots = false;
  }

  addButton('下一页', galleryPage + 1, false, galleryPage >= totalPages);

  const hint = document.createElement('span');
  hint.className = 'pager-info';
  hint.textContent = `第 ${galleryPage} / ${totalPages} 页，每页 ${PAGE_SIZE} 张，共 ${pageInfo.total} 张`;
  pager.appendChild(hint);
}

async function gotoPage(page) {
  galleryPage = Math.max(1, page);
  selected.clear();
  lastGalleryKey = '';
  await loadImages();
}

async function loadImages() {
  const id = activeTaskId();
  if (!id) {
    pageImages = [];
    pageInfo = { page: 1, totalPages: 1, total: 0 };
    selected.clear();
    $('gallery-count').textContent = '';
    $('empty').style.display = 'block';
    $('empty').textContent = '尚未采集图片。在左侧输入网址后开始。';
    renderGallery();
    renderPager();
    updateBatchBar();
    return;
  }
  try {
    const data = await apiJson(`/api/images?taskId=${encodeURIComponent(id)}&page=${galleryPage}&pageSize=${PAGE_SIZE}`);
    pageImages = data.items || [];
    pageInfo = { page: data.page || 1, totalPages: data.totalPages || 1, total: data.total || 0 };
    galleryPage = pageInfo.page;
    const pageNames = new Set(pageImages.map((im) => im.localFile));
    selected = new Set([...selected].filter((f) => pageNames.has(f)));
    lastGalleryKey = '';
    $('gallery-count').textContent = pageInfo.total ? `共 ${pageInfo.total} 张` : '';
    $('empty').style.display = pageInfo.total ? 'none' : 'block';
    $('empty').textContent = pageInfo.total ? '' : '该任务暂无图片。';
    renderGallery();
    renderPager();
    updateBatchBar();
  } catch (e) {
    console.error(e);
    $('empty').style.display = 'block';
    $('empty').textContent = '加载图片失败：' + e.message;
  }
}

async function loadFailed() {
  const id = activeTaskId();
  const fl = $('failed-list');
  if (!id) {
    $('failed-count').textContent = '0';
    fl.innerHTML = '';
    return;
  }
  try {
    const data = await apiJson(`/api/failed?taskId=${encodeURIComponent(id)}`);
    const failed = data.failed || [];
    $('failed-count').textContent = data.total != null ? data.total : failed.length;
    fl.innerHTML = '';
    failed.slice(0, 200).forEach((f) => {
      const d = document.createElement('div');
      d.className = 'failed-item';
      d.textContent = `[${f.type || 'unknown'}] ${f.url}${f.pageUrl ? ` （来源：${f.pageUrl}）` : ''} — ${f.reason || ''}`;
      fl.appendChild(d);
    });
    if (failed.length > 200) {
      const more = document.createElement('div');
      more.className = 'failed-item';
      more.textContent = `仅展示前 200 条，完整清单请点击左侧「失败清单」下载。`;
      fl.appendChild(more);
    }
  } catch (e) {
    console.error(e);
  }
}

async function syncContent(detail) {
  const id = activeTaskId();
  if (!id) {
    lastImagesKey = '';
    lastFailedCount = -1;
    await loadImages();
    await loadFailed();
    return;
  }
  const key = `${id}|${galleryPage}|${detail ? (detail.imageCount ?? 0) : 0}|${detail && detail.stats ? (detail.stats.imagesSaved ?? 0) : 0}|${detail ? detail.state : ''}`;
  if (key !== lastImagesKey) {
    lastImagesKey = key;
    await loadImages();
  }
  const fc = detail ? Number(detail.failedCount || 0) : 0;
  if (fc !== lastFailedCount) {
    lastFailedCount = fc;
    await loadFailed();
  }
}

async function refreshHistoryOptions() {
  try {
    const { tasks } = await apiJson('/api/tasks');
    const sel = $('history-select');
    sel.innerHTML = '<option value="">当前任务</option>';
    tasks.forEach((t) => {
      const opt = document.createElement('option');
      opt.value = t.id;
      let host = t.id;
      try { host = new URL(t.config && t.config.seedUrl).host; } catch {}
      const state = stateText[t.state] || t.state;
      const saved = t.stats ? (t.stats.imagesSaved ?? 0) : 0;
      opt.textContent = `${host} · ${state} · ${saved} 张`;
      sel.appendChild(opt);
    });
    if (viewingHistory && !tasks.some((t) => t.id === viewingHistory)) viewingHistory = '';
    sel.value = viewingHistory;
  } catch (e) {
    console.error(e);
  }
}

async function loadHistory(id) {
  viewingHistory = id;
  galleryPage = 1;
  selected.clear();
  lastGalleryKey = '';
  lastImagesKey = '';
  lastFailedCount = -1;
  detailData = null;
  if (!id) {
    $('history-meta').textContent = '';
    renderStats(globalStatus);
    renderHistoryMeta(globalStatus);
    updateTaskActions();
    await refreshGlobalStatus();
    await syncContent(globalStatus);
    return;
  }
  try {
    const meta = await apiJson('/api/task/' + encodeURIComponent(id));
    detailData = meta;
    renderStats(meta);
    renderHistoryMeta(meta);
    updateTaskActions();
    await syncContent(meta);
  } catch (e) {
    $('history-meta').textContent = '加载失败：' + e.message;
  }
}

async function refreshGlobalStatus() {
  const prev = globalStatus;
  const data = await apiJson('/api/status');
  globalStatus = data;
  const key = `${data.id || ''}|${data.state || ''}`;
  const changed = key !== lastGlobalKey;
  lastGlobalKey = key;
  updateGlobalButtons();

  if (viewingHistory) {
    updateTaskActions();
    if (changed) refreshHistoryOptions();
    return data;
  }

  if (!prev || prev.id !== data.id) {
    galleryPage = 1;
    selected.clear();
    lastGalleryKey = '';
    lastImagesKey = '';
    lastFailedCount = -1;
  }
  renderStats(data);
  renderHistoryMeta(data);
  updateTaskActions();
  await syncContent(data);
  if (changed) refreshHistoryOptions();
  return data;
}

async function deleteImages(files, single) {
  const taskId = activeTaskId();
  if (!taskId) { alert('当前没有可删除的任务'); return; }
  if (!files.length) return;
  const tip = single ? '确定删除这张图片？' : `确定删除选中的 ${files.length} 张图片？`;
  if (!confirm(tip + '删除后不可恢复。')) return;
  try {
    await apiJson('/api/images/delete', {
      method: 'POST',
      body: JSON.stringify({ taskId, files })
    });
    files.forEach((f) => selected.delete(f));
    lastGalleryKey = '';
    lastImagesKey = '';
    lastFailedCount = -1;
    if (viewingHistory) {
      const meta = await apiJson('/api/task/' + encodeURIComponent(taskId));
      detailData = meta;
      renderStats(meta);
      renderHistoryMeta(meta);
      updateTaskActions();
      await syncContent(meta);
    } else {
      await refreshGlobalStatus();
      lastImagesKey = '';
      await syncContent(globalStatus);
    }
    refreshHistoryOptions();
  } catch (e) {
    alert('删除失败：' + e.message);
  }
}

function collectFormPayload() {
  const num = (id) => Number($(id).value);
  return {
    url: $('url').value.trim(),
    depth: num('depth'),
    concurrency: num('concurrency'),
    delayMs: num('delayMs'),
    sameSitePages: $('sameSitePages').checked,
    sameSiteImages: $('sameSiteImages').checked,
    respectRobots: $('respectRobots').checked,
    maxPages: num('maxPages'),
    maxImages: num('maxImages'),
    maxDurationSec: num('maxDurationSec'),
    maxImageMB: num('maxImageMB'),
    minWidth: num('minWidth'),
    minHeight: num('minHeight'),
    minImageBytes: Math.round(Math.max(0, num('minImageBytesKB')) * 1024),
    allowedFormats: $('allowedFormats').value.trim(),
    allowedImageHosts: $('allowedImageHosts').value.trim(),
    includePaths: $('includePaths').value.trim(),
    excludePaths: $('excludePaths').value.trim(),
    userAgent: $('userAgent').value.trim(),
    referer: $('referer').value.trim(),
    cookie: $('cookie').value
  };
}

$('crawl-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('start-btn');
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    const data = await apiJson('/api/start', {
      method: 'POST',
      body: JSON.stringify(collectFormPayload())
    });
    viewingHistory = '';
    detailData = null;
    galleryPage = 1;
    selected.clear();
    lastGalleryKey = '';
    lastImagesKey = '';
    lastFailedCount = -1;
    lastGlobalKey = '';
    $('history-select').value = '';
    $('history-meta').textContent = '';
    globalStatus = data;
    renderStats(data);
    renderHistoryMeta(data);
    updateGlobalButtons();
    updateTaskActions();
    await syncContent(data);
    refreshHistoryOptions();
  } catch (e) {
    alert('启动失败：' + e.message);
  } finally {
    updateGlobalButtons();
  }
});

$('stop-btn').addEventListener('click', async () => {
  try {
    await apiJson('/api/stop', { method: 'POST' });
    await refreshGlobalStatus();
    refreshHistoryOptions();
  } catch (e) {
    alert('停止失败：' + e.message);
  }
});

$('history-select').addEventListener('change', (e) => loadHistory(e.target.value));

$('select-all-page').addEventListener('change', (e) => {
  pageImages.forEach((im) => {
    if (e.target.checked) selected.add(im.localFile); else selected.delete(im.localFile);
  });
  lastGalleryKey = '';
  renderGallery();
  updateBatchBar();
});

$('delete-selected').addEventListener('click', () => deleteImages([...selected]));

$('resume-btn').addEventListener('click', async () => {
  const id = activeTaskId();
  if (!id) return;
  try {
    const data = await apiJson(`/api/task/${encodeURIComponent(id)}/resume`, { method: 'POST' });
    viewingHistory = '';
    detailData = null;
    galleryPage = 1;
    selected.clear();
    lastGalleryKey = '';
    lastImagesKey = '';
    lastFailedCount = -1;
    lastGlobalKey = '';
    $('history-select').value = '';
    globalStatus = data;
    renderStats(data);
    renderHistoryMeta(data);
    updateGlobalButtons();
    updateTaskActions();
    await syncContent(data);
    refreshHistoryOptions();
  } catch (e) {
    alert('继续采集失败：' + e.message);
  }
});

$('retry-btn').addEventListener('click', async () => {
  const id = activeTaskId();
  if (!id) return;
  if (!confirm('将创建一个新任务，仅重试当前任务中的失败项。继续？')) return;
  try {
    const data = await apiJson(`/api/task/${encodeURIComponent(id)}/retry-failed`, { method: 'POST' });
    viewingHistory = '';
    detailData = null;
    galleryPage = 1;
    selected.clear();
    lastGalleryKey = '';
    lastImagesKey = '';
    lastFailedCount = -1;
    lastGlobalKey = '';
    $('history-select').value = '';
    globalStatus = data;
    renderStats(data);
    renderHistoryMeta(data);
    updateGlobalButtons();
    updateTaskActions();
    await syncContent(data);
    refreshHistoryOptions();
  } catch (e) {
    alert('重试失败：' + e.message);
  }
});

$('delete-task-btn').addEventListener('click', async () => {
  const id = activeTaskId();
  if (!id) return;
  if (!confirm('确定删除该历史任务及其全部图片、日志和进度文件？删除后不可恢复。')) return;
  try {
    await apiJson(`/api/task/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (viewingHistory === id) viewingHistory = '';
    detailData = null;
    galleryPage = 1;
    selected.clear();
    lastGalleryKey = '';
    lastImagesKey = '';
    lastFailedCount = -1;
    lastGlobalKey = '';
    $('history-select').value = viewingHistory;
    await refreshGlobalStatus();
    if (viewingHistory) await loadHistory(viewingHistory);
    else await syncContent(globalStatus);
    refreshHistoryOptions();
  } catch (e) {
    alert('删除任务失败：' + e.message);
  }
});

$('clear-all').addEventListener('click', async () => {
  const btn = $('clear-all');
  if (btn.disabled) return;
  if (!confirm('将删除全部采集任务及其图片文件，删除后不可恢复。确定继续？')) return;
  const typed = prompt('请输入「清空」两个字确认执行：');
  if (typed === null) return;
  if (typed.trim() !== '清空') {
    alert('输入不匹配，已取消');
    return;
  }
  btn.disabled = true;
  btn.textContent = '清空中…';
  try {
    await apiJson('/api/clear-all', {
      method: 'POST',
      body: JSON.stringify({ confirm: 'CLEAR_ALL' })
    });
    viewingHistory = '';
    detailData = null;
    galleryPage = 1;
    selected.clear();
    lastGalleryKey = '';
    lastImagesKey = '';
    lastFailedCount = -1;
    lastGlobalKey = '';
    pageImages = [];
    pageInfo = { page: 1, totalPages: 1, total: 0 };
    $('history-select').value = '';
    $('history-meta').textContent = '';
    await refreshGlobalStatus();
    await refreshHistoryOptions();
    await syncContent(globalStatus);
    alert('已清空全部采集任务及图片');
  } catch (e) {
    alert('清空失败：' + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = '清空全部';
  }
});

async function poll() {
  if (pollBusy) return;
  pollBusy = true;
  try {
    await refreshGlobalStatus();
    if (!viewingHistory) {
      pollTick++;
      if (pollTick % 5 === 0) refreshHistoryOptions();
    }
  } catch (e) {
    console.error(e);
  } finally {
    pollBusy = false;
  }
}

(async function init() {
  try {
    await refreshGlobalStatus();
  } catch (e) {
    console.error(e);
  }
  try {
    await refreshHistoryOptions();
  } catch (e) {
    console.error(e);
  }
  setInterval(poll, 1000);
})();
