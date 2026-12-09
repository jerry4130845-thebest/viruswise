export const DOWNLOAD_PERMISSIONS = { permissions: ['downloads', 'nativeMessaging'] };
const HOST = 'com.viruswise.download_scan';
const SETTING = 'downloadScanEnabled';
const HISTORY = 'downloadSubmissionHistory';
const LEGACY_HISTORY = 'downloadScanHistory';
const LIMIT = 24;
const MAX_ACTIVE = 6;
const FAILURE_REASONS = new Set(['host_disconnected', 'timeout', 'invalid_request', 'invalid_response',
  'desktop_offline', 'desktop_routing_unavailable', 'busy', 'file_missing', 'disabled', 'interrupted', 'submit_failed']);
const PING_REASONS = new Set([...FAILURE_REASONS, 'protected_scratch_unavailable', 'elevated_host',
  'clamav_unavailable', 'unsupported_platform', 'internal_error', 'missing_database', 'invalid_database']);

function exactReply(value, expected) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === Object.keys(expected).length
    && Object.entries(expected).every(([key, item]) => Object.hasOwn(value, key) && value[key] === item);
}
const queue = [];
let enabled = false;
let rows = [];
let dropped = 0;
let listener;
let busy = false;
let port;
let idleTimer;
let request;
let save = Promise.resolve();
let toggle = Promise.resolve();

function persist() {
  const snapshot = { rows: rows.map(row => ({ ...row })), dropped };
  save = save.catch(() => {}).then(() => chrome.storage.session.set({ [HISTORY]: snapshot }));
  return save;
}

function update(row, status, reason) {
  row.status = status;
  row.reason = reason || '';
}

const ready = Promise.all([chrome.storage.local.get(SETTING), chrome.storage.session.get(HISTORY),
  chrome.storage.session.remove(LEGACY_HISTORY)])
  .then(async ([settings, history]) => {
    enabled = settings[SETTING] === true && await chrome.permissions.contains(DOWNLOAD_PERMISSIONS);
    rows = (Array.isArray(history[HISTORY]?.rows) ? history[HISTORY].rows : [])
      .filter(row => Number.isSafeInteger(row?.id) && ['queued', 'submitting', 'accepted', 'unavailable'].includes(row.status))
      .slice(0, LIMIT).map(({ id, name, status, reason }) => ({
        id, name: typeof name === 'string' ? name.slice(0, 255) : '下载 #' + id,
        status, reason: FAILURE_REASONS.has(reason) ? reason : '',
      }));
    dropped = Number.isSafeInteger(history[HISTORY]?.dropped) ? Math.max(0, Math.min(9999, history[HISTORY].dropped)) : 0;
    let changed = false;
    for (const row of rows) {
      if (['queued', 'submitting'].includes(row.status)) {
        update(row, 'unavailable', 'interrupted');
        changed = true;
      }
    }
    if (changed) await persist();
  }).catch(() => { enabled = false; });

function closeHost(reason = 'host_disconnected') {
  clearTimeout(idleTimer);
  const old = port;
  port = undefined;
  request?.finish({ status: 'unavailable', reason });
  if (old) old.disconnect();
}

function parkHost() {
  clearTimeout(idleTimer);
  if (port && !request) idleTimer = setTimeout(() => closeHost(), 5000);
}

function connect() {
  if (port) return port;
  const opened = chrome.runtime.connectNative(HOST);
  port = opened;
  opened.onDisconnect.addListener(() => {
    // A missing or unauthorized host closes the port without a reply.
    void chrome.runtime.lastError;
    if (opened === port) closeHost();
  });
  opened.onMessage.addListener(answer => {
    if (opened !== port) return;
    if (!request) closeHost('invalid_response');
    else request.finish(answer);
  });
  return port;
}

function callHost(payload, ms) {
  clearTimeout(idleTimer);
  return new Promise(resolve => {
    let opened;
    try { opened = connect(); }
    catch { resolve({ status: 'unavailable', reason: 'host_disconnected' }); return; }
    const timer = setTimeout(() => closeHost('timeout'), ms);
    request = {
      finish(answer) {
        clearTimeout(timer);
        request = undefined;
        resolve(answer);
      },
    };
    try { opened.postMessage(payload); }
    catch { closeHost(); }
  });
}

function bindDownloads() {
  const event = chrome.downloads?.onChanged;
  if (!event || listener === event) return;
  listener?.removeListener(onDownloadChanged);
  event.addListener(onDownloadChanged);
  listener = event;
}

function stopWork(reason) {
  for (const job of queue.splice(0)) {
    if (job.row) update(job.row, 'unavailable', reason);
    else job.reply({ status: 'unavailable', reason });
  }
  for (const row of rows) if (row.status === 'submitting') update(row, 'unavailable', reason);
  closeHost(reason);
}

function setEnabled(next) {
  const result = toggle.catch(() => {}).then(async () => {
    await ready;
    if (next && !await chrome.permissions.contains(DOWNLOAD_PERMISSIONS)) return { ok: false };
    await chrome.storage.local.set({ [SETTING]: next });
    enabled = next;
    if (next) bindDownloads();
    else {
      stopWork('disabled');
      await persist();
    }
    return { ok: true };
  });
  toggle = result;
  return result;
}

function onDownloadChanged(delta) {
  if (!Number.isInteger(delta.id) || delta.state?.current !== 'complete') return;
  void enqueue(delta.id).catch(() => {});
}

bindDownloads();
chrome.permissions.onAdded.addListener(bindDownloads);
chrome.permissions.onRemoved.addListener(({ permissions }) => {
  if (permissions?.some(p => DOWNLOAD_PERMISSIONS.permissions.includes(p))) void setEnabled(false).catch(() => {});
});

function activeCount() {
  return rows.filter(row => ['queued', 'submitting'].includes(row.status)).length;
}

async function enqueue(id) {
  await ready;
  if (!enabled || rows.some(row => row.id === id)) return;
  if (activeCount() >= MAX_ACTIVE) {
    dropped = Math.min(9999, dropped + 1);
    await persist();
    return;
  }
  const row = { id, name: '下载 #' + id, status: 'queued', reason: '' };
  rows.unshift(row);
  if (rows.length > LIMIT) {
    const remove = rows.findLastIndex(r => !['queued', 'submitting'].includes(r.status));
    if (remove >= 0) rows.splice(remove, 1);
  }
  queue.push({ row });
  pump();
}

function applyReceipt(row, answer) {
  if (exactReply(answer, { status: 'accepted' })) {
    update(row, 'accepted');
  } else if (FAILURE_REASONS.has(answer?.reason)
      && exactReply(answer, { status: 'unavailable', reason: answer.reason })) {
    update(row, 'unavailable', answer.reason);
  } else {
    update(row, 'unavailable', 'invalid_response');
  }
}

async function submit({ row }) {
  if (!enabled || row.status !== 'queued') return;
  update(row, 'submitting');
  try {
    await persist();
    if (!enabled || row.status !== 'submitting') return;
    const [item] = await chrome.downloads.search({ id: row.id });
    if (!enabled || row.status !== 'submitting') return;
    if (!item || item.incognito || item.state !== 'complete' || item.exists === false || typeof item.filename !== 'string' || !item.filename) {
      update(row, 'unavailable', 'file_missing');
      return;
    }
    row.name = (item.filename.split(/[\\/]/).at(-1) || row.name).slice(0, 255);
    const answer = await callHost({ op: 'submit_download', path: item.filename }, 5000);
    if (enabled && row.status === 'submitting') applyReceipt(row, answer);
  } catch {
    if (row.status === 'submitting') update(row, 'unavailable', 'submit_failed');
  } finally {
    await persist();
  }
}

function pump() {
  if (busy || !queue.length) return;
  busy = true;
  const job = queue.shift();
  const work = job.row ? submit(job) : callHost({ op: 'ping' }, 5000).then(answer => {
    if (exactReply(answer, { status: 'ready', scope: 'preflight' })) job.reply({ status: 'ready' });
    else if (PING_REASONS.has(answer?.reason)
        && exactReply(answer, { status: 'unavailable', reason: answer.reason })) {
      job.reply({ status: 'unavailable', reason: answer.reason });
    } else job.reply({ status: 'unavailable', reason: 'invalid_response' });
  });
  void work.catch(() => {}).finally(() => {
    busy = false;
    parkHost();
    pump();
  });
}

export async function handleDownloadMessage(message) {
  await ready;
  switch (message.type) {
    case 'downloads_status':
      return { ok: true, enabled, rows: rows.map(row => ({ ...row })), dropped };
    case 'downloads_enable':
      return setEnabled(message.enabled === true);
    case 'downloads_ping':
      if (!await chrome.permissions.contains(DOWNLOAD_PERMISSIONS)) return { status: 'unavailable', reason: 'permission' };
      if (busy || queue.length) return { status: 'unavailable', reason: 'busy' };
      return new Promise(reply => { queue.push({ reply }); pump(); });
    default:
      return { ok: false };
  }
}
