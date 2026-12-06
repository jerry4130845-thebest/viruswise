export const DOWNLOAD_PERMISSIONS = { permissions: ['downloads', 'nativeMessaging'] };
const HOST = 'com.viruswise.download_scan';
const SETTING = 'downloadScanEnabled';
const HISTORY = 'downloadScanHistory';
const LIMIT = 24;
const MAX_ACTIVE = 6;
const pending = new Map();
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

const ready = Promise.all([chrome.storage.local.get(SETTING), chrome.storage.session.get(HISTORY)])
  .then(async ([settings, history]) => {
    enabled = settings[SETTING] === true && await chrome.permissions.contains(DOWNLOAD_PERMISSIONS);
    rows = (history[HISTORY]?.rows || []).filter(row => Number.isInteger(row.id)).slice(0, LIMIT);
    dropped = history[HISTORY]?.dropped || 0;
    let changed = false;
    for (const row of rows) {
      if (['queued', 'scanning', 'confirm'].includes(row.status)) {
        update(row, 'unavailable', 'interrupted');
        changed = true;
      }
    }
    if (changed) await persist();
  }).catch(() => { enabled = false; });

function clearPending(reason) {
  for (const { row, timer } of pending.values()) {
    clearTimeout(timer);
    update(row, 'unavailable', reason);
  }
  pending.clear();
}

function closeHost(reason = 'host_disconnected') {
  clearTimeout(idleTimer);
  const old = port;
  port = undefined;
  request?.finish({ status: 'unavailable', reason });
  if (old) old.disconnect();
  if (pending.size) {
    clearPending(reason);
    void persist().catch(() => {});
  }
}

function parkHost() {
  clearTimeout(idleTimer);
  if (port && !request && !pending.size) idleTimer = setTimeout(() => closeHost(), 5000);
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
  for (const row of rows) if (row.status === 'scanning') update(row, 'unavailable', reason);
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
  return rows.filter(row => ['queued', 'scanning', 'confirm'].includes(row.status)).length;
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
    const remove = rows.findLastIndex(r => !['queued', 'scanning', 'confirm'].includes(r.status));
    if (remove >= 0) rows.splice(remove, 1);
  }
  queue.push({ row });
  pump();
}

function applyResult(job, path, answer) {
  const { row } = job;
  const reason = typeof answer?.reason === 'string' && /^[a-z_]{1,60}$/.test(answer.reason) ? answer.reason : '';
  row.macro = ['present', 'not_detected', 'unknown'].includes(answer?.macro) ? answer.macro : null;
  row.cached = answer?.cached === true;
  if (answer?.status === 'confirm' && typeof answer.token === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(answer.token) && port) {
    const timer = setTimeout(() => {
      pending.delete(row.id);
      update(row, 'unavailable', 'confirmation_expired');
      void persist().catch(() => {});
      parkHost();
    }, Math.min(300000, Number.isSafeInteger(answer.expiresInMs) && answer.expiresInMs > 0 ? answer.expiresInMs : 120000));
    pending.set(row.id, { row, path, token: answer.token, timer, port });
    update(row, 'confirm');
  } else if (['clean', 'not_flagged', 'threat'].includes(answer?.status)) {
    update(row, answer.status === 'clean' ? 'not_flagged' : answer.status);
  } else {
    update(row, 'unavailable', reason || 'invalid_response');
  }
}

async function scan(job) {
  const { row, confirmation } = job;
  if (!enabled || row.status !== 'queued') return;
  update(row, 'scanning');
  try {
    await persist();
    if (!enabled || row.status !== 'scanning') return;
    const [item] = await chrome.downloads.search({ id: row.id });
    if (!enabled || row.status !== 'scanning') return;
    if (!item || item.incognito || item.state !== 'complete' || item.exists === false || typeof item.filename !== 'string' || !item.filename) {
      update(row, 'unavailable', 'file_missing');
      return;
    }
    row.name = (item.filename.split(/[\\/]/).at(-1) || row.name).slice(0, 255);
    if (confirmation && (confirmation.port !== port || confirmation.path !== item.filename)) {
      update(row, 'unavailable', 'file_changed');
      return;
    }
    const payload = { op: 'scan', path: item.filename };
    if (confirmation) payload.token = confirmation.token;
    const answer = await callHost(payload, 95000);
    if (enabled && row.status === 'scanning') applyResult(job, item.filename, answer);
  } catch {
    if (row.status === 'scanning') update(row, 'unavailable', 'scan_failed');
  } finally {
    await persist();
  }
}

function pump() {
  if (busy || !queue.length) return;
  busy = true;
  const job = queue.shift();
  if (job.confirmation) clearTimeout(idleTimer);
  const work = job.row ? scan(job) : callHost({ op: 'ping' }, 5000).then(answer => job.reply(answer));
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
    case 'downloads_archive': {
      const confirmation = pending.get(message.id);
      if (!enabled || !confirmation) return { ok: false };
      const { row } = confirmation;
      clearTimeout(confirmation.timer);
      pending.delete(row.id);
      if (message.accept === true) {
        update(row, 'queued');
        queue.push({ row, confirmation });
        pump();
      } else {
        update(row, 'unavailable', 'declined');
        parkHost();
      }
      await persist();
      return { ok: true };
    }
    default:
      return { ok: false };
  }
}
