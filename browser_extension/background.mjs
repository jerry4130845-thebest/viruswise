import { completedDownloadPath, DOWNLOAD_PERMISSION } from './download_scan.mjs';
import { pairWithDesktop, reportableUrl, sendReport, validToken } from './loopback.mjs';

const KEY = 'localReporting';
const OFF = { token: '', visit: false, download: false };
const POPUP = chrome.runtime.getURL('popup.html');
const OPTIONS = chrome.runtime.getURL('options.html');
const MAX_IN_FLIGHT = 4;
const FILTER = { url: [{ schemes: ['http', 'https'] }] };
const streams = {
  visit: { controller: new AbortController(), result: 'waiting', latest: 0 },
  download: { controller: new AbortController(), result: 'waiting', latest: 0 },
};
let settings = OFF;
let connection = 'unpaired';
let operations = Promise.resolve();
let inFlight = 0;
let downloadListener;
let permissionRevision = 0;

function reset(stream) {
  stream.controller.abort();
  stream.controller = new AbortController();
  stream.result = 'waiting';
}

function apply(next) {
  for (const kind of ['visit', 'download']) {
    if (settings.token !== next.token || settings[kind] !== next[kind]) reset(streams[kind]);
  }
  settings = next;
}

function serialize(task) {
  const result = operations.then(task);
  operations = result.catch(() => {});
  return result;
}

const ready = chrome.storage.local.get(KEY).then(async (stored) => {
  const saved = stored[KEY];
  if (!validToken(saved?.token)) return;
  const revision = permissionRevision;
  const downloadsAllowed = saved.download === true && await chrome.permissions.contains(DOWNLOAD_PERMISSION).catch(() => false);
  apply({ token: saved.token, visit: saved.visit === true, download: downloadsAllowed && revision === permissionRevision });
  connection = 'paired';
}).catch(() => {});

chrome.runtime.onInstalled.addListener(() => {
  // Old opt-ins are not consent to the new protocol. Remove obsolete extension-owned data.
  void chrome.storage.local.remove(['webProtection', 'downloadScanEnabled']).catch(() => {});
  void chrome.storage.session.remove(['downloadSubmissionHistory', 'downloadScanHistory']).catch(() => {});
});

function status() {
  return {
    ok: true, connection, paired: Boolean(settings.token), visit: settings.visit, download: settings.download,
    visitResult: streams.visit.result, downloadResult: streams.download.result,
  };
}

async function save(next) {
  await chrome.storage.local.set({ [KEY]: next });
  apply(next);
}

function revoke(token) {
  if (settings.token !== token) return;
  apply(OFF);
  connection = 'revoked';
  // Re-check inside the write chain so a concurrent successful pairing isn't erased.
  void serialize(async () => {
    if (!settings.token && connection === 'revoked') await chrome.storage.local.remove(KEY);
  }).catch(() => {});
}

async function report(kind, getValue) {
  const stream = streams[kind];
  if (inFlight >= MAX_IN_FLIGHT) {
    // No queued event or retry: a saturated receiver just misses this report.
    if (settings[kind]) {
      stream.latest += 1;
      stream.result = 'not_checked';
    }
    return;
  }
  inFlight += 1;
  let signal;
  let latest;
  try {
    await ready;
    if (!settings[kind] || !settings.token) return;
    const token = settings.token;
    signal = stream.controller.signal;
    latest = ++stream.latest;
    const value = await getValue();
    if (signal.aborted) return;
    if (!value) {
      if (latest === stream.latest) stream.result = 'not_checked';
      return;
    }
    const event = kind === 'visit' ? { kind, url: value } : { kind, path: value };
    const result = await sendReport(event, token, signal);
    if (signal.aborted) return;
    if (result === 'revoked') { revoke(token); return; }
    connection = result === 'offline' ? 'offline' : 'reachable';
    if (latest === stream.latest) stream.result = result;
  } catch {
    if (signal && !signal.aborted && latest === stream.latest) stream.result = 'not_checked';
  } finally {
    inFlight -= 1;
  }
}

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0 || !Number.isInteger(details.tabId) || details.tabId < 0
      || (details.documentLifecycle && details.documentLifecycle !== 'active')) return;
  // Manifest forbids incognito access; this extra check covers the tab explicitly.
  void report('visit', async () => {
    const tab = await chrome.tabs.get(details.tabId);
    return tab.incognito ? null : reportableUrl(details.url);
  });
}, FILTER);

function onDownloadChanged(delta) {
  if (Number.isSafeInteger(delta.id) && delta.id >= 0 && delta.state?.current === 'complete') {
    void report('download', () => completedDownloadPath(delta.id));
  }
}

function bindDownloads() {
  const event = chrome.downloads?.onChanged;
  if (event && event !== downloadListener) {
    downloadListener?.removeListener(onDownloadChanged);
    event.addListener(onDownloadChanged);
    downloadListener = event;
  }
}

bindDownloads();
chrome.permissions.onAdded.addListener(bindDownloads);
chrome.permissions.onRemoved.addListener(({ permissions }) => {
  if (!permissions?.includes('downloads')) return;
  permissionRevision += 1;
  if (settings.download) apply({ ...settings, download: false });
  void serialize(async () => {
    await ready;
    if (settings.token) await chrome.storage.local.set({ [KEY]: { ...settings, download: false } });
  }).catch(() => {});
});

async function change(message) {
  await ready;
  switch (message.type) {
    case 'pair': {
      const code = typeof message.code === 'string' ? message.code.trim() : '';
      if (!/^[\x21-\x7e]{1,128}$/.test(code)) return { ok: false, error: 'invalid_code' };
      if (settings.token) return { ok: false, error: 'already_paired' };
      const outcome = await pairWithDesktop(code);
      if (!outcome.ok) return outcome;
      // Pairing never enables any event reporting.
      await save({ ...OFF, token: outcome.token });
      connection = 'reachable';
      return status();
    }
    case 'set_reporting': {
      if (!settings.token) return { ok: false, error: 'unpaired' };
      const download = message.download === true;
      const revision = permissionRevision;
      if (download && (!await chrome.permissions.contains(DOWNLOAD_PERMISSION) || revision !== permissionRevision)) {
        return { ok: false, error: 'permission' };
      }
      // Stop opted-out streams immediately; an unsuccessful write must not resume them in this worker.
      const visit = message.visit === true;
      const token = settings.token;
      apply({ token, visit: settings.visit && visit, download: settings.download && download });
      await chrome.storage.local.set({ [KEY]: { token, visit, download } });
      if (settings.token !== token) return { ok: false, error: 'unpaired' };
      if (download && revision !== permissionRevision) {
        apply({ token, visit, download: false });
        return { ok: false, error: 'permission' };
      }
      apply({ token, visit, download });
      return status();
    }
    case 'disconnect':
      apply(OFF);
      connection = 'unpaired';
      await chrome.storage.local.remove(KEY);
      return status();
    default:
      return { ok: false };
  }
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.incognito || sender.tab?.incognito) return false;
  const fromOptions = sender.url === OPTIONS;
  if (!fromOptions && sender.url !== POPUP) return false;
  if (message?.type === 'status') {
    void ready.then(() => reply(status()));
    return true;
  }
  if (!fromOptions || !['pair', 'set_reporting', 'disconnect'].includes(message?.type)) return false;
  void serialize(() => change(message)).then(reply, () => reply({ ok: false, error: 'storage' }));
  return true;
});
