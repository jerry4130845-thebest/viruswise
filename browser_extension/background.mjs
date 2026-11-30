import { SafeBrowsing } from './safe_browsing.mjs';

const LABEL = {
  waiting: ['等待打开或跳转到网页', ''],
  disabled: ['自动检查未启用', ''],
  checking: ['正在检查', ''],
  skipped: ['此地址未检查', ''],
  no_match: ['未发现已知威胁', ''],
  unavailable: ['暂未检查：服务不可用或请求受限', '?', '#a36313'],
  threat: ['此网页可能存在风险（Google Safe Browsing）', '!', '#b42318'],
};
const URL_FOR_POPUP = chrome.runtime.getURL('popup.html');
const STORAGE_KEY = 'webProtection';
const jobs = new Map();
let settings = { enabled: false, apiKey: '' };
let session = null;
let writes = Promise.resolve();

const ready = chrome.storage.local.get(STORAGE_KEY).then((result) => {
  const saved = result[STORAGE_KEY];
  if (saved?.enabled === true && validKey(saved.apiKey)) install({ enabled: true, apiKey: saved.apiKey });
  else if (validKey(saved?.apiKey)) install({ enabled: false, apiKey: saved.apiKey });
}).catch(() => {});

function validKey(key) {
  return typeof key === 'string' && /^[A-Za-z0-9_-]{20,100}$/.test(key);
}

function install(next) {
  session?.abort.abort();
  settings = next;
  session = null;
  if (!next.enabled || !next.apiKey) return;
  const abort = new AbortController();
  const scanner = new SafeBrowsing(next.apiKey, {
    fetch: (url, options = {}) => {
      abort.signal.throwIfAborted();
      const signal = options.signal ? AbortSignal.any([abort.signal, options.signal]) : abort.signal;
      return fetch(url, { ...options, signal });
    },
  });
  session = { scanner, abort };
}

function setAction(tabId, state) {
  const [label, text, color] = LABEL[state] ?? LABEL.unavailable;
  const operations = [chrome.action.setTitle({ tabId, title: 'VirusWise · ' + label })];
  if (color) operations.push(chrome.action.setBadgeBackgroundColor({ tabId, color }));
  operations.push(chrome.action.setBadgeText({ tabId, text }));
  return Promise.allSettled(operations);
}

function isMain(details) {
  return details.frameId === 0 && details.tabId >= 0
    && (!details.documentLifecycle || details.documentLifecycle === 'active');
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (!isMain(details)) return;
  jobs.delete(details.tabId);
  void setAction(details.tabId, 'waiting');
});

async function checkNavigation(details, job) {
  const { tabId, url } = details;
  try {
    await ready;
    if (jobs.get(tabId) !== job) return;
    const current = session;
    if (!current) {
      void setAction(tabId, 'disabled');
      return;
    }
    if (typeof url !== 'string' || !/^https?:\/\//i.test(url)) {
      void setAction(tabId, 'skipped');
      return;
    }
    const tab = await chrome.tabs.get(tabId);
    if (jobs.get(tabId) !== job || session !== current) return;
    if (tab.incognito) return;
    void setAction(tabId, 'checking');
    const result = await current.scanner.check(url);
    if (jobs.get(tabId) === job && session === current) void setAction(tabId, result.state);
  } catch {
    if (jobs.get(tabId) === job) void setAction(tabId, 'unavailable');
  } finally {
    if (jobs.get(tabId) === job) jobs.delete(tabId);
  }
}

chrome.webNavigation.onCommitted.addListener((details) => {
  if (!isMain(details)) return;
  const job = {};
  jobs.set(details.tabId, job);
  void checkNavigation(details, job);
});

chrome.tabs.onRemoved.addListener((tabId) => { jobs.delete(tabId); });
if (chrome.tabs.onReplaced) {
  chrome.tabs.onReplaced.addListener((_added, removed) => { jobs.delete(removed); });
}

async function saveSettings(message) {
  await ready;
  let apiKey = settings.apiKey;
  if (message.removeKey === true) apiKey = '';
  else if (message.apiKey !== undefined) {
    if (!validKey(message.apiKey)) return { ok: false, error: 'invalid_key' };
    apiKey = message.apiKey;
  }
  if (message.enabled === true && !apiKey) return { ok: false, error: 'missing_key' };
  const next = { enabled: message.enabled === true, apiKey };
  if (next.enabled !== settings.enabled || next.apiKey !== settings.apiKey) {
    // Persist the user's choice first; if it fails, leave the old state intact.
    await chrome.storage.local.set({ [STORAGE_KEY]: next });
    install(next);
    jobs.clear();
    const tabs = await chrome.tabs.query({}).catch(() => []);
    await Promise.all(tabs.filter((tab) => !tab.incognito && Number.isInteger(tab.id) && !jobs.has(tab.id))
      .map((tab) => setAction(tab.id, next.enabled ? 'waiting' : 'disabled')));
  }
  return { ok: true, enabled: settings.enabled, hasKey: Boolean(settings.apiKey) };
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== URL_FOR_POPUP) return false;
  if (message?.type === 'get_settings') {
    void ready.then(() => reply({ ok: true, enabled: settings.enabled, hasKey: Boolean(settings.apiKey) }));
    return true;
  }
  if (message?.type !== 'set_settings') return false;
  const result = writes.then(() => saveSettings(message));
  writes = result.catch(() => {});
  void result.then(reply, () => reply({ ok: false, error: 'storage' }));
  return true;
});
