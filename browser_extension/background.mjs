import { SafeBrowsing } from './safe_browsing.mjs';
import { handleDownloadMessage } from './download_scan.mjs';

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
let connectionTest = null;

const GOOGLE_ERROR_LABELS = {
  API_KEY_INVALID: 'Google 拒绝了这个 API Key',
  API_KEY_SERVICE_BLOCKED: 'API Key 的 API 限制不允许 Safe Browsing',
  API_KEY_HTTP_REFERRER_BLOCKED: 'API Key 的网站来源限制拒绝了请求',
  API_KEY_IP_ADDRESS_BLOCKED: 'API Key 的 IP 限制拒绝了请求',
  SERVICE_DISABLED: 'API Key 所属项目未启用 Safe Browsing API',
  CONSUMER_INVALID: 'Google 无法识别 API Key 所属项目',
  QUOTA_EXCEEDED: 'Google 报告配额超限',
};

function explainFailure(result) {
  const reason = result.reason;
  if (reason === 'backoff') {
    return result.previousReason
      ? '暂缓重试；上次：' + explainFailure({ ...result, reason: result.previousReason })
      : '暂缓重试';
  }
  const status = Number.isInteger(result.httpStatus) && result.httpStatus >= 100 && result.httpStatus <= 599
    ? 'HTTP ' + result.httpStatus : '';
  const google = Object.hasOwn(GOOGLE_ERROR_LABELS, result.googleReason)
    ? GOOGLE_ERROR_LABELS[result.googleReason] + ' · ' + result.googleReason : '';
  const labels = {
    missing_api_key: '未保存 API Key', invalid_api_key: 'API Key 格式无效',
    unsupported_runtime: '当前浏览器不支持查询', network_error: '无法连接 Google Safe Browsing',
    timeout: 'Google Safe Browsing 请求超时', quota: 'Google 限流或配额不足',
    rate_limited: '扩展暂缓并发查询', invalid_response: 'Google 响应格式异常',
    service_error: 'Google 服务暂时异常', client_error: '扩展查询失败',
  };
  const hint = google || (reason === 'api_error'
    ? ([401, 403].includes(result.httpStatus) ? 'Google 拒绝访问' : 'Google 拒绝请求')
    : (Object.hasOwn(labels, reason) ? labels[reason] : '查询失败'));
  return [status, hint].filter(Boolean).join(' · ');
}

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
  connectionTest?.abort.abort();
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

function setAction(tabId, state, result) {
  const [defaultLabel, text, color] = LABEL[state] ?? LABEL.unavailable;
  const label = state === 'unavailable' && result ? '暂未检查：' + explainFailure(result) : defaultLabel;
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
    if (jobs.get(tabId) === job && session === current) void setAction(tabId, result.state, result);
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

async function testConnection() {
  await ready;
  if (!settings.apiKey) return { ok: false, message: '请先保存 API Key，再测试连接。' };
  if (connectionTest && !connectionTest.abort.signal.aborted) return connectionTest.result;
  const abort = new AbortController();
  const scanner = new SafeBrowsing(settings.apiKey, {
    fetch: (url, options) => {
      const signal = AbortSignal.any([abort.signal, options.signal]);
      return fetch(url, { ...options, signal });
    },
  });
  const result = scanner.testConnection().then((outcome) => {
    if (abort.signal.aborted) return { ok: false, message: '设置已更改，请重新测试。' };
    return outcome.ok ? { ok: true, message: '连接成功 · HTTP 200' }
      : { ok: false, message: explainFailure(outcome) };
  }).finally(() => {
    if (connectionTest?.abort === abort) connectionTest = null;
  });
  connectionTest = { abort, result };
  return result;
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== URL_FOR_POPUP) return false;
  if (typeof message?.type === 'string' && message.type.startsWith('downloads_')) {
    void handleDownloadMessage(message).then(reply, () => reply({ ok: false }));
    return true;
  }
  if (message?.type === 'get_settings') {
    void ready.then(() => reply({ ok: true, enabled: settings.enabled, hasKey: Boolean(settings.apiKey) }));
    return true;
  }
  if (message?.type === 'test_connection') {
    void testConnection().then(reply, () => reply({ ok: false, message: '未能完成连接测试。' }));
    return true;
  }
  if (message?.type !== 'set_settings') return false;
  const result = writes.then(() => saveSettings(message));
  writes = result.catch(() => {});
  void result.then(reply, () => reply({ ok: false, error: 'storage' }));
  return true;
});
