const tabStatus = document.getElementById('tab-status');
const form = document.getElementById('settings');
const enabled = document.getElementById('enabled');
const key = document.getElementById('api-key');
const note = document.getElementById('key-note');
const removeKey = document.getElementById('remove-key');
const save = document.getElementById('save');
const test = document.getElementById('test-connection');
const feedback = document.getElementById('feedback');
let hasKey = false;
let active = false;
let ready = false;
let busy = false;
let readingStatus = false;

function updateControls() {
  enabled.disabled = key.disabled = save.disabled = !ready || busy;
  removeKey.disabled = test.disabled = !ready || busy || !hasKey;
  note.textContent = hasKey ? '已保存密钥；留空则保留。' : '需填入自己的 Google Safe Browsing API Key。';
}

async function refreshStatus() {
  if (readingStatus || !ready) return;
  if (!active) {
    tabStatus.textContent = '自动检查未启用';
    tabStatus.parentElement.dataset.level = 'normal';
    return;
  }
  readingStatus = true;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!Number.isInteger(tab?.id)) return;
    const title = await chrome.action.getTitle({ tabId: tab.id });
    if (!active) return;
    const text = title.replace(/^VirusWise · /, '');
    tabStatus.textContent = text;
    tabStatus.parentElement.dataset.level = text.startsWith('此网页可能存在风险') ? 'threat' : 'normal';
  } catch {
    tabStatus.textContent = '暂时无法读取标签页状态';
    tabStatus.parentElement.dataset.level = 'normal';
  } finally {
    readingStatus = false;
  }
}

async function initialLoad() {
  try {
    const data = await chrome.runtime.sendMessage({ type: 'get_settings' });
    if (data?.ok !== true) throw new Error('load');
    active = enabled.checked = data.enabled;
    hasKey = data.hasKey;
    ready = true;
  } catch {
    feedback.textContent = '无法读取扩展设置，请重新打开。';
  }
  updateControls();
  void refreshStatus();
}

async function persist(clear) {
  if (!ready || busy) return;
  const value = key.value.trim();
  const payload = { type: 'set_settings', enabled: !clear && enabled.checked };
  if (clear) payload.removeKey = true;
  else if (value) payload.apiKey = value;
  busy = true;
  feedback.textContent = '';
  updateControls();
  try {
    const result = await chrome.runtime.sendMessage(payload);
    if (result?.ok !== true) {
      feedback.textContent = ({ invalid_key: '密钥格式不对，请重新粘贴。', missing_key: '启用前请先输入密钥。' })[result?.error]
        ?? '未能保存设置。';
      return;
    }
    key.value = '';
    active = enabled.checked = result.enabled;
    hasKey = result.hasKey;
    feedback.textContent = result.enabled ? '已开启，下次打开网页或跳转时自动检查。' : '自动检查已关闭。';
    void refreshStatus();
  } catch {
    feedback.textContent = '未能保存设置。';
  } finally {
    busy = false;
    updateControls();
  }
}

async function runConnectionTest() {
  if (!ready || busy || !hasKey) return;
  if (key.value.trim()) {
    feedback.textContent = '请先保存新 Key，再测试连接。';
    return;
  }
  busy = true;
  feedback.textContent = '正在连接 Google Safe Browsing…';
  updateControls();
  try {
    const result = await chrome.runtime.sendMessage({ type: 'test_connection' });
    feedback.textContent = result?.message || '未能完成连接测试。';
  } catch {
    feedback.textContent = '未能完成连接测试。';
  } finally {
    busy = false;
    updateControls();
  }
}

test.addEventListener('click', () => { void runConnectionTest(); });
form.addEventListener('submit', (event) => { event.preventDefault(); void persist(false); });
removeKey.addEventListener('click', () => { void persist(true); });
void initialLoad();
setInterval(refreshStatus, 1000);

const downloadToggle = document.getElementById('download-enabled');
const downloadTest = document.getElementById('download-test');
const downloadFeedback = document.getElementById('download-feedback');
const downloadResults = document.getElementById('download-results');
const downloadPermissions = { permissions: ['downloads', 'nativeMessaging'] };
let downloadBusy = false;
let downloadRead = false;
let renderedDownloads = '';

const downloadReasons = {
  host_disconnected: '本机助手未连接或未注册',
  protected_scratch_unavailable: '本机助手未能准备扫描工作目录',
  elevated_host: '请用普通权限打开浏览器',
  clamav_unavailable: '没有找到可用的本机 ClamAV 引擎或病毒库',
  unsupported_platform: '本机助手只支持 Windows x64',
  file_missing: '下载文件已移走、删除或不可用',
  permission: '需要先授权下载扫描',
  busy: '本机队列繁忙，请稍后再试',
  desktop_offline: 'VirusWise 桌面端未连接',
  desktop_routing_unavailable: '本机助手暂不支持提交任务',
  invalid_request: '本机助手不支持此提交请求，请检查版本',
  invalid_response: '本机助手响应不兼容，请检查版本',
  disabled: '功能已关闭',
  interrupted: '提交中断，请到 VirusWise 查看或手动扫描',
  timeout: '未收到及时确认，请到 VirusWise 核对',
};

function downloadReason(code) {
  return Object.hasOwn(downloadReasons, code) ? downloadReasons[code] : '未能确认提交，请在 VirusWise 中检查';
}

async function refreshDownloads() {
  if (downloadRead || downloadBusy) return;
  downloadRead = true;
  try {
    const data = await chrome.runtime.sendMessage({ type: 'downloads_status' });
    if (!data?.ok) throw new Error('download settings');
    if (downloadBusy) return;
    downloadToggle.checked = data.enabled;
    downloadToggle.disabled = false;
    downloadTest.disabled = !data.enabled;
    const snapshot = JSON.stringify([data.rows, data.dropped]);
    if (snapshot === renderedDownloads) return;
    renderedDownloads = snapshot;
    const nodes = [];
    for (const row of data.rows) {
      const entry = document.createElement('div');
      entry.className = 'download-row';
      entry.dataset.level = row.status;
      const name = document.createElement('strong');
      name.textContent = row.name;
      const status = document.createElement('p');
      status.textContent = ({ queued: '等待提交', submitting: '正在提交…',
        accepted: '已提交 · 请在 VirusWise 查看结果' })[row.status] ?? ('提交未确认：' + downloadReason(row.reason));
      entry.append(name, status);
      nodes.push(entry);
    }
    if (data.dropped) {
      const skipped = document.createElement('p');
      skipped.textContent = '队列已满，未排入的下载：' + data.dropped;
      nodes.unshift(skipped);
    }
    downloadResults.replaceChildren(...nodes);
  } catch {
    downloadToggle.disabled = downloadTest.disabled = true;
    downloadFeedback.textContent = '无法读取下载提交状态。';
  } finally {
    downloadRead = false;
  }
}

downloadToggle.addEventListener('change', async () => {
  if (downloadBusy) return;
  downloadBusy = true;
  const next = downloadToggle.checked;
  downloadToggle.disabled = downloadTest.disabled = true;
  try {
    // This must happen directly from the user gesture.
    if (next && !await chrome.permissions.request(downloadPermissions)) {
      downloadFeedback.textContent = '未授权，下载扫描未开启。';
      return;
    }
    const response = await chrome.runtime.sendMessage({ type: 'downloads_enable', enabled: next });
    if (!response?.ok) throw new Error('download settings');
    downloadFeedback.textContent = next ? '已开启。首次使用请测试本机连接。' : '下载扫描已关闭。';
  } catch { downloadFeedback.textContent = '无法更改下载扫描设置。'; }
  finally { downloadBusy = false; void refreshDownloads(); }
});

downloadTest.addEventListener('click', async () => {
  if (downloadBusy) return;
  downloadBusy = true;
  downloadToggle.disabled = downloadTest.disabled = true;
  downloadFeedback.textContent = '正在连接本机助手…';
  try {
    const answer = await chrome.runtime.sendMessage({ type: 'downloads_ping' });
    downloadFeedback.textContent = answer?.status === 'ready' ? '本机助手预检通过；不代表下载任务已提交。' : downloadReason(answer?.reason);
  } catch { downloadFeedback.textContent = '未能连接本机助手。'; }
  finally { downloadBusy = false; void refreshDownloads(); }
});
void refreshDownloads();
setInterval(refreshDownloads, 1000);
