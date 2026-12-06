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
  elevated_host: '本机助手不能以管理员身份运行，请用普通权限打开浏览器',
  file_size_limit: '文件超过 1 GiB 上限',
  clamav_unavailable: '没有找到可用的本机 ClamAV 引擎或病毒库',
  target_changed: '文件已变化，请手动扫描',
  unsupported_platform: '本机助手只支持 Windows x64',
  file_missing: '文件已移走、删除或无法读取',
  file_changed: '文件已变化或本机连接已断开',
  permission: '需要先授权下载扫描',
  busy: '正在处理下载，请稍后再试',
  confirmation_expired: '压缩包确认已过期，请手动扫描',
  confirmation_required: '需重新确认，请手动扫描',
  declined: '已取消压缩包扫描',
  disabled: '功能已关闭',
  interrupted: '扫描中断，请手动扫描',
  timeout: '扫描超时',
};

function downloadReason(code) {
  return Object.hasOwn(downloadReasons, code) ? downloadReasons[code] : '无法完成扫描，请在 VirusWise 中检查';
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
      status.textContent = ({ queued: '等待扫描', scanning: '正在扫描…',
        confirm: '有压缩包，扫描可能较慢', threat: '发现威胁 · 建议先不要打开',
        clean: 'ClamAV 未命中', not_flagged: 'ClamAV 未命中' })[row.status] ?? ('未扫描完成：' + downloadReason(row.reason));
      if (row.cached && row.status === 'not_flagged') status.textContent += '（缓存）';
      if (row.macro === 'present') status.textContent += ' · 检测到 Word 宏，不代表恶意';
      if (row.macro === 'unknown') status.textContent += ' · Word 宏状态未知';
      entry.append(name, status);
      if (row.status === 'confirm') {
        for (const accept of [true, false]) {
          const button = document.createElement('button');
          button.textContent = accept ? '确认扫描' : '跳过';
          button.type = 'button';
          button.addEventListener('click', async () => {
            for (const sibling of entry.querySelectorAll('button')) sibling.disabled = true;
            try {
              const response = await chrome.runtime.sendMessage({ type: 'downloads_archive', id: row.id, accept });
              if (!response?.ok) downloadFeedback.textContent = '确认已失效，请手动扫描。';
            } catch { downloadFeedback.textContent = '操作失败，请稍后再试。'; }
            finally {
              for (const sibling of entry.querySelectorAll('button')) sibling.disabled = false;
              void refreshDownloads();
            }
          });
          entry.append(button);
        }
      }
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
    downloadFeedback.textContent = '无法读取下载扫描状态。';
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
    downloadFeedback.textContent = answer?.status === 'ready' ? '本机助手已连接，扫描环境预检通过。' : downloadReason(answer?.reason);
  } catch { downloadFeedback.textContent = '未能连接本机助手。'; }
  finally { downloadBusy = false; void refreshDownloads(); }
});
void refreshDownloads();
setInterval(refreshDownloads, 1000);
