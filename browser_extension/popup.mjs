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
