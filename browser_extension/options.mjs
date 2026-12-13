const byId = (id) => document.getElementById(id);
const code = byId('pair-code');
const visit = byId('visit');
const download = byId('download');
const feedback = byId('feedback');
let snapshot;
let busy = false;

function render() {
  const paired = snapshot?.paired === true;
  code.disabled = byId('pair').disabled = !snapshot || paired || busy;
  byId('choices').disabled = byId('disconnect').disabled = !paired || busy;
  byId('pair-status').textContent = !snapshot ? '无法读取配对状态' : paired ? '此浏览器已配对' :
    snapshot.connection === 'revoked' ? '配对已失效，请重新配对' : '此浏览器尚未配对';
}

function apply(data) {
  snapshot = data;
  visit.checked = data?.visit === true;
  download.checked = data?.download === true;
}

const errors = {
  invalid_code: '请输入桌面端显示的配对码。', already_paired: '请先清除此浏览器的配对。',
  offline: '无法连接本机 VirusWise，请确认桌面端正在运行。', bad_reply: '桌面端配对响应无效。',
  pair_rejected: '配对未成功，请核对配对码或在桌面端生成新码。',
  permission: '未授予所选权限，未保存上报选项。', unpaired: '请先配对。', storage: '无法保存设置。',
};

async function perform(action, success) {
  if (busy) return;
  busy = true;
  feedback.textContent = '';
  render();
  try {
    const result = await action();
    if (result?.ok === true) {
      apply(result);
      feedback.textContent = success;
    } else {
      feedback.textContent = errors[result?.error] ?? '操作未完成。';
      const state = await chrome.runtime.sendMessage({ type: 'status' });
      if (state?.ok === true) apply(state);
    }
  } catch {
    feedback.textContent = '无法与扩展后台通信，请重新打开设置。';
  } finally {
    busy = false;
    render();
  }
}

byId('pairing').addEventListener('submit', (event) => {
  event.preventDefault();
  if (!snapshot || snapshot.paired || busy) return;
  const value = code.value;
  code.value = '';
  void perform(() => chrome.runtime.sendMessage({ type: 'pair', code: value }), '配对成功。请在下方选择要上报的事件。');
});

byId('reporting').addEventListener('submit', (event) => {
  event.preventDefault();
  if (!snapshot?.paired || busy) return;
  const selection = { type: 'set_reporting', visit: visit.checked, download: download.checked };
  void perform(async () => {
    // Call synchronously from this submit gesture before any await.
    const permissions = [];
    if (selection.visit) permissions.push('webNavigation');
    if (selection.download) permissions.push('downloads');
    if (permissions.length && !await chrome.permissions.request({ permissions })) {
      return { ok: false, error: 'permission' };
    }
    return chrome.runtime.sendMessage(selection);
  }, '已保存。设置仅应用于之后发生的事件。');
});

byId('disconnect').addEventListener('click', () => {
  if (!snapshot?.paired || busy) return;
  void perform(() => chrome.runtime.sendMessage({ type: 'disconnect' }), '已清除此浏览器的配对，上报已关闭。');
});

try {
  const data = await chrome.runtime.sendMessage({ type: 'status' });
  apply(data?.ok === true ? data : undefined);
} catch {
  apply(undefined);
}
render();
