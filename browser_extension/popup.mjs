const connection = document.getElementById('connection');
const visit = document.getElementById('visit-status');
const download = document.getElementById('download-status');
let refreshing = false;

const connections = {
  unpaired: '未配对', revoked: '配对已失效，请重新配对', paired: '已配对 · 尚未确认连接',
  reachable: '最近一次请求已连接桌面端', offline: '最近一次请求未能连接桌面端',
};
const results = { waiting: '等待新事件', delivered: '最近一次已送达', offline: '未送达 · 未检查', not_checked: '未确认送达 · 未检查' };

function show(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const data = await chrome.runtime.sendMessage({ type: 'status' });
    if (data?.ok !== true) throw new Error('status');
    show(connection, connections[data.connection] ?? '状态未知');
    show(visit, '网页访问：' + (data.visit ? results[data.visitResult] : '关闭'));
    show(download, '已完成下载：' + (data.download ? results[data.downloadResult] : '关闭'));
  } catch {
    show(connection, '无法读取状态，请重新打开面板。');
    show(visit, '');
    show(download, '');
  } finally {
    refreshing = false;
  }
}

document.getElementById('options').addEventListener('click', () => {
  void chrome.runtime.openOptionsPage().catch(() => show(connection, '无法打开上报设置。'));
});
void refresh();
setInterval(refresh, 1500);
