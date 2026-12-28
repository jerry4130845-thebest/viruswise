"""Per-session, short-lived offers. No process handles or authority leave the service."""
import secrets
import threading
from time import monotonic


class AlertBridge:
    def __init__(self):
        self.lock = threading.Condition()
        self.pending = {}
        self.closed = False

    def close(self):
        with self.lock:
            self.closed = True
            self.pending.clear()
            self.lock.notify_all()

    def ask(self, session, message, deadline, alive, *, controls=False, extended=False, logon=None,
            diagnostics=None, details=None):
        def fallback(reason):
            if diagnostics is not None:
                diagnostics.append(reason)

        # Allow a single modal per session. Other leases can use WTS independently.
        batch = controls is True and message.rpartition(' · ')[2] in (
            '批量删除', '批量修改', '核心文件删除', '核心文件修改')
        if batch and logon is None:
            return None
        token = secrets.token_hex(24)
        offer = dict(token=token, message=message, deadline=deadline,
                     controls=batch, extended=batch and extended is True, logon=logon, peer=None,
                     until=monotonic() + 2.5, polled=False, shown=False, action=None)
        if batch and details:
            offer['details'] = details
        with self.lock:
            if self.closed or session in self.pending:
                return fallback('通道已关闭' if self.closed else '同会话已有处置窗口')
            self.pending[session] = offer
            try:
                while alive() and not self.closed:
                    if offer['action']:
                        if offer['action'] == 'fallback':
                            return fallback('桌面请求回退（显示后）' if offer['shown'] else '桌面请求回退（未显示）')
                        return {'release': '用户提前放行', 'wait': '用户选择等待',
                                'extend': '继续挂起', 'terminate': '确认结束进程'}.get(offer['action'])
                    left = min(offer['until'], deadline) - monotonic()
                    if left <= 0:
                        if offer['shown']:
                            return fallback('窗口心跳超时')
                        return fallback('首次渲染确认超时' if offer['polled'] else '未收到合格桌面轮询')
                    self.lock.wait(min(left, .15))
                return fallback('通道关闭或处置失效')
            finally:
                self.pending.pop(session, None)

    def control(self, request, session, *, logon=None, peer=None):
        with self.lock:
            item = self.pending.get(session)
            now = monotonic()
            if (not item or item['action'] or now >= min(item['until'], item['deadline'])
                    or not isinstance(request, dict)):
                return None
            if item['controls']:
                # Bind each new offer to one verified desktop instance, not just a WTS number.
                if logon != item['logon'] or peer is None or item['peer'] not in (None, peer):
                    return None
                if item['peer'] is None:
                    if request != {'action': 'poll'}:
                        return None
                    item['peer'] = peer
            if request == {'action': 'poll'}:
                item['polled'] = True
                keys = ('token', 'message', 'deadline', 'until', 'controls', 'extended', 'details')
                return {k: item[k] for k in keys if k in item}
            if request.keys() != {'action', 'token'} or request['token'] != item['token']:
                return None
            action = request['action']
            if action == 'shown':
                item.update(shown=True, until=now + 2)
                return True
            if action != 'fallback':
                if not item['shown']:
                    return None
                if action == 'extend' and item['extended']:
                    return None
                if action not in ('release', 'wait') and not (item['controls'] and action in ('extend', 'terminate')):
                    return None
            item['action'] = action
            self.lock.notify_all()
            return True
