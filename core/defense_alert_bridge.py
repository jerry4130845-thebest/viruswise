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

    def ask(self, session, message, deadline, alive, *, controls=False, extended=False, logon=None):
        # Allow a single modal per session. Other leases can use WTS independently.
        batch = controls is True and message.rpartition(' · ')[2] in ('批量删除', '批量修改')
        if batch and logon is None:
            return None
        token = secrets.token_hex(24)
        offer = dict(token=token, message=message, deadline=deadline,
                     controls=batch, extended=batch and extended is True, logon=logon, peer=None,
                     until=monotonic() + 2.5, shown=False, action=None)
        with self.lock:
            if self.closed or session in self.pending:
                return None
            self.pending[session] = offer
            try:
                while alive() and not self.closed:
                    if offer['action']:
                        return {'release': '用户提前放行', 'wait': '用户选择等待',
                                'extend': '继续挂起', 'terminate': '确认结束进程'}.get(offer['action'])
                    left = min(offer['until'], deadline) - monotonic()
                    if left <= 0:
                        break
                    self.lock.wait(min(left, .15))
                return None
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
                return {k: item[k] for k in ('token', 'message', 'deadline', 'until', 'controls', 'extended')}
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
