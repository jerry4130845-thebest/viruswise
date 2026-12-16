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

    def ask(self, session, message, deadline, alive):
        # Allow a single modal per session. Other leases can use WTS independently.
        token = secrets.token_hex(24)
        offer = dict(token=token, message=message, deadline=deadline,
                     until=monotonic() + 2.5, shown=False, action=None)
        with self.lock:
            if self.closed or session in self.pending:
                return None
            self.pending[session] = offer
            try:
                while alive() and not self.closed:
                    if offer['action']:
                        return {'release': '用户提前放行', 'wait': '用户选择等待'}.get(offer['action'])
                    left = min(offer['until'], deadline) - monotonic()
                    if left <= 0:
                        break
                    self.lock.wait(min(left, .15))
                return None
            finally:
                self.pending.pop(session, None)

    def control(self, request, session):
        with self.lock:
            item = self.pending.get(session)
            now = monotonic()
            if (not item or item['action'] or now >= min(item['until'], item['deadline'])
                    or not isinstance(request, dict)):
                return None
            if request == {'action': 'poll'}:
                return {k: item[k] for k in ('token', 'message', 'deadline', 'until')}
            if request.keys() != {'action', 'token'} or request['token'] != item['token']:
                return None
            action = request['action']
            if action == 'shown':
                item.update(shown=True, until=now + 2)
            elif action == 'fallback' or (item['shown'] and action in ('release', 'wait')):
                item['action'] = action
                self.lock.notify_all()
            else:
                return None
            return True
