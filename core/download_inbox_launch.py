"""In-process browser intake, restricted to an ordinary interactive desktop."""
import asyncio
import json
import queue
import threading

from . import browser_loopback
from .browser_relay import BrowserRelay
from .download_inbox_session import run_worker

DISABLED_REASON = '浏览器上报不可用。请使用普通权限启动 VirusWise，并检查是否已打开其他接收窗口。'


class _Channel:
    """Private bounded byte queues. No pipe, external peer or pickle decoder."""

    def __init__(self):
        self.commands = queue.Queue(maxsize=16)
        self.events = queue.Queue(maxsize=256)
        self._next = None

    def poll(self, timeout):
        try:
            self._next = self.commands.get(timeout=timeout)
        except queue.Empty:
            return False
        return True

    def recv_bytes(self, limit):
        data, self._next = self._next, None
        if data is None or len(data) > limit:
            raise EOFError
        return data

    def send_bytes(self, data):
        try:
            self.events.put(json.loads(data), timeout=.5)
        except queue.Full:
            raise EOFError from None


class Session:
    browser_loopback = True

    def __init__(self):
        if browser_loopback._PAIR != '/v2/pair' or not browser_loopback._ordinary_identity():
            raise PermissionError('Secure ordinary receiver required')
        self._channel = _Channel()
        self._stop = threading.Event()
        self._relay = BrowserRelay(self._channel, self._stop)
        self._thread = threading.Thread(target=self._run, daemon=True, name='VirusWise browser inbox')
        self._thread.start()

    def _run(self):
        try:
            run_worker(self._channel, self._stop, loopback=self._relay)
        except Exception:
            # Never surface paths, credentials or worker exceptions in the UI.
            pass
        finally:
            self._stop.set()
            self._relay.close()

    def read_events(self):
        events = []
        for _ in range(128):
            try:
                event = self._channel.events.get_nowait()
            except queue.Empty:
                break
            if event.get('kind') == 'state':
                state = event.get('state')
                event['state'] = {'listening': 'receiving', 'scanner_unavailable': 'scanner_unavailable'}.get(
                    state, 'unavailable')
            events.append(event)
        if self._stop.is_set():
            events.append({'kind': 'state', 'state': 'unavailable'})
        return events

    def confirm(self, task_id):
        if self._stop.is_set() or type(task_id) is not int or not 0 < task_id < 2**53:
            return False
        try:
            self._channel.commands.put_nowait(json.dumps({'kind': 'confirm', 'id': task_id}).encode('ascii'))
        except queue.Full:
            return False
        return True

    async def manage_binding(self, action, browser=''):
        if self._stop.is_set() or browser or action not in ('pair', 'revoke'):
            return 'unavailable'
        return await asyncio.to_thread(self._relay.manage, action)

    def close(self):
        self._stop.set()
        self._thread.join(timeout=3)
        if self._thread.is_alive():
            self._relay.close()


def open_session() -> Session | None:
    try:
        return Session()
    except Exception:
        return None
