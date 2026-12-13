"""Loopback integration owned by the existing ordinary download worker."""
import json
import queue
import threading


class BrowserRelay:
    def __init__(self, display, stop):
        self._display = display
        self._stop = stop
        self._visits = queue.Queue(maxsize=4)
        self._receiver = None
        self._lock = threading.Lock()
        self._thread = None

    @staticmethod
    def _accept(target, value):
        try:
            target.put_nowait(value)
            return True
        except queue.Full:
            return False

    @property
    def generation(self):
        receiver = self._receiver
        return receiver.generation if receiver is not None else None

    def attach(self, downloads):
        with self._lock:
            if self._stop.is_set():
                return False
            if self._receiver is None:
                from .browser_download_ipc import _checked_path
                from .browser_loopback import Receiver

                def download(path, generation):
                    if self._stop.is_set():
                        return False
                    try:
                        return self._accept(downloads, (generation, _checked_path(path)))
                    except ValueError:
                        return False

                def visit(url, generation):
                    return not self._stop.is_set() and self._accept(self._visits, (generation, url))

                receiver = Receiver(download, visit, tagged=True)
                receiver.start()
                self._receiver = receiver
                self._thread = threading.Thread(target=self._check_visits,
                                                name='VirusWise website validation', daemon=True)
                self._thread.start()
            return True

    def manage(self, action):
        with self._lock:
            if self._stop.is_set() or self._receiver is None:
                return 'unavailable'
            if action == 'pair':
                return self._receiver.new_pairing()
            if action == 'revoke':
                self._receiver.revoke()
                while True:
                    try:
                        self._visits.get_nowait()
                    except queue.Empty:
                        break
                return 'revoked'
            return 'unsupported'

    def _check_visits(self):
        from .browser_web_check import check_site
        from utils.config import load_config

        while not self._stop.is_set():
            try:
                generation, url = self._visits.get(timeout=.2)
            except queue.Empty:
                continue
            try:
                if self._stop.is_set():
                    break
                if generation != self.generation:
                    continue
                key = load_config(strict=True).get('safe_browsing_api_key', '')
                domain = check_site(url, key) if key and generation == self.generation and not self._stop.is_set() else None
                if domain and generation == self.generation and not self._stop.is_set():
                    self._display.send_bytes(json.dumps({'kind': 'web_threat', 'domain': domain}).encode('ascii'))
            except Exception:
                continue

    def close(self):
        with self._lock:
            receiver, self._receiver = self._receiver, None
        if receiver is not None:
            receiver.close()
        if self._thread is not None:
            self._thread.join(timeout=.4)
