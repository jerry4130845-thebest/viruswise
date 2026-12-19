"""Desktop and service notification policy. Enforcement prompts never enter the queue."""
from enum import IntEnum
import queue
import threading
import time


class Level(IntEnum):
    INFO = 1
    WARNING = 2
    DANGER = 3


def route(level, toast, fallback):
    if level in (Level.INFO, Level.WARNING):
        try:
            if toast(level == Level.WARNING):
                return "Toast"
        except Exception:
            pass
    return fallback()


def service_notice(identity, title, body, level, fallback):
    def send(warning):
        from .windows_toast import send_session
        return send_session(identity, title, body, warning)
    return route(level, send, fallback)


class WindowsNotifier:
    def __init__(self):
        self.pending = queue.Queue(maxsize=50)
        self.lock = threading.Lock()
        self.worker = None
        self.recent = {}

    def send(self, title, message, duration=5, *, level=Level.INFO, page="home"):
        # Danger is reserved for non-lossy handling on the existing decision path.
        if level not in (Level.INFO, Level.WARNING):
            raise ValueError("Use the existing interactive decision path")
        item = (str(title)[:80], str(message)[:480], level, page)
        with self.lock:
            now = time.monotonic()
            self.recent = {k: t for k, t in self.recent.items() if now - t < 3}
            if item in self.recent:
                return
            if not self.worker or not self.worker.is_alive():
                self.worker = threading.Thread(target=self._run, daemon=True, name="desktop-notice")
                self.worker.start()
            try:
                self.pending.put_nowait(item)
                self.recent[item] = now
            except queue.Full:
                self._log("桌面通知繁忙，请查看应用内记录。")

    @staticmethod
    def _log(message):
        from utils.logging import main_log
        main_log(message)

    def _run(self):
        while True:
            item = self.pending.get()
            try:
                self._deliver(*item)
            except Exception:
                self._log("通知发送失败，请查看应用内记录。")

    def _deliver(self, title, body, level, page):
        def toast(warning):
            from .windows_toast import show
            return show(title, body, warning, page)
        def fallback():
            from .software_changes import _message_box
            import win32api, win32ts
            session = win32ts.ProcessIdToSessionId(win32api.GetCurrentProcessId())
            if session:
                return _message_box(session, title, body, level == Level.WARNING)
            return "未找到交互会话"
        self._log(f"{title} · {route(level, toast, fallback)}")


notifier = WindowsNotifier()


def scan_result(engine, status, verdict):
    if status == "completed" and verdict == "not_flagged":
        if engine == "VirusTotal":
            notifier.send("VirusTotal 扫描完成", "已返回结果均未达到报警阈值。", page="vt")
        else:
            notifier.send(f"{engine} 扫描完成", "在已扫描范围内未发现威胁。", page="scan")
    elif verdict == "malicious":
        # Preserve the scanner’s interactive results and file disposition controls.
        import ctypes
        def alert():
            threading.Thread(target=ctypes.windll.user32.MessageBoxW,
                             args=(None, f"{engine} 检测到威胁，请查看扫描结果和处置状态。",
                                   "VirusWise · 危险", 0x10), daemon=True, name="scan-threat").start()
        route(Level.DANGER, None, alert)
