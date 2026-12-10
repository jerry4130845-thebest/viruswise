"""Native, read-only Windows alerts for reported download scan hits."""
import atexit
from collections import OrderedDict
import ctypes
from ctypes import wintypes
from itertools import islice
import logging
import ntpath
from queue import Empty, SimpleQueue
import sys
from threading import Event, Lock, Thread
from unicodedata import category


from ui.nicegui_theme import (
    ALERT_BODY_SIZE, ALERT_BORDER as _BORDER, ALERT_FONT, ALERT_INK as _INK,
    ALERT_MUTED as _MUTED, ALERT_PRIMARY as _PRIMARY, ALERT_SURFACE as _SURFACE,
    ALERT_TINT as _PICKED, ALERT_TITLE_SIZE,
)
_TITLE = 'VirusWise · 下载威胁告警'
_RECENT = 3


def _display_name(name: str) -> str:
    basename = ntpath.basename(name)
    # Keep text on one line and prevent bidi format characters from hiding extensions.
    safe = ''.join(ch for ch in basename if category(ch) not in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'})
    return safe.strip() or '未知文件'


def _bounds(work: tuple[int, int, int, int], dpi: int) -> tuple[int, int, int, int]:
    left, top, right, bottom = work
    margin = min(round(16 * dpi / 96), (right - left) // 8, (bottom - top) // 8)
    width, height = (right - left) // 3, (bottom - top) // 3
    return right - margin - width, bottom - margin - height, width, height


class DownloadAlert:
    """One alert per desktop session; neither public method waits on a GUI loop."""

    def __init__(self, *, website=False, test=False):
        self._test = test
        self._website = website
        self._pending: SimpleQueue[tuple[str, int]] = SimpleQueue()
        self._stopped = Event()
        self._lock = Lock()
        self._worker: Thread | None = None

    def show(self, name: str, count: int = 1) -> None:
        """Enqueue new hits for a filename; repeat names share one display row."""
        if sys.platform != 'win32' or not isinstance(name, str) or not isinstance(count, int) or count < 1:
            return
        with self._lock:
            if self._stopped.is_set():
                return
            if self._worker is None:
                worker = Thread(target=self._run, name='VirusWiseDownloadAlert', daemon=True)
                worker.start()
                self._worker = worker
                atexit.register(self._finish_at_exit)
            self._pending.put((_display_name(name), count))

    def close(self) -> None:
        """Stop accepting hits and request teardown on the Tk thread."""
        with self._lock:
            self._stopped.set()
            self._pending = SimpleQueue()

    def _finish_at_exit(self) -> None:
        self.close()
        if self._worker is not None:
            self._worker.join(timeout=2)

    def _run(self) -> None:
        try:
            if not self._stopped.is_set():
                _run_window(self._pending, self._stopped, self._website, self._test)
        except Exception:
            # An unavailable desktop or Tk runtime must not take down the host.
            logging.getLogger(__name__).exception('Download alert window unavailable')
        finally:
            self.close()
            atexit.unregister(self._finish_at_exit)


class _WindowsDesktop:
    def __init__(self):
        self.user32 = ctypes.WinDLL('user32', use_last_error=True)
        self.set_dpi = getattr(self.user32, 'SetThreadDpiAwarenessContext', None)
        if self.set_dpi:
            self.set_dpi.argtypes = [ctypes.c_void_p]
            self.set_dpi.restype = ctypes.c_void_p
        self.get_dpi = getattr(self.user32, 'GetDpiForWindow', None)
        if self.get_dpi:
            self.get_dpi.argtypes = [wintypes.HWND]
            self.get_dpi.restype = wintypes.UINT
        self.user32.SystemParametersInfoW.argtypes = [
            wintypes.UINT, wintypes.UINT, ctypes.c_void_p, wintypes.UINT,
        ]
        self.user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        self.user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.LONG]

    def work_area(self) -> tuple[int, int, int, int]:
        # Primary screen's usable rectangle, excluding the taskbar at any edge.
        rect = wintypes.RECT()
        if not self.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        return rect.left, rect.top, rect.right, rect.bottom

    def style(self, hwnd: int) -> None:
        # GWL_EXSTYLE: no activation on click, tool window (no taskbar/Alt-Tab item).
        style = self.user32.GetWindowLongW(hwnd, -20)
        self.user32.SetWindowLongW(hwnd, -20, (style & ~0x40000) | 0x08000080)


def _run_window(pending, stopped, website=False, test=False):
    import tkinter as tk
    from tkinter import font

    native = _WindowsDesktop()
    # Change this worker's DPI context only; NiceGUI/WebView owns its own policy.
    previous = native.set_dpi(-4) if native.set_dpi else None  # Per-monitor v2
    if not previous and native.set_dpi:
        previous = native.set_dpi(-3)  # Per-monitor v1 (older Windows 10)
    try:
        root = tk.Tk()
        try:
            view = _AlertWindow(root, tk, font, native, pending, stopped, website, test)
            root.after(0, view.poll)
            root.mainloop()
        finally:
            root.destroy()
    finally:
        if previous:
            native.set_dpi(previous)


class _AlertWindow:
    def __init__(self, root, tk, font, native, pending, stopped, website=False, test=False):
        self.test = test
        self.website = website
        self.root, self.native = root, native
        self.pending, self.stopped = pending, stopped
        self.by_name: OrderedDict[str, tuple[str, int]] = OrderedDict()
        self.total = 0
        self.visible = False
        self.metrics = None
        root.withdraw()
        root.title('VirusWise · 测试告警' if test else ('VirusWise · 网页威胁告警' if website else _TITLE))
        root.overrideredirect(True)  # Tk maps this without requesting the foreground.
        root.attributes('-topmost', True)
        root.configure(bg=_SURFACE, highlightbackground=_BORDER, highlightthickness=1)
        root.protocol('WM_DELETE_WINDOW', self.dismiss)

        self.heading = tk.Label(root, text='测试：模拟网页威胁' if test else ('发现危险网站' if website else '下载扫描发现威胁'), bg=_SURFACE, fg=_INK, anchor='w')
        self.icon = tk.Canvas(root, bg=_SURFACE, highlightthickness=0)
        self.summary = tk.Label(root, bg=_SURFACE, fg=_MUTED, anchor='w')
        self.rows = [tk.Label(root, bg=_PICKED, fg=_INK, anchor='w') for _ in range(_RECENT)]
        self.button = tk.Button(root, text='关闭', command=self.dismiss, bg=_PRIMARY, fg='white',
                                activebackground=_PICKED, activeforeground=_INK, relief='flat', bd=0,
                                highlightthickness=0, cursor='hand2', takefocus=False)
        self.body_font = font.Font(root=root, family=ALERT_FONT)
        self.heading_font = font.Font(root=root, family=ALERT_FONT, weight='bold')
        self.heading.configure(font=self.heading_font)
        for widget in (self.summary, self.button, *self.rows):
            widget.configure(font=self.body_font)
        root.update_idletasks()  # Realize the hidden native wrapper before setting its style.
        self.hwnd = int(root.wm_frame(), 16)
        native.style(self.hwnd)

    def dismiss(self):
        self.root.withdraw()
        self.visible = False
        self.by_name.clear()
        self.total = 0

    def poll(self):
        if self.stopped.is_set():
            self.root.quit()
            return
        changed = False
        try:
            for _ in range(256):
                try:
                    name, count = self.pending.get_nowait()
                except Empty:
                    break
                key = name.casefold()
                _, previous = self.by_name.pop(key, (name, 0))
                self.by_name[key] = (name, previous + count)
                self.total += count
                changed = True
            if self.total and not self.stopped.is_set():
                resized = self.layout()
                if changed or resized:
                    self.render()
                if not self.visible:
                    self.native.style(self.hwnd)
                    self.root.deiconify()
                    self.visible = True
        except Exception:
            self.root.quit()
            raise
        self.root.after(80, self.poll)

    def layout(self):
        work = self.native.work_area()
        get_dpi = self.native.get_dpi
        dpi = (get_dpi(self.hwnd) if get_dpi else 0) or 96
        metrics = (work, dpi)
        if metrics == self.metrics:
            return False
        self.metrics = metrics
        x, y, width, height = _bounds(work, dpi)
        self.root.geometry(f'{width}x{height}+{x}+{y}')
        # Compress spacing on small/high-scale work areas without letting the Close button clip.
        scale = min(dpi / 96, height / 202, width / 248)

        def px(value):
            return max(1, round(value * scale))

        self.body_font.configure(size=-px(ALERT_BODY_SIZE))
        self.heading_font.configure(size=-px(ALERT_TITLE_SIZE))
        pad = px(18)
        icon_size = px(32)
        row_height = px(24)
        self.icon.place(x=pad, y=pad, width=icon_size, height=icon_size)
        self.icon.delete('all')
        self.icon.create_oval(0, 0, icon_size - 1, icon_size - 1, fill=_PICKED, outline='')
        # Material Icons file_download, same glyph as the Download Scan navigation.
        shape = (19, 9, 15, 9, 15, 3, 9, 3, 9, 9, 5, 9, 12, 16)
        self.icon.create_polygon(*(px(n + 4) for n in shape), fill=_PRIMARY, outline='')
        self.icon.create_rectangle(px(9), px(22), px(23), px(24), fill=_PRIMARY, outline='')
        self.heading.place(x=pad + icon_size + px(10), y=pad, height=icon_size)
        self.summary.place(x=pad, y=px(56), height=px(23))
        self.row_width = width - (2 * pad + 2)
        row_pad = px(8)
        self.text_width = self.row_width - 2 * row_pad - 4
        self.row_y = px(82)
        self.row_step = row_height + px(2)
        self.row_height = row_height
        self.row_x = pad
        for row in self.rows:
            row.configure(padx=row_pad)
        self.button.place(relx=1, rely=1, anchor='se', x=-pad, y=-px(12), width=px(76), height=px(30))
        return True

    def render(self):
        self.summary.configure(text=('测试提醒 · 未拦截 · 未判定网站风险' if self.test else
                                     f'共 {self.total} 次命中 · 最近命中的' + ('网站' if self.website else '文件')))
        recent = list(islice(reversed(self.by_name), _RECENT))
        for i, row in enumerate(self.rows):
            if i >= len(recent):
                row.place_forget()
                continue
            name, count = self.by_name[recent[i]]
            suffix = f'  ×{count}'
            if self.body_font.measure(name + suffix) > self.text_width:
                lo, hi = 0, len(name)
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if self.body_font.measure(name[:mid] + '…' + suffix) <= self.text_width:
                        lo = mid
                    else:
                        hi = mid - 1
                name = name[:lo] + '…'
            row.configure(text=name + suffix)
            row.place(x=self.row_x, y=self.row_y + i * self.row_step,
                      width=self.row_width, height=self.row_height)
