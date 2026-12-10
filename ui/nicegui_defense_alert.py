"""Native, non-modal alerts for directory and verified service events."""
import logging
import re
import sys
from threading import Event, Lock, Thread

from ui.nicegui_download_alert import _bounds, _WindowsDesktop
from ui.nicegui_theme import (
    ALERT_BODY_SIZE, ALERT_BORDER, ALERT_FONT, ALERT_INK, ALERT_MUTED,
    ALERT_PRIMARY, ALERT_SURFACE, ALERT_TITLE_SIZE,
)


class _ServiceNotice:
    def __init__(self, stopped, request):
        self._stop = stopped
        self._request = request
        self._lock = Lock()
        self._current = None
        self._dismissed = None

    def refresh(self):
        reply = self._request()
        match = re.fullmatch(rb'VW1 pending ([0-9a-f]{32})', reply) if isinstance(reply, bytes) else None
        with self._lock:
            self._current = match[1].decode('ascii') if match is not None and not self._stop.is_set() else None

    def run(self):
        while not self._stop.is_set():
            self.refresh()
            self._stop.wait(1)

    def visible(self):
        with self._lock:
            return self._current if self._current != self._dismissed else None

    def dismiss(self, event_id):
        with self._lock:
            if event_id == self._current:
                self._dismissed = event_id


class DefenseAlert:
    """One window worker per Desktop, using the existing download alert style."""

    def __init__(self, runtime):
        self._runtime = runtime
        self._stopped = Event()
        self._lock = Lock()
        self._worker = None

    def start(self):
        with self._lock:
            if sys.platform == 'win32' and self._worker is None and not self._stopped.is_set():
                self._worker = Thread(target=self._run, name='VirusWiseDefenseAlert', daemon=True)
                self._worker.start()

    def close(self):
        self._stopped.set()

    def _run(self):
        try:
            if not self._stopped.is_set():
                from core.defense_pause_protocol import desktop_pause_request

                notice = _ServiceNotice(self._stopped, desktop_pause_request)
                Thread(target=notice.run, name='VirusWise service notice', daemon=True).start()
                _run_window(self._runtime, self._stopped, notice)
        except Exception:
            logging.getLogger(__name__).exception('Defense alert unavailable')
        finally:
            self._stopped.set()


def _run_window(runtime, stopped, notice):
    import tkinter as tk
    from tkinter import font

    native = _WindowsDesktop()
    previous = (native.set_dpi(-4) or native.set_dpi(-3)) if native.set_dpi else None
    try:
        root = tk.Tk()
        try:
            root.withdraw()
            root.title('VirusWise · 主动防御提醒')
            root.overrideredirect(True)
            root.attributes('-topmost', True)
            root.configure(bg=ALERT_SURFACE, highlightbackground=ALERT_BORDER, highlightthickness=1)
            title_font = font.Font(root=root, family=ALERT_FONT, weight='bold')
            body_font = font.Font(root=root, family=ALERT_FONT)
            title = tk.Label(root, bg=ALERT_SURFACE, fg=ALERT_INK, anchor='w', font=title_font)
            body = tk.Label(root, bg=ALERT_SURFACE, fg=ALERT_MUTED, anchor='nw', justify='left', font=body_font)
            button = tk.Button(root, text='关闭此提醒', bg=ALERT_PRIMARY, fg='white',
                               relief='flat', cursor='hand2', takefocus=False, font=body_font)
            root.update_idletasks()
            hwnd = int(root.wm_frame(), 16)
            native.style(hwnd)
            current = pressed = metrics = None

            def capture(_event):
                nonlocal pressed
                pressed = current

            def dismiss():
                nonlocal pressed
                if pressed is not None:
                    kind, event_id = pressed
                    if kind == 'service':
                        notice.dismiss(event_id)
                    else:
                        runtime.acknowledge(event_id)
                pressed = None

            button.bind('<ButtonPress-1>', capture)
            button.configure(command=dismiss)

            def poll():
                nonlocal current, metrics
                if stopped.is_set() or runtime.status() == 'closed':
                    root.quit()
                    return
                try:
                    service_id = notice.visible()
                    event = runtime.next_event() if service_id is None else None
                    key = ('service', service_id) if service_id is not None else (
                        ('directory', event.event_id) if event is not None else None)
                    if key is None:
                        if current is not None:
                            root.withdraw()
                            current = None
                    else:
                        dpi = (native.get_dpi(hwnd) if native.get_dpi else 0) or 96
                        work = native.work_area()
                        if metrics != (work, dpi):
                            metrics = (work, dpi)
                            x, y, width, height = _bounds(work, dpi)
                            root.geometry(f'{width}x{height}+{x}+{y}')
                            scale = min(dpi / 96, height / 170, width / 248)

                            def px(value):
                                return max(1, round(value * scale))

                            title_font.configure(size=-px(ALERT_TITLE_SIZE))
                            body_font.configure(size=-px(ALERT_BODY_SIZE))
                            title.place(x=px(18), y=px(14))
                            body.configure(wraplength=max(1, width - px(36)))
                            body.place(x=px(18), y=px(47), height=height - px(104))
                            button.place(relx=1, rely=1, anchor='se', x=-px(18), y=-px(12),
                                         width=px(102), height=px(30))
                        if key != current:
                            if service_id is not None:
                                title.configure(text='防御服务暂时挂起了 PowerShell')
                                body.configure(text='如需提前恢复，请到「设置 → Windows 防御服务」查看当前挂起。关闭提醒不影响进程。')
                            else:
                                title.configure(text=(f'检测到批量删除活动（{event.count} 次）'
                                                      if event.kind == 'deleted' else '检测到目录内修改活动'))
                                body.configure(text='仅观察 · 未拦截 · 未识别进程\n' + event.name)
                            if current is None:
                                native.style(hwnd)
                                root.deiconify()
                            current = key
                except Exception:
                    logging.getLogger(__name__).exception('Defense observation alert interrupted')
                    root.quit()
                    return
                root.after(150, poll)

            root.after(0, poll)
            root.mainloop()
        finally:
            root.destroy()
            poll = None  # Break the recursive callback's Tcl-owning reference cycle on this thread.
    finally:
        if previous:
            native.set_dpi(previous)
