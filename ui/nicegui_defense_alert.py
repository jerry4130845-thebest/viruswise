"""Native, non-modal alerts for verified service pause events."""
import logging
import re
import sys
from threading import Event, Lock, Thread

from ui.nicegui_download_alert import _bounds, _WindowsDesktop
from ui.nicegui_theme import (
    ALERT_BODY_SIZE, ALERT_BORDER, ALERT_FONT, ALERT_INK, ALERT_MUTED,
    ALERT_PRIMARY, ALERT_SURFACE, ALERT_TITLE_SIZE,
)


# The service pipe has one instance. Serialize desktop requests so a history
# refresh or notice poll does not compete with a user-initiated lease action.
_SERVICE_QUERY_LOCK = Lock()


def service_query(request, *args):
    with _SERVICE_QUERY_LOCK:
        return request(*args)


class _ServiceNotice:
    def __init__(self, stopped, request):
        self._stop = stopped
        self._request = request
        self._lock = Lock()
        self._current = None
        self._dismissed = None

    def refresh(self):
        reply = service_query(self._request)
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

    def __init__(self):
        from core.desktop_behavior import DesktopBehavior
        self._stopped = Event()
        self.behavior = DesktopBehavior(self._stopped)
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
                _run_window(self._stopped, notice, self.behavior)
        except Exception:
            logging.getLogger(__name__).exception('Defense alert unavailable')
        finally:
            self._stopped.set()


def _decision_window(root, behavior, item):
    import tkinter as tk
    from datetime import datetime
    from time import monotonic
    from math import ceil

    window = tk.Toplevel(root)
    window.title('VirusWise · 已暂时挂起进程')
    window.attributes('-topmost', True)
    window.configure(bg=ALERT_SURFACE)
    kind = {'modify': '修改受保护文件', 'delete': '删除受保护文件', 'system_write': '改动系统关键路径',
            'batch_delete': '批量删除达到阈值', 'batch_modify': '批量修改达到阈值'}[item.kind]
    started = datetime.fromtimestamp(item.created).strftime('%H:%M:%S')
    tk.Label(window, text=f'{item.score} 分 · {kind}', bg=ALERT_SURFACE, fg=ALERT_INK,
             font=(ALERT_FONT, 14, 'bold')).pack(anchor='w', padx=18, pady=(16, 6))
    tk.Label(window, text=f'{item.entry.path}\nPID {item.pid} · 启动于 {started}', wraplength=470,
             justify='left', bg=ALERT_SURFACE, fg=ALERT_INK).pack(anchor='w', padx=18)
    countdown = tk.Label(window, bg=ALERT_SURFACE, fg=ALERT_MUTED)
    countdown.pack(anchor='w', padx=18, pady=10)
    row = tk.Frame(window, bg=ALERT_SURFACE)
    row.pack(padx=18, pady=(0, 16))

    def choose(action):
        behavior.decide(item.key, action)
        window.destroy()

    def confirm():
        stop.configure(text='确认终止（未保存内容会丢失）', command=lambda: choose('terminate'))

    resume = tk.Button(row, text='恢复运行', command=lambda: choose('resume'))
    resume.pack(side='left', padx=4)
    tk.Button(row, text='恢复并加入桌面白名单', command=lambda: choose('allow')).pack(side='left', padx=4)
    stop = tk.Button(row, text='终止进程…', command=confirm)
    stop.pack(side='left', padx=4)
    window.protocol('WM_DELETE_WINDOW', lambda: choose('resume'))
    window.bind('<Escape>', lambda _: choose('resume'))
    resume.focus_set()

    def tick():
        if behavior.visible() is not item or monotonic() >= item.deadline:
            window.destroy()
            return
        countdown.configure(text=f'{ceil(item.deadline - monotonic())} 秒后自动恢复，关闭窗口也会恢复。')
        window.after(200, tick)

    tick()


def _run_window(stopped, notice, behavior):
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
                    notice.dismiss(pressed)
                pressed = None

            button.bind('<ButtonPress-1>', capture)
            button.configure(command=dismiss)

            shown = None
            behavior.start()

            def poll():
                nonlocal current, metrics, shown
                if stopped.is_set():
                    root.quit()
                    return
                try:
                    item = behavior.visible()
                    if item is not None and item.key != shown:
                        _decision_window(root, behavior, item)
                        shown = item.key
                    key = notice.visible()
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
                            title.configure(text='防御服务暂时挂起了 PowerShell')
                            body.configure(text='如需提前恢复，请到「待处理&隔离项 → 已挂起进程」查看当前挂起。关闭提醒不影响进程。')
                            if current is None:
                                native.style(hwnd)
                                root.deiconify()
                            current = key
                except Exception:
                    logging.getLogger(__name__).exception('Defense service notice interrupted')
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
