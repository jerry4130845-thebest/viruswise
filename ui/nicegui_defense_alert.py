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

            behavior.start()

            def poll():
                nonlocal current, metrics
                if stopped.is_set():
                    root.quit()
                    return
                try:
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


class _ServiceAlerts:
    """A render acknowledgement is required before accepting a decision."""

    def __init__(self, client):
        from nicegui import ui
        self.client = client
        self.closed = False
        self.dialog = None
        self.timer = ui.timer(.7, self.poll)

    def dismiss(self):
        if self.dialog is not None:
            dialog, self.dialog = self.dialog, None
            dialog.close()

    def close(self):
        self.closed = True
        self.timer.cancel()
        self.dismiss()

    async def request(self, action, token=None):
        import asyncio
        from core.delete_trial_channel import alert_request
        body = {'action': action}
        if token:
            body['token'] = token
        return await asyncio.to_thread(alert_request, body)

    def desktop_allowed(self):
        from ui.nicegui_tray import tray_hidden
        from ui.nicegui_settings import prefer_tray_alerts
        return not tray_hidden() or prefer_tray_alerts()

    async def poll(self):
        import asyncio
        from time import monotonic
        if self.closed or not self.client.has_socket_connection:
            return
        token = None
        try:
            item = await self.request('poll')
            if self.closed or not item:
                return
            token = item['token']
            if (self.desktop_allowed() and not self.closed and
                    min(item['until'], item['deadline']) > monotonic() + .35):
                action = await self.present(item)
            else:
                action = 'fallback'
            self.dismiss()
            if not self.closed:
                await self.request(action, token)
        except Exception:
            # A missing heartbeat expires on the service even on abrupt exit.
            self.dismiss()
            if token and not self.closed:
                try:
                    await self.request('fallback', token)
                except Exception:
                    pass
        finally:
            self.dismiss()

    async def present(self, item):
        import asyncio
        from time import monotonic
        from ui.nicegui_defense_popup import Popup
        popup = self.dialog = Popup(item['message'], item['deadline'],
                                    controls=item.get('controls') is True,
                                    extended=bool(item.get('extended')))
        popup.open()
        shown = False
        until = min(item['until'], item['deadline'])
        while not self.closed and self.client.has_socket_connection and monotonic() < until:
            if not self.desktop_allowed():
                break
            if not await popup.visible():
                if shown:
                    break
                await asyncio.sleep(.05)
                continue
            if self.closed or await self.request('shown', item['token']) is not True:
                break
            shown = True
            until = min(item['deadline'], monotonic() + 1.5)
            if popup.choice:
                return popup.choice
            await asyncio.sleep(.35)
        return 'fallback'


def install_alerts(client):
    return _ServiceAlerts(client)
