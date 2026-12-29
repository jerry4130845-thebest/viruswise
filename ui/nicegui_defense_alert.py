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
        self.started = False
        self.timer = ui.timer(.5, self.poll)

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

    def health(self):
        if self.closed or not self.client.has_socket_connection:
            return 'unknown'
        if getattr(self.timer, '_is_canceled', False):
            return 'failed'
        return 'active' if self.started else 'unknown'

    async def desktop_allowed(self):
        import asyncio
        from ui.nicegui_tray import popup_available, tray_hidden
        if not tray_hidden():
            return True
        from ui.nicegui_settings import prefer_tray_alerts
        return popup_available() and await asyncio.to_thread(prefer_tray_alerts)

    async def poll(self):
        from time import monotonic
        from utils.logging import main_log
        if self.closed or not self.client.has_socket_connection:
            return
        self.started = True
        token = None
        stage = '路由检查'
        try:
            if not await self.desktop_allowed() or self.closed:
                return
            stage = '轮询'
            item = await self.request('poll')
            if self.closed or not item:
                return
            token = item['token']
            stage = '首次显示期限不足'
            action = 'fallback'
            if min(item['until'], item['deadline']) > monotonic() + .35:
                stage = '窗口显示或心跳'
                action = await self.present(item)
            self.dismiss()
            if not self.closed:
                if action == 'fallback':
                    main_log(f'主动防御提醒：{stage}未完成，交由服务回退。')
                stage = '提交处置'
                if await self.request(action, token) is not True:
                    main_log('主动防御提醒：服务未确认处置，仍由服务计时。')
        except Exception as exc:
            # Do not log the offer, URL, process name or service token.
            if token and not self.closed:
                main_log(f'主动防御提醒：{stage}异常（{type(exc).__name__}），交由服务回退。')
                try:
                    await self.request('fallback', token)
                except Exception:
                    pass
            else:
                logging.getLogger(__name__).debug('Defense alert %s (%s)', stage, type(exc).__name__)
        finally:
            self.dismiss()

    async def present(self, item):
        import asyncio
        from time import monotonic
        from ui.nicegui_defense_popup import Popup
        from ui.nicegui_tray import popup_available, tray_hidden
        from utils.logging import main_log

        until = min(item['until'], item['deadline'])
        for inline in (False, True):
            if self.closed or not self.client.has_socket_connection or monotonic() >= until:
                break
            if inline and tray_hidden():
                break
            if not inline and not popup_available():
                main_log('主动防御提醒：独立窗口宿主未就绪。')
                continue
            popup = self.dialog = Popup(item['message'], item['deadline'],
                                        controls=item.get('controls') is True,
                                        extended=bool(item.get('extended')), details=item.get('details'))
            route = '主窗口' if inline else '独立窗口'
            shown = False
            stage = '打开'
            try:
                if inline:
                    popup.open_inline(self.client)
                else:
                    popup.open()
                # Reserve part of the original offer for a same-page retry.
                first = until if inline or tray_hidden() else until - .65
                while not self.closed and self.client.has_socket_connection:
                    remaining = (until if shown else first) - monotonic()
                    if remaining <= 0:
                        break
                    stage = '心跳' if shown else '页面加载'
                    async with asyncio.timeout(remaining):
                        if (inline and tray_hidden()) or not await self.desktop_allowed():
                            return 'fallback'
                        if popup.client is not None:
                            stage = '渲染回执' if popup.client.has_socket_connection else '窗口连接'
                        visible = await popup.visible()
                        if not visible and popup.client is not None and popup.client.has_socket_connection:
                            # Let the confirmation transition or native resize finish first.
                            await asyncio.sleep(.16)
                            visible = await popup.visible()
                            if not visible and popup.compact_layout():
                                await asyncio.sleep(.12)
                                visible = await popup.visible()
                    if not visible:
                        if shown:
                            break
                        await asyncio.sleep(.05)
                        continue
                    if self.closed or not self.client.has_socket_connection or monotonic() >= until:
                        return 'fallback'
                    stage = '心跳' if shown else '首次可见握手'
                    if await self.request('shown', item['token']) is not True:
                        main_log(f'主动防御提醒：{route}{stage}未获服务确认。')
                        return 'fallback'
                    if self.closed or not self.client.has_socket_connection or popup.closed:
                        return 'fallback'
                    if not shown:
                        main_log(f'主动防御提醒：{route}已显示，服务已确认。')
                    shown = True
                    until = min(item['deadline'], monotonic() + 1.5)
                    if popup.choice:
                        return popup.choice
                    await asyncio.sleep(.35)
            except Exception as exc:
                if stage == '首次可见握手':
                    main_log(f'主动防御提醒：{route}首次可见握手异常。')
                    return 'fallback'
                stage += f'异常（{type(exc).__name__}）'
            finally:
                self.dismiss()
            if shown:
                main_log(f'主动防御提醒：{route}{stage}中断。')
                break
            main_log(f'主动防御提醒：{route}{stage}未完成。')
        return 'fallback'


def install_alerts(client):
    return _ServiceAlerts(client)
