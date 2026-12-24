"""One-use NiceGUI view inside the existing authenticated desktop origin."""
from math import ceil
from time import monotonic
from uuid import uuid4

from ui.nicegui_theme import (ALERT_SURFACE, ALERT_PRIMARY, ALERT_INK, ALERT_MUTED,
                              ALERT_FONT, ALERT_BORDER)

_PANEL_TINT = '#eff5ff'
_RELEASE_TINT = '#dcecff'
_pending = {}
_CRITICAL_REASONS = ('核心文件删除', '核心文件修改')


class Popup:
    def __init__(self, message, deadline, *, controls=False, extended=False):
        self.nonce = uuid4().hex
        self.message = message
        self.deadline = deadline
        self.controls = controls is True and message.rpartition(' · ')[2] in ('批量删除', '批量修改', *_CRITICAL_REASONS)
        self.extended = self.controls and extended
        self.confirm_counter = None
        self.client = self.counter = self.choice = None
        self.closed = False
        self.dialog = None

    def open(self):
        from ui.nicegui_tray import popup_command
        _pending[self.nonce] = self
        popup_command(self.nonce, self.deadline)

    def open_inline(self, client):
        from nicegui import ui
        with client:
            self.dialog = ui.dialog().props('persistent position=right')
            with self.dialog, ui.card().classes('w-full max-w-md gap-3'):
                _render(self)
            self.dialog.open()

    def close(self):
        from ui.nicegui_tray import popup_command
        if not self.closed:
            self.closed = True
            _pending.pop(self.nonce, None)
            if self.dialog is not None:
                self.dialog.close()
                self.dialog.delete()
                return
            try:
                popup_command(self.nonce, 0)
            except (OSError, RuntimeError, ValueError):
                pass

    def decide(self, action):
        if action == 'extend' and (not self.controls or self.extended):
            return
        if action == 'terminate' and not self.controls:
            return
        if not self.closed and self.choice is None and monotonic() < self.deadline:
            self.choice = action

    def countdown(self):
        seconds = max(0, ceil(self.deadline - monotonic()))
        if self.extended:
            return f'已续挂 · {seconds // 60}:{seconds % 60:02d} 后自动恢复'
        return f'{seconds} 秒后自动恢复'

    async def visible(self):
        if self.closed or self.client is None or not self.client.has_socket_connection:
            return False
        text = self.countdown()
        self.counter.set_text(text)
        if self.confirm_counter is not None:
            self.confirm_counter.set_text(text)
        return await self.client.run_javascript(
            f'''document.visibilityState === 'visible' &&
               !!document.querySelector('.vw-defense-ready-{self.nonce}')?.getClientRects().length''', timeout=.45) is True


def register_popup():
    from nicegui import ui

    ui.add_css(f'''
        .vw-defense-name {{ overflow-wrap:anywhere; overflow:auto; background:{_PANEL_TINT}; color:{ALERT_INK};
            border-radius:6px; width:100%; padding:6px 9px; flex:1; min-height:1.5em; }}
        .vw-defense-buttons {{ margin-top:auto; width:100%; justify-content:flex-end; gap:6px; }}
        .vw-defense-buttons button {{ font-size:clamp(11px,3.5vw,14px); padding:4px 9px; }}
    ''', shared=True)

    @ui.page('/defense-notice/{nonce}', title='VirusWise · 主动防御')
    def page(nonce: str):
        popup = _pending.pop(nonce, None)
        if popup is None or popup.closed or monotonic() >= popup.deadline:
            return
        ui.add_css(f'''
        body, .nicegui-content {{ background:{ALERT_SURFACE}; color:{ALERT_INK};
            font-family:"{ALERT_FONT}",sans-serif; }}
        .nicegui-content {{ height:100vh; padding:clamp(10px,5vh,18px); gap:3vh;
            flex-wrap:nowrap; border:1px solid {ALERT_BORDER}; }}
        ''')
        _render(popup)


def _render(popup):
    from nicegui import ui

    name, _, reason = popup.message.rpartition(' · ')
    icon, title = {'批量删除': ('delete_sweep', '已暂停批量删除'),
                   '批量修改': ('edit_note', '已暂停批量修改'),
                   '核心文件删除': ('gpp_bad', '核心文件删除 · 已挂起进程'),
                   '核心文件修改': ('gpp_bad', '核心文件修改 · 已挂起进程'),
                   'CMD 下载': ('terminal', '已暂停可疑下载')}.get(reason, ('shield', '主动防御已暂停程序'))
    with ui.row().classes('items-center gap-2 flex-nowrap'):
        ui.icon(icon, size='22px').style(f'background:{_PANEL_TINT};color:{ALERT_PRIMARY};'
                                         'border-radius:50%;padding:6px')
        ui.label(title).style('font-weight:700;font-size:clamp(16px,5vw,20px)')
    popup.counter = ui.label(popup.countdown()).style(f'color:{ALERT_MUTED}')
    ui.label(name or popup.message).classes('vw-defense-name')
    warning = ('最高风险 · 首次操作可能已发生，恢复后可能继续。' if reason in _CRITICAL_REASONS
               else '恢复后，程序可能继续原操作。')
    ui.label(warning).style(f'color:{ALERT_MUTED};font-size:13px')
    if popup.controls:
        def terminate():
            if confirm.value:
                popup.decide('terminate')

        with ui.dialog() as confirm, ui.card().classes('w-full gap-2'):
            ui.label('确定结束此进程？未保存的数据可能丢失。')
            ui.label(name).classes('vw-defense-name')
            popup.confirm_counter = ui.label(popup.countdown()).style(f'color:{ALERT_MUTED}')
            with ui.row().classes('vw-defense-buttons flex-nowrap'):
                ui.button('取消', on_click=confirm.close).props('flat autofocus no-caps')
                ui.button('确认结束', color='negative', on_click=terminate).props('unelevated no-caps')
    with ui.row().classes(f'vw-defense-buttons vw-defense-ready-{popup.nonce} flex-nowrap'):
        if popup.controls:
            ui.button('结束进程', color='negative', on_click=confirm.open).props('flat no-caps')
            if not popup.extended:
                ui.button('继续挂起', on_click=lambda: popup.decide('extend')).props('flat no-caps').tooltip(
                    '将剩余时间设为 5 分钟，仅限一次')
        else:
            ui.button('等待自动恢复', on_click=lambda: popup.decide('wait')).props('flat no-caps')
        ui.button('仅本次放行', color=None, on_click=lambda: popup.decide('release')).props(
            'unelevated no-caps').style(f'background:{_RELEASE_TINT};color:{ALERT_PRIMARY}')
    popup.client = ui.context.client
