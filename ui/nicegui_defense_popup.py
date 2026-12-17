"""One-use NiceGUI view inside the existing authenticated desktop origin."""
from math import ceil
from time import monotonic
from uuid import uuid4

from ui.nicegui_theme import (ALERT_SURFACE, ALERT_PRIMARY, ALERT_INK, ALERT_MUTED,
                              ALERT_FONT, ALERT_BORDER, ALERT_TINT)

_pending = {}


class Popup:
    def __init__(self, message, deadline):
        self.nonce = uuid4().hex
        self.message = message
        self.deadline = deadline
        self.client = self.counter = self.choice = None
        self.closed = False

    def open(self):
        from ui.nicegui_tray import popup_command
        _pending[self.nonce] = self
        popup_command(self.nonce, self.deadline)

    def close(self):
        from ui.nicegui_tray import popup_command
        if not self.closed:
            self.closed = True
            _pending.pop(self.nonce, None)
            try:
                popup_command(self.nonce, 0)
            except (OSError, RuntimeError):
                pass

    def decide(self, action):
        if not self.closed and self.choice is None and monotonic() < self.deadline:
            self.choice = action

    async def visible(self):
        if self.closed or self.client is None or not self.client.has_socket_connection:
            return False
        self.counter.set_text(f'{max(0, ceil(self.deadline - monotonic()))} 秒后自动恢复')
        return await self.client.run_javascript(
            '''document.visibilityState === 'visible' &&
               !!document.querySelector('.vw-defense-ready')?.getClientRects().length''', timeout=.45) is True


def register_popup():
    from nicegui import ui

    @ui.page('/defense-notice/{nonce}', title='VirusWise · 主动防御')
    def page(nonce: str):
        popup = _pending.pop(nonce, None)
        if popup is None or popup.closed or monotonic() >= popup.deadline:
            return
        name, _, reason = popup.message.rpartition(' · ')
        icon, title = {'批量删除': ('delete_sweep', '已暂停批量删除'),
                       '批量修改': ('edit_note', '已暂停批量修改'),
                       'CMD 下载': ('terminal', '已暂停可疑下载')}.get(reason, ('shield', '主动防御已暂停程序'))
        ui.add_css(f'''
            body, .nicegui-content {{ background:{ALERT_SURFACE}; color:{ALERT_INK};
                font-family:"{ALERT_FONT}",sans-serif; }}
            .nicegui-content {{ height:100vh; padding:clamp(10px,5vh,18px); gap:3vh;
                flex-wrap:nowrap; border:1px solid {ALERT_BORDER}; }}
            .vw-defense-name {{ overflow-wrap:anywhere; overflow:auto; background:{ALERT_TINT};
                border-radius:6px; width:100%; padding:6px 9px; flex:1; min-height:1.5em; }}
            .vw-defense-buttons {{ margin-top:auto; width:100%; justify-content:flex-end; gap:6px; }}
            .vw-defense-buttons button {{ font-size:clamp(11px,3.5vw,14px); padding:4px 9px; }}
        ''')
        with ui.row().classes('items-center gap-2 flex-nowrap'):
            ui.icon(icon, size='22px').style(f'background:{ALERT_TINT};color:{ALERT_PRIMARY};'
                                             'border-radius:50%;padding:6px')
            ui.label(title).style('font-weight:700;font-size:clamp(16px,5vw,20px)')
        popup.counter = ui.label().style(f'color:{ALERT_MUTED}')
        ui.label(name or popup.message).classes('vw-defense-name')
        ui.label('恢复后，程序可能继续原操作。').style(f'color:{ALERT_MUTED};font-size:13px')
        with ui.row().classes('vw-defense-buttons vw-defense-ready flex-nowrap'):
            ui.button('等待自动恢复', on_click=lambda: popup.decide('wait')).props('flat no-caps')
            ui.button('仅本次放行', color=ALERT_PRIMARY, on_click=lambda: popup.decide('release')).props('unelevated no-caps')
        popup.client = ui.context.client
