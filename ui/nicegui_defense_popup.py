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
    def __init__(self, message, deadline, *, controls=False, extended=False, details=None):
        self.nonce = uuid4().hex
        self.message = message
        self.deadline = deadline
        self.controls = controls is True and message.rpartition(' · ')[2] in ('批量删除', '批量修改', *_CRITICAL_REASONS)
        self.extended = self.controls and extended
        self.details = details if self.controls and isinstance(details, dict) else None
        self.confirm_counter = None
        self.client = self.counter = self.choice = None
        self.closed = False
        self.dialog = self.confirm = None
        self.compact = False
        self.collapse = None

    def open(self):
        from ui.nicegui_tray import popup_command
        _pending[self.nonce] = self
        popup_command(self.nonce, self.deadline)

    def open_inline(self, client):
        from nicegui import ui
        with client:
            self.dialog = ui.dialog().props('persistent position=right').classes('vw-defense-inline')
            with self.dialog, ui.card().classes('w-full max-w-md gap-3 vw-defense-card'):
                _render(self)
            self.dialog.open()

    def close(self):
        from ui.nicegui_tray import popup_command
        if not self.closed:
            self.closed = True
            _pending.pop(self.nonce, None)
            if self.confirm is not None and self.confirm.value:
                self.confirm.close()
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
        confirming = self.confirm is not None and self.confirm.value
        key = ('confirm-' if confirming else 'ready-') + self.nonce
        expected = 2 if confirming or not self.controls or self.extended else 3
        script = _VISIBILITY.replace('READY', key).replace('EXPECTED', str(expected))
        return await self.client.run_javascript(script, timeout=.45) is True

    def compact_layout(self):
        if self.closed or self.client is None or self.compact:
            return False
        self.compact = True
        if self.collapse:
            self.collapse()
        self.bar.classes(add="vw-defense-tight")
        if self.confirm is not None:
            self.confirm_bar.classes(add="vw-defense-tight")
        return True


_VISIBILITY = '''
(() => {
  if (document.visibilityState !== 'visible') return false;
  const bar = document.querySelector('.vw-defense-READY');
  const counter = document.querySelector('.vw-clock-READY');
  const buttons = bar ? [...bar.querySelectorAll('button')] : [];
  if (!counter || buttons.length !== EXPECTED) return false;
  const fits = el => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    if (el.disabled || s.visibility !== 'visible' || Number(s.opacity) === 0 ||
        r.width < 8 || r.height < 8 || r.left < 0 || r.top < 0 ||
        r.right > innerWidth || r.bottom > innerHeight || el.scrollWidth > el.clientWidth + 2 ||
        el.scrollHeight > el.clientHeight + 2) return false;
    return [[.5,.5],[.14,.5],[.86,.5]].every(([x,y]) =>
      el.contains(document.elementFromPoint(r.left+r.width*x, r.top+r.height*y)));
  };
  return [counter, ...buttons].every(fits);
})()
'''


def register_popup():
    from nicegui import ui

    ui.add_css(f'''
        .vw-defense-name {{ overflow-wrap:anywhere; overflow:auto; background:{_PANEL_TINT}; color:{ALERT_INK};
            border-radius:6px; width:100%; padding:6px 9px; flex:1 1 auto; min-height:2.4em; max-height:6em; }}
        .vw-defense-inline .q-dialog__inner {{ align-items:flex-end; }}
        .vw-defense-card {{ max-height:calc(100dvh - 32px) !important; overflow:hidden !important;
            display:flex; flex-flow:column nowrap; padding:clamp(6px,2vh,16px); gap:clamp(4px,1.5vh,12px); }}
        .vw-defense-details {{ width:100%; max-height:min(40vh, 300px); min-height:2em; overflow:auto;
            overflow-wrap:anywhere; font-size:13px; color:{ALERT_INK}; border-left:3px solid {ALERT_BORDER};
            padding:2px 10px; gap:4px; flex-wrap:nowrap; }}
        .vw-defense-details > * {{ flex-shrink:0; max-width:100%; }}
        .vw-defense-buttons {{ margin-top:auto; width:100%; flex:none; flex-wrap:wrap !important; justify-content:flex-end; gap:6px; }}
        .vw-defense-buttons button {{ font-size:clamp(11px,3.5vw,14px); padding:4px 9px; }}
        .vw-defense-card:has(.vw-defense-tight), .nicegui-content:has(> .vw-defense-tight) {{
            padding:5px !important; gap:3px !important; }}
        .vw-defense-tight button {{ padding:2px 6px; font-size:12px; }}
        .vw-defense-card:has(.vw-defense-tight) .vw-defense-name,
        .nicegui-content:has(> .vw-defense-tight) .vw-defense-name {{ max-height:3em; }}
        .vw-defense-clock {{ flex:none; white-space:nowrap; }}
    ''', shared=True)

    @ui.page('/defense-notice/{nonce}', title='VirusWise · 主动防御')
    def page(nonce: str):
        popup = _pending.pop(nonce, None)
        if popup is None or popup.closed or monotonic() >= popup.deadline:
            return
        ui.add_css(f'''
        body, .nicegui-content {{ background:{ALERT_SURFACE}; color:{ALERT_INK};
            font-family:"{ALERT_FONT}",sans-serif; }}
        .nicegui-content {{ height:100vh; padding:clamp(8px,4vh,16px); gap:clamp(4px,2vh,10px);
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
    def set_details(expanded):
        if popup.closed:
            return
        if panel.visible == expanded:
            return
        if popup.dialog is None:
            from ui.nicegui_tray import popup_command
            try:
                popup_command(popup.nonce, popup.deadline, expanded=expanded)
            except (OSError, RuntimeError, ValueError):
                pass  # Keep the scrollable view usable at its current size.
        panel.set_visibility(expanded)
        info.props(f'aria-expanded={str(expanded).lower()}')
        hint.set_text('收起详细信息' if expanded else '查看详细信息')

    def toggle_details():
        set_details(not panel.visible)

    with ui.row().classes('w-full items-center gap-2 flex-nowrap'):
        ui.icon(icon, size='22px').style(f'background:{_PANEL_TINT};color:{ALERT_PRIMARY};'
                                         'border-radius:50%;padding:6px')
        ui.label(title).style('font-weight:700;font-size:clamp(16px,5vw,20px)')
        if popup.details:
            info = ui.button(icon='info_outline', on_click=toggle_details).props(
                'flat round dense aria-label=拦截详细信息 aria-expanded=false').classes('ml-auto')
            with info:
                hint = ui.tooltip('查看详细信息')
    with ui.row().classes('w-full items-center gap-x-3 gap-y-0').style(f'color:{ALERT_MUTED};font-size:13px'):
        popup.counter = ui.label(popup.countdown()).classes(f'vw-defense-clock vw-clock-ready-{popup.nonce}')
        if popup.details:
            ui.label(popup.details['summary'])
    ui.label(name or popup.message).classes('vw-defense-name')
    if popup.details:
        with ui.column().classes('vw-defense-details').props('tabindex=0 aria-label=拦截详细信息') as panel:
            for text in popup.details['lines']:
                label = ui.label(text)
                if text.startswith(('核心文件：', '触发文件：')):
                    label.classes('font-semibold')
        panel.set_visibility(False)
        popup.collapse = lambda: set_details(False)
    warning = ('暂停不会撤销已有改动，恢复后可能继续。' if popup.controls
               else '恢复后，程序可能继续原操作。')
    if reason in _CRITICAL_REASONS:
        warning = '最高风险 · ' + warning
    ui.label(warning).style(f'color:{ALERT_MUTED};font-size:13px')
    if popup.controls:
        def terminate():
            if confirm.value:
                popup.decide('terminate')

        popup.confirm = ui.dialog()
        with popup.confirm as confirm, ui.card().classes('w-full gap-2 vw-defense-card'):
            ui.label('确定结束此进程？未保存的数据可能丢失。')
            ui.label(name).classes('vw-defense-name')
            popup.confirm_counter = ui.label(popup.countdown()).style(f'color:{ALERT_MUTED}').classes(
                f'vw-defense-clock vw-clock-confirm-{popup.nonce}')
            with ui.row().classes(f'vw-defense-buttons vw-defense-confirm-{popup.nonce}') as confirm_bar:
                popup.confirm_bar = confirm_bar
                ui.button('取消', on_click=confirm.close).props('flat autofocus no-caps')
                ui.button('确认结束', color='negative', on_click=terminate).props('unelevated no-caps')
    with ui.row().classes(f'vw-defense-buttons vw-defense-ready-{popup.nonce}') as bar:
        popup.bar = bar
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
