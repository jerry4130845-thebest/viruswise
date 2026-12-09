"""Synthetic security alerts: this module has no protection callbacks."""
from functools import partial

from nicegui import ui


_SCENARIOS = {
    'defense': ('gpp_maybe', '主动防御发现可疑行为',
                '示例程序尝试修改受保护位置。演示评分：78 / 100。', '拦截'),
    'download': ('file_download', '下载扫描发现威胁',
                 '共 1 次命中 · 最近命中的文件：示例下载：www-example.zip', '关闭'),
    'manual': ('travel_explore', '手动扫描发现威胁',
               '示例文件 sample.txt 命中演示签名。', '关闭'),
}


class PopupPreview:
    def __init__(self):
        with ui.dialog().props('position="bottom" seamless').classes('vw-popup-dialog') as self._dialog, ui.card().classes('vw-card vw-alert gap-3'):
            with ui.row().classes('w-full items-center gap-3 flex-nowrap'):
                self._icon = ui.icon('warning_amber', size='24px').classes('vw-alert-icon')
                self._title = ui.label().classes('vw-alert-title')
                ui.space()
                ui.badge('预览', color='primary')
            self._summary = ui.label().classes('vw-muted break-words')
            self._feedback = ui.label('模拟告警，不会执行实际操作。').classes('vw-muted text-sm')
            with ui.row().classes('w-full justify-end items-center gap-2'):
                self._close = ui.button('关闭', on_click=self._dialog.close).props('flat rounded no-caps')
                self._primary = ui.button('拦截', on_click=self._primary_clicked).props('rounded unelevated no-caps')
                with ui.button(icon='keyboard_arrow_up').props('flat rounded aria-label="更多预览操作"') as self._more:
                    with ui.menu().props('anchor="top right" self="bottom right"'):
                        for name in ('本次允许', '允许该程序本次所有行为', '隔离', '加入白名单'):
                            ui.menu_item(name, on_click=partial(self._simulate, name))
        self._action = '关闭'

    def show(self, kind: str) -> None:
        if kind not in _SCENARIOS:
            return
        icon, title, summary, self._action = _SCENARIOS[kind]
        self._icon.set_name(icon)
        self._title.set_text(title)
        self._summary.set_text(summary)
        self._feedback.set_text('模拟告警，不会执行实际操作。')
        self._primary.set_text(self._action)
        self._close.set_visibility(self._action != '关闭')
        self._more.set_visibility(kind == 'defense')
        self._dialog.open()

    def _primary_clicked(self) -> None:
        if self._action == '关闭':
            self._dialog.close()
        else:
            self._simulate(self._action)

    def _simulate(self, name: str) -> None:
        self._feedback.set_text(f'预览：已点选「{name}」，没有执行实际操作。')
