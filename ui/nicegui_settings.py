"""VirusTotal credential settings for the persistent NiceGUI desktop."""
from collections.abc import Callable

from nicegui import ui

from utils.config import load_config, save_config


class SettingsPage:
    """Render into the current slot; both desktop callbacks take no arguments."""

    def __init__(self, *, open_scan: Callable[[], None], on_saved: Callable[[], None]):
        self._on_saved = on_saved
        with ui.card().classes('vw-card gap-3'):
            ui.label('设置').classes('vw-title')
            with ui.row().classes('items-center gap-2'):
                ui.icon('key', size='21px').classes('text-primary')
                ui.label('VirusTotal API 密钥').classes('text-lg font-semibold')
            self._status = ui.label().props('role=status').classes('font-semibold')
            ui.label('已保存的密钥不会显示。要配置或更换密钥，请输入新密钥并保存。'
                     '保存在本机，不会在此验证密钥。').classes('vw-muted text-sm')
            self._replacement = ui.input('新 API 密钥', password=True).props(
                'outlined autocomplete=new-password spellcheck=false'
            ).classes('w-full max-w-lg')
            with ui.row().classes('items-center gap-2 flex-wrap'):
                ui.button('保存密钥', icon='save', on_click=self._save).props('rounded unelevated no-caps')
                ui.button('前往 VirusTotal 扫描', icon='arrow_forward', on_click=open_scan).props(
                    'flat rounded no-caps'
                )
        self.refresh()

    def refresh(self) -> None:
        """Reload the local key-presence status and discard any unsaved input."""
        self._replacement.set_value('')
        try:
            configured = bool(load_config(strict=True).get('apikey', '').strip())
        except (OSError, UnicodeError, ValueError):
            self._status.set_text('无法读取密钥配置')
            return
        self._status.set_text('已配置' if configured else '未配置')

    def _save(self) -> None:
        value = self._replacement.value
        key = value.strip() if isinstance(value, str) else ''
        if not key:
            ui.notify('请输入新密钥；留空不会修改当前配置。', type='warning')
            return
        if any(ord(char) < 32 or ord(char) == 127 for char in key):
            ui.notify('请输入不含换行或控制字符的密钥。', type='warning')
            return
        try:
            # The helper merges this patch under its lock. Strict mode also
            # keeps helper exceptions out of its default print path.
            saved = save_config({'apikey': key}, strict=True)
        except (OSError, UnicodeError, ValueError):
            saved = False
        if not saved:
            ui.notify('无法保存密钥。请检查本机配置文件是否可写后重试。', type='negative')
            return
        self.refresh()
        ui.notify('VirusTotal 密钥已保存。', type='positive')
        self._on_saved()
