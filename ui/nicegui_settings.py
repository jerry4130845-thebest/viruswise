"""Scan and VirusTotal settings for the persistent NiceGUI desktop."""
from collections.abc import Callable, Mapping

from nicegui import ui

from utils.config import load_config, save_config


AUTO_QUARANTINE_KEY = 'nicegui_auto_quarantine_v1'
_SENSITIVE_KEY = 'sensitive'
_PREVIEW_TYPES = {'defense': '主动防御', 'download': '下载扫描', 'manual': '手动扫描'}



def auto_quarantine_enabled(config: Mapping[str, object]) -> bool:
    """Require explicit NiceGUI consent; never migrate the legacy auto_process flag."""
    value = config.get(AUTO_QUARANTINE_KEY)
    # Unknown config keys are read back as strings by the shared helper.
    return value is True or value == '1'


class SettingsPage:
    """Render into the current slot; both desktop callbacks take no arguments."""

    def __init__(self, *, open_scan: Callable[[], None], on_saved: Callable[[], None],
                 on_popup_preview: Callable[[str], None] | None = None,
                 restricted_reason: str | None = None):
        self._restricted = restricted_reason is not None
        self._prefs_loaded = False
        self._saved_sensitive = False
        self._saved_auto = False
        self._syncing_prefs = False
        self._on_saved = on_saved
        self._on_popup_preview = on_popup_preview
        with ui.card().classes('vw-card gap-3'):
            with ui.row().classes('w-full items-center justify-between gap-2'):
                ui.label('设置').classes('vw-title')
                self._developer = ui.switch('开发者模式', value=False, on_change=self._toggle_developer)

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
        with ui.card().classes('vw-card gap-3'):
            with ui.row().classes('items-center gap-2'):
                ui.icon('tune', size='21px').classes('text-primary')
                ui.label('扫描设置').classes('text-lg font-semibold')
            self._sensitive = ui.switch('高灵敏模式', value=False, on_change=self._sensitive_changed)
            ui.label('仅调整 VirusTotal 的命中判定；不改变 ClamAV 的检测规则。').classes('vw-muted text-sm')
            self._auto = ui.switch('自动处理', value=False, on_change=self._auto_changed)
            ui.label('目前仅支持符合条件的 VirusTotal 手动单文件扫描。ClamAV、文件夹扫描、下载扫描和主动防御复扫不自动隔离；'
                     '不会直接删除文件。').classes('vw-muted text-sm')
            self._prefs_status = ui.label().props('role=status').classes('vw-muted text-sm')
        with ui.dialog() as self._consent, ui.card().classes('vw-card w-full max-w-md gap-3'):
            with ui.row().classes('w-full items-center justify-between'):
                ui.label('确认自动处理').classes('text-lg font-semibold')
                ui.button(icon='close', on_click=self.dismiss_consent).props('flat round dense aria-label=关闭')
            ui.label('开启自动处理会增大误杀风险，确认开启吗？')
            with ui.row().classes('w-full justify-end gap-2'):
                ui.button('取消', on_click=self.dismiss_consent).props('flat rounded autofocus')
                ui.button('确认开启', on_click=self._confirm_auto).props('rounded unelevated color=negative')
        with ui.card().classes('vw-card gap-3') as self._developer_options:
            ui.label('弹窗预览').classes('text-lg font-semibold')
            ui.label('只显示模拟告警，不执行实际操作。').classes('vw-muted text-sm')
            with ui.row().classes('w-full items-center gap-3'):
                self._preview_kind = ui.select(_PREVIEW_TYPES, value='defense', label='预览类型').classes('w-48')
                self._preview_button = ui.button('PopupPreview', icon='preview', on_click=self._preview)
                self._preview_button.props('rounded unelevated no-caps')
        self._toggle_developer()
        self.refresh()

    def _toggle_developer(self) -> None:
        enabled = self._developer.value is True
        self._developer_options.set_visibility(enabled)
        self._preview_button.set_enabled(enabled and self._on_popup_preview is not None)

    def _preview(self) -> None:
        kind = self._preview_kind.value
        if (self._developer.value is True and self._on_popup_preview is not None
                and isinstance(kind, str) and kind in _PREVIEW_TYPES):
            self._on_popup_preview(kind)

    def dismiss_consent(self) -> None:
        """Close the prompt without saving (also safe to call when navigating away)."""
        self._consent.close()

    def refresh(self) -> None:
        """Reload saved preferences and key presence; discard unsaved input."""
        self.dismiss_consent()
        self._replacement.set_value('')
        try:
            config = load_config(strict=True)
        except (OSError, UnicodeError, ValueError):
            config = None
        self._prefs_loaded = config is not None
        self._saved_sensitive = config is not None and config.get(_SENSITIVE_KEY) is True
        self._saved_auto = config is not None and auto_quarantine_enabled(config)
        self._restore_switches()
        self._sensitive.set_enabled(self._prefs_loaded and not self._restricted)
        self._auto.set_enabled(self._prefs_loaded and not self._restricted)
        if config is None:
            self._status.set_text('无法读取密钥配置')
            self._prefs_status.set_text('无法读取扫描设置，不能保存偏好。')
        else:
            self._status.set_text('已配置' if config.get('apikey', '').strip() else '未配置')
            self._prefs_status.set_text('受限模式下仅可查看扫描偏好。' if self._restricted else '')

    def _restore_switches(self) -> None:
        self._syncing_prefs = True
        try:
            self._sensitive.set_value(self._saved_sensitive)
            self._auto.set_value(self._saved_auto)
        finally:
            self._syncing_prefs = False

    def _sensitive_changed(self, event) -> None:
        if self._syncing_prefs:
            return
        if (self._prefs_loaded and not self._restricted and type(event.value) is bool
                and event.value != self._saved_sensitive):
            self._save_preference(_SENSITIVE_KEY, event.value)
        self._restore_switches()

    def _auto_changed(self, event) -> None:
        if self._syncing_prefs:
            return
        self._restore_switches()
        if (not self._prefs_loaded or self._restricted or type(event.value) is not bool
                or event.value == self._saved_auto):
            return
        if event.value:
            self._consent.open()
        else:
            self._save_preference(AUTO_QUARANTINE_KEY, False)
            self._restore_switches()

    def _confirm_auto(self) -> None:
        if not self._consent.value:
            return
        self.dismiss_consent()
        if self._prefs_loaded and not self._restricted and not self._saved_auto:
            self._save_preference(AUTO_QUARANTINE_KEY, True)
            self._restore_switches()

    def _save_preference(self, key: str, value: bool) -> None:
        try:
            saved = save_config({key: value}, strict=True)
        except (OSError, UnicodeError, ValueError):
            saved = False
        if saved is not True:
            self._prefs_status.set_text('无法保存扫描偏好，原设置未更改。')
            return
        if key == _SENSITIVE_KEY:
            self._saved_sensitive = value
        else:
            self._saved_auto = value
        self._prefs_status.set_text('扫描偏好已保存。')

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
