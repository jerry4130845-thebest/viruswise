"""Local settings for the persistent NiceGUI desktop."""
import asyncio
from collections.abc import Callable, Mapping
from functools import partial

from nicegui import app, ui
from webview import FileDialog

from core.clamav_pool import THREAD_KEY, auto_limit, cpu_limit, read_limit
from core.scanning import CLAMAV_BOOST_KEY, CLAMAV_MULTICORE_KEY, clamav_boost_enabled, clamav_multicore_enabled
from ui.i18n import LANGUAGE_NAMES, t
from ui.nicegui_preferences import (
    DESKTOP_CLOSE_ACTION_KEY, DESKTOP_LANGUAGE_KEY, DESKTOP_THEME_KEY, THEME_LABELS,
    desktop_close_action, desktop_preferences_from_config,
)
from utils.config import load_config, save_config
from utils.storage_paths import TEMP_KEY, INSTALLER_KEY, validate_folder


AUTO_QUARANTINE_KEY = 'nicegui_auto_quarantine_v1'
_SENSITIVE_KEY = 'sensitive'
SAFE_BROWSING_KEY = 'safe_browsing_api_key'
_PREVIEW_TYPES = {'defense': '主动防御', 'download': '下载扫描', 'manual': '手动扫描'}
TRAY_ALERT_KEY = 'nicegui_tray_alerts'
_CLOSE_ACTIONS = {'exit': '直接退出', 'tray': '收进系统托盘'}
_AUTOSAVE_OPTIONS = {DESKTOP_LANGUAGE_KEY: LANGUAGE_NAMES, DESKTOP_THEME_KEY: THEME_LABELS,
                     DESKTOP_CLOSE_ACTION_KEY: _CLOSE_ACTIONS}
_AUTOSAVE_DELAY = 0.25


def settings_card(title: str, *, icon: str | None = None) -> ui.expansion:
    return (ui.expansion(title, icon=icon, value=False)
            .props('header-class="text-lg font-semibold"')
            .classes('vw-card overflow-hidden').style('padding: 0'))


def settings_card_body() -> ui.column:
    return ui.column().classes('w-full gap-3 px-4 pb-4')


def _text(chinese: str, english: str) -> str:
    """Reuse the startup locale, with English fallback for NiceGUI-only text."""
    return chinese if t('默认') == '默认' else english


def _tray_alerts_enabled(config: Mapping[str, object]) -> bool:
    # The shared config writes bools as 1/0 and reads unregistered keys as text.
    value = config.get(TRAY_ALERT_KEY)
    return value is True or (isinstance(value, str) and value.lower() in ('1', 'true'))


def prefer_tray_alerts() -> bool:
    try:
        return _tray_alerts_enabled(load_config(strict=True))
    except (OSError, UnicodeError, ValueError):
        return False


def auto_quarantine_enabled(config: Mapping[str, object]) -> bool:
    """Require explicit NiceGUI consent; never migrate the legacy auto_process flag."""
    value = config.get(AUTO_QUARANTINE_KEY)
    # Unknown config keys are read back as strings by the shared helper.
    return value is True or value == '1'


class SettingsPage:
    """Render into the current slot; both desktop callbacks take no arguments."""

    def __init__(self, *, open_scan: Callable[[], None], on_saved: Callable[[], None],
                 on_popup_preview: Callable[[str], None] | None = None,
                 on_developer_change: Callable[[bool], None] | None = None,
                 restricted_reason: str | None = None):
        self._restricted = restricted_reason is not None
        self._prefs_loaded = False
        self._saved_sensitive = False
        self._saved_auto = False
        self._saved_multicore = False
        self._saved_boost = False
        self._saved_threads = 0
        self._thread_timer: asyncio.TimerHandle | None = None
        self._syncing_threads = False
        self._thread_max = max(1, cpu_limit())
        self._syncing_prefs = False
        self._syncing_desktop = False
        self._saved_desktop: dict[str, str | bool] = {}
        self._pending_desktop: dict[str, str | bool] = {}
        self._autosave_handle: asyncio.TimerHandle | None = None
        self._on_saved = on_saved
        self._on_popup_preview = on_popup_preview
        self._on_developer_change = on_developer_change
        with ui.row().classes('w-full items-center justify-between gap-2'):
            ui.label(_text('设置', 'Settings')).classes('vw-title')
            self._developer = ui.switch('开发者模式', value=False, on_change=self._toggle_developer)

        self._virustotal = settings_card('VirusTotal API 密钥', icon='key')
        with self._virustotal, settings_card_body():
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
        with settings_card(_text('Google Safe Browsing API 密钥（可选）',
                                  'Google Safe Browsing API key (optional)'), icon='public'), \
                settings_card_body():
            self._build_safe_browsing()
        with settings_card(_text('语言与外观', 'Language and appearance'), icon='palette'), \
                settings_card_body():
            with ui.row().classes('w-full items-end gap-3 flex-wrap'):
                self._language = ui.select(dict(LANGUAGE_NAMES), label='Language / 语言').props(
                    'outlined options-dense').classes('w-44')
                self._theme = ui.select({key: t(label) for key, label in THEME_LABELS.items()},
                                        label=t('界面主题 (重启生效)')).props('outlined options-dense').classes('w-56')
            ui.label(t('语言将在下次启动时生效。')).classes('vw-muted text-sm')
            self._appearance_status = ui.label().props('role=status').classes('vw-muted text-sm')
        with settings_card('关闭窗口时'), settings_card_body():
            self._close_action = ui.select(_CLOSE_ACTIONS, label='点击 × 时').classes('w-56')
            self._prefer_alerts = ui.checkbox('收进托盘后使用桌面端右下角提醒')
            ui.label('主窗口可见时使用桌面端提醒。收进托盘后，勾选则在右下角单独提醒，不打开主窗口；未勾选则使用服务消息。').classes('vw-muted text-sm')
            self._close_status = ui.label().props('role=status').classes('vw-muted text-sm')
        self._desktop_selects = {DESKTOP_LANGUAGE_KEY: self._language, DESKTOP_THEME_KEY: self._theme,
                                 DESKTOP_CLOSE_ACTION_KEY: self._close_action, TRAY_ALERT_KEY: self._prefer_alerts}
        for key, select in self._desktop_selects.items():
            select.on_value_change(partial(self._desktop_changed, key))
        with settings_card('隐私保护', icon='privacy_tip'), settings_card_body():
            self._privacy_syncing = False
            self._privacy_switches = {}
            for device, label in (('microphone', '麦克风使用提醒'), ('webcam', '摄像头使用提醒')):
                switch = ui.switch(label, value=True, on_change=partial(self._privacy_changed, device))
                self._privacy_switches[device] = switch
            ui.label('检测到应用开始使用设备时写入安全日志。同一应用使用同一设备，10 分钟内只提醒一次。'
                     '关闭对应开关后不再提醒或记录，不更改设备权限。'
                     'VirusWise 不录音，也不采集摄像头画面。').classes('vw-muted text-sm')
            self._privacy_status = ui.label().props('role=status').classes('vw-muted text-sm')
        with settings_card('扫描设置', icon='tune'), settings_card_body():
            self._sensitive = ui.switch(t('高灵敏模式'), value=False, on_change=self._sensitive_changed)
            ui.label('仅调整 VirusTotal 的命中判定；不改变 ClamAV 的检测规则。').classes('vw-muted text-sm')
            self._auto = ui.switch(t('自动处理'), value=False, on_change=self._auto_changed)
            ui.label('目前仅支持符合条件的 VirusTotal 手动单文件扫描。ClamAV、文件夹扫描、下载扫描和主动防御复扫不自动隔离；'
                     '不会直接删除文件。').classes('vw-muted text-sm')
            self._multicore = ui.switch(
                _text('ClamAV 多核扫描', 'ClamAV multicore scanning'), value=False, on_change=self._multicore_changed)
            ui.label(_text('默认关闭。仅适用于符合条件的手动 ClamAV 扫描，变更从下次扫描生效。',
                           'Off by default. Only applies to eligible manual ClamAV scans. '
                           'Changes take effect from the next scan.')).classes('vw-muted text-sm')
            self._boost = ui.switch(_text('让我尽情使用资源吧！！！', 'Let me use more resources!!!'),
                                    value=False, on_change=self._boost_changed)
            ui.label(_text(
                '默认关闭。激进模式会尝试提高扫描进程优先级，动态调整内存上限，目标是为系统留出 4 GiB 可用物理内存。可能影响其他程序的流畅度。'
                '仅在多核扫描开启时可用，下次快速、文件夹、自定义或全盘扫描生效，单文件不变。',
                'Off by default. Boost attempts higher CPU priority and adjusts the memory cap, which may affect other apps. It aims to leave '
                '4 GiB of physical memory available. Requires multicore scanning. Applies to the next quick, '
                'folder, custom or full scan, not single files.')).classes('vw-muted text-sm')
            self._thread_mode = ui.radio({'auto': _text('自动（默认）', 'Automatic (default)'),
                                          'custom': _text('自定义', 'Custom')}, value='auto').props('inline')
            self._thread_label = ui.label()
            self._thread_slider = ui.slider(min=1, max=self._thread_max, step=1, value=auto_limit()).props('label')
            ui.label(_text(
                '设置的是线程上限，不是 CPU 占用百分比。内存不足时始终自动降低并发，可用内存恢复后逐步增加。',
                'This limits threads, not CPU usage. Scans always reduce concurrency under memory pressure '
                'and increase it again as memory becomes available.')).classes('vw-muted text-sm')
            self._thread_status = ui.label().props('role=status').classes('vw-muted text-sm')
            self._thread_mode.on_value_change(self._threads_changed)
            self._thread_slider.on_value_change(self._threads_changed)
            self._show_threads()
            self._prefs_status = ui.label().props('role=status').classes('vw-muted text-sm')
        with ui.dialog() as self._consent, ui.card().classes('vw-card w-full max-w-md gap-3'):
            with ui.row().classes('w-full items-center justify-between'):
                ui.label('确认自动处理').classes('text-lg font-semibold')
                ui.button(icon='close', on_click=self._consent.close).props('flat round dense aria-label=关闭')
            ui.label('开启自动处理会增大误杀风险，确认开启吗？')
            with ui.row().classes('w-full justify-end gap-2'):
                ui.button(t('取消'), on_click=self._consent.close).props('flat rounded autofocus')
                ui.button('确认开启', on_click=self._confirm_auto).props('rounded unelevated color=negative')
        with ui.dialog() as self._multicore_consent, ui.card().classes('vw-card w-full max-w-md gap-3'):
            with ui.row().classes('w-full items-center justify-between'):
                ui.label(_text('确认开启 ClamAV 多核扫描', 'Enable ClamAV multicore scanning?')).classes(
                    'text-lg font-semibold')
                ui.button(icon='close', on_click=self._multicore_consent.close).props(
                    f'flat round dense aria-label="{_text("关闭", "Close")}"')
            ui.label(_text(
                '开启后，ClamAV 可以同时扫描多个文件，使用的线程数不会超过设定上限。'
                '若引擎不支持、资源不足或只扫描一个文件，会逐个扫描文件。',
                'ClamAV can scan several files at once within your thread limit. '
                'Files are scanned one at a time if the engine lacks support, '
                'resources are limited, or only one file is selected.',
            ))
            with ui.row().classes('w-full justify-end gap-2'):
                ui.button(_text('取消', 'Cancel'), on_click=self._multicore_consent.close).props('flat rounded autofocus')
                ui.button(_text('确认开启', 'Enable'), on_click=self._confirm_multicore).props('rounded unelevated')
        with settings_card('存储路径', icon='folder_open'), settings_card_body():
            ui.label('选择已有的本地文件夹，保存后从下次任务生效。留空保存即可恢复默认。').classes('vw-muted text-sm')
            self._folders = {}
            self._folder_actions = []
            for key, label, default in ((TEMP_KEY, '软件 TEMP 目录', '默认：系统指定的私有扫描区及本地 Temp'),
                                        (INSTALLER_KEY, '更新安装包目录', '默认：用户主目录下的 Downloads')):
                with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                    field = ui.input(label, placeholder=default).props('outlined clearable').classes('grow min-w-48')
                    self._folders[key] = field
                    self._folder_actions.append(ui.button('选择', icon='folder_open',
                        on_click=partial(self._choose_folder, key)).props('flat no-caps'))
                    self._folder_actions.append(ui.button('保存', icon='save',
                        on_click=partial(self._save_folder, key)).props('rounded unelevated no-caps'))
                if key == TEMP_KEY:
                    ui.label('用于扫描工作区、压缩包解压和 ClamAV 部署缓存。请选择 NTFS 分区。').classes('vw-muted text-sm')
            self._folder_status = ui.label().props('role=status').classes('text-sm break-all')
        self._developer_options = settings_card('开发者选项')
        with self._developer_options, settings_card_body():
            ui.label('「扫描详情」中已显示 ClamAV 性能诊断。关闭开发者模式即可隐藏。').classes('vw-muted text-sm')
            ui.label('只显示模拟告警，不执行实际操作。').classes('vw-muted text-sm')
            with ui.row().classes('w-full items-center gap-3'):
                self._preview_kind = ui.select(_PREVIEW_TYPES, value='defense', label='预览类型').classes('w-48')
                self._preview_button = ui.button('预览弹窗', icon='preview', on_click=self._preview)
                self._preview_button.props('rounded unelevated no-caps')
        self._toggle_developer()
        self.refresh()

    async def _choose_folder(self, key):
        if self._restricted or not self._prefs_loaded:
            return
        window = app.native.main_window
        if window is None:
            self._folder_status.set_text('请在桌面窗口中选择文件夹，或直接输入完整路径。')
            return
        try:
            paths = await window.create_file_dialog(FileDialog.FOLDER, allow_multiple=False)
            if paths and self._prefs_loaded and not self._restricted:
                self._folders[key].set_value(paths[0])
                self._folder_status.set_text('已选择，点击对应的保存按钮生效。')
        except (OSError, RuntimeError, AttributeError):
            self._folder_status.set_text('无法打开文件夹选择器，请直接输入路径。')

    def _save_folder(self, key):
        if self._restricted or not self._prefs_loaded:
            return
        field = self._folders[key]
        value = field.value or ''
        label = '软件 TEMP' if key == TEMP_KEY else '更新安装包'
        try:
            if value:
                value = validate_folder(value, temporary=key == TEMP_KEY, writable=True)
        except ValueError as exc:
            self._folder_status.set_text(f'{label}目录未保存：{exc}')
            return
        if not save_config({key: value}):
            self._folder_status.set_text('保存失败，请检查本机设置文件权限。')
            return
        field.set_value(value)
        self._folder_status.set_text(f'{label}目录已保存：{value}' if value else f'{label}目录已恢复默认。')

    def open_virustotal(self) -> None:
        """Reveal the key form when opened from the VirusTotal scan view."""
        self._virustotal.open()

    def _build_safe_browsing(self) -> None:
        self._sb_status = ui.label().props('role=status').classes('font-semibold')
        ui.label(_text(
            '启用浏览器网址检查后，桌面端会向 Google 查询网址。已保存的密钥不会显示；留空不修改。',
            'When browser URL checks are enabled, the desktop app checks URLs with Google. '
            'Saved keys are not shown. Leaving this blank keeps the existing key.',
        )).classes('vw-muted text-sm')
        # Use a native password field with no NiceGUI value binding. Submit only on
        # demand, and clear the DOM input before sending the submitted value.
        self._sb_input = ui.element('input').props(
            'type=password autocomplete=new-password spellcheck=false maxlength=256 '
            f'aria-label="{_text("新 Safe Browsing API 密钥", "New Safe Browsing API key")}"'
        ).classes('w-full max-w-lg rounded px-3 py-2 bg-transparent').style('border: 1px solid var(--vw-border)')
        submit = (f'() => {{ const field = document.getElementById("{self._sb_input.html_id}"); '
                  'if (field && !field.disabled) { const value = field.value; field.value = ""; emit(value); } }')
        with ui.row().classes('items-center gap-2 flex-wrap'):
            self._sb_save_button = ui.button(_text('保存密钥', 'Save key'), icon='save').props('rounded unelevated no-caps')
            self._sb_save_button.on('click', self._save_safe_browsing, js_handler=submit)
            self._sb_clear_button = ui.button(_text('移除密钥', 'Remove key'), on_click=self._clear_safe_browsing).props(
                'flat rounded no-caps')
        self._sb_input.on('keydown.enter', self._save_safe_browsing, js_handler=submit)

    def _can_edit_desktop(self, key: str) -> bool:
        # The close action has always been available in restricted mode.
        return self._prefs_loaded and (not self._restricted or key in (DESKTOP_CLOSE_ACTION_KEY, TRAY_ALERT_KEY))

    def _desktop_changed(self, key: str, event) -> None:
        if self._syncing_desktop:
            return
        value = event.value
        valid = (type(value) is bool if key == TRAY_ALERT_KEY else
                 isinstance(value, str) and value in _AUTOSAVE_OPTIONS[key])
        if not self._can_edit_desktop(key) or not valid:
            self._restore_desktop()
            return
        if value == self._saved_desktop[key]:
            self._pending_desktop.pop(key, None)
        else:
            self._pending_desktop[key] = value
        self._cancel_autosave()
        if key == TRAY_ALERT_KEY and key in self._pending_desktop:
            # A close-to-tray click may follow immediately.
            self._flush_desktop()
            return
        if self._pending_desktop:
            self._autosave_handle = asyncio.get_running_loop().call_later(_AUTOSAVE_DELAY, self._flush_desktop)
        status = self._close_status if key in (DESKTOP_CLOSE_ACTION_KEY, TRAY_ALERT_KEY) else self._appearance_status
        close_keys = (DESKTOP_CLOSE_ACTION_KEY, TRAY_ALERT_KEY)
        pending = any((field in close_keys) == (key in close_keys) for field in self._pending_desktop)
        status.set_text(_text('正在保存…', 'Saving…') if pending else '')

    def _cancel_autosave(self) -> None:
        if self._autosave_handle is not None:
            self._autosave_handle.cancel()
            self._autosave_handle = None

    def _restore_desktop(self) -> None:
        self._syncing_desktop = True
        try:
            for key, select in self._desktop_selects.items():
                if not select.is_deleted:
                    select.set_value(self._pending_desktop.get(key, self._saved_desktop[key]))
        finally:
            self._syncing_desktop = False

    def _flush_desktop(self) -> None:
        self._autosave_handle = None
        patch, self._pending_desktop = self._pending_desktop, {}
        if not patch:
            return
        try:
            saved = save_config(patch, strict=True) is True
        except (OSError, UnicodeError, ValueError):
            saved = False
        if saved:
            self._saved_desktop.update(patch)
        else:
            self._restore_desktop()
        failed = _text('无法保存，已恢复上次保存的设置。', 'Could not save. The last saved settings were restored.')
        if (DESKTOP_LANGUAGE_KEY in patch or DESKTOP_THEME_KEY in patch) and not self._appearance_status.is_deleted:
            self._appearance_status.set_text(_text('已保存，语言和主题将在下次启动时生效。',
                                                   'Saved. Language and theme apply after restarting.') if saved else failed)
        if (DESKTOP_CLOSE_ACTION_KEY in patch or TRAY_ALERT_KEY in patch) and not self._close_status.is_deleted:
            self._close_status.set_text(_text('关闭行为已保存。', 'Close behavior saved.') if saved else failed)

    def _set_safe_browsing_status(self, config: Mapping[str, object] | None) -> None:
        value = config.get(SAFE_BROWSING_KEY) if config is not None else None
        has_key = isinstance(value, str) and bool(value.strip())
        can_edit = config is not None and not self._restricted
        if config is None:
            self._sb_status.set_text(_text('无法读取密钥配置', 'Key configuration could not be read'))
        else:
            self._sb_status.set_text(_text('已配置', 'Configured') if has_key else _text('未配置', 'Not configured'))
        if can_edit:
            self._sb_input.props(remove='disabled')
        else:
            self._sb_input.props('disabled')
        self._sb_save_button.set_enabled(can_edit)
        self._sb_clear_button.set_enabled(can_edit and has_key)

    def _save_safe_browsing(self, event) -> None:
        if not self._prefs_loaded or self._restricted:
            return
        value = event.args
        if not isinstance(value, str) or not value.strip():
            ui.notify('请输入新密钥；留空不会修改当前配置。', type='warning')
            return
        if len(value) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in value):
            ui.notify('密钥过长或含有控制字符。', type='warning')
            return
        self._persist_safe_browsing(value.strip())

    def _clear_safe_browsing(self) -> None:
        if self._prefs_loaded and not self._restricted:
            self._persist_safe_browsing('')

    def _persist_safe_browsing(self, key: str) -> None:
        try:
            saved = save_config({SAFE_BROWSING_KEY: key}, strict=True)
        except (OSError, UnicodeError, ValueError):
            saved = False
        if saved is not True:
            ui.notify('无法保存 Safe Browsing 密钥。', type='negative')
            return
        self._set_safe_browsing_status({SAFE_BROWSING_KEY: key})
        ui.notify('Safe Browsing 密钥已保存。' if key else 'Safe Browsing 密钥已移除。', type='positive')

    def _toggle_developer(self) -> None:
        enabled = self._developer.value is True
        self._developer_options.set_visibility(enabled)
        self._preview_button.set_enabled(enabled and self._on_popup_preview is not None)
        if self._on_developer_change is not None:
            self._on_developer_change(enabled)

    def _preview(self) -> None:
        kind = self._preview_kind.value
        if (self._developer.value is True and self._on_popup_preview is not None
                and isinstance(kind, str) and kind in _PREVIEW_TYPES):
            self._on_popup_preview(kind)

    def dismiss_consent(self) -> None:
        """Close scanning prompts without saving, including when navigating away."""
        self._consent.close()
        self._multicore_consent.close()

    def _refresh_privacy(self) -> None:
        from core.privacy_monitor import read_preferences

        try:
            mic, camera = read_preferences()
        except (OSError, ValueError, RuntimeError):
            for switch in self._privacy_switches.values():
                switch.disable()
            self._privacy_status.set_text('无法读取隐私设置，请稍后重新打开设置页。')
            return
        self._privacy_syncing = True
        try:
            for device, value in (('microphone', mic), ('webcam', camera)):
                self._privacy_switches[device].set_value(value)
                self._privacy_switches[device].enable()
            self._privacy_status.set_text('')
        finally:
            self._privacy_syncing = False

    def _privacy_changed(self, device, event) -> None:
        if self._privacy_syncing or type(event.value) is not bool or not self._privacy_switches[device].enabled:
            return
        from core.privacy_monitor import save_preference

        try:
            saved = save_preference(device, event.value)
        except (OSError, ValueError, RuntimeError):
            saved = False
        if not saved:
            self._refresh_privacy()
            self._privacy_status.set_text('设置未保存，请检查当前账户的写入权限。')
        else:
            self._privacy_status.set_text('已保存。')

    def refresh(self) -> None:
        """Reload saved preferences and key presence; discard unsaved key input."""
        self.dismiss_consent()
        self._refresh_privacy()
        self._replacement.set_value('')
        if self._sb_input.client.has_socket_connection:
            self._sb_input.client.run_javascript(
                f'const field = document.getElementById("{self._sb_input.html_id}"); if (field) field.value = "";')
        try:
            config = load_config(strict=True)
        except (OSError, UnicodeError, ValueError):
            config = None
        self._prefs_loaded = config is not None
        for key, field in self._folders.items():
            field.set_value((config or {}).get(key, ''))
        for control in (*self._folders.values(), *self._folder_actions):
            control.set_enabled(self._prefs_loaded and not self._restricted)
        self._folder_status.set_text('' if self._prefs_loaded else '无法读取存储路径。')
        self._refresh_desktop(config)
        self._set_safe_browsing_status(config)
        self._saved_sensitive = config is not None and config.get(_SENSITIVE_KEY) is True
        self._saved_auto = config is not None and auto_quarantine_enabled(config)
        self._saved_multicore = config is not None and clamav_multicore_enabled(config)
        self._saved_boost = config is not None and clamav_boost_enabled(config)
        self._saved_threads = read_limit(config or {})
        # Keep a pending slider edit when navigating away and back within three seconds.
        if (self._thread_timer is None or not self._saved_multicore or self._restricted
                or self._thread_choice() == self._saved_threads):
            self._restore_threads()
        self._restore_switches()
        self._sensitive.set_enabled(self._prefs_loaded and not self._restricted)
        self._auto.set_enabled(self._prefs_loaded and not self._restricted)
        self._multicore.set_enabled(self._prefs_loaded and not self._restricted)
        if config is None:
            self._status.set_text('无法读取密钥配置')
            self._prefs_status.set_text('无法读取扫描设置，不能保存偏好。')
        else:
            self._status.set_text('已配置' if config.get('apikey', '').strip() else '未配置')
            self._prefs_status.set_text('受限模式下仅可查看扫描偏好。' if self._restricted else '')

    def _refresh_desktop(self, config: Mapping[str, object] | None) -> None:
        if config is not None or not self._saved_desktop:
            appearance = desktop_preferences_from_config(config or {})
            self._saved_desktop = {DESKTOP_LANGUAGE_KEY: appearance.locale, DESKTOP_THEME_KEY: appearance.theme,
                                   DESKTOP_CLOSE_ACTION_KEY: desktop_close_action(config or {}),
                                   TRAY_ALERT_KEY: _tray_alerts_enabled(config or {})}
        # Keep queued user edits across navigation and key saves, but never
        # turn a failed read or a programmatic refill into a write.
        self._pending_desktop = {key: value for key, value in self._pending_desktop.items()
                                 if config is not None and value != self._saved_desktop[key]}
        if not self._pending_desktop:
            self._cancel_autosave()
        self._restore_desktop()
        for key, select in self._desktop_selects.items():
            select.set_enabled(self._can_edit_desktop(key))
        pending = _text('正在保存…', 'Saving…')
        unreadable = _text('无法读取设置，不能保存。', 'Could not read settings. Changes cannot be saved.')
        appearance_pending = any(key not in (DESKTOP_CLOSE_ACTION_KEY, TRAY_ALERT_KEY) for key in self._pending_desktop)
        self._appearance_status.set_text(unreadable if config is None else pending if appearance_pending else '')
        self._close_status.set_text(unreadable if config is None else pending if {DESKTOP_CLOSE_ACTION_KEY, TRAY_ALERT_KEY} & self._pending_desktop.keys() else '')

    def _restore_switches(self) -> None:
        self._syncing_prefs = True
        try:
            self._sensitive.set_value(self._saved_sensitive)
            self._auto.set_value(self._saved_auto)
            self._multicore.set_value(self._saved_multicore)
            self._boost.set_value(self._saved_boost)
            self._boost.set_enabled(self._prefs_loaded and self._saved_multicore and not self._restricted)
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
        self._consent.close()
        if self._prefs_loaded and not self._restricted and not self._saved_auto:
            self._save_preference(AUTO_QUARANTINE_KEY, True)
            self._restore_switches()

    def _restore_threads(self) -> None:
        self._cancel_thread_save()
        self._syncing_threads = True
        try:
            self._thread_mode.set_value('custom' if self._saved_threads else 'auto')
            self._thread_slider.set_value(self._saved_threads or auto_limit())
        finally:
            self._syncing_threads = False
        self._thread_status.set_text('')
        self._show_threads()

    def _thread_choice(self) -> int | None:
        if self._thread_mode.value == 'auto':
            return 0
        value = self._thread_slider.value
        if (self._thread_mode.value == 'custom' and type(value) in (int, float)
                and 1 <= value <= self._thread_max and value == int(value)):
            return int(value)
        return None

    def _show_threads(self) -> None:
        enabled = self._prefs_loaded and self._saved_multicore and not self._restricted
        choice = self._thread_choice()
        limit = auto_limit() if choice == 0 else choice or '—'
        self._thread_label.set_text(_text(f'扫描线程上限：{limit}（本机 {self._thread_max} 个逻辑核心）',
                                          f'Thread limit: {limit} ({self._thread_max} logical CPUs)'))
        self._thread_mode.set_enabled(enabled)
        self._thread_slider.set_visibility(self._thread_mode.value == 'custom')
        self._thread_slider.set_enabled(enabled and self._thread_max > 1)

    def _cancel_thread_save(self) -> None:
        if self._thread_timer is not None:
            self._thread_timer.cancel()
            self._thread_timer = None

    def _threads_changed(self) -> None:
        if self._syncing_threads:
            return
        self._show_threads()
        self._cancel_thread_save()
        self._thread_status.set_text('')
        choice = self._thread_choice()
        if (not self._prefs_loaded or self._restricted or not self._saved_multicore
                or choice is None or choice == self._saved_threads):
            return
        self._thread_status.set_text(_text('停止调整 3 秒后自动保存。', 'Auto-saves after 3 seconds without changes.'))
        self._thread_timer = asyncio.get_running_loop().call_later(3.0, self._save_threads)

    def _save_threads(self) -> None:
        self._thread_timer = None
        if self._thread_slider.is_deleted:
            return
        choice = self._thread_choice()
        if (not self._prefs_loaded or self._restricted or not self._saved_multicore
                or choice is None or choice == self._saved_threads):
            return
        try:
            saved = save_config({THREAD_KEY: str(choice)}, strict=True)
        except (OSError, UnicodeError, ValueError):
            saved = False
        if saved is not True:
            self._restore_threads()
            self._thread_status.set_text(_text('线程设置保存失败，已恢复原值。',
                                              'Could not save thread settings. Previous value restored.'))
            return
        self._saved_threads = choice
        self._show_threads()
        self._thread_status.set_text(_text('线程设置已保存，下次扫描生效。',
                                          'Thread settings saved. They apply to the next scan.'))

    def _boost_changed(self, event) -> None:
        if self._syncing_prefs:
            return
        if (self._prefs_loaded and self._saved_multicore and not self._restricted
                and type(event.value) is bool and event.value != self._saved_boost):
            self._save_preference(CLAMAV_BOOST_KEY, event.value)
        self._restore_switches()

    def _multicore_changed(self, event) -> None:
        if self._syncing_prefs:
            return
        # Do not display an enabled preference until consent is saved.
        self._restore_switches()
        if (not self._prefs_loaded or self._restricted or type(event.value) is not bool
                or event.value == self._saved_multicore):
            return
        if event.value:
            self._multicore_consent.open()
        else:
            self._save_preference(CLAMAV_MULTICORE_KEY, False)
            self._restore_switches()

    def _confirm_multicore(self) -> None:
        if self._multicore_consent.value is not True:
            return
        self._multicore_consent.close()
        if self._prefs_loaded and not self._restricted and not self._saved_multicore:
            self._save_preference(CLAMAV_MULTICORE_KEY, True)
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
        elif key == CLAMAV_MULTICORE_KEY:
            self._saved_multicore = value
            self._restore_threads()
        elif key == CLAMAV_BOOST_KEY:
            self._saved_boost = value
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
