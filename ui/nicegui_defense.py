"""Active defense settings and separate read-only whitelist diagnostics for the NiceGUI desktop."""
from collections.abc import Mapping
from typing import Literal

from nicegui import run, ui

from core.defense_control import status as service_status
from utils.config import load_config, save_config
from utils.whitelist import load_whitelist


_RETRY_KEY = 'ad_clamav_retry_mode'
_DEFAULT_RETRY_MODE = 'notify_only'
_RETRY_LABELS = {_DEFAULT_RETRY_MODE: '仅提示失败', 'retry_once': '自动重试一次'}
_CONFIG_FLAGS = (
    ('ad_enabled', '主动防御启动偏好'),
    ('delete_protection', '删除保护'),
    ('modify_protection', '修改保护'),
)
_RELEASE_FLAGS = (
    ('wl_by_name', '文件名相同放行'),
    ('wl_by_hash', '文件哈希相同放行（SHA-256）'),
)
_ACTION_STYLE = 'outline rounded no-caps'
_TEXT_STYLE = 'vw-muted text-sm w-full min-w-0'
_SERVICE_STATES = {
    'stopped': 'Windows 防御服务已停止',
    'start_pending': 'Windows 防御服务正在启动',
    'stop_pending': 'Windows 防御服务正在停止',
    'continue_pending': 'Windows 防御服务正在继续运行',
    'pause_pending': 'Windows 防御服务正在暂停',
    'paused': 'Windows 防御服务已暂停',
}
_SERVICE_ERRORS = {
    'not_installed': '未安装 Windows 防御服务',
    'unsupported_platform': 'Windows 防御服务仅在 Windows 上可用',
    'dependency_missing': '缺少 Windows 服务查询组件',
    'access_denied': '当前账户没有查询 Windows 防御服务的权限',
}
_STARTUP_MODES = {
    'manual': '手动', 'automatic': '自动', 'delayed': 'Windows 延迟自启',
    'protection_delay': '启动后延迟开启防护', 'disabled': '禁用',
}


def clamav_retry_mode(config: Mapping[str, object]) -> str:
    """Return a supported preference, defaulting to notification only."""
    mode = config.get(_RETRY_KEY)
    return mode if isinstance(mode, str) and mode in _RETRY_LABELS else _DEFAULT_RETRY_MODE


def save_clamav_retry_mode(mode: str) -> bool:
    """Atomically merge just this preference; do not activate any controls."""
    if not isinstance(mode, str) or mode not in _RETRY_LABELS:
        raise ValueError('Invalid active defense ClamAV retry mode')
    return save_config({_RETRY_KEY: mode}, strict=True)


def _read_profile():
    try:
        config = load_config(strict=True)
    except (OSError, UnicodeError, ValueError):
        return None
    # Do not send the full profile (which includes credentials) to the page.
    return {key: config.get(key) for key in (
        *(key for key, _ in (*_CONFIG_FLAGS, *_RELEASE_FLAGS)), 'batch_delete_threshold', 'monitor_dirs', _RETRY_KEY,
    )}


def _read_whitelist():
    try:
        entries = load_whitelist(strict=True)
    except FileNotFoundError:
        return None, '尚无本地白名单文件。'
    except (OSError, UnicodeError, ValueError, TypeError):
        return None, '无法读取本地白名单。'
    return [
        {'id': index, 'name': item['name'], 'path': item.get('path') or '—',
         'hash': item.get('hash') or '—'}
        for index, item in enumerate(entries)
    ], None


def _service_display(result):
    unknown = '无法确认 Windows 防御服务状态'
    if not isinstance(result, dict):
        return unknown, ''
    if result.get('ok') is not True:
        return _SERVICE_ERRORS.get(result.get('code'), unknown), ''
    state = result.get('service_state')
    if state == 'running':
        if result.get('ready') is True and result.get('readiness') == 'powershell':
            message = '服务已就绪：已授权账户的 PowerShell 规则防护'
        elif result.get('readiness') == 'delay_waiting':
            message = '服务正在运行，正在等待防护延迟结束'
        else:
            message = '服务正在运行，尚未确认防护就绪'
    else:
        message = _SERVICE_STATES.get(state, unknown)
    mode = _STARTUP_MODES.get(result.get('startup_mode'), '未确认')
    cli = {True: '已启用', False: '已禁用'}.get(result.get('cli_enabled'), '未确认')
    return message, f'启动方式：{mode} · 服务 CLI：{cli}'


def _heading(icon, title):
    with ui.row().classes('items-center gap-2'):
        ui.icon(icon, size='21px').classes('text-primary')
        ui.label(title).classes('text-lg font-semibold')


def _disabled_actions(*actions):
    with ui.row().classes('w-full flex-wrap gap-2'):
        for label, icon in actions:
            # No event handler exists, even if a client re-enables the control.
            ui.button(label, icon=icon).props(_ACTION_STYLE).disable()


class DefensePage:
    """Render into the current slot without claiming ownership of defense."""

    def __init__(self, *, view: Literal['settings', 'whitelist'] = 'settings',
                 restricted_reason: str | None = None):
        if view not in ('settings', 'whitelist'):
            raise ValueError('Unknown defense view')
        self._view = view
        self._restricted = restricted_reason is not None
        self._closed = False
        self._busy = False
        self._saved_retry = None
        self._whitelist_rows = None
        self._whitelist_error = '正在读取本地白名单…'

        with ui.column().classes('w-full min-w-0 gap-4'):
            with ui.card().classes('vw-card w-full min-w-0 gap-3'):
                with ui.row().classes('w-full items-center justify-between flex-wrap gap-2'):
                    ui.label('主动防御设置' if view == 'settings' else '白名单').classes(
                        'text-lg font-semibold' if view == 'settings' else 'vw-title'
                    )
                    self._refresh_button = ui.button('刷新状态', icon='refresh', on_click=self.refresh).props(
                        'rounded unelevated no-caps'
                    )
                if self._restricted:
                    ui.label(restricted_reason or '当前会话处于受限模式。').classes(_TEXT_STYLE).style(
                        'overflow-wrap:anywhere'
                    )
                if view == 'settings':
                    self._render_preferences()
            if view == 'settings':
                self._render_service()
            else:
                self._render_whitelist()

        self._update_controls()
        self._initial_refresh = ui.timer(0.1, self.refresh, once=True)

    def _render_preferences(self):
        ui.label('无法验证当前主动防御由哪个实例管理。新版不会启动或接管防御；下列配置不代表运行状态。').classes(
            _TEXT_STYLE
        )
        _heading('tune', '本机主动防御配置（只读）')
        self._profile = ui.label('正在读取…').props('role=status').classes(_TEXT_STYLE)
        self._dirs = ui.label().classes(_TEXT_STYLE).style('white-space:pre-wrap;overflow-wrap:anywhere')
        _disabled_actions(('启用防御', 'shield'), ('停止防御', 'stop'), ('更改防御配置', 'edit'))
        ui.separator()
        _heading('manage_search', 'ClamAV 扫描失败处理方法')
        ui.label('仅为拦截确认后的离线复扫保存偏好。自动重试仅适用于可重试的超时或引擎暂忙；'
                 '不改变原拦截结果。本页仅保存偏好，不执行复扫或手动重试，也不影响手动或下载扫描。').classes(_TEXT_STYLE)
        with ui.row().classes('w-full items-center flex-wrap gap-2'):
            self._retry_choice = ui.select(_RETRY_LABELS, label='失败处理方法', on_change=self._retry_changed
                                           ).props('outlined dense').classes('w-56 max-w-full')
            self._retry_save_button = ui.button('保存复扫偏好', icon='save', on_click=self._save_retry).props(
                _ACTION_STYLE
            )
        self._retry_status = ui.label().props('role=status').classes(_TEXT_STYLE)
        ui.separator()
        _heading('rule', '白名单放行策略（只读）')
        self._release_policy = ui.label('正在读取…').props('role=status').classes(_TEXT_STYLE)
        # The legacy controls persist these flags, but no running defense or
        # service consumes them. Do not add another ineffective write control.
        ui.label('仅显示旧版保存的放行偏好；未接入可验证的放行后端，不能在此修改或放行。').classes(_TEXT_STYLE)

    def _render_service(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('settings_suggest', 'Windows 防御服务')
            self._service = ui.label('尚未查询').props('role=status').classes('font-semibold')
            self._service_info = ui.label().classes(_TEXT_STYLE)
            ui.label('以上为最近一次只读查询。服务状态不是旧版界面的所有权证明；服务操作在本页禁用。').classes(_TEXT_STYLE)
            _disabled_actions(('安装服务', 'add_circle_outline'), ('启动服务', 'play_arrow'),
                              ('停止服务', 'stop'), ('卸载服务', 'delete_outline'))

    def _render_whitelist(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('verified_user', '进程白名单')
            ui.label('仅查看本机白名单，不代表服务正在使用这一份。未验证防御所有者，不能修改。').classes(_TEXT_STYLE)
            self._search = ui.input('按名称、路径或 SHA-256 筛选', on_change=self._filter_whitelist).props(
                'outlined dense clearable'
            ).classes('w-full max-w-md')
            self._whitelist_status = ui.label(self._whitelist_error).props('role=status').classes(_TEXT_STYLE)
            self._whitelist = ui.table(
                columns=[{'name': key, 'label': label, 'field': key, 'align': 'left',
                          'classes': 'whitespace-normal', 'style': 'overflow-wrap:anywhere;max-width:32rem'}
                         for key, label in (('name', '进程名'), ('path', '文件路径'), ('hash', 'SHA-256'))],
                rows=[], row_key='id', pagination=10,
            ).props('flat bordered').classes('w-full min-w-0')
            self._whitelist.set_visibility(False)
            _disabled_actions(('记录白名单', 'playlist_add'), ('移除白名单条目', 'remove_circle_outline'))

        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('pause_circle_outline', '已挂起的进程')
            ui.label('无法读取已挂起进程：旧版和服务未提供可验证的跨进程清单。此处不表示没有挂起进程。').classes(
                _TEXT_STYLE
            )
            _disabled_actions(('放行进程', 'play_arrow'), ('加入白名单', 'playlist_add'),
                              ('结束进程', 'stop'), ('打开位置', 'folder_open'))

    def _update_controls(self):
        idle = not self._busy and not self._closed
        self._refresh_button.set_enabled(idle)
        if self._view != 'settings':
            return
        can_edit = idle and not self._restricted and self._saved_retry is not None
        self._retry_choice.set_enabled(can_edit)
        choice = self._retry_choice.value
        self._retry_save_button.set_enabled(can_edit and isinstance(choice, str)
                                            and choice in _RETRY_LABELS and choice != self._saved_retry)

    def _retry_changed(self):
        self._update_controls()

    def _show_profile(self, config):
        if config is None:
            self._profile.set_text('无法读取本机主动防御配置。')
            self._dirs.set_text('')
            self._release_policy.set_text('无法读取旧版放行偏好。')
            self._saved_retry = None
            self._retry_choice.set_value(None)
            self._retry_status.set_text('读取配置失败，不能保存偏好。')
            return
        values = [f'{label}：{"已启用" if config[key] is True else "未启用"}' for key, label in _CONFIG_FLAGS]
        values.append(f'批量删除阈值：{config["batch_delete_threshold"]}')
        self._profile.set_text(' · '.join(values))
        self._release_policy.set_text(' · '.join(
            f'{label}：{"已启用" if config[key] is True else "未启用"}' for key, label in _RELEASE_FLAGS
        ))
        dirs = config['monitor_dirs']
        self._dirs.set_text('自定义监控目录：' + ('\n' + '\n'.join(dirs) if dirs else '未配置'))
        self._saved_retry = clamav_retry_mode(config)
        self._retry_choice.set_value(self._saved_retry)
        self._retry_status.set_text('受限模式下仅可查看偏好。' if self._restricted else '')

    def _filter_whitelist(self):
        if self._closed:
            return
        rows = self._whitelist_rows
        value = self._search.value
        term = value.strip().casefold() if isinstance(value, str) else ''
        if rows is None:
            self._whitelist.rows = []
            self._whitelist.set_visibility(False)
            self._whitelist_status.set_text(self._whitelist_error)
            return
        filtered = [row for row in rows if any(term in row[key].casefold() for key in ('name', 'path', 'hash'))]
        self._whitelist.rows = filtered
        self._whitelist.set_visibility(bool(filtered))
        self._whitelist_status.set_text(
            f'显示 {len(filtered)} / {len(rows)} 项' if filtered else
            ('没有匹配项。' if rows else '本地白名单为空。')
        )

    async def refresh(self):
        """Update local snapshots and query SCM without any mutation rights."""
        if self._closed or self._busy:
            return
        self._busy = True
        self._update_controls()
        try:
            if self._view == 'whitelist':
                self._whitelist_status.set_text('正在读取本地白名单…')
                whitelist = await run.io_bound(_read_whitelist)
                if not self._closed:
                    self._whitelist_rows, self._whitelist_error = whitelist
                    self._filter_whitelist()
                return

            self._service.set_text('正在查询…')
            self._service_info.set_text('')
            profile = await run.io_bound(_read_profile)
            if self._closed:
                return
            self._show_profile(profile)
            result = await run.io_bound(service_status)
            if not self._closed:
                message, detail = _service_display(result)
                self._service.set_text(message)
                self._service_info.set_text(detail)
        finally:
            self._busy = False
            if not self._closed:
                self._update_controls()

    async def _save_retry(self):
        if self._view != 'settings' or self._closed or self._busy or self._restricted or self._saved_retry is None:
            return
        mode = self._retry_choice.value
        if not isinstance(mode, str) or mode not in _RETRY_LABELS or mode == self._saved_retry:
            return
        self._busy = True
        self._update_controls()
        try:
            saved = await run.io_bound(save_clamav_retry_mode, mode)
        except (OSError, UnicodeError, ValueError):
            saved = False
        finally:
            self._busy = False
        if not self._closed:
            if saved is True:
                self._saved_retry = mode
                self._retry_status.set_text('复扫偏好已保存。')
            else:
                self._retry_status.set_text('无法保存复扫偏好，原设置未更改。')
            self._update_controls()

    async def shutdown(self):
        """Cancel the initial timer and ignore completions after teardown."""
        if not self._closed:
            self._closed = True
            self._initial_refresh.cancel()
