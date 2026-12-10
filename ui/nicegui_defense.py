"""Active defense settings and separate read-only whitelist diagnostics for the NiceGUI desktop."""
import asyncio
from collections.abc import Mapping
from typing import Literal

from nicegui import run, ui

from core.defense_control import status as service_status
from utils.config import load_config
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
_OBSERVATION_STATES = {
    'idle': '目录观察未启动', 'starting': '正在启动目录观察…',
    'observing': '正在观察目录活动（不拦截）',
    'settings_required': '无法启动：需保存 1–8 个本地固定磁盘的有效子目录及活动规则。',
    'interrupted': '目录观察已中断；旧提醒已经作废。',
    'failed': '目录观察未能启动或完全停止。',
    'closed': '桌面会话已断开，请重新启动桌面以继续观察。',
}
_STARTUP_MODES = {
    'manual': '手动', 'automatic': '自动', 'delayed': 'Windows 延迟自启',
    'protection_delay': '启动后延迟开启防护', 'disabled': '禁用',
}


def clamav_retry_mode(config: Mapping[str, object]) -> str:
    """Return a supported preference, defaulting to notification only."""
    mode = config.get(_RETRY_KEY)
    return mode if isinstance(mode, str) and mode in _RETRY_LABELS else _DEFAULT_RETRY_MODE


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
                 restricted_reason: str | None = None, runtime=None):
        if view not in ('settings', 'whitelist'):
            raise ValueError('Unknown defense view')
        self._view = view
        self._restricted = restricted_reason is not None
        self._runtime = runtime if view == 'settings' and not self._restricted else None
        self._observation_timer = None
        self._observation_busy = False
        self._pause_busy = False
        self._client = ui.context.client if self._runtime is not None else None
        self._closed = False
        self._busy = False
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
                if self._runtime is not None:
                    self._render_observation()
                self._render_service()
            else:
                self._render_whitelist()

        self._update_controls()
        self._initial_refresh = ui.timer(0.1, self.refresh, once=True)
        if self._runtime is not None:
            self._client.on_disconnect(self._invalidate_observation)
            self._observation_timer = ui.timer(0.5, self._refresh_observation)
            self._refresh_observation()

    def _render_preferences(self):
        ui.label('当前防御由哪个实例管理尚未确认。此处仅展示本机保存的配置。').classes(
            _TEXT_STYLE
        )
        _heading('tune', '本机主动防御配置（只读）')
        self._profile = ui.label('正在读取…').props('role=status').classes(_TEXT_STYLE)
        self._dirs = ui.label().classes(_TEXT_STYLE).style('white-space:pre-wrap;overflow-wrap:anywhere')
        _disabled_actions(('启用防御', 'shield'), ('停止防御', 'stop'), ('更改防御配置', 'edit'))
        ui.separator()
        _heading('manage_search', '拦截后复扫（未开放）')
        ui.label('当前版本不会自动复扫或重试。已有偏好保留，不会改动。').classes(_TEXT_STYLE)
        self._retry_status = ui.label().props('role=status').classes(_TEXT_STYLE)
        ui.separator()
        _heading('rule', '白名单放行策略（只读）')
        self._release_policy = ui.label('正在读取…').props('role=status').classes(_TEXT_STYLE)
        # The legacy controls persist these flags, but no running defense or
        # service consumes them. Do not add another ineffective write control.
        ui.label('仅显示旧版保存的放行偏好；未接入可验证的放行后端，不能在此修改或放行。').classes(_TEXT_STYLE)

    def _render_observation(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('visibility', '本次桌面会话的目录观察')
            self._observation_status = ui.label().props('role=status').classes('font-semibold')
            ui.label('仅观察保存的目录活动，不改变服务或配置。无法确认唯一防御所有者或事件关联进程，'
                     '因此不可拦截、放行、处置或执行拦截后复扫。').classes(_TEXT_STYLE)
            with ui.row().classes('w-full flex-wrap gap-2'):
                self._observe_button = ui.button('开始观察', icon='visibility', on_click=self._start_observation
                                                 ).props(_ACTION_STYLE)
                self._stop_observe_button = ui.button('停止观察', icon='stop', on_click=self._stop_observation
                                                      ).props(_ACTION_STYLE)

    def _refresh_observation(self):
        if self._closed or self._runtime is None:
            return
        state = self._runtime.status()
        self._observation_status.set_text(_OBSERVATION_STATES.get(state, '无法确定目录观察状态'))
        idle = not self._observation_busy and self._client.has_socket_connection
        self._observe_button.set_enabled(idle and state not in ('starting', 'observing', 'closed'))
        self._stop_observe_button.set_enabled(idle and state in ('observing', 'interrupted', 'failed'))

    async def _start_observation(self):
        await self._change_observation(start=True)

    async def _stop_observation(self):
        await self._change_observation(start=False)

    async def _change_observation(self, *, start):
        if (self._runtime is None or self._closed or self._observation_busy or
                not self._client.has_socket_connection):
            return
        self._observation_busy = True
        self._refresh_observation()
        try:
            await run.io_bound(self._runtime.start if start else self._runtime.stop)
        finally:
            self._observation_busy = False
            self._refresh_observation()

    def _invalidate_observation(self):
        if self._runtime is not None:
            self._runtime.invalidate()

    def _render_service(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('settings_suggest', 'Windows 防御服务')
            self._service = ui.label('尚未查询').props('role=status').classes('font-semibold')
            self._service_info = ui.label().classes(_TEXT_STYLE)
            ui.label('本页不会安装、启动、停止或卸载服务。只能恢复经过核验的本次挂起。').classes(_TEXT_STYLE)
            if self._runtime is not None:
                self._pause_button = ui.button('查看当前挂起', icon='pause_circle_outline',
                                               on_click=self._inspect_service_pause).props(_ACTION_STYLE)
                self._pause_status = ui.label().props('role=status').classes(_TEXT_STYLE)
            _disabled_actions(('安装服务', 'add_circle_outline'), ('启动服务', 'play_arrow'),
                              ('停止服务', 'stop'), ('卸载服务', 'delete_outline'))

    def _can_request_pause(self):
        return (not self._closed and self._runtime is not None and self._client.has_socket_connection)

    async def _inspect_service_pause(self):
        if not self._can_request_pause() or self._pause_busy:
            return
        from core.defense_pause_protocol import desktop_pause_request

        self._pause_busy = True
        self._pause_button.disable()
        try:
            reply = await run.io_bound(desktop_pause_request)
            if not self._can_request_pause():
                return
            if not isinstance(reply, bytes) or not reply.startswith(b'VW1 pending '):
                self._pause_status.set_text('没有可处置的挂起，或无法验证防御服务。')
                return
            event_id = reply.removeprefix(b'VW1 pending ').decode('ascii')
            with ui.dialog() as decision, ui.card():
                ui.label('Windows 防御服务暂时挂起了一个 PowerShell 进程。')
                ui.label('可以立即恢复本次挂起。此操作不修改规则或白名单。')
                with ui.row():
                    ui.button('不操作', on_click=lambda: decision.submit(False)).props('flat')
                    ui.button('恢复本次', on_click=lambda: decision.submit(True))
            try:
                confirmed = await asyncio.wait_for(decision, timeout=30)
            except TimeoutError:
                return
            finally:
                decision.delete()
            if confirmed is not True or not self._can_request_pause():
                return
            reply = await run.io_bound(desktop_pause_request, event_id)
            if self._can_request_pause():
                self._pause_status.set_text('已恢复本次进程。' if reply == b'VW1 resumed' else
                                            '未确认恢复：事件可能已经结束或服务不可用。')
        finally:
            self._pause_busy = False
            if self._can_request_pause():
                self._pause_button.enable()

    def _render_whitelist(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('verified_user', '进程白名单')
            ui.label('本机白名单（只读）。服务当前使用的名单尚未确认。').classes(_TEXT_STYLE)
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
            ui.label('当前无法从旧版界面或后台服务读取挂起进程。').classes(
                _TEXT_STYLE
            )
            _disabled_actions(('放行进程', 'play_arrow'), ('加入白名单', 'playlist_add'),
                              ('结束进程', 'stop'), ('打开位置', 'folder_open'))

    def _update_controls(self):
        idle = not self._busy and not self._closed
        self._refresh_button.set_enabled(idle)

    def _show_profile(self, config):
        if config is None:
            self._profile.set_text('无法读取本机主动防御配置。')
            self._dirs.set_text('')
            self._release_policy.set_text('无法读取旧版放行偏好。')
            self._retry_status.set_text('无法读取原复扫偏好。')
            return
        values = [f'{label}：{"已启用" if config[key] is True else "未启用"}' for key, label in _CONFIG_FLAGS]
        values.append(f'批量删除阈值：{config["batch_delete_threshold"]}')
        self._profile.set_text(' · '.join(values))
        self._release_policy.set_text(' · '.join(
            f'{label}：{"已启用" if config[key] is True else "未启用"}' for key, label in _RELEASE_FLAGS
        ))
        dirs = config['monitor_dirs']
        self._dirs.set_text('自定义监控目录：' + ('\n' + '\n'.join(dirs) if dirs else '未配置'))
        self._retry_status.set_text(f'保留的偏好：{_RETRY_LABELS[clamav_retry_mode(config)]}')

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

    async def shutdown(self):
        """Cancel the initial timer and ignore completions after teardown."""
        if not self._closed:
            self._closed = True
            self._initial_refresh.cancel()
            self._invalidate_observation()
            if self._observation_timer is not None:
                self._observation_timer.cancel()
