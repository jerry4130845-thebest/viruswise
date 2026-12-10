"""Active defense settings and independent local whitelist for the NiceGUI desktop."""
import asyncio
from collections.abc import Mapping
from dataclasses import asdict
from threading import Event
from uuid import uuid4
from typing import Literal

from nicegui import app, run, ui
from webview import FileDialog

from core import desktop_whitelist as local_whitelist

from core.defense_control import status as service_status
from utils.config import load_config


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
        self._client = ui.context.client
        self._closed = False
        self._busy = False
        self._whitelist_rows = None
        self._whitelist_error = '尚未读取本地白名单。'
        self._active = view == 'settings'
        self._operation = None
        self._worker = None
        self._decision = None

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
        self._initial_refresh = ui.timer(0.1, self.refresh, once=True) if view == 'settings' else None
        if view == 'whitelist':
            self._client.on_disconnect(self.close)
        if self._runtime is not None:
            self._client.on_disconnect(self._invalidate_observation)
            self._observation_timer = ui.timer(0.5, self._refresh_observation)
            self._refresh_observation()

    def _render_preferences(self):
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
            ui.label('仅观察保存的目录活动，不改变服务或配置。无法确认事件关联进程，'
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
            ui.label('本页不会安装、启动、停止或卸载服务。').classes(_TEXT_STYLE)
            _disabled_actions(('安装服务', 'add_circle_outline'), ('启动服务', 'play_arrow'),
                              ('停止服务', 'stop'), ('卸载服务', 'delete_outline'))

    @staticmethod
    def _entry_columns():
        return [dict(name=key, label=label, field=key, align='left',
                     classes='whitespace-normal', style='overflow-wrap:anywhere;max-width:24rem')
                for key, label in (('name', '文件名'), ('path', '文件位置'),
                                   ('size', '字节数'), ('hash', 'SHA-256'))]

    def _render_whitelist(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('verified_user', '桌面本地白名单')
            ui.label('仅保存本机记录，不会发布到防御服务、信任扫描命中或放行任何行为。').classes(_TEXT_STYLE)
            ui.label('实时放行策略未确认；默认不放行。').classes(_TEXT_STYLE)
            self._search = ui.input('按名称、路径或 SHA-256 筛选', on_change=self._filter_whitelist).props(
                'outlined dense clearable').classes('w-full max-w-md')
            self._whitelist_status = ui.label(self._whitelist_error).props('role=status').classes(_TEXT_STYLE)
            self._whitelist = ui.table(columns=self._entry_columns(), rows=[], row_key='id', pagination=10,
                                       selection='single', on_select=lambda _: self._update_controls()
                                       ).props('flat bordered').classes('w-full min-w-0')
            self._whitelist.set_visibility(False)
            self._notice = ui.label().props('role=status').classes(_TEXT_STYLE)
            with ui.row().classes('flex-wrap gap-2'):
                self._pick_button = ui.button('手动选文件', icon='file_open', on_click=self._pick).props(_ACTION_STYLE)
                self._record_button = ui.button('录制 30 秒', icon='playlist_add', on_click=self._record).props(_ACTION_STYLE)
                self._legacy_button = ui.button('核验旧名单', icon='history', on_click=self._legacy).props(_ACTION_STYLE)
                self._remove_button = ui.button('移除选中项', icon='remove_circle_outline',
                                                on_click=self._remove).props(_ACTION_STYLE)
                self._cancel_button = ui.button('取消当前任务', icon='close', on_click=self._cancel).props(_ACTION_STYLE)

    def _can_change(self):
        return (not self._closed and not self._restricted and self._active
                and self._whitelist_rows is not None and self._client.has_socket_connection)

    def _selected_entry(self):
        selected = self._whitelist.selected
        if len(selected) == 1 and isinstance(selected[0], dict) and self._whitelist_rows is not None:
            key = selected[0].get('id')
            if isinstance(key, str):
                return self._whitelist_rows.get(key)
        return None

    def _update_controls(self):
        idle = not self._busy and not self._closed
        self._refresh_button.set_enabled(idle)
        if self._view == 'whitelist':
            enabled = idle and self._can_change()
            for button in (self._pick_button, self._record_button, self._legacy_button):
                button.set_enabled(enabled)
            self._remove_button.set_enabled(enabled and self._selected_entry() is not None)
            self._cancel_button.set_visibility(self._operation is not None)
            self._cancel_button.set_enabled(self._operation is not None and not self._operation.is_set())

    def set_active(self, active):
        self._active = active
        if not active:
            self._cancel()
        if not self._closed:
            self._update_controls()

    def _cancel(self):
        if self._operation is not None:
            self._operation.set()
            if self._decision is not None:
                self._decision.submit(False)
            if not self._closed:
                self._update_controls()

    async def _work(self, fn, *args):
        worker = self._worker = asyncio.create_task(asyncio.to_thread(fn, *args))
        try:
            return await asyncio.shield(worker)
        finally:
            if worker.done():
                self._worker = None

    async def _confirm_entries(self, message, action, entries=()):
        with ui.dialog() as decision, ui.card().classes('vw-card gap-3 w-full max-w-4xl'):
            ui.label(message).classes(_TEXT_STYLE)
            if entries:
                ui.table(columns=self._entry_columns(), rows=[dict(id=i, **asdict(e)) for i, e in enumerate(entries)],
                         row_key='id', pagination=8).classes('w-full min-w-0')
            with ui.row().classes('w-full justify-end'):
                ui.button('取消', on_click=lambda: decision.submit(False)).props('flat autofocus no-caps')
                ui.button(action, on_click=lambda: decision.submit(True)).props('no-caps')
        self._decision = decision
        try:
            async with asyncio.timeout(120):
                return (await decision) is True
        except TimeoutError:
            return False
        finally:
            self._decision = None
            decision.delete()

    async def _pick(self):
        await self._change_list('pick')

    async def _record(self):
        await self._change_list('record')

    async def _legacy(self):
        await self._change_list('legacy')

    async def _remove(self):
        entry = self._selected_entry()
        if entry is not None:
            await self._change_list('remove', entry)

    async def _change_list(self, mode, entry=None):
        if self._busy or not self._can_change():
            return
        cancel = self._operation = Event()
        self._busy = True
        self._notice.set_text('')
        self._update_controls()

        def available():
            return self._can_change() and not cancel.is_set()

        try:
            if mode == 'remove':
                if await self._confirm_entries('移除这条记录？不会删除文件。', '确认移除', (entry,)) and available():
                    entries = await self._work(local_whitelist.remove_entry, entry, cancel)
                    if not self._closed:
                        self._set_entries(entries)
                        self._notice.set_text('已移除白名单条目。')
                return
            skipped, limited = 0, False
            if mode == 'pick':
                window = app.native.main_window
                if window is None:
                    self._notice.set_text('请在 VirusWise 桌面窗口里选择本机文件。')
                    return
                selected = await window.create_file_dialog(FileDialog.OPEN, allow_multiple=False)
                if not available() or not isinstance(selected, (list, tuple)) or len(selected) != 1:
                    return
                self._notice.set_text('正在读取文件并计算 SHA-256…')
                candidates = (await self._work(local_whitelist.fingerprint, selected[0], cancel),)
            elif mode == 'record':
                if not await self._confirm_entries('仅在已知干净的环境中录制。将观察 30 秒内可读取的进程文件；这不是扫描。',
                                                   '开始录制') or not available():
                    return
                self._notice.set_text('正在录制进程文件（30 秒）…')
                candidates, skipped, limited = await self._work(local_whitelist.record_candidates, cancel)
            else:
                if not await self._confirm_entries('核验旧版记录中的名称、路径和摘要？不会修改旧名单或服务。',
                                                   '开始核验') or not available():
                    return
                self._notice.set_text('正在核验旧记录…')
                candidates, skipped, limited = await self._work(local_whitelist.legacy_candidates, cancel)
            if not available():
                return
            detail = f' 跳过 {skipped} 项；可手动重新添加。' if skipped else ''
            if limited:
                detail += ' 已达到处理上限；其余未核验。'
            if not candidates:
                self._notice.set_text('没有可保存的候选项。' + detail)
                return
            self._notice.set_text('请确认要保存的记录。')
            if not await self._confirm_entries(f'将以下 {len(candidates)} 项记录保存到桌面白名单？' + detail,
                                               '确认保存', candidates) or not available():
                if available():
                    self._notice.set_text('已取消，未保存。')
                return
            self._notice.set_text('正在重新核验并保存…')
            entries, added, changed = await self._work(local_whitelist.add_entries, candidates, cancel)
            if not self._closed:
                self._set_entries(entries)
                message = f'已新增 {added} 项。' if added else ('未保存任何候选项。' if changed else '记录已存在。')
                if changed:
                    message += f' {changed} 项已变化或无法复核，未保存。'
                self._notice.set_text(message + detail)
        except asyncio.CancelledError:
            cancel.set()
            raise
        except Exception:
            if not self._closed and not cancel.is_set():
                self._notice.set_text({'remove': '移除失败：条目已变化、配置不可写或无法读取；请刷新后重试。',
                                       'pick': '添加失败：文件不受支持、已变化或无法读取或保存。',
                                       'record': '录制或保存失败；当前白名单未被更改。',
                                       'legacy': '旧名单核验或保存失败；可尝试手动重新添加。'}[mode])
        finally:
            self._busy = False
            self._operation = None
            if not self._closed:
                if cancel.is_set() and self._worker is None:
                    self._notice.set_text('任务已取消；若已开始保存，请刷新确认结果。')
                self._update_controls()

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

    def _set_entries(self, entries):
        self._whitelist_rows = {uuid4().hex: entry for entry in entries}
        self._filter_whitelist()

    def _filter_whitelist(self):
        if self._closed:
            return
        rows = self._whitelist_rows
        value = self._search.value
        term = value.strip().casefold() if isinstance(value, str) else ''
        filtered = [dict(id=key, **asdict(entry)) for key, entry in (rows or {}).items()
                    if any(term in field.casefold() for field in (entry.name, entry.path, entry.hash))]
        self._whitelist.selected = []
        self._whitelist.rows = filtered
        self._whitelist.set_visibility(bool(filtered))
        self._whitelist_status.set_text(
            self._whitelist_error if rows is None else f'显示 {len(filtered)} / {len(rows)} 项' if filtered else
            ('没有匹配项。' if rows else '还没有白名单。'))
        self._update_controls()

    async def refresh(self):
        """Update local snapshots and query SCM without any mutation rights."""
        if self._closed or self._busy:
            return
        self._busy = True
        self._update_controls()
        try:
            if self._view == 'whitelist':
                self._whitelist_status.set_text('正在读取本地白名单…')
                try:
                    entries = await run.io_bound(local_whitelist.load_entries)
                except (OSError, ValueError, TypeError, RecursionError):
                    if not self._closed:
                        self._whitelist_rows = None
                        self._whitelist_error = '无法读取本地白名单；不会覆盖现有记录。'
                        self._filter_whitelist()
                else:
                    if not self._closed:
                        self._set_entries(entries)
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

    def close(self):
        if not self._closed:
            self._closed = True
            self._cancel()
            if self._initial_refresh is not None:
                self._initial_refresh.cancel()
            self._invalidate_observation()
            if self._observation_timer is not None:
                self._observation_timer.cancel()

    async def shutdown(self):
        self.close()
        if self._worker is not None:
            await asyncio.gather(asyncio.shield(self._worker), return_exceptions=True)
