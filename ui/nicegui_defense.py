"""Active defense settings and independent local whitelist for the NiceGUI desktop."""
import asyncio
from collections.abc import Mapping
from dataclasses import asdict
from datetime import datetime, timezone
from functools import partial
from threading import Event
from uuid import uuid4
from typing import Literal

from nicegui import app, run, ui
from webview import FileDialog

from core import desktop_whitelist as local_whitelist

from core.defense_control import status as service_status
from ui.nicegui_defense_alert import service_query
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
_HISTORY_LIMIT = 32
_MAX_POLICY_ROOTS = 8
_MAX_DELETE_THRESHOLD = 512
_FILE_STATES = {
    'idle': '未启动', 'observing': '正在观察', 'disabled': '未启用', 'failed': '观察失败',
    'interrupted': '观察已中断', 'closed': '已停止',
}
_PROCESS_STATES = {'monitoring': '正在监控', 'disabled': '未启用', 'failed': '监控失败'}
_FILE_EVENTS = {'deleted': '批量删除活动', 'modified': '修改活动', 'monitor_error': '文件观察中断'}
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
    detail = f'启动方式：{mode} · 服务 CLI：{cli}'
    if result.get('deployment_matches') is False:
        detail += ' · 服务指向其他部署，当前窗口只可查看状态。'
    return message, detail


def _history_display(snapshot):
    if not isinstance(snapshot, dict):
        return '未确认', '未确认', [], '无法验证防御服务或读取后台历史。'
    file_state, process_state = snapshot.get('file_state'), snapshot.get('process_state')
    events, dropped = snapshot.get('events'), snapshot.get('dropped')
    if (not isinstance(file_state, str) or not isinstance(process_state, str) or not isinstance(events, list)
            or type(dropped) is not int or dropped < 0):
        return '未确认', '未确认', [], '无法验证防御服务或读取后台历史。'
    rows = []
    for index, event in enumerate(events[:_HISTORY_LIMIT]):
        if not isinstance(event, dict):
            continue
        kind, timestamp, count = (event.get(key) for key in ('kind', 'time', 'count'))
        if not isinstance(kind, str) or type(timestamp) is not int or type(count) is not int or count < 0:
            continue
        try:
            when = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        except (OSError, OverflowError, ValueError):
            continue
        rows.append(dict(id=index, kind=_FILE_EVENTS.get(kind, '其他文件活动'), time=when, count=count))
    summary = f'显示 {len(rows)} 条近期文件事件。' if rows else '暂无文件事件。'
    summary += f' 服务报告丢弃 {dropped} 条事件。'
    if len(events) > _HISTORY_LIMIT:
        summary += f' 仅显示最近 {_HISTORY_LIMIT} 条。'
    return _FILE_STATES.get(file_state, '未确认'), _PROCESS_STATES.get(process_state, '未确认'), rows, summary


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
        self._history_timer = None
        self._history_busy = False
        self._policy_busy = False
        self._policy_loaded = False
        self._policy_timer = None
        self._policy_saved = None
        self._policy_syncing = False
        self._policy_roots = []
        self._policy_files = []
        self._service_result = None
        self._service_busy = False
        self._policy_remove_buttons = []
        self._activation = 0
        self._client = ui.context.client
        self._closed = False
        self._busy = False
        self._whitelist_rows = None
        self._whitelist_error = '尚未读取本地白名单。'
        self._active = False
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
                self._render_service()
                self._render_background()
                self._render_policy()
                from ui.nicegui_boot_baseline import render_boot_baseline

                render_boot_baseline(restricted=self._restricted)
            else:
                self._render_whitelist()

        self._update_controls()
        self._initial_refresh = ui.timer(0.1, self.refresh, once=True) if view == 'settings' else None
        self._client.on_disconnect(self.close)
        if view == 'settings' and not self._restricted:
            self._history_timer = ui.timer(5, self._refresh_history)

    def _render_preferences(self):
        _heading('tune', '旧版主动防御配置（只读）')
        ui.label('这些是旧版偏好，不控制 Windows 防御服务。').classes(_TEXT_STYLE)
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

    def _session_available(self):
        return (self._view == 'settings' and not self._closed and not self._restricted
                and self._active and self._client.has_socket_connection)

    def _render_background(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('history', '后台防御状态与文件历史')
            self._history_status = ui.label('当前会话无法查看后台历史。' if self._restricted else '尚未查询。'
                                            ).props('role=status').classes(_TEXT_STYLE)
            if self._restricted:
                return
            ui.label('仅显示服务近期的文件活动汇总。不显示路径，不关联进程，也不表示已拦截。').classes(_TEXT_STYLE)
            self._history_summary = ui.label().props('role=status').classes(_TEXT_STYLE)
            columns = [dict(name=key, field=key, label=label, align='left') for key, label in (
                ('time', '时间（UTC）'), ('kind', '文件活动'), ('count', '次数'))]
            self._history_table = ui.table(columns=columns, rows=[], row_key='id', pagination=10
                                           ).classes('w-full min-w-0')
            self._history_table.set_visibility(False)

    async def _refresh_history(self):
        if not self._session_available() or self._history_busy:
            return
        self._history_busy = True
        activation = self._activation
        try:
            try:
                from core.defense_pause_protocol import desktop_defense_history

                snapshot = await run.io_bound(service_query, desktop_defense_history)
            except (ImportError, OSError, ValueError):
                snapshot = None
            if not self._session_available() or self._activation != activation:
                return
            file_state, process_state, rows, summary = _history_display(snapshot)
            self._history_status.set_text(f'文件观察：{file_state} · 进程防御：{process_state}')
            self._history_summary.set_text(summary)
            self._history_table.rows = rows
            self._history_table.update()
            self._history_table.set_visibility(bool(rows))
        finally:
            self._history_busy = False

    async def refresh_background(self):
        if self._session_available():
            await asyncio.gather(self._refresh_history(), self._load_policy_if_needed())

    async def _load_policy_if_needed(self):
        if not self._policy_loaded:
            await self._load_policy()

    def _render_policy(self):
        with ui.expansion('受保护文件（夹）', icon='folder_special', value=False).classes('vw-card w-full min-w-0 gap-3'):
            ui.label('改动会自动保存，下次服务启动时生效。不会自动重启服务。').classes(_TEXT_STYLE)
            if self._restricted:
                ui.label('当前会话不能编辑受保护文件策略。').classes(_TEXT_STYLE)
                return
            ui.label(f'最多 {_MAX_POLICY_ROOTS} 个本地文件或文件夹。'
                     '没有文件夹或未选择任何活动时，文件观察不会启动。').classes(_TEXT_STYLE)
            self._policy_status = ui.label('尚未读取策略。').props('role=status').classes(_TEXT_STYLE)
            self._policy_root_list = ui.column().classes('w-full min-w-0 gap-1')
            with ui.row().classes('flex-wrap gap-2'):
                self._policy_add = ui.button('选择文件夹', icon='create_new_folder', on_click=self._pick_policy_root
                                             ).props(_ACTION_STYLE)
                self._policy_add_file = ui.button('选择文件', icon='description', on_click=self._pick_policy_file).props(_ACTION_STYLE)
                self._policy_reload = ui.button('重新读取（放弃未保存更改）', on_click=self._load_policy).props(_ACTION_STYLE)
            with ui.row().classes('flex-wrap items-center gap-3'):
                self._policy_delete = ui.checkbox('观察删除活动', on_change=self._policy_changed)
                self._policy_modify = ui.checkbox('观察修改活动', on_change=self._policy_changed)
                self._policy_threshold = ui.number('批量删除阈值', min=1, max=_MAX_DELETE_THRESHOLD, step=1, precision=0, on_change=self._policy_changed)

    def _can_edit_policy(self):
        return self._session_available() and self._policy_loaded and not self._policy_busy

    def _update_policy_controls(self):
        enabled = self._can_edit_policy()
        self._policy_reload.set_enabled(self._session_available() and not self._policy_busy)
        self._policy_add.set_enabled(enabled and len(self._policy_roots) + len(self._policy_files) < _MAX_POLICY_ROOTS)
        self._policy_add_file.set_enabled(enabled and len(self._policy_roots) + len(self._policy_files) < _MAX_POLICY_ROOTS)
        for control in (self._policy_delete, self._policy_modify, self._policy_threshold,
                        *self._policy_remove_buttons):
            control.set_enabled(enabled)

    def _show_policy_roots(self):
        self._policy_root_list.clear()
        self._policy_remove_buttons.clear()
        with self._policy_root_list:
            if not (self._policy_roots or self._policy_files):
                ui.label('未配置文件或文件夹。').classes(_TEXT_STYLE)
            for root in (*self._policy_roots, *self._policy_files):
                with ui.row().classes('items-center w-full min-w-0 flex-wrap gap-2'):
                    ui.label(root).classes('flex-1 min-w-0').style('overflow-wrap:anywhere')
                    self._policy_remove_buttons.append(ui.button(
                        '移除', on_click=lambda root=root: self._remove_policy_root(root)).props('flat no-caps'))

    def _apply_policy(self, result):
        if not isinstance(result, dict):
            raise ValueError('Invalid file policy')
        roots = result.get('roots')
        files = result.get('files', ())
        watch_delete, watch_modify, threshold = (result.get(key) for key in ('watch_delete', 'watch_modify', 'threshold'))
        if (not isinstance(roots, (list, tuple)) or len(roots) > _MAX_POLICY_ROOTS
                or not isinstance(files, (list, tuple)) or len(roots) + len(files) > _MAX_POLICY_ROOTS
                or not all(isinstance(root, str) and root for root in (*roots, *files))
                or type(watch_delete) is not bool or type(watch_modify) is not bool or type(threshold) is not int):
            raise ValueError('Invalid file policy')
        self._policy_roots = list(roots)
        self._policy_files = list(files)
        self._policy_syncing = True
        try:
            self._policy_delete.set_value(watch_delete)
            self._policy_modify.set_value(watch_modify)
            self._policy_threshold.set_value(threshold)
        finally:
            self._policy_syncing = False
        self._policy_saved = result
        self._show_policy_roots()
        self._policy_loaded = True

    async def _load_policy(self):
        if not self._session_available() or self._policy_busy:
            return
        if self._policy_timer is not None:
            self._policy_timer.cancel()
            self._policy_timer = None
        self._policy_busy = True
        self._update_policy_controls()
        self._policy_status.set_text('正在读取保存的文件策略…')
        try:
            from core.service_file_monitor import read_file_policy

            result = await run.io_bound(read_file_policy)
            if not self._closed:
                self._apply_policy(result)
                self._policy_status.set_text('已读取保存的文件策略。')
        except (ImportError, OSError, RuntimeError, ValueError, TypeError):
            if not self._closed:
                self._policy_loaded = False
                self._policy_status.set_text('无法读取已保存策略；编辑已停用，请重新读取。')
        finally:
            self._policy_busy = False
            if not self._closed:
                self._update_policy_controls()

    async def _pick_policy_file(self):
        await self._pick_policy_root(file=True)

    async def _pick_policy_root(self, *, file=False):
        if not self._can_edit_policy() or len(self._policy_roots) + len(self._policy_files) >= _MAX_POLICY_ROOTS:
            return
        window = app.native.main_window
        if window is None:
            self._policy_status.set_text('请在 VirusWise 桌面窗口内选择本机文件夹。')
            return
        activation = self._activation
        self._policy_busy = True
        self._update_policy_controls()
        try:
            paths = await window.create_file_dialog(FileDialog.OPEN if file else FileDialog.FOLDER, allow_multiple=False)
            if not self._session_available() or self._activation != activation:
                return
            if isinstance(paths, (tuple, list)) and len(paths) == 1 and isinstance(paths[0], str) and paths[0]:
                root = paths[0]
                if any(root.casefold() == existing.casefold() for existing in (*self._policy_roots, *self._policy_files)):
                    self._policy_status.set_text('此文件夹已在列表中。')
                else:
                    (self._policy_files if file else self._policy_roots).append(root)
                    self._show_policy_roots()
                    self._policy_status.set_text('已添加，正在等待自动保存。')
        except Exception:
            if self._session_available() and self._activation == activation:
                self._policy_status.set_text('无法打开本机文件夹选择器。')
        finally:
            self._policy_busy = False
            if not self._closed:
                self._update_policy_controls()
                if 'paths' in locals() and paths:
                    self._policy_changed()

    def _remove_policy_root(self, root):
        entries = self._policy_roots if root in self._policy_roots else self._policy_files
        if self._can_edit_policy() and root in entries:
            entries.remove(root)
            self._show_policy_roots()
            self._update_policy_controls()
            self._policy_changed()

    def _policy_changed(self, _event=None):
        if self._policy_syncing or not self._can_edit_policy():
            return
        if self._policy_timer is not None:
            self._policy_timer.cancel()
        self._policy_status.set_text('有改动，正在等待自动保存…')
        with self._client:
            self._policy_timer = ui.timer(.35, self._save_policy, once=True)

    async def _save_policy(self):
        self._policy_timer = None
        if self._closed or self._restricted or not self._client.has_socket_connection or not self._policy_loaded or self._policy_busy:
            return
        threshold = self._policy_threshold.value
        watch_delete, watch_modify = self._policy_delete.value, self._policy_modify.value
        if (type(threshold) not in (int, float) or not 1 <= threshold <= _MAX_DELETE_THRESHOLD or threshold % 1 != 0
                or type(watch_delete) is not bool or type(watch_modify) is not bool):
            self._policy_status.set_text('请输入有效的整数阈值并检查活动选项。')
            return
        draft = dict(roots=list(self._policy_roots), files=list(self._policy_files),
                     watch_delete=watch_delete, watch_modify=watch_modify, threshold=int(threshold))
        if self._policy_saved is not None and draft == {**self._policy_saved, 'files': list(self._policy_saved.get('files', ()))}:
            self._policy_status.set_text('已保存文件策略。')
            return
        self._policy_busy = True
        self._update_policy_controls()
        self._policy_status.set_text('正在验证并保存文件策略…')
        try:
            from core.service_file_monitor import save_file_policy

            result = await self._work(partial(save_file_policy, **draft))
            if not self._closed:
                self._apply_policy(result)
                self._policy_status.set_text('已保存文件策略，将在下次服务启动时生效。')
        except ValueError:
            if not self._closed:
                if self._policy_saved is not None:
                    self._apply_policy(self._policy_saved)
                self._policy_status.set_text('未保存：请检查路径和设置，已还原上次保存的值。')
        except (ImportError, OSError, RuntimeError, TypeError):
            if not self._closed:
                if self._policy_saved is not None:
                    self._apply_policy(self._policy_saved)
                self._policy_status.set_text('无法确认保存，已恢复上次保存的值。')
        finally:
            self._policy_busy = False
            if not self._closed:
                self._update_policy_controls()


    def _render_service(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('settings_suggest', 'Windows 防御服务')
            self._service = ui.label('尚未查询').props('role=status').classes('font-semibold')
            self._service_info = ui.label().classes(_TEXT_STYLE)
            ui.label('仅操作已安装且与当前部署匹配的服务。').classes(_TEXT_STYLE)
            self._service_action_status = ui.label().props('role=status').classes(_TEXT_STYLE)
            self._service_buttons = {}
            with ui.row().classes('flex-wrap gap-2'):
                for action, label in (('enable','改为手动启动'), ('start','启动服务'), ('stop','停止服务')):
                    self._service_buttons[action] = ui.button(label, on_click=partial(self._service_action, action)).props(_ACTION_STYLE)
            self._update_service_buttons()

    def _allowed_service_actions(self):
        result = self._service_result or {}
        if (not self._session_available() or self._service_busy or not result.get('ok')
                or result.get('deployment_matches') is not True):
            return ()
        state, mode = result.get('service_state'), result.get('startup_mode')
        if state == 'stopped':
            return ('enable',) if mode == 'disabled' else ('start',) if mode in ('manual', 'automatic', 'delayed', 'protection_delay') else ()
        return ('stop',) if state in ('running', 'paused') else ()

    def _update_service_buttons(self):
        allowed = self._allowed_service_actions()
        for action, button in self._service_buttons.items():
            button.set_enabled(action in allowed)

    async def _service_action(self, action):
        if action not in self._allowed_service_actions():
            return
        generation = self._activation
        text = {'enable':'允许手动启动此服务？这不会设置开机自启，也不会启动服务。',
                'start':'启动已安装的 Windows 防御服务？', 'stop':'停止服务？后台文件和进程监控将停止。'}[action]
        self._service_busy = True
        self._update_service_buttons()
        try:
            with ui.dialog() as dialog, ui.card():
                ui.label(text)
                with ui.row():
                    ui.button('取消', on_click=lambda: dialog.submit(False)).props('flat')
                    ui.button('确认', on_click=lambda: dialog.submit(True))
            try:
                async with asyncio.timeout(30):
                    confirmed = await dialog
            except TimeoutError:
                return
            finally:
                dialog.delete()
            if confirmed is not True or not self._session_available() or generation != self._activation:
                return
            from core import defense_control
            work = getattr(defense_control, action + '_for_ui')
            self._service_action_status.set_text('正在请求 Windows…')
            result = await run.io_bound(partial(work, allow_system_effects=True))
            if not self._closed:
                code = result.get('code', 'unknown')
                labels = {'deployment_mismatch':'服务指向其他部署，本窗口不能操作。',
                          'access_denied':'权限不足。', 'not_installed':'未安装服务。',
                          'readiness_unconfirmed':'服务已启动，防护尚未确认就绪。'}
                self._service_action_status.set_text(labels.get(code, ('请求成功：' if result.get('ok') else '未完成：') + code))
        except (OSError, RuntimeError, ValueError, AttributeError):
            if not self._closed:
                self._service_action_status.set_text('无法完成服务操作。')
        finally:
            self._service_busy = False
            if not self._closed:
                await self.refresh()
                self._update_service_buttons()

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
        else:
            self._update_service_buttons()
            if not self._restricted:
                self._update_policy_controls()

    def set_active(self, active):
        if self._active != active:
            self._activation += 1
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
                self._service_result = result
                self._update_service_buttons()
                message, detail = _service_display(result)
                self._service.set_text(message)
                self._service_info.set_text(detail)
            await self.refresh_background()
        finally:
            self._busy = False
            if not self._closed:
                self._update_controls()

    def close(self):
        if not self._closed:
            self._closed = True
            self._cancel()
            if self._policy_timer is not None:
                self._policy_timer.cancel()
                self._policy_timer = None
            if self._initial_refresh is not None:
                self._initial_refresh.cancel()
            if self._history_timer is not None:
                self._history_timer.cancel()

    async def shutdown(self):
        self.close()
        if self._worker is not None:
            await asyncio.gather(asyncio.shield(self._worker), return_exceptions=True)
