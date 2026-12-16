"""Active defense settings and independent local whitelist for the NiceGUI desktop."""
import asyncio
import ctypes
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from functools import partial
from threading import Event
from uuid import uuid4
from typing import Literal

from nicegui import app, run, ui
from webview import FileDialog

from core import desktop_whitelist as local_whitelist

from core.defense_control import status_for_ui as service_status
from ui.nicegui_defense_alert import service_query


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
    'pending_delete': 'Windows 防御服务正在等待删除；请稍后刷新。',
}
_SERVICE_ADMIN_REQUIRED = '安装和卸载需要管理员权限。请退出当前桌面，再右键选择“以管理员身份运行”；不会自动提权。'
_SERVICE_INSTALL_LOCATION = '请从本机固定磁盘上由管理员保护的正式发布目录运行 VirusWise；源码或普通用户可写的目录不能安装服务。'
_SERVICE_PROVISION_ACTIONS = ('install', 'uninstall')
_HISTORY_LIMIT = 32
_MAX_POLICY_ROOTS = 8
_MAX_BATCH_THRESHOLD = 512
_MAX_BATCH_SECONDS = 60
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


def _service_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _provision_blocker(action, result):
    if not isinstance(result, dict):
        return '服务状态未确认；请刷新后重试。'
    code = result.get('code')
    if code == 'pending_delete':
        return _SERVICE_ERRORS[code]
    if action == 'install' and code == 'not_installed' and result.get('ok') is False:
        return '' if getattr(sys, 'frozen', False) else _SERVICE_INSTALL_LOCATION
    if result.get('ok') is not True:
        return _SERVICE_ERRORS.get(code, '服务状态未确认；请刷新后重试。')
    if result.get('deployment_matches') is not True:
        return ('服务指向其他部署，本窗口不会修改或覆盖。' if result.get('deployment_matches') is False
                else '无法核验服务所属部署；请刷新后重试。')
    if action == 'install':
        return '当前部署已注册服务，不会重复安装。'
    if result.get('service_state') != 'stopped':
        return '请先单独停止服务，等状态显示“已停止”后再卸载。'
    return ''


def _service_action_message(action, result):
    if not isinstance(result, dict):
        return '无法确认服务操作结果；请刷新后检查。'
    code = result.get('code')
    if action == 'start' and code == 'service_error':
        number = result.get('winerror')
        detail = f'（Windows 错误 {number}）' if type(number) is int else ''
        if result.get('start_requested'):
            return f'无法确认服务是否已启动{detail}，请刷新服务状态后再试。'
        return f'启动前检查失败{detail}，尚未发送启动请求。'
    if action not in _SERVICE_PROVISION_ACTIONS:
        return {'deployment_mismatch': '服务指向其他部署，本窗口不能操作。',
                'access_denied': 'Windows 未授予当前账户此服务操作权限；未尝试自动提权。',
                'not_installed': '未安装服务。',
                'already_manual': '服务已经设为手动启动；未启动服务。',
                'manual_configured': '已设为手动启动；未启动服务。',
                'service_running': 'Windows 报告服务正在运行；已提交当前账户的桌面名单快照，未获载入或生效确认。',
                'already_running': '服务已在运行；没有提交桌面名单或重新启动。',
                'stopped': '服务已停止。', 'already_stopped': '服务已停止；未发送停止请求。',
                'desktop_baseline_empty': '桌面白名单为空；请先添加文件或录制名单，未启动服务。',
                'desktop_baseline_unreadable': '无法读取当前账户的桌面白名单；未启动服务。',
                'baseline_too_large': '桌面白名单超出启动传输上限；未启动服务。',
                'service_state_changed': '服务状态已变化；请刷新，不会自动重试。',
                'readiness_unconfirmed': '服务已启动，防护尚未确认就绪。'}.get(
                    code, ('请求成功：' if result.get('ok') else '未完成：') + str(code or 'unknown'))
    if result.get('ok') is True:
        successes = {'install': {'installed': '已安装为手动启动；本次没有启动服务。',
                                 'already_installed': '同一部署的服务已经存在，本次没有改动或启动服务。'},
                     'uninstall': {'uninstalled': '已移除服务注册；保留程序文件、白名单和防御策略。'}}
        return successes[action].get(code, '无法确认服务操作结果；请刷新后检查。')
    if code == 'pending_delete':
        return '服务正在等待删除，尚未确认卸载完成。等待 Windows 释放服务句柄后再刷新。'
    if result.get('rollback') == 'delete_requested':
        return '安装未完成，已请求回滚；请刷新确认服务已移除后再试。'
    if result.get('rollback') == 'unconfirmed':
        return '安装未完成，无法确认回滚；请检查 Windows 服务状态，不要直接重试。'
    return {'access_denied': _SERVICE_ADMIN_REQUIRED,
            'deployment_mismatch': '服务指向其他部署，本窗口不会修改或覆盖。',
            'invalid_deployment': _SERVICE_INSTALL_LOCATION,
            'service_busy': '请先单独停止服务，等状态显示“已停止”后再卸载。',
            'not_installed': '当前未安装服务；本次没有删除服务。',
            'dependency_missing': '缺少 Windows 服务组件，未完成操作。',
            'unsupported_platform': _SERVICE_ERRORS['unsupported_platform']}.get(
                code, '无法确认服务操作结果；请刷新后检查，不要直接重试。')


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


def _service_whitelist_display(result):
    prefix = '服务实际名单：'
    if not isinstance(result, dict) or result.get('ok') is not True:
        if isinstance(result, dict) and result.get('code') == 'not_installed':
            return prefix + '未安装服务，没有生效名单。'
        return prefix + '无法查询；' + _service_display(result)[0] + '。'
    if result.get('service_state') == 'stopped':
        return prefix + '服务已停止，没有生效名单。'
    if result.get('deployment_matches') is not True:
        return prefix + '无法确认该服务属于当前部署。'
    if result.get('service_state') == 'running' and result.get('baseline_source') == 'protected_boot':
        if result.get('ready') is True and result.get('readiness') == 'powershell':
            return prefix + '已验证独立开机名单；仅用于已授权账户的 PowerShell 规则防护。'
        if result.get('readiness') == 'delay_waiting':
            return prefix + '已验证独立开机名单，正在等待防护延迟结束，尚未生效。'
    return prefix + '没有可验证的生效名单；服务运行或启动中不代表名单已生效。'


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
    base, _, observer = file_state.partition('_etw_')
    label = _FILE_STATES.get(base, '未确认')
    etw = {'running': '运行中', 'degraded': '降级', 'stopped': '已停止', 'starting': '启动中'}
    if observer:
        label += ' · ETW 删除观察：' + etw.get(observer, '未确认')
    return label, _PROCESS_STATES.get(process_state, '未确认'), rows, summary


def _heading(icon, title):
    with ui.row().classes('items-center gap-2'):
        ui.icon(icon, size='21px').classes('text-primary')
        ui.label(title).classes('text-lg font-semibold')


class DefensePage:
    """Render into the current slot without claiming ownership of defense."""

    def __init__(self, *, view: Literal['settings', 'whitelist'] = 'settings',
                 restricted_reason: str | None = None, behavior=None):
        self._behavior = behavior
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
        self._service_pending_delete = False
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
                    ui.label('在 Windows 防御服务卡片启停防御，在「受保护文件（夹）」配置文件观察范围。').classes(_TEXT_STYLE)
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
            ui.label('仅显示经授权服务通道提供的文件活动汇总；手动启动不提供此历史。'
                     '汇总不显示路径、不关联进程，也不表示已拦截。').classes(_TEXT_STYLE)
            ui.label('ETW 默认仅观察。授权时先选一个已保护的测试目录，再选测试程序。其他目录不计入本次试验。'
                     '先保存并重启服务，再从管理员桌面授权一个测试程序。仅下一次命中有效，30 秒无人响应自动恢复。'
                     '事件查看器 → Windows 日志 → 应用程序：搜索“安全事件”或“ETW 观察”。').classes(_TEXT_STYLE)
            self._trial_status = ui.label('试验状态未查询').classes(_TEXT_STYLE)
            with ui.row():
                ui.button('授权一次删除试验', on_click=self._arm_trial).set_enabled(_service_admin())
                ui.button('撤销试验并释放暂停', on_click=self._cancel_trial).set_enabled(_service_admin())
            self._history_summary = ui.label().props('role=status').classes(_TEXT_STYLE)
            columns = [dict(name=key, field=key, label=label, align='left') for key, label in (
                ('time', '时间（UTC）'), ('kind', '文件活动'), ('count', '次数'))]
            self._history_table = ui.table(columns=columns, rows=[], row_key='id', pagination=10
                                           ).classes('w-full min-w-0')
            self._history_table.set_visibility(False)

    async def _trial_request(self, command):
        if not self._session_available() or not _service_admin():
            return
        activation = self._activation
        try:
            from core.delete_trial_channel import request
            text = await asyncio.to_thread(request, command)
        except Exception:
            text = '无法确认试验状态，请检查服务版本、删除监控和管理员权限。'
        if self._session_available() and activation == self._activation:
            self._trial_status.set_text('ETW 删除试验：' + text)
            if command != 'status':
                ui.notify(text, type='negative' if isinstance(command, dict) and not text.startswith('已授权一次') else 'info')

    async def _cancel_trial(self):
        await self._trial_request('cancel')

    async def _arm_trial(self):
        if not self._session_available() or not _service_admin() or not app.native.main_window:
            return
        activation = self._activation
        try:
            from core.service_file_monitor import read_file_policy
            policy = await asyncio.to_thread(read_file_policy)
            roots = policy['roots']
            if not roots or not policy['watch_delete']:
                ui.notify('请先添加测试目录、开启删除监控，保存后重启服务。')
                return
            folders = await app.native.main_window.create_file_dialog(FileDialog.FOLDER, allow_multiple=False)
            if not folders or len(folders) != 1 or not self._session_available() or activation != self._activation:
                return
            import ntpath
            root = ntpath.normcase(ntpath.normpath(folders[0]))
            if root not in roots:
                ui.notify('请选择保护列表中已保存的目录本身，不要选它的子目录。', type='negative')
                return
            selected = await app.native.main_window.create_file_dialog(FileDialog.OPEN, allow_multiple=False)
            if not selected or len(selected) != 1 or not self._session_available():
                return
            entry = await asyncio.to_thread(local_whitelist.fingerprint, selected[0], Event())
            if not entry.path.lower().endswith('.exe') or not 0 < entry.size <= 16 * 1024 * 1024:
                ui.notify('请选择不超过 16 MiB 的测试用 EXE。')
                return
            prompt = (f'仅允许对以下测试程序暂停一次：\n{entry.path}\nSHA-256: {entry.hash}\n'
                      f'测试目录：{root}\n仅使用可丢弃样本。30 秒后会恢复，删除可能继续。是否授权？')
            if not self._session_available() or self._activation != activation:
                return
            if await asyncio.to_thread(ctypes.windll.user32.MessageBoxW, 0, prompt,
                                       'VirusWise · 受控删除试验', 0x134) != 6:
                return
            if self._session_available() and self._activation == activation:
                await self._trial_request(dict(root=root, image=entry.path, digest=entry.hash))
        except Exception:
            ui.notify('无法核验试验程序或当前保护目录。', type='negative')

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
            await self._trial_request('status')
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
            ui.label('机器级策略；更改需要管理员权限。改动会自动保存，下次服务启动时生效，不会自动重启。').classes(_TEXT_STYLE)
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
            ui.label('同一进程在统计窗口内删除、修改的不同文件分别计数。确认进程身份后，任一项达标即可触发挂起，'
                     '不必等积分达到 80 分。').classes(_TEXT_STYLE)
            with ui.row().classes('flex-wrap items-center gap-3'):
                self._policy_threshold = ui.number('批量删除阈值（个）', value=5, min=1, max=_MAX_BATCH_THRESHOLD,
                                                   step=1, on_change=self._policy_changed)
                self._policy_modify_threshold = ui.number('批量修改阈值（个）', value=10, min=1, max=_MAX_BATCH_THRESHOLD,
                                                          step=1, on_change=self._policy_changed)
                self._policy_window_seconds = ui.number('统计窗口（秒）', value=1, min=1, max=_MAX_BATCH_SECONDS,
                                                        step=1, on_change=self._policy_changed)

    def _can_edit_policy(self):
        return (self._session_available() and _service_admin() and self._policy_loaded
                and not self._policy_busy and not self._service_busy)

    def _update_policy_controls(self):
        enabled = self._can_edit_policy()
        self._update_service_buttons()
        self._policy_reload.set_enabled(self._session_available() and not self._policy_busy)
        self._policy_add.set_enabled(enabled and len(self._policy_roots) + len(self._policy_files) < _MAX_POLICY_ROOTS)
        self._policy_add_file.set_enabled(enabled and len(self._policy_roots) + len(self._policy_files) < _MAX_POLICY_ROOTS)
        for control in (self._policy_delete, self._policy_modify, self._policy_threshold,
                        self._policy_modify_threshold, self._policy_window_seconds, *self._policy_remove_buttons):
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
        watch_delete, watch_modify = result.get('watch_delete'), result.get('watch_modify')
        threshold = result.get('threshold', 5)
        modify_threshold = result.get('modify_threshold', 10)
        window_seconds = result.get('window_seconds', 1)
        if (not isinstance(roots, (list, tuple)) or len(roots) > _MAX_POLICY_ROOTS
                or not isinstance(files, (list, tuple)) or len(roots) + len(files) > _MAX_POLICY_ROOTS
                or not all(isinstance(root, str) and root for root in (*roots, *files))
                or type(watch_delete) is not bool or type(watch_modify) is not bool
                or any(type(n) is not int or not 1 <= n <= _MAX_BATCH_THRESHOLD for n in (threshold, modify_threshold))
                or type(window_seconds) is not int or not 1 <= window_seconds <= _MAX_BATCH_SECONDS):
            raise ValueError('Invalid file policy')
        self._policy_roots = list(roots)
        self._policy_files = list(files)
        self._policy_syncing = True
        try:
            self._policy_delete.set_value(watch_delete)
            self._policy_modify.set_value(watch_modify)
            self._policy_threshold.set_value(threshold)
            self._policy_modify_threshold.set_value(modify_threshold)
            self._policy_window_seconds.set_value(window_seconds)
        finally:
            self._policy_syncing = False
        self._policy_saved = dict(roots=list(roots), files=list(files), watch_delete=watch_delete,
                                  watch_modify=watch_modify, threshold=threshold,
                                  modify_threshold=modify_threshold, window_seconds=window_seconds)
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
                self._policy_status.set_text('当前权限无法读取私有文件策略。' if not _service_admin()
                                             else '无法读取已保存策略；编辑已停用，请重新读取。')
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
            self._policy_status.set_text('请在 VirusWise 桌面窗口内选择本机文件或文件夹。')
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
                    self._policy_status.set_text('该路径已在列表中。')
                else:
                    (self._policy_files if file else self._policy_roots).append(root)
                    self._show_policy_roots()
                    self._policy_status.set_text('已添加，正在等待自动保存。')
        except Exception:
            if self._session_available() and self._activation == activation:
                self._policy_status.set_text('无法打开本机文件选择器。')
        finally:
            self._policy_busy = False
            if not self._closed:
                self._update_policy_controls()
                if self._activation == activation and 'paths' in locals() and paths:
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
        self._update_service_buttons()

    async def _save_policy(self):
        self._policy_timer = None
        if not self._closed:
            self._update_service_buttons()
        if (self._closed or self._restricted or not _service_admin() or not self._client.has_socket_connection
                or not self._policy_loaded or self._policy_busy):
            return
        threshold = self._policy_threshold.value
        modify_threshold = self._policy_modify_threshold.value
        window_seconds = self._policy_window_seconds.value
        watch_delete, watch_modify = self._policy_delete.value, self._policy_modify.value
        limits = ((threshold, _MAX_BATCH_THRESHOLD), (modify_threshold, _MAX_BATCH_THRESHOLD),
                  (window_seconds, _MAX_BATCH_SECONDS))
        if (any(type(n) not in (int, float) or not 1 <= n <= limit or n % 1 for n, limit in limits)
                or type(watch_delete) is not bool or type(watch_modify) is not bool):
            self._policy_status.set_text('删除和修改阈值须为 1–512 的整数，统计窗口须为 1–60 秒的整数。')
            return
        draft = dict(roots=list(self._policy_roots), files=list(self._policy_files),
                     watch_delete=watch_delete, watch_modify=watch_modify, threshold=int(threshold),
                     modify_threshold=int(modify_threshold), window_seconds=int(window_seconds))
        if draft == self._policy_saved:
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
            self._service_list = ui.label('服务实际名单：尚未查询。').props('role=status').classes(_TEXT_STYLE)
            self._service_rights = ui.label().classes(_TEXT_STYLE)
            ui.label('桌面行为积分：60 秒内删除 +25、修改 +10、系统关键路径改动 +30；达到 80 分时暂时挂起已核实的进程。开机名单独立。').classes(_TEXT_STYLE)
            if self._behavior is not None:
                ui.label().classes(_TEXT_STYLE).bind_text_from(self._behavior, 'status')
            ui.label('安装为手动启动，不会启动服务。卸载前需先明确停止，只移除当前部署的服务注册。').classes(_TEXT_STYLE)
            self._service_provision_status = ui.label().classes(_TEXT_STYLE)
            self._service_action_status = ui.label().props('role=status').classes(_TEXT_STYLE)
            self._service_buttons = {}
            with ui.row().classes('flex-wrap gap-2'):
                for action, label in (('install', '安装服务'), ('uninstall', '卸载服务'),
                                      ('enable', '改为手动启动'), ('start', '启动服务'), ('stop', '停止服务')):
                    self._service_buttons[action] = ui.button(label, on_click=partial(self._service_action, action)).props(_ACTION_STYLE)
            self._update_service_buttons()

    def _allowed_service_actions(self):
        result = self._service_result
        if (not self._session_available() or self._service_busy or self._busy or not isinstance(result, dict)
                or self._service_pending_delete or result.get('code') == 'pending_delete'):
            return ()
        actions = [action for action in _SERVICE_PROVISION_ACTIONS if not _provision_blocker(action, result)]
        if actions and not _service_admin():
            actions.clear()
        if result.get('ok') is not True or result.get('deployment_matches') is not True:
            return tuple(actions)
        state, mode = result.get('service_state'), result.get('startup_mode')
        rights = result.get('control_rights', {})
        if state == 'stopped':
            if mode == 'disabled' and rights.get('enable') is True:
                actions.append('enable')
            elif (mode in ('manual', 'automatic', 'delayed', 'protection_delay')
                  and rights.get('start') is True and not self._policy_busy and self._policy_timer is None):
                actions.append('start')
        elif state in ('running', 'paused') and rights.get('stop') is True:
            actions.append('stop')
        return tuple(actions)

    def _update_service_buttons(self):
        allowed = self._allowed_service_actions()
        for action, button in self._service_buttons.items():
            button.set_enabled(action in allowed)
        result = self._service_result if isinstance(self._service_result, dict) else {}
        if self._restricted:
            hint = '当前会话不能安装或卸载 Windows 服务。'
        elif self._service_pending_delete or result.get('code') == 'pending_delete':
            hint = _SERVICE_ERRORS['pending_delete']
        elif not _service_admin():
            hint = _SERVICE_ADMIN_REQUIRED
        else:
            action = 'uninstall' if result.get('ok') is True else 'install'
            hint = _provision_blocker(action, result)
        self._service_provision_status.set_text(hint)
        rights = result.get('control_rights', {})
        if self._restricted:
            permissions = '当前会话不允许控制服务。'
        else:
            labels = {True: '允许', False: '拒绝', None: '未确认'}
            permissions = 'Windows 服务权限：' + ' · '.join(
                f'{label} {labels[rights.get(action)]}' for action, label in
                (('start', '启动'), ('stop', '停止'), ('enable', '更改启动方式')))
        self._service_rights.set_text(permissions)

    async def _service_action(self, action):
        if action not in self._allowed_service_actions():
            return
        generation = self._activation
        provision = action in _SERVICE_PROVISION_ACTIONS
        text = {
            'install': '为当前部署安装 Windows 防御服务？只注册为手动启动，不会启动服务，也不会覆盖同名服务。',
            'uninstall': '卸载已停止的 Windows 防御服务？只移除当前部署的服务注册，不删除文件、白名单或策略。',
            'enable': '允许手动启动此服务？这不会设置开机自启，也不会启动服务。',
            'start': '用当前运行桌面的 Windows 账户名单快照启动服务？此方式仅观察，不启用实时放行，也不改开机名单。',
            'stop': '停止服务？后台文件和进程监控将停止。',
        }[action]
        self._service_busy = True
        self._update_controls()
        try:
            with ui.dialog() as dialog, ui.card():
                ui.label(text).classes(_TEXT_STYLE)
                with ui.row():
                    ui.button('取消', on_click=lambda: dialog.submit(False)).props('flat autofocus')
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
            if provision:
                current = await run.io_bound(service_status)
                if not self._session_available() or generation != self._activation:
                    return
                if isinstance(current, dict) and current.get('code') == 'pending_delete':
                    self._service_pending_delete = True
                blocker = _SERVICE_ADMIN_REQUIRED if not _service_admin() else _provision_blocker(action, current)
                if blocker:
                    self._service_action_status.set_text(blocker)
                    return
                work = (partial(defense_control.install, mode='manual', allow_system_effects=True)
                        if action == 'install' else partial(defense_control.uninstall, allow_system_effects=True))
            else:
                operation = {'enable': defense_control.enable_for_ui, 'start': defense_control.start_for_ui,
                             'stop': defense_control.stop_for_ui}[action]
                work = partial(operation, allow_system_effects=True)
            self._service_action_status.set_text('正在请求 Windows…')
            result = await run.io_bound(work)
            if isinstance(result, dict) and result.get('code') == 'pending_delete':
                self._service_pending_delete = True
            if not self._closed:
                self._service_action_status.set_text(_service_action_message(action, result))
        except (ImportError, OSError, RuntimeError, ValueError, AttributeError):
            if not self._closed:
                self._service_action_status.set_text('无法确认服务操作结果；请刷新后检查。')
        finally:
            try:
                if not self._closed:
                    await self.refresh()
            finally:
                self._service_busy = False
                if not self._closed:
                    self._update_controls()

    @staticmethod
    def _entry_columns():
        return [dict(name=key, label=label, field=key, align='left',
                     classes='whitespace-normal', style='overflow-wrap:anywhere;max-width:24rem')
                for key, label in (('name', '文件名'), ('path', '文件位置'),
                                   ('size', '字节数'), ('hash', 'SHA-256'))]

    def _render_whitelist(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            _heading('verified_user', '桌面本地白名单')
            ui.label('选文件、录制和移除只改当前 Windows 账户的桌面名单。手动启动会提交当时已保存的快照，'
                     '不会即时更新运行中的服务、发布开机名单或改变扫描结果。').classes(_TEXT_STYLE)
            ui.label('当前会话不能修改名单。' if self._restricted else
                     '普通权限可编辑本人名单；服务操作权限由 Windows 单独判定。').classes(_TEXT_STYLE)
            self._service_list = ui.label('服务实际名单：尚未查询。').props('role=status').classes(_TEXT_STYLE)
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
        self._refresh_button.set_enabled(idle and not self._service_busy)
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
        """Update local snapshots and query SCM without changing the service."""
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
                if not self._closed:
                    self._service_list.set_text('服务实际名单：正在查询…')
                    result = await run.io_bound(service_status)
                    if not self._closed:
                        self._service_list.set_text(_service_whitelist_display(result))
                return

            self._service.set_text('正在查询…')
            self._service_info.set_text('')
            self._service_list.set_text('服务实际名单：正在查询…')
            result = await run.io_bound(service_status)
            if not self._closed:
                self._service_result = result
                if isinstance(result, dict) and result.get('code') == 'pending_delete':
                    self._service_pending_delete = True
                elif (self._service_pending_delete and isinstance(result, dict)
                      and result.get('code') == 'not_installed' and result.get('ok') is False):
                    self._service_pending_delete = False
                    self._service_action_status.set_text('已确认服务不再注册。')
                self._update_service_buttons()
                display_result = dict(ok=False, code='pending_delete') if self._service_pending_delete else result
                message, detail = _service_display(display_result)
                self._service.set_text(message)
                self._service_info.set_text(detail)
                self._service_list.set_text(_service_whitelist_display(display_result))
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
