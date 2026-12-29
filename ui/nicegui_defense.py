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
from ui.nicegui_selfcheck import file_modes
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
    'idle': '尚未开始观察', 'observing': '正在观察', 'disabled': '未启用', 'failed': '观察失败',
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
                'service_running': '服务已启动。已提交当前账户的白名单，尚未确认是否生效。',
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


def display_service_status(*, include_history=False):
    """Keep live file protection separate from boot whitelist readiness."""
    result = service_status()
    if (not isinstance(result, dict) or result.get('ok') is not True
            or result.get('deployment_matches') is not True or result.get('service_state') != 'running'
            or result.get('readiness') == 'delay_waiting'
            or (not include_history and result.get('readiness') == 'powershell')):
        return result
    try:
        from core.defense_pause_protocol import desktop_defense_history
        history = service_query(desktop_defense_history)
    except (ImportError, OSError, ValueError, RuntimeError):
        return result
    if not isinstance(history, dict):
        return result
    state = history.get('file_state', '')
    result = dict(result, file_state=state, process_state=history.get('process_state'))
    mode, off, pending = file_modes(state)
    flags = {'d': '批量删除', 'm': '批量修改', 'dm': '批量删除和修改'}.get(mode)
    if state.startswith('observing_etw_running') and flags and not pending:
        return dict(result, file_guard_active=flags)
    if state.startswith(('observing_etw_degraded', 'observing_etw_audit', 'observing_etw_blocked', 'interrupted')):
        remaining = {'d': '删除', 'm': '修改', 'dm': '删除和修改'}.get(mode)
        note = f'仍可暂停批量{remaining}' if remaining else '未确认批量暂停可用'
        phase = state.partition('_etw_')[2].split('_')[0]
        label = {'audit': '部分审计记录缺失', 'blocked': '关键审计失败，相关处置已停用'}.get(phase, '文件采集异常')
        return dict(result, monitor_note=label + '，' + note, file_impaired=True)
    if state.startswith('failed'):
        return dict(result, monitor_note='文件监控启动失败')
    if off:
        return dict(result, monitor_note='文件仅观察，未启用批量暂停')
    if state.startswith('observing_etw_stopped'):
        return dict(result, monitor_note='批量暂停不可用')
    if state.startswith('observing'):
        return dict(result, monitor_note='文件监控中，尚未确认批量暂停可用')
    if history.get('process_state') == 'monitoring':
        return dict(result, monitor_note='正在监控进程活动')
    return result


def _service_display(result):
    unknown = '无法确认 Windows 防御服务状态'
    if not isinstance(result, dict):
        return unknown, ''
    if result.get('ok') is not True:
        return _SERVICE_ERRORS.get(result.get('code'), unknown), ''
    state = result.get('service_state')
    if state == 'running':
        if result.get('deployment_matches') is not True:
            message = 'Windows 防御服务正在运行'
        elif result.get('file_impaired'):
            message = '服务运行中 · ' + result['monitor_note']
        elif result.get('ready') is True and result.get('readiness') == 'powershell':
            message = '服务已就绪：已授权账户的 PowerShell 规则防护'
        elif result.get('readiness') == 'delay_waiting':
            message = '服务正在运行，正在等待防护延迟结束'
        elif result.get('file_guard_active'):
            message = f"文件保护已生效：可暂停{result['file_guard_active']}"
        elif result.get('monitor_note'):
            message = '服务运行中 · ' + result['monitor_note']
        else:
            message = '服务正在运行，暂未收到防护就绪信息'
    else:
        message = _SERVICE_STATES.get(state, unknown)
    mode = _STARTUP_MODES.get(result.get('startup_mode'), '未确认')
    detail = f'启动方式：{mode}'
    if result.get('deployment_matches') is False:
        detail += ' · 服务指向其他部署，当前窗口只可查看状态。'
    elif result.get('deployment_matches') is not True:
        detail += ' · 无法核验服务所属部署，仅显示 Windows 运行状态。'
    return message, detail


def _service_whitelist_display(result):
    prefix = '服务实际名单：'
    if not isinstance(result, dict) or result.get('ok') is not True:
        if isinstance(result, dict) and result.get('code') == 'not_installed':
            return prefix + '未安装服务，没有生效名单。'
        return prefix + '无法查询；' + _service_display(result)[0] + '。'
    if result.get('service_state') == 'stopped':
        return prefix + '服务已停止，没有生效名单。'
    if result.get('deployment_matches') is False:
        return prefix + '服务属于其他部署，本窗口不读取其名单。'
    if result.get('deployment_matches') is not True:
        return prefix + '无法确认该服务属于当前部署。'
    if result.get('service_state') == 'running' and result.get('baseline_source') == 'protected_boot':
        if result.get('ready') is True and result.get('readiness') == 'powershell':
            return prefix + '已验证独立开机名单；文件处置资格请查看后台防御状态。'
        if result.get('readiness') == 'delay_waiting':
            return prefix + '已验证独立开机名单，正在等待防护延迟结束，尚未生效。'
    return prefix + '暂时无法确认哪份白名单已生效。'


def _initial_folders():
    # Use Windows known folders (including local redirects), never localized guesses.
    from core.service_file_monitor import _clean_paths, _below
    paths = []
    for csidl in (16, 5, 39, 14, 13):  # Desktop, Documents, Pictures, Videos, Music
        buf = ctypes.create_unicode_buffer(260)
        if ctypes.windll.shell32.SHGetFolderPathW(None, csidl, None, 0, buf) != 0:
            continue
        try:
            root, = _clean_paths([buf.value])
        except ValueError:
            continue
        if not any(root == p or _below(root, p) or _below(p, root) for p in paths):
            paths.append(root)
    return paths


def _read_policy_draft():
    from core.service_file_monitor import file_policy_exists, read_file_policy
    exists = file_policy_exists()
    policy = read_file_policy()
    if exists is False and not policy['roots'] and not policy['files'] and not policy.get('critical_files'):
        roots = _initial_folders()
        if file_policy_exists() is False:
            return dict(policy, roots=roots), True
        policy = read_file_policy()
    return policy, False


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
    if dropped:
        summary += f' 有 {dropped} 条事件未能记录。'
    if len(events) > _HISTORY_LIMIT:
        summary += f' 仅显示最近 {_HISTORY_LIMIT} 条。'
    base, _, observer = file_state.partition('_etw_')
    label = _FILE_STATES.get(base, '未确认')
    etw = {'running': '运行中', 'degraded': '采集异常或功能受限', 'stopped': '已停止', 'starting': '启动中',
           'audit': '部分审计记录缺失', 'blocked': '关键审计失败，相关处置已停用'}
    if observer:
        phase, _, mode = observer.partition('_')
        label += ' · 文件监控：' + etw.get(phase, '未确认')
        mode, off, pending = file_modes(file_state)
        label += ' · ' + {'d': '可暂停批量删除', 'm': '可暂停批量修改',
                          'dm': '可暂停批量删除和修改'}.get(mode, '仅观察' if off else '暂停能力未确认')
        if pending and mode:
            label += ' · 其他处置待确认'
    return label, _PROCESS_STATES.get(process_state, '未确认'), rows, summary


def _heading(icon, title):
    with ui.row().classes('items-center gap-2'):
        ui.icon(icon, size='21px').classes('text-primary')
        ui.label(title).classes('text-lg font-semibold')


class SecurityHistoryPage:
    """Read the deployment's security events only while this page is visible."""

    def __init__(self, *, restricted_reason=None, health=None):
        self._health = health
        self._client = ui.context.client
        self._restricted = restricted_reason is not None or not _service_admin()
        self._active = self._closed = False
        self._activation = 0
        self._lock = asyncio.Lock()
        self._client.on_disconnect(self.close)
        with ui.card().classes('vw-card w-full min-w-0 gap-3'):
            with ui.row().classes('w-full items-center justify-between'):
                ui.label('安全日志').classes('vw-title')
                self._refresh = ui.button('刷新', icon='refresh', on_click=self.refresh).props('rounded no-caps')
            if self._restricted:
                ui.label('当前仅显示本账户的隐私记录。查看服务事件需要管理员权限。').classes(_TEXT_STYLE)
            else:
                ui.label('默认显示最新结果，点击 ⓘ 查看近期处置过程和事件编号。').classes(_TEXT_STYLE)
            self._status = ui.label().props('role=status').classes(_TEXT_STYLE)
            columns = [dict(name=k, field=k, label=v, align='left', style='white-space:normal;overflow-wrap:anywhere')
                       for k, v in (('time', '本地时间'), ('event', '行为与程序'), ('action', '处理'), ('result', '结果'))]
            self._table = ui.table(columns=columns, rows=[], row_key='id', pagination=10).classes('w-full')
            self._table.add_slot('body-cell-result', '''
                <q-td :props="props">
                    {{ props.row.result }}
                    <q-btn v-if="props.row.timeline" flat round dense size="sm" icon="info_outline"
                           aria-label="查看处置过程" color="primary">
                        <q-tooltip>查看处置过程</q-tooltip>
                        <q-menu><div class="q-pa-md" style="max-width:min(85vw,480px);overflow-wrap:anywhere">
                            <div class="text-caption">{{ props.row.event_id ? '事件组' : '事件' }} {{ props.row.id }}</div>
                            <div v-for="(step,i) in props.row.timeline" :key="i" class="q-mt-sm">{{ step }}</div>
                        </div></q-menu>
                    </q-btn>
                </q-td>
            ''')
            self._table.set_visibility(False)

    def set_active(self, active):
        if self._active != active:
            self._activation += 1
            self._active = active
            if not active and not self._closed:
                self._table.rows = []
                self._table.update()
                self._table.set_visibility(False)
                self._status.set_text('')

    def _available(self):
        return self._active and not self._closed and self._client.has_socket_connection

    def _read_rows(self):
        from core.security_history import recent_events, recent_privacy_events
        if not self._restricted and _service_admin():
            try:
                return recent_events(), False
            except PermissionError:
                pass
        return recent_privacy_events(), True

    async def refresh(self):
        if not self._available():
            return
        activation = self._activation
        async with self._lock:
            if self._activation != activation or not self._available():
                return
            self._refresh.disable()
            self._table.set_visibility(False)
            self._status.set_text('正在读取 Windows 应用程序日志…')
            try:
                try:
                    rows, personal = await run.io_bound(self._read_rows)
                    scope = '仅本账户隐私记录' if personal else '近期安全事件'
                    status = f'{scope} {len(rows)} 条（最多 100 条）。'
                except Exception:
                    rows, status = [], '无法验证本部署的服务或读取应用程序日志。'
                if self._health is not None and not self._restricted and _service_admin() and self._health.rows:
                    rows = sorted([*self._health.rows, *rows], key=lambda row: row['time'], reverse=True)[:100]
                    status += f' 合并桌面会话监测后显示 {len(rows)} 条。'
                if self._activation == activation and self._available():
                    self._status.set_text(status)
                    self._table.rows = rows
                    self._table.update()
                    self._table.set_visibility(bool(rows))
            finally:
                if not self._closed:
                    self._refresh.enable()

    def close(self):
        self._closed = True

    async def shutdown(self):
        self.close()


class DefensePage:
    """Render into the current slot without claiming ownership of defense."""

    def __init__(self, *, view: Literal['settings', 'whitelist'] = 'settings',
                 restricted_reason: str | None = None, behavior=None, health=None, on_sample=None):
        self._on_sample = on_sample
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
        self._policy_new = False
        self._observe_only = set()
        self._policy_syncing = False
        self._policy_roots = []
        self._policy_files = []
        self._policy_critical_files = []
        self._service_result = None
        self._service_revision = 0
        self._service_intent = None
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
                if health is not None and not self._restricted:
                    health.render()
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
            ui.label('CMD 下载防护使用开机名单的指定来源规则，只针对已核实的高风险 curl 下载；'
                     '手动启动不加载开机命令规则。').classes(_TEXT_STYLE)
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
            ui.label('此设置对整台电脑生效，需要管理员权限。更改会自动保存，下次启动防御服务时生效。').classes(_TEXT_STYLE)
            if self._restricted:
                ui.label('当前会话不能编辑受保护文件策略。').classes(_TEXT_STYLE)
                return
            ui.label(f'普通目标与核心文件合计最多 {_MAX_POLICY_ROOTS} 项。'
                     '请至少添加一个保护目标，并选择要监控的活动。').classes(_TEXT_STYLE)
            self._policy_status = ui.label('尚未读取策略。').props('role=status').classes(_TEXT_STYLE)
            _heading('folder', '普通保护 · 批量触发')
            self._policy_root_list = ui.column().classes('w-full min-w-0 gap-1')
            with ui.row().classes('flex-wrap gap-2'):
                self._policy_add = ui.button('选择文件夹', icon='create_new_folder', on_click=self._pick_policy_root
                                             ).props(_ACTION_STYLE)
                self._policy_add_file = ui.button('选择文件', icon='description', on_click=self._pick_policy_file).props(_ACTION_STYLE)
                self._default_save = ui.button('保存首次选择', on_click=self._save_policy).props(_ACTION_STYLE)
                self._policy_reload = ui.button('重新读取（放弃未保存更改）', on_click=self._load_policy).props(_ACTION_STYLE)
            _heading('shield', '用户核心文件 · 单次触发')
            ui.label('只选已有的本地个人文件。排除系统关键对象、程序目录和盘根文件。'
                     '可选普通保护目录中的文件，同一文件不能重复加入两个清单。').classes(_TEXT_STYLE)
            ui.label('未授权修改或删除一次即判为最高风险，无需累计积分或达到批量阈值。'
                     '启用相应暂停并核实进程后才会尝试挂起；首次修改或删除可能已经发生。').classes(_TEXT_STYLE)
            self._policy_critical_list = ui.column().classes('w-full min-w-0 gap-1')
            self._policy_add_critical = ui.button('选择核心文件', icon='add_moderator',
                                                  on_click=self._pick_critical_file).props(_ACTION_STYLE)
            _heading('tune', '共用监控与暂停设置')
            with ui.row().classes('flex-wrap items-center gap-3'):
                self._policy_delete = ui.checkbox('监控删除活动', on_change=self._policy_changed)
                self._policy_modify = ui.checkbox('监控修改活动', on_change=self._policy_changed)
                self._stop_monitoring = ui.button('停止两项监控', on_click=self._stop_both).props(_ACTION_STYLE)
            self._legacy_note = ui.label().classes(_TEXT_STYLE)
            self._upgrade_watch = ui.button('为仅监控的项目启用暂停', on_click=self._upgrade_policy).props(_ACTION_STYLE)
            ui.label('新开启的监控默认允许暂停，普通目标和核心文件共用对应开关。仅限授权账户从资源管理器直接启动、身份可核实且不在白名单中的程序。'
                     '默认 30 秒后自动恢复，程序可能继续删除或修改文件。可续挂一次，将剩余时间设为 5 分钟，'
                     '或确认后结束该进程。').classes(_TEXT_STYLE)
            ui.label('如需更换授权账户，请先停止两项监控并等待保存。'
                     '普通保护按统计窗口内同一进程删除或修改的不同文件数判断，以下阈值不限制核心文件单次触发。').classes(_TEXT_STYLE)
            with ui.row().classes('flex-wrap items-center gap-3'):
                self._policy_threshold = ui.number('批量删除阈值（个）', value=5, min=1, max=_MAX_BATCH_THRESHOLD,
                                                   step=1, on_change=self._policy_changed).classes('w-44 max-w-full')
                self._policy_modify_threshold = ui.number('批量修改阈值（个）', value=10, min=1, max=_MAX_BATCH_THRESHOLD,
                                                          step=1, on_change=self._policy_changed).classes('w-44 max-w-full')
                self._policy_window_seconds = ui.number('统计窗口（秒）', value=1, min=1, max=_MAX_BATCH_SECONDS,
                                                        step=1, on_change=self._policy_changed).classes('w-44 max-w-full')

    def _policy_targets(self):
        return (*self._policy_roots, *self._policy_files, *self._policy_critical_files)

    def _can_edit_policy(self):
        return (self._session_available() and _service_admin() and self._policy_loaded
                and not self._policy_busy and not self._service_busy)

    def _update_policy_controls(self):
        enabled = self._can_edit_policy()
        self._update_service_buttons()
        self._default_save.set_visibility(self._policy_new)
        self._default_save.set_enabled(enabled)
        self._stop_monitoring.set_enabled(enabled and bool(self._policy_delete.value or self._policy_modify.value))
        legacy = '、'.join(label for kind, label in (('delete', '删除'), ('modify', '修改'))
                          if kind in self._observe_only)
        self._legacy_note.set_text(f'沿用旧设置：{legacy}活动仅监控，不暂停程序。')
        self._legacy_note.set_visibility(bool(legacy))
        self._upgrade_watch.set_visibility(bool(legacy))
        targets = self._policy_targets()
        self._upgrade_watch.set_enabled(enabled and bool(targets))
        self._policy_reload.set_enabled(self._session_available() and not self._policy_busy)
        for button in (self._policy_add, self._policy_add_file, self._policy_add_critical):
            button.set_enabled(enabled and len(targets) < _MAX_POLICY_ROOTS)
        for control in (self._policy_delete, self._policy_modify, self._policy_threshold,
                        self._policy_modify_threshold, self._policy_window_seconds, *self._policy_remove_buttons):
            control.set_enabled(enabled)

    def _show_policy_roots(self):
        self._policy_remove_buttons.clear()
        self._show_targets(self._policy_root_list, (*self._policy_roots, *self._policy_files), '未配置普通保护目标。')
        self._show_targets(self._policy_critical_list, self._policy_critical_files, '未配置核心文件。')

    def _show_targets(self, container, paths, empty):
        container.clear()
        with container:
            if not paths:
                ui.label(empty).classes(_TEXT_STYLE)
            for root in paths:
                with ui.row().classes('items-center w-full min-w-0 flex-wrap gap-2'):
                    ui.label(root).classes('flex-1 min-w-0').style('overflow-wrap:anywhere')
                    self._policy_remove_buttons.append(ui.button(
                        '移除', on_click=lambda root=root: self._remove_policy_root(root)).props('flat no-caps'))

    def _apply_policy(self, result):
        if not isinstance(result, dict):
            raise ValueError('Invalid file policy')
        roots = result.get('roots')
        files = result.get('files', ())
        critical_files = result.get('critical_files', ())
        watch_delete, watch_modify = result.get('watch_delete'), result.get('watch_modify')
        enforce_delete, enforce_modify = result.get('enforce_delete', False), result.get('enforce_modify', False)
        threshold = result.get('threshold', 5)
        modify_threshold = result.get('modify_threshold', 10)
        window_seconds = result.get('window_seconds', 1)
        if (not isinstance(roots, (list, tuple)) or len(roots) > _MAX_POLICY_ROOTS
                or not isinstance(files, (list, tuple)) or not isinstance(critical_files, (list, tuple))
                or len(roots) + len(files) + len(critical_files) > _MAX_POLICY_ROOTS
                or not all(isinstance(root, str) and root for root in (*roots, *files, *critical_files))
                or {p.casefold() for p in critical_files}.intersection(p.casefold() for p in (*roots, *files))
                or type(watch_delete) is not bool or type(watch_modify) is not bool
                or type(enforce_delete) is not bool or type(enforce_modify) is not bool
                or any(type(n) is not int or not 1 <= n <= _MAX_BATCH_THRESHOLD for n in (threshold, modify_threshold))
                or type(window_seconds) is not int or not 1 <= window_seconds <= _MAX_BATCH_SECONDS):
            raise ValueError('Invalid file policy')
        self._policy_roots = list(roots)
        self._policy_files = list(files)
        self._policy_critical_files = list(critical_files)
        self._policy_syncing = True
        try:
            self._policy_delete.set_value(watch_delete)
            self._policy_modify.set_value(watch_modify)
            self._observe_only = {kind for kind in ('delete', 'modify')
                                  if not self._policy_new and (roots or files or critical_files) and result['watch_' + kind]
                                  and not result.get('enforce_' + kind, False)}
            self._policy_threshold.set_value(threshold)
            self._policy_modify_threshold.set_value(modify_threshold)
            self._policy_window_seconds.set_value(window_seconds)
        finally:
            self._policy_syncing = False
        self._policy_saved = dict(roots=list(roots), files=list(files), watch_delete=watch_delete,
                                  critical_files=list(critical_files),
                                  watch_modify=watch_modify, threshold=threshold,
                                  enforce_delete=enforce_delete, enforce_modify=enforce_modify,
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
            result, initial = await run.io_bound(_read_policy_draft)
            if not self._closed:
                self._policy_new = initial
                self._apply_policy(result)
                self._policy_status.set_text('首次建议范围，尚未保存。可增删，或点击“保存首次选择”。' if initial
                                             else '已读取保存的文件策略。')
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

    async def _pick_critical_file(self):
        await self._pick_policy_root(file=True, critical=True)

    async def _pick_policy_root(self, *, file=False, critical=False):
        if not self._can_edit_policy() or len(self._policy_targets()) >= _MAX_POLICY_ROOTS:
            return
        window = app.native.main_window
        if window is None:
            self._policy_status.set_text('请在 VirusWise 桌面窗口内选择本机文件或文件夹。')
            return
        activation = self._activation
        # A pending autosave may fire while the native picker holds the busy flag.
        changed = self._policy_timer is not None
        self._policy_busy = True
        self._update_policy_controls()
        try:
            paths = await window.create_file_dialog(FileDialog.OPEN if file else FileDialog.FOLDER, allow_multiple=False)
            if not self._session_available() or self._activation != activation:
                return
            if isinstance(paths, (tuple, list)) and len(paths) == 1 and isinstance(paths[0], str) and paths[0]:
                root = paths[0]
                if any(root.casefold() == existing.casefold() for existing in self._policy_targets()):
                    self._policy_status.set_text('该路径已在保护清单中，请先移除原条目。')
                    return
                if critical:
                    from core.service_file_monitor import validate_critical_files
                    try:
                        validate_critical_files([root])
                    except ValueError:
                        self._policy_status.set_text('无法添加：请选择本地个人文件，排除系统、程序目录及盘根文件。')
                        return
                    self._policy_critical_files.append(root)
                else:
                    (self._policy_files if file else self._policy_roots).append(root)
                changed = True
                self._show_policy_roots()
                self._policy_status.set_text('已添加，正在等待自动保存。')
        except Exception:
            if self._session_available() and self._activation == activation:
                self._policy_status.set_text('无法打开本机文件选择器。')
        finally:
            self._policy_busy = False
            if not self._closed:
                self._update_policy_controls()
                if self._activation == activation and changed:
                    self._policy_changed()

    def _remove_policy_root(self, root):
        entries = (self._policy_critical_files if root in self._policy_critical_files else
                   self._policy_roots if root in self._policy_roots else self._policy_files)
        if self._can_edit_policy() and root in entries:
            entries.remove(root)
            self._show_policy_roots()
            self._update_policy_controls()
            self._policy_changed()

    def _upgrade_policy(self):
        if self._can_edit_policy() and self._observe_only:
            self._observe_only.clear()
            self._policy_changed()

    def _stop_both(self):
        if not self._can_edit_policy():
            return
        self._policy_syncing = True
        try:
            self._policy_delete.set_value(False)
            self._policy_modify.set_value(False)
        finally:
            self._policy_syncing = False
        self._policy_changed()

    def _policy_changed(self, _event=None):
        if self._policy_syncing or not self._can_edit_policy():
            return
        if self._policy_timer is not None:
            self._policy_timer.cancel()
        if not self._policy_delete.value:
            self._observe_only.discard('delete')
        if not self._policy_modify.value:
            self._observe_only.discard('modify')
        self._update_policy_controls()
        self._policy_status.set_text('有改动，正在等待自动保存…')
        with self._client:
            self._policy_timer = ui.timer(.35, self._save_policy, once=True)
        self._update_service_buttons()

    async def _save_policy(self):
        if self._policy_timer is not None:
            self._policy_timer.cancel()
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
        scoped = bool(self._policy_targets())
        draft = dict(roots=list(self._policy_roots), files=list(self._policy_files),
                     critical_files=list(self._policy_critical_files),
                     watch_delete=watch_delete, watch_modify=watch_modify, threshold=int(threshold),
                     enforce_delete=scoped and watch_delete and 'delete' not in self._observe_only,
                     enforce_modify=scoped and watch_modify and 'modify' not in self._observe_only,
                     modify_threshold=int(modify_threshold), window_seconds=int(window_seconds))
        if not self._policy_new and draft == self._policy_saved:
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
                self._policy_new = False
                self._policy_status.set_text('已保存文件策略，将在下次服务启动时生效。')
        except ValueError:
            if not self._closed:
                if self._policy_saved is not None:
                    self._apply_policy(self._policy_saved)
                self._policy_status.set_text('未保存：请检查路径、设置和授权账号，已还原上次读取的值。')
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
            ui.label('桌面行为积分仅提醒；批量及核心文件暂停需服务授权和身份核验。首次手动启动前请在白名单页录制并核实可信程序。').classes(_TEXT_STYLE)
            if self._behavior is not None:
                ui.label().classes(_TEXT_STYLE).bind_text_from(self._behavior, 'status')
            ui.label('首次安装为手动启动，默认开启崩溃恢复。仅对异常退出重试两次（10 秒、60 秒），正常停止不恢复。'
                     '卸载前需先明确停止，只移除当前部署的服务注册。').classes(_TEXT_STYLE)
            self._service_provision_status = ui.label().classes(_TEXT_STYLE)
            self._service_action_status = ui.label().props('role=status').classes(_TEXT_STYLE)
            self._service_buttons = {}
            with ui.row().classes('flex-wrap gap-2'):
                for action, label in (('install', '安装服务'), ('uninstall', '卸载服务'),
                                      ('enable', '改为手动启动'), ('start', '启动服务'), ('stop', '停止服务'),
                                      ('recover_on', '启用崩溃恢复'), ('recover_off', '关闭崩溃恢复')):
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
        if state in ('running', 'stopped') and _service_admin() and not self._policy_busy:
            actions.extend(('recover_on', 'recover_off'))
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
            'install': '为当前部署安装 Windows 防御服务并开启崩溃恢复？手动启动，不会启动服务，也不会覆盖同名服务。',
            'recover_on': '允许 Windows 在服务异常退出后最多重启两次？正常停止不会触发，不改变开机启动方式。',
            'recover_off': '关闭当前部署的服务崩溃恢复？不会停止正在运行的服务。',
            'uninstall': '卸载已停止的 Windows 防御服务？只移除当前部署的服务注册，不删除文件、白名单或策略。',
            'enable': '允许手动启动此服务？这不会设置开机自启，也不会启动服务。',
            'start': '使用当前账户已保存的白名单启动服务？已授权且通过核验的行为可触发暂停；不更改开机名单。',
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
            if action in ('recover_on', 'recover_off'):
                if not _service_admin():
                    return
                enabled = action == 'recover_on'
                result = await run.io_bound(partial(defense_control.set_recovery, enabled, allow_system_effects=True))
                if not self._closed:
                    if result.get('ok') and result.get('recovery_enabled') is enabled:
                        text = '已启用崩溃恢复。' if enabled else '已关闭崩溃恢复。'
                    elif result.get('code') == 'custom_recovery':
                        text = '检测到自定义恢复策略，未覆盖。'
                    else:
                        text = '未能确认恢复策略，请检查服务归属和权限。'
                    self._service_action_status.set_text(text)
                return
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
            if isinstance(result, dict) and (result.get('ok') or result.get('stop_requested')
                                             or result.get('uninstall_requested')):
                self._service_intent = action
            if isinstance(result, dict) and result.get('code') == 'pending_delete':
                self._service_pending_delete = True
            if not self._closed:
                self._service_action_status.set_text('上次操作：' + _service_action_message(action, result))
        except (ImportError, OSError, RuntimeError, ValueError, AttributeError):
            if not self._closed:
                self._service_action_status.set_text('上次操作：无法确认操作结果，请以上方 Windows 服务状态为准。')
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
            ui.label('这里的修改只对当前账户有效。手动启动服务时会提交已保存的白名单。'
                     '修改不会影响正在运行的服务、开机白名单或病毒扫描结果。').classes(_TEXT_STYLE)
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

    def show_protection(self, status):
        if not self._closed and self._view == 'settings':
            self._service.set_text(status.title + ' · ' + status.detail)

    def accept_service_poll(self, result, revision):
        """Reuse the desktop SCM poll without racing manual refresh or actions."""
        if (self._closed or self._view != 'settings' or not self._active or self._busy
                or self._service_busy or revision != self._service_revision):
            return
        self._display_service_result(result)

    def _display_service_result(self, result):
        self._service_revision += 1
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
        if self._on_sample is None:
            self._service.set_text(message)
        else:
            detail = ' · '.join(filter(None, (message if not display_result.get('ok') else '', detail)))
        self._service_info.set_text(detail)
        self._service_list.set_text(_service_whitelist_display(display_result))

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
            try:
                result = await run.io_bound(display_service_status, include_history=True)
            except Exception:
                result = {}
            if not self._closed:
                result = result if isinstance(result, dict) else {}
                self._display_service_result(result)
                if self._on_sample is not None:
                    self._on_sample(result)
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
