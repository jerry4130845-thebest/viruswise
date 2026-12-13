"""NiceGUI display and binding controls for the ordinary browser download receiver."""

import asyncio
import ntpath
import re
import time
from collections import OrderedDict
from functools import partial

from nicegui import ui

from core import browser_download_ipc as ipc
from core import browser_extension_setup as extension


_ROW_LIMIT = 50
_POLL_SECONDS = 0.2
_EXTENSION_ID = 'jhngpmceggokjfkcjogeehimdphehpio'
_STATES = {
    'connecting': ('sync', '正在连接下载扫描助手…'),
    'receiving': ('check_circle', '接收端已就绪，请在扩展中确认配对及上报权限。'),
    'unbound': ('link_off', '尚未检测到可用的浏览器助手绑定。'),
    'unavailable': ('info', '本机接收端暂不可用。'),
    'scanner_unavailable': ('info', '接收端已启动，但下载扫描器暂不可用。'),
}
_STATUSES = {
    'queued': ('schedule', '已排队'),
    'scanning': ('manage_search', '扫描中'),
    'confirm': ('folder_zip', '压缩包待确认'),
    'threat': ('warning', '发现威胁'),
    'not_flagged': ('check_circle_outline', '未发现已知威胁'),
    'unavailable': ('info', '未完成扫描'),
}
_ORDINARY_ONLY = '当前窗口没有已验证的普通权限助手管理通道。请从非管理员会话重新启动 VirusWise。'
_PACKAGE_UNTRUSTED = '助手组件未通过完整性验证。请使用可信来源的完整 Windows 包。'
_TEST_RESULTS = {
    'not_registered': '未找到本机助手绑定。可点「配置助手」配置。',
    'repairable': '已有 VirusWise 助手绑定已失效。可点「配置助手」并确认修复。',
    'manifest_missing': '已有注册，但助手清单不存在或不可用。未覆盖旧注册。',
    'helper_missing': '已有注册，但助手程序不存在或位置不可用。未覆盖旧注册。',
    'registered': '已有助手绑定，尚未验证浏览器连接。请在扩展面板点「测试本机连接」。',
    'configured': '已为新版扩展配置助手。请在扩展面板点「测试本机连接」。',
    'already_configured': '新版扩展助手已配置。请在扩展面板点「测试本机连接」。',
    'repaired': '已修复本机助手绑定。请在扩展面板点「测试本机连接」。',
    'package_missing': '缺少所需的助手组件，未配置。请使用完整 Windows 包。',
    'package_untrusted': _PACKAGE_UNTRUSTED,
    'unstable_location': '不能从临时目录注册。请将整份 VirusWise 放在固定目录再试。',
    'conflict': '发现已有或冲突的助手注册，未覆盖。',
    'unsupported': '本机助手仅支持 Windows。',
    'ordinary_required': _ORDINARY_ONLY,
}
_REMOVE_RESULTS = {
    'removed': '助手已解绑。可用「配置助手」重新配置。',
    'not_registered': '当前账户没有这项助手绑定。',
    'conflict': '无法确认此绑定由当前 VirusWise 管理，未移除。',
    'package_missing': '缺少用于验证此绑定的助手组件。请用创建此绑定的完整 VirusWise 程序解除绑定。',
    'package_untrusted': _PACKAGE_UNTRUSTED,
    'unsupported': '本机助手仅支持 Windows。',
    'ordinary_required': _ORDINARY_ONLY,
}


def _ordinary_process():
    try:
        ipc._windows()
        ipc._process_identity(ipc.win32api.GetCurrentProcess())
    except Exception:
        return False
    return True


def _extension_operation(action, browser):
    # The direct fallback must verify the actual process executing the helper.
    # A session's ordinary receiver does not attest the UI process's token.
    if not _ordinary_process():
        return 'ordinary_required'
    if not isinstance(browser, str) or browser not in extension.BROWSERS:
        return 'unsupported'
    try:
        if action == 'inspect':
            return extension.inspect_registration(browser)
        if action == 'setup':
            return extension.setup_registration(browser, _EXTENSION_ID)
        if action == 'remove':
            return extension.remove_registration(browser)
    except Exception:
        pass  # Never expose raw helper errors or local paths to the WebView.
    return 'unavailable'


class DownloadPage:
    """Own the given Session until shutdown; report the latest new hit per poll."""

    def __init__(self, *, session, on_threat, on_web_threat=None, on_web_test=None, unavailable_reason=None):
        self._session = session
        self._on_threat = on_threat
        self._on_web_threat = on_web_threat
        self._on_web_test = on_web_test
        self._loopback = session is None or getattr(session, 'browser_loopback', False) is True
        self._unavailable_reason = unavailable_reason
        self._state = 'connecting' if session is not None else 'unavailable'
        self._rows = OrderedDict()
        self._seen_threats = set()  # IDs only; dedup survives eviction from visible history.
        self._pending = set()
        self._archive_offer = None
        self._dialog = None
        self._closing = False
        self._ordinary = _ordinary_process()
        self._extension_busy = False
        self._pair_deadline = None

        with ui.column().classes('w-full gap-4 min-w-0') as self._root:
            ui.label('下载扫描').classes('vw-title')
            with ui.card().classes('vw-card w-full gap-2'):
                ui.label('接收状态').classes('text-lg font-bold')
                with ui.row().classes('items-center gap-2'):
                    self._state_icon = ui.icon('info', size='22px')
                    self._state_label = ui.label().classes('font-medium')
                self._state_note = ui.label().classes('vw-muted break-words')
            if self._session is not None or self._unavailable_reason is None:
                if self._loopback:
                    self._render_pairing()
                else:
                    self._render_extension()
            with ui.card().classes('vw-card w-full min-w-0 gap-2'):
                ui.label(f'最近任务（最多 {_ROW_LIMIT} 条）').classes('text-lg font-bold')
                self._archive_note = ui.label().classes('vw-muted text-sm')
                self._history = ui.column().classes('w-full gap-0 min-w-0')

        self._render_state()
        self._render_history()
        # Poll regardless of which navigation slot is visible; never start a
        # second receiver. The existing worker retries registration/ownership.
        self._timer = ui.timer(_POLL_SECONDS, self._poll) if session is not None else None

    def _render_state(self):
        icon, text = _STATES[self._state]
        self._state_icon.set_name(icon)
        self._state_label.set_text(text)
        note = ''
        if self._state == 'unavailable':
            note = self._unavailable_reason or (
                '请从非管理员会话重新启动 VirusWise。' if self._session is None else
                '请稍候；若仍不可用，可关闭其他正在接收的窗口（如有）后重启 VirusWise。')
        elif self._state == 'unbound':
            note = ('请先在本页配置助手，或查看扩展使用说明。' if self._can_manage_binding() else
                    '请在普通权限窗口配置助手，配置后本页会自动更新。')
        elif self._state == 'scanner_unavailable':
            note = '无需重新配对。扫描器将自动重试初始化。'
        elif self._state == 'receiving':
            note = '切页或最小化时仍会接收，退出即停止。'
        self._state_note.set_text(note)
        self._state_note.set_visibility(bool(note))

    def _poll(self):
        if self._closing or self._session is None:
            return
        if self._pair_deadline is not None and time.monotonic() >= self._pair_deadline:
            self._pair_status.set_text('配对码已隐藏。如尚未配对，请重新生成。')
            self._pair_deadline = None
        try:
            events = self._session.read_events()
        except Exception:
            events = [{'kind': 'state', 'state': 'unavailable'}]
        changed = False
        latest, count = None, 0
        for event in events:
            if not isinstance(event, dict):
                continue
            if event.get('kind') == 'state':
                state = event.get('state')
                if isinstance(state, str) and state in _STATES and state != self._state:
                    self._state = state
                    if state != 'receiving':
                        self._archive_offer = None
                        self._pending.clear()
                    self._render_state()
                    changed = True
            elif event == {'kind': 'web_test', 'domain': 'example.com'}:
                if self._on_web_test is not None:
                    self._on_web_test('example.com')
            elif event.get('kind') == 'web_threat' and self._on_web_threat is not None:
                domain = event.get('domain')
                if isinstance(domain, str) and domain:
                    self._on_web_threat(domain)
            elif event.get('kind') == 'row':
                updated, threat = self._apply_row(event)
                changed |= updated
                if threat is not None:
                    latest, count = threat, count + 1
        if changed:
            self._render_history()
        if count:
            self._on_threat(latest, count)

    def _apply_row(self, event):
        task_id, name, status = event.get('id'), event.get('name'), event.get('status')
        if (type(task_id) is not int or not 0 < task_id < 2**53 or not isinstance(name, str)
                or not isinstance(status, str) or status not in _STATUSES):
            return False, None
        name = ''.join(c if c.isprintable() and c not in '/\\:' else '�'
                       for c in ntpath.basename(name)[:255]) or '未知文件'
        previous = self._rows.get(task_id)
        was_pending = task_id in self._pending
        self._pending.discard(task_id)
        if previous != (name, status):
            self._rows[task_id] = (name, status)
            self._rows.move_to_end(task_id)
            if len(self._rows) > _ROW_LIMIT:
                oldest, _ = self._rows.popitem(last=False)
                self._pending.discard(oldest)
        if status == 'threat' and task_id not in self._seen_threats:
            self._seen_threats.add(task_id)
            return True, name
        return was_pending or previous != (name, status), None

    def _render_history(self):
        self._history.clear()
        with self._history:
            if not self._rows:
                ui.label('本次会话还没有任务。').classes('vw-muted')
            for task_id in reversed(self._rows):
                row = self._rows[task_id]
                name, status = row
                icon, label = _STATUSES[status]
                with ui.row().classes('w-full items-center gap-2 py-2 border-b border-slate-200'):
                    ui.icon(icon).classes('vw-muted')
                    ui.label(name).classes('grow min-w-0').style('overflow-wrap: anywhere')
                    ui.label('确认已提交，等待接收端' if task_id in self._pending else label).classes('vw-muted text-sm')
                    if status == 'confirm':
                        button = ui.button('确认扫描', on_click=partial(self._confirm_archive, task_id, row))
                        button.props('outline dense').set_enabled(self._can_confirm(task_id, row))

    def _can_confirm(self, task_id, row):
        return (not self._closing and self._session is not None and self._state == 'receiving'
                and self._rows.get(task_id) is row and row[1] == 'confirm' and task_id not in self._pending)

    async def _confirm_archive(self, task_id, row):
        if self._dialog is not None or not self._can_confirm(task_id, row):
            return
        offer = self._archive_offer = object()
        self._archive_note.set_text('')
        try:
            if not await self._ask('确认扫描压缩包', '仅扫描，不打开文件。是否继续？', '确认扫描', row[0]):
                return
            if self._archive_offer is not offer or not self._can_confirm(task_id, row):
                if not self._closing:
                    self._archive_note.set_text('此任务已更新，无法提交这次确认。')
                return
            try:
                submitted = self._session.confirm(task_id)
            except Exception:
                submitted = False
            if submitted:
                self._pending.add(task_id)
                self._render_history()
            else:
                self._archive_note.set_text('未能提交确认，请稍后重试。')
        finally:
            self._archive_offer = None

    def _render_pairing(self):
        with ui.card().classes('vw-card w-full gap-2'):
            ui.label('浏览器扩展').classes('text-lg font-bold')
            ui.link('下载扩展 ZIP', extension.RELEASE_URL, new_tab=True)
            ui.label('只将配对码粘贴到可信的新版扩展。重新生成或退出 VirusWise 会使原配对失效。').classes('vw-muted text-sm')
            with ui.row().classes('items-center gap-2'):
                ui.button('生成配对码', on_click=self._request_pairing).set_enabled(self._session is not None)
                ui.button('撤销配对', on_click=self._revoke_pairing).set_enabled(self._session is not None)
            self._pair_status = ui.label().classes('vw-muted text-sm break-all select-text')

    async def _request_pairing(self):
        await self._pair_operation('pair')

    async def _revoke_pairing(self):
        await self._pair_operation('revoke')

    async def _pair_operation(self, action):
        if self._session is None or self._closing or self._extension_busy:
            return
        self._extension_busy = True
        try:
            result = await self._binding_operation(self._binding_manager(), action, '')
            if not self._closing:
                self._pair_deadline = None
                if action == 'pair' and re.fullmatch(r'[A-Za-z0-9_-]{43}', result):
                    self._pair_deadline = time.monotonic() + 300
                    self._pair_status.set_text(f'配对码：{result}（5 分钟内有效，仅能使用一次）')
                elif result == 'revoked':
                    self._pair_status.set_text('配对已撤销。')
                else:
                    self._pair_status.set_text('本机接收端不可用。请从普通权限终端启动。')
        finally:
            self._extension_busy = False

    def _render_extension(self):
        with ui.card().classes('vw-card w-full gap-2'):
            ui.label('浏览器扩展').classes('text-lg font-bold')
            with ui.row().classes('items-center gap-3'):
                ui.link('下载扩展 ZIP', extension.RELEASE_URL, new_tab=True)
                ui.button('使用说明', icon='help_outline', on_click=self._show_help).props('flat')
            with ui.row().classes('items-center gap-2'):
                self._browser = ui.select(extension.BROWSERS, value='ego', label='浏览器').classes('w-48')
                self._configure = ui.button('配置助手', icon='settings', on_click=self._configure_assistant)
                self._test = ui.button('测试连接', icon='link', on_click=self._test_connection).props('outline')
                self._unbind = ui.button('解除绑定助手', icon='link_off', on_click=self._unbind_assistant).props('outline')
            self._extension_note = ui.label(
                '本页检查助手绑定；在扩展面板可验证实际浏览器连接。' if self._can_manage_binding() else _ORDINARY_ONLY)
            self._extension_note.classes('vw-muted text-sm')
        self._refresh_extension_controls()

    def _show_help(self):
        with self._root, ui.dialog() as dialog, ui.card().classes('vw-card w-full max-w-xl'):
            ui.label('浏览器扩展使用说明').classes('text-lg font-bold')
            for step in (
                '1. 在下载页的 Assets 下载扩展 ZIP 并解压。',
                '2. 在日常下载用的浏览器打开 chrome://extensions/（ego lite 或 Chrome）或 edge://extensions/（Edge），开启开发者模式并加载解压后的扩展目录。',
                '3. 在本页选择浏览器并点「配置助手」。需要新建或修复绑定时会要求确认。',
                '4. 配置后，在扩展面板开启「下载完成后提交扫描任务」，再点「测试本机连接」。',
                '5. 保持 VirusWise 运行（可最小化），扫描结果在此页查看。',
            ):
                ui.label(step)
            ui.button('关闭', on_click=dialog.close).props('flat')
        dialog.on_value_change(lambda e: dialog.delete() if not e.value else None)
        dialog.open()

    def _binding_manager(self):
        manager = getattr(self._session, 'manage_binding', None)
        return manager if callable(manager) else None

    def _can_manage_binding(self):
        return self._ordinary or self._binding_manager() is not None

    def _refresh_extension_controls(self):
        enabled = self._can_manage_binding() and not self._extension_busy and not self._closing
        for control in (self._browser, self._configure, self._test, self._unbind):
            control.set_enabled(enabled)

    async def _binding_operation(self, manager, action, browser):
        try:
            if manager is not None:
                # Do not retry through another backend after a session operation.
                code = await manager(action, browser)
            else:
                code = await asyncio.to_thread(_extension_operation, action, browser)
                if code == 'ordinary_required' and not self._closing:
                    self._ordinary = False
                    self._render_state()
        except Exception:
            return 'unavailable'  # Keep backend errors and local paths out of the WebView.
        return code if isinstance(code, str) else 'unavailable'

    async def _test_connection(self):
        await self._manage_extension('inspect')

    async def _configure_assistant(self):
        await self._manage_extension('inspect')

    async def _unbind_assistant(self):
        await self._manage_extension('remove')

    async def _manage_extension(self, action):
        if self._extension_busy or self._closing or self._dialog is not None:
            return
        manager = self._binding_manager()
        if manager is None and not self._ordinary:
            return
        browser = self._browser.value
        if not isinstance(browser, str) or browser not in extension.BROWSERS:
            return
        label = extension.BROWSERS[browser]
        self._extension_busy = True
        self._refresh_extension_controls()
        try:
            if action == 'inspect':
                self._extension_note.set_text('正在检查本机助手设置…')
                code = await self._binding_operation(manager, 'inspect', browser)
                if self._closing:
                    return
                if code in ('not_registered', 'repairable'):
                    repair = code == 'repairable'
                    title = '修复本机助手绑定' if repair else '配置本机助手'
                    confirm = '修复助手' if repair else '配置助手'
                    detail = ('仅修复确认属于 VirusWise 的失效绑定。' if repair else
                              '不会覆盖其他来源的注册。')
                    self._extension_note.set_text(_TEST_RESULTS[code])
                    if await self._ask(title, f'为当前 Windows 账户的 {label} {confirm}？{detail}', confirm):
                        if self._closing:
                            return
                        self._extension_note.set_text('正在修复本机助手…' if repair else '正在配置本机助手…')
                        # Inspection only offers the action; setup revalidates before writing.
                        code = await self._binding_operation(manager, 'setup', browser)
                message = _TEST_RESULTS.get(code, '无法确认助手设置，请检查后重试。')
            elif action == 'remove':
                if not await self._ask('解除绑定助手',
                                       f'解除当前账户中 {label} 的助手绑定？不会卸载扩展或删除助手程序。', '解除绑定'):
                    return
                if self._closing:
                    return
                self._extension_note.set_text('正在解除助手绑定…')
                code = await self._binding_operation(manager, 'remove', browser)
                message = _REMOVE_RESULTS.get(code, '无法确认解绑完成，请检查后重试。')
            else:
                return
            if not self._closing:
                self._extension_note.set_text(message)
        finally:
            self._extension_busy = False
            if not self._closing:
                self._refresh_extension_controls()

    async def _ask(self, title, message, confirm, name=None):
        if self._dialog is not None or self._closing:
            return False
        with self._root, ui.dialog() as dialog, ui.card().classes('vw-card w-full max-w-xl'):
            ui.label(title).classes('text-lg font-bold')
            ui.label(message)
            if name is not None:
                ui.label(name).classes('w-full vw-muted').style('overflow-wrap: anywhere')
            with ui.row().classes('w-full justify-end gap-2'):
                ui.button('取消', on_click=dialog.close).props('flat')
                ui.button(confirm, on_click=lambda: dialog.submit(True))
        self._dialog = dialog
        try:
            return await dialog is True
        finally:
            self._dialog = None
            dialog.delete()

    async def shutdown(self):
        if self._closing:
            return
        self._closing = True
        if self._timer is not None:
            self._timer.cancel()
        session, self._session = self._session, None
        if self._dialog is not None:
            self._dialog.close()
        if session is not None:
            await asyncio.to_thread(session.close)
