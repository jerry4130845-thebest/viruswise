"""Desktop-only editor for the independently protected boot baseline."""
import asyncio
from dataclasses import dataclass
from threading import Event, Lock
from time import monotonic

from nicegui import app, run, ui
from webview import FileDialog

from core import desktop_whitelist as files
from core import service_baseline as store


_MAX_FILES = 8
_MAX_ORIGIN_TEXT = 20000
_MISSING = 'baseline_missing'
_UNREADABLE = {'invalid_baseline', 'incompatible_baseline', 'invalid_entries',
               'invalid_sources', 'invalid_user_sid'}
_LOCK = Lock()  # Serialize this editor's final compare/write across desktop clients.
_LABEL = 'w-full min-w-0 break-all text-sm whitespace-pre-wrap'
_ERRORS = {
    _MISSING: '尚未发布启动基线。',
    'access_denied': '没有访问权限，或当前 Windows 进程未以管理员身份提升。',
    'unprotected_storage': '启动基线存储未通过安全校验。',
    'unsupported_platform': '启动基线仅支持 Windows。',
    'dependency_missing': '缺少 Windows 安全组件。',
    'incompatible_baseline': '已有基线与当前版本不兼容。可撤销后重新发布。',
    'invalid_user_sid': '当前账户或基线中的账户标识不受支持。',
    'invalid_sources': '请明确填写 HTTP(S) 来源（协议、主机、可选端口），每行一个；不要填写路径、凭据或查询。',
    'invalid_entries': '需要有效的文件名及 SHA-256 条目。',
    'invalid_baseline': '已有基线无效。可撤销后重新发布。',
    'stale': '基线或操作账户已经变化。请刷新后重新审阅。',
    'file_changed': '有文件无法重新核验或已变化。请重新选择并审阅。',
}


@dataclass(frozen=True)
class _Operator:
    sid: str
    name: str

    @property
    def display(self):
        return f'{self.name} ({self.sid})'


def _operator():
    api, con, security, pytypes = store._windows()
    with store._storage_errors(pytypes):
        store._require_admin(api, con, security, allow_system=False)
        token = security.OpenProcessToken(api.GetCurrentProcess(), con.TOKEN_QUERY)
        try:
            sid, _ = security.GetTokenInformation(token, security.TokenUser)
            text = store._account_sid(security.ConvertSidToStringSid(sid))
            account, domain, kind = security.LookupAccountSid(None, sid)
            if kind != 1 or not account or account.endswith('$'):
                raise store.BootBaselineError('invalid_user_sid', 'Unsupported Windows account')
            return _Operator(text, f'{domain}\\{account}' if domain else account)
        finally:
            token.Close()


@dataclass(frozen=True)
class _Current:
    baseline: store.BootBaseline | None
    error: str = ''

    @property
    def revision(self):
        return self.baseline.snapshot_id if self.baseline else self.error


def _current():
    try:
        return _Current(store.load_boot_baseline())
    except store.BootBaselineError as exc:
        return _Current(None, exc.code)


def _read_for_display(restricted):
    current = _current()
    if restricted:
        return current, None
    try:
        return current, _operator()
    except store.BootBaselineError:
        return current, None


def _origins(text):
    if not isinstance(text, str) or len(text) > _MAX_ORIGIN_TEXT:
        raise store.BootBaselineError('invalid_sources', 'Invalid origin text')
    return tuple(store._normalize_sources([line.strip() for line in text.splitlines() if line.strip()]))


def _file_rows(entries):
    rows = store._normalize_entries([{'name': item.name, 'hash': item.hash} for item in entries])
    if len({(row['name'].casefold(), row['hash']) for row in rows}) != len(rows):
        raise store.BootBaselineError('invalid_entries', 'Duplicate file identity')
    return rows


def _fingerprint_selection(paths, cancel):
    deadline = monotonic() + 45
    reviewed = tuple(files.fingerprint(path, cancel, deadline=deadline) for path in paths)
    _file_rows(reviewed)
    return reviewed


def _publish(expected, operator, sources, candidates, preserve, cancel):
    if preserve:
        if not expected.baseline or expected.baseline.user_sid != operator.sid or candidates:
            raise store.BootBaselineError('stale', 'No matching baseline to preserve')
        rows = [dict(row) for row in expected.baseline.entries]
    else:
        if not 1 <= len(candidates) <= _MAX_FILES:
            raise store.BootBaselineError('invalid_entries', 'Invalid file selection size')
        try:
            if _fingerprint_selection(tuple(item.path for item in candidates), cancel) != candidates:
                raise store.BootBaselineError('file_changed', 'Reviewed file changed')
        except (OSError, ValueError) as exc:
            raise store.BootBaselineError('file_changed', 'Reviewed file unavailable') from exc
        rows = _file_rows(candidates)
    with _LOCK:
        _check_write(expected, operator, cancel)
        return store.publish_boot_baseline(rows, sources, operator.sid)


def _check_write(expected, operator, cancel):
    # The store checks elevation too. Its API has no cross-process compare-and-swap.
    if _operator().sid != operator.sid or _current().revision != expected.revision:
        raise store.BootBaselineError('stale', 'Account or baseline changed')
    if cancel.is_set():
        raise InterruptedError('Desktop disconnected')


def _revoke(expected, operator, cancel):
    with _LOCK:
        _check_write(expected, operator, cancel)
        return store.revoke_boot_baseline()


def _label(text):
    return ui.label(text).classes(_LABEL)


def _details(rows, sources):
    with ui.scroll_area().classes('w-full h-52'):
        _label('来源：\n' + '\n'.join(sources))
        _label(f'文件（{len(rows)}）：')
        for row in rows:
            _label(f"{row['name']} · SHA-256 {row['hash']}")


class _Panel:
    def __init__(self, restricted):
        self.restricted = bool(restricted)
        self.cancel = Event()
        self.busy = False
        self.current = None
        self.operator = None
        self.candidates = ()
        self.client = ui.context.client
        self.client.on_disconnect(self.cancel.set)
        with ui.expansion('启动防御基线（高级）', icon='security', value=False,
                          on_value_change=self._opened).classes('w-full'):
            _label('独立的计算机级启动策略。不会自动信任已安装程序、桌面白名单或历史记录；不会启动或重启服务。')
            self.summary = ui.column().classes('w-full min-w-0')
            self.notice = _label('展开后读取已发布基线。')
            self.refresh_button = ui.button('刷新基线', on_click=self.refresh).props('flat no-caps')
            if not self.restricted:
                self.identity = _label('尚未检查当前 Windows 操作账户。')
                _label('发布绑定到当前提升进程的 Windows 账户。若 UAC 使用了另一位管理员的凭据，绑定的是该管理员，而非发起提升的用户。')
                self.origins = ui.textarea('明确填写 HTTP(S) 来源（每行一个）', placeholder='https://example.org').classes('w-full')
                with ui.row().classes('items-center'):
                    self.pick_button = ui.button(f'选择已审查文件（最多 {_MAX_FILES} 个）', on_click=self.pick)
                    self.clear_button = ui.button('清空文件草稿', on_click=self.clear)
                self.draft = ui.column().classes('w-full min-w-0')
                with ui.row().classes('items-center'):
                    self.publish_button = ui.button('审阅并发布所选文件', on_click=self.publish)
                    self.preserve_button = ui.button('保留原文件条目，审阅并更新来源', on_click=self.preserve)
                    self.revoke_button = ui.button('撤销启动基线', on_click=self.revoke).props('outline color=negative')
            else:
                _label('受限模式：只能查看。')
        self._controls()

    def _controls(self):
        idle = not self.busy and not self.cancel.is_set()
        self.refresh_button.set_enabled(idle)
        if self.restricted:
            return
        available = idle and self.operator is not None and app.native.main_window is not None
        can_publish = available and self.current is not None and self.current.error in ('', _MISSING)
        old = self.current.baseline if self.current else None
        self.origins.set_enabled(can_publish)
        self.pick_button.set_enabled(can_publish)
        self.clear_button.set_enabled(can_publish and bool(self.candidates))
        self.publish_button.set_enabled(can_publish and bool(self.candidates))
        self.preserve_button.set_enabled(can_publish and old is not None and old.user_sid == self.operator.sid)
        self.revoke_button.set_enabled(available and self.current is not None
                                       and (old is not None or self.current.error in _UNREADABLE))

    async def _opened(self, event):
        if event.value is True and self.current is None:
            await self.refresh()

    def _show(self, current, operator):
        self.current, self.operator = current, operator
        self.summary.clear()
        with self.summary:
            baseline = current.baseline
            if baseline:
                _label(f'已发布基线：{baseline.snapshot_id}\n绑定账户 SID：{baseline.user_sid}')
                _details(baseline.entries, baseline.sources)
            else:
                _label(_ERRORS.get(current.error, '无法确认当前启动基线。'))
        if not self.restricted:
            self.identity.set_text(f'当前提升操作账户：{operator.display}' if operator else
                                   '没有受支持的提升管理员操作账户；只能查看。')

    async def _operation(self, action, *, write=False):
        if self.busy or self.cancel.is_set():
            return
        if write and (self.restricted or self.operator is None or app.native.main_window is None):
            return
        self.busy = True
        self.notice.set_text('')
        self._controls()
        try:
            await action()
        except asyncio.CancelledError:
            self.cancel.set()
            raise
        except Exception as exc:
            if not self.cancel.is_set():
                code = getattr(exc, 'code', '')
                detail = _ERRORS.get(code, '无法完成操作。请刷新基线确认当前状态。')
                self.notice.set_text(detail)
        finally:
            self.busy = False
            if not self.cancel.is_set():
                self._controls()

    async def refresh(self):
        async def action():
            result = await run.io_bound(_read_for_display, self.restricted)
            if not self.cancel.is_set() and result is not None:
                self._show(*result)
        await self._operation(action)

    def clear(self):
        if not self.restricted and not self.busy and not self.cancel.is_set():
            self._set_draft(())
            self._controls()

    def _set_draft(self, candidates):
        self.candidates = candidates
        self.draft.clear()
        with self.draft:
            for item in candidates:
                _label(f'{item.path}\nSHA-256 {item.hash}')

    async def pick(self):
        async def action():
            window = app.native.main_window
            paths = await window.create_file_dialog(FileDialog.OPEN, allow_multiple=True)
            if not paths or self.cancel.is_set():
                return
            self._set_draft(())
            if not isinstance(paths, (tuple, list)) or not 1 <= len(paths) <= _MAX_FILES:
                self.notice.set_text(f'请只选择 1–{_MAX_FILES} 个已审查文件。')
                return
            self.notice.set_text('正在计算文件 SHA-256…')
            candidates = await run.io_bound(_fingerprint_selection, tuple(paths), self.cancel)
            if candidates is not None and not self.cancel.is_set():
                self._set_draft(candidates)
                self.notice.set_text('已计算文件 SHA-256；尚未发布。请核对来源和文件。')
        await self._operation(action, write=True)

    async def publish(self):
        await self._publish(preserve=False)

    async def preserve(self):
        await self._publish(preserve=True)

    async def _publish(self, preserve):
        async def action():
            expected, operator = self.current, self.operator
            if expected is None or expected.error not in ('', _MISSING):
                return
            old = expected.baseline
            sources = _origins(self.origins.value)
            if preserve and (old is None or old.user_sid != operator.sid):
                raise store.BootBaselineError('stale', 'No matching entries to preserve')
            candidates = () if preserve else self.candidates
            rows = old.entries if preserve else _file_rows(candidates)
            heading = '确认保留原文件条目并更新来源' if preserve else '确认发布所选文件和来源'
            scope = '将替换现有启动基线。' if old else '将创建计算机级启动基线。'
            if old and old.user_sid != operator.sid:
                scope += f' 绑定账户将由 {old.user_sid} 改为当前提升操作账户。'
            if preserve:
                scope += ' 仅保留原已发布的文件名和 SHA-256，不会重新读取这些文件。'
            if not await self._confirm(heading, scope, operator, rows, sources, candidates):
                return
            self.notice.set_text('正在重新校验并发布…')
            baseline = await run.io_bound(_publish, expected, operator, sources, candidates, preserve, self.cancel)
            if baseline is not None and not self.cancel.is_set():
                self._show(_Current(baseline), operator)
                self._set_draft(())
                self.origins.value = ''
                self.notice.set_text('已发布启动基线。未更改服务状态。')
        await self._operation(action, write=True)

    async def revoke(self):
        async def action():
            expected, operator = self.current, self.operator
            if expected is None or not (expected.baseline or expected.error in _UNREADABLE):
                return
            prior = (f'{expected.baseline.snapshot_id}\n绑定账户 SID：{expected.baseline.user_sid}'
                     if expected.baseline else '当前基线无效或不兼容，无法验证其内容。')
            if not await self._confirm('确认撤销启动基线', f'将移除计算机级启动基线。\n{prior}', operator):
                return
            removed = await run.io_bound(_revoke, expected, operator, self.cancel)
            if removed is not None and not self.cancel.is_set():
                self._show(_Current(None, _MISSING), operator)
                self.notice.set_text('已撤销启动基线。未更改服务状态。' if removed else '没有可撤销的启动基线。')
        await self._operation(action, write=True)

    async def _confirm(self, title, scope, operator, rows=None, sources=(), candidates=()):
        identity = f'当前提升操作账户：{operator.display}'
        with self.client, ui.dialog() as review, ui.card().classes('w-full max-w-2xl'):
            ui.label(title).classes('text-lg font-semibold')
            _label(identity)
            _label(scope)
            if rows is not None:
                _label(f'将绑定到当前提升操作账户 SID：{operator.sid}。只批准您已核查的文件和来源。')
                if candidates:
                    _details([{'name': item.path, 'hash': item.hash} for item in candidates], sources)
                else:
                    _details(rows, sources)
            with ui.row():
                ui.button('取消', on_click=lambda: review.submit(False)).props('flat')
                ui.button('已审阅，继续确认', on_click=lambda: review.submit(True))
        try:
            if await review is not True or self.cancel.is_set():
                return False
        finally:
            review.delete()
        window = app.native.main_window
        if window is None:
            return False
        summary = f'{identity}\n\n{scope}'
        if rows is not None:
            summary += f'\n\n批准 {len(rows)} 个文件条目和 {len(sources)} 个来源？'
        return await window.create_confirmation_dialog(title, summary) is True and not self.cancel.is_set()


def render_boot_baseline(restricted=False):
    """Render an initially folded machine boot baseline section in the desktop page."""
    _Panel(restricted)
