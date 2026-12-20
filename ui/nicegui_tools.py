"""Tools and maintenance for the NiceGUI desktop; no startup work."""
from __future__ import annotations

import asyncio
import sys
from html import escape
from threading import Event

from nicegui import ui

from core import cleanup_actions, cleanup_rules, disk_health
from core.scanning import maintenance_gate
from ui import nicegui_legacy_tools
from ui.i18n import t
from ui.octopus_icon import OCTOPUS_ICON


_WINDOWS = sys.platform == 'win32'
_PAGE_SIZE = 50
_WRITE_LIMIT = 100


def _size(size: int | None) -> str:
    if size is None:
        return '—'
    for unit, factor in (('TiB', 2**40), ('GiB', 2**30), ('MiB', 2**20), ('KiB', 2**10)):
        if size >= factor:
            return f'{size / factor:.2f} {unit}'
    return f'{size} B'


def _table(*columns):
    return ui.table(columns=[{'name': key, 'label': t(name), 'field': key, 'align': 'left'}
                             for key, name in columns],
                    rows=[], row_key='id', pagination=0).props('flat bordered dense hide-pagination').classes('w-full')


def _status(text):
    return ui.label(text).props('role=status').classes('vw-muted text-sm break-words')


def _button(text, icon, callback, *, flat=False):
    with ui.button(on_click=callback).classes('vw-tool-btn').props(
            'rounded no-caps flat' if flat else 'rounded no-caps unelevated') as button:
        ui.icon(icon, size='20px').classes('vw-tool-icon').props('aria-hidden=true')
        ui.html(escape(t(text)), tag='span').classes('vw-tool-label')
    return button


class ToolsPage:
    """Render in the current slot. Call set_active(False) when hiding the slot."""

    def __init__(self, *, restricted_reason: str | None = None):
        self._restricted_reason = restricted_reason
        self._closed = False
        self._active = True
        self._section = 'overview'
        self._tasks = set()
        self._preview = None
        self._suite = None
        self._checks = {}
        self._detail_group = None
        self._confirmation = None
        self._cleanup_cancel = None
        self._page = 0
        self._disk_stop = None
        self._disk_busy = False
        self._tool_cancel = None
        self._tool_dialog = None
        self._panels = {}

        with ui.card().classes('vw-card gap-3'):
            ui.label('工具与维护').classes('vw-title')
            ui.label('管理常用 Windows 工具、清理垃圾、卸载 2345 系列软件并查看硬盘状态。').classes('vw-muted')
            with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                self._nav = {}
                for section, label, icon in (
                    ('overview', '小工具', 'build'), ('cleanup', '垃圾清理', 'cleaning_services'),
                    ('suite', '2345 全家桶卸载', OCTOPUS_ICON), ('disk', '硬盘健康', 'storage'),
                ):
                    self._nav[section] = _button(label, icon, lambda section=section: self._show(section), flat=True)
        for name, render in (('overview', self._render_overview), ('cleanup', self._render_cleanup),
                             ('suite', self._render_suite), ('disk', self._render_disk)):
            with ui.card().classes('vw-card gap-3') as self._panels[name]:
                render()
        self._show('overview')
        ui.context.client.on_disconnect(self._disconnect)

    def _render_overview(self):
        ui.label(t('小工具')).classes('text-lg font-semibold')
        if not _WINDOWS:
            _status('这些小工具仅支持 Windows。')
        elif self._restricted_reason is not None:
            _status(f'当前为受限模式，不能运行这些小工具。{self._restricted_reason}')
        self._tool_buttons = []
        for label, icon, reason, callback in (
            ('创建桌面快捷方式', 'desktop_windows', '创建旧版桌面启动脚本；不会覆盖已有文件。',
             lambda: self._start_tool(nicegui_legacy_tools.create_shortcut, '未能创建桌面启动脚本。')),
            ('打开当前隔离目录', 'folder_open', '只打开当前版本正在使用的隔离目录。',
             lambda: self._start_tool(nicegui_legacy_tools.open_quarantine, '未能安全打开当前隔离目录。')),
            ('打开旧版隔离目录', 'folder_open', '用于查看旧版或便携版留下的文件。',
             lambda: self._start_tool(nicegui_legacy_tools.open_legacy_quarantine, '未能安全打开旧版隔离目录。')),
            (t('管理自启动') + '（Autoruns）', 'rule', 'Microsoft Sysinternals 工具；如未缓存，将从微软下载，验证签名后才启动。',
             self._confirm_autoruns),
        ):
            with ui.row().classes('w-full items-center gap-x-4 gap-y-1 flex-wrap'):
                button = _button(label, icon, callback)
                button.set_enabled(_WINDOWS and self._restricted_reason is None)
                self._tool_buttons.append(button)
                ui.label(reason).classes('vw-muted text-sm')
        self._tool_status = _status('尚未运行。')

    def _can_start_tool(self):
        return (_WINDOWS and self._restricted_reason is None and self._in_section('overview')
                and self._tool_cancel is None and self._tool_dialog is None)

    def _close_tool_dialog(self):
        dialog, self._tool_dialog = self._tool_dialog, None
        if dialog is not None:
            dialog.close()
            dialog.delete()

    def _confirm_autoruns(self):
        if not self._can_start_tool():
            return

        def accept():
            if self._tool_dialog is dialog:
                self._close_tool_dialog()
                self._start_tool(nicegui_legacy_tools.launch_autoruns, '无法核实或启动 Autoruns。请检查网络和系统权限。')

        def cancel():
            if self._tool_dialog is dialog:
                self._close_tool_dialog()

        with self._panels['overview']:
            with ui.dialog().props('persistent') as dialog, ui.card().classes('vw-card gap-3'):
                ui.label('启动 Microsoft Autoruns？').classes('text-lg font-semibold')
                ui.label('将验证受保护缓存中的 Microsoft Sysinternals Autoruns；没有缓存时从微软下载。'
                         '核实后以当前权限启动。VirusWise 不会替你更改自启动设置。').classes('break-words')
                with ui.row().classes('justify-end w-full gap-2'):
                    _button('取消', 'close', cancel, flat=True).props('autofocus')
                    _button('继续', 'play_arrow', accept)
        self._tool_dialog = dialog
        dialog.open()

    def _start_tool(self, work, fallback):
        if not self._can_start_tool():
            return
        cancel = self._tool_cancel = Event()
        for button in self._tool_buttons:
            button.disable()
        self._tool_status.set_text('正在处理…')
        self._start_task(self._run_tool(work, fallback, cancel))

    async def _run_tool(self, work, fallback, cancel):
        try:
            text = await asyncio.to_thread(work, cancel)
        except nicegui_legacy_tools.ToolError as exc:
            text = str(exc)
        except Exception:
            text = fallback
        finally:
            self._tool_cancel = None
            if not self._closed:
                for button in self._tool_buttons:
                    button.set_enabled(_WINDOWS and self._restricted_reason is None)
        if not self._closed:
            self._tool_status.set_text(text)

    def _show(self, section):
        if not self._active or self._closed:
            return
        if self._section != section:
            self._leave_section()
        self._section = section
        for name, panel in self._panels.items():
            panel.set_visibility(name == section)
            self._nav[name].props(f'aria-pressed={str(name == section).lower()}')
            self._nav[name].classes(add='vw-nav-active' if name == section else None,
                                    remove=None if name == section else 'vw-nav-active')

    def _in_section(self, section):
        return not self._closed and self._active and self._section == section

    def _leave_section(self):
        if self._section == 'overview':
            self._close_tool_dialog()
            if self._tool_cancel is not None:
                self._tool_cancel.set()
        elif self._section == 'disk':
            self._stop_disk()
        elif self._section == 'suite' and self._suite is not None:
            self._suite.leave()
        elif self._section == 'cleanup':
            self._close_confirmation()
            if self._cleanup_cancel is not None:
                self._cleanup_cancel.set()
            if self._preview is not None:
                self._clear_preview()
                self._cleanup_status.set_text('预览已清除。请重新预览。')
                self._render_cleanup_rows(0)

    def set_active(self, active: bool) -> None:
        """Shell visibility hook. Leaving stops sampling and discards cleanup consent."""
        if self._closed or self._active == active:
            return
        self._active = active
        if not active:
            self._leave_section()

    def _disconnect(self):
        self.set_active(False)

    def _start_task(self, work):
        task = asyncio.create_task(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def open_suite(self):
        self._show('suite')

    def _render_suite(self):
        if not _WINDOWS:
            _status('此工具仅支持 Windows。')
            return
        from ui import nicegui_suite_2345
        self._suite = nicegui_suite_2345.render()

    def _render_cleanup(self):
        ui.label(t('垃圾清理')).classes('text-lg font-semibold')
        ui.label('先预览再选择类别。确认后永久删除，不经过回收站。回收站和系统补丁须分别操作。').classes('vw-muted text-sm')
        if not _WINDOWS:
            _status('垃圾清理仅支持 Windows。')
        elif self._restricted_reason is not None:
            _status(f'当前为受限模式：仅可预览，不能删除。{self._restricted_reason}')
        with ui.row().classes('items-center gap-2 flex-wrap'):
            self._preview_button = _button('扫描垃圾', 'preview', self._start_preview)
            self._cleanup_button = _button('清理所选…', 'delete_outline', self._confirm_cleanup)
            self._cancel_cleanup = _button('停止', 'stop', self._stop_cleanup, flat=True)
        self._cleanup_status = _status('尚未预览。')
        self._groups = ui.column().classes('w-full gap-2')
        self._selected = _status('')
        self._cleanup_table = _table(('path', '文件路径'), ('size', '大小'))
        with ui.row().classes('items-center gap-2'):
            self._previous = _button('上一页', 'chevron_left', lambda: self._render_cleanup_rows(self._page - 1), flat=True)
            self._page_label = ui.label('—').classes('vw-muted text-sm')
            self._next = _button('下一页', 'chevron_right', lambda: self._render_cleanup_rows(self._page + 1), flat=True)
        ui.separator()
        ui.label('单独维护').classes('font-medium')
        ui.label('系统补丁由 Windows 维护，不直接删除组件文件。启动系统操作后请等待完成。').classes('vw-muted text-sm')
        with ui.row().classes('items-center gap-2 flex-wrap'):
            self._system_buttons = [
                _button('查看并清空回收站…', 'delete_outline', lambda: self._launch('recycle')),
                _button('分析系统补丁', 'analytics', lambda: self._launch('analyze')),
                _button('清理过期系统补丁…', 'system_update', self._confirm_components),
            ]
        self._system_status = _status('').classes('whitespace-pre-wrap max-h-60 overflow-auto')
        self._render_cleanup_rows(0)
        self._cleanup_controls()

    def _clear_preview(self):
        self._preview = self._detail_group = None
        self._checks.clear()
        self._groups.clear()
        self._selected.set_text('')
        self._cleanup_button.disable()
        self._render_cleanup_rows(0)

    def _cleanup_controls(self):
        idle = _WINDOWS and self._cleanup_cancel is None
        allowed = idle and self._restricted_reason is None
        self._preview_button.set_enabled(idle)
        self._cancel_cleanup.set_visibility(self._cleanup_cancel is not None)
        for button in self._system_buttons:
            button.set_enabled(allowed)
        keys = self._chosen()
        self._cleanup_button.set_enabled(allowed and bool(keys))
        if self._preview is not None:
            count = size = 0
            for group in self._preview.groups:
                if group.key in keys:
                    count += len(group.items)
                    size += sum(item.size for item in group.items)
            self._selected.set_text(f'已选 {len(keys)} 类 · {count:,} 个文件 · 预计 {_size(size)}')

    def _chosen(self):
        return frozenset(key for key, box in self._checks.items() if box.value)

    def _show_groups(self, snapshot):
        self._preview = snapshot
        groups = snapshot.groups
        sizes = {g.key: sum(item.size for item in g.items) for g in groups}
        ready = sum(sizes.values())
        busy = sum(g.busy_bytes for g in groups)
        retained = sum(g.retained_bytes for g in groups)
        overflow = sum(g.overflow_bytes for g in groups)
        estimate = sum(g.estimate_bytes for g in groups)
        with self._groups:
            with ui.row().classes('w-full gap-x-6 gap-y-2 items-center'):
                for label, size in (('已发现', ready + busy + retained + overflow), ('当前可清理', ready),
                                    ('占用或暂不可用', busy), ('保留期内', retained)):
                    with ui.column().classes('gap-0'):
                        _status(label)
                        ui.label(_size(size)).classes('text-lg font-semibold')
            if overflow or any(g.limited for g in groups):
                _status(f'部分分类达到上限，显示已统计的大小。超出本次清理清单：{_size(overflow)}。')
            if estimate:
                _status(f'另有 {_size(estimate)} 仅供估算，不计入已发现或可清理大小。')
            if any(g.busy_count for g in groups):
                _status('占用中的文件不会删除。退出对应软件（包括后台进程）后，点击「扫描垃圾」重新检查。')
            unavailable = []
            for group in groups:
                count = len(group.items)
                if not (count or group.busy_count or group.retained_count or group.overflow_bytes
                        or group.estimate_bytes or group.limited):
                    unavailable.append(group)
                    continue
                with ui.row().classes('w-full items-center gap-2'):
                    if count:
                        label = f'{group.title} · 可清理 {count:,} 项 · {_size(sizes[group.key])}'
                        self._checks[group.key] = ui.checkbox(
                            label, value=group.default, on_change=self._cleanup_controls).classes('font-medium')
                        if self._detail_group is None:
                            self._detail_group = group
                        ui.button('查看可清理文件', on_click=lambda g=group: self._details_for(g)).props('flat dense')
                    else:
                        ui.label(group.title).classes('font-medium')
                    if group.busy_count:
                        _status(f'占用或暂不可用 {group.busy_count:,} 项 · {_size(group.busy_bytes)}')
                    if group.retained_count:
                        _status(f'保留期内 {group.retained_count:,} 项 · {_size(group.retained_bytes)}')
                    if group.estimate_bytes:
                        _status(f'仅估算 {_size(group.estimate_bytes)}')
                    if group.overflow_bytes:
                        _status(f'超出本次清单 {_size(group.overflow_bytes)}')
                _status(group.description)
                if group.notes:
                    _status('；'.join(group.notes)).classes('break-all max-h-24 overflow-auto')
            if unavailable:
                with ui.expansion(f'未匹配或已跳过 · {len(unavailable)} 类',
                                  value=len(unavailable) == len(groups)).classes('w-full'):
                    for group in unavailable:
                        ui.label(group.title).classes('font-medium')
                        _status('；'.join([group.description, *group.notes])).classes('break-all')
        self._render_cleanup_rows(0)

    def _details_for(self, group):
        if self._preview and any(group is g for g in self._preview.groups):
            self._detail_group = group
            self._render_cleanup_rows(0)

    def _render_cleanup_rows(self, page):
        group = self._detail_group
        entries = group.items if group else ()
        total = (len(entries) + _PAGE_SIZE - 1) // _PAGE_SIZE
        self._page = min(max(0, page), max(0, total - 1))
        start = self._page * _PAGE_SIZE
        self._cleanup_table.update_rows([{'id': i, 'path': entry.path, 'size': _size(entry.size)}
                                         for i, entry in enumerate(entries[start:start + _PAGE_SIZE], start)])
        self._previous.set_enabled(self._page > 0)
        self._next.set_enabled(self._page + 1 < total)
        self._page_label.set_text(f'{group.title} · {self._page + 1} / {total}' if total else '—')

    def _start_preview(self):
        self._launch('preview')

    def _stop_cleanup(self):
        if self._cleanup_cancel is not None:
            self._cleanup_cancel.set()
            self._cancel_cleanup.disable()

    def _close_confirmation(self):
        dialog, self._confirmation = self._confirmation, None
        if dialog is not None:
            dialog.close()
            dialog.delete()

    def _ask(self, title, message, action):
        if not self._available() or self._confirmation is not None:
            return

        def answer(yes):
            if self._confirmation is dialog:
                self._close_confirmation()
                if yes and self._available():
                    action()

        with self._panels['cleanup']:
            with ui.dialog().props('persistent') as dialog, ui.card().classes('vw-card gap-3'):
                ui.label(title).classes('text-lg font-semibold')
                ui.label(message).classes('whitespace-pre-wrap break-all max-h-72 overflow-auto')
                with ui.row().classes('justify-end w-full gap-2'):
                    _button('取消', 'close', lambda: answer(False), flat=True).props('autofocus')
                    _button('确认清理', 'delete_forever', lambda: answer(True)).props('color=negative')
        self._confirmation = dialog
        dialog.open()

    def _confirm_cleanup(self):
        snapshot, keys = self._preview, self._chosen()
        if snapshot is None or not keys:
            return
        names = '、'.join(g.title for g in snapshot.groups if g.key in keys)
        self._ask('永久删除所选文件？', f'{names}\n{self._selected.text}。操作不可撤销。',
                  lambda: self._launch('apply', snapshot, keys))

    def _confirm_components(self):
        self._ask('清理已被替代的系统组件？', '由 Windows 执行组件维护，可能需要较长时间。不会清空回收站或重启。',
                  lambda: self._launch('components'))

    def _available(self, preview=False):
        return (_WINDOWS and self._in_section('cleanup') and self._cleanup_cancel is None
                and (preview or self._restricted_reason is None))

    def _launch(self, operation, snapshot=None, keys=None):
        if not self._available(operation == 'preview') or self._confirmation is not None:
            return
        if operation == 'apply' and (snapshot is not self._preview or keys != self._chosen() or not keys):
            return
        files = operation in ('preview', 'apply')
        status = self._cleanup_status if files else self._system_status
        if maintenance_gate.locked():
            status.set_text('清理或快速扫描正在进行，请稍后再试。')
            return
        if files:
            self._clear_preview()
        cancel = self._cleanup_cancel = Event()
        self._cleanup_controls()
        self._cancel_cleanup.set_enabled(files)
        status.set_text('正在处理，请稍候…')
        self._start_task(self._run_cleanup(operation, cancel, status, snapshot, keys))

    async def _run_cleanup(self, operation, cancel, status, snapshot, keys):
        latest = ['']

        def report(message):
            latest[0] = message

        def run():
            if not maintenance_gate.acquire(blocking=False):
                raise RuntimeError('清理或快速扫描正在进行，请稍后再试。')
            try:
                if cancel.is_set():
                    return None
                if operation == 'preview':
                    return cleanup_rules.preview(cancel, report)
                if operation == 'apply':
                    return cleanup_rules.apply(snapshot, keys, cancel, report)
                if operation == 'recycle':
                    return cleanup_actions.recycle_preview()
                if operation == 'empty':
                    return cleanup_actions.empty_recycle_bin(snapshot)
                if operation in ('analyze', 'components'):
                    return cleanup_actions.component_cleanup(operation == 'analyze')
                raise ValueError('未知清理操作')
            finally:
                maintenance_gate.release()

        recycle = None
        try:
            work = asyncio.create_task(asyncio.to_thread(run))
            while not work.done():
                await asyncio.wait({work}, timeout=.25)
                if not self._closed and latest[0] and latest[0] != status.text and not cancel.is_set():
                    status.set_text(latest[0])
            result = work.result()
            if self._closed:
                return
            if result is None or (cancel.is_set() and operation in ('preview', 'recycle')):
                status.set_text('已取消。')
            elif operation == 'preview':
                self._show_groups(result)
                status.set_text('预览完成。仅勾选的可清理文件会进入确认清单。' if self._checks else
                                '当前没有可直接清理的文件，请查看下方分类说明。')
            elif operation == 'recycle':
                recycle = result
                status.set_text(result.summary)
            else:
                status.set_text(str(result))
        except Exception as exc:
            if not self._closed:
                status.set_text(f'操作未完成：{exc}')
        finally:
            self._cleanup_cancel = None
            if not self._closed:
                self._cleanup_controls()
        if recycle is not None and recycle.count and not cancel.is_set():
            self._ask('永久清空当前用户的回收站？', recycle.summary + '\n将清空以上范围的所有项目，无法撤销。',
                      lambda: self._launch('empty', recycle))

    def _render_disk(self):
        ui.label(t('硬盘健康')).classes('text-lg font-semibold')
        ui.label('显示 Windows 报告的物理硬盘状态，不是 SMART 健康百分比。').classes('vw-muted text-sm')
        with ui.row().classes('items-center gap-2 flex-wrap'):
            self._disk_start = _button('读取状态并开始采样', 'play_arrow', self._start_disk)
            self._disk_start.set_enabled(_WINDOWS)
            self._disk_end = _button('停止采样', 'stop', self._stop_disk, flat=True)
            self._disk_end.disable()
        self._disk_status = _status('尚未读取。' if _WINDOWS else '硬盘健康仅支持 Windows。')
        self._disk_table = _table(('disk', '物理硬盘'), ('size', '大小'), ('health', '健康状态'),
                                  ('operation', '运行状态'))
        ui.label('进程 I/O 写入排行榜').classes('text-base font-semibold')
        ui.label('统计采样期间进程发出的 I/O 写入字节数。短时进程或无权读取的进程可能漏记。'
                 '离开工具时停止，最多显示前 100 项。').classes('vw-muted text-sm')
        self._writes_status = _status('尚未采样。')
        self._writes_table = _table(('process', '进程'), ('pid', 'PID'), ('bytes', '累计写入'))

    def _start_disk(self):
        if not _WINDOWS or not self._in_section('disk') or self._disk_busy:
            return
        self._disk_busy = True
        stop = self._disk_stop = asyncio.Event()
        self._disk_start.disable()
        self._disk_end.enable()
        self._disk_table.update_rows([])
        self._writes_table.update_rows([])
        self._disk_status.set_text(t('正在读取硬盘状态…'))
        self._writes_status.set_text('正在采集进程写入基线…')
        self._start_task(self._run_disk(stop))

    def _stop_disk(self):
        if self._disk_stop is None or self._disk_stop.is_set():
            return
        self._disk_stop.set()
        if not self._closed:
            self._disk_end.disable()
            if self._disk_status.text == t('正在读取硬盘状态…'):
                self._disk_status.set_text('已停止等待硬盘状态。')
            self._writes_status.set_text('采样已停止。')

    async def _run_disk(self, stop):
        try:
            await asyncio.gather(self._query_disks(stop), self._sample_writes(stop))
        finally:
            self._disk_stop = None
            self._disk_busy = False
            if not self._closed:
                self._disk_end.disable()
                self._disk_start.set_enabled(_WINDOWS)

    async def _query_disks(self, stop):
        if stop.is_set():
            return
        try:
            result = await asyncio.to_thread(disk_health.query_physical_disks)
        except Exception:
            if not stop.is_set():
                self._disk_status.set_text('无法读取物理硬盘状态。')
            return
        if stop.is_set():
            return
        if result.error:
            self._disk_status.set_text(result.error)
            return
        labels = {'healthy': t('健康'), 'warning': t('警告'), 'unhealthy': t('不健康')}
        self._disk_status.set_text('已读取 Windows 报告。' if result.disks else t('未发现可读取的物理硬盘。'))
        self._disk_table.update_rows([
            {'id': i, 'disk': disk.name or disk.device_id or '—', 'size': _size(disk.size_bytes),
             'health': labels.get((disk.health_status or '').casefold(), t('未知')),
             'operation': '、'.join(disk.operational_status) or t('未知')}
            for i, disk in enumerate(result.disks)
        ])

    async def _sample_writes(self, stop):
        sampler = disk_health.ProcessWriteSampler()
        while not stop.is_set():
            try:
                rows = await asyncio.to_thread(sampler.sample)
            except Exception:
                if not stop.is_set():
                    self._writes_table.update_rows([])
                    self._writes_status.set_text(t('无法读取进程写入统计。'))
            else:
                if not stop.is_set():
                    self._writes_status.set_text('正在采样。' if rows else '正在采样，暂无可观察的写入。')
                    self._writes_table.update_rows([
                        {'id': f'{row.pid}:{row.create_time}', 'process': row.name,
                         'pid': row.pid, 'bytes': _size(row.write_bytes)} for row in rows[:_WRITE_LIMIT]
                    ])
            try:
                await asyncio.wait_for(stop.wait(), timeout=2)
            except TimeoutError:
                pass

    async def shutdown(self) -> None:
        """Prevent new work, request cooperative cancellation and drain workers."""
        if not self._closed:
            if self._suite is not None:
                self._suite.leave()
            self._closed = True
            self._active = False
            self._close_confirmation()
            self._close_tool_dialog()
            if self._tool_cancel is not None:
                self._tool_cancel.set()
            self._preview = None
            if self._cleanup_cancel is not None:
                self._cleanup_cancel.set()
            self._stop_disk()
        if self._tasks:
            await asyncio.shield(asyncio.gather(*self._tasks, return_exceptions=True))
