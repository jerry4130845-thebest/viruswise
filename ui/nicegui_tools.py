"""Tools and maintenance for the NiceGUI desktop; no startup work."""
from __future__ import annotations

import asyncio
import sys
from html import escape
from threading import Event

from nicegui import ui

from core import disk_health, temp_cleanup
from ui import nicegui_legacy_tools
from ui.i18n import t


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
            ui.label('打开常用 Windows 工具、清理临时文件并查看硬盘状态。').classes('vw-muted')
            with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                self._nav = {}
                for section, label, icon in (
                    ('overview', '小工具', 'build'), ('cleanup', '垃圾清理', 'cleaning_services'),
                    ('disk', '硬盘健康', 'storage'),
                ):
                    self._nav[section] = _button(label, icon, lambda section=section: self._show(section), flat=True)
        for name, render in (('overview', self._render_overview), ('cleanup', self._render_cleanup),
                             ('disk', self._render_disk)):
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
        elif self._section == 'cleanup':
            self._close_confirmation()
            if self._cleanup_cancel is not None:
                self._cleanup_cancel.set()
            if self._preview is not None:
                self._preview = None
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

    def _render_cleanup(self):
        ui.label(t('垃圾清理')).classes('text-lg font-semibold')
        ui.label('仅预览当前 Windows 用户本地临时目录中至少 24 小时未修改的候选文件。'
                 '确认后永久删除，不经过回收站；后端会重新校验预览中的文件。').classes('vw-muted text-sm')
        if not _WINDOWS:
            _status('临时文件清理仅支持 Windows。')
        elif self._restricted_reason is not None:
            _status(f'当前为受限模式：仅可预览，不能删除。{self._restricted_reason}')
        with ui.row().classes('items-center gap-2 flex-wrap'):
            self._preview_button = _button('预览可清理文件', 'preview', self._start_preview)
            self._preview_button.set_enabled(_WINDOWS)
            self._cleanup_button = _button('确认清理…', 'delete_outline', self._confirm_cleanup)
            self._cleanup_button.disable()
        self._cleanup_status = _status('尚未预览。')
        self._cleanup_table = _table(('path', '文件路径'), ('size', '大小'))
        with ui.row().classes('items-center gap-2'):
            self._previous = _button('上一页', 'chevron_left', lambda: self._render_cleanup_rows(self._page - 1), flat=True)
            self._page_label = ui.label('—').classes('vw-muted text-sm')
            self._next = _button('下一页', 'chevron_right', lambda: self._render_cleanup_rows(self._page + 1), flat=True)
        self._render_cleanup_rows(0)

    def _render_cleanup_rows(self, page):
        entries = self._preview.candidates if self._preview is not None else ()
        total = (len(entries) + _PAGE_SIZE - 1) // _PAGE_SIZE
        self._page = min(max(0, page), max(0, total - 1))
        start = self._page * _PAGE_SIZE
        self._cleanup_table.update_rows([{'id': i, 'path': entry.path, 'size': _size(entry.size)}
                                         for i, entry in enumerate(entries[start:start + _PAGE_SIZE], start)])
        self._previous.set_enabled(self._page > 0)
        self._next.set_enabled(self._page + 1 < total)
        self._page_label.set_text(f'{self._page + 1} / {total}' if total else '—')
        self._cleanup_button.set_enabled(bool(entries) and self._restricted_reason is None and _WINDOWS)

    def _start_preview(self):
        if _WINDOWS and self._in_section('cleanup') and self._cleanup_cancel is None:
            self._close_confirmation()
            self._start_cleanup()

    def _close_confirmation(self):
        dialog, self._confirmation = self._confirmation, None
        if dialog is not None:
            dialog.close()
            dialog.delete()

    def _can_confirm(self, preview):
        return (_WINDOWS and self._in_section('cleanup') and self._restricted_reason is None
                and self._cleanup_cancel is None and preview is not None and not preview.cancelled
                and preview is self._preview and preview.total_files > 0)

    def _confirm_cleanup(self):
        preview = self._preview
        if self._confirmation is not None or not self._can_confirm(preview):
            return

        def accept():
            # Never accept a click from an old dialog or a superseded snapshot.
            if self._confirmation is dialog and self._can_confirm(preview):
                self._close_confirmation()
                self._start_cleanup(preview)

        def cancel():
            if self._confirmation is dialog:
                self._close_confirmation()

        with self._panels['cleanup']:
            with ui.dialog().props('persistent') as dialog, ui.card().classes('vw-card gap-3'):
                ui.label('永久删除临时文件？').classes('text-lg font-semibold')
                ui.label(f'将尝试删除当前预览的 {preview.total_files} 个文件（{_size(preview.total_bytes)}）。'
                         '此操作不可撤销。').classes('break-words')
                with ui.row().classes('justify-end w-full gap-2'):
                    _button('取消', 'close', cancel, flat=True).props('autofocus')
                    _button('永久删除', 'delete_forever', accept).props('color=negative')
        self._confirmation = dialog
        dialog.open()

    def _start_cleanup(self, preview=None):
        self._preview = None
        self._render_cleanup_rows(0)
        cancel = self._cleanup_cancel = Event()
        self._preview_button.disable()
        self._cleanup_status.set_text(t('正在清理临时文件…') if preview is not None else t('正在扫描临时文件…'))
        self._start_task(self._run_cleanup(cancel, preview))

    async def _run_cleanup(self, cancel, preview):
        try:
            if cancel.is_set():
                text = '操作已取消。'
            elif preview is None:
                result = await asyncio.to_thread(temp_cleanup.preview_cleanup, cancel_event=cancel)
                if cancel.is_set() or result.cancelled:
                    text = '预览已取消。'
                else:
                    self._preview = result
                    text = (f'预览：{result.total_files} 个文件 · {_size(result.total_bytes)}'
                            f' · 跳过 {result.skipped_count} 项')
            else:
                result = await asyncio.to_thread(temp_cleanup.apply_cleanup, preview, cancel_event=cancel)
                text = (f'已删除 {result.deleted_count} 个文件 · {_size(result.deleted_bytes)}'
                        f' · 跳过 {result.skipped_count} 项')
                if result.cancelled:
                    text = f'清理已停止。{text}'
        except temp_cleanup.CleanupError as exc:
            text = {'unsafe_root': '临时目录不符合安全要求。',
                    'invalid_snapshot': '清理预览已失效，请重新预览。',
                    'root_unavailable': '无法安全打开当前用户的临时目录。',
                    'unsupported_platform': '此系统不支持临时文件清理。'
                    }.get(exc.code, t('无法扫描或清理临时文件。'))
        except Exception:
            text = t('无法扫描或清理临时文件。')
        finally:
            self._cleanup_cancel = None
            if not self._closed:
                self._preview_button.set_enabled(_WINDOWS)
        if not self._closed:
            self._cleanup_status.set_text(text)
            self._render_cleanup_rows(0)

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
