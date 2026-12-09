"""Tools and maintenance for the NiceGUI desktop; no startup work."""
from __future__ import annotations

import asyncio
import sys
from threading import Event

from nicegui import ui

from core import disk_health, temp_cleanup
from utils import update_checker
from versions import CURRENT_VERSION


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
    return ui.table(columns=[{'name': key, 'label': name, 'field': key, 'align': 'left'}
                             for key, name in columns],
                    rows=[], row_key='id', pagination=0).props('flat bordered dense hide-pagination').classes('w-full')


def _status(text):
    return ui.label(text).props('role=status').classes('vw-muted text-sm break-words')


def _button(text, icon, callback, *, flat=False):
    return ui.button(text, icon=icon, on_click=callback).props(
        'rounded no-caps flat' if flat else 'rounded no-caps unelevated')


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
        self._update_busy = False
        self._panels = {}

        with ui.card().classes('vw-card gap-3'):
            ui.label('工具与维护').classes('vw-title')
            ui.label('清理临时文件、查看硬盘状态和检查版本。').classes('vw-muted')
            with ui.row().classes('w-full items-center gap-2 flex-wrap'):
                self._nav = {}
                for section, label, icon in (
                    ('overview', '小工具', 'build'), ('cleanup', '垃圾清理', 'cleaning_services'),
                    ('disk', '硬盘健康', 'storage'), ('about', '关于与更新', 'info'),
                ):
                    self._nav[section] = _button(label, icon, lambda section=section: self._show(section), flat=True)
        for name, render in (('overview', self._render_overview), ('cleanup', self._render_cleanup),
                             ('disk', self._render_disk), ('about', self._render_about)):
            with ui.card().classes('vw-card gap-3') as self._panels[name]:
                render()
        self._show('overview')
        ui.context.client.on_disconnect(self._disconnect)

    def _render_overview(self):
        ui.label('小工具').classes('text-lg font-semibold')
        for label, reason in (
            ('创建桌面快捷方式', '尚未接入新版，不会创建快捷方式。'),
            ('打开隔离区文件夹', '尚未接入新版，请使用旧版工具。'),
            ('管理自启动（Autoruns）', '尚未接入新版，不会下载或运行第三方程序。'),
        ):
            with ui.row().classes('w-full items-center gap-x-4 gap-y-1 flex-wrap'):
                ui.label(label).classes('font-medium')
                ui.label(reason).classes('vw-muted text-sm')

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
        if self._section == 'disk':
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
        if not self._closed:
            self._leave_section()

    def _start_task(self, work):
        task = asyncio.create_task(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _render_cleanup(self):
        ui.label('垃圾清理').classes('text-lg font-semibold')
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
        self._cleanup_status.set_text('正在清理临时文件…' if preview is not None else '正在扫描临时文件…')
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
                    }.get(exc.code, '无法扫描或清理临时文件。')
        except Exception:
            text = '无法扫描或清理临时文件。'
        finally:
            self._cleanup_cancel = None
            if not self._closed:
                self._preview_button.set_enabled(_WINDOWS)
        if not self._closed:
            self._cleanup_status.set_text(text)
            self._render_cleanup_rows(0)

    def _render_disk(self):
        ui.label('硬盘健康').classes('text-lg font-semibold')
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
        ui.label('从本次采样起统计，不等于实际落盘量；短时进程和无权读取的进程可能漏记。'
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
        self._disk_status.set_text('正在读取硬盘状态…')
        self._writes_status.set_text('正在采集进程写入基线…')
        self._start_task(self._run_disk(stop))

    def _stop_disk(self):
        if self._disk_stop is None or self._disk_stop.is_set():
            return
        self._disk_stop.set()
        if not self._closed:
            self._disk_end.disable()
            if self._disk_status.text == '正在读取硬盘状态…':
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
        labels = {'healthy': '健康', 'warning': '警告', 'unhealthy': '不健康'}
        self._disk_status.set_text('已读取 Windows 报告。' if result.disks else '未发现可读取的物理硬盘。')
        self._disk_table.update_rows([
            {'id': i, 'disk': disk.name or disk.device_id or '—', 'size': _size(disk.size_bytes),
             'health': labels.get((disk.health_status or '').casefold(), '未知'),
             'operation': '、'.join(disk.operational_status) or '未知'}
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
                    self._writes_status.set_text('无法读取进程写入统计。')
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

    def _render_about(self):
        ui.label('关于 VirusWise').classes('text-lg font-semibold')
        ui.label(f'当前版本：{CURRENT_VERSION}')
        with ui.row().classes('items-center gap-4 flex-wrap'):
            ui.link('GitHub 项目主页', f'https://github.com/{update_checker.REPOSITORY}', new_tab=True)
            ui.link('B 站空间', 'https://space.bilibili.com/435616692', new_tab=True)
        ui.separator()
        ui.label('检查更新').classes('text-base font-semibold')
        ui.label('仅在点击后向 GitHub 查询正式版本，不写入更新检查设置。'
                 '自动检查、更新包下载及安装尚未接入新版。').classes('vw-muted text-sm')
        self._update_button = _button('检查更新', 'update', self._start_update)
        self._update_status = _status('尚未检查。')
        self._release_link = ui.link('查看 GitHub 发布页', update_checker.RELEASES_URL, new_tab=True)

    def _start_update(self):
        if not self._in_section('about') or self._update_busy:
            return
        self._update_busy = True
        self._update_button.disable()
        self._update_status.set_text('正在检查…')
        self._start_task(self._check_update())

    async def _check_update(self):
        try:
            if self._closed:
                return
            # The public legacy wrapper persists last_update_check_at. Reuse only
            # its release lookup/validation, never the settings or installer path.
            result = await asyncio.to_thread(update_checker._fetch_latest_release)
            if result.status == 'available':
                text = f'发现新版本 {result.latest_version}。请在 GitHub 发布页查看详情。'
            elif result.status == 'up_to_date':
                text = '当前版本无需更新。'
            else:
                text = result.message or '无法判断是否有更新。'
        except Exception:
            text = '检查更新失败。请检查网络，或前往 GitHub 发布页查看。'
        finally:
            self._update_busy = False
            if not self._closed:
                self._update_button.enable()
        if not self._closed:
            self._update_status.set_text(text)

    async def shutdown(self) -> None:
        """Prevent new work, request cooperative cancellation and drain workers."""
        if not self._closed:
            self._closed = True
            self._active = False
            self._close_confirmation()
            self._preview = None
            if self._cleanup_cancel is not None:
                self._cleanup_cancel.set()
            self._stop_disk()
        if self._tasks:
            await asyncio.shield(asyncio.gather(*self._tasks, return_exceptions=True))
