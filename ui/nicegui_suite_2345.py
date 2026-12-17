"""Page-scoped product inventory. No work before the user requests a preview."""
import asyncio
from threading import Event

from nicegui import ui

from core import suite_2345 as suite
from ui.i18n import t


class _Panel:
    def __init__(self):
        self.stop = Event()
        self.busy = False
        self.rows = []
        self.client = ui.context.client
        self.client.on_disconnect(self.leave)
        ui.label(t('2345 全家桶卸载')).classes('text-lg font-medium')
        ui.label(t('只读识别安装登记和相关线索。无法核实的项目请在 Windows 已安装的应用中检查。')).classes('vw-muted')
        with ui.row().classes('items-center'):
            self.refresh = ui.button(t('识别 / 复查'), icon='search', on_click=self.scan)
            self.select = ui.button(t('全选已核实项'), on_click=self.select_all).props('flat')
            self.remove = ui.button(t('卸载所选项'), on_click=self.request).props('outline')
            self.cancel = ui.button(t('取消后续操作'), on_click=self.leave).props('flat')
            ui.button(t('Windows 已安装的应用'), on_click=self.settings).props('flat')
        self.status = ui.label('').props('role=status')
        self.listing = ui.column().classes('w-full gap-2')
        with ui.dialog().props('persistent') as self.dialog, ui.card().classes('vw-card'):
            self.summary = ui.label('').classes('whitespace-pre-wrap break-all')
            ui.label(t('请先切换输入法、备份浏览器数据。将逐个打开官方卸载向导，请自行确认是否保留个人资料。'))
            with ui.row():
                ui.button(t('取消'), on_click=self.dialog.close).props('flat')
                ui.button(t('确认卸载'), on_click=self.confirm)
        self.pending = ()
        self.controls()

    def controls(self):
        available = not self.busy and any(item.identity for item, _, _ in self.rows)
        self.refresh.set_enabled(not self.busy)
        self.select.set_enabled(available)
        self.remove.set_enabled(available)
        self.cancel.set_enabled(self.busy)
        for item, box, _ in self.rows:
            box.set_enabled(bool(item.identity) and not self.busy)

    def leave(self):
        self.stop.set()
        self.pending = ()
        self.dialog.close()
        if self.busy:
            self.status.set_text(t('已取消后续操作。已打开的卸载向导请自行处理。'))

    async def settings(self):
        try:
            await asyncio.to_thread(suite.open_settings)
        except Exception:
            self.status.set_text(t('无法打开系统设置，请手动进入 Windows 设置 → 应用 → 已安装的应用。'))

    async def scan(self):
        if self.busy:
            return
        self.pending = ()
        self.busy = True
        self.stop = stop = Event()
        self.rows.clear()
        self.listing.clear()
        self.controls()
        self.status.set_text(t('正在核实安装信息…'))
        try:
            items, notes = await asyncio.to_thread(suite.preview, stop)
            if stop.is_set():
                return
            with self.listing:
                for item in items:
                    entry = item.entry
                    with ui.card().classes('vw-card w-full gap-1'):
                        box = ui.checkbox(f'{entry.name} · {entry.version or "—"} · {entry.scope}')
                        ui.label(f'{entry.publisher or "—"} · {entry.folder or "—"}').classes('break-all')
                        size = t('未知') if item.size is None else f'{item.size:,} B'
                        ui.label(t('去重占用：') + size + ' · ' + t(item.evidence)).classes('vw-muted')
                        result = ui.label('').props('role=status')
                        self.rows.append((item, box, result))
                for note in notes:
                    ui.label(t(note)).classes('vw-muted text-sm break-all')
            self.status.set_text(f'识别到 {len(items)} 项登记，可选 {sum(bool(i.identity) for i in items)} 项。')
        except Exception:
            self.status.set_text(t('无法完成识别，请从 Windows 已安装的应用核对。'))
        finally:
            self.busy = False
            self.controls()

    def select_all(self):
        if not self.busy:
            boxes = [box for item, box, _ in self.rows if item.identity]
            value = not all(box.value for box in boxes)
            for box in boxes:
                box.set_value(value)

    def request(self):
        if self.busy or self.dialog.value:
            return
        self.pending = tuple((item, result) for item, box, result in self.rows if item.identity and box.value)
        if not self.pending:
            self.status.set_text(t('请先选择已核实的项目。'))
            return
        self.summary.set_text('\n'.join(f'{item.entry.name} · {item.entry.version} · {item.entry.folder}'
                                        for item, _ in self.pending))
        self.dialog.open()

    async def confirm(self):
        if self.busy or not self.dialog.value or not self.pending:
            return
        queue, self.pending = self.pending, ()
        self.dialog.close()
        self.stop = stop = Event()
        self.busy = True
        self.controls()
        try:
            for index, (item, result) in enumerate(queue, 1):
                if stop.is_set() or not self.client.has_socket_connection:
                    break
                self.status.set_text(f'{index}/{len(queue)} · {item.entry.name}')
                result.set_text(t('核实入口并等待向导完成…'))
                message, proceed = await asyncio.to_thread(suite.uninstall, item, stop)
                result.set_text(t(message))
                if not proceed:
                    break
            if not stop.is_set():
                self.status.set_text(t('本轮已结束，逐项结果见下方。请点击复查刷新安装信息。'))
        finally:
            self.busy = False
            self.controls()


def render():
    return _Panel()
