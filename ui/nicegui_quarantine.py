"""Pending service leases and on-demand quarantine workspace for the NiceGUI desktop."""
import asyncio
from contextlib import nullcontext
import re

from nicegui import run, ui

from ui.nicegui_defense_alert import service_query
from utils.quarantine import list_quarantine_records, restore_quarantine


# Keep invisible controls and invalid UTF-8 out of untrusted ZIP display text.
_UNSAFE_TEXT = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u202a-\u202e\u2066-\u2069]")


def _display(value):
    return _UNSAFE_TEXT.sub(lambda match: f"\\u{ord(match[0]):04x}", value)


PENDING_TITLE = '待处理&隔离项'


class QuarantinePage:
    def __init__(self, content=None, *, restricted_reason=None):
        self._closed = False
        self._busy = False
        self._restricted_reason = restricted_reason
        self._client = ui.context.client
        self._active = False
        self._pause_generation = 0
        self._pause_busy = False
        self._pause_decision = None
        self._rows = {}
        self._pending = None
        self._task = None
        self._content = content if content is not None else nullcontext()
        with self._content:
            ui.label(PENDING_TITLE).classes('vw-title')
            self._render_pause()
            with ui.card().classes('vw-card gap-3 w-full'):
                ui.label('隔离项').classes('text-lg font-semibold')
                ui.label('仅可还原已核实的记录。还原回原位置，不会覆盖已有文件；旧记录或无法核实的记录仅供查看。').classes('vw-muted')
                if restricted_reason is not None:
                    ui.label(f'受限模式：只能查看记录。{restricted_reason}').classes('vw-muted')
                with ui.row().classes('items-center gap-2'):
                    self._refresh = ui.button('刷新', icon='refresh', on_click=self.refresh).props('flat no-caps')
                    self._restore = ui.button('还原选中项', icon='restore', on_click=self._confirm).props('no-caps')
                self._status = ui.label('尚未读取记录。').props('role=status').classes('vw-muted break-all')
                columns = [("name", "文件名"), ("source_path", "原位置"), ("archived_at", "隔离时间"),
                           ("size", "字节数"), ("display_status", "状态")]
                self._table = ui.table(columns=[dict(name=key, label=label, field=key, align='left')
                                               for key, label in columns], rows=[], row_key='id',
                                       selection='single', pagination=15,
                                       on_select=lambda _: self._controls()).classes('w-full')
                self._dialog = ui.dialog().props('persistent')
                with self._dialog, ui.card().classes('vw-card gap-3'):
                    ui.label('还原选中的隔离文件？').classes('text-lg font-semibold')
                    ui.label('还原会将可能有风险的文件放回原位置，不会打开或运行它。').classes('break-words')
                    self._target = ui.label('').classes('break-all')
                    with ui.row().classes('justify-end w-full'):
                        ui.button('取消', on_click=self.dismiss_confirmation).props('flat autofocus no-caps')
                        ui.button('确认还原', on_click=self._apply).props('no-caps')
        self._controls()
        self._client.on_disconnect(self.close)

    def _render_pause(self):
        with ui.card().classes('vw-card gap-3 w-full'):
            ui.label('已挂起进程').classes('text-lg font-semibold')
            ui.label('只可恢复防御服务已核验的本次挂起，不会修改规则或白名单。').classes('vw-muted')
            self._pause_status = ui.label('尚未查询。' if self._restricted_reason is None else
                                          '当前会话不能查询或恢复已挂起进程。').props('role=status').classes('vw-muted')
            self._pause_button = ui.button('查看当前挂起', icon='pause_circle_outline',
                                           on_click=self._inspect_service_pause).props('outline rounded no-caps')
            self._pause_button.set_enabled(self._restricted_reason is None)

    def set_active(self, active):
        if self._active and not active:
            self.dismiss_confirmation()
            self._pause_generation += 1
            if self._pause_decision is not None:
                self._pause_decision.submit(False)
            self._pause_status.set_text('请重新查询当前挂起。' if self._restricted_reason is None else
                                        '当前会话不能查询或恢复已挂起进程。')
        self._active = active

    def _can_request_pause(self):
        return (not self._closed and self._active and self._restricted_reason is None
                and self._client.has_socket_connection)

    async def _inspect_service_pause(self):
        if not self._can_request_pause() or self._pause_busy:
            return
        from core.defense_pause_protocol import desktop_pause_request

        generation = self._pause_generation

        def current():
            return generation == self._pause_generation and self._can_request_pause()

        self._pause_busy = True
        self._pause_button.disable()
        self._pause_status.set_text('正在查询已挂起进程…')
        try:
            reply = await run.io_bound(service_query, desktop_pause_request)
            if not current():
                return
            match = re.fullmatch(rb'VW1 pending ([0-9a-f]{32})', reply) if isinstance(reply, bytes) else None
            if match is None:
                # The protocol deliberately uses the same reply for no lease and failed verification.
                self._pause_status.set_text('没有可处置的挂起，或无法验证防御服务。')
                return
            event_id = match[1].decode('ascii')
            self._pause_status.set_text('已核验：本次 PowerShell 进程暂时挂起。')
            with ui.dialog() as decision, ui.card().classes('vw-card gap-3'):
                ui.label('Windows 防御服务暂时挂起了一个 PowerShell 进程。')
                ui.label('可以立即恢复本次挂起。此操作不修改规则或白名单。')
                ui.label('本次事件没有经过核验的文件，不能复扫。').classes('vw-muted')
                with ui.row():
                    ui.button('不操作', on_click=lambda: decision.submit(False)).props('flat autofocus no-caps')
                    ui.button('恢复本次', on_click=lambda: decision.submit(True)).props('no-caps')
            self._pause_decision = decision
            try:
                # Match existing confirmation timeout; the service still validates lease freshness itself.
                async with asyncio.timeout(30):
                    confirmed = await decision
            except TimeoutError:
                confirmed = False
            finally:
                self._pause_decision = None
                decision.delete()
            if not current():
                return
            if confirmed is not True:
                self._pause_status.set_text('未请求恢复。请重新查询当前挂起。')
                return
            reply = await run.io_bound(service_query, desktop_pause_request, event_id)
            if current():
                self._pause_status.set_text('已恢复本次进程。' if reply == b'VW1 resumed' else
                                            '未确认恢复：事件可能已经结束或服务不可用。')
        finally:
            self._pause_busy = False
            if not self._closed and self._restricted_reason is None:
                self._pause_button.enable()

    def _selected(self):
        selected = self._table.selected
        if len(selected) != 1 or not isinstance(selected[0], dict):
            return None
        record_id = selected[0].get('id')
        return self._rows.get(record_id) if isinstance(record_id, str) else None

    def _controls(self):
        row = self._selected()
        available = not self._closed and not self._busy and self._pending is None
        self._refresh.set_enabled(available)
        self._restore.set_enabled(available and self._restricted_reason is None
                                  and row is not None and row['restorable'])

    def dismiss_confirmation(self):
        if self._pending is not None:
            self._pending = None
            self._dialog.close()
            self._controls()

    def _confirm(self):
        if self._closed or self._busy or self._pending is not None or self._restricted_reason is not None:
            return
        row = self._selected()
        if row is None or not row['restorable']:
            return
        self._pending = (row['id'], row['revision'])
        self._target.set_text(_display(row['source_path']))
        self._controls()
        self._dialog.open()

    async def _apply(self):
        if self._closed or self._busy or self._pending is None or self._restricted_reason is not None:
            return
        record_id, revision = self._pending
        self.dismiss_confirmation()
        await self._load(record_id, revision)

    async def refresh(self):
        if not self._closed and not self._busy and self._pending is None:
            await self._load()

    async def _load(self, record_id=None, revision=None):
        self._busy = True
        self._controls()
        self._status.set_text('正在核实并还原…' if record_id else '正在读取记录…')
        self._task = asyncio.create_task(asyncio.to_thread(self._fetch, record_id, revision))
        try:
            message, result = await asyncio.shield(self._task)
            if self._closed:
                return
            rows = result['records']
            self._rows = {row['id']: row for row in rows}
            self._table.selected = []
            # Only display data is serialized to the client; proof/revision stays server-side.
            self._table.rows = [dict(id=_display(row['id']), name=_display(row['name']),
                                     source_path=_display(row['source_path']),
                                     archived_at=_display(row['archived_at']), size=row['size'],
                                     display_status='可请求还原' if row['restorable'] else '仅供查看')
                                for row in rows]
            self._table.update()
            summary = f'已读取 {len(rows)} 条记录。' if rows else '未找到隔离记录。'
            if result['error']:
                summary = f"无法完整读取隔离区：{result['error']}"
            elif result['truncated']:
                summary += ' 已达到安全读取上限；未显示更多记录。'
            self._status.set_text(message + summary)
        finally:
            self._task = None
            self._busy = False
            if not self._closed:
                self._controls()

    @staticmethod
    def _fetch(record_id, revision):
        message = ''
        if record_id is not None:
            outcome = restore_quarantine(record_id, revision)
            if outcome['status'] == 'restored':
                message = '已还原，不会自动运行还原文件。'
                if outcome['error']:
                    message += f" 清理凭据失败：{outcome['error']}。"
            else:
                message = f"未还原；隔离文件已保留：{outcome['error']}。"
        return message, list_quarantine_records()

    def close(self):
        if not self._closed:
            self._closed = True
            self.set_active(False)
            self.dismiss_confirmation()

    async def shutdown(self):
        self.close()
        if self._task is not None:
            await asyncio.shield(self._task)
