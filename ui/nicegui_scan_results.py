"""Shared result selection and manual quarantine presentation for both engines."""
import ntpath
from collections import Counter

from nicegui import ui


MAX_ISOLATION_BATCH = 100
DISPOSITIONS = {
    'isolated': '已隔离（原文件已移除）',
    'copied_not_removed': '未隔离：仅保存副本，原文件未移除',
    'changed': '未处置：文件已变更、消失或无法通过复核',
    'ineligible': '未处置：不符合隔离条件或已有处置结果',
    'duplicate': '未处置：本批已处理同一路径',
    'stopped': '未处置：操作已停止',
    'failed': '隔离失败（未确认移除原文件）',
}


def quarantine_status(result):
    status = result.get('status')
    if status in ('isolated', 'copied_not_removed'):
        return status
    if status == 'failed' and str(result.get('error') or '').startswith((
            'Source SHA-256 no longer matches', 'Source identity no longer matches',
            'Source identity changed', 'Source changed during archival', '[WinError 2]',
            '[WinError 3]', '[Errno 2]')):
        return 'changed'
    return 'failed'


def run_manual_isolation(candidates, stop, quarantine):
    """Run each confirmed canonical entry once, with the engine's existing proof."""
    if len(candidates) > MAX_ISOLATION_BATCH:
        raise ValueError('Isolation batch exceeds limit')
    dispositions, seen = {}, set()
    for item_id, candidate in candidates.items():
        if stop.is_set():
            dispositions[item_id] = 'stopped'
        elif candidate is None:
            dispositions[item_id] = 'ineligible'
        else:
            path, digest, *identity = candidate
            key = ntpath.normcase(ntpath.normpath(path))
            if key in seen:
                dispositions[item_id] = 'duplicate'
                continue
            seen.add(key)
            try:
                checks = {'expected_identity': identity[0]} if identity else {}
                dispositions[item_id] = quarantine_status(quarantine(path, expected_sha256=digest, **checks))
            except FileNotFoundError:
                dispositions[item_id] = 'changed'
            except Exception:
                dispositions[item_id] = 'failed'
    return dispositions


def isolation_summary(dispositions):
    counts = Counter(dispositions.values())
    skipped = len(dispositions) - counts['isolated'] - counts['failed']
    return f'隔离操作结束 · 成功 {counts["isolated"]:,} 项 · 未处置 {skipped:,} 项 · 失败 {counts["failed"]:,} 项'


def isolation_dialog(paths, checks, confirm, cancel):
    """List exactly what will be attempted and what will be skipped."""
    eligible = sum(allowed for _, allowed in paths)
    with ui.dialog().props('persistent') as dialog, ui.card().classes('vw-card w-full max-w-xl'):
        ui.label(f'确认隔离 {eligible:,} 项？').classes('text-lg font-medium')
        ui.label(f'已选 {len(paths):,} 项，其中 {len(paths) - eligible:,} 项不会处置。{checks}'
                 '成功隔离后原文件将被移除。')
        with ui.column().classes('w-full max-h-48 overflow-y-auto gap-1'):
            for path, allowed in paths:
                ui.label(('待复核：' if allowed else '将跳过：') + path).classes('break-all')
        with ui.row().classes('w-full justify-end'):
            ui.button('取消', on_click=cancel).props('flat')
            ui.button('确认隔离', on_click=confirm).props('color=negative')
    return dialog


class ScanResults:
    def __init__(self, isolate, allowed, *, with_signature=False):
        self._allowed = allowed
        self._hits = {}
        self._selection = ()
        columns = [dict(name=k, label=label, field=k, align='left', sortable=True) for k, label in
                   (('verdict', '结论'), ('path', '路径'), ('detail', '检测说明'), ('disposition', '处置状态'))]
        if with_signature:
            columns.append(dict(name='signature', label='数字签名', field='signature', align='left', sortable=True))
        for column in columns:
            if column['name'] in ('path', 'detail'):
                column['style'] = 'white-space:normal;overflow-wrap:anywhere;min-width:8rem'
        self.table = ui.table(columns=columns, rows=[], row_key='id', pagination=10,
                              selection='multiple', on_select=self._on_select).classes('w-full')
        # Quasar's default header checkbox would select non-hit rows as well.
        self.table.add_slot('header-selection', '<span aria-label="选择命中项"></span>')
        self.table.add_slot('body-selection', '<q-checkbox v-if="props.row.hit" v-model="props.selected" />')
        self._select_hits = ui.button('选择可隔离的命中项', on_click=self.select_eligible).props('flat')
        with ui.row().classes('w-full items-center gap-3') as self._actions:
            self._isolate = ui.button('隔离所选项', icon='inventory_2', on_click=isolate).props('outline rounded no-caps')
            ui.button('信任').disable().tooltip('扫描结果不能直接加入白名单。')
            ui.button('清除选择', on_click=self.clear_selection).props('flat')
            self._note = ui.label().classes('vw-muted text-sm')
        self.set_rows([])

    def _on_select(self, event):
        # Only the opaque IDs are accepted; immediately discard all browser row data.
        rows = event.selection
        if len(rows) > MAX_ISOLATION_BATCH:
            ui.notify(f'每批最多可选择 {MAX_ISOLATION_BATCH} 项。', type='warning')
        else:
            self._selection = tuple(dict.fromkeys(
                row['id'] for row in rows if isinstance(row, dict)
                and isinstance(row.get('id'), str) and row['id'] in self._hits))
        self.table.selected = [self._hits[item_id] for item_id in self._selection]
        self.refresh()

    def select_eligible(self):
        selection = []
        for item_id in self._hits:
            if not self._allowed(item_id):
                continue
            if len(selection) == MAX_ISOLATION_BATCH:
                ui.notify(f'已选择前 {MAX_ISOLATION_BATCH} 项，其余可分批处理。', type='info')
                break
            selection.append(item_id)
        self._selection = tuple(selection)
        self.table.selected = [self._hits[item_id] for item_id in selection]
        self.refresh()

    def selected_ids(self):
        return self._selection

    def clear_selection(self):
        self._selection = ()
        self.table.selected = []
        self.refresh()

    def refresh(self):
        count = len(self._selection)
        self._select_hits.set_visibility(bool(self._hits))
        self._select_hits.set_enabled(any(self._allowed(item_id) for item_id in self._hits))
        self._actions.set_visibility(bool(count))
        self._isolate.set_enabled(any(self._allowed(item_id) for item_id in self._selection))
        self._note.set_text(f'已选 {count:,} 项（可跨页选择，每批最多 {MAX_ISOLATION_BATCH} 项）。')

    def set_rows(self, rows):
        self._hits = {row['id']: row for row in rows if row.get('hit')}
        self.table.rows = rows
        self.table.set_visibility(bool(rows))
        self.clear_selection()
