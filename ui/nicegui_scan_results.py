"""Shared single-selection result controls for manual scans."""
from nicegui import ui


class ScanResults:
    def __init__(self, isolate, allowed, *, with_signature=False):
        self._allowed = allowed
        self._hits = set()
        columns = [dict(name=k, label=label, field=k, align='left', sortable=True) for k, label in
                   (('verdict', '结论'), ('path', '路径'), ('detail', '检测说明'), ('disposition', '处置状态'))]
        if with_signature:
            columns.append(dict(name='signature', label='数字签名', field='signature', align='left', sortable=True))
        for column in columns:
            if column['name'] in ('path', 'detail'):
                column['style'] = 'white-space:normal;overflow-wrap:anywhere;min-width:8rem'
        self.table = ui.table(columns=columns, rows=[], row_key='id', pagination=10,
                              selection='single', on_select=lambda _: self.refresh()).classes('w-full')
        self.table.add_slot('body-selection', '<q-checkbox v-if="props.row.hit" v-model="props.selected" />')
        with ui.row().classes('w-full items-center gap-3') as self._actions:
            with ui.button('处理方式', icon='expand_more').props('outline rounded no-caps'):
                with ui.menu():
                    self._isolate = ui.menu_item('隔离', on_click=isolate)
                    ui.menu_item('信任').props('disable')
            self._note = ui.label().classes('vw-muted text-sm')
        self.set_rows([])

    def selected_id(self):
        chosen = self.table.selected
        if len(chosen) == 1 and isinstance(chosen[0], dict):
            item_id = chosen[0].get('id')
            if isinstance(item_id, str) and item_id in self._hits:
                return item_id
        return None

    def refresh(self):
        item_id = self.selected_id()
        self._actions.set_visibility(item_id is not None)
        can_isolate = item_id is not None and self._allowed(item_id)
        self._isolate.props(remove='disable') if can_isolate else self._isolate.props('disable')
        self._note.set_text('信任不可用：白名单目前只读。' if can_isolate else
                            '此项不能隔离；信任不可用：白名单目前只读。')

    def set_rows(self, rows):
        self._hits = {row['id'] for row in rows if row.get('hit')}
        self.table.selected = []
        self.table.rows = rows
        self.table.set_visibility(bool(rows))
        self.refresh()
