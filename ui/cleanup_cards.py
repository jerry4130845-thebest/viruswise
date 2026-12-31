"""Hybrid cleanup cards. Only leaf checkboxes carry cleanup consent."""
from collections import defaultdict

from nicegui import ui

from .cleanup_art import icon_uri
from .nicegui_tools import _size


_RISK = {'safe': ('常规', 'positive'), 'deep': ('深度', 'orange-9'),
         'special': ('专项', 'deep-orange-8')}
_PINNED = {'Google Chrome', 'Microsoft Edge', 'Ego Lite', '微信', 'VS Code', 'Gradle', '必剪', 'pnpm'}


def _category(g):
    if g.key in ('temp', 'system_temp', 'temp_redirect'):
        return '临时文件'
    if g.key == 'shader' or '图形缓存' in g.title and g.key.startswith(('amd_', 'nvidia_')):
        return '图形缓存'
    if g.key in ('diagnostics', 'vs_logs', 'setup_logs'):
        return '系统日志'
    if g.key in ('crash_dumps', 'minidump') or g.key.startswith('wer_'):
        return '错误报告'
    if g.key == 'pip':
        return 'pip'
    return g.title.split(' · ')[0]


def _total(g, sizes):
    return sizes[g.key] + g.busy_bytes + g.retained_bytes + g.estimate_bytes + g.overflow_bytes


def _partition(groups, sizes):
    apps, missing = defaultdict(list), []
    for g in groups:
        if g.items or g.busy_count or g.retained_count or _total(g, sizes) or g.limited:
            apps[_category(g)].append(g)
        else:
            missing.append(g)
    cards = defaultdict(list)
    for name, rows in apps.items():
        if (name not in _PINNED and name not in ('临时文件', '图形缓存', '系统日志', '错误报告')
                and sum(_total(g, sizes) for g in rows) < 32 * 1024**2):
            name = '其他应用'
        cards[name].extend(rows)
    return cards, missing


def _advice(rows):
    keys = {g.key for g in rows}
    if any(k.startswith('gradle_') and k != 'gradle_logs' for k in keys):
        yield ('构建缓存会重新生成。下次 gradle build 可能更慢，缺少依赖或离线时可能失败。\n'
               '小贴士：常打包 Java 项目，可把构建移到 GitHub Actions，下载生成的 JAR；本地 IDE 仍需部分缓存。')
    if 'cargo' in keys or 'pip' in keys or 'pip_wheels' in keys or 'pnpm_metadata' in keys:
        yield '下次安装可能需要联网重新下载。准备离线开发时，先保留下载缓存。'
    if any(k.endswith(('_dumps', '_logs')) or k in ('diagnostics', 'onedrive') for k in keys):
        yield '删除后可能无法回溯故障。正在排查崩溃时，先保留日志和转储。'
    if 'shader' in keys:
        yield '下次游戏启动会重新编译着色器，短时可能卡顿。无需频繁清理。'
    for g in rows:
        if g.risk in ('deep', 'special') and not g.key.startswith('gradle_') and not g.key.endswith('_dumps'):
            yield g.description


def _details(owner, g, selected):
    with ui.row().classes('w-full items-center gap-2'):
        if g.items and g.risk in _RISK:
            label, color = _RISK[g.risk]
            ui.badge(label, color=color)
            text = f'{g.title} · {_size(owner._sizes[g.key])}'
            owner._checks[g.key] = ui.checkbox(text, value=g.key in selected)
            ui.button('文件', on_click=lambda: owner._details_for(g)).props('flat dense')
        else:
            ui.label(g.title).classes('font-medium')
        ui.button('复扫', icon='refresh', on_click=lambda: owner._rescan(g)).props('flat dense')
        for reason, amount in (('占用或未核实', g.busy_bytes), ('保留期内', g.retained_bytes),
                               ('仅估算', g.estimate_bytes), ('超出清单', g.overflow_bytes)):
            if amount:
                ui.label(f'{reason} {_size(amount)}').classes('vw-muted text-xs')
    if g.key in owner._checks:
        advice = '\n'.join(dict.fromkeys(_advice([g])))
        if advice:
            tip = ui.label(advice).classes('w-full rounded-lg bg-amber-50 text-amber-950 p-3 text-sm whitespace-pre-line')
            tip.bind_visibility_from(owner._checks[g.key], 'value')
    with ui.expansion('影响与路径', icon='info_outline').classes('w-full text-sm').props('dense'):
        ui.label(g.description)
        for note in g.notes:
            ui.label(note).classes('break-all vw-muted')


def _card(owner, name, rows, selected, mode):
    sizes = owner._sizes
    total = sum(_total(g, sizes) for g in rows)
    live = [g for g in rows if g.items and g.risk in _RISK]
    available = sum(sizes[g.key] for g in live)
    risks = ('safe', 'deep') if mode == '深度' else ('safe',)
    batch = [g for g in live if g.risk in risks]

    def expand():
        detail.set_visibility(not detail.visible)
        pill.props('icon-right=' + ('expand_less' if detail.visible else 'expand_more'))

    def toggle():
        if not batch:
            expand()
            return
        value = not all(checks[g.key].value for g in batch)
        for g in batch:
            checks[g.key].set_value(value)

    def sync():
        chosen = [g for g in live if checks[g.key].value]
        active = bool(chosen)
        card.classes(add='bg-blue-50' if active else '', remove='' if active else 'bg-blue-50')
        if batch:
            count = sum(bool(checks[g.key].value) for g in batch)
            symbol = ('check_box' if count == len(batch) else 'indeterminate_check_box'
                      if count else 'check_box_outline_blank')
            mark.set_name(symbol)
            mark.style('color:' + ('#149861' if count else '#7890a6'))
        elif live:
            mark.set_name('expand_circle_down')
        manual = [g for g in chosen if g not in batch]
        summary.set_text(f'手选 {len(manual)} 项 · {_size(sum(sizes[g.key] for g in manual))}')
        summary.set_visibility(bool(manual))
        owner._cleanup_controls()

    with ui.column().classes('w-full items-center gap-1 rounded-xl py-3 hover:bg-blue-50 transition-colors') as card:
        action = '选择或取消当前强度项目' if batch else '展开明细'
        with ui.button(on_click=toggle).props('flat round').style('width:76px;height:76px') as face:
            face.props(f'aria-label="{name}：{action}"')
            ui.image(icon_uri(name)).props('no-spinner no-transition').style('width:70px;height:70px')
            mark = ui.icon('lock_outline', size='23px').classes('absolute bottom-0 right-0 bg-white rounded text-grey-7')
            ui.tooltip(action)
        ui.label(name).classes('font-medium text-sm truncate max-w-full')
        if live:
            risk = next(r for r in reversed(_RISK) if any(g.risk == r for g in live))
            _, color = _RISK[risk]
            label = ' / '.join(_RISK[r][0] for r in _RISK if any(g.risk == r for g in live))
        else:
            label, color = ('占用或未核实', 'blue-7') if any(g.busy_count for g in rows) else ('仅供参考', 'grey-7')
        pill = ui.button(_size(available if live else total), color=color, on_click=expand).props(
            'rounded dense unelevated no-caps icon-right=expand_more').classes('px-3 text-xs')
        ui.label(label).classes('text-xs vw-muted')
        summary = ui.label().classes('text-xs text-orange-900')
        if live and available < total:
            ui.label(f'另有 {_size(total - available)} 不可选').classes('text-xs vw-muted')

    with ui.column().classes('w-full gap-2 rounded-xl p-3 border border-blue-100').style('grid-column:1/-1') as detail:
        ui.label(f'{name} · 共发现 {_size(total)}').classes('font-semibold')
        for g in rows:
            _details(owner, g, selected)
    detail.set_visibility(False)
    checks = {g.key: owner._checks[g.key] for g in live}
    for box in checks.values():
        box.on_value_change(sync)
    sync()


def render_cards(owner, groups, selected, mode):
    cards, missing = _partition(groups, owner._sizes)
    if cards:
        ui.label('点击图标按当前强度选择，点击容量展开明细。专项只能逐项勾选。').classes('vw-muted text-sm')
        with ui.element('div').classes('grid w-full gap-2').style(
                'grid-template-columns:repeat(auto-fill,minmax(146px,1fr));grid-auto-flow:row dense'):
            for name, rows in cards.items():
                _card(owner, name, rows, selected, mode)
        with ui.expansion('空间还不够？查看本次扫描建议', icon='lightbulb_outline').classes('w-full'):
            keys = {g.key for rows in cards.values() for g in rows}
            if 'pnpm_store' in keys:
                ui.label('pnpm：在终端运行 pnpm store prune 可移除未引用的包，旧项目可能需要重新下载。')
            if 'playwright' in keys:
                ui.label('Playwright：先核对测试项目依赖，用对应项目的 playwright uninstall --help 查看卸载选项。')
            if keys.intersection({'wechat_patch', 'wechat_download'}):
                ui.label('微信：核对待安装版本和自动升级设置。不要手动清空补丁目录。')
            if any(k.endswith('_offline') for k in keys):
                ui.label('网站离线数据：在浏览器的网站设置里逐站检查，确认内容已同步再移除。')
            ui.label('可在 Windows 设置 → 系统 → 存储中检查临时文件和系统维护建议。')
    if missing:
        with ui.expansion(f'未匹配或已跳过 · {len(missing)} 类').classes('w-full'):
            for g in missing:
                with ui.row().classes('items-center gap-2'):
                    ui.label(g.title)
                    ui.button('复扫', on_click=lambda g=g: owner._rescan(g)).props('flat dense')
                ui.label(' · '.join([g.description, *g.notes])).classes('break-all vw-muted')
