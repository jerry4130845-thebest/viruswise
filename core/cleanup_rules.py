"""Bounded, file-only cleanup. No caller-provided path is ever an authority."""
from collections import Counter
from dataclasses import dataclass, field
import ntpath
import os
import re
from threading import Lock
from time import monotonic
from weakref import WeakSet

import psutil

from core import temp_cleanup as tc

_ROAMING = '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D'
# Independent budgets prevent a single large cache starving later products.
_MAX_VISITS = 20000
_BROWSER_VISITS = 120000
_MAX_GROUP = 2000
_BROWSER_ITEMS = 16000
_issued = WeakSet()
_lock = Lock()


@dataclass(frozen=True)
class _Rule:
    key: str
    title: str
    root: str
    patterns: tuple
    processes: tuple
    days: int = 7
    default: bool = True
    impact: str = '再次使用时将重建缓存。'
    note: str = ''
    system: bool = False
    estimate: bool = False


@dataclass(frozen=True)
class Group:
    key: str
    title: str
    description: str
    default: bool
    items: tuple
    notes: list[str]
    _chain: tuple = field(repr=False)
    _rule: _Rule = field(repr=False)
    busy_bytes: int = 0
    retained_bytes: int = 0
    estimate_bytes: int = 0
    limited: bool = False
    busy_count: int = 0
    retained_count: int = 0
    overflow_bytes: int = 0


@dataclass(frozen=True, eq=False)
class Snapshot:
    groups: tuple[Group, ...]
    cancelled: bool


# Patterns are tuples of full component matches. Never visit a directory
# unless at least one rule can match below it; no unrestricted wildcards.
_DATA = r'(?:[a-f0-9]{16}_[0-9s]|f_[a-f0-9]{6}|data_[0-3])'
_CACHE = (('Cache', 'Cache_Data', _DATA), ('Cache', _DATA), ('GPUCache', _DATA),
          ('Code Cache', 'js|wasm', _DATA))
_BUILD = ('dotnet.exe', 'nuget.exe', 'devenv.exe', 'msbuild.exe', 'vstest.console.exe')
_INSTALL = ('msiexec.exe', 'setup.exe', 'setuphost.exe', 'vs_installer.exe', 'installer.exe',
            'trustedinstaller.exe', 'tiworker.exe', 'dism.exe', 'dismhost.exe')
# Restrict traversal to scratch directories, never installer trees or arbitrary workspaces.
_TEMP_NAME = r'(?:tmp[0-9a-z_-]{3,64}|[a-f0-9-]{16,40}|[a-z0-9]{8})\.tmp'
_TEMP = ((_TEMP_NAME,), (r'(?:tmp[0-9a-z_-]{4,32}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})', _TEMP_NAME))
_H = '[0-9a-f]'


def _under(path, base):
    return (re.fullmatch(r'[A-Za-z]:\\[^:]+', path) and ntpath.normpath(path) == path
            and tc._is_under(path, base) and ntpath.normcase(path) != ntpath.normcase(base))


def _rules(api):
    local = api.folder(tc._LOCAL_APP_DATA)
    roaming = api.folder(_ROAMING)
    buf = tc.ct.create_unicode_buffer(32768)
    if not 0 < api.windows_dir(buf, len(buf)) < len(buf):
        raise tc.CleanupError('unsafe_root', '无法核实 Windows 根目录。')
    windows = buf.value
    # GetTempPathW reads the effective Windows setting. Environment overrides
    # alone cannot grant deletion outside the user's own local app directory.
    get_temp = tc._bind(tc.ct.WinDLL('kernel32'), 'GetTempPathW', tc.w.DWORD, tc.w.DWORD, tc.w.LPWSTR)
    user = buf.value.rstrip('\\') if 0 < get_temp(len(buf), buf) < len(buf) else ''
    if not (_under(user, local) and ntpath.basename(user).lower() in ('temp', 'tmp')):
        user = ''
    join = ntpath.join
    for key, title, root, system in [('temp', '用户 Temp', user, False),
                                     ('system_temp', 'Windows Temp', join(windows, 'Temp'), True)]:
        yield _Rule(key, title, root, _TEMP, _INSTALL, system=system,
                    impact='仅已知临时命名的旧文件，保留安装、更新和编辑器恢复文件。')
    for key, title, folder, process in (
            ('chrome', 'Google Chrome', r'Google\Chrome\User Data', 'chrome.exe'),
            ('edge', 'Microsoft Edge', r'Microsoft\Edge\User Data', 'msedge.exe'),
            ('chromium', 'Chromium', r'Chromium\User Data', 'chromium.exe'),
            ('brave', 'Brave', r'BraveSoftware\Brave-Browser\User Data', 'brave.exe'),
            ('vivaldi', 'Vivaldi', r'Vivaldi\User Data', 'vivaldi.exe')):
        yield _Rule(key, title, join(local, folder),
                    tuple(('Default|Profile [0-9]+', *pattern) for pattern in _CACHE), (process,), days=0,
                    note='仅标准配置档；独立磁盘缓存位置缺乏可信绑定，跳过。')
    yield _Rule('firefox', 'Firefox', join(local, r'Mozilla\Firefox\Profiles'),
                ((r'[a-z0-9]{8}\.[a-z0-9_.-]+', 'cache2', 'entries', '[a-f0-9]{40}'),), ('firefox.exe',), days=0)
    for key, title, folder in [('code', 'VS Code', 'Code'), ('insiders', 'VS Code Insiders', 'Code - Insiders')]:
        processes = ('code.exe', 'code - insiders.exe')
        yield _Rule(key, title, join(roaming, folder), _CACHE, processes)
        yield _Rule(key + '_logs', title + ' · 旧会话日志', join(roaming, folder, 'logs'),
                    ((r'[0-9]{8}T[0-9]{6}', r'(?:main|sharedprocess|ptyhost|telemetry)\.log'),),
                    processes, 30, impact='移除旧会话诊断记录，不进入工作区和备份。')
    yield _Rule('discord', 'Discord', join(roaming, 'discord'), _CACHE, ('discord.exe', 'discordptb.exe'))
    yield _Rule('teams', 'Teams（经典版）', join(roaming, r'Microsoft\Teams'), _CACHE,
                ('teams.exe', 'ms-teams.exe'), note='新版应用容器缓存尚未核实，跳过。')
    yield _Rule('onedrive', 'OneDrive · 轮转日志', join(local, r'Microsoft\OneDrive\logs'),
                (('Personal|Business[0-9]+|Common', r'[a-z0-9._-]+(?:\.log\.[1-9][0-9]*|\.odlgz)'),),
                ('onedrive.exe', 'filesynchoop.exe'), 30, impact='清理已轮转文本日志，不进入同步目录。')
    yield _Rule('diagnostics', 'Windows · DISM 归档日志', join(windows, r'Logs\DISM'),
                ((r'dism\.log\.bak',),), _INSTALL, 30, impact='清理归档诊断记录，不处理事件日志。', system=True)
    yield _Rule('shader', 'DirectX 着色器缓存', join(local, 'D3DSCache'),
                ((r'[a-f0-9-]{32,36}', r'[a-f0-9-]{32,36}\.bin'),), (), impact='首次加载图形资源时可能稍慢。')
    yield _Rule('vs_logs', '.NET / Visual Studio · 旧安装日志', user,
                ((r'dd_(?:setup|bootstrapper|installer)_[0-9]{14}(?:_[0-9]+)?\.log',),),
                _BUILD + _INSTALL, 30, impact='仅旧安装文本日志，不清理修复及卸载源。')
    for key, title, env, root, patterns in (
            ('nuget', 'NuGet HTTP 缓存', 'NUGET_HTTP_CACHE_PATH', join(local, r'NuGet\v3-cache'),
             ((r'[0-9a-f]{40}\$[a-z0-9_.-]+', r'(?:list|nupkg|index|vuln)_[a-z0-9._-]+\.dat'),)),
            ('scratch', 'NuGetScratch', 'NUGET_SCRATCH', join(user, 'NuGetScratch') if user else '',
             (('temp', r'[a-z0-9]{8}\.(?:tmp|[a-z0-9]{3})'),))):
        custom = os.environ.get(env)
        if custom and not (_under(custom, local) and ntpath.basename(custom).lower() == ntpath.basename(root).lower()):
            root = ''
        yield _Rule(key, title, (custom or root) if root else '', patterns, _BUILD,
                    note='仅接受本地应用数据目录内的专用缓存位置；保留全局包。')
    yield _Rule('pip', 'pip HTTP 下载缓存', join(local, r'pip\Cache\http-v2'),
                (((_H,) * 5 + (r'[a-f0-9]{56}(?:\.body)?',)),),
                ('pip.exe', 'pip3.exe', 'python.exe', 'pythonw.exe'), default=False,
                impact='可能影响离线安装，后续需重新下载。')
    yield _Rule('npm', 'npm 下载缓存', join(local, r'npm-cache\_cacache\content-v2\sha512'),
                (('[a-f0-9]{2}', '[a-f0-9]{2}', '[a-f0-9]{124}'),), ('node.exe', 'npm.exe'),
                default=False, estimate=True, impact='仅估算，避免单独删除内容破坏缓存索引。')
    packages = r'[a-z0-9_. +()-]+\.(?:exe|msi|cab|zip|7z|inf|cat)'
    folder = r'[a-z0-9_. +()-]+'
    candidates = tuple((folder,) * depth + (packages,) for depth in range(4))
    for key, title, root in (('amd', 'AMD 解压目录', join(windows[:3], 'AMD')),
                             ('intel', 'Intel 解压目录', join(windows[:3], 'Intel')),
                             ('intel_dsa', 'Intel DSA 下载', join(api.folder(tc._PROGRAM_DATA), 'Intel', 'DSA', 'Downloads'))):
        yield _Rule(key, title, root, candidates, _INSTALL, 30, False,
                    impact='仅估算，未核实安装记录、驱动版本及卸载源依赖。', estimate=True)
    for key, title, reason in (
            ('wechat', '微信', '无法可靠区分缓存与聊天附件'), ('qq', 'QQ', '无法核实离线资料边界'),
            ('thumb', 'Windows 缩略图', '需专用系统清理接口，不直接删除 Explorer 数据库'),
            ('setup_logs', 'Windows 安装日志', '无法确认安装事务和回滚保留状态')):
        yield _Rule(key, title, '', (), (), 30, False, note=reason + '，未开放清理。')


_REASONS = {'reparse_point': '链接或云文件', 'offline': '离线文件', 'busy': '文件占用',
            'hard_link': '多重硬链接', 'unsafe_file': '受保护文件', 'recent': '未达到保留期',
            'access_denied': '权限不足', 'changed': '文件已变化', 'duplicate': '重复文件',
            'protected': '保护范围', 'running': '相关程序运行中或无法核实', 'limit': '达到枚举上限',
            'unsafe_root': '目录不可信', 'root_unavailable': '目录不存在或无法访问', 'io_error': '读写失败'}


def _busy(rule):
    if not rule.processes:
        return False
    try:
        for proc in psutil.process_iter(['name'], ad_value=None):
            name = proc.info.get('name')
            if name and name.casefold() in rule.processes:
                return True
        return False
    except (OSError, psutil.Error):
        return True


def _match(patterns, name, directory):
    return tuple(parts[1:] for parts in patterns if (len(parts) > 1) == directory
                 and re.fullmatch(parts[0], name, re.I | re.ASCII))


def _collect(api, rule, stop, seen, budget, progress):
    items, notes, skipped = [], [], Counter()
    chain = ()
    limit = _BROWSER_ITEMS if not rule.days else _MAX_GROUP
    initial = budget[0]
    stats = Counter()
    running = False
    now = tc._cutoff(0)
    cutoff = tc._cutoff(rule.days) if rule.days else now

    def walk(handle, path, apps, patterns, parts=(), parents=()):
        for name, attrs in api.entries(handle):
            if stop.is_set():
                return
            if budget[0] <= 0:
                skipped['limit'] = 1
                return
            budget[0] -= 1
            if budget[0] % 512 == 0:
                progress(f'{rule.title} · 已查看 {initial - budget[0]} 项')
            directory = bool(attrs & tc._DIRECTORY)
            remaining = _match(patterns, name, directory)
            if not remaining:
                continue
            child_path = ntpath.join(path, name)
            try:
                if not tc._valid_name(name) or tc._protected(child_path, name, apps):
                    raise tc._Skip('protected')
                if attrs & (tc._REPARSE | 0x1000 | 0x40000 | 0x400000):
                    raise tc._Skip('reparse_point')
                busy = running
                probe = not directory and not busy and not rule.estimate
                try:
                    child = api.child(handle, name, directory=directory, list_dir=directory, probe=probe)
                except (tc._Skip, OSError):
                    if not probe:
                        raise
                    # A metadata-only handle may still work on a locked file.
                    # It must never become a deletion candidate.
                    busy = True
                    child = api.child(handle, name, directory=False, probe=False)
                try:
                    if directory:
                        walk(child, child_path, apps, remaining, (*parts, name), (*parents, api.directory_id(child)))
                    else:
                        version = api.file_version(child, now)
                        if version[0] in seen:
                            raise tc._Skip('duplicate')
                        seen.add(version[0])
                        size = version[-1]
                        if rule.estimate:
                            stats['estimate_bytes'] += size
                            stats['estimate_count'] += 1
                        elif busy:
                            stats['busy_bytes'] += size
                            stats['busy_count'] += 1
                        elif not all(0 < stamp <= cutoff for stamp in version[1:4]):
                            stats['retained_bytes'] += size
                            stats['retained_count'] += 1
                        elif len(items) >= limit:
                            stats['overflow_bytes'] += size
                            stats['overflow_count'] += 1
                        else:
                            items.append(tc.CleanupCandidate(child_path, size, (*parts, name), parents, version))
                finally:
                    api.close(child)
            except (tc._Skip, OSError) as exc:
                skipped[tc._reason(exc)] += 1

    if rule.note:
        notes.append(rule.note)
    if not rule.root:
        if rule.patterns:
            notes.append('重定向或目录来源无法核实，跳过。')
    else:
        running = not rule.estimate and _busy(rule)
        if running:
            notes.append('相关程序正在运行或进程列表不可用，仅统计占用。请关闭程序后重新预览。')
        try:
            with tc._open_root(api, rule_root=rule.root, system_rule=rule.system,
                               vendor_probe=rule.key in ('intel', 'amd', 'intel_dsa')) as (root, handle, chain, apps):
                walk(handle, root, apps, rule.patterns)
        except tc.CleanupError as exc:
            skipped[exc.code] += 1
        except (tc._Skip, OSError) as exc:
            skipped[tc._reason(exc)] += 1
    notes.extend(f'{_REASONS.get(k, "未核实")}：{n}' for k, n in skipped.items())
    if rule.root:
        notes.insert(0, rule.root)
    detail = rule.impact if rule.patterns else '仅说明，无法选择。'
    if rule.days and rule.patterns and not rule.estimate:
        detail = f'保留近 {rule.days} 天。{detail}'
    if rule.estimate and chain:
        notes.insert(1, f'目录存在，估算 {stats["estimate_count"]} 项，不计入可清理量。')
    if stats['overflow_count']:
        notes.append(f'超出本次可清理明细上限的 {stats["overflow_count"]} 项仅统计大小。')
    return Group(rule.key, rule.title, detail, bool(items) and rule.default, tuple(items), notes, chain, rule,
                 busy_bytes=stats['busy_bytes'], retained_bytes=stats['retained_bytes'],
                 estimate_bytes=stats['estimate_bytes'], limited=bool(skipped['limit'] or stats['overflow_count']),
                 busy_count=stats['busy_count'], retained_count=stats['retained_count'],
                 overflow_bytes=stats['overflow_bytes'])


def preview(stop, progress):
    if stop.is_set():
        return Snapshot((), True)
    api = tc._new_api()
    groups, seen = [], set()
    for rule in _rules(api):
        if stop.is_set():
            break
        progress('正在预览：' + rule.title)
        visits = 3000 if rule.estimate else _BROWSER_VISITS if not rule.days else _MAX_VISITS
        groups.append(_collect(api, rule, stop, seen, [visits], progress))
    snapshot = Snapshot(tuple(groups), stop.is_set())
    if not snapshot.cancelled:
        with _lock:
            _issued.add(snapshot)
    return snapshot


def apply(snapshot, keys, stop, progress):
    selected = frozenset(keys)
    with _lock:
        if (type(snapshot) is not Snapshot or snapshot not in _issued or snapshot.cancelled
                or not selected.issubset(group.key for group in snapshot.groups)):
            raise tc.CleanupError('invalid_snapshot', '请重新预览后再清理。')
        _issued.remove(snapshot)
    groups = [g for g in snapshot.groups if g.key in selected and g.items]
    if not groups or stop.is_set():
        return '已取消，未删除文件。' if stop.is_set() else '未选择可清理的文件。'
    api = tc._new_api()
    rules = {rule.key: rule for rule in _rules(api)}
    total = sum(len(g.items) for g in groups)
    estimated = sum(item.size for g in groups for item in g.items)
    removed = size = 0
    skipped = Counter()
    for group in groups:
        if stop.is_set():
            break
        rule = group._rule
        progress('正在清理：' + group.title)
        remaining = len(group.items)
        try:
            if rule.estimate or rule != rules.get(group.key):
                raise tc._Skip('changed')
            with tc._open_root(api, rule_root=rule.root, system_rule=rule.system) as (root, handle, chain, apps):
                if not chain or chain != group._chain:
                    raise tc._Skip('changed')
                cutoff = tc._cutoff(rule.days)
                check_at = 0
                for item in group.items:
                    if stop.is_set():
                        break
                    if monotonic() >= check_at:
                        if _busy(rule):
                            raise tc._Skip('running')
                        check_at = monotonic() + 0.25
                    try:
                        if not tc._delete_candidate(api, handle, root, apps, item, cutoff, stop):
                            break
                        removed += 1
                        size += item.size
                    except (tc._Skip, OSError) as exc:
                        skipped[tc._reason(exc)] += 1
                    remaining -= 1
        except tc.CleanupError as exc:
            skipped[exc.code] += remaining
        except (tc._Skip, OSError) as exc:
            skipped[tc._reason(exc)] += remaining
    failed = skipped.pop('io_error', 0)
    count = sum(skipped.values())
    detail = '、'.join(f'{_REASONS.get(k, "未核实")} {n}' for k, n in skipped.items())
    pending = total - removed - failed - count
    summary = (f'预计 {total} 项（{estimated:,} 字节），已清理 {removed} 项（文件大小合计 {size:,} 字节），'
               f'失败 {failed} 项，跳过 {count} 项。')
    if stop.is_set():
        summary += f'已取消，未处理 {pending} 项。'
    return summary + detail
