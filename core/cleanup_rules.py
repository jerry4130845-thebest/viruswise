"""Bounded, file-only cleanup. No caller-provided path is ever an authority."""
from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
import json
import ntpath
import os
import re
import shutil
from threading import Lock
from time import monotonic, strftime, time
from weakref import WeakSet

import psutil

from core import temp_cleanup as tc
from core import cleanup_catalog

_ROAMING = '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D'
# Independent budgets prevent a single large cache starving later products.
_MAX_VISITS = 20000
_BROWSER_VISITS = 120000
_MAX_GROUP = 2000
_BROWSER_ITEMS = 16000
_MAX_LOCKS = 512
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
    special: bool = False
    large_scan: bool = False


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

    @property
    def risk(self):
        if self._rule.estimate or not self._rule.patterns:
            return 'readonly'
        if self._rule.special:
            return 'special'
        return 'safe' if self._rule.default else 'deep'

    @property
    def allocated(self):
        return sum(item._version[-2] for item in self.items)


@dataclass(frozen=True, eq=False)
class Snapshot:
    groups: tuple[Group, ...]
    cancelled: bool
    drive: str = ''
    growth: tuple[tuple[str, int, int], ...] = ()
    retention: tuple[int, ...] | None = None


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


def _rules(api):
    local = api.folder(tc._LOCAL_APP_DATA)
    roaming = api.folder(_ROAMING)
    buf = tc.ct.create_unicode_buffer(32768)
    if not 0 < api.windows_dir(buf, len(buf)) < len(buf):
        raise tc.CleanupError('unsafe_root', '无法核实 Windows 根目录。')
    windows = buf.value
    # GetTempPathW reads the effective Windows setting. Environment overrides
    # alone cannot grant deletion outside the user's own local app directory.
    user = tc.effective_temp()
    if ntpath.normcase(user) != ntpath.normcase(ntpath.join(local, 'Temp')):
        if (ntpath.basename(user).lower() in ('temp', 'tmp')
                and ntpath.normcase(user) != ntpath.normcase(ntpath.join(windows, 'Temp'))):
            yield _Rule('temp_redirect', '重定向 Temp', user, _TEMP, (), default=False, estimate=True,
                        impact='系统指定的外部位置，仅估算已知的临时文件，不授予删除权限。')
        user = ''
    join = ntpath.join
    for key, title, root, system in [('temp', '用户 Temp', user, False),
                                     ('system_temp', 'Windows Temp', join(windows, 'Temp'), True)]:
        # Background Windows servicing alone is not a lock on user scratch files.
        installers = _INSTALL if system else _INSTALL[:5]
        yield _Rule(key, title, root, _TEMP, installers, system=system, default=False,
                    impact='仅已知临时命名的旧文件，保留安装、更新和编辑器恢复文件。')
    yield from cleanup_catalog.rules(_Rule, local, roaming, windows, user, api.folder(tc._PROFILE),
                                     api.folder(tc._PROGRAM_DATA), _CACHE, _DATA)
    yield _Rule('firefox', 'Firefox', join(local, r'Mozilla\Firefox\Profiles'),
                ((r'[a-z0-9]{8}\.[a-z0-9_.-]+', 'cache2', 'entries', '[a-f0-9]{40}'),), ('firefox.exe',), days=0)
    yield _Rule('teams', 'Teams（经典版）', join(roaming, r'Microsoft\Teams'), _CACHE,
                ('teams.exe', 'ms-teams.exe'), note='新版应用容器缓存尚未核实，跳过。')
    yield _Rule('onedrive', 'OneDrive · 轮转日志', join(local, r'Microsoft\OneDrive\logs'),
                (('Personal|Business[0-9]+|Common', r'[a-z0-9._-]+(?:\.log\.[1-9][0-9]*|\.odlgz)'),),
                ('onedrive.exe', 'filesynchoop.exe'), 30, impact='清理已轮转文本日志，不进入同步目录。')
    yield _Rule('diagnostics', 'Windows · DISM 归档日志', join(windows, r'Logs\DISM'),
                ((r'dism\.log\.bak',),), _INSTALL, 30, impact='清理归档诊断记录，不处理事件日志。', system=True)
    yield _Rule('shader', 'DirectX 着色器缓存', join(local, 'D3DSCache'),
                ((r'[a-f0-9-]{32,36}', r'[a-f0-9-]{32,36}\.bin'),), (), default=False, impact='首次加载图形资源时可能稍慢。')
    yield _Rule('vs_logs', '.NET / Visual Studio · 旧安装日志', user,
                ((r'dd_(?:setup|bootstrapper|installer)_[0-9]{14}(?:_[0-9]+)?\.log',),),
                _BUILD + _INSTALL, 30, impact='仅旧安装文本日志，不清理修复及卸载源。')
    for key, title, env, root, patterns in (
            ('nuget', 'NuGet HTTP 缓存', 'NUGET_HTTP_CACHE_PATH', join(local, r'NuGet\v3-cache'),
             ((r'[0-9a-f]{40}\$[a-z0-9_.-]+', r'(?:list|nupkg|index|vuln)_[a-z0-9._-]+\.dat'),)),
            ('scratch', 'NuGetScratch', 'NUGET_SCRATCH', join(user, 'NuGetScratch') if user else '',
             (('temp', r'[a-z0-9]{8}\.(?:tmp|[a-z0-9]{3})'),))):
        custom = os.environ.get(env)
        redirected = bool(custom and ntpath.normcase(custom) != ntpath.normcase(root))
        yield _Rule(key, title, '' if redirected else root, patterns, _BUILD, default=False,
                    note='只处理标准专用缓存位置，跳过自定义重定向，保留全局包。')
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
            ('qq', 'QQ', '无法核实离线资料边界'),
            ('thumb', 'Windows 缩略图', '需专用系统清理接口，不直接删除 Explorer 数据库'),
            ('setup_logs', 'Windows 安装日志', '无法确认安装事务和回滚保留状态')):
        yield _Rule(key, title, '', (), (), 30, False, note=reason + '，未开放清理。')


_REASONS = {'reparse_point': '链接或云文件', 'offline': '离线文件', 'busy': '文件占用',
            'hard_link': '多重硬链接', 'unsafe_file': '受保护文件', 'recent': '未达到保留期',
            'access_denied': '权限不足', 'changed': '文件已变化', 'duplicate': '重复文件',
            'protected': '保护范围', 'running': '相关程序运行中或无法核实', 'limit': '达到枚举上限',
            'unsafe_root': '目录不可信', 'root_unavailable': '目录不存在或无法访问', 'io_error': '读写失败'}


def _busy(rule, notes=None):
    if not rule.processes:
        return False
    try:
        for proc in psutil.process_iter(['name'], ad_value=None):
            if proc.pid == os.getpid() and rule.key in ('pip', 'pip_wheels'):
                continue
            name = proc.info.get('name')
            if name is None:
                break
            if name.casefold() in rule.processes:
                if notes is not None:
                    notes.append(f'检测到 {name}，本组暂停清理。退出相关应用后可复扫。')
                return True
        else:
            return False
    except (OSError, psutil.Error):
        pass
    if notes is not None:
        notes.append('无法完整读取进程列表，本组仅统计。')
    return True


def _match(patterns, name, directory):
    return tuple(parts[1:] for parts in patterns if (len(parts) > 1) == directory
                 and re.fullmatch(parts[0], name, re.I | re.ASCII))


_PRIVATE = frozenset({
    'login data', 'cookies', 'bookmarks', 'extensions', 'indexeddb', 'local storage', 'sessions',
    'file system', 'xwechat_files', 'backups', 'gradle.properties', 'init.d', '.git', 'node_modules',
    '.venv', '.minecraft', 'thunderbird', 'listsync', 'package cache', 'winsxs', 'driverstore',
    '.dsh', 'plugins', 'attachments', 'memories', 'history', 'desktop', 'documents', 'pictures',
    'downloads', 'videos', 'music', 'onedrive', 'installer',
})


def _blocked(rule, parts):
    return any(part.casefold() in _PRIVATE and not (rule.key == 'onedrive' and part.casefold() == 'onedrive')
               for part in parts)


def _lock_free(api, handle, name, pins):
    try:
        lock = api.child(handle, name, directory=False, probe=True)
        if pins is None:
            api.close(lock)
        else:
            pins.callback(api.close, lock)
        return True
    except (tc._Skip, OSError):
        return False


def _collect(api, rule, stop, seen, budget, progress, lock_pins=None):
    items, notes, skipped = [], [], Counter()
    chain = ()
    limit = _BROWSER_ITEMS if rule.large_scan else _MAX_GROUP
    initial = budget[0]
    stats = Counter()
    running = False
    update_versions = set()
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
            if (not rule.estimate and rule.key.startswith('gradle')
                    and (name.lower().endswith(('.lock', '.lck')) or name.lower() == 'nfrt_cache_cleanup.state')):
                stats['locks'] += 1
                if (attrs & (tc._REPARSE | 0x1000 | 0x40000 | 0x400000) or directory or stats['locks'] > _MAX_LOCKS
                        or not _lock_free(api, handle, name, lock_pins)):
                    stats['lock_busy'] = 1
                continue
            remaining = _match(patterns, name, directory)
            if not remaining:
                continue
            child_path = ntpath.join(path, name)
            try:
                if _blocked(rule, (name,)):
                    raise tc._Skip('protected')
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
                            if rule.key in ('wechat_patch', 'wechat_download') and parts:
                                update_versions.add(parts[0])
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
                if directory and rule.key.startswith('gradle') and not rule.estimate:
                    stats['lock_busy'] = 1

    if rule.note:
        notes.append(rule.note)
    if not rule.root:
        if rule.patterns:
            notes.append('重定向或目录来源无法核实，跳过。')
    else:
        if _blocked(rule, ntpath.normpath(rule.root).split(os.sep)[1:]):
            notes.append('命中用户数据保护范围，跳过。')
            return Group(rule.key, rule.title, rule.impact, False, (), notes, (), rule)
        running = not rule.estimate and _busy(rule, notes)
        inventory = rule.estimate and (rule.system or rule.key.endswith('_redirect')
                                       or (rule.key.startswith('gradle') and bool(os.getenv('GRADLE_USER_HOME'))))
        try:
            with tc._open_root(api, rule_root=rule.root, system_rule=rule.system,
                               vendor_probe=rule.key in ('intel', 'amd', 'intel_dsa'),
                               inventory=inventory) as (root, handle, chain, apps):
                walk(handle, root, apps, rule.patterns)
        except tc.CleanupError as exc:
            skipped[exc.code] += 1
        except (tc._Skip, OSError) as exc:
            skipped[tc._reason(exc)] += 1
            if rule.key.startswith('gradle') and not rule.estimate:
                stats['lock_busy'] = 1
    if update_versions:
        notes.extend(cleanup_catalog.wechat_versions(update_versions))
    if stats['lock_busy'] or (rule.key.startswith('gradle') and not rule.estimate and skipped['limit']):
        if stats['locks'] > _MAX_LOCKS:
            notes.append(f'超过 {_MAX_LOCKS} 个锁文件，无法完整核实，已跳过本组。')
        else:
            notes.append('Gradle 缓存锁正在使用或无法核实，本组只统计。')
        stats['busy_bytes'] += sum(item.size for item in items)
        stats['busy_count'] += len(items)
        items.clear()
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
    return Group(rule.key, rule.title, detail, bool(items) and rule.default and not rule.special, tuple(items), notes, chain, rule,
                 busy_bytes=stats['busy_bytes'], retained_bytes=stats['retained_bytes'],
                 estimate_bytes=stats['estimate_bytes'], limited=bool(skipped['limit'] or stats['overflow_count']),
                 busy_count=stats['busy_count'], retained_count=stats['retained_count'],
                 overflow_bytes=stats['overflow_bytes'])


def drives():
    """Some RAM disks advertise as removable. Those permit redirected inventory only."""
    api = tc._new_api()
    buf = tc.ct.create_unicode_buffer(32768)
    if not 0 < api.windows_dir(buf, len(buf)) < len(buf):
        raise tc.CleanupError('unsafe_root', '无法识别系统盘。')
    system = buf.value[:2].upper()
    mask = tc.ct.WinDLL('kernel32').GetLogicalDrives()
    return tuple(sorted((chr(65 + i) + ':' for i in range(26) if mask & (1 << i)
                         and api.drive_type(chr(65 + i) + ':' + os.sep) in (2, 3, 6)),
                        key=lambda d: (d != system, d)))


def _growth(groups, drive):
    import winreg
    totals = Counter()
    for group in groups:
        app = group.title.split(' · ', 1)[0]
        totals[app] += (sum(i.size for i in group.items) + group.retained_bytes + group.busy_bytes
                        + group.estimate_bytes + group.overflow_bytes)
    old = {}
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r'Software\VirusWise\CleanupHistory',
                                0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
            try:
                raw, kind = winreg.QueryValueEx(key, drive)
                if kind == winreg.REG_SZ and len(raw) <= 65536:
                    old = json.loads(raw)['sizes']
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                pass
            data = json.dumps({'time': int(time()), 'sizes': totals}, ensure_ascii=False)
            winreg.SetValueEx(key, drive, 0, winreg.REG_SZ, data)
    except OSError:
        return ()
    if not isinstance(old, dict):
        return ()
    return tuple(sorted(((name, old[name], size) for name, size in totals.items()
                         if type(old.get(name)) is int and 0 <= old[name] < 2**64 and size != old[name]),
                        key=lambda row: row[2] - row[1], reverse=True))


def _free(drive):
    try:
        return shutil.disk_usage(drive + os.sep).free
    except OSError:
        return None


def _invalid():
    raise tc.CleanupError('invalid_snapshot', '选择或预览已失效，请重新扫描并确认。')


def _timed(rule, retention):
    # A time filter must never change enumeration or batch limits.
    rule = replace(rule, large_scan=rule.days == 0 or rule.large_scan)
    if retention is None or rule.estimate or not rule.patterns:
        return rule
    if rule.key in ('temp', 'system_temp', 'scratch', 'gradle_tmp'):
        days = retention[1]
    elif rule.key.endswith('_logs') or rule.key in ('onedrive', 'diagnostics'):
        days = retention[2]
    elif rule.key.endswith('_dumps'):
        days = retention[3]
    else:
        days = retention[0]
    if rule.system or rule.key in ('vs_logs', 'gradle_tmp'):
        days = max(days, rule.days)  # servicing and incomplete build transactions
    return replace(rule, days=days)


def preview(stop, progress, drive=None, previous=None, key=None, retention=None):
    if retention is not None and (type(retention) is not tuple or len(retention) != 4
                                  or any(type(d) is not int or not 0 <= d <= 365 for d in retention)):
        _invalid()
    if stop.is_set():
        return Snapshot((), True)
    volumes = drives()
    if not volumes or (drive is not None and drive not in volumes):
        raise tc.CleanupError('unsafe_root', '所选磁盘不可用。')
    drive = drive or volumes[0]
    api = tc._new_api()
    rules = {r.key: r for r in _rules(api) if not r.root or ntpath.splitdrive(r.root)[0].upper() == drive}
    groups, seen = [], set()
    if key is not None or previous is not None:
        with _lock:
            if (type(previous) is not Snapshot or previous not in _issued or previous.drive != drive
                    or previous.retention != retention
                    or key not in rules or not any(g.key == key for g in previous.groups)):
                _invalid()
        groups = list(previous.groups)
        seen.update(i._version[0] for g in groups if g.key != key for i in g.items)
        rules = {key: rules[key]}
    for rule in rules.values():
        rule = _timed(rule, retention)
        if stop.is_set():
            break
        progress('正在预览：' + rule.title)
        visits = _BROWSER_VISITS if rule.large_scan or rule.key.startswith('gradle') else _MAX_VISITS
        group = _collect(api, rule, stop, seen, [visits], progress)
        if previous is None:
            groups.append(group)
        else:
            groups[next(i for i, g in enumerate(groups) if g.key == key)] = group
    if stop.is_set():
        return Snapshot((), True, drive)
    with _lock:
        if previous is not None:
            if previous not in _issued:
                _invalid()
            _issued.remove(previous)
        growth = _growth(groups, drive) if previous is None else ()
        snapshot = Snapshot(tuple(groups), False, drive, growth, retention)
        _issued.add(snapshot)
    return snapshot


def apply(snapshot, keys, stop, progress, *, confirmed=()):
    selected, approved = frozenset(keys), frozenset(confirmed)
    with _lock:
        if (type(snapshot) is not Snapshot or snapshot not in _issued or snapshot.cancelled
                or not selected.issubset(g.key for g in snapshot.groups if g.items)
                or any(g.risk == 'special' and g.key in selected and g.key not in approved for g in snapshot.groups)):
            _invalid()
        _issued.remove(snapshot)
    groups = [g for g in snapshot.groups if g.key in selected and g.items]
    if not groups or stop.is_set():
        return '已取消，未删除文件。' if stop.is_set() else '未选择可清理的文件。'
    api = tc._new_api()
    rules = {rule.key: _timed(rule, snapshot.retention) for rule in _rules(api)}
    total = sum(len(g.items) for g in groups)
    estimated = sum(item.size for g in groups for item in g.items)
    removed = size = 0
    skipped = Counter()
    before = _free(snapshot.drive)
    log = []
    for group in groups:
        if stop.is_set():
            break
        rule = group._rule
        progress('正在清理：' + group.title)
        remaining = len(group.items)
        start_size, start_count, prior = size, removed, skipped.copy()
        pins = ExitStack()
        try:
            if (rule.estimate or rule != rules.get(group.key)
                    or ntpath.splitdrive(rule.root)[0].upper() != snapshot.drive):
                raise tc._Skip('changed')
            live_items = None
            if rule.key.startswith('gradle'):
                # Keep verified lock handles open until the last file is processed.
                live = _collect(api, rule, stop, set(), [_BROWSER_VISITS], progress, pins)
                if not live.items or live._chain != group._chain:
                    raise tc._Skip('busy')
                live_items = set(live.items)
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
                        if live_items is not None and item not in live_items:
                            raise tc._Skip('changed')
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
        finally:
            pins.close()
        delta = skipped - prior
        reasons = '、'.join(f'{_REASONS.get(k, "未核实")} {n}' for k, n in delta.items())
        log.append(f'{strftime("%H:%M:%S")}  {group.title}  已清理 {removed-start_count} 项 / {size-start_size:,} 字节  {reasons}')
    after = _free(snapshot.drive)
    failed = skipped.pop('io_error', 0)
    count = sum(skipped.values())
    detail = '、'.join(f'{_REASONS.get(k, "未核实")} {n}' for k, n in skipped.items())
    pending = total - removed - failed - count
    summary = (f'预计 {total} 项（{estimated:,} 字节），已清理 {removed} 项（文件大小合计 {size:,} 字节），'
               f'失败 {failed} 项，跳过 {count} 项。')
    if stop.is_set():
        summary += f'已取消，未处理 {pending} 项。'
    change = '无法测量' if before is None or after is None else f'{after-before:+,} 字节'
    disk = f'{snapshot.drive} 可用空间变化：{change}（含同期其他程序读写）。'
    return chr(10).join((summary + detail, disk, *log))
