"""Bounded read-only Windows target discovery. No shell execution or file changes."""
import os
import re
import stat
import time
import winreg as reg
from collections import Counter, deque
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .software_changes import _CURRENT, _value, _evidence


_WEEK = 7 * 86400
_LIMIT = 4096
_ENTRIES = 100_000
_SECONDS = 30
_EXT = set('.exe .dll .sys .ocx .com .scr .cpl .msi .msp .ps1 .psm1 .vbs .vbe .js .jse .wsf .wsh '
           '.bat .cmd .hta .jar .lnk .pif .py .reg .xll .sct .msix .appx'.split())
_UNSAFE = 0x400 | 0x1000 | 0x40000 | 0x400000  # reparse, offline, recall on open / data access


@dataclass
class Targets:
    paths: tuple[str, ...]
    sources: dict[str, str]
    notes: list[str]
    incomplete: bool
    priorities: dict[str, int]
    stage_ms: dict[str, int] = field(default_factory=dict)


class _End(Exception):
    pass


def _local(raw):
    import win32file
    path = Path(raw)
    if (not re.fullmatch('[a-zA-Z]:', path.drive) or not path.is_absolute() or not path.name
            or len(str(path)) > 1024 or path.is_reserved() or any(
                part.endswith((' ', '.')) or ':' in part or '\x00' in part for part in path.parts[1:])
            or win32file.GetDriveType(path.anchor) != 3):
        raise ValueError
    return path


def _checked(path, directory):
    for p in reversed(path.parents):
        if p.name:
            info = p.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & _UNSAFE:
                raise ValueError
    info = path.lstat()
    if info.st_file_attributes & _UNSAFE or not (stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode):
        raise ValueError
    return info


def _has_executable_header(win, path, info):
    # Don't follow a replacement junction or recall cloud data just to sniff a header.
    from . import clamav
    with ExitStack() as stack:
        volume = clamav._dir_chain(win, str(path.parent), stack, lambda: None)
        handle, _, _ = win.lock(str(path), volume, stack, directory=False)
        with win.file_descriptor(handle) as fd:
            if not os.path.samestat(info, os.fstat(fd)):
                raise ValueError
        return win.read_prefix(handle).startswith((b'MZ', b'#!', b'\x7fELF'))


def _link(path):
    import pythoncom
    from win32com.shell import shell
    link = pythoncom.CoCreateInstance(shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER,
                                     shell.IID_IShellLink)
    link.QueryInterface(pythoncom.IID_IPersistFile).Load(str(path), 0)
    # SLGP_RAWPATH only; never call Resolve, GetIconLocation or ShellExecute.
    return link.GetPath(4)[0], link.GetArguments()


def _known(csidl):
    from win32com.shell import shell
    return shell.SHGetFolderPath(0, csidl | 0x4000, 0, 0)  # DONT_VERIFY


def _downloads():
    with reg.OpenKey(reg.HKEY_CURRENT_USER, _CURRENT + r'Explorer\User Shell Folders') as key:
        return os.path.expandvars(_value(key, '{374DE290-123F-4565-9164-39C4925E467B}') or '')


def _recent_msi(scan):
    """Exact product codes only. The monitoring query itself only covers five minutes."""
    import win32evtlog as log
    query = ("*[System[Provider[@Name='MsiInstaller'] and (EventID=1033 or EventID=1034) "
             "and TimeCreated[timediff(@SystemTime) <= 604800000]]]")
    handle = log.EvtQuery('Application', log.EvtQueryChannelPath | log.EvtQueryReverseDirection, query)
    records = []
    try:
        for _ in range(8):
            scan.check()
            try:
                batch = log.EvtNext(handle, 32, 500)
            except Exception as exc:
                if getattr(exc, 'winerror', None) == 259:
                    break
                raise
            if not batch:
                break
            try:
                records.extend(log.EvtRender(e, log.EvtRenderEventXml) for e in batch)
            finally:
                for event in batch:
                    event.Close()
        else:
            scan.skips['MSI 历史查询达到上限'] += 1
    finally:
        handle.Close()
    return _evidence(reversed(records), scan.since)


class _Scan:
    def __init__(self, stop, progress):
        self.stop, self.progress = stop, progress
        self.since = time.time() - _WEEK
        self.deadline = time.monotonic() + _SECONDS
        self.items = {}
        self.skips = Counter()
        self.entries = 0
        self.roots = {}
        self.reader = None
        self.msi = {}
        self.stage_ms = {}

    def check(self):
        if self.stop.is_set():
            raise _End('已取消目标枚举')
        if time.monotonic() >= self.deadline:
            raise _End('目标枚举达到时间上限')
        self.entries += 1
        if self.entries > _ENTRIES:
            raise _End('枚举条目达到上限')
        if self.entries % 2000 == 0:
            self.progress(f'已检查 {self.entries} 个条目，找到 {len(self.items)} 个目标')

    def attempt(self, category, fn, *args):
        self.check()
        try:
            return fn(*args)
        except _End:
            raise
        except Exception:
            self.skips[category + '不可用'] += 1

    def target(self, raw, label, rank=1, recent=False, link=False, executable=False):
        try:
            path = _local(raw)
            info = _checked(path, False)
            stamp = max(info.st_ctime, info.st_mtime)
            if recent and stamp < self.since:
                return
            if (recent or executable) and path.suffix.lower() not in _EXT:
                if self.reader is None:
                    from . import clamav
                    self.reader = clamav._Windows()
                if not _has_executable_header(self.reader, path, info):
                    return
            key = (info.st_dev, info.st_ino)
            if not info.st_ino:
                raise ValueError
        except (ValueError, OSError, TypeError):
            self.skips['文件不可读、已变化或非安全本地路径'] += 1
            return
        if rank == 0 and (path.suffix.lower() != '.dll' or stamp < self.since):
            rank = 1
        if label.startswith('自启动'):
            rank = 0  # a large autorun must outrank a small, ordinary download
        if key not in self.items:
            if len(self.items) >= _LIMIT:
                raise _End('目标文件数量达到上限')
            self.items[key] = [rank, -stamp, str(path), []]
        item = self.items[key]
        item[0] = min(item[0], rank)
        if label not in item[3]:
            item[3].append(label)
        if link and path.suffix.lower() == '.lnk':
            pair = self.attempt('快捷方式', _link, path)
            if pair:
                self.command(f'"{pair[0]}" {pair[1]}', label, link=False)

    def command(self, line, label, link=True):
        if not isinstance(line, str) or not line.strip() or len(line) > 32768:
            self.skips['启动命令无法解析'] += 1
            return
        line = os.path.expandvars(line.strip())
        # Quoted tokens and literal absolute script/DLL arguments only. Do not use PATH.
        tokens = [a or b for a, b in re.findall(r'"([^"]*)"|([^\s"]+)', line)]
        if not tokens:
            self.skips['启动命令无法解析'] += 1
            return
        for i, token in enumerate(tokens[:64]):
            token = token.split(',', 1)[0] if '.dll,' in token.lower() else token
            if token.lower().startswith('\\systemroot\\'):
                token = os.path.join(self.windows, token[12:])
            if not i and re.fullmatch(r'[\w.-]+\.exe', token, re.I):
                token = os.path.join(self.windows, 'System32', token)
            if not i or (os.path.isabs(token) and Path(token).suffix.lower() in _EXT):
                self.target(token, label, link=link)
        if len(tokens) > 64:
            self.skips['启动参数达到上限'] += 1

    def running(self):
        import psutil
        for proc in psutil.process_iter(['exe']):
            self.check()
            path = proc.info.get('exe')
            if path:
                self.target(path, '运行映像')
                self.root(os.path.dirname(path), '重要目录（运行程序）', 0, 0)
            elif proc.pid > 4:
                self.skips['无法读取进程映像'] += 1

    def registry(self, hive, view, kind):
        services = kind == '自动服务'
        path = r'SYSTEM\CurrentControlSet\Services' if services else _CURRENT + kind
        try:
            parent = reg.OpenKey(hive, path, 0, reg.KEY_READ | view)
        except FileNotFoundError:
            return
        with parent:
            children, values, _ = reg.QueryInfoKey(parent)
            if kind in ('Run', 'RunOnce'):
                for i in range(values):
                    self.check()
                    _, command, typ = reg.EnumValue(parent, i)
                    if typ in (reg.REG_SZ, reg.REG_EXPAND_SZ):
                        self.command(command, f'自启动（{kind}）')
                return
            for i in range(children):
                self.check()
                try:
                    name = reg.EnumKey(parent, i)
                    with reg.OpenKey(parent, name, 0, reg.KEY_READ | view) as key:
                        if services:
                            if _value(key, 'Start') == 2:
                                self.command(_value(key, 'ImagePath'), '自启动（自动服务）')
                                try:
                                    with reg.OpenKey(key, 'Parameters') as params:
                                        dll = _value(params, 'ServiceDll')
                                        if isinstance(dll, str):
                                            self.target(os.path.expandvars(dll), '自启动（自动服务）')
                                except FileNotFoundError:
                                    pass
                        else:
                            self.application(key, name)
                except (OSError, ValueError, TypeError):
                    self.skips['无法读取服务或安装登记'] += 1

    def application(self, key, name):
        label = _value(key, 'DisplayName')
        if not label:
            return
        evidence = self.msi.get(name.casefold())
        try:
            date = datetime.strptime(str(_value(key, 'InstallDate')), '%Y%m%d').date()
            recent = datetime.fromtimestamp(self.since).date() <= date <= datetime.now().date()
            hint = '近期登记线索' if recent else '登记时间较早'
        except ValueError:
            recent, hint = False, '日期未知'
        if evidence and evidence[0] == label:
            recent, hint = True, '近期 MSI 线索'
        folder = _value(key, 'InstallLocation')
        icon = _value(key, 'DisplayIcon')
        if isinstance(icon, str):
            path = os.path.expandvars(re.sub(r',\s*-?\d+$', '', icon.strip()).strip('"'))
            if Path(path).suffix.lower() in _EXT:
                if recent:
                    self.target(path, '安装登记（' + hint + '）')
                folder = folder or os.path.dirname(path)
        if isinstance(folder, str) and folder:
            self.root(os.path.expandvars(folder.strip('"')), '安装目录（' + hint + '）', 1, 0, recent)
        elif recent:
            self.skips['近期安装登记缺少目标路径'] += 1

    def tasks(self):
        import win32com.client
        service = win32com.client.Dispatch('Schedule.Service')
        service.Connect()
        folders = [service.GetFolder('\\')]
        while folders:
            folder = folders.pop()
            self.check()
            try:
                for child in folder.GetFolders(0):
                    self.check()
                    if len(folders) >= 1024:
                        raise _End('计划任务文件夹达到上限')
                    folders.append(child)
                for task in folder.GetTasks(1):
                    self.attempt('计划任务', self.task, task)
            except _End:
                raise
            except Exception:
                self.skips['无法读取计划任务目录'] += 1

    def task(self, task):
        if not task.Enabled:
            return
        definition = task.Definition
        if any(t.Enabled and t.Type in (8, 9) for t in definition.Triggers):
            for action in definition.Actions:
                self.check()
                if action.Type == 0:
                    program = action.Path.strip('"')
                    self.command(f'"{program}" {action.Arguments or ""}', '自启动（计划任务）')
                else:
                    self.skips['计划任务非直接执行项'] += 1

    def root(self, raw, label, depth, rank, new_app=False):
        try:
            path = _local(raw)
        except (ValueError, TypeError, OSError):
            self.skips['路径未知、非本地或盘根'] += 1
            return
        key = (path, label)
        if len(self.roots) >= 1024 and key not in self.roots:
            self.skips['目录队列达到上限'] += 1
            return
        self.roots[key] = (depth, rank, new_app)

    def walk(self):
        queue = deque((p, label, *spec) for (p, label), spec in self.roots.items())
        self.roots.clear()
        while queue:
            self.check()
            path, label, depth, rank, new_app = queue.popleft()
            try:
                _checked(path, True)
                with os.scandir(path) as entries:
                    for entry in entries:
                        self.check()
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            self.skips['目录项不可读'] += 1
                            continue
                        if info.st_file_attributes & _UNSAFE:
                            self.skips['重解析点或云占位符'] += 1
                        elif stat.S_ISDIR(info.st_mode):
                            if depth and len(queue) < 2048:
                                queue.append((Path(entry.path), label, depth - 1, rank, new_app))
                            elif depth:
                                self.skips['目录队列达到上限'] += 1
                        elif stat.S_ISREG(info.st_mode):
                            active = label.startswith('自启动')
                            if active or new_app or max(info.st_ctime, info.st_mtime) >= self.since:
                                self.target(entry.path, label, rank, recent=not active and not new_app,
                                            link=active, executable=new_app)
            except (OSError, ValueError):
                self.skips['目录不可读、已失效或重定向'] += 1

    def run(self):
        import win32api
        self.windows = win32api.GetWindowsDirectory()
        started = time.monotonic_ns()
        def mark(key):
            nonlocal started
            now = time.monotonic_ns()
            self.stage_ms[key] = (now - started) // 1_000_000
            started = now

        self.progress('正在枚举运行映像和自启动目标')
        for hive in (reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE):
            for view in (reg.KEY_WOW64_64KEY, reg.KEY_WOW64_32KEY):
                for kind in ('Run', 'RunOnce'):
                    self.attempt(kind, self.registry, hive, view, kind)
        self.attempt('自动服务', self.registry, reg.HKEY_LOCAL_MACHINE, 0, '自动服务')
        self.attempt('计划任务', self.tasks)
        for folder in (7, 24):
            path = self.attempt('启动文件夹', _known, folder)
            if path:
                self.root(path, '自启动（启动文件夹）', 0, 1)
        self.walk()
        mark('startup_ms')
        self.progress('正在检查重要目录和近 7 天的安装线索')
        for rel in ('', 'System32', 'SysWOW64', r'System32\drivers', r'SysWOW64\drivers'):
            self.root(os.path.join(self.windows, rel), '重要目录（近期线索）', 0, 0)
        self.attempt('进程列表', self.running)
        self.walk()
        mark('running_ms')
        self.msi = self.attempt('MSI 历史', _recent_msi, self) or {}
        for hive in (reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE):
            for view in (reg.KEY_WOW64_64KEY, reg.KEY_WOW64_32KEY):
                self.attempt('安装登记', self.registry, hive, view, 'Uninstall')
        for folder in (38, 42):
            path = self.attempt('程序目录', _known, folder)
            if path:
                self.root(path, '重要目录（程序文件）', 1, 0)
        mark('installed_ms')
        self.progress('正在枚举下载、桌面、临时目录和应用数据')
        downloads = self.attempt('下载', _downloads)
        if downloads is not None:
            self.root(downloads, '下载（近期线索）', 2, 2)
        for folder, label in ((16, '桌面'), (26, 'AppData'), (28, 'AppData'), (35, 'ProgramData')):
            path = self.attempt(label, _known, folder)
            if path:
                self.root(path, label + '（近期线索）', 2, 2)
        temp = self.attempt('用户临时目录', win32api.GetTempPath)
        if temp:
            self.root(temp, '临时目录（近期线索）', 2, 2)
        self.root(os.path.join(self.windows, 'Temp'), '临时目录（近期线索）', 2, 2)
        self.walk()
        mark('folders_ms')


def collect(stop, progress):
    """Enumerate once on a worker thread; caller owns ClamAV, trust checks and reporting."""
    scan = _Scan(stop, progress)
    try:
        scan.check()
        import pythoncom
        pythoncom.CoInitialize()
        try:
            scan.run()
            scan.check()
        finally:
            pythoncom.CoUninitialize()
    except _End as exc:
        scan.skips[str(exc)] += 1
    except Exception as exc:
        scan.skips['枚举异常：' + type(exc).__name__] += 1
    ordered = sorted(scan.items.values())
    sources = {path: '；'.join(labels) for _, _, path, labels in ordered}
    notes = [f'{reason}：{count}' for reason, count in scan.skips.items()]
    return Targets(tuple(sources), sources, notes, bool(notes),
                   {path: rank for rank, _, path, _ in ordered}, scan.stage_ms)
