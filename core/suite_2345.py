"""Read-only product inventory; only verified, interactive uninstallers may run."""
from __future__ import annotations

import ctypes
import hashlib
import ntpath
import os
import re
import subprocess
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass

from core import clamav

# Product names are discovery hints, never launch authorization.
_PRODUCTS = {
    '2345加速浏览器': ('2345王牌浏览器', '2345Explorer', '2345Browser'),
    '2345看图王': ('看图王', '2345Pic', '2345Image'),
    '2345好压': ('好压', 'HaoZip', '2345HaoZip'),
    '2345王牌输入法': ('王牌输入法', '2345输入法', '2345Pinyin'),
    '2345安全卫士': ('2345Safe', '2345卫士'),
    '2345PDF转换器': ('2345PDFConverter',),
    '2345OCR文字识别': ('2345OCR',),
    '青鸟浏览器': ('QingNiaoBrowser',),
    '青鸟壁纸': ('QingNiaoWallpaper',),
    '刻岸录屏大师': ('KeAnRecorder',),
}
_VENDORS = {'上海二三四五网络科技有限公司', '上海二三四五移动科技有限公司',
            'shanghai 2345 network technology co., ltd.', 'shanghai 2345 mobile technology co., ltd.'}
_UNINSTALL = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
_GUID = re.compile(r'\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}')
_LOCK = threading.Lock()


def _product(name):
    name = re.sub(r'\s+', '', name).casefold()
    for product, aliases in _PRODUCTS.items():
        for alias in (product, *aliases):
            if re.fullmatch(re.escape(alias.casefold()) + r'(?:v?\d+(?:\.\d+){1,4})?(?:\((?:32|64)位\))?', name):
                return product
    return ''


def _hint(text):
    return bool(re.search(r'(?<!\d)2345(?!\d)|二三四五|青鸟浏览器|青鸟壁纸|刻岸录屏|haozip|qingniao(?:browser|wallpaper)', text, re.I))


@dataclass(frozen=True)
class Entry:
    machine: bool
    view: int
    key: str
    name: str
    version: str
    publisher: str
    folder: str
    command: str
    msi: bool

    @property
    def product(self):
        return _product(self.name)

    @property
    def scope(self):
        return ('本机' if self.machine else '当前用户') + f' {self.view} 位'


@dataclass(frozen=True)
class Item:
    entry: Entry
    evidence: str
    identity: tuple = ()
    size: int | None = None


def _value(key, field):
    import winreg as reg
    try:
        value, kind = reg.QueryValueEx(key, field)
    except FileNotFoundError:
        return ''
    if kind == reg.REG_SZ and len(value) < 1024 and value.isprintable():
        return value.strip()
    return ''


def _read(machine, view, key):
    import winreg as reg
    root = reg.HKEY_LOCAL_MACHINE if machine else reg.HKEY_CURRENT_USER
    flags = reg.KEY_READ | (reg.KEY_WOW64_64KEY if view == 64 else reg.KEY_WOW64_32KEY)
    with reg.OpenKey(root, _UNINSTALL + '\\' + key, 0, flags) as item:
        name = _value(item, 'DisplayName')
        publisher = _value(item, 'Publisher')
        if not name or not (_product(name) or _hint(name + ' ' + publisher)):
            return None
        try:
            msi = reg.QueryValueEx(item, 'WindowsInstaller') == (1, reg.REG_DWORD)
        except FileNotFoundError:
            msi = False
        return Entry(machine, view, key, name, _value(item, 'DisplayVersion'), publisher,
                     _value(item, 'InstallLocation'), _value(item, 'UninstallString'), msi)


def _entries(notes, stop):
    import winreg as reg
    seen = set()
    for machine, root in ((True, reg.HKEY_LOCAL_MACHINE), (False, reg.HKEY_CURRENT_USER)):
        for view, flag in ((64, reg.KEY_WOW64_64KEY), (32, reg.KEY_WOW64_32KEY)):
            try:
                with reg.OpenKey(root, _UNINSTALL, 0, reg.KEY_READ | flag) as parent:
                    count = reg.QueryInfoKey(parent)[0]
                    if count > 8192:
                        notes.add('卸载登记过多，仅核对前 8192 项。')
                    for i in range(min(count, 8192)):
                        if stop.is_set():
                            return
                        try:
                            row = _read(machine, view, reg.EnumKey(parent, i))
                        except OSError:
                            notes.add('部分登记无法读取。')
                            continue
                        if row:
                            key = (machine, row.key.lower(), row.name, row.version, row.publisher,
                                   row.folder.lower(), row.command.lower(), row.msi)
                            if key not in seen:
                                seen.add(key)
                                yield row
            except FileNotFoundError:
                pass
            except OSError:
                notes.add('部分安装范围无法读取。')


def installed_names() -> tuple[str, ...]:
    """Fast scan: registration hints only. Never touch a registered path or command."""
    if os.name != 'nt':
        return ()
    return tuple(sorted({r.product for r in _entries(set(), threading.Event())
                         if r.product and r.publisher.casefold() in _VENDORS}))


def _ordinary():
    import win32api
    import win32security
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 8)
    try:
        return not win32security.GetTokenInformation(token, win32security.TokenElevation)
    finally:
        token.Close()


def _msi_info(code, field):
    # A machine-context product, not a user registration shadowing that product.
    api = ctypes.WinDLL('msi.dll', winmode=0x800).MsiGetProductInfoExW
    data = ctypes.create_unicode_buffer(512)
    length = ctypes.c_ulong(len(data))
    if api(code, None, 4, field, data, ctypes.byref(length)) != 0:
        raise ValueError('MSI 产品信息不可用')
    return data.value


def _folder(row, win):
    folder = clamav._path(row.folder)
    if not row.product or _product(ntpath.basename(folder)) != row.product:
        raise ValueError('目录与产品不匹配')
    if not any(clamav._below(folder, root) for root in _roots(win)):
        raise ValueError('不在受保护的程序目录')
    return folder


def _roots(win):
    return (win.program_files(), win.known_folder('7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e'))


def _exe(row, folder):
    # Deliberately reject switches, environment expansion, shells and helper programs.
    command = row.command
    if command.startswith('"') and command.endswith('"'):
        command = command[1:-1]
    path = clamav._path(command)
    if (ntpath.normcase(ntpath.dirname(path)) != ntpath.normcase(folder)
            or not re.fullmatch(r'unins(?:tall|t|\d{3})?\.exe', ntpath.basename(path), re.I)):
        raise ValueError('非标准卸载入口')
    return path


def _verify(row, win, stack, check):
    if not row.machine or not row.version or not row.product or row.publisher.casefold() not in _VENDORS:
        raise ValueError('缺少可信安装信息')
    folder = _folder(row, win)
    volume = clamav._dir_chain(win, folder, stack, check, trusted=True)
    if row.msi:
        if not _GUID.fullmatch(row.key):
            raise ValueError('无有效产品代码')
        fields = ('InstalledProductName', 'VersionString', 'Publisher', 'InstallLocation')
        name, version, publisher, location = (_msi_info(row.key, field) for field in fields)
        if ((name, version, publisher) != (row.name, row.version, row.publisher)
                or ntpath.normcase(clamav._path(location)) != ntpath.normcase(folder)):
            raise ValueError('MSI 与登记不一致')
        exe = ntpath.join(win.windows_dir(), 'System32', 'msiexec.exe')
        return ('MSI', row.key.upper()), (exe, '/x', row.key.upper(), '/norestart')
    from core.quick_trust import verify_pinned
    exe = _exe(row, folder)
    handle, info, path = win.lock(exe, volume, stack, trusted=True, directory=False)
    if clamav._size(info) > 128 * 1024 ** 2:
        raise ValueError('入口过大')
    status, signer, kind = verify_pinned(path, handle, check)
    if status != 'valid' or kind != 'embedded' or signer.casefold() not in _VENDORS:
        raise ValueError('无法核实卸载器签名')
    stamp = win.identity(handle, info)
    if not stamp:
        raise ValueError('无法确认文件身份')
    with open(path, 'rb') as f:
        sha = hashlib.file_digest(f, 'sha256').hexdigest()
    return ('EXE', ntpath.normcase(path), sha, signer, stamp), (path,)


def _measure(win, folder, check, seen):
    # Count bytes allocated to regular files once, never descend through reparse points.
    pending = [folder]
    local = set()
    size = count = 0
    while pending:
        parent = pending.pop()
        with ExitStack() as stack:
            vol = clamav._dir_chain(win, parent, stack, check)
            with os.scandir(parent) as entries:
                for entry in entries:
                    check()
                    count += 1
                    if count > 12000:
                        return None
                    path = clamav._path(entry.path)
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(path)
                        continue
                    with ExitStack() as lock:
                        handle, info, _ = win.lock(path, vol, lock, data=False, directory=False)
                        stamp = win.identity(handle, info)
                        if not stamp:
                            return None
                        key = stamp[0]
                        if key not in local and key not in seen:
                            # FILE_STANDARD_INFO begins with AllocationSize and EndOfFile.
                            data = (ctypes.c_longlong * 3)()
                            if not win.kernel.GetFileInformationByHandleEx(ctypes.c_void_p(handle), 1,
                                                                          ctypes.byref(data), 24):
                                return None
                            size += data[0]
                            local.add(key)
    seen.update(local)
    return size


def _clues(win, folders, check, notes):
    """Read-only evidence. Never interpret startup strings as uninstall targets."""
    import winreg as reg
    for root in _roots(win):
        try:
            with ExitStack() as stack:
                clamav._dir_chain(win, root, stack, check)
                with os.scandir(root) as entries:
                    for entry in entries:
                        check()
                        if (_product(entry.name) or _hint(entry.name)) and entry.is_dir(follow_symlinks=False):
                            if ntpath.normcase(entry.path) not in folders and entry.name.isprintable():
                                notes.add('未关联安装目录（仅线索）：' + entry.path)
        except OSError:
            notes.add('部分程序目录不可读。')
    for root in (reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE):
        for view in (reg.KEY_WOW64_32KEY, reg.KEY_WOW64_64KEY):
            for suffix in ('Run', 'RunOnce'):
                try:
                    with reg.OpenKey(root, _UNINSTALL.rsplit('\\', 1)[0] + '\\' + suffix, 0, reg.KEY_READ | view) as k:
                        for i in range(min(reg.QueryInfoKey(k)[1], 512)):
                            check()
                            name, value, _ = reg.EnumValue(k, i)
                            if _hint(name + ' ' + str(value)[:512]) and name.isprintable():
                                notes.add('启动项线索：' + name[:100])
                except FileNotFoundError:
                    pass
                except PermissionError:
                    notes.add('部分启动项不可读。')
    import psutil
    for service in psutil.win_service_iter():
        check()
        try:
            if _hint(service.name() + ' ' + service.binpath()):
                notes.add('服务线索：' + service.name()[:100])
        except psutil.Error:
            continue
    import pythoncom
    import win32com.client
    pythoncom.CoInitialize()
    try:
        scheduler = win32com.client.Dispatch('Schedule.Service')
        scheduler.Connect()
        pending = [scheduler.GetFolder('\\')]
        while pending:
            check()
            folder = pending.pop()
            pending.extend(folder.GetFolders(0))
            for task in folder.GetTasks(1):
                check()
                if _hint(task.Path) or any(a.Type == 0 and _hint(a.Path) for a in task.Definition.Actions):
                    notes.add('计划任务线索：' + task.Path[:150])
    finally:
        pythoncom.CoUninitialize()


def preview(stop):
    deadline = time.monotonic() + 35

    def check():
        if stop.is_set() or time.monotonic() >= deadline:
            raise InterruptedError

    win = clamav._Windows()
    items, notes, seen, folders, identities = [], set(), set(), set(), set()
    try:
        for row in _entries(notes, stop):
            check()
            if len(items) >= 128:
                notes.add('候选过多，已停止枚举。')
                break
            folders.add(ntpath.normcase(row.folder.rstrip('\\')))
            identity, size = (), None
            try:
                with ExitStack() as stack:
                    identity, _ = _verify(row, win, stack, check)
                if identity in identities:
                    continue
                identities.add(identity)
                evidence = '产品、版本、发布者、受保护路径及' + (' MSI 身份' if row.msi else '嵌入签名') + '已核对'
            except InterruptedError:
                raise
            except Exception:
                evidence = '待核实：登记、位置、权限或签名不足，不能批量卸载'
            try:
                size = _measure(win, _folder(row, win), check, seen)
            except InterruptedError:
                raise
            except (ValueError, OSError):
                pass
            items.append(Item(row, evidence, identity, size))
        _clues(win, folders, check, notes)
    except InterruptedError:
        notes.add('识别取消或超时，结果不完整。')
    except Exception:
        notes.add('部分登记或关联线索无法读取，结果不完整。')
    return items, sorted(notes)[:128]


def _launch(args, check):
    """Use the caller's standard token or a verified linked standard desktop token."""
    import win32api
    import win32con
    import win32process
    import win32security as security
    import win32profile
    from contextlib import closing
    from ctypes import wintypes as w
    from utils.desktop_restart import _check_tokens, _Startup, _Process

    cwd = win32api.GetSystemDirectory()
    if _ordinary():
        check()
        child, thread, _, _ = win32process.CreateProcess(args[0], subprocess.list2cmdline(args), None, None,
                                                         False, 0, None, cwd, win32process.STARTUPINFO())
        thread.Close()
        return child
    shell_window = ctypes.windll.user32.GetShellWindow
    shell_window.restype = w.HWND
    pid = win32process.GetWindowThreadProcessId(shell_window())[1]
    with (closing(security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)) as current,
          closing(win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)) as desktop,
          closing(security.OpenProcessToken(desktop, win32con.TOKEN_QUERY)) as interactive,
          closing(security.GetTokenInformation(current, security.TokenLinkedToken)) as linked):
        _check_tokens(current, interactive, linked)
        create = ctypes.WinDLL('advapi32.dll', winmode=0x800, use_last_error=True).CreateProcessWithTokenW
        create.argtypes = [w.HANDLE, w.DWORD, w.LPCWSTR, w.LPWSTR, w.DWORD, ctypes.c_void_p, w.LPCWSTR,
                           ctypes.POINTER(_Startup), ctypes.POINTER(_Process)]
        env = win32profile.CreateEnvironmentBlock(linked, False)
        block = ctypes.create_unicode_buffer(''.join(f'{k}={env[k]}\0' for k in sorted(env, key=str.upper)))
        startup = _Startup(cb=ctypes.sizeof(_Startup), desktop=r'winsta0\default')
        info = _Process()
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline(args))
        check()
        if not create(int(linked), 0, args[0], command, win32con.CREATE_UNICODE_ENVIRONMENT, block, cwd,
                      ctypes.byref(startup), ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        win32api.CloseHandle(info.thread)
        return info.process


def open_settings():
    # Use only a fixed Windows Settings URI via the system Explorer, never registry data.
    import win32api
    explorer = ntpath.join(clamav._Windows().windows_dir(), 'explorer.exe')
    win32api.CloseHandle(_launch((explorer, 'ms-settings:appsfeatures'), lambda: None))


def _wait(child):
    import win32api
    import win32event
    import win32process
    try:
        if win32event.WaitForSingleObject(child, 900000) != win32event.WAIT_OBJECT_0:
            return None
        return win32process.GetExitCodeProcess(child)
    finally:
        win32api.CloseHandle(child)


def uninstall(item, stop):
    """Returns display status and whether the queue may continue."""
    def check():
        if stop.is_set():
            raise InterruptedError

    if not item.identity or not _LOCK.acquire(False):
        return '未核实或已有卸载任务', False
    row = item.entry
    try:
        check()
        with ExitStack() as stack:
            if _read(row.machine, row.view, row.key) != row:
                return '安装登记已变化，跳过', True
            identity, args = _verify(row, clamav._Windows(), stack, check)
            if identity != item.identity:
                return '卸载入口已变化，跳过', True
            check()
            child = _launch(args, check)
        code = _wait(child)
        if code is None:
            return '已启动，等待超时，请手动复查', False
        if code in (1602, 1223):
            return '已取消', False
        if code in (3010, 1641):
            return '待重启，请稍后复查', False
        try:
            _read(row.machine, row.view, row.key)
        except FileNotFoundError:
            if not code:
                return '已卸载（原登记已移除）', True
        if code:
            return f'向导失败（{code}）', True
        return '向导已启动，原登记仍在，请手动复查', False
    except InterruptedError:
        return '已取消', False
    except Exception:
        return '无法验证或启动，请从 Windows 已安装的应用处理', False
    finally:
        _LOCK.release()
