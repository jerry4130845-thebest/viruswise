"""Explicit Windows maintenance actions. Never called by ordinary cache cleanup."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import ctypes
import hashlib
import os
import subprocess
import threading
import time


_maintenance = threading.Lock()


@dataclass(frozen=True)
class RecycleSnapshot:
    count: int
    fingerprint: bytes
    created: float

    @property
    def summary(self) -> str:
        if not self.count:
            return '当前用户各卷的回收站为空。'
        return (f'当前用户各卷的回收站共 {self.count:,} 个顶层项目（删除文件夹时包含其内容）。'
                '确认后将永久删除这些项目，无法从回收站还原。')


@contextmanager
def _shell_thread():
    import pythoncom

    pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
    try:
        yield
    finally:
        pythoncom.CoUninitialize()


def _inventory(operation=None) -> tuple[int, bytes]:
    """Enumerate the merged current-user Shell namespace, never parse original paths."""
    from win32com.shell import shell, shellcon as flags

    root = shell.SHGetSpecialFolderLocation(0, flags.CSIDL_BITBUCKET)
    folder = shell.SHGetDesktopFolder().BindToObject(root, None, shell.IID_IShellFolder)
    kinds = flags.SHCONTF_FOLDERS | flags.SHCONTF_NONFOLDERS | flags.SHCONTF_INCLUDEHIDDEN
    items = set()
    deadline = time.monotonic() + 30
    for child in folder.EnumObjects(0, kinds):
        if len(items) >= 20000 or time.monotonic() > deadline:
            raise RuntimeError('回收站项目过多或查询超时，请用资源管理器处理。')
        if len(child) != 1 or not child[0]:
            raise RuntimeError('无法核实回收站项目，请重新预览。')
        pidl = list(root) + list(child)
        key = hashlib.sha256(shell.PIDLAsString(pidl)).digest()
        if key in items:
            raise RuntimeError('回收站项目标识重复，请重新预览。')
        items.add(key)
        if operation is not None:
            item = shell.SHCreateItemFromIDList(pidl, shell.IID_IShellItem)
            operation.DeleteItem(item, None)  # queues only, never pass paths from the UI
    return len(items), hashlib.sha256(b''.join(sorted(items))).digest()


def recycle_preview() -> RecycleSnapshot:
    with _shell_thread():
        return RecycleSnapshot(*_inventory(), time.monotonic())


def _delete_confirmed(snapshot: RecycleSnapshot) -> str:
    import pythoncom
    from win32com.shell import shell, shellcon as flags

    # SHEmptyRecycleBin could erase new arrivals between confirmation and execution.
    operation = pythoncom.CoCreateInstance(shell.CLSID_FileOperation, None,
                                           pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IFileOperation)
    operation.SetOperationFlags(flags.FOF_NO_UI | flags.FOF_NO_CONNECTED_ELEMENTS |
                                flags.FOF_NORECURSEREPARSE | flags.FOFX_EARLYFAILURE)
    expected = snapshot.count, snapshot.fingerprint
    if (_inventory(operation) != expected or _inventory() != expected
            or not 0 <= time.monotonic() - snapshot.created <= 120):
        raise RuntimeError('回收站内容已变化或确认已超时，请重新预览并确认。')
    if not snapshot.count:
        return snapshot.summary
    try:
        operation.PerformOperations()
        aborted = operation.GetAnyOperationsAborted()
        remaining, _ = _inventory()
    except Exception as exc:
        raise RuntimeError('回收站操作未能核实，可能已部分删除，请重新预览。') from exc
    if aborted or remaining:
        return f'回收站操作未全部完成或出现新项目，当前仍有 {remaining:,} 项，请重新预览。'
    return '已清空当前用户的回收站。'


def empty_recycle_bin(snapshot: RecycleSnapshot) -> str:
    if not isinstance(snapshot, RecycleSnapshot):
        raise ValueError('请先预览回收站。')
    with _shell_thread():
        return _delete_confirmed(snapshot)


def _pending_restart() -> bool:
    import winreg

    cbs = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
    keys = (cbs + r'\RebootPending', cbs + r'\RebootInProgress', cbs + r'\PackagesPending',
            r'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    access = winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY
    for key in keys:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, access):
                return True
        except FileNotFoundError:
            pass
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Control\Session Manager',
                        0, access) as key:
        for name in ('PendingFileRenameOperations', 'PendingFileRenameOperations2'):
            try:
                if winreg.QueryValueEx(key, name)[0]:
                    return True
            except FileNotFoundError:
                pass
    return False


def _check_servicing():
    import psutil

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError('需要管理员权限，请以管理员身份重新打开 VirusWise。')
    if _pending_restart():
        raise RuntimeError('Windows 有待重启的操作，请重启后再进行组件维护。')
    busy = {'dism.exe', 'dismhost.exe', 'trustedinstaller.exe', 'tiworker.exe', 'wusa.exe', 'mousocoreworker.exe'}
    for process in psutil.process_iter(['name']):
        if (process.info['name'] or '').casefold() in busy:
            raise RuntimeError('Windows 正在维护或更新，请稍后再试。')


def component_cleanup(analyze_only: bool) -> str:
    """Run a fixed native DISM verb. Do not terminate an in-flight servicing operation."""
    import win32api

    if type(analyze_only) is not bool:
        raise ValueError('请选择分析或清理。')
    if not _maintenance.acquire(blocking=False):
        raise RuntimeError('组件维护已在进行中。')
    try:
        _check_servicing()
        system = win32api.GetSystemDirectory()
        exe = os.path.join(system, 'Dism.exe')
        verb = '/AnalyzeComponentStore' if analyze_only else '/StartComponentCleanup'
        result = subprocess.run([exe, '/Online', '/Cleanup-Image', verb, '/NoRestart', '/English'],
                                cwd=system, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode == 3010:
            return 'Windows 组件维护完成，需要手动重启。'
        if result.returncode:
            raise RuntimeError(f'DISM 未完成操作（0x{result.returncode & 0xffffffff:08X}），请查看 Windows DISM 日志。')
        if not analyze_only:
            return 'Windows 已完成组件存储清理。'
        details = result.stdout.decode('ascii', errors='replace').replace('\r', '\n')
        labels = {'Actual Size of Component Store': '组件存储实际大小',
                  'Number of Reclaimable Packages': '可回收包数量',
                  'Component Store Cleanup Recommended': 'Windows 建议清理'}
        rows = []
        for line in details.splitlines():
            label, _, value = line.partition(':')
            if label.strip() in labels:
                text = {'Yes': '是', 'No': '否'}.get(value.strip(), value.strip())
                rows.append(f'{labels[label.strip()]}：{text}')
        return '组件存储分析完成。' + (' · '.join(rows) if rows else details.strip()[-1200:])
    finally:
        _maintenance.release()
