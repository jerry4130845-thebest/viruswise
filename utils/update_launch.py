"""Hand off a verified GitHub Release to the interactive Windows installer."""
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes as w
import os
from pathlib import Path
import subprocess
import sys

from utils import update_checker, updater, user_storage
from utils.storage_paths import installer_folder

_MANIFEST = r'Software\VirusWise\OfflineSetup\80F161EE-6735-43D7-B559-316A090B8477'
_SCOPES = {'machine': '/ALLUSERS', 'user': '/CURRENTUSER'}


def installed_scope():
    mode = user_storage.deployment_mode()
    if mode not in _SCOPES:
        return None
    import winreg
    root = winreg.HKEY_LOCAL_MACHINE if mode == 'machine' else winreg.HKEY_CURRENT_USER
    try:
        with winreg.OpenKey(root, _MANIFEST, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            location, kind = winreg.QueryValueEx(key, 'InstallPath')
        exe = updater._single_file(Path(sys.executable))
        if kind == winreg.REG_SZ and exe == Path(location) / 'VirusWise.exe':
            return mode
    except (OSError, ValueError, updater.UpdateError):
        pass
    return None


@contextmanager
def _locked_package(path):
    """Pin the directory chain and deny writes and deletes until CreateProcess returns."""
    import msvcrt
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    create = updater._win_function(kernel, 'CreateFileW', w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD,
                                   w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
    close = updater._win_function(kernel, 'CloseHandle', w.BOOL, w.HANDLE)
    with ExitStack() as stack:
        for directory in reversed(path.parents):
            if directory == directory.parent:
                continue
            # Share read/write, never DELETE. Open reparse points themselves.
            handle = create(str(directory), 0x80, 3, None, 3, 0x02200000, None)
            if handle == w.HANDLE(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            stack.callback(close, handle)
            updater.safe_path(directory, kind='dir')
        handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
        if handle == w.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
        except Exception:
            close(handle)
            raise
        with os.fdopen(fd, 'rb') as stream:
            updater._single_file(path)
            if not os.path.samestat(os.fstat(fd), path.stat()):
                raise updater.UpdateError('安装包路径已变化。')
            yield stream


def launch(candidate, scope, cancel, *, expected_path=None):
    """No caller-supplied path, arguments, or shell commands."""
    if scope not in _SCOPES or installed_scope() != scope:
        raise updater.UpdateError('安装范围无法确认，请手动更新。')
    match = update_checker._TAG_PATTERN.fullmatch(candidate.tag)
    preview = candidate.channel == 'preview'
    asset = candidate.installer
    if (not match or candidate.channel not in ('preview', 'stable') or match[1] != candidate.version
            or bool(match[2]) != preview or not asset or not asset.sha256
            or update_checker._candidate_result(candidate).status != 'available'):
        raise updater.UpdateError('更新版本或附件信息无效。')
    suffix = '_preview' if preview else ''
    name = f'viruswise_installer_v{candidate.version}{suffix}.exe'
    if asset.name != name:
        raise updater.UpdateError('安装包名称不匹配。')
    path = installer_folder() / name
    if expected_path is not None and path != expected_path:
        raise updater.UpdateError('安装包目录已更改，请重新下载并校验。')
    path = updater._single_file(path)
    expected = updater._expected_package(asset.size, asset.sha256)
    with _locked_package(path) as stream:
        updater._verify_package_stream(stream, asset.size, expected)
        if cancel.is_set():
            return False
        subprocess.Popen([str(path), _SCOPES[scope], '/VWUPDATE=' + scope], executable=str(path),
                         cwd=os.environ['SystemRoot'] + r'\System32', close_fds=True, shell=False)
        return True
