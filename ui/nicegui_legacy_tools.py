"""Click-only Windows tools. Importing this module performs no I/O."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from http.client import HTTPSConnection
from io import BytesIO
import ntpath
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
from time import monotonic
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from core.clamav import _Windows, _below, _chain, _path


_ROOT = Path(__file__).absolute().parent.parent
_DESKTOP = 'b4bfcc3a-db2c-424c-b029-7fe99a87c641'
_PROFILE = '5e6c858f-0e22-4760-9afe-ea3317b67173'
_AUTORUNS_HOST = 'download.sysinternals.com'
_AUTORUNS_PATH = '/files/Autoruns.zip'
_AUTORUNS_NAMES = {0: 'Autoruns.exe', 9: 'Autoruns64.exe', 12: 'Autoruns64a.exe'}
_MAX_BYTES = 16 * 1024 * 1024
_CACHE_ACL = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
_FILE_ACL = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'


class ToolError(Exception):
    """Expected, user-displayable failure."""


def _windows():
    if sys.platform != 'win32':
        raise ToolError('此工具仅支持 Windows。')
    return _Windows()


def _check(cancel):
    if cancel.is_set():
        raise ToolError('操作已取消。')


def _lock_directories(win, directory, volume, stack, *, trusted=False, publish=False):
    for part in _chain(directory):
        win.lock(part, volume, stack, directory=True, data=False, trusted=trusted,
                 publish_parent=publish and part == directory)


def _legacy_base():
    # Equivalent to utils.paths.BASE_DIR, without importing that module:
    # its import creates the data, profiles and quarantine directories.
    return Path(sys.executable).parent if getattr(sys, 'frozen', False) else _ROOT / 'utils'


def _shortcut_bytes(base, exe, windows_dir, script=None):
    chcp = ntpath.join(windows_dir, 'System32', 'chcp.com')
    paths = (base, exe, chcp) if script is None else (base, exe, chcp, script)
    for value in paths:
        _path(value)
        if '%' in value:
            raise ToolError('程序路径含有启动脚本不能安全使用的字符。')
    args = f' -E -s "{script}"' if script is not None else ''
    return (f'@echo off\r\nsetlocal DisableDelayedExpansion\r\n"{chcp}" 65001 >nul || exit /b 1\r\n'
            f'cd /d "{base}" || exit /b 1\r\nstart "" "{exe}"{args}\r\n').encode('utf-8')


def create_shortcut(cancel):
    """Create the legacy desktop launcher, with an exclusive no-overwrite write."""
    _check(cancel)
    win = _windows()
    desktop, profile = win.known_folder(_DESKTOP), win.known_folder(_PROFILE)
    if not _below(desktop, profile):
        raise ToolError('桌面不在当前用户的本地个人目录内，未创建启动脚本。')
    base = str(_legacy_base())
    exe = sys.executable
    script = None if getattr(sys, 'frozen', False) else str(_ROOT / 'main.py')
    payload = _shortcut_bytes(base, exe, win.windows_dir(), script)
    if not Path(exe).is_file() or (script is not None and not Path(script).is_file()):
        raise ToolError('找不到 VirusWise 启动目标。')
    with ExitStack() as stack:
        _lock_directories(win, desktop, win.volume(desktop[:3]), stack)
        _check(cancel)
        try:
            with open(ntpath.join(desktop, 'VirusWise.bat'), 'xb') as file:
                file.write(payload)
        except FileExistsError as exc:
            raise ToolError('桌面已有 VirusWise.bat，未覆盖。') from exc
    return '已创建桌面启动脚本 VirusWise.bat。'


def open_quarantine(cancel):
    from utils.user_storage import user_base_dir

    return _open_quarantine(Path(user_base_dir()) / 'quarantine', cancel, '当前隔离目录')


def open_legacy_quarantine(cancel):
    return _open_quarantine(_legacy_base() / 'quarantine', cancel, '旧版隔离目录')


def _open_quarantine(path, cancel, label):
    _check(cancel)
    win = _windows()
    directory = _path(str(path))
    if ',' in directory:
        raise ToolError('隔离目录路径不适用于资源管理器命令行。')
    windows_dir = win.windows_dir()
    explorer = ntpath.join(windows_dir, 'explorer.exe')
    with ExitStack() as stack:
        try:
            _lock_directories(win, directory, win.volume(directory[:3]), stack)
        except FileNotFoundError as exc:
            raise ToolError(f'{label}不存在；没有创建新目录。') from exc
        _check(cancel)
        subprocess.Popen([explorer, directory], executable=explorer, cwd=windows_dir,
                         shell=False, close_fds=True)
    return f'已请求资源管理器打开{label}。'


def _download(cancel):
    """Direct TLS to the legacy Microsoft URL, no redirects or proxy overrides."""
    _check(cancel)
    deadline = monotonic() + 30
    connection = HTTPSConnection(_AUTORUNS_HOST, timeout=5)
    try:
        connection.request('GET', _AUTORUNS_PATH, headers={'Accept-Encoding': 'identity'})
        with connection.getresponse() as response:
            kind = response.getheader('Content-Type', '').partition(';')[0].strip().lower()
            if response.status != 200 or kind not in {'application/zip', 'application/octet-stream',
                                                      'application/x-zip-compressed'}:
                raise ToolError('微软下载地址没有返回预期的 ZIP 文件，未运行。')
            body = BytesIO()
            while True:
                _check(cancel)
                if monotonic() >= deadline:
                    raise ToolError('下载 Autoruns 超时，未运行。')
                chunk = response.read1(64 * 1024)
                if not chunk:
                    body.seek(0)
                    return body
                if body.tell() + len(chunk) > _MAX_BYTES:
                    raise ToolError('Autoruns 压缩包超出大小限制，未运行。')
                body.write(chunk)
    finally:
        connection.close()


def _read_executable(archive, name):
    """Never extract archive paths. Only read one allowlisted root member."""
    if name not in _AUTORUNS_NAMES.values():
        raise ValueError('unexpected Autoruns filename')
    with ZipFile(archive) as zip_file:
        matches = [item for item in zip_file.infolist() if item.filename.casefold() == name.casefold()]
        if len(matches) != 1:
            raise ToolError('下载包中没有唯一的匹配版本，未运行。')
        item = matches[0]
        kind = stat.S_IFMT(item.external_attr >> 16)
        if (item.orig_filename != item.filename or item.is_dir() or kind not in (0, stat.S_IFREG)
                or item.flag_bits & 1 or item.compress_type not in (ZIP_DEFLATED, ZIP_STORED)
                or not 0 < item.file_size <= _MAX_BYTES):
            raise ToolError('下载包中的 Autoruns 文件不符合安全要求，未运行。')
        with zip_file.open(item) as exe:
            data = exe.read(_MAX_BYTES + 1)
        if len(data) != item.file_size or not data.startswith(b'MZ'):
            raise ToolError('下载包中的 Autoruns 文件无效，未运行。')
        return data


def _verify_signature(path, windows_dir):
    # Same Authenticode trust policy as the old tool, plus a publisher and
    # signed file-description check. Do not run PowerShell from PATH/profile.
    system = ntpath.join(windows_dir, 'System32')
    home = ntpath.join(system, 'WindowsPowerShell', 'v1.0')
    powershell = ntpath.join(home, 'powershell.exe')
    command = r"""
$ErrorActionPreference = 'Stop'
$sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:VW_SIGNED_FILE
if ($sig.Status -ne 'Valid' -or -not $sig.SignerCertificate) { exit 1 }
if ($sig.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { exit 1 }
$info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($env:VW_SIGNED_FILE)
if ($info.OriginalFilename -notmatch '^Autoruns(64a?)?\.exe$' -and
    $info.ProductName -notmatch '\bAutoruns\b' -and $info.FileDescription -notmatch '\bAutoruns\b') { exit 1 }
exit 0
"""
    result = subprocess.run([powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command],
                            executable=powershell, cwd=system, shell=False, timeout=10,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW,
                            env={'SystemRoot': windows_dir, 'WINDIR': windows_dir, 'PATH': system,
                                 'PSModulePath': ntpath.join(home, 'Modules'), 'VW_SIGNED_FILE': path})
    if result.returncode != 0:
        raise ToolError('无法核实 Autoruns 的微软数字签名，未运行。')


def _check_cache_contents(cache):
    # The loader searches the executable directory. Refuse unrelated DLLs or
    # data there; never trust a pre-existing legacy cache in the project tree.
    known = {name.casefold() for name in _AUTORUNS_NAMES.values()}
    with os.scandir(cache) as entries:
        if any(entry.name.casefold() not in known for entry in entries):
            raise ToolError('Autoruns 缓存目录包含意外文件，未运行。')


@contextmanager
def _stage_directory(win, program_files, name):
    stage = ntpath.join(program_files, 'VirusWise-Autoruns-stage-' + uuid4().hex)
    with win.security_attributes(_CACHE_ACL) as attrs:
        win.require(win.kernel.CreateDirectoryW(stage, attrs))
    payload = ntpath.join(stage, name)
    try:
        yield stage, payload
    finally:
        try:
            os.unlink(payload)
        except FileNotFoundError:
            pass
        os.rmdir(stage)


def _write_signed_candidate(win, staged, data):
    # Set owner explicitly: default new-file owner may be the elevated user's
    # SID, which is intentionally not trusted by the protected-path checks.
    import msvcrt

    with win.security_attributes(_FILE_ACL) as attrs:
        handle = win.kernel.CreateFileW(staged, 0x40000000, 0, attrs, 1, 0x80, None)
        win.require(handle and handle != win.c.c_void_p(-1).value)
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_WRONLY)
    except BaseException:
        win.kernel.CloseHandle(handle)
        raise
    with os.fdopen(fd, 'wb') as file:
        file.write(data)


def launch_autoruns(cancel):
    """Download on demand and launch only a verified, pinned Microsoft executable."""
    _check(cancel)
    win = _windows()
    native = win.c.create_string_buffer(64)
    win.kernel.GetNativeSystemInfo(native)
    name = _AUTORUNS_NAMES.get(struct.unpack_from('<H', native)[0])
    if name is None:
        raise ToolError('当前 Windows 架构没有可用的 Autoruns 版本。')
    program_files = win.program_files()
    windows_dir = win.windows_dir()
    volume = win.volume(program_files[:3])
    cache = _path(ntpath.join(program_files, 'VirusWise-Autoruns'))
    target = ntpath.join(cache, name)
    with ExitStack() as parents:
        _lock_directories(win, program_files, volume, parents, trusted=True, publish=True)
        _check(cancel)
        with win.security_attributes(_CACHE_ACL) as attrs:
            if not win.kernel.CreateDirectoryW(cache, attrs) and win.c.get_last_error() != 183:
                raise ToolError('无法创建受保护的 Autoruns 缓存，未运行。')
        win.lock(cache, volume, parents, trusted=True, directory=True, data=False, publish_parent=True)
        _check_cache_contents(cache)
        if not os.path.lexists(target):
            with _download(cancel) as archive:
                data = _read_executable(archive, name)
            _check(cancel)
            # Stage outside the executable's DLL search directory. The same
            # pinned, ACL-validated Program Files parent covers both paths.
            with _stage_directory(win, program_files, name) as (stage, staged), ExitStack() as stage_pin:
                win.lock(stage, volume, stage_pin, trusted=True, directory=True, data=False, publish_parent=True)
                _write_signed_candidate(win, staged, data)
                with ExitStack() as pin:
                    win.lock(staged, volume, pin, trusted=True, directory=False)
                    _verify_signature(staged, windows_dir)
                _check(cancel)
                try:
                    os.rename(staged, target)  # Windows never replaces the existing destination.
                except FileExistsError:
                    pass  # Another instance won publication; still verify its bytes below.
        win.lock(target, volume, parents, trusted=True, directory=False)
        _verify_signature(target, windows_dir)
        _check(cancel)
        # Explicit application and protected working directory; no shell or
        # user-writable executable search directories. EULA is not auto-accepted.
        env = {key: value for key, value in os.environ.items() if key.upper() not in {'PATH', 'SYSTEMROOT', 'WINDIR'}}
        env.update(PATH=ntpath.join(windows_dir, 'System32'), SystemRoot=windows_dir, WINDIR=windows_dir)
        subprocess.Popen([target], executable=target, cwd=cache, shell=False, env=env, close_fds=True)
    return '已通过签名验证并启动 Autoruns。'
