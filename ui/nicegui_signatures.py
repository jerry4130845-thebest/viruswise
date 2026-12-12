"""Display-only Authenticode checks of pinned local files (no VT credentials)."""

import hashlib
import ntpath
import os
import subprocess
import time
from contextlib import ExitStack

from core import clamav


_BUDGET = 30
_MAX_CHECKS = 32
_MAX_HASH_BYTES = 1024 ** 3
_LABELS = {0: '有效', 11: '未签名', 12: '无效或不受信任'}
_UNVERIFIED = '无法验证'

# The filename is data, never part of PowerShell source or argv.
_COMMAND = r"""
$ErrorActionPreference = 'Stop'
$sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:VW_SIGNED_FILE
switch ($sig.Status.ToString()) {
    'Valid' { exit 0 }
    'NotSigned' { exit 11 }
    'HashMismatch' { exit 12 }
    'NotTrusted' { exit 12 }
    default { exit 13 }
}
"""


def _authenticode(win, path, check, deadline):
    windows = win.windows_dir()
    system = ntpath.join(windows, 'System32')
    home = ntpath.join(system, 'WindowsPowerShell', 'v1.0')
    executable = ntpath.join(home, 'powershell.exe')
    check()
    with subprocess.Popen([executable, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', _COMMAND],
                          executable=executable, cwd=system, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW,
                          env={'SystemRoot': windows, 'WINDIR': windows, 'PATH': system,
                               'PSModulePath': ntpath.join(home, 'Modules'), 'VW_SIGNED_FILE': path}) as process:
        stop = min(deadline, time.monotonic() + 5)
        try:
            while True:
                check()
                remaining = stop - time.monotonic()
                if remaining <= 0:
                    return _UNVERIFIED
                try:
                    code = process.wait(timeout=min(0.1, remaining))
                except subprocess.TimeoutExpired:
                    continue
                check()
                return _LABELS.get(code, _UNVERIFIED)
        finally:
            if process.poll() is None:
                process.kill()  # Popen's context exit reaps the child before the file is unpinned.


def _matches_hash(win, handle, size, expected, check):
    if not 0 <= size <= _MAX_HASH_BYTES:
        return False
    digest = hashlib.sha256()
    with win.file_descriptor(handle) as fd:
        remaining = size
        while remaining:
            check()
            block = os.read(fd, min(remaining, 1024 ** 2))
            if not block:
                return False
            remaining -= len(block)
            digest.update(block)
        check()
        return not os.read(fd, 1) and digest.hexdigest() == expected.lower()


def _signature_status(win, path, expected, check, deadline):
    try:
        path = clamav._path(path)
        with ExitStack() as pinned:
            volume = clamav._dir_chain(win, ntpath.dirname(path), pinned, check)
            handle, before, path = win.lock(path, volume, pinned, directory=False)
            identity = win.identity(handle, before)
            if identity is None or (expected is not None and before.links != 1):
                return _UNVERIFIED

            def stable():
                check()
                info = win.info(handle)
                return info.links == before.links and win.identity(handle, info) == identity

            if expected is not None and not _matches_hash(win, handle, identity[-1], expected, check):
                return _UNVERIFIED
            if not stable():
                return _UNVERIFIED
            status = _authenticode(win, path, check, deadline)
            return status if stable() else _UNVERIFIED
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        check()
        return _UNVERIFIED


def check_signatures(candidates, cancel):
    """Return labels keyed by UI-supplied row IDs; candidates yield (id, path, expected SHA-256 or None).

    VT requires the hash actually queried. ClamAV also supports its existing path-only display.
    No rows, cache, or credentials are shared across tasks. Local I/O is cooperative.
    """
    results, checked = {}, {}
    deadline = time.monotonic() + _BUDGET

    def check():
        if cancel.is_set() or time.monotonic() >= deadline:
            raise InterruptedError

    try:
        win = None
        for row_id, path, expected in candidates:
            check()
            # Preserve case: Windows supports directories with case-sensitive names.
            key = path, expected
            if key not in checked:
                if len(checked) >= _MAX_CHECKS:
                    return results, f'数字签名最多验证 {_MAX_CHECKS} 个文件，其余项目未验证。'
                if win is None:
                    win = clamav._Windows()
                checked[key] = _signature_status(win, path, expected, check, deadline)
            results[row_id] = checked[key]
        check()
    except InterruptedError:
        return results, ('已取消签名验证。' if cancel.is_set() else '签名验证达到时间限制，部分项目未验证。')
    except Exception:
        return results, '无法使用 Windows 数字签名验证。'
    return results, ''
