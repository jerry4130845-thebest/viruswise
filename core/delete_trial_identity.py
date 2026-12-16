"""Fail-closed identity checks for a single service-authorized deletion trial."""
from contextlib import contextmanager, ExitStack
import ctypes
from ctypes import wintypes as w
import math
import ntpath
import os
import re
from threading import BoundedSemaphore, Timer

import psutil

from core.process_pause import PauseUnavailable, _api, _open_process_instance
from core.service_command_guard import _checked_logon, _pinned_image_digest
from utils.risk import SYSTEM_PROCESSES

_EPOCH = 116444736000000000
_SLOTS = BoundedSemaphore(64)


def _reserve(name):
    # Object creation is atomic across Session 0 and the interactive desktop.
    # Existing, inaccessible and conflicting object types all deny ownership.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    create = kernel.CreateEventW
    create.argtypes = (w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR)
    create.restype = w.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (w.HANDLE,)
    close.restype = w.BOOL
    ctypes.set_last_error(0)
    handle = create(None, True, False, name)
    error = ctypes.get_last_error()
    if not handle:
        return None
    if error:
        close(handle)
        return None
    return lambda: close(handle)


@contextmanager
def claim(pid, creation):
    """Single decision owner, plus the desktop's five-second audit delivery horizon."""
    if (type(pid) is not int or not 4 < pid < 0xffffffff or type(creation) not in (int, float)
            or not 0 < creation < 1e11 or not math.isfinite(creation) or not _SLOTS.acquire(False)):
        yield False
        return
    try:
        release = _reserve(rf'Global\VirusWise.Delete.v1.{pid}.{float(creation).hex()}')
    except (OSError, AttributeError):
        release = None
    if release is None:
        _SLOTS.release()
        yield False
        return

    def finish():
        try:
            release()
        finally:
            _SLOTS.release()

    try:
        yield True
    finally:
        # Don't block either worker or leave durable state on this machine.
        timer = Timer(5.0, finish)
        timer.daemon = True
        try:
            timer.start()
        except RuntimeError:
            finish()


def _require(ok):
    if not ok:
        raise PauseUnavailable('Unverified deletion trial identity')


def _timestamp(kernel, process):
    times = kernel.GetProcessTimes
    times.argtypes = [w.HANDLE, *([ctypes.POINTER(w.FILETIME)] * 4)]
    times.restype = w.BOOL
    values = [w.FILETIME() for _ in range(4)]
    _require(times(int(process), *(ctypes.byref(value) for value in values)))
    return (values[0].dwHighDateTime << 32) | values[0].dwLowDateTime


@contextmanager
def pin(owner, sid, session, image, sha256, stop, *, whitelist=None):
    """Yield a borrowed handle only while the authorized executable is pinned.

    The caller supplies the active service whitelist snapshot, never the SYSTEM
    profile. The caller separately verifies the monitored directory and policy.
    """
    from core import clamav

    _require(type(owner) is tuple and len(owner) == 3 and not stop.is_set())
    pid, stamp, exe = owner
    _require(type(pid) is int and 4 < pid < 0xffffffff and pid != os.getpid()
             and type(stamp) is int and _EPOCH < stamp < (1 << 63)
             and type(session) is int and 0 < session < 0xffffffff
             and isinstance(sid, str) and sid and isinstance(sha256, str)
             and re.fullmatch('[0-9a-f]{64}', sha256) and whitelist is not None)
    path = clamav._path(image)
    name = ntpath.basename(path).casefold()
    _require(isinstance(exe, str) and ntpath.normcase(exe) == ntpath.normcase(path)
             and name.endswith('.exe') and name not in SYSTEM_PROCESSES
             and name not in {'viruswise.exe', 'viruswiselauncher.exe', 'msedgewebview2.exe',
                              'onedrive.exe', 'filesynchoop.exe', 'explorer.exe'})
    snapshot = whitelist.snapshot_id
    _require(snapshot and whitelist.allows_hash(sha256) is False)
    win = clamav._Windows()
    windows = ntpath.normcase(win.windows_dir()).rstrip('\\')
    _require(not ntpath.normcase(path).startswith(windows + '\\'))
    kernel, _, _, _ = _api()
    with ExitStack() as stack:
        target = stack.enter_context(_open_process_instance(
            pid, expected_creation=(stamp - _EPOCH) / 10_000_000, expected_image=path))
        handle = int(target)
        critical = w.BOOL()
        _require(kernel.GetProcessId(handle) == pid and _timestamp(kernel, target) == stamp)
        logon = _checked_logon(target, sid)
        _require(logon[:2] == (sid, session))
        proc = psutil.Process(pid)
        parent = proc.parent()
        _require(parent and parent.pid > 4 and not any(p.pid == pid for p in psutil.Process().parents()))
        explorer = stack.enter_context(_open_process_instance(
            parent.pid, expected_creation=parent.create_time(), expected_image=ntpath.join(windows, 'explorer.exe')))
        _require(_EPOCH < _timestamp(kernel, explorer) < stamp and _checked_logon(explorer, sid) == logon)
        volume = clamav._dir_chain(win, ntpath.dirname(path), stack, lambda: _require(not stop.is_set()))
        file, info, canonical = win.lock(path, volume, stack, directory=False)
        _require(info.links == 1 and ntpath.normcase(canonical) == ntpath.normcase(path))
        version = win.identity(file, info)
        _require(version and all(0 < tick <= stamp for tick in version[1:4]))
        _require(_pinned_image_digest(win, file) == sha256 and win.identity(file, win.info(file)) == version)
        _require(proc.is_running() and proc.ppid() == parent.pid and parent.is_running()
                 and _checked_logon(target, sid) == logon and _checked_logon(explorer, sid) == logon
                 and kernel.WaitForSingleObject(int(explorer), 0) == 258
                 and kernel.IsProcessCritical(handle, ctypes.byref(critical)) and not critical.value
                 and kernel.WaitForSingleObject(handle, 0) == 258 and not stop.is_set()
                 and whitelist.snapshot_id == snapshot and whitelist.allows_hash(sha256) is False)
        yield handle
