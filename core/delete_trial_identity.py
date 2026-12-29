"""Fail-closed identity checks for service-owned file behavior decisions."""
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
def claim(pid, creation, *, retain=None):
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
        # Only completed pauses (and legacy callers) need the desktop audit grace.
        # Failed prechecks must release ownership before the next channel verifies.
        if retain is not None and not retain():
            finish()
        else:
            timer = Timer(5.0, finish)
            timer.daemon = True
            try:
                timer.start()
            except RuntimeError:
                finish()


def excluded_image(path):
    name = ntpath.basename(path).casefold()
    return not name.endswith('.exe') or name in SYSTEM_PROCESSES or name in _EXCLUDED


class PolicyExcluded(PauseUnavailable):
    """Known out-of-scope image, silent by policy."""


class IdentityChanged(PauseUnavailable):
    """Verified instance metadata no longer matches."""


class OriginUnverified(PauseUnavailable):
    """The direct interactive launcher could not be verified."""


class TrustedImage(PauseUnavailable):
    """Explicit whitelist match, not a failed identity check."""


def _require(ok):
    if not ok:
        raise PauseUnavailable('Unverified file behavior identity')


def _timestamp(kernel, process):
    times = kernel.GetProcessTimes
    times.argtypes = [w.HANDLE, *([ctypes.POINTER(w.FILETIME)] * 4)]
    times.restype = w.BOOL
    values = [w.FILETIME() for _ in range(4)]
    _require(times(int(process), *(ctypes.byref(value) for value in values)))
    return (values[0].dwHighDateTime << 32) | values[0].dwLowDateTime


_EXCLUDED = frozenset({
    'viruswise.exe', 'viruswiselauncher.exe', 'explorer.exe', 'services.exe', 'svchost.exe',
    'onedrive.exe', 'filesynchoop.exe', 'chrome.exe', 'chromium.exe', 'msedge.exe',
    'msedgewebview2.exe', 'firefox.exe', 'brave.exe', 'opera.exe', 'opera_gx.exe',
    'vivaldi.exe', 'iexplore.exe', '360se.exe', '360chrome.exe', '360chromex.exe',
    'qqbrowser.exe', 'browser.exe', 'waterfox.exe', 'librewolf.exe', 'arc.exe', 'zen.exe',
})


def _interactive_only(process):
    import win32security as security

    token = security.OpenProcessToken(process, security.TOKEN_QUERY)
    try:
        groups = security.GetTokenInformation(token, security.TokenGroups)
        entries = [(security.ConvertSidToStringSid(sid), flags) for sid, flags in groups]
        return (any(sid == 'S-1-5-4' and flags & 4 for sid, flags in entries)
                and not any(sid == 'S-1-5-6' or sid.startswith('S-1-5-80-') for sid, _ in entries))
    finally:
        token.Close()


@contextmanager
def pin(owner, sid, session, image, sha256, stop, *, whitelist=None):
    """Preserve the trial interface; optional digest never bypasses hashing."""
    _require(type(session) is int and 0 < session < 0xffffffff and isinstance(image, str))
    with _verified(owner, sid, session, image, sha256, stop, whitelist) as (handle, _, _):
        yield handle


@contextmanager
def pin_business(owner, sid, whitelist, stop):
    """Borrow a verified target and the session from its checked interactive token."""
    _require(type(owner) is tuple and len(owner) == 3)
    with _verified(owner, sid, None, owner[2], None, stop, whitelist) as verified:
        yield verified


@contextmanager
def _verified(owner, sid, session, image, sha256, stop, whitelist):
    from core import clamav

    _require(type(owner) is tuple and len(owner) == 3 and not stop.is_set())
    pid, stamp, exe = owner
    _require(type(pid) is int and 4 < pid < 0xffffffff and pid != os.getpid()
             and type(stamp) is int and _EPOCH < stamp < (1 << 63)
             and isinstance(sid, str) and sid and whitelist is not None
             and (sha256 is None or isinstance(sha256, str) and re.fullmatch('[0-9a-f]{64}', sha256)))
    path = clamav._path(image)
    if excluded_image(path):
        raise PolicyExcluded()
    if not isinstance(exe, str) or ntpath.normcase(exe) != ntpath.normcase(path):
        raise IdentityChanged()
    snapshot = whitelist.snapshot_id
    _require(snapshot and (sha256 is None or whitelist.allows_hash(sha256) is False))
    win = clamav._Windows()
    windows = ntpath.normcase(win.windows_dir()).rstrip('\\')
    if ntpath.normcase(path).startswith(windows + '\\'):
        raise PolicyExcluded()
    kernel, _, _, _ = _api()
    with ExitStack() as stack:
        try:
            target = stack.enter_context(_open_process_instance(
                pid, expected_creation=(stamp - _EPOCH) / 10_000_000, expected_image=path))
        except PauseUnavailable as exc:
            raise IdentityChanged() from exc
        handle = int(target)
        critical = w.BOOL()
        if kernel.GetProcessId(handle) != pid or _timestamp(kernel, target) != stamp:
            raise IdentityChanged()
        logon = _checked_logon(target, sid)
        _require(logon[0] == sid and type(logon[1]) is int and 0 < logon[1] < 0xffffffff
                 and (session is None or session == logon[1]) and _interactive_only(target))
        proc = psutil.Process(pid)
        try:
            parent = proc.parent()
            _require(parent and parent.pid > 4 and not any(p.pid == pid for p in psutil.Process().parents()))
            explorer = stack.enter_context(_open_process_instance(
                parent.pid, expected_creation=parent.create_time(), expected_image=ntpath.join(windows, 'explorer.exe')))
            _require(_EPOCH < _timestamp(kernel, explorer) < stamp and _checked_logon(explorer, sid) == logon)
        except (PermissionError, psutil.AccessDenied):
            raise
        except (PauseUnavailable, psutil.Error, OSError, ValueError) as exc:
            raise OriginUnverified('Unverified launcher') from exc
        volume = clamav._dir_chain(win, ntpath.dirname(path), stack, lambda: _require(not stop.is_set()))
        file, info, canonical = win.lock(path, volume, stack, directory=False)
        _require(info.links == 1 and ntpath.normcase(canonical) == ntpath.normcase(path))
        version = win.identity(file, info)
        _require(version and all(0 < tick <= stamp for tick in version[1:4]))
        digest = _pinned_image_digest(win, file)
        _require(isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest)
                 and (sha256 is None or digest == sha256) and win.identity(file, win.info(file)) == version)
        if whitelist.allows_hash(digest) is True:
            raise TrustedImage('Whitelisted image')
        if not proc.is_running():
            raise psutil.NoSuchProcess(pid)
        if proc.ppid() != parent.pid or not parent.is_running():
            raise IdentityChanged()
        _require(_checked_logon(target, sid) == logon and _checked_logon(explorer, sid) == logon
                 and kernel.WaitForSingleObject(int(explorer), 0) == 258
                 and kernel.IsProcessCritical(handle, ctypes.byref(critical)) and not critical.value
                 and kernel.WaitForSingleObject(handle, 0) == 258 and not stop.is_set()
                 and whitelist.allows_hash(digest) is False and whitelist.snapshot_id == snapshot)
        yield handle, logon[1], digest
