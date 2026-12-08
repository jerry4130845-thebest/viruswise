"""Read-only client verification of the service's protected, expiring readiness."""

import ctypes
from ctypes import wintypes
import os
import struct
import time
import win32api
import win32con
import pywintypes

_VALUE = 'ServiceReadinessV1'
_RECORD = struct.Struct('<4sIQQ32s')
_MAGIC = b'VWR1'
_WAIT_VALUE = 'ServiceDelayWaitingV1'
_WAIT_MAGIC = b'VWW1'
_WAIT_RECORD = struct.Struct('<4sIQQI32s')
MAX_AGE_NS = 6_000_000_000


def boot_uptime_ms():
    """Read the 64-bit millisecond clock relative to Windows system startup."""
    tick = ctypes.WinDLL('kernel32').GetTickCount64
    tick.argtypes = ()
    tick.restype = ctypes.c_uint64
    return tick()


def _creation_time(pid):
    # Raw FILETIME identifies the process instance, independent of PID reuse.
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    api.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    api.OpenProcess.restype = wintypes.HANDLE
    api.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    api.GetProcessTimes.restype = wintypes.BOOL
    api.CloseHandle.argtypes = (wintypes.HANDLE,)
    api.CloseHandle.restype = wintypes.BOOL
    handle = api.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not api.GetProcessTimes(handle, *(ctypes.byref(value) for value in times)):
            raise ctypes.WinError(ctypes.get_last_error())
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    finally:
        api.CloseHandle(handle)


def _revision_bytes(revision):
    if not isinstance(revision, str) or len(revision) != 64:
        raise ValueError('Invalid service baseline revision')
    digest = bytes.fromhex(revision)
    if digest.hex() != revision:
        raise ValueError('Non-canonical service baseline revision')
    return digest


class ServiceReadiness:
    def __init__(self, revision):
        import win32security

        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
            if win32security.ConvertSidToStringSid(sid) != 'S-1-5-18':
                raise PermissionError('Only LocalSystem may publish service readiness')
        finally:
            token.Close()
        self._pid = os.getpid()
        self._created = _creation_time(self._pid)
        self._revision = _revision_bytes(revision)

    def publish(self):
        from core.service_baseline import baseline_key

        with baseline_key(write=True) as key:
            stamp = time.monotonic_ns()  # machine-wide clock on supported Windows/Python
            payload = _RECORD.pack(_MAGIC, self._pid, self._created, stamp, self._revision)
            win32api.RegSetValueEx(key, _VALUE, 0, win32con.REG_BINARY, payload)
        return stamp

    def publish_delay_waiting(self, deadline_ms):
        from core.service_baseline import baseline_key

        with baseline_key(write=True) as key:
            stamp = boot_uptime_ms()
            if not 0 <= stamp < deadline_ms:
                return False
            payload = _WAIT_RECORD.pack(_WAIT_MAGIC, self._pid, self._created, stamp,
                                        deadline_ms, self._revision)
            win32api.RegSetValueEx(key, _WAIT_VALUE, 0, win32con.REG_BINARY, payload)
        return True

    def clear_delay_waiting(self):
        self._clear_value(_WAIT_VALUE)

    def clear(self):
        self._clear_value(_VALUE)

    @staticmethod
    def _clear_value(value):
        from core.service_baseline import baseline_key

        with baseline_key(write=True) as key:
            try:
                win32api.RegDeleteValue(key, value)
            except pywintypes.error as exc:
                if exc.winerror != 2:
                    raise


def read_ready_snapshot(pid):
    """Return the validated boot snapshot or None; caller also rechecks SCM state."""
    from core.service_baseline import baseline_key, load_boot_baseline

    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        return None
    try:
        with baseline_key() as key:
            payload, kind = win32api.RegQueryValueEx(key, _VALUE)
        if kind != win32con.REG_BINARY or not isinstance(payload, bytes) or len(payload) != _RECORD.size:
            return None
        magic, recorded_pid, created, stamp, revision = _RECORD.unpack(payload)
        if magic != _MAGIC or pid != recorded_pid or not created:
            return None
        if _creation_time(pid) != created:
            return None
        baseline = load_boot_baseline()
        if (_revision_bytes(baseline.revision_id) == revision
                and 0 <= time.monotonic_ns() - stamp <= MAX_AGE_NS):
            return baseline
    except Exception:
        # Errors, a disappearing key/process, or a stale service are not ready.
        pass
    return None


def read_delay_waiting_snapshot(pid, seconds):
    """Require a fresh, instance-bound wait for the configured boot window."""
    from core.defense_control import MAX_PROTECTION_DELAY_SECONDS
    from core.service_baseline import baseline_key, load_boot_baseline

    if (type(pid) is not int or not 0 < pid <= 0xFFFFFFFF
            or type(seconds) is not int or not 1 <= seconds <= MAX_PROTECTION_DELAY_SECONDS):
        return None
    try:
        with baseline_key() as key:
            payload, kind = win32api.RegQueryValueEx(key, _WAIT_VALUE)
        if kind != win32con.REG_BINARY or not isinstance(payload, bytes) or len(payload) != _WAIT_RECORD.size:
            return None
        magic, recorded_pid, created, stamp, deadline_ms, revision = _WAIT_RECORD.unpack(payload)
        if magic != _WAIT_MAGIC or pid != recorded_pid or not created or deadline_ms != seconds * 1000:
            return None
        if _creation_time(pid) != created:
            return None
        baseline = load_boot_baseline()
        now = boot_uptime_ms()
        if (stamp <= now < deadline_ms and now - stamp <= MAX_AGE_NS // 1_000_000
                and _revision_bytes(baseline.revision_id) == revision):
            return baseline
    except Exception:
        pass
    return None
