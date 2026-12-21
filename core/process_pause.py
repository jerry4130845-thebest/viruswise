"""Bounded Windows pause using an already verified process handle.

No legacy suspend fallback or policy decisions. The kernel
releases this suspension when the sole state handle closes, including on
controller exit. Callers still own process identity and policy verification.
"""

import ctypes
import math
import os
import ntpath
import threading
import time
from contextlib import ExitStack, contextmanager

DEFAULT_PAUSE_SECONDS = 30.0
EXTENDED_PAUSE_SECONDS = 300.0


class PauseUnavailable(RuntimeError):
    pass


def _api():
    if os.name != 'nt':
        raise PauseUnavailable('Windows process state change is unavailable')
    from ctypes import wintypes as w
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    nt = ctypes.WinDLL('ntdll')
    ptr = ctypes.c_void_p
    try:
        create, change = nt.NtCreateProcessStateChange, nt.NtChangeProcessState
    except AttributeError as exc:
        raise PauseUnavailable('Windows process state change is unavailable') from exc
    create.argtypes = [ctypes.POINTER(w.HANDLE), w.DWORD, ptr, w.HANDLE, w.ULONG]
    change.argtypes = [w.HANDLE, w.HANDLE, ctypes.c_int, ptr, ctypes.c_size_t, w.ULONG]
    create.restype = change.restype = ctypes.c_long
    k.GetProcessId.argtypes = [w.HANDLE]
    k.GetProcessId.restype = w.DWORD
    k.IsProcessCritical.argtypes = [w.HANDLE, ctypes.POINTER(w.BOOL)]
    k.IsProcessCritical.restype = w.BOOL
    k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
    k.WaitForSingleObject.restype = w.DWORD
    k.CloseHandle.argtypes = [w.HANDLE]
    k.CloseHandle.restype = w.BOOL
    return k, create, change, w


def _is_standard_target(token, security, *, query_token=None):
    from ctypes import wintypes as w

    level, _ = security.GetTokenInformation(token, security.TokenIntegrityLevel)
    if (security.ConvertSidToStringSid(level) != 'S-1-16-8192'
            or security.GetTokenInformation(token, security.TokenElevation)):
        return False

    # Query the two DWORD flags directly: some pywin32 releases omit
    # TokenIsAppContainer. Missing or unexpected metadata never admits a target.
    query = query_token if query_token is not None else _token_information_query()
    for klass in (26, 29):  # TokenUIAccess, TokenIsAppContainer
        enabled, actual = w.DWORD(), w.DWORD()
        if not query(int(token), klass, ctypes.byref(enabled), ctypes.sizeof(enabled), ctypes.byref(actual)):
            raise ctypes.WinError(ctypes.get_last_error())
        if actual.value != ctypes.sizeof(enabled) or enabled.value:
            return False
    return True


def _token_information_query():
    from ctypes import wintypes as w

    query = ctypes.WinDLL('advapi32', use_last_error=True).GetTokenInformation
    query.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    query.restype = w.BOOL
    return query


def _token_identity(token, security):
    user, _ = security.GetTokenInformation(token, security.TokenUser)
    session = security.GetTokenInformation(token, security.TokenSessionId)
    logon = security.GetTokenInformation(token, security.TokenStatistics)['AuthenticationId']
    return security.ConvertSidToStringSid(user), session, logon


@contextmanager
def _open_process_instance(pid, *, expected_creation, expected_image):
    """Pin kernel process identity; callers still must verify target tokens."""
    if (os.name != 'nt' or type(pid) is not int or pid <= 4 or pid == os.getpid()
            or type(expected_creation) not in (int, float) or not math.isfinite(expected_creation)
            or not isinstance(expected_image, str) or not ntpath.isabs(expected_image)):
        raise PauseUnavailable('Missing verified interactive process identity')
    from ctypes import wintypes as w
    import win32api
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    get_times = kernel.GetProcessTimes
    get_times.argtypes = [w.HANDLE, *([ctypes.POINTER(w.FILETIME)] * 4)]
    get_times.restype = w.BOOL
    get_image = kernel.QueryFullProcessImageNameW
    get_image.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
    get_image.restype = w.BOOL

    # Query, synchronize, and retain the rights needed by the state handle.
    process = win32api.OpenProcess(0x00101A00, False, pid)
    try:
        handle = int(process)
        stamps = [w.FILETIME() for _ in range(4)]
        if not get_times(handle, *(ctypes.byref(stamp) for stamp in stamps)):
            raise ctypes.WinError(ctypes.get_last_error())
        stamp = (stamps[0].dwHighDateTime << 32) | stamps[0].dwLowDateTime
        creation = (stamp - 116444736000000000) / 10000000
        if abs(creation - expected_creation) > 0.000004:
            raise PauseUnavailable('Process creation time changed')
        image = ctypes.create_unicode_buffer(32768)
        length = w.DWORD(len(image))
        if not get_image(handle, 0, image, ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        if ntpath.normcase(image.value) != ntpath.normcase(expected_image):
            raise PauseUnavailable('Process image changed')
        yield process
    finally:
        process.Close()


@contextmanager
def verified_pause_handle(pid, *, expected_creation, expected_image):
    """Open and pin only the same user's non-elevated, interactive process."""
    if os.name != 'nt':
        raise PauseUnavailable('Missing verified interactive process identity')
    import win32api
    import win32security as security

    with _open_process_instance(pid, expected_creation=expected_creation,
                                expected_image=expected_image) as process:
        with ExitStack() as tokens:
            mine = security.OpenProcessToken(win32api.GetCurrentProcess(), security.TOKEN_QUERY)
            tokens.callback(mine.Close)
            candidate = security.OpenProcessToken(process, security.TOKEN_QUERY)
            tokens.callback(candidate.Close)
            identity = _token_identity(candidate, security)
            if identity != _token_identity(mine, security) or not identity[1]:
                raise PauseUnavailable('Process is outside the current interactive logon session')
            if not _is_standard_target(candidate, security):
                raise PauseUnavailable('Process does not have an ordinary medium-integrity token')
            yield int(process)


def read_handle_arguments(verified_handle):
    """Read the command line of the pinned Windows process, without PID reopening."""
    from ctypes import wintypes as w

    class UnicodeString(ctypes.Structure):
        _fields_ = [('length', w.USHORT), ('maximum', w.USHORT), ('buffer', ctypes.c_void_p)]

    nt = ctypes.WinDLL('ntdll')
    query = nt.NtQueryInformationProcess
    query.argtypes = [w.HANDLE, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    query.restype = ctypes.c_long
    size = w.DWORD()
    query(verified_handle, 60, None, 0, ctypes.byref(size))  # ProcessCommandLineInformation
    if not ctypes.sizeof(UnicodeString) < size.value <= 131072:
        raise PauseUnavailable('Process arguments are unavailable')
    buffer = ctypes.create_string_buffer(size.value)
    if query(verified_handle, 60, buffer, size.value, ctypes.byref(size)) != 0:
        raise PauseUnavailable('Process arguments could not be verified')
    head = UnicodeString.from_buffer(buffer)
    start = ctypes.addressof(buffer)
    if (not head.length or head.length % 2 or head.length > head.maximum or not head.buffer
            or not start + ctypes.sizeof(head) <= head.buffer
            or head.buffer + head.length > start + len(buffer)):
        raise PauseUnavailable('Process arguments could not be verified')
    value = ctypes.wstring_at(head.buffer, head.length // 2)
    if '\0' in value:
        raise PauseUnavailable('Process arguments contain an embedded terminator')
    shell = ctypes.WinDLL('shell32', use_last_error=True)
    split = shell.CommandLineToArgvW
    split.argtypes = [w.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    split.restype = ctypes.POINTER(w.LPWSTR)
    argc = ctypes.c_int()
    argv = split(value, ctypes.byref(argc))
    if not argv:
        raise ctypes.WinError(ctypes.get_last_error())
    k = ctypes.WinDLL('kernel32')
    k.LocalFree.argtypes = [ctypes.c_void_p]
    k.LocalFree.restype = ctypes.c_void_p
    try:
        if not 0 < argc.value <= 128:
            raise PauseUnavailable('Process argument count is unsupported')
        return tuple(argv[i] for i in range(argc.value))
    finally:
        k.LocalFree(argv)


class ProcessPause:
    """Own exactly one non-inheritable state handle; release it on timeout."""

    def __init__(self, verified_handle, *, expected_pid, seconds=DEFAULT_PAUSE_SECONDS,
                 before_pause=None, cancel=None):
        if (type(verified_handle) is not int or verified_handle <= 0 or
                type(expected_pid) is not int or expected_pid <= 4 or expected_pid == os.getpid()):
            raise ValueError('A verified external process handle is required')
        if type(seconds) not in (int, float) or not 0 < seconds <= DEFAULT_PAUSE_SECONDS or not math.isfinite(seconds):
            raise ValueError('Pause duration must be positive and at most 30 seconds')
        k, create, change, w = _api()
        handle = w.HANDLE(verified_handle)
        critical = w.BOOL()
        if (k.GetProcessId(handle) != expected_pid or k.WaitForSingleObject(handle, 0) != 258
                or not k.IsProcessCritical(handle, ctypes.byref(critical)) or critical.value):
            raise PauseUnavailable('Process is unavailable, critical, or does not match the verified instance')
        state = w.HANDLE()
        self._kernel = k
        self._verified_handle = verified_handle
        self._expected_pid = expected_pid
        self._cancel = cancel
        self._extended = False
        self._state = None
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._armed = threading.Event()
        ready = threading.Event()
        guard = threading.Thread(target=self._watch, args=(ready, cancel),
                                 name='VirusWise pause deadline', daemon=True)
        try:
            status = create(ctypes.byref(state), 0x1, None, handle, 0)  # PROCESS_STATE_CHANGE_STATE
            if status != 0 or not state.value:
                raise PauseUnavailable(f'Windows did not create a process state handle (NTSTATUS 0x{status & 0xffffffff:08x})')
            self._state = state.value
            guard.start()
            if not ready.wait(1.0) or not guard.is_alive():
                raise PauseUnavailable('Pause watchdog is unavailable')
            if before_pause is not None and before_pause() is not True:
                raise PauseUnavailable('Evidence withdrawn before pause')
            with self._lock:
                if (cancel is not None and cancel.is_set()) or k.WaitForSingleObject(handle, 0) != 258:
                    raise PauseUnavailable('Pause cancelled or target exited')
                self.deadline = time.monotonic() + seconds
                self._armed.set()
                status = change(state, handle, 0, None, 0, 0)
                if status != 0:
                    raise PauseUnavailable(f'Windows rejected suspension (NTSTATUS 0x{status & 0xffffffff:08x})')
        except BaseException:
            self.close()
            raise

    def _watch(self, ready, cancel):
        # Do not depend on the caller, event logger or notification worker.
        ready.set()
        self._armed.wait()
        while not self._closed.is_set():
            remaining = self.deadline - time.monotonic()
            if remaining <= 0 or (cancel is not None and cancel.is_set()):
                try:
                    self._close_if_due()
                except OSError:
                    self._closed.wait(0.25)
            else:
                self._closed.wait(remaining if cancel is None else min(remaining, 0.05))

    def target_exited(self):
        """Only while the caller still holds the original process handle."""
        result = self._kernel.WaitForSingleObject(self._verified_handle, 0)
        if result not in (0, 258):
            raise PauseUnavailable('Cannot verify process status')
        return result == 0

    @property
    def active(self):
        with self._lock:
            return self._state is not None

    def extend_once(self, *, deadline):
        """Reset the remaining time without releasing the original state handle."""
        with self._lock:
            now = time.monotonic()
            if (self._state is None or self._extended or deadline != self.deadline
                    or now >= deadline or (self._cancel is not None and self._cancel.is_set())
                    or self.target_exited()):
                raise PauseUnavailable('Pause expired, revoked or already extended')
            self.deadline = now + EXTENDED_PAUSE_SECONDS
            self._extended = True

    def terminate_confirmed(self, pinned, *, pid, deadline):
        """One confirmed desktop decision; never terminate by PID alone."""
        from ctypes import wintypes as w
        import win32api
        if pinned != self._verified_handle or pid != self._expected_pid:
            raise PauseUnavailable('Not the paused process')
        k = self._kernel
        # CompareObjectHandles is exported by KernelBase, not Kernel32 on Windows 11.
        compare = ctypes.WinDLL("kernelbase", use_last_error=True).CompareObjectHandles
        compare.argtypes = [w.HANDLE, w.HANDLE]
        compare.restype = w.BOOL
        # Only request termination after the user explicitly confirms. The
        # still-open, verified process handle must refer to this same object.
        target = win32api.OpenProcess(0x00101001, False, pid)
        try:
            with self._lock:
                critical = w.BOOL()
                if (self._state is None or not compare(pinned, int(target))
                        or k.GetProcessId(pinned) != pid or k.WaitForSingleObject(pinned, 0) != 258
                        or not k.IsProcessCritical(pinned, ctypes.byref(critical)) or critical.value
                        or (self._cancel is not None and self._cancel.is_set())
                        or deadline != self.deadline or not time.monotonic() < deadline):
                    raise PauseUnavailable('Pause expired or process identity changed')
                win32api.TerminateProcess(target, 1)
            return k.WaitForSingleObject(pinned, 1500) == 0
        finally:
            target.Close()

    def close(self):
        self._close_if_due(force=True)

    def _close_if_due(self, *, force=False):
        with self._lock:
            if self._state is None:
                return
            # The watchdog may have observed the old deadline before an extension.
            if (not force and time.monotonic() < self.deadline
                    and (self._cancel is None or not self._cancel.is_set())):
                return
            if not self._kernel.CloseHandle(self._state):
                raise ctypes.WinError(ctypes.get_last_error())
            self._state = None
            self._closed.set()
            self._armed.set()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
