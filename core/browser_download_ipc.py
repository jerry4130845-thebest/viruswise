"""Same-logon, non-elevated Windows IPC for a single download path per connection.

The pipe authenticates Windows principals, not a particular browser or desktop
binary. Processes in the same ordinary logon are not isolated from one another.
A successful submit confirms queue insertion, not a scan or scan result.
"""

import hashlib
import math
import os
import queue
import threading
import time
from contextlib import closing, suppress

from .clamav import _path

if os.name == "nt":
    try:
        import pywintypes
        import win32api
        import win32con
        import win32event
        import win32file
        import win32pipe
        import win32security
        import winerror
    except ImportError:
        pywintypes = None
else:
    pywintypes = None

__all__ = ["Server", "submit"]

_PIPE_PREFIX = r"\\.\pipe\VirusWise.BrowserDownload.v1."
_REQUEST_PREFIX = b"VW1\0"
_MAX_PATH_BYTES = 1000  # matches clamav._path
_MAX_REQUEST = len(_REQUEST_PREFIX) + _MAX_PATH_BYTES
_IO_SECONDS = 1.0
_REPLY = {status.encode("ascii"): status for status in ("accepted", "busy", "invalid_request")}
_MAX_REPLY = max(map(len, _REPLY))

# Specific rights: GENERIC_WRITE also grants FILE_CREATE_PIPE_INSTANCE (0x4).
_PIPE_IO = 0x00100183  # SYNCHRONIZE | FILE_{READ,WRITE}_{ATTRIBUTES,DATA}
_FIRST_INSTANCE = 0x00080000
_SECURITY_IDENTIFICATION = 0x00010000
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class _Rejected(OSError):
    pass


class _Stopped(OSError):
    pass


def _windows():
    if pywintypes is None:
        raise OSError("Browser download IPC requires Windows and pywin32")


def _checked_path(path):
    if type(path) is not str or len(path) > _MAX_PATH_BYTES or path.endswith(("\\", "/")):
        raise ValueError("expected an absolute download path")
    return _path(path)


def _identity(token):
    """Return (user SID, logon SID, session ID) only for ordinary interactive tokens."""
    get = win32security.GetTokenInformation
    sid = win32security.ConvertSidToStringSid
    user, _ = get(token, win32security.TokenUser)
    session = get(token, win32security.TokenSessionId)
    integrity, _ = get(token, win32security.TokenIntegrityLevel)
    groups = [(sid(group), attrs) for group, attrs in get(token, win32security.TokenGroups)]
    interactive = any(group == "S-1-5-4" and attrs & 4 for group, attrs in groups)
    # TokenLogonSid is returned as TOKEN_GROUPS by Windows. Read it from
    # TokenGroups instead: some pywin32 builds misdecode TokenLogonSid.
    logons = [group for group, attrs in groups
              if (attrs & 0xC0000004) == 0xC0000004 and group.startswith("S-1-5-5-")]
    if (not interactive or not session or len(logons) != 1
            or sid(integrity) != "S-1-16-8192"  # medium integrity, not UIAccess/high/system
            or get(token, win32security.TokenElevation)):
        raise _Rejected("ordinary interactive Windows logon required")
    return sid(user), logons[0], session


def _process_identity(process):
    with closing(win32security.OpenProcessToken(process, win32con.TOKEN_QUERY)) as token:
        return _identity(token)


def _name(identity):
    return _PIPE_PREFIX + hashlib.sha256(":".join(map(str, identity)).encode("ascii")).hexdigest()


def _security(identity):
    _, logon, _ = identity
    attrs = pywintypes.SECURITY_ATTRIBUTES()
    attrs.bInheritHandle = False
    # Only this logon can open a client endpoint. An OWNER RIGHTS ACE prevents
    # implicit WRITE_DAC merely for having the same user SID in another logon.
    attrs.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f"D:P(A;;0x{_PIPE_IO:x};;;{logon})(A;;RC;;;OW)", 1
    )
    return attrs


def _check_peer(pipe, identity, *, server):
    if server:
        get_pid = win32pipe.GetNamedPipeServerProcessId
        get_session = win32pipe.GetNamedPipeServerSessionId
    else:
        get_pid = win32pipe.GetNamedPipeClientProcessId
        get_session = win32pipe.GetNamedPipeClientSessionId
    pid = get_pid(pipe)
    if not pid or get_session(pipe) != identity[2]:
        raise _Rejected("unexpected pipe peer session")
    with closing(win32api.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)) as process:
        if _process_identity(process) != identity or get_pid(pipe) != pid:
            raise _Rejected("unexpected pipe peer identity")


def _check_writer(pipe, identity):
    # Inspect the token associated with the actual message, not just the process
    # that opened the handle. Never perform queue operations while impersonating.
    win32security.ImpersonateNamedPipeClient(pipe)
    try:
        with closing(win32security.OpenThreadToken(win32api.GetCurrentThread(),
                                                   win32con.TOKEN_QUERY, True)) as token:
            if _identity(token) != identity:
                raise _Rejected("unexpected pipe writer identity")
    finally:
        try:
            win32security.RevertToSelf()
        except pywintypes.error as exc:
            # Exit the worker rather than servicing another caller as this token.
            raise RuntimeError("could not revert pipe identification") from exc


def _overlapped(event):
    ov = pywintypes.OVERLAPPED()
    ov.hEvent = event
    return ov


def _ms_left(deadline):
    if deadline is None:
        return win32event.INFINITE
    millis = math.ceil((deadline - time.monotonic()) * 1000)
    if millis <= 0:
        raise TimeoutError("pipe deadline expired")
    return millis


def _complete(pipe, ov, deadline, stop):
    # This thread issued the operation and is the only thread using this handle.
    # CancelIo is thread-specific. Drain cancellation before releasing the
    # OVERLAPPED/event or read/write buffer, even when completion races with stop.
    try:
        if stop is None:
            result = win32event.WaitForSingleObject(ov.hEvent, _ms_left(deadline))
            ready = win32event.WAIT_OBJECT_0
        else:
            result = win32event.WaitForMultipleObjects((stop, ov.hEvent), False, _ms_left(deadline))
            ready = win32event.WAIT_OBJECT_0 + 1
            if result == win32event.WAIT_OBJECT_0:
                raise _Stopped()
        if result != ready:
            raise TimeoutError("pipe operation timed out")
    except BaseException:
        with suppress(pywintypes.error):
            win32file.CancelIo(pipe)
        with suppress(pywintypes.error):
            win32file.GetOverlappedResult(pipe, ov, True)
        raise
    return win32file.GetOverlappedResult(pipe, ov, False)


def _ready(deadline, stop):
    _ms_left(deadline)
    if stop is not None and win32event.WaitForSingleObject(stop, 0) == win32event.WAIT_OBJECT_0:
        raise _Stopped()


def _read(pipe, limit, deadline, stop=None):
    _ready(deadline, stop)
    with closing(win32event.CreateEvent(None, True, False, None)) as event:
        ov = _overlapped(event)
        code, buffer = win32file.ReadFile(pipe, limit, ov)
        if code == winerror.ERROR_MORE_DATA:
            raise _Rejected("oversized pipe message")
        if code not in (0, winerror.ERROR_IO_PENDING):
            raise OSError("pipe read failed")
        size = _complete(pipe, ov, deadline, stop)
        return bytes(buffer[:size])


def _write(pipe, payload, deadline, stop=None):
    _ready(deadline, stop)
    with closing(win32event.CreateEvent(None, True, False, None)) as event:
        ov = _overlapped(event)
        code, _ = win32file.WriteFile(pipe, payload, ov)
        if code not in (0, winerror.ERROR_IO_PENDING) or _complete(pipe, ov, deadline, stop) != len(payload):
            raise OSError("incomplete pipe write")


def _connect(pipe, stop):
    _ready(None, stop)
    with closing(win32event.CreateEvent(None, True, False, None)) as event:
        ov = _overlapped(event)
        try:
            code = win32pipe.ConnectNamedPipe(pipe, ov)
        except pywintypes.error as exc:
            if exc.winerror != winerror.ERROR_PIPE_CONNECTED:
                raise
            return
        if code == winerror.ERROR_IO_PENDING:
            _complete(pipe, ov, None, stop)
        elif code not in (0, winerror.ERROR_PIPE_CONNECTED):
            raise OSError("unexpected pipe connect status")


class Server:
    """Serve a thread-safe queue with put_nowait(str); a bounded queue is recommended."""

    def __init__(self, queue):
        self._queue = queue
        self._lock = threading.Lock()
        self._thread = None
        self._stop = None

    def start(self):
        """Bind synchronously (raising on failure) and start accepting submissions."""
        with self._lock:
            if self._thread is not None:
                if self._thread.is_alive():
                    return
                self._stop.Close()
                self._thread = self._stop = None
            _windows()
            identity = _process_identity(win32api.GetCurrentProcess())
            pipe = win32pipe.CreateNamedPipe(
                _name(identity),
                win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED | _FIRST_INSTANCE,
                win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_REJECT_REMOTE_CLIENTS,
                1, _MAX_REPLY, _MAX_REQUEST, 1000, _security(identity),
            )
            try:
                stop = win32event.CreateEvent(None, True, False, None)
                try:
                    thread = threading.Thread(target=self._run, args=(pipe, stop, identity),
                                              name="VirusWise-download-ipc", daemon=True)
                    thread.start()
                except BaseException:
                    stop.Close()
                    raise
            except BaseException:
                pipe.Close()
                raise
            self._thread, self._stop = thread, stop

    def close(self):
        """Wake the worker, cancel pending I/O and release the first instance."""
        with self._lock:
            if self._thread is None:
                return
            win32event.SetEvent(self._stop)
            self._thread.join()
            self._stop.Close()
            self._thread = self._stop = None

    def _run(self, pipe, stop, identity):
        with closing(pipe):
            while True:
                try:
                    _connect(pipe, stop)
                except _Stopped:
                    return
                except pywintypes.error as exc:
                    if exc.winerror not in (winerror.ERROR_NO_DATA, winerror.ERROR_PIPE_NOT_CONNECTED,
                                            winerror.ERROR_BROKEN_PIPE):
                        return
                else:
                    try:
                        self._serve(pipe, stop, identity)
                    except _Stopped:
                        return
                    except (OSError, pywintypes.error):
                        pass  # Disconnect failures, timeouts and unverified peers are never accepted.
                try:
                    win32pipe.DisconnectNamedPipe(pipe)
                except pywintypes.error as exc:
                    if exc.winerror != winerror.ERROR_PIPE_NOT_CONNECTED:
                        return

    def _serve(self, pipe, stop, identity):
        deadline = time.monotonic() + _IO_SECONDS
        _check_peer(pipe, identity, server=False)
        try:
            request = _read(pipe, _MAX_REQUEST, deadline, stop)
        except _Rejected:
            request = b""
        except pywintypes.error as exc:
            if exc.winerror != winerror.ERROR_MORE_DATA:
                raise
            request = b""
        _check_writer(pipe, identity)
        try:
            if not request.startswith(_REQUEST_PREFIX):
                raise ValueError("unknown request")
            path = _checked_path(request[len(_REQUEST_PREFIX):].decode("utf-8"))
        except ValueError:
            reply = b"invalid_request"
        else:
            _ready(deadline, stop)
            try:
                self._queue.put_nowait(path)
            except queue.Full:
                reply = b"busy"
            else:
                reply = b"accepted"
        _write(pipe, reply, deadline, stop)
        # DisconnectNamedPipe discards unread bytes. Give the client until the
        # same deadline to consume the reply and close; never FlushFileBuffers.
        with suppress(pywintypes.error, TimeoutError):
            _read(pipe, 1, deadline, stop)


def submit(path: str) -> str:
    """Submit one download path; an offline result does not rule out a lost acknowledgment."""
    try:
        request = _REQUEST_PREFIX + _checked_path(path).encode("utf-8")
    except ValueError:
        return "invalid_request"
    try:
        _windows()
        identity = _process_identity(win32api.GetCurrentProcess())
        deadline = time.monotonic() + _IO_SECONDS
        try:
            pipe = win32file.CreateFile(
                _name(identity), _PIPE_IO, 0, None, win32con.OPEN_EXISTING,
                win32file.FILE_FLAG_OVERLAPPED | win32con.SECURITY_SQOS_PRESENT | _SECURITY_IDENTIFICATION,
                None,
            )
        except pywintypes.error as exc:
            if exc.winerror == winerror.ERROR_PIPE_BUSY:
                return "busy"
            raise
        with closing(pipe):
            _check_peer(pipe, identity, server=True)
            win32pipe.SetNamedPipeHandleState(pipe, win32pipe.PIPE_READMODE_MESSAGE, None, None)
            _write(pipe, request, deadline)
            return _REPLY.get(_read(pipe, _MAX_REPLY, deadline), "desktop_offline")
    except OSError:
        return "desktop_offline"
    except pywintypes.error:
        return "desktop_offline"
