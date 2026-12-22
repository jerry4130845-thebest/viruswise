"""Message adapter and cancellable local pipe for defensive pause control.

Nothing starts a listener at import time. The service must own the lifetime.
"""
from contextlib import closing, contextmanager, suppress
import json
import re
from time import monotonic

from core.process_pause import _is_standard_target, _token_identity, _token_information_query

_REQUEST = re.compile(rb'VW1 (?:inspect|resume ([0-9a-f]{32}))')
MAX_REQUEST = len(b'VW1 resume ') + 32
_UNAVAILABLE = b'VW1 unavailable'
_HISTORY = b'VW1 history'
_HISTORY_PREFIX = b'VW1 history '
_MAX_HISTORY = 4096


class PipeIdentityLost(RuntimeError):
    """A server worker must terminate if it cannot restore its own identity."""


def _authorized_writer(token, security, session, query_token):
    """Only an elevated Windows administrator linked to the ordinary target logon."""
    get = security.GetTokenInformation
    sid_as_text = security.ConvertSidToStringSid
    if (get(token, security.TokenElevationType) != 2  # TokenElevationTypeFull
            or not get(token, security.TokenElevation)
            or sid_as_text(get(token, security.TokenIntegrityLevel)[0]) != 'S-1-16-12288'
            or not any(sid_as_text(group) == 'S-1-5-32-544' and attrs & 4 and not attrs & 16
                       for group, attrs in get(token, security.TokenGroups))):
        return None
    sid, actual_session, _ = _token_identity(token, security)
    if actual_session != session or sid in {'S-1-5-18', 'S-1-5-19', 'S-1-5-20'}:
        return None
    with closing(get(token, security.TokenLinkedToken)) as linked:
        if (get(linked, security.TokenElevationType) != 3  # TokenElevationTypeLimited
                or not _is_standard_target(linked, security, query_token=query_token)):
            return None
        linked_sid, linked_session, auth = _token_identity(linked, security)
        if (linked_sid != sid or linked_session != session or type(auth) is not int
                or auth in {0, 0x3e4, 0x3e5, 0x3e7}):
            return None
        return linked_sid, linked_session, auth


def _writer_logon(pipe):
    import win32api
    import win32con
    import win32pipe
    import win32security as security

    session = win32pipe.GetNamedPipeClientSessionId(pipe)
    if type(session) is not int or not 0 < session < 0xffffffff:
        return None
    # Resolve ctypes imports and the DLL before entering identification level.
    query_token = _token_information_query()
    security.ImpersonateNamedPipeClient(pipe)
    try:
        with closing(security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True)) as token:
            return _authorized_writer(token, security, session, query_token)
    finally:
        try:
            security.RevertToSelf()
        except Exception as exc:
            raise PipeIdentityLost('Cannot restore the service worker identity') from exc


def _history_logon(logon, user_sid):
    if logon[0] != user_sid:
        return False
    import win32security as security
    import win32ts as wts

    session = logon[1]
    if wts.WTSQuerySessionInformation(wts.WTS_CURRENT_SERVER_HANDLE, session, wts.WTSConnectState) != wts.WTSActive:
        return False
    with closing(wts.WTSQueryUserToken(session)) as token:
        sid, token_session, _ = _token_identity(token, security)
        if (sid, token_session) != logon[:2]:
            return False
        if security.GetTokenInformation(token, security.TokenElevationType) == 2:
            with closing(security.GetTokenInformation(token, security.TokenLinkedToken)) as linked:
                return (_is_standard_target(linked, security)
                        and _token_identity(linked, security) == logon)
        return _is_standard_target(token, security) and _token_identity(token, security) == logon


def _valid_history(data):
    if type(data) is not dict or set(data) != {'file_state', 'process_state', 'events', 'dropped'}:
        return False
    if any(type(data[k]) is not str or not re.fullmatch('[a-z_]{1,32}', data[k])
           for k in ('file_state', 'process_state')):
        return False
    bounded = lambda val: type(val) is int and 0 <= val <= 2**63-1
    return (bounded(data['dropped']) and type(data['events']) is list and len(data['events']) <= 32
            and all(type(row) is dict and set(row) == {'kind', 'time', 'count'}
                    and row['kind'] in ('modified', 'deleted', 'monitor_error') and bounded(row['time'])
                    and bounded(row['count']) for row in data['events']))


def dispatch_pipe_request(pipe, request, guard, *, history=None, user_sid=None):
    """Use the writer's OS token, not data specified by the client."""
    if type(request) is not bytes or len(request) > MAX_REQUEST:
        return _UNAVAILABLE
    match = _REQUEST.fullmatch(request)
    if match is None and request != _HISTORY:
        return _UNAVAILABLE
    try:
        logon = _writer_logon(pipe)
    except PipeIdentityLost:
        raise
    except Exception:
        return _UNAVAILABLE
    if logon is None:
        return _UNAVAILABLE
    try:
        if request == _HISTORY:
            if history is None or not _history_logon(logon, user_sid):
                return _UNAVAILABLE
            data = history()
            if not _valid_history(data):
                return _UNAVAILABLE
            return _HISTORY_PREFIX + json.dumps(data, separators=(',', ':')).encode('ascii')
        if guard is None:
            return _UNAVAILABLE
        event = match[1]
        if event is not None:
            if guard.resume_pause(verified_logon=logon, event_id=event.decode('ascii')) is True:
                return b'VW1 resumed'
        else:
            current = guard.active_pause(verified_logon=logon)
            if type(current) is str and re.fullmatch(r'[0-9a-f]{32}', current):
                return b'VW1 pending ' + current.encode('ascii')
    except (OSError, RuntimeError, ValueError, TypeError):
        pass
    return _UNAVAILABLE


def _create_local_pipe(name, user_sid):
    """Keep one exclusive endpoint alive across client connections."""
    import pywintypes
    import win32con
    import win32pipe
    import win32security
    from core.browser_download_ipc import _PIPE_IO, _FIRST_INSTANCE

    sid = win32security.ConvertStringSidToSid(user_sid)
    if win32security.ConvertSidToStringSid(sid) != user_sid:
        raise ValueError('Expected a canonical account SID')
    security = pywintypes.SECURITY_ATTRIBUTES()
    security.bInheritHandle = False
    security.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f'D:P(A;;GA;;;SY)(A;;RC;;;OW)(A;;0x{_PIPE_IO:x};;;{user_sid})', 1
    )
    return win32pipe.CreateNamedPipe(
        name, win32pipe.PIPE_ACCESS_DUPLEX | _FIRST_INSTANCE | win32con.FILE_FLAG_OVERLAPPED,
        win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | 8,  # PIPE_REJECT_REMOTE_CLIENTS
        1, 128, 128, 0, security,
    )


def serve_pipe(pipe, stop, guard, *, history=None, user_sid=None):
    """Serve one connection at a time on a handle from _create_local_pipe.

    stop is a service-owned Win32 event. The caller closes the pipe after this
    function exits. A failed token reversion is fatal, never retried here.
    """
    import pywintypes
    import win32pipe
    from core.browser_download_ipc import _Stopped, _connect, _read, _write

    while True:
        try:
            _connect(pipe, stop)
        except _Stopped:
            return
        try:
            deadline = monotonic() + 0.75
            request = _read(pipe, MAX_REQUEST, deadline, stop)
            response = dispatch_pipe_request(pipe, request, guard, history=history, user_sid=user_sid)
            _write(pipe, response, deadline, stop)
            # Let the reader receive the response before DisconnectNamedPipe
            # discards unread bytes. Never block in FlushFileBuffers.
            _read(pipe, 1, deadline, stop)
        except _Stopped:
            return
        except (OSError, pywintypes.error):
            pass
        finally:
            with suppress(pywintypes.error):
                win32pipe.DisconnectNamedPipe(pipe)



@contextmanager
def _verified_service_peer(pipe, *, require_ready=True, query_only=False):
    """Pin the running SCM service bound to this connected pipe handle."""
    import win32api
    import win32con
    import win32event
    import win32pipe
    import win32security as security
    from core.defense_control import _Service
    from core.service_readiness import read_ready_snapshot

    with _Service() as service:
        state = service.query()
        pid = state['process_id']
        if (state['service_state'] != 'running' or type(pid) is not int or pid <= 4
                or win32pipe.GetNamedPipeServerProcessId(pipe) != pid
                or win32pipe.GetNamedPipeServerSessionId(pipe) != 0):
            raise PermissionError('Pipe is not bound to the running service')
        # Alert queries need no synchronization rights on the SYSTEM process.
        # Keep the process object pinned and verify its token, status and SCM
        # binding even where the DACL does not grant SYNCHRONIZE to admins.
        import pywintypes
        try:
            handle = win32api.OpenProcess(0x101000, False, pid)
            can_wait = True
        except pywintypes.error as exc:
            if not query_only or exc.winerror != 5:  # ERROR_ACCESS_DENIED
                raise
            handle = win32api.OpenProcess(0x1000, False, pid)
            can_wait = False
        with closing(handle) as process:
            with closing(security.OpenProcessToken(process, win32con.TOKEN_QUERY)) as token:
                if _token_identity(token, security)[:2] != ('S-1-5-18', 0):
                    raise PermissionError('Pipe server must be LocalSystem in session zero')
            if require_ready and read_ready_snapshot(pid) is None:
                raise PermissionError('Service has no fresh authenticated readiness record')
            latest = service.query()
            if not can_wait:
                import win32process
                running = win32process.GetExitCodeProcess(process) == win32con.STILL_ACTIVE
            else:
                running = win32event.WaitForSingleObject(process, 0) == win32event.WAIT_TIMEOUT
            if (latest['service_state'] != 'running' or latest['process_id'] != pid
                    or not running or win32pipe.GetNamedPipeServerSessionId(pipe) != 0
                    or win32pipe.GetNamedPipeServerProcessId(pipe) != pid):
                raise PermissionError('Service instance changed during verification')
            yield


def request_verified_service(pipe, request):
    """Use a connected overlapped local handle opened with identification SQOS.

    No command is written if the SCM/pipe/token checks fail. The caller owns
    opening and closing the handle.
    """
    from core.browser_download_ipc import _read, _write

    if type(request) is not bytes or len(request) > MAX_REQUEST or _REQUEST.fullmatch(request) is None:
        return _UNAVAILABLE
    try:
        with _verified_service_peer(pipe):
            deadline = monotonic() + .75
            _write(pipe, request, deadline)
            reply = _read(pipe, 48, deadline)
            with suppress(OSError):
                _write(pipe, b'!', deadline)
            if request == b'VW1 inspect' and re.fullmatch(rb'VW1 pending [0-9a-f]{32}', reply):
                return reply
            if request != b'VW1 inspect' and reply == b'VW1 resumed':
                return reply
    except Exception:
        pass
    return _UNAVAILABLE



SERVICE_PIPE_NAME = r'\\.\pipe\VirusWise.DefensePause.v1'


def desktop_pause_request(event_id=None):
    """Inspect or release one matching lease from the elevated desktop."""
    if event_id is None:
        request = b'VW1 inspect'
    elif type(event_id) is str and re.fullmatch(r'[0-9a-f]{32}', event_id):
        request = b'VW1 resume ' + event_id.encode('ascii')
    else:
        return _UNAVAILABLE
    try:
        import win32con
        import win32file
        import win32pipe
        from core.browser_download_ipc import _PIPE_IO

        flags = win32con.FILE_FLAG_OVERLAPPED | 0x00110000  # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
        with closing(win32file.CreateFile(SERVICE_PIPE_NAME, _PIPE_IO, 0, None,
                                         win32con.OPEN_EXISTING, flags, None)) as pipe:
            win32pipe.SetNamedPipeHandleState(pipe, win32pipe.PIPE_READMODE_MESSAGE, None, None)
            return request_verified_service(pipe, request)
    except Exception:
        return _UNAVAILABLE



def desktop_defense_history():
    """Read-only query authenticated against the live SCM instance, no pause required."""
    from core.browser_download_ipc import _PIPE_IO, _read, _write
    try:
        import win32con
        import win32file
        import win32pipe

        flags = win32con.FILE_FLAG_OVERLAPPED | 0x00110000
        with closing(win32file.CreateFile(SERVICE_PIPE_NAME, _PIPE_IO, 0, None,
                                         win32con.OPEN_EXISTING, flags, None)) as pipe:
            win32pipe.SetNamedPipeHandleState(pipe, win32pipe.PIPE_READMODE_MESSAGE, None, None)
            with _verified_service_peer(pipe, require_ready=False):
                deadline = monotonic() + .75
                _write(pipe, _HISTORY, deadline)
                reply = _read(pipe, _MAX_HISTORY, deadline)
                with suppress(OSError):
                    _write(pipe, b'!', deadline)
            if reply.startswith(_HISTORY_PREFIX):
                data = json.loads(reply[len(_HISTORY_PREFIX):])
                if _valid_history(data):
                    return data
    except Exception:
        pass
    return None


class ServicePauseEndpoint:
    """Own a single service-local pipe worker; never outlive the owning guard."""

    def __init__(self, user_sid, guard, *, name=SERVICE_PIPE_NAME, history=None):
        from threading import Event, Thread
        import win32event

        self._stop = win32event.CreateEvent(None, True, False, None)
        self._closed = False
        self.failed = Event()
        self.identity_lost = Event()
        self._thread = Thread(target=self._run, args=(user_sid, guard, name, history),
                              name='VirusWise pause control', daemon=True)
        try:
            self._thread.start()
        except BaseException:
            self._stop.Close()
            raise

    def _run(self, user_sid, guard, name, history):
        try:
            with closing(_create_local_pipe(name, user_sid)) as pipe:
                serve_pipe(pipe, self._stop, guard, history=history, user_sid=user_sid)
        except PipeIdentityLost:
            self.identity_lost.set()
            self.failed.set()
        except Exception:
            self.failed.set()

    def close(self):
        import win32event

        if self._closed:
            return
        win32event.SetEvent(self._stop)
        self._thread.join(2)
        if self._thread.is_alive():
            raise TimeoutError('Pause endpoint did not finish cancelling its worker')
        self._stop.Close()
        self._closed = True
