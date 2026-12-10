"""Process-bound display channel between the ordinary launcher and elevated UI."""
import asyncio
import json
import os
import queue
import re
import secrets
import subprocess
import threading
import time
from contextlib import closing, suppress

from . import browser_download_ipc as ipc

_LIMIT = 4096
_ID = re.compile(r'[0-9a-f]{48}')
_PREFIX = r'\\.\pipe\VirusWise.InboxDisplay.v1.'
_STATES = {'connecting', 'receiving', 'unbound', 'unavailable', 'scanner_unavailable'}
_ROWS = {'queued', 'scanning', 'confirm', 'threat', 'not_flagged', 'unavailable'}
_BIND_ACTIONS = ('inspect', 'setup', 'remove')
_BIND_BROWSERS = ('ego', 'chrome', 'edge')
_BIND_CODES = frozenset(('registered', 'not_registered', 'unbound', 'manifest_missing',
    'helper_missing', 'configured', 'already_configured', 'package_missing', 'package_untrusted',
    'unstable_location', 'conflict', 'unsupported', 'invalid_extension', 'unavailable',
    'removed', 'ordinary_required', 'repairable', 'repaired'))
_EXTENSION_ID = 'jhngpmceggokjfkcjogeehimdphehpio'


def _valid_binding(action, browser):
    return isinstance(action, str) and isinstance(browser, str) and action in _BIND_ACTIONS and browser in _BIND_BROWSERS


def _binding_result(action, browser):
    if not _valid_binding(action, browser):
        return 'unsupported'
    try:
        ipc._windows()
        ipc._process_identity(ipc.win32api.GetCurrentProcess())
    except Exception:
        return 'ordinary_required'
    try:
        from .browser_extension_setup import manage_registration
        status = manage_registration(action, browser, _EXTENSION_ID)
        return status if isinstance(status, str) and status in _BIND_CODES else 'unavailable'
    except Exception:
        return 'unavailable'



def _json(data):
    return json.dumps(data, ensure_ascii=True, separators=(',', ':')).encode('ascii')


def _decode(data):
    return json.loads(data.decode('utf-8'))


def _principal(process):
    sec, con = ipc.win32security, ipc.win32con
    with closing(sec.OpenProcessToken(process, con.TOKEN_QUERY)) as token:
        user = sec.GetTokenInformation(token, sec.TokenUser)[0]
        return (sec.ConvertSidToStringSid(user), sec.GetTokenInformation(token, sec.TokenSessionId),
                bool(sec.GetTokenInformation(token, sec.TokenElevation)))


def _peer(pipe, process, pid, *, server):
    api = ipc.win32pipe
    read_pid = api.GetNamedPipeServerProcessId if server else api.GetNamedPipeClientProcessId
    if read_pid(pipe) != pid:
        raise OSError('Unexpected inbox UI peer')
    mine = _principal(ipc.win32api.GetCurrentProcess())
    other = _principal(process)
    if mine[:2] != other[:2] or mine[2] != server or other[2] == server or not mine[1]:
        raise OSError('Inbox UI peers require the same interactive user')


class _WorkerConnection:
    """In-process endpoint; cancellation never depends on draining a pipe."""
    def __init__(self, stop):
        self.stop = stop
        self.commands = queue.Queue(16)
        self.events = queue.Queue(64)
        self.next_command = None

    def send_bytes(self, data):
        if len(data) > _LIMIT:
            raise ValueError('Inbox display frame too large')
        while not self.stop.is_set():
            try:
                self.events.put(data, timeout=.1)
                return
            except queue.Full:
                pass
        raise EOFError

    def poll(self, timeout=0):
        if self.next_command is not None:
            return True
        try:
            self.next_command = self.commands.get(timeout=timeout)
            return True
        except queue.Empty:
            return False

    def recv_bytes(self, maxlength=None):
        if not self.poll():
            raise EOFError
        value, self.next_command = self.next_command, None
        if maxlength is not None and len(value) > maxlength:
            raise OSError('Inbox command too large')
        return value

    def close(self):
        self.stop.set()


def _event(data):
    if not isinstance(data, dict):
        return None
    if data == {'kind': 'web_test', 'domain': 'example.com'}:
        return data
    if (data.keys() == {'kind', 'domain'} and data.get('kind') == 'web_threat'
            and isinstance(data['domain'], str) and 0 < len(data['domain']) <= 253
            and re.fullmatch(r'[a-zA-Z0-9.-]+', data['domain'])):
        return data
    if data.keys() == {'kind', 'state'} and data.get('kind') == 'state':
        state = data['state']
        if isinstance(state, str):
            state = {'listening': 'receiving', 'not_registered': 'unbound',
                     'elevated': 'unavailable', 'unsupported': 'unavailable'}.get(state, state)
            if state in _STATES:
                return {'kind': 'state', 'state': state}
    if (data.keys() == {'kind', 'id', 'name', 'status'} and data.get('kind') == 'row'
            and type(data['id']) is int and 0 < data['id'] < 2**53
            and isinstance(data['status'], str) and data['status'] in _ROWS
            and isinstance(data['name'], str) and len(data['name']) <= 255
            and not any(c in data['name'] for c in '\\/:')
            and all(c.isprintable() for c in data['name'])):
        return data
    return None


def _serve_display(pipe, child, child_pid, token, stop_handle, stop, worker, browser_loopback=False):
    scan_thread = relay = None
    try:
        ipc._connect(pipe, stop_handle)
        _peer(pipe, child, child_pid, server=False)
        limit = time.monotonic() + 3
        if ipc._read(pipe, _LIMIT, limit, stop_handle) != _json({'hello': token}):
            return
        ipc._write(pipe, _json({'hello': token}), limit, stop_handle)
        from .download_inbox_session import run_worker
        if browser_loopback:
            from .browser_relay import BrowserRelay
            relay = BrowserRelay(worker, stop)
        scan_thread = threading.Thread(target=run_worker, args=(worker, stop), kwargs={'loopback': relay},
                                       name='VirusWise scan receiver', daemon=True)
        scan_thread.start()
        while not stop.is_set():
            limit = time.monotonic() + 4
            request = _decode(ipc._read(pipe, _LIMIT, limit, stop_handle))
            if browser_loopback and request in ({'kind': 'pair'}, {'kind': 'revoke'}):
                status = relay.manage(request['kind'])
                ipc._write(pipe, _json({'binding': status}), time.monotonic() + 3, stop_handle)
                continue
            if not browser_loopback and isinstance(request, dict) and request.get('kind') == 'binding':
                if (request.keys() != {'kind', 'action', 'browser'} or
                        not _valid_binding(request['action'], request['browser'])):
                    return
                status = _binding_result(request['action'], request['browser'])
                ipc._write(pipe, _json({'binding': status}), time.monotonic() + 3, stop_handle)
                continue
            if request != {'kind': 'poll'}:
                if (not isinstance(request, dict) or request.keys() != {'kind', 'id'}
                        or request['kind'] != 'confirm' or type(request['id']) is not int
                        or not 0 < request['id'] < 2**53):
                    return
                worker.commands.put_nowait(_json(request))
            try:
                reply = worker.events.get_nowait()
            except queue.Empty:
                reply = b'null'
            ipc._write(pipe, reply, limit, stop_handle)
    except Exception:
        pass
    finally:
        stop.set()
        if relay is not None:
            relay.close()
        if scan_thread is not None and scan_thread.ident is not None:
            scan_thread.join(timeout=2.0)


def launch(executable, args, directory, *, browser_loopback=False):
    """Run before UAC. The launcher owns both the receiver and the GUI handle."""
    ipc._windows()
    from win32com.shell import shell, shellcon

    identity = ipc._process_identity(ipc.win32api.GetCurrentProcess())
    token = secrets.token_hex(24)
    attrs = ipc.pywintypes.SECURITY_ATTRIBUTES()
    attrs.bInheritHandle = False
    attrs.SECURITY_DESCRIPTOR = ipc.win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f'D:P(A;;0x{ipc._PIPE_IO:x};;;{identity[0]})(A;;RC;;;OW)', 1)
    p, f = ipc.win32pipe, ipc.win32file
    with closing(p.CreateNamedPipe(_PREFIX + token,
            p.PIPE_ACCESS_DUPLEX | f.FILE_FLAG_OVERLAPPED | ipc._FIRST_INSTANCE,
            p.PIPE_TYPE_MESSAGE | p.PIPE_READMODE_MESSAGE | p.PIPE_REJECT_REMOTE_CLIENTS,
            1, _LIMIT, _LIMIT, 1000, attrs)) as pipe:
        with closing(ipc.win32event.CreateEvent(None, True, False, None)) as stop_handle:
            info = shell.ShellExecuteEx(fMask=shellcon.SEE_MASK_NOCLOSEPROCESS, lpVerb='runas',
                lpFile=executable, lpParameters=subprocess.list2cmdline([*args, '--inbox-ui', str(os.getpid()), token]),
                lpDirectory=directory, nShow=1)
            with closing(info['hProcess']) as child:
                child_pid = _pid(child)
                stop = threading.Event()
                worker = _WorkerConnection(stop)
                thread = threading.Thread(target=_serve_display,
                    args=(pipe, child, child_pid, token, stop_handle, stop, worker, browser_loopback),
                    daemon=True)
                thread.start()
                try:
                    ipc.win32event.WaitForSingleObject(child, ipc.win32event.INFINITE)
                    from win32process import GetExitCodeProcess
                    return GetExitCodeProcess(child)
                finally:
                    stop.set()
                    ipc.win32event.SetEvent(stop_handle)
                    thread.join()


def _pid(handle):
    import ctypes
    from ctypes import wintypes
    api = ctypes.WinDLL('kernel32', use_last_error=True).GetProcessId
    api.argtypes, api.restype = (wintypes.HANDLE,), wintypes.DWORD
    pid = api(int(handle))
    if not pid:
        raise ctypes.WinError(ctypes.get_last_error())
    return pid


class LocalSession:
    """Same display-only API for a GUI that stays at ordinary privilege."""
    def __init__(self, *, browser_loopback=False):
        from .download_inbox_session import run_worker
        self._stop = threading.Event()
        self._worker = _WorkerConnection(self._stop)
        self._relay = None
        self.browser_loopback = browser_loopback
        if browser_loopback:
            from .browser_relay import BrowserRelay
            self._relay = BrowserRelay(self._worker, self._stop)
        self._thread = threading.Thread(target=run_worker, args=(self._worker, self._stop),
                                        kwargs={'loopback': self._relay}, name='VirusWise ordinary download receiver', daemon=True)
        self._thread.start()

    def read_events(self):
        events = []
        for _ in range(32):
            try:
                data = self._worker.events.get_nowait()
            except queue.Empty:
                break
            event = _event(_decode(data))
            if event is not None:
                events.append(event)
        return events

    def confirm(self, item_id):
        if type(item_id) is not int or not 0 < item_id < 2**53 or self._stop.is_set() or not self._thread.is_alive():
            return False
        try:
            self._worker.commands.put_nowait(_json({'kind': 'confirm', 'id': item_id}))
            return True
        except queue.Full:
            return False

    async def manage_binding(self, action, browser):
        if self._stop.is_set() or not self._thread.is_alive():
            return 'unavailable'
        if self.browser_loopback:
            return await asyncio.to_thread(self._relay.manage, action)
        return await asyncio.to_thread(_binding_result, action, browser)

    def close(self):
        self._stop.set()
        if self._relay is not None:
            self._relay.close()
        self._thread.join(timeout=2)


class Session:
    """Nonblocking display API. The worker cannot request file operations."""
    def __init__(self, pid, token, *, browser_loopback=False):
        if not 0 < pid < 2**32 or not _ID.fullmatch(token):
            raise ValueError('Invalid inbox session')
        self._stop = threading.Event()
        self._events, self._commands = queue.Queue(64), queue.Queue(16)
        self._bindings = queue.Queue(1)
        self.browser_loopback = browser_loopback
        self._thread = threading.Thread(target=self._run, args=(pid, token), daemon=True)
        self._thread.start()

    def read_events(self):
        events = []
        for _ in range(32):
            try:
                events.append(self._events.get_nowait())
            except queue.Empty:
                break
        return events

    def confirm(self, item_id):
        if type(item_id) is not int or not 0 < item_id < 2**53 or self._stop.is_set() or not self._thread.is_alive():
            return False
        try:
            self._commands.put_nowait({'kind': 'confirm', 'id': item_id})
            return True
        except queue.Full:
            return False

    async def manage_binding(self, action, browser):
        if (action not in ('pair', 'revoke') if self.browser_loopback else not _valid_binding(action, browser)):
            return 'unsupported'
        if self._stop.is_set() or not self._thread.is_alive():
            return 'unavailable'
        response = queue.Queue(1)
        try:
            command = {'kind': action} if self.browser_loopback else {'kind': 'binding', 'action': action, 'browser': browser}
            self._bindings.put_nowait((command, response))
        except queue.Full:
            return 'unavailable'

        def wait():
            try:
                return response.get(timeout=12)
            except queue.Empty:
                return 'unavailable'

        return await asyncio.to_thread(wait)

    def close(self):
        self._stop.set()

    def _run(self, pid, token):
        try:
            ipc._windows()
            f = ipc.win32file
            with closing(ipc.win32api.OpenProcess(ipc._PROCESS_QUERY_LIMITED_INFORMATION, False, pid)) as process:
                with closing(f.CreateFile(_PREFIX + token, ipc._PIPE_IO, 0, None, ipc.win32con.OPEN_EXISTING,
                        f.FILE_FLAG_OVERLAPPED | ipc.win32con.SECURITY_SQOS_PRESENT | ipc._SECURITY_IDENTIFICATION,
                        None)) as pipe:
                    _peer(pipe, process, pid, server=True)
                    ipc.win32pipe.SetNamedPipeHandleState(pipe, ipc.win32pipe.PIPE_READMODE_MESSAGE, None, None)
                    deadline = time.monotonic() + 3
                    ipc._write(pipe, _json({'hello': token}), deadline)
                    if ipc._read(pipe, _LIMIT, deadline) != _json({'hello': token}):
                        return
                    while not self._stop.is_set():
                        try:
                            binding, response = self._bindings.get_nowait()
                        except queue.Empty:
                            pass
                        else:
                            status = 'unavailable'
                            try:
                                deadline = time.monotonic() + 10
                                ipc._write(pipe, _json(binding), deadline)
                                reply = _decode(ipc._read(pipe, _LIMIT, deadline))
                                if isinstance(reply, dict) and reply.keys() == {'binding'}:
                                    code = reply['binding']
                                    if isinstance(code, str) and (code in _BIND_CODES or (self.browser_loopback and re.fullmatch(r'[0-9]{8}|revoked', code))):
                                        status = code
                            finally:
                                response.put_nowait(status)
                            continue
                        try:
                            request = self._commands.get_nowait()
                        except queue.Empty:
                            request = {'kind': 'poll'}
                        deadline = time.monotonic() + 3
                        ipc._write(pipe, _json(request), deadline)
                        event = _event(_decode(ipc._read(pipe, _LIMIT, deadline)))
                        if event is not None:
                            self._events.put_nowait(event)
                        self._stop.wait(.05)
        except Exception:
            pass
        finally:
            self._stop.set()
            if self._events.full():
                with suppress(queue.Empty):
                    self._events.get_nowait()
            with suppress(queue.Full):
                self._events.put_nowait({'kind': 'state', 'state': 'unavailable'})
