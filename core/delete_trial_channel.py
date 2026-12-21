"""Authenticated service alerts. No PID or persistent policy from clients."""
import json
import os
import sys
import threading
from contextlib import closing, suppress
from time import monotonic

from core.browser_download_ipc import _PIPE_IO, _Stopped, _connect, _read, _write
from core.defense_pause_protocol import _create_local_pipe, _verified_service_peer
from core.process_pause import _token_identity

_PIPE = r'\\.\pipe\VirusWise.DefenseAlerts.v1'


def alert_request(command):
    import win32file
    import win32pipe
    from core.desktop_behavior import _service_id
    service_id = _service_id()
    if not service_id:
        return None
    payload = json.dumps(command, ensure_ascii=False).encode()
    with closing(win32file.CreateFile(_PIPE, _PIPE_IO, 0, None, 3, 0x40110000, None)) as pipe:
        win32pipe.SetNamedPipeHandleState(pipe, win32pipe.PIPE_READMODE_MESSAGE, None, None)
        with _verified_service_peer(pipe, require_ready=False):
            if win32pipe.GetNamedPipeServerProcessId(pipe) != service_id:
                return None
            deadline = monotonic() + 0.8
            _write(pipe, payload, deadline)
            reply = _read(pipe, 4096, deadline).decode()
            with suppress(OSError):
                _write(pipe, b'!', deadline)
            return json.loads(reply)


def _client(pipe):
    import win32api
    import win32pipe
    import win32security as sec
    import win32ts
    import psutil
    pid = win32pipe.GetNamedPipeClientProcessId(pipe)
    with closing(win32api.OpenProcess(0x101000, False, pid)) as proc:
        try:
            client = psutil.Process(pid)
            peer = pid, client.create_time()
            image = client.exe()
        except psutil.Error as exc:
            raise PermissionError('Desktop process unavailable') from exc
        with closing(sec.OpenProcessToken(proc, sec.TOKEN_QUERY)) as token:
            sid, session, _ = _token_identity(token, sec)
            if (not session or not sec.GetTokenInformation(token, sec.TokenElevation)
                    or not getattr(sys, 'frozen', False)
                    or os.path.normcase(image) != os.path.normcase(sys.executable)):
                raise PermissionError('Expected same installed admin desktop')
            with closing(win32ts.WTSQueryUserToken(session)) as active:
                logon = _token_identity(active, sec)
                if logon[:2] != (sid, session):
                    raise PermissionError('Not the current interactive account')
            return logon, peer


class AlertChannel:
    def __init__(self, guard):
        import win32event
        self.guard = guard
        self.stop = win32event.CreateEvent(None, True, False, None)
        self.thread = threading.Thread(target=self._serve, daemon=True, name='defense-alerts')
        self.thread.start()

    def close(self):
        import win32event
        self.guard.close()
        win32event.SetEvent(self.stop)
        self.thread.join(3)

    def _serve(self):
        import win32pipe
        import pywintypes
        try:
            with closing(_create_local_pipe(_PIPE, 'S-1-5-32-544')) as pipe:
                while True:
                    _connect(pipe, self.stop)
                    try:
                        deadline = monotonic() + 0.8
                        data = _read(pipe, 4096, deadline, self.stop)
                        logon, peer = _client(pipe)
                        result = self.guard.control(json.loads(data), logon[1], logon=logon, peer=peer)
                        _write(pipe, json.dumps(result, ensure_ascii=False).encode(), deadline, self.stop)
                        _read(pipe, 1, deadline, self.stop)
                    except _Stopped:
                        return
                    except (OSError, pywintypes.error, ValueError, TypeError, KeyError):
                        pass
                    finally:
                        with suppress(pywintypes.error):
                            win32pipe.DisconnectNamedPipe(pipe)
        except _Stopped:
            pass
        except Exception:
            self.guard.close()

_bridge = None


def start_alerts():
    global _bridge
    from core.defense_alert_bridge import AlertBridge
    bridge = AlertBridge()
    channel = AlertChannel(bridge)
    _bridge = bridge
    return channel


def ask_desktop(session, message, deadline, alive, *, controls=False, extended=False, logon=None):
    bridge = _bridge
    if bridge is not None and alive():
        # Use the logon pinned to the target, never a replacement user of the same WTS number.
        if controls and (not logon or logon[1] != session):
            return None
        return bridge.ask(session, message, deadline, alive, controls=controls, extended=extended, logon=logon)
