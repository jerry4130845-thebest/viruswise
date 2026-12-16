"""Ephemeral admin-only trial channel. No PID or persistent policy from clients."""
import json
import os
import sys
import threading
from contextlib import closing, suppress
from time import monotonic

from core.browser_download_ipc import _PIPE_IO, _Stopped, _connect, _read, _write
from core.defense_pause_protocol import _create_local_pipe, _verified_service_peer
from core.process_pause import _token_identity

_PIPE = r'\\.\pipe\VirusWise.DeleteTrial.v1'


def request(command):
    import win32file
    import win32pipe
    from core.desktop_behavior import _service_id
    if not _service_id():
        return '服务未就绪或部署不匹配'
    payload = json.dumps(command, ensure_ascii=False).encode()
    with closing(win32file.CreateFile(_PIPE, _PIPE_IO, 0, None, 3, 0x40110000, None)) as pipe:
        win32pipe.SetNamedPipeHandleState(pipe, win32pipe.PIPE_READMODE_MESSAGE, None, None)
        with _verified_service_peer(pipe, require_ready=False):
            deadline = monotonic() + 8
            _write(pipe, payload, deadline)
            reply = _read(pipe, 1024, deadline).decode()
            with suppress(OSError):
                _write(pipe, b'!', deadline)
            return reply


def _client(pipe):
    import win32api
    import win32pipe
    import win32security as sec
    import psutil
    pid = win32pipe.GetNamedPipeClientProcessId(pipe)
    with closing(win32api.OpenProcess(0x101000, False, pid)) as proc:
        with closing(sec.OpenProcessToken(proc, sec.TOKEN_QUERY)) as token:
            sid, session, _ = _token_identity(token, sec)
            if (not session or not sec.GetTokenInformation(token, sec.TokenElevation)
                    or not getattr(sys, 'frozen', False)
                    or os.path.normcase(psutil.Process(pid).exe()) != os.path.normcase(sys.executable)):
                raise PermissionError('Expected same installed admin desktop')
            return sid, session


class TrialChannel:
    def __init__(self, guard):
        import win32event
        self.guard = guard
        self.stop = win32event.CreateEvent(None, True, False, None)
        self.thread = threading.Thread(target=self._serve, daemon=True, name='delete-trial-control')
        self.thread.start()

    def close(self):
        import win32event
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
                        deadline = monotonic() + 8
                        data = _read(pipe, 4096, deadline, self.stop)
                        sid, session = _client(pipe)
                        result = self.guard.control(json.loads(data), sid, session)
                        _write(pipe, result.encode(), deadline, self.stop)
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
            self.guard.disable('试验通道不可用')
