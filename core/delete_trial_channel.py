"""Authenticated service alerts. No PID or persistent policy from clients."""
import json
import logging
import os
import sys
import threading
from contextlib import closing, suppress
from time import monotonic

from core.browser_download_ipc import _PIPE_IO, _Stopped, _connect, _read, _write
from core.defense_pause_protocol import _create_local_pipe, _verified_service_peer
from core.process_pause import _token_identity

_PIPE = r'\\.\pipe\VirusWise.DefenseAlerts.v1'


_last_warning = {}
_warning_lock = threading.Lock()


def _diagnose(stage, exc=None, *, service=False):
    # Polls run several times per second. Do not log payloads, tokens, paths,
    # raw exception messages or identifiers, even for malformed requests.
    with _warning_lock:
        now = monotonic()
        if now < _last_warning.get(stage, 0):
            return
        _last_warning[stage] = now + 60
    detail = ''
    if exc is not None:
        code = getattr(exc, 'winerror', None)
        detail = f' ({type(exc).__name__}' + (f', Win32={code}' if type(code) is int else '') + ')'
    message = f'VirusWise: NiceGUI 防御提醒 · {stage}{detail}'
    if service:
        with suppress(Exception):
            import servicemanager
            servicemanager.LogInfoMsg(message)
            return
    logging.getLogger(__name__).warning(message)


def _open_alert_pipe():
    import win32file
    import win32pipe
    import pywintypes
    # Acknowledging the previous reply does not mean DisconnectNamedPipe
    # has finished yet. Only retry opening; never resend a decision.
    try:
        return win32file.CreateFile(_PIPE, _PIPE_IO, 0, None, 3, 0x40110000, None)
    except pywintypes.error as exc:
        if exc.winerror != 231:  # ERROR_PIPE_BUSY
            raise
        win32pipe.WaitNamedPipe(_PIPE, 100)
        return win32file.CreateFile(_PIPE, _PIPE_IO, 0, None, 3, 0x40110000, None)


def alert_request(command):
    import win32pipe
    import pywintypes
    from core.desktop_behavior import _service_id
    stage = '桌面核验服务部署'
    try:
        service_id = _service_id()
        if not service_id:
            _diagnose('未找到同部署的可用服务')
            return None
        payload = json.dumps(command, ensure_ascii=False).encode()
        stage = '桌面连接管道'
        with closing(_open_alert_pipe()) as pipe:
            stage = '桌面设置消息模式'
            win32pipe.SetNamedPipeHandleState(pipe, win32pipe.PIPE_READMODE_MESSAGE, None, None)
            stage = '桌面核验服务进程及令牌'
            with _verified_service_peer(pipe, require_ready=False, query_only=True):
                if win32pipe.GetNamedPipeServerProcessId(pipe) != service_id:
                    raise PermissionError('Service changed')
                deadline = monotonic() + 0.8
                stage = '桌面发送请求'
                _write(pipe, payload, deadline)
                stage = '桌面读取应答'
                reply = _read(pipe, 4096, deadline)
                stage = '桌面确认应答'
                try:
                    _write(pipe, b'!', deadline)
                except (OSError, pywintypes.error) as exc:
                    _diagnose(stage, exc)
                stage = '桌面解析应答'
                return json.loads(reply)
    except Exception as exc:
        _diagnose(stage, exc)
        raise


def _client(pipe):
    import win32api
    import win32con
    import win32event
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
        with closing(sec.OpenProcessToken(proc, win32con.TOKEN_QUERY)) as token:
            sid, session, _ = _token_identity(token, sec)
            if (not session or not sec.GetTokenInformation(token, sec.TokenElevation)
                    or not getattr(sys, 'frozen', False)
                    or os.path.normcase(image) != os.path.normcase(sys.executable)):
                raise PermissionError('Expected same installed admin desktop')
            with closing(win32ts.WTSQueryUserToken(session)) as active:
                logon = _token_identity(active, sec)
                if logon[:2] != (sid, session):
                    raise PermissionError('Not the current interactive account')
            if (win32pipe.GetNamedPipeClientProcessId(pipe) != pid
                    or win32pipe.GetNamedPipeClientSessionId(pipe) != session
                    or win32event.WaitForSingleObject(proc, 0) != win32event.WAIT_TIMEOUT):
                raise PermissionError('Desktop instance changed')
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
        stage = '服务创建管道'
        try:
            with closing(_create_local_pipe(_PIPE, 'S-1-5-32-544')) as pipe:
                while True:
                    stage = '服务等待连接'
                    try:
                        _connect(pipe, self.stop)
                    except pywintypes.error as exc:
                        # Client connected then closed before ConnectNamedPipe.
                        if exc.winerror not in (109, 232):
                            raise
                        with suppress(pywintypes.error):
                            win32pipe.DisconnectNamedPipe(pipe)
                        _diagnose(stage, exc, service=True)
                        continue
                    try:
                        stage = '服务读取请求'
                        deadline = monotonic() + 0.8
                        data = _read(pipe, 4096, deadline, self.stop)
                        stage = '服务核验桌面进程及登录身份'
                        logon, peer = _client(pipe)
                        stage = '服务校验请求'
                        result = self.guard.control(json.loads(data), logon[1], logon=logon, peer=peer)
                        stage = '服务发送应答'
                        _write(pipe, json.dumps(result, ensure_ascii=False).encode(), deadline, self.stop)
                        stage = '服务等候应答确认'
                        _read(pipe, 1, deadline, self.stop)
                    except _Stopped:
                        return
                    except Exception as exc:
                        # An unavailable API or failed handshake affects only this connection.
                        _diagnose(stage, exc, service=True)
                    finally:
                        with suppress(pywintypes.error):
                            win32pipe.DisconnectNamedPipe(pipe)
        except _Stopped:
            pass
        except Exception as exc:
            self.guard.close()
            _diagnose(stage + '，已关闭提醒通道', exc, service=True)

_bridge = None


def start_alerts():
    global _bridge
    from core.defense_alert_bridge import AlertBridge
    bridge = AlertBridge()
    channel = AlertChannel(bridge)
    _bridge = bridge
    return channel


def ask_desktop(session, message, deadline, alive, *, controls=False, extended=False, logon=None, details=None):
    bridge = _bridge
    if bridge is not None and alive():
        # Use the logon pinned to the target, never a replacement user of the same WTS number.
        if controls and (not logon or logon[1] != session):
            return None
        stages = []
        reply = bridge.ask(session, message, deadline, alive, controls=controls, extended=extended,
                           logon=logon, diagnostics=stages, details=details)
        if reply is None and alive():
            stage = stages[-1] if stages else '无有效应答'
            _diagnose(stage + '，回退系统提醒', service=True)
        return reply
    if bridge is None and alive():
        _diagnose('服务提醒通道未启动，回退系统提醒', service=True)
