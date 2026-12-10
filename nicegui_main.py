"""Opt-in VirusWise desktop preview; the original entry point stays unchanged."""
import asyncio
import ctypes
from ctypes import wintypes
import multiprocessing
from pathlib import Path
import secrets
import socket
from subprocess import list2cmdline
import sys

from nicegui import app, ui
from starlette.requests import HTTPConnection
from starlette.responses import PlainTextResponse, RedirectResponse


_HOST = '127.0.0.1'
_UAC_RELAUNCH = '--viruswise-uac-relaunch'
_ERROR_CANCELLED = 1223
_SEE_MASK_NOASYNC = 0x00000100


class _ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ('cbSize', wintypes.DWORD), ('fMask', wintypes.ULONG), ('hwnd', wintypes.HWND),
        ('lpVerb', wintypes.LPCWSTR), ('lpFile', wintypes.LPCWSTR),
        ('lpParameters', wintypes.LPCWSTR), ('lpDirectory', wintypes.LPCWSTR),
        ('nShow', ctypes.c_int), ('hInstApp', wintypes.HINSTANCE),
        ('lpIDList', ctypes.c_void_p), ('lpClass', wintypes.LPCWSTR),
        ('hkeyClass', wintypes.HKEY), ('dwHotKey', wintypes.DWORD),
        ('hIconOrMonitor', wintypes.HANDLE), ('hProcess', wintypes.HANDLE),
    ]


def _request_elevation():
    entry = Path(__file__).resolve()
    executable = str(Path(sys.executable).resolve())
    info = _ShellExecuteInfo(cbSize=ctypes.sizeof(_ShellExecuteInfo), fMask=_SEE_MASK_NOASYNC,
                             lpVerb='runas', lpFile=executable, lpDirectory=str(entry.parent), nShow=1)
    # Relaunch only this entry point; ignore Python environment overrides and user-site packages.
    # The current preview is still development source, not a protected production installation.
    info.lpParameters = list2cmdline(['-E', '-s', str(entry), _UAC_RELAUNCH])
    execute = ctypes.WinDLL('shell32', use_last_error=True).ShellExecuteExW
    execute.argtypes = [ctypes.POINTER(_ShellExecuteInfo)]
    execute.restype = wintypes.BOOL
    ctypes.set_last_error(0)
    if not execute(ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())


def _launch_desktop():
    args = sys.argv[1:]
    elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    from core.download_inbox_launch import LocalSession, Session, launch

    if elevated:
        session = None
        if len(args) == 4 and args[:2] == [_UAC_RELAUNCH, '--inbox-ui']:
            try:
                session = Session(int(args[2]), args[3], browser_loopback=True)
            except ValueError:
                pass
        _run_desktop(restricted_reason=None, inbox_session=session)
        return 0

    if _UAC_RELAUNCH in args:
        # No prompt loop or privileged fallback if the child is not elevated.
        reason = '管理员启动未获得管理员权限。'
    else:
        try:
            entry = Path(__file__).resolve()
            try:
                return launch(str(Path(sys.executable).resolve()),
                              ['-E', '-s', str(entry), _UAC_RELAUNCH], str(entry.parent),
                              browser_loopback=True)
            except ImportError:
                # Keep the manual-scan startup available without the inbox dependencies.
                _request_elevation()
                return 0
        except Exception as exc:
            error = getattr(exc, 'winerror', None)
            if error == _ERROR_CANCELLED:
                reason = '你没有授予管理员权限。'
            else:
                reason = '无法请求管理员权限。' if not error else f'无法请求管理员权限（Windows 错误 {error}）。'
    _run_desktop(restricted_reason=reason, inbox_session=LocalSession(browser_loopback=True))
    return 0


class _DesktopAccess:
    """Require a per-launch credential for pages, assets, and Socket.IO."""

    def __init__(self, app, *, authority, launch_path, cookie, session_token):
        self.app = app
        self.authority = authority
        self.origin = 'http://' + authority
        self.launch_path = launch_path
        self.cookie = cookie
        self.session_token = session_token
        self.admitted = False

    async def __call__(self, scope, receive, send):
        kind = scope['type']
        if kind not in ('websocket', 'http'):
            await self.app(scope, receive, send)
            return
        request = HTTPConnection(scope)
        origin = request.headers.get('origin')
        local_peer = request.client is not None and request.client.host == _HOST
        if (local_peer and request.headers.get('host') == self.authority
                and origin in (None, self.origin)
                and request.headers.get('sec-fetch-site') not in ('cross-site', 'same-site')):
            if kind == 'http' and scope['method'] == 'GET' and scope['path'] == self.launch_path and not self.admitted:
                self.admitted = True
                response = RedirectResponse('/', status_code=303, headers={
                    'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
                })
                response.set_cookie(self.cookie, self.session_token, httponly=True, samesite='strict')
                await response(scope, receive, send)
                return
            credential = request.cookies.get(self.cookie, '')
            if (credential.isascii() and secrets.compare_digest(credential, self.session_token)
                    and (kind != 'websocket' or origin == self.origin)):
                await self.app(scope, receive, send)
                return
        if kind == 'websocket':
            await send({'type': 'websocket.close', 'code': 1008})
        else:
            await PlainTextResponse('Not found', status_code=404)(scope, receive, send)


def main():
    if sys.platform != 'win32':
        raise SystemExit('此桌面预览目前只支持 Windows。')
    return _launch_desktop()


def _run_desktop(*, restricted_reason, inbox_session=None):
    from ui.nicegui_app import Desktop

    with socket.socket() as probe:
        probe.bind((_HOST, 0))
        port = probe.getsockname()[1]
    authority = f'{_HOST}:{port}'
    launch_path = '/launch/' + secrets.token_urlsafe(32)
    app.add_middleware(_DesktopAccess, authority=authority, launch_path=launch_path,
                       cookie='vw_' + secrets.token_hex(12), session_token=secrets.token_urlsafe(32))
    desktop = Desktop(restricted_reason=restricted_reason, inbox_session=inbox_session)
    ui.page('/')(desktop.render)
    app.native.window_args.update(url='about:blank', min_size=(840, 620))
    from ui.nicegui_tray import install_tray

    app.native.start_args.update(gui='edgechromium', private_mode=True, debug=False, func=install_tray)

    async def navigate_when_bound():
        from nicegui.server import Server

        # The native child only checks for an open TCP port; wait for our own
        # server to finish binding before sending any launch credential.
        for _ in range(100):
            if Server.instance.started:
                app.native.main_window.load_url(f'http://{authority}{launch_path}')
                return
            await asyncio.sleep(0.1)
        print('NiceGUI 桌面服务未能启动。', file=sys.stderr)
        app.shutdown()

    app.timer(0.01, navigate_when_bound, once=True)
    ui.run(host=_HOST, port=port, native=True, window_size=(1120, 780),
           title='VirusWise · NiceGUI 桌面预览', language='zh-CN', dark=False,
           show=False, reload=False, show_welcome_message=False,
           access_log=False, proxy_headers=False, timeout_graceful_shutdown=3)


if __name__ == '__main__':
    multiprocessing.freeze_support()
    raise SystemExit(main())
