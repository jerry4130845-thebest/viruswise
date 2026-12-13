"""Authenticated local WebView for the formal Windows desktop."""
import asyncio
import ctypes
from ctypes import wintypes
import os
import traceback
from contextlib import ExitStack
from pathlib import Path
import secrets
import socket
from subprocess import list2cmdline
import sys

_HOST = '127.0.0.1'
_ERROR_CANCELLED = 1223
_SEE_MASK_NOASYNC = 0x00000100
_HANDOFF_TIMEOUT_MS = 15_000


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


def _request_elevation(handoff):
    from main import DESKTOP_ELEVATED, ENTRY_SCRIPT, PROJECT_ROOT

    executable = Path(sys.executable).resolve()
    if getattr(sys, 'frozen', False):
        directory = str(executable.parent)
        args = [DESKTOP_ELEVATED, handoff]
    else:
        # Ignore Python environment overrides and user-site packages on relaunch.
        directory = PROJECT_ROOT
        args = ['-E', '-s', '-B', ENTRY_SCRIPT, DESKTOP_ELEVATED, handoff]
    info = _ShellExecuteInfo(cbSize=ctypes.sizeof(_ShellExecuteInfo), fMask=_SEE_MASK_NOASYNC,
                             lpVerb='runas', lpFile=str(executable), lpDirectory=directory, nShow=1)
    info.lpParameters = list2cmdline(args)
    execute = ctypes.WinDLL('shell32', use_last_error=True).ShellExecuteExW
    execute.argtypes = [ctypes.POINTER(_ShellExecuteInfo)]
    execute.restype = wintypes.BOOL
    if not execute(ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())


def _fail(message):
    ctypes.windll.user32.MessageBoxW(None, message, 'VirusWise', 0x10)
    return 5


def _has_webview2():
    # pywebview's Windows backend otherwise falls back to legacy MSHTML.
    # This imports the renderer without creating a window or starting a browser.
    from webview.guilib import initialize

    return initialize('edgechromium').renderer == 'edgechromium'


def launch_desktop(*, elevated, relaunched=False, standard=False, handoff=None):
    from core.desktop_single_instance import DesktopBusy, DesktopLease, InvalidHandoff

    try:
        ticket = os.environ.pop('VIRUSWISE_STANDARD_HANDOFF', None) if standard else None
        if ticket is not None:
            if elevated or handoff is not None:
                raise InvalidHandoff
            lease = DesktopLease.accept_standard(ticket)
        elif handoff is None:
            lease = DesktopLease.reserve()
        else:
            if not elevated:
                raise InvalidHandoff
            lease = DesktopLease.accept(handoff)
    except DesktopBusy:
        # No cross-user or cross-integrity window targeting. In particular,
        # never trust a window title/PID or launch a browser to restore it.
        ctypes.windll.user32.MessageBoxW(
            None, '此 Windows 会话中的 VirusWise 已启动或正在启动。请切换到现有窗口；'
            '如果已收进系统托盘，请从 VirusWise 托盘图标打开。', 'VirusWise', 0x40)
        return 0
    except InvalidHandoff:
        if standard:
            return 6
        return _fail('管理员启动交接无效或已结束。请从原入口重新打开 VirusWise。')
    except OSError as exc:
        return _fail(f'无法确认此 Windows 会话是否已有 VirusWise 桌面，已停止启动。\n\n{exc}')

    with lease:
        try:
            result = _launch_reserved(lease, elevated=elevated, relaunched=relaunched, standard=standard)
        except OSError as exc:
            return _fail(f'无法完成 VirusWise 桌面启动交接。\n\n{exc}')
    return result


def _trusted_machine():
    from core.defense_control import _validate_service_deployment

    try:
        _validate_service_deployment()
    except Exception:
        return False
    return True


def _launch_reserved(lease, *, elevated, relaunched, standard=False):
    from utils.user_storage import deployment_mode

    mode = deployment_mode()
    installed = mode in ('machine', 'user')
    machine = mode == 'machine' and not standard and _trusted_machine()
    if elevated and (standard or mode in ('user', 'portable', 'unknown') or (mode == 'machine' and not machine)):
        return _fail('请从普通权限的 Windows 桌面打开此入口。')
    reason = None
    if not elevated:
        if standard or mode in ('user', 'portable', 'unknown') or (mode == 'machine' and not machine):
            reason = '当前以普通权限运行。需要管理员权限的功能在此窗口不可用。'
        elif relaunched:
            reason = '管理员启动未获得管理员权限。'
        else:
            ticket = lease.arm()
            try:
                _request_elevation(ticket)
            except OSError as exc:
                error = getattr(exc, 'winerror', None)
                reason = ('你没有授予管理员权限。' if error == _ERROR_CANCELLED else
                          '无法请求管理员权限。' if not error else f'无法请求管理员权限（Windows 错误 {error}）。')
            else:
                if lease.child_ready(_HANDOFF_TIMEOUT_MS):
                    return 0
                reason = '管理员启动未在限时内完成交接。'

            # Win the original one-shot signal before starting a restricted
            # desktop. A delayed child then cannot claim this reservation.
            if not lease.cancel_handoff():
                if lease.child_ready(1_000):
                    return 0
                return _fail('管理员启动交接未能确认。请等待现有启动结束后再试。')

    # Do not import project paths (which initialize runtime dirs) before UAC.
    # Never redirect a protected installation to a second data directory.
    try:
        with ExitStack() as stack:
            if getattr(sys, 'frozen', False):
                from updater import application_gate

                stack.enter_context(application_gate())
            try:
                if not _has_webview2():
                    return _fail('未检测到 Microsoft Edge WebView2 Runtime。请安装 Microsoft 官方的 WebView2 Runtime 后重试。')
            except Exception:
                traceback.print_exc()
                return _fail('无法初始化 Microsoft Edge WebView2。请确认已安装 WebView2 Runtime 和 .NET Framework，并使用完整的 VirusWise 包。')
            from utils.paths import BASE_DIR

            # Never make the user's writable data directory the elevated process cwd.
            os.chdir(Path(sys.executable).parent if installed else BASE_DIR)
            return _run_desktop(restricted_reason=reason, lease=lease, can_restart=machine and elevated)
    except Exception as exc:
        traceback.print_exc()
        prefix = f'{reason}\n\n' if reason else ''
        return _fail(f'{prefix}VirusWise 无法启动。请检查安装目录权限和运行时组件。\n\n{exc}')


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
        from starlette.requests import HTTPConnection
        from starlette.responses import PlainTextResponse, RedirectResponse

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


def _run_desktop(*, restricted_reason, lease, can_restart=False):
    from nicegui import app, ui

    from multiprocessing import Event
    from core.download_inbox_launch import DISABLED_REASON, open_session
    from ui.nicegui_app import Desktop

    with socket.socket() as probe:
        probe.bind((_HOST, 0))
        port = probe.getsockname()[1]
    authority = f'{_HOST}:{port}'
    launch_path = '/launch/' + secrets.token_urlsafe(32)
    app.add_middleware(_DesktopAccess, authority=authority, launch_path=launch_path,
                       cookie='vw_' + secrets.token_hex(12), session_token=secrets.token_urlsafe(32))
    restarting = False
    exiting = Event()

    def exit_desktop():
        exiting.set()
        app.shutdown()

    async def request_standard_restart():
        nonlocal restarting
        if restarting or exiting.is_set():
            return
        restarting = True
        try:
            from utils.desktop_restart import restart_standard
            ui.notify('正在等待普通权限窗口就绪…')
            await restart_standard(lease)
        except Exception as exc:
            restarting = False
            code = getattr(exc, 'winerror', None)
            detail = f'Windows {code}：{exc}' if code else f'{type(exc).__name__}：{exc}'
            ui.notify(f'未能切换普通权限，当前窗口已保留。{detail}', type='negative',
                      timeout=0, close_button='关闭')
            return
        exit_desktop()

    # Only the ordinary desktop may process browser input. The session also
    # verifies its actual Windows token before binding the receiver.
    session = open_session() if restricted_reason is not None else None
    unavailable = (DISABLED_REASON if restricted_reason is not None else
                   '浏览器接收仅在普通权限下运行。请使用「以普通权限重启」后配对。')
    desktop = Desktop(restricted_reason=restricted_reason, inbox_session=session,
                      inbox_unavailable_reason=None if session is not None else unavailable,
                      on_install_exit=exit_desktop,
                      on_standard_restart=request_standard_restart if can_restart else None)
    ui.page('/')(desktop.render)

    async def verify_standard_window():
        try:
            async with asyncio.timeout(35):
                while not lease.child_aborted():
                    client = desktop._client
                    if client is not None and client.has_socket_connection:
                        ready = await client.run_javascript(
                            'document.visibilityState === "visible" && !!document.querySelector(".vw-hero")',
                            timeout=3)
                        if ready is True and client.has_socket_connection:
                            lease.rendered()
                            while not lease.child_aborted():
                                if lease.child_committed():
                                    return
                                await asyncio.sleep(0.05)
                            break
                    await asyncio.sleep(0.1)
        except Exception:
            traceback.print_exc()
        exit_desktop()

    if lease.standard_pending:
        app.timer(0.1, verify_standard_window, once=True)
    app.native.window_args.update(url='about:blank', min_size=(840, 620))
    from ui.nicegui_tray import TrayStartup

    app.native.start_args.update(gui='edgechromium', private_mode=True, debug=False,
                                 func=lease.native_callback(TrayStartup(exiting)))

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
           title='VirusWise', language='zh-CN', dark=False,
           show=False, reload=False, show_welcome_message=False,
           access_log=False, proxy_headers=False, timeout_graceful_shutdown=3)

    return 0


if __name__ == '__main__':
    import multiprocessing

    sys.dont_write_bytecode = True
    multiprocessing.freeze_support()
    # Keep a single desktop dispatch path even when run from source directly.
    from main import main

    raise SystemExit(main())
