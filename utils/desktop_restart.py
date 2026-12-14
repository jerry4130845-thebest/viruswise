"""Restart the machine-installed desktop under its own interactive standard token."""
import asyncio
from contextlib import closing
import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import sys


class _Startup(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('reserved', wintypes.LPWSTR),
                ('desktop', wintypes.LPWSTR), ('title', wintypes.LPWSTR),
                ('geometry_and_flags', wintypes.DWORD * 8), ('show', wintypes.WORD),
                ('reserved_size', wintypes.WORD), ('reserved_ptr', ctypes.c_void_p),
                ('handles', wintypes.HANDLE * 3)]


class _Process(ctypes.Structure):
    _fields_ = [('process', wintypes.HANDLE), ('thread', wintypes.HANDLE),
                ('pid', wintypes.DWORD), ('tid', wintypes.DWORD)]


def _create_standard(token, ticket):
    import win32api
    import win32con
    import win32profile

    # CreateProcessAsUser often needs privileges not held by an elevated
    # desktop. Use the verified same-session primary token, without inheriting
    # elevated handles, the environment, or PyInstaller's running instance.
    create = ctypes.WinDLL('advapi32', use_last_error=True).CreateProcessWithTokenW
    create.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPWSTR,
                       wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                       ctypes.POINTER(_Startup), ctypes.POINTER(_Process)]
    create.restype = wintypes.BOOL
    target = Path(sys.executable).absolute()
    command = subprocess.list2cmdline([str(target), '--desktop-standard'])
    env = win32profile.CreateEnvironmentBlock(token, False)
    env['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
    env['VIRUSWISE_STANDARD_HANDOFF'] = ticket
    block = ctypes.create_unicode_buffer(''.join(f'{k}={env[k]}\0' for k in sorted(env, key=str.upper)))
    startup = _Startup(cb=ctypes.sizeof(_Startup), desktop=r'winsta0\default')
    info = _Process()
    def launch(directory):
        # CreateProcessWithTokenW may modify its command-line buffer even on failure.
        buffer = ctypes.create_unicode_buffer(command)
        return create(int(token), 0, str(target), buffer,
                      subprocess.CREATE_NO_WINDOW | win32con.CREATE_UNICODE_ENVIRONMENT,
                      block, directory, ctypes.byref(startup), ctypes.byref(info))

    if not launch(str(target.parent)):
        error = ctypes.get_last_error()
        if error != 267:  # ERROR_DIRECTORY
            raise ctypes.WinError(error)
        # Only change the starting directory. The installed desktop sets its own
        # cwd before rendering; never fall back to a user-writable temp directory.
        if not launch(win32api.GetSystemDirectory()):
            error = ctypes.get_last_error()
            raise ctypes.WinError(error, f'安装目录启动失败（267），系统目录重试失败：{ctypes.FormatError(error)}')
    win32api.CloseHandle(info.thread)
    return info.process


def _check_tokens(current, interactive, linked):
    import win32security as security

    get = security.GetTokenInformation

    def identity(token):
        sid = security.ConvertSidToStringSid(get(token, security.TokenUser)[0])
        return sid, get(token, security.TokenSessionId)

    expected = identity(current)
    if not expected[1] or identity(interactive) != expected or identity(linked) != expected:
        raise PermissionError('管理员和当前桌面不是同一账户或会话')
    for token in (interactive, linked):
        sid = security.ConvertSidToStringSid(get(token, security.TokenIntegrityLevel)[0])
        if not 8192 <= int(sid.rsplit('-', 1)[-1]) < 12288 or get(token, security.TokenElevation):
            raise PermissionError('未找到普通权限的交互令牌')
    return expected[0]


async def restart_standard(lease):
    import win32api
    import win32con
    import win32event
    import win32process
    import win32security as security
    from utils.user_storage import deployment_mode

    if deployment_mode() != 'machine' or not getattr(sys, 'frozen', False):
        raise PermissionError('仅全机安装版支持普通权限重启')
    shell_window = ctypes.windll.user32.GetShellWindow
    shell_window.restype = wintypes.HWND
    shell = shell_window()
    if not shell:
        raise PermissionError('没有找到当前 Windows 桌面')
    shell_pid = win32process.GetWindowThreadProcessId(shell)[1]
    with (closing(security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)) as current,
          closing(win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, shell_pid)) as process,
          closing(security.OpenProcessToken(process, win32con.TOKEN_QUERY)) as interactive,
          closing(security.GetTokenInformation(current, security.TokenLinkedToken)) as linked):
        sid = _check_tokens(current, interactive, linked)
        with lease.standard_transfer(sid) as (ticket, transfer):
            child = _create_standard(linked, ticket)
            try:
                deadline = asyncio.get_running_loop().time() + 30
                while asyncio.get_running_loop().time() < deadline:
                    if win32event.WaitForSingleObject(child, 0) != win32event.WAIT_TIMEOUT:
                        raise RuntimeError(f'普通权限窗口提前退出，退出码 {win32process.GetExitCodeProcess(child)}')
                    if transfer.child_ready(0):
                        transfer.commit()
                        return
                    await asyncio.sleep(0.1)
                raise TimeoutError('等待普通权限窗口完成渲染超时（30 秒）')
            finally:
                win32api.CloseHandle(child)
