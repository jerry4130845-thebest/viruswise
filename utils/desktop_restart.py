"""Restart the machine-installed desktop under its own interactive standard token."""
import ctypes
from ctypes import wintypes
from contextlib import closing
from pathlib import Path
import subprocess
import sys


def prepare_standard_restart():
    import win32api
    import win32con
    import win32process
    import win32profile
    import win32security as security

    from utils.user_storage import deployment_mode

    if deployment_mode() != 'machine':
        raise PermissionError('The standard restart is for machine installs only')
    get = security.GetTokenInformation
    shell_window = ctypes.windll.user32.GetShellWindow
    shell_window.restype = wintypes.HWND
    target = Path(sys.executable).absolute()

    def check(current, interactive, linked):
        def identity(token):
            sid = security.ConvertSidToStringSid(get(token, security.TokenUser)[0])
            return sid, get(token, security.TokenSessionId)

        expected = identity(current)
        if not expected[1] or identity(interactive) != expected or identity(linked) != expected:
            raise PermissionError('The administrator and interactive accounts differ')
        def medium(token):
            info = get(token, security.TokenIntegrityLevel)
            sid = security.ConvertSidToStringSid(info[0])
            rid = int(sid.rsplit('-', 1)[-1])
            return 8192 <= rid < 12288 and not get(token, security.TokenElevation)

        if not all(medium(token) for token in (interactive, linked)):
            raise PermissionError('No standard interactive token')

    def use_token(launch):
        shell = shell_window()
        if not shell:
            raise PermissionError('No interactive Windows shell')
        shell_pid = win32process.GetWindowThreadProcessId(shell)[1]
        with (closing(security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)) as current,
              closing(win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, shell_pid)) as process,
              closing(security.OpenProcessToken(process, win32con.TOKEN_QUERY)) as interactive,
              closing(get(current, security.TokenLinkedToken)) as linked):
            check(current, interactive, linked)
            if launch:
                self_start = win32process.STARTUPINFO()
                self_start.lpDesktop = 'winsta0\\default'
                environment = win32profile.CreateEnvironmentBlock(linked, False)
                environment['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
                command = subprocess.list2cmdline([str(target), '--desktop-standard'])
                child, thread, _, _ = win32process.CreateProcessAsUser(
                    linked, str(target), command, None, None, False,
                    subprocess.CREATE_NO_WINDOW | win32con.CREATE_UNICODE_ENVIRONMENT,
                    environment, str(target.parent), self_start)
                thread.Close()
                child.Close()

    use_token(False)
    # Run only after the current desktop's session reservation is released.
    return lambda: use_token(True)
