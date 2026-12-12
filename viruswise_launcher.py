"""Windows desktop launcher and frozen desktop worker console setup."""
import ctypes
import os
from pathlib import Path
import subprocess
import sys


def _launch():
    directory = Path(sys.executable).parent
    target = str(directory / 'VirusWise.exe')
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT='1')
    args = ['--desktop-standard'] if sys.argv[1:] == ['--desktop-standard'] else []
    try:
        subprocess.Popen([target, *args], executable=target, cwd=directory, env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    except OSError as exc:
        ctypes.windll.user32.MessageBoxW(
            None, f'无法启动 VirusWise。请检查安装是否完整。\n\n{exc}', 'VirusWise', 0x10)
        return 5
    return 0


def _configure_desktop_spawn():
    # NiceGUI's Windows multiprocessing spawn uses CreateProcess with flags=0.
    # CREATE_NO_WINDOW is not inherited; do not let a console-subsystem
    # worker allocate a console window. A headless console can still have a
    # code page, so check for a window handle instead of GetConsoleCP.
    # Only alter the spawn module's reference, not other process launch sites.
    console_window = ctypes.windll.kernel32.GetConsoleWindow
    console_window.restype = ctypes.c_void_p
    if console_window():
        return
    from multiprocessing import popen_spawn_win32

    winapi = popen_spawn_win32._winapi
    no_window = subprocess.CREATE_NO_WINDOW

    class _DesktopSpawnAPI:
        def __getattr__(self, name):
            return getattr(winapi, name)

        def CreateProcess(self, app, cmd, proc, thread, inherit, flags, env, cwd, startup):
            return winapi.CreateProcess(app, cmd, proc, thread, inherit,
                                        flags | no_window, env, cwd, startup)

    popen_spawn_win32._winapi = _DesktopSpawnAPI()


if __name__ == '__main__' and sys.platform == 'win32' and getattr(sys, 'frozen', False):
    name = Path(sys.executable).name.lower()
    if name == 'viruswiselauncher.exe':
        raise SystemExit(_launch())
    # In VirusWise.exe this file is a PyInstaller runtime hook. Do not affect
    # explicit CLI/SCM modes or the multiprocessing worker's own bootstrap.
    if name == 'viruswise.exe' and (len(sys.argv) == 1 or sys.argv[1] in ('--desktop-elevated', '--desktop-standard')):
        _configure_desktop_spawn()
