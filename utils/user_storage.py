"""Resolve personal storage for installer-managed Windows deployments."""
import os
from pathlib import Path
import sys

INSTALL_MARKER = 'viruswise-installed.marker'


def deployment_mode():
    # Marker is a deployment hint, not permission to elevate or act as a service.
    if os.name != 'nt' or not getattr(sys, 'frozen', False):
        return 'legacy'
    marker = Path(sys.executable).parent / INSTALL_MARKER
    try:
        with marker.open('rb') as stream:
            return {
                b'VirusWise Setup': 'user',
                b'VirusWise Machine Setup': 'machine',
                b'VirusWise Portable': 'portable',
            }.get(stream.read(65), 'unknown')
    except FileNotFoundError:
        return 'legacy'
    except OSError:
        return 'unknown'


def is_installer_managed():
    return deployment_mode() in ('user', 'machine')


def user_base_dir():
    if is_installer_managed():
        from win32com.shell import shell, shellcon

        # Resolve against the current token, not an environment override.
        local = shell.SHGetFolderPath(0, shellcon.CSIDL_LOCAL_APPDATA, None, 0)
        if not local or not os.path.isabs(local):
            raise OSError('无法定位当前 Windows 用户的本地应用数据目录。')
        return os.path.join(local, 'VirusWise')
    return os.path.dirname(sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(__file__))
