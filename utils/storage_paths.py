"""Per-user work locations. Never redirect the machine TEMP or the update rollback area."""
from pathlib import Path

from utils import updater
from utils.config import load_config

TEMP_KEY = "viruswise_temp_dir"
INSTALLER_KEY = "update_installer_dir"


def validate_folder(value, *, temporary=False, writable=False):
    """Validate the original spelling before Path can normalize it."""
    import win32api, win32file, pywintypes
    from core.clamav import _path

    try:
        try:
            path = Path(_path(value))
        except (ValueError, TypeError) as exc:
            raise ValueError("请输入完整的本地目录路径，例如 D:\\VirusWise。") from exc
        if win32file.GetDriveType(path.anchor) != 3:
            raise ValueError("请选择本机固定磁盘上的文件夹。")
        updater.safe_path(path, kind="dir")
        if temporary and win32api.GetVolumeInformation(path.anchor)[4] != "NTFS":
            raise ValueError("软件 TEMP 需要 NTFS 文件夹。")
        if writable:
            # Check ADD_SUBDIRECTORY or ADD_FILE without leaving a probe on disk.
            handle = win32file.CreateFile(str(path), 4 if temporary else 2, 7, None, 3, 0x02200000, None)
            handle.Close()
        return str(path)
    except (OSError, pywintypes.error, updater.UpdateError) as exc:
        raise ValueError("请选择存在、可写且不含链接的本地文件夹。") from exc


def temp_override():
    raw = load_config(strict=True).get(TEMP_KEY, "")
    return validate_folder(raw, temporary=True) if raw else None


def installer_folder():
    raw = load_config(strict=True).get(INSTALLER_KEY, "")
    if not raw:
        return updater.safe_path(Path.home() / "Downloads", kind="dir")
    try:
        return Path(validate_folder(raw))
    except ValueError as exc:
        raise updater.UpdateError("安装包目录不可用，请在设置中重新选择或恢复默认。") from exc
