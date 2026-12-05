"""Read Windows physical disk status and sample process I/O write counters."""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess

import psutil


@dataclass(frozen=True)
class PhysicalDisk:
    device_id: str | None
    name: str | None
    media_type: str | None
    size_bytes: int | None
    health_status: str | None
    operational_status: tuple[str, ...]


@dataclass(frozen=True)
class DiskHealthResult:
    disks: tuple[PhysicalDisk, ...]
    error: str | None = None


# Nothing from the user or from queried devices is interpolated as script text.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSModuleAutoLoadingPreference = 'None'
$env:PSModulePath = "$PSHOME\Modules"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Import-Module -Name "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"
Import-Module -Name "$PSHOME\Modules\CimCmdlets\CimCmdlets.psd1"
Import-Module -Name "$PSHOME\Modules\Storage\Storage.psd1"
$disks = @(foreach ($disk in (Storage\Get-PhysicalDisk)) {
    @{
        device_id = [string]$disk.DeviceId
        name = [string]$disk.FriendlyName
        media_type = [string]$disk.MediaType
        size_bytes = $disk.Size
        health_status = [string]$disk.HealthStatus
        operational_status = @(foreach ($state in $disk.OperationalStatus) { [string]$state })
    }
})
Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $disks -Compress
"""
_QUERY_ARG = base64.b64encode(_QUERY.encode("utf-16-le")).decode("ascii")
_QUERY_TIMEOUT_SECONDS = 8


def _windows_directory() -> Path:
    # Do not trust PATH, SystemRoot/windir, or GetWindowsDirectory's per-user view.
    get_directory = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemWindowsDirectoryW
    get_directory.argtypes = (ctypes.c_wchar_p, ctypes.c_uint)
    get_directory.restype = ctypes.c_uint
    buffer = ctypes.create_unicode_buffer(32768)
    length = get_directory(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise OSError("Cannot resolve the system Windows directory")
    directory = Path(buffer.value)
    if not directory.is_absolute():
        raise OSError("The system Windows directory must be absolute")
    return directory


def _powershell(windows: Path) -> Path:
    # Sysnative is the OS alias for a 32-bit caller on 64-bit Windows.
    relative = Path("WindowsPowerShell/v1.0/powershell.exe")
    native = windows / "Sysnative" / relative
    return native if native.is_file() else windows / "System32" / relative


def _text(value: object) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def _parse_disks(output: bytes) -> tuple[PhysicalDisk, ...]:
    rows = json.loads(output.decode("utf-8-sig"))
    if not isinstance(rows, list):
        raise ValueError("Expected an array of physical disks")
    disks = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Expected a physical disk record")
        health = _text(row.get("health_status"))
        if health is not None and health.casefold() == "unknown":
            health = None
        states = row.get("operational_status")
        size = row.get("size_bytes")
        disks.append(PhysicalDisk(
            device_id=_text(row.get("device_id")),
            name=_text(row.get("name")),
            media_type=_text(row.get("media_type")),
            size_bytes=size if type(size) is int and size >= 0 else None,
            health_status=health,
            operational_status=tuple(
                text for value in (states if isinstance(states, list) else [states])
                if (text := _text(value)) is not None
            ),
        ))
    return tuple(disks)


def query_physical_disks() -> DiskHealthResult:
    """Perform one bounded, read-only query; call off the UI thread."""
    if os.name != "nt":
        return DiskHealthResult((), "仅支持在 Windows 上读取物理硬盘状态。")
    try:
        windows = _windows_directory()
        executable = _powershell(windows)
        system32 = windows / "System32"
        # Build a fresh environment, excluding user profile and module paths.
        env = {
            "SystemRoot": str(windows),
            "WINDIR": str(windows),
            "PATH": str(system32),
            "PSModulePath": str(executable.parent / "Modules"),
        }
        result = subprocess.run(
            [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive",
             "-EncodedCommand", _QUERY_ARG],
            executable=str(executable),
            cwd=system32,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            shell=False,
            timeout=_QUERY_TIMEOUT_SECONDS,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return DiskHealthResult((), "读取物理硬盘状态超时。")
    except OSError:
        return DiskHealthResult((), "无法启动系统 Windows PowerShell。")
    if result.returncode != 0:
        return DiskHealthResult((), "Windows 无法读取物理硬盘状态（存储接口不可用或权限不足）。")
    try:
        return DiskHealthResult(_parse_disks(result.stdout))
    except ValueError:
        return DiskHealthResult((), "Windows 返回了无法解析的物理硬盘状态。")


@dataclass(frozen=True)
class ProcessWrite:
    pid: int
    create_time: float
    name: str
    write_bytes: int


class ProcessWriteSampler:
    """One tool session; call sample serially from the UI's background scheduler.

    The Windows process counter measures I/O writes, not physical disk writes.
    Exited processes retain observed deltas; inaccessible or missed intervals
    cannot contribute. No worker, sleep, or timer is created here.
    """

    def __init__(self) -> None:
        self._previous: dict[tuple[int, float], int] = {}
        self._ranked: dict[tuple[int, float], ProcessWrite] = {}

    def sample(self) -> tuple[ProcessWrite, ...]:
        """Capture live counters once and return positive totals, largest first."""
        current: dict[tuple[int, float], int] = {}
        for pid in psutil.pids():
            try:
                # Fresh objects avoid process_iter's PID cache. Recheck identity
                # after the counter read so a mid-sample PID reuse is skipped.
                process = psutil.Process(pid)
                # On Windows both methods can fall back to the same OS snapshot.
                with process.oneshot():
                    key = (pid, process.create_time())
                    counter = process.io_counters().write_bytes
                if counter < 0 or not process.is_running():
                    continue
            except (psutil.Error, OSError):
                continue

            current[key] = counter
            previous = self._previous.get(key)
            if previous is None or counter <= previous:
                continue  # New, missed, or reset counter: baseline only.
            total = self._ranked.get(key)
            if total is not None:
                name = total.name
                written = total.write_bytes
            else:
                try:
                    name = process.name() or str(pid)
                    if not process.is_running():
                        name = str(pid)
                except (psutil.Error, OSError):
                    name = str(pid)
                written = 0
            self._ranked[key] = ProcessWrite(*key, name, written + counter - previous)
        self._previous = current
        return tuple(sorted(self._ranked.values(), key=lambda row: (-row.write_bytes, row.pid, row.create_time)))
