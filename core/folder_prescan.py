"""Opt-in, best-effort scanning of file notifications from one watched folder.

There is no initial walk, remediation, or GUI dependency. A notification is
not a scan guarantee: backlog overflow, unsafe paths and unstable files may
be skipped. This worker is not an on-access security boundary.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import math
import os
from pathlib import Path
import queue
import re
import stat
import threading
import time


_EVENTS = ("created", "renamed-into", "modified")
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])", re.I)
_INVALID = re.compile(r'[<>:"|?*\x00-\x1f]')
_MAX_DEPTH = 128
_MAX_PATH = 32767


class _UnsafePath(Exception):
    pass


def _safe_components(parts: tuple[str, ...]) -> bool:
    return bool(parts) and len(parts) <= _MAX_DEPTH and all(
        part and not part.endswith((".", " ")) and not _INVALID.search(part)
        and not _DEVICE.fullmatch(part.partition(".")[0].rstrip(" "))
        for part in parts
    )


def _relative_parts(path: str | os.PathLike[str]) -> tuple[str, ...] | None:
    try:
        text = os.fspath(path)
    except TypeError:
        return None
    if not isinstance(text, str) or len(text) > _MAX_PATH:
        return None
    # Examine raw components before any Path/join normalization (UNC, drives,
    # empty components, dot segments, ADS, reserved names and Win32 aliases).
    parts = tuple(text.replace("\\", "/").split("/"))
    return parts if _safe_components(parts) else None


def _root_path(root: str | os.PathLike[str]) -> Path:
    text = os.fspath(root)
    if not isinstance(text, str) or len(text) > _MAX_PATH:
        raise _UnsafePath
    if os.name == "nt":
        text = text.replace("\\", "/")
        if not re.match(r"^[A-Za-z]:/", text) or not _local_drive(text[:3]):
            raise _UnsafePath
        tail = text[3:]
    else:
        if not text.startswith("/") or "\\" in text:
            raise _UnsafePath
        tail = text[1:]
    if not _safe_components(tuple(tail.rstrip("/").split("/"))):
        raise _UnsafePath  # Includes a whole-volume root.
    return Path(text)


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _local_drive_type = _kernel.GetDriveTypeW
    _local_drive_type.argtypes = (wintypes.LPCWSTR,)
    _local_drive_type.restype = wintypes.UINT
    _create_file = _kernel.CreateFileW
    _create_file.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                             wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    _create_file.restype = wintypes.HANDLE
    _file_info = _kernel.GetFileInformationByHandleEx
    _file_info.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)
    _file_info.restype = wintypes.BOOL
    _close_handle = _kernel.CloseHandle
    _close_handle.argtypes = (wintypes.HANDLE,)
    _close_handle.restype = wintypes.BOOL
    _invalid_handle = ctypes.c_void_p(-1).value

    def _local_drive(anchor: str) -> bool:
        # Removable, fixed or RAM disk; no network drives (including mapped).
        return _local_drive_type(anchor.replace("/", "\\")) in (2, 3, 6)

    @contextmanager
    def _guard(path: Path, *, stable: bool) -> Iterator[None]:
        # Check each component itself without opening through a reparse point.
        # Keep Windows handles open to disallow deletion/renames while the
        # read-only scanner reopens the stable file by name.
        handle = _create_file(
            str(path), 1 | 0x80, 1 if stable else 3,  # READ_DATA/LIST_DIRECTORY | READ_ATTRIBUTES
            None, 3, 0x02200000, None,  # OPEN_EXISTING; BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        )
        if handle == _invalid_handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            info = (wintypes.DWORD * 2)()  # FILE_ATTRIBUTE_TAG_INFO
            if not _file_info(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            if info[0] & _REPARSE:
                raise _UnsafePath
            yield
        finally:
            _close_handle(handle)
else:
    @contextmanager
    def _guard(path: Path, *, stable: bool) -> Iterator[None]:
        # Portable callers get lstat checks before and after the callback;
        # a path-taking callback cannot pin a POSIX pathname against renames.
        yield


def _checked_stat(path: Path, *, directory: bool) -> os.stat_result:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE:
        raise _UnsafePath
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise _UnsafePath
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise _UnsafePath
    return info


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (*_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class PrescanResult:
    relative_path: str
    value: object = None
    error: str | None = None


@dataclass(frozen=True)
class _Pending:
    parts: tuple[str, ...]
    due: float
    checks: int = 0
    stamp: tuple[int, ...] | None = None


class FolderPrescan:
    """Start one worker for an existing absolute folder with no linked components.

    The scanner must be synchronous, bounded and read-only (no Tk, no
    quarantine, no resubmitting). It receives an absolute path and should
    return a small result. Consume results using results.get_nowait() on the
    GUI thread; a full result queue drops new results, never blocking scanning.
    """

    def __init__(
        self,
        root: str | os.PathLike[str],
        scanner: Callable[[str], object],
        *,
        max_pending: int = 128,
        debounce: float = 0.35,
        stable_interval: float = 0.25,
        max_stability_checks: int = 8,
    ) -> None:
        if (not callable(scanner) or type(max_pending) is not int or max_pending < 1
                or type(max_stability_checks) is not int or max_stability_checks < 2
                or not math.isfinite(debounce) or not 0 <= debounce <= threading.TIMEOUT_MAX
                or not math.isfinite(stable_interval) or not 0 < stable_interval <= threading.TIMEOUT_MAX):
            raise ValueError("Invalid pre-scan worker options")
        try:
            self._root = _root_path(root)
            self._root_paths = tuple(reversed(self._root.parents)) + (self._root,)
            with self._validated_path(()) as (_, identity, _):
                self._root_identity = identity
        except (OSError, TypeError, ValueError, _UnsafePath) as exc:
            raise ValueError("Pre-scan requires an existing absolute local folder without links") from exc
        self.results: queue.Queue[PrescanResult] = queue.Queue(maxsize=max_pending)
        self._scanner = scanner
        self._max_pending = max_pending
        self._debounce = debounce
        self._interval = stable_interval
        self._max_checks = max_stability_checks
        self._pending: dict[str, _Pending] = {}
        self._condition = threading.Condition()
        self._stopping = False
        self._dropped_results = 0
        self._thread = threading.Thread(target=self._run, name="VirusWise folder pre-scan", daemon=True)
        self._thread.start()

    @property
    def is_alive(self) -> bool:
        """True until the worker (including any in-flight scanner) exits."""
        return self._thread.is_alive()

    @property
    def dropped_results(self) -> int:
        """Number of results dropped because the GUI queue was full."""
        with self._condition:
            return self._dropped_results

    def submit(self, relative_path: str | os.PathLike[str], event: str = "modified") -> bool:
        """Queue a relative filename without filesystem I/O.

        False means invalid event/path syntax, a full backlog for a new path,
        or shutdown. True only means queued; file validation runs later.
        For renames, pass only the destination within the watched folder.
        """
        if event not in _EVENTS or (parts := _relative_parts(relative_path)) is None:
            return False
        key = os.path.normcase(os.path.join(*parts))
        with self._condition:
            if self._stopping or (key not in self._pending and len(self._pending) >= self._max_pending):
                return False
            self._pending[key] = _Pending(parts, time.monotonic() + self._debounce)
            self._condition.notify()
            return True

    def stop(self, *, wait: bool = False) -> None:
        """Discard pending work and silence in-flight results; cannot cancel scanner.

        Keep wait=False on the GUI thread, and don't start a replacement
        until is_alive is False if the scanner must not overlap.
        """
        with self._condition:
            self._stopping = True
            self._pending.clear()
            self._condition.notify_all()
        if wait and threading.current_thread() is not self._thread:
            self._thread.join()

    @contextmanager
    def _validated_path(
        self, parts: tuple[str, ...], *, stable: bool = False,
    ) -> Iterator[tuple[Path, tuple[int, int], os.stat_result]]:
        with ExitStack() as guards:
            for path in self._root_paths:
                guards.enter_context(_guard(path, stable=stable))
                info = _checked_stat(path, directory=True)
            identity = _identity(info)
            for index, part in enumerate(parts, 1):
                path = path / part
                guards.enter_context(_guard(path, stable=stable))
                info = _checked_stat(path, directory=index < len(parts))
                if info.st_dev != identity[0]:
                    raise _UnsafePath
            yield path, identity, info

    def _sample(self, item: _Pending) -> tuple[int, ...] | None:
        try:
            with self._validated_path(item.parts) as (_, identity, info):
                if identity == self._root_identity:
                    return _stamp(info)
        except (OSError, ValueError, _UnsafePath):
            pass
        return None

    def _run(self) -> None:
        while True:
            with self._condition:
                if self._stopping:
                    return
                if not self._pending:
                    self._condition.wait()
                    continue
                key, item = min(self._pending.items(), key=lambda pair: pair[1].due)
                delay = item.due - time.monotonic()
                if delay > 0:
                    self._condition.wait(delay)
                    continue
            stamp = self._sample(item)
            if stamp is not None and stamp == item.stamp and self._scan(key, item, stamp):
                continue
            with self._condition:
                if self._pending.get(key) is not item:
                    continue  # A fresher submission takes precedence.
                if item.checks + 1 >= self._max_checks:
                    del self._pending[key]
                else:
                    self._pending[key] = _Pending(
                        item.parts, time.monotonic() + self._interval, item.checks + 1, stamp,
                    )

    def _scan(self, key: str, item: _Pending, stamp: tuple[int, ...]) -> bool:
        relative = os.path.join(*item.parts)
        try:
            # Revalidate under no-follow guards just before passing the path to
            # the scanner. Skip results if the file no longer matches afterward.
            with self._validated_path(item.parts, stable=True) as (path, identity, info):
                if identity != self._root_identity or _stamp(info) != stamp:
                    return False
                with self._condition:
                    if self._stopping or self._pending.get(key) is not item:
                        return True
                    del self._pending[key]
                try:
                    result = PrescanResult(relative, self._scanner(str(path)))
                except Exception as exc:
                    result = PrescanResult(relative, error=type(exc).__name__)
                current_stamp = self._sample(item)
        except (OSError, ValueError, _UnsafePath):
            return False
        with self._condition:
            if not self._stopping and key not in self._pending and current_stamp == stamp:
                try:
                    self.results.put_nowait(result)
                except queue.Full:
                    self._dropped_results += 1
        return True
