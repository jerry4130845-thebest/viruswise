"""Preview and remove old files from the current Windows user's local Temp.

Run both operations off the UI thread. Discard a preview to cancel confirmation;
never call apply_cleanup until the user has confirmed that exact preview.
"""

from collections import Counter
from contextlib import ExitStack, contextmanager
import ctypes as ct
from ctypes import wintypes as w
from dataclasses import dataclass, field
import ntpath
import os
import re
import struct
import sys
import time
from types import MappingProxyType
from typing import Mapping
from uuid import UUID
from weakref import WeakSet


class CleanupError(RuntimeError):
    """An operation could not safely use the current cleanup root or snapshot."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CleanupCandidate:
    path: str
    size: int
    _parts: tuple = field(repr=False)
    _parents: tuple = field(repr=False)
    _version: tuple = field(repr=False)


@dataclass(frozen=True, eq=False)
class CleanupPreview:
    root: str
    candidates: tuple[CleanupCandidate, ...]
    total_files: int
    total_bytes: int
    skipped_count: int
    skip_reasons: Mapping[str, int]
    cancelled: bool
    _root_chain: tuple = field(repr=False)


@dataclass(frozen=True)
class CleanupResult:
    deleted_count: int
    deleted_bytes: int
    skipped_count: int
    skip_reasons: Mapping[str, int]
    cancelled: bool


_PREVIEWS = WeakSet()
_DIRECTORY = 0x10
_REPARSE = 0x400
# Read-only, system, device, offline, or files requiring recall from remote storage.
_UNSAFE_FILE_ATTRIBUTES = 0x1 | 0x4 | 0x40 | 0x1000 | 0x40000 | 0x400000
_SHARE_RW = 3
_SHARE_ALL = 7
_FILE_READ_ATTRIBUTES = 0x80
_FILE_TRAVERSE = 0x20
_FILE_LIST_DIRECTORY = 1
_FILE_READ_DATA = 1
_DELETE = 0x10000
_SYNCHRONIZE = 0x100000
_MAX_DEPTH = 64
_LOCAL_APP_DATA = "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"
_PROGRAM_DATA = "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97"
_PROFILE = "5E6C858F-0E22-4760-9AFE-EA3317B67173"
_DIR_HEADER = struct.Struct("<IIqqqqqqIII")  # FILE_FULL_DIR_INFO up to FileName
_RESERVED = frozenset(("$recycle.bin", "recycler", "recycled", "system volume information"))
_DOS_DEVICES = re.compile(r"(?i)^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])$")


class _Skip(Exception):
    pass


class _UnicodeString(ct.Structure):
    _fields_ = (("length", w.USHORT), ("capacity", w.USHORT), ("buffer", ct.c_void_p))


class _ObjectAttributes(ct.Structure):
    _fields_ = (("length", w.ULONG), ("root", w.HANDLE),
                ("name", ct.POINTER(_UnicodeString)), ("attributes", w.ULONG),
                ("security", ct.c_void_p), ("qos", ct.c_void_p))


class _IoStatus(ct.Structure):
    _fields_ = (("status_or_pointer", ct.c_void_p), ("information", ct.c_size_t))


class _Overlapped(ct.Structure):
    _fields_ = (("internal", ct.c_size_t), ("internal_high", ct.c_size_t),
                ("offset", w.DWORD), ("offset_high", w.DWORD), ("event", w.HANDLE))


class _BasicInfo(ct.Structure):
    _fields_ = (("created", ct.c_int64), ("accessed", ct.c_int64),
                ("written", ct.c_int64), ("changed", ct.c_int64), ("attrs", w.DWORD))


class _StandardInfo(ct.Structure):
    _fields_ = (("allocated", ct.c_int64), ("size", ct.c_int64), ("links", w.DWORD),
                ("pending", w.BOOLEAN), ("directory", w.BOOLEAN))


class _FileIdInfo(ct.Structure):
    _fields_ = (("volume", ct.c_uint64), ("file_id", ct.c_ubyte * 16))


def _bind(dll, name, result, *args):
    func = getattr(dll, name)
    func.restype = result
    func.argtypes = args
    return func


class _Windows:
    def __init__(self):
        k32 = ct.WinDLL("kernel32", use_last_error=True)
        ntdll = ct.WinDLL("ntdll")
        shell = ct.WinDLL("shell32")
        ole = ct.WinDLL("ole32")
        ptr = ct.c_void_p
        dword = w.DWORD
        handle = w.HANDLE
        self.create = _bind(k32, "CreateFileW", handle, w.LPCWSTR, dword, dword,
                            ptr, dword, dword, handle)
        self.close = _bind(k32, "CloseHandle", w.BOOL, handle)
        self.create_event = _bind(k32, "CreateEventW", handle, ptr, w.BOOL, w.BOOL, w.LPCWSTR)
        self.wait = _bind(k32, "WaitForSingleObject", dword, handle, dword)
        self.ioctl = _bind(k32, "DeviceIoControl", w.BOOL, handle, dword, ptr, dword, ptr, dword,
                           ct.POINTER(dword), ct.POINTER(_Overlapped))
        self.cancel_io = _bind(k32, "CancelIoEx", w.BOOL, handle, ct.POINTER(_Overlapped))
        self.io_result = _bind(k32, "GetOverlappedResult", w.BOOL, handle,
                               ct.POINTER(_Overlapped), ct.POINTER(dword), w.BOOL)
        self.drive_type = _bind(k32, "GetDriveTypeW", w.UINT, w.LPCWSTR)
        self.final_name = _bind(k32, "GetFinalPathNameByHandleW", dword, handle,
                                w.LPWSTR, dword, dword)
        self.windows_dir = _bind(k32, "GetWindowsDirectoryW", w.UINT, w.LPWSTR, w.UINT)
        self.info = _bind(k32, "GetFileInformationByHandleEx", w.BOOL, handle, ct.c_int, ptr, dword)
        self.set_info = _bind(k32, "SetFileInformationByHandle", w.BOOL, handle, ct.c_int, ptr, dword)
        self.known = _bind(shell, "SHGetKnownFolderPath", w.LONG, ptr, dword, handle, ct.POINTER(ptr))
        self.free = _bind(ole, "CoTaskMemFree", None, ptr)
        self.status_to_error = _bind(ntdll, "RtlNtStatusToDosError", w.ULONG, w.LONG)
        self.open_relative = _bind(ntdll, "NtCreateFile", w.LONG, ct.POINTER(handle), dword,
                                   ct.POINTER(_ObjectAttributes), ct.POINTER(_IoStatus),
                                   ptr, dword, dword, dword, dword, ptr, dword)

    def folder(self, guid):
        identifier = (ct.c_ubyte * 16).from_buffer_copy(UUID(guid).bytes_le)
        output = ct.c_void_p()
        try:
            if self.known(identifier, 0x4000, None, ct.byref(output)) != 0 or not output.value:
                raise OSError("Cannot resolve a Windows known folder")
            return ct.wstring_at(output.value)
        finally:
            if output.value:
                self.free(output)

    def volume_root(self, drive, *, inventory=False):
        if self.drive_type(drive + "\\") not in ((2, 3, 6) if inventory else (3, 6)):
            raise _Skip("unsafe_root")
        handle = self.create("\\\\?\\" + drive + "\\", _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES,
                             _SHARE_RW, None, 3, 0x02200000, None)  # BACKUP_SEMANTICS, OPEN_REPARSE_POINT
        if handle == ct.c_void_p(-1).value:
            raise ct.WinError(ct.get_last_error())
        return handle

    def final_path(self, handle, flags=0):
        buf = ct.create_unicode_buffer(32768)
        length = self.final_name(handle, buf, len(buf), flags)
        if not 0 < length < len(buf):
            raise OSError("Cannot confirm the opened directory path")
        return buf.value

    def child(self, parent, name, *, directory, list_dir=False, deleting=False, probe=False):
        # The object manager resolves exactly one name under the pinned directory.
        # No path string assembled for the UI is ever used to open a deletion target.
        if not _valid_name(name):
            raise _Skip("unsafe_path")
        encoded = name.encode("utf-16-le", errors="surrogatepass")
        buf = ct.create_string_buffer(encoded)
        unicode_name = _UnicodeString(len(encoded), len(buf), ct.addressof(buf))
        # OBJ_DONT_REPARSE; exact case as enumerated (also handles case-sensitive dirs).
        attrs = _ObjectAttributes(ct.sizeof(_ObjectAttributes), parent, ct.pointer(unicode_name),
                                  0x1000, None, None)
        handle = w.HANDLE()
        access = _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
        if directory:
            access |= _FILE_TRAVERSE | (_FILE_LIST_DIRECTORY if list_dir else 0)
        if deleting:
            access |= _DELETE | _FILE_READ_DATA
        if probe:
            access |= _FILE_READ_DATA
        share = _SHARE_RW if directory else 0 if deleting or probe else _SHARE_ALL
        # FILE_OPEN_REPARSE_POINT; exactly one of DIRECTORY_FILE or NON_DIRECTORY_FILE.
        # Deletion uses an async handle with FILE_OPEN_REQUIRING_OPLOCK so an
        # intervening open cannot slip between opening and requesting our oplock.
        options = 0x200000 | (1 if directory else 0x40) | (0x10000 if deleting else 0x20)
        status = self.open_relative(ct.byref(handle), access, ct.byref(attrs),
                                    ct.byref(_IoStatus()), None, 0, share, 1, options, None, 0)
        if status < 0:
            raise ct.WinError(self.status_to_error(status))
        return handle.value

    def query(self, handle, kind, record):
        data = record()
        if not self.info(handle, kind, ct.byref(data), ct.sizeof(data)):
            raise ct.WinError(ct.get_last_error())
        return data

    def identity(self, handle):
        info = self.query(handle, 18, _FileIdInfo)  # FileIdInfo
        identity = bytes(info.file_id)
        if not any(identity):
            raise _Skip("unsafe_path")
        return info.volume, identity

    def directory_id(self, handle):
        info = self.query(handle, 0, _BasicInfo)
        if info.attrs & (0x1000 | 0x40000 | 0x400000):
            raise _Skip("offline")
        if info.attrs & _REPARSE:
            raise _Skip("reparse_point")
        if not info.attrs & _DIRECTORY:
            raise _Skip("changed")
        return self.identity(handle), info.created

    def file_version(self, handle, cutoff):
        basic = self.query(handle, 0, _BasicInfo)  # FileBasicInfo
        if basic.attrs & _REPARSE:
            raise _Skip("reparse_point")
        info = self.query(handle, 1, _StandardInfo)  # FileStandardInfo
        if info.directory or info.size < 0 or basic.attrs & (_DIRECTORY | _UNSAFE_FILE_ATTRIBUTES):
            raise _Skip("unsafe_file")
        if info.pending:
            raise _Skip("busy")
        if info.links != 1:
            raise _Skip("hard_link")
        if not 0 < basic.written <= cutoff:
            raise _Skip("recent")
        return (self.identity(handle), basic.created, basic.written, basic.changed, basic.attrs,
                 max(0, info.allocated), info.size)

    def entries(self, handle):
        buf = ct.create_string_buffer(64 * 1024)
        kind = 15  # FileFullDirectoryRestartInfo
        while True:
            if not self.info(handle, kind, buf, len(buf)):
                code = ct.get_last_error()
                if code == 18:  # ERROR_NO_MORE_FILES
                    return
                raise ct.WinError(code)
            kind = 14  # FileFullDirectoryInfo; continue this handle's enumeration
            offset = 0
            while offset <= len(buf) - _DIR_HEADER.size:
                next_offset, _, _, _, _, _, _, _, attrs, length, _ = _DIR_HEADER.unpack_from(buf, offset)
                start = offset + _DIR_HEADER.size
                end = start + length
                if (length == 0 or length % 2 or end > len(buf) or
                        (next_offset and (offset + next_offset < end or next_offset % 8 or
                                          offset + next_offset > len(buf) - _DIR_HEADER.size))):
                    break
                name = buf[start:end].decode("utf-16-le", errors="surrogatepass")
                if name not in (".", ".."):
                    yield name, attrs
                if not next_offset:
                    break
                offset += next_offset
            else:
                raise OSError("Invalid directory enumeration buffer")
            if next_offset or length == 0 or length % 2 or end > len(buf):
                raise OSError("Invalid directory enumeration record")

    @contextmanager
    def exclusive_oplock(self, handle):
        # Share mode alone does not reject metadata-only opens. A Level 1
        # oplock checks that there are no other opens, including those.
        event = self.create_event(None, True, False, None)
        if not event:
            raise ct.WinError(ct.get_last_error())
        request = _Overlapped(event=event)
        transferred = w.DWORD()
        pending = False
        try:
            ok = self.ioctl(handle, 0x90000, None, 0, None, 0, ct.byref(transferred), ct.byref(request))
            if ok:
                raise _Skip("busy")  # Only a request that remains pending holds an oplock.
            code = ct.get_last_error()
            if code != 997:  # ERROR_IO_PENDING
                raise ct.WinError(code)
            pending = True
            yield event
        finally:
            if pending:
                self.cancel_io(handle, ct.byref(request))
                # The kernel must finish using OVERLAPPED before we release it.
                self.io_result(handle, ct.byref(request), ct.byref(transferred), True)
            self.close(event)

    def delete_file(self, handle):
        # FileDispositionInfoEx: DELETE | FORCE_IMAGE_SECTION_CHECK; not POSIX
        # unlink, no attribute changes, and no path-based or weaker fallback.
        flags = w.DWORD(0x5)
        if not self.set_info(handle, 21, ct.byref(flags), ct.sizeof(flags)):
            raise ct.WinError(ct.get_last_error())


def _valid_name(name):
    return (bool(name) and len(name) <= 255 and name[-1] not in " ." and
            not any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF or c in '\\/:*?"<>|' for c in name) and
            not _DOS_DEVICES.fullmatch(name.split(".", 1)[0].rstrip(" ")))


def _local_temp(api):
    # Do not trust TEMP/TMP/LOCALAPPDATA from the process environment.
    return ntpath.join(api.folder(_LOCAL_APP_DATA), "Temp")


def effective_temp():
    buf = ct.create_unicode_buffer(32768)
    get_temp = _bind(ct.WinDLL('kernel32'), 'GetTempPathW', w.DWORD, w.DWORD, w.LPWSTR)
    return buf.value.rstrip(os.sep) if 0 < get_temp(len(buf), buf) < len(buf) else ''


def _is_under(path, base):
    path, base = ntpath.normcase(path), ntpath.normcase(base)
    try:
        return ntpath.commonpath((path, base)) == base
    except ValueError:
        return False


def _app_paths():
    home = (ntpath.dirname(sys.executable) if getattr(sys, "frozen", False)
            else ntpath.dirname(ntpath.dirname(os.path.abspath(__file__))))
    return tuple(os.path.realpath(path) for path in (home, getattr(sys, "_MEIPASS", None)) if path)


def _protected(path, name, app_paths):
    lower = name.casefold()
    return (lower in _RESERVED or lower == "viruswise" or
            lower.startswith(("viruswise-", "viruswise_", ".viruswise-", "_mei")) or
            any(_is_under(path, app) for app in app_paths))


def _new_api():
    if os.name != "nt":
        raise CleanupError("unsupported_platform", "Temporary-file cleanup requires Windows.")
    try:
        return _Windows()
    except (OSError, AttributeError) as exc:
        raise CleanupError("unsupported_platform", "Required Windows file APIs are unavailable.") from exc


@contextmanager
def _open_root(api, *, rule_root=None, system_rule=False, vendor_probe=False, inventory=False):
    with ExitStack() as stack:
        try:
            root = _local_temp(api) if rule_root is None else rule_root
            drive, tail = ntpath.splitdrive(root)
            parts = tail.split("\\")[1:]
            if (not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith("\\") or
                    len(parts) < (1 if vendor_probe or inventory else 2) or (rule_root is None and parts[-1].casefold() != "temp") or
                    any(not _valid_name(p) or p.casefold() in _RESERVED for p in parts)):
                raise _Skip("unsafe_root")
            handle = api.volume_root(drive, inventory=True) if inventory else api.volume_root(drive)
            stack.callback(api.close, handle)
            # A SUBST drive or a non-volume namespace cannot serve as the root of descent.
            if not re.fullmatch(r"\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\", api.final_path(handle, 1)):
                raise _Skip("unsafe_root")
            chain = [api.directory_id(handle)]
            for index, part in enumerate(parts):
                handle = api.child(handle, part, directory=True, list_dir=index == len(parts) - 1)
                stack.callback(api.close, handle)
                chain.append(api.directory_id(handle))
            actual = api.final_path(handle)
            if not re.match(r"^\\\\\?\\[a-zA-Z]:\\", actual):
                raise _Skip("unsafe_root")
            if ntpath.normcase(actual[4:]) != ntpath.normcase(root):
                raise _Skip("unsafe_root")
            root = actual[4:]
            app_paths = _app_paths()
            system = ct.create_unicode_buffer(32768)
            if not 0 < api.windows_dir(system, len(system)) < len(system):
                raise OSError("Cannot resolve the Windows directory")
            system_paths = (os.path.realpath(system.value), os.path.realpath(api.folder(_PROGRAM_DATA)))
            # Reject a redirect outside the signed-in user's profile, even if local.
            profile = os.path.realpath(api.folder(_PROFILE))
            if vendor_probe:
                locations = (ntpath.join(system.value[:3], 'AMD'), ntpath.join(system.value[:3], 'Intel'),
                             ntpath.join(system_paths[1], 'Intel', 'DSA', 'Downloads'))
                if ntpath.normcase(root) not in {ntpath.normcase(p) for p in locations}:
                    raise _Skip('unsafe_root')
            elif inventory:
                # Inventory-only callers never receive authority to delete outside the profile.
                known = {ntpath.join(system.value, "Minidump"),
                         *(ntpath.join(system_paths[1], "Microsoft", "Windows", "WER", leaf)
                           for leaf in ("ReportArchive", "ReportQueue"))}
                temp = effective_temp()
                if ntpath.basename(temp).casefold() in ('temp', 'tmp'):
                    known.add(temp)
                from core.cleanup_catalog import redirected_caches
                known.update(target for _, _, target in redirected_caches())
                redirected = os.getenv("GRADLE_USER_HOME")
                if redirected and ntpath.isabs(redirected) and ntpath.splitdrive(redirected)[0]:
                    known.update(ntpath.join(redirected, leaf) for leaf in
                                 ("caches", "daemon", "wrapper/dists", ".tmp"))
                if ntpath.normcase(root) not in {ntpath.normcase(p) for p in known}:
                    raise _Skip("unsafe_root")
            elif system_rule:
                permitted = {ntpath.normcase(ntpath.join(system_paths[0], leaf))
                             for leaf in ("Temp", "Logs\\DISM", "Panther")}
                if rule_root is None or ntpath.normcase(root) not in permitted:
                    raise _Skip("unsafe_root")
            elif (ntpath.normcase(root) == ntpath.normcase(profile) or not _is_under(root, profile) or
                  any(_is_under(root, base) for base in system_paths)):
                raise _Skip("unsafe_root")
            if (any(_is_under(root, base) for base in app_paths) or
                    any(_protected(root, part, ()) for part in root[3:].split("\\"))):
                raise _Skip("unsafe_root")
        except _Skip as exc:
            raise CleanupError("unsafe_root", "The Windows user Temp directory is not safe to clean.") from exc
        except OSError as exc:
            code = "unsafe_root" if getattr(exc, "winerror", None) in (681, 1920, 4390, 4392) else "root_unavailable"
            raise CleanupError(code, "Cannot safely open the Windows user Temp directory.") from exc
        yield root, handle, tuple(chain), app_paths


def _cutoff(days=1):
    return (time.time_ns() // 100) + 116444736000000000 - days * 86400 * 10000000


def _cancelled(event):
    return event is not None and event.is_set()


def _reason(exc):
    if isinstance(exc, _Skip):
        return exc.args[0]
    code = getattr(exc, "winerror", None)
    if code in (32, 33, 300, 301, 303, 765, 1224):
        return "busy"
    if code in (2, 3, 267):
        return "changed"
    if code in (681, 1920, 4390, 4392):
        return "reparse_point"
    if code in (5, 65, 1314):
        return "access_denied"
    return "io_error"


def _walk(api, handle, path, app_paths, cutoff, candidates, skipped, cancel_event,
          parts=(), parents=()):
    try:
        for name, attrs in api.entries(handle):
            if _cancelled(cancel_event):
                return
            child_path = ntpath.join(path, name)
            try:
                child_parts = (*parts, name)
                if not _valid_name(name):
                    raise _Skip("unsafe_path")
                if _protected(child_path, name, app_paths):
                    raise _Skip("protected")
                if attrs & _REPARSE:
                    raise _Skip("reparse_point")
                is_dir = bool(attrs & _DIRECTORY)
                if is_dir and len(child_parts) >= _MAX_DEPTH:
                    raise _Skip("depth_limit")
                child = api.child(handle, name, directory=is_dir, list_dir=is_dir)
                try:
                    if is_dir:
                        identity = api.directory_id(child)
                        _walk(api, child, child_path, app_paths, cutoff, candidates, skipped,
                              cancel_event, child_parts, (*parents, identity))
                    else:
                        version = api.file_version(child, cutoff)
                        candidates.append(CleanupCandidate(child_path, version[-1], child_parts, parents, version))
                finally:
                    api.close(child)
            except (_Skip, OSError) as exc:
                skipped[_reason(exc)] += 1
    except OSError as exc:
        # An unreadable subtree counts as one skipped entry, not a count of unknown files.
        skipped[_reason(exc)] += 1


def preview_cleanup(*, cancel_event=None) -> CleanupPreview:
    """Read-only preview of eligible files. Skip counts may include unreadable subtrees."""
    api = _new_api()
    candidates = []
    skipped = Counter()
    with _open_root(api) as (root, handle, chain, app_paths):
        if not _cancelled(cancel_event):
            _walk(api, handle, root, app_paths, _cutoff(), candidates, skipped, cancel_event)
    preview = CleanupPreview(root, tuple(candidates), len(candidates), sum(c.size for c in candidates),
                             sum(skipped.values()), MappingProxyType(dict(skipped)),
                             _cancelled(cancel_event), chain)
    _PREVIEWS.add(preview)
    return preview


def _delete_candidate(api, handle, root, app_paths, candidate, cutoff, cancel_event):
    with ExitStack() as pins:
        path = root
        for name, expected in zip(candidate._parts[:-1], candidate._parents):
            path = ntpath.join(path, name)
            if _protected(path, name, app_paths):
                raise _Skip("protected")
            handle = api.child(handle, name, directory=True)
            pins.callback(api.close, handle)
            if api.directory_id(handle) != expected:
                raise _Skip("changed")
        name = candidate._parts[-1]
        if _protected(ntpath.join(path, name), name, app_paths):
            raise _Skip("protected")
        leaf = api.child(handle, name, directory=False, deleting=True)
        pins.callback(api.close, leaf)
        with api.exclusive_oplock(leaf) as oplock_event:
            if api.file_version(leaf, cutoff) != candidate._version:
                raise _Skip("changed")
            if _cancelled(cancel_event):
                return False
            if api.wait(oplock_event, 0) != 258:  # WAIT_TIMEOUT: oplock has not broken
                raise _Skip("busy")
            api.delete_file(leaf)
    return True


def apply_cleanup(preview: CleanupPreview, *, cancel_event=None) -> CleanupResult:
    """Delete only this completed, in-process preview's unchanged files. No rescanning."""
    if type(preview) is not CleanupPreview or preview not in _PREVIEWS or preview.cancelled:
        raise CleanupError("invalid_snapshot", "A completed cleanup preview is required.")
    deleted = deleted_bytes = done = 0
    skipped = Counter()
    cancelled = _cancelled(cancel_event)
    if not cancelled and preview.candidates:
        api = _new_api()
        with _open_root(api) as (root, handle, chain, app_paths):
            if root != preview.root or chain != preview._root_chain:
                raise CleanupError("unsafe_root", "The Windows user Temp directory changed after preview.")
            cutoff = _cutoff()
            for candidate in preview.candidates:
                if _cancelled(cancel_event):
                    break
                try:
                    if not _delete_candidate(api, handle, root, app_paths, candidate, cutoff, cancel_event):
                        break
                    deleted += 1
                    deleted_bytes += candidate.size
                except (_Skip, OSError) as exc:
                    skipped[_reason(exc)] += 1
                done += 1
    if done < preview.total_files:
        cancelled = True
        skipped["cancelled"] += preview.total_files - done
    return CleanupResult(deleted, deleted_bytes, sum(skipped.values()),
                         MappingProxyType(dict(skipped)), cancelled)
