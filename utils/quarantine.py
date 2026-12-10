# 文件作用：quarantine：属于工具模块，提供本文件相关的功能。
import ctypes
from contextlib import ExitStack, contextmanager
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import PureWindowsPath
import re
import stat
import tempfile
import uuid
import zipfile

from utils.paths import QUARANTINE_DIR

try:
    import pywintypes
    import win32api
    import win32con
    import win32file
    import win32security
except ImportError:
    win32file = None


_CHUNK_SIZE = 1024 * 1024
_PAYLOAD = "payload"
_METADATA = "metadata.json"


# 说明：下面名为 identity 的函数负责实现本模块中的一项具体功能。
def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


# 说明：下面名为 require regular 的函数负责实现本模块中的一项具体功能。
def _require_regular(info):
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x400):
        raise ValueError("Only regular, non-reparse files can be quarantined")


# 说明：下面名为 open source 的函数负责实现本模块中的一项具体功能。
def _open_source(path):
    if os.name != "nt":

        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            return os.fdopen(fd, "rb"), False
        except BaseException:
            os.close(fd)
            raise

    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                       wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    invalid = ctypes.c_void_p(-1).value


    may_delete = True
    handle = create(path, 0x80000000 | 0x10000, 1, None, 3, 0x00200000, None)
    if handle == invalid:

        may_delete = False
        handle = create(path, 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == invalid:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close(handle)
        raise
    try:
        return os.fdopen(fd, "rb"), may_delete
    except BaseException:
        os.close(fd)
        raise


# 说明：下面名为 delete open source 的函数负责实现本模块中的一项具体功能。
def _delete_open_source(source, may_delete):
    """Mark the exact locked Windows handle for deletion, never a pathname."""
    if os.name != "nt" or not may_delete:
        raise OSError("Safe handle-based deletion unavailable; source retained")
    import msvcrt
    from ctypes import wintypes

    # 说明：下面名为 FileDispositionInfo 的类负责实现本模块中的一项具体功能。
    class FileDispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", wintypes.BOOLEAN)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    dispose = kernel.SetFileInformationByHandle
    dispose.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                        wintypes.DWORD)
    dispose.restype = wintypes.BOOL
    info = FileDispositionInfo(1)

    # FILE_INFO_BY_HANDLE_CLASS: 3 is FileRenameInfo, 4 is FileDispositionInfo.
    if not dispose(msvcrt.get_osfhandle(source.fileno()), 4,
                   ctypes.byref(info), ctypes.sizeof(info)):
        raise ctypes.WinError(ctypes.get_last_error())


# 说明：下面名为 verify archive 的函数负责实现本模块中的一项具体功能。
def _verify_archive(path, metadata):
    with zipfile.ZipFile(path, "r") as archive:
        if archive.namelist() != [_PAYLOAD, _METADATA]:
            raise ValueError("Unexpected quarantine archive members")
        if archive.testzip() is not None:
            raise ValueError("Quarantine archive CRC validation failed")
        if json.loads(archive.read(_METADATA)) != metadata:
            raise ValueError("Quarantine metadata validation failed")
        digest = hashlib.sha256()
        size = 0
        with archive.open(_PAYLOAD) as payload:
            for chunk in iter(lambda: payload.read(_CHUNK_SIZE), b""):
                digest.update(chunk)
                size += len(chunk)
        if size != metadata["size"] or digest.hexdigest() != metadata["sha256"]:
            raise ValueError("Quarantine payload validation failed")


# 说明：下面名为 quarantine 的函数负责实现本模块中的一项具体功能。
def quarantine(path, expected_sha256=None, *, expected_identity=None):
    """Return status/id/source_path/archive_path/error, not a boolean.

    Expected SHA-256 binds scanned content; expected_identity also requires
    the same single-link file instance.
    Existing ZIPs are never overwritten. A failed operation never deletes the
    source; once published, its archive is retained even if removal fails.
    Non-Windows platforms deliberately return copied_not_removed. On Windows,
    isolated means delete disposition was accepted and our source handle closed;
    other already-open read handles may delay final filesystem reclamation.
    """
    result = {"status": "failed", "id": uuid.uuid4().hex,
              "source_path": None, "archive_path": None, "error": None}
    temporary = None
    published = False
    restore_guards = ExitStack()
    restore_context = None
    archive_identity = None
    try:
        if expected_sha256 is not None:
            if (not isinstance(expected_sha256, str) or len(expected_sha256) != 64
                    or any(c not in "0123456789abcdefABCDEF" for c in expected_sha256)):
                raise ValueError("expected_sha256 must be exactly 64 hexadecimal characters")
            expected_sha256 = expected_sha256.lower()
        source_path = os.path.abspath(os.fsdecode(os.fspath(path)))
        result["source_path"] = source_path
        quarantine_dir = os.path.abspath(QUARANTINE_DIR)

        real_source = os.path.normcase(os.path.realpath(source_path))
        real_quarantine = os.path.normcase(os.path.realpath(quarantine_dir))
        try:
            already_quarantined = os.path.commonpath([real_source, real_quarantine]) == real_quarantine
        except ValueError:
            already_quarantined = False
        if already_quarantined:
            raise ValueError("Source is already inside the quarantine directory")
        before = os.lstat(source_path)
        _require_regular(before)
        if expected_identity is not None and (_identity(before) != expected_identity or before.st_nlink != 1):
            raise ValueError("Source identity no longer matches the scan; source retained")
        source, may_delete = _open_source(source_path)
        with source:
            opened = os.fstat(source.fileno())
            _require_regular(opened)
            if _identity(before) != _identity(opened):
                raise OSError("Source identity changed while opening")
            os.makedirs(quarantine_dir, exist_ok=True)
            archive_path = os.path.join(quarantine_dir, result["id"] + ".zip")
            # Proof is optional; it must never widen or change scan eligibility.
            if win32file is not None and ctypes.windll.shell32.IsUserAnAdmin():
                try:
                    restore_context = _capture_restore_context(restore_guards, source_path, source, quarantine_dir)
                except Exception:
                    restore_guards.close()
            fd, temporary = tempfile.mkstemp(prefix=".quarantine-", suffix=".tmp",
                                             dir=quarantine_dir)
            try:
                output = os.fdopen(fd, "w+b")
            except BaseException:
                os.close(fd)
                raise
            digest = hashlib.sha256()
            size = 0
            with output:
                with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    with archive.open(_PAYLOAD, "w", force_zip64=True) as payload:
                        for chunk in iter(lambda: source.read(_CHUNK_SIZE), b""):
                            payload.write(chunk)
                            digest.update(chunk)
                            size += len(chunk)
                    if _identity(os.fstat(source.fileno())) != _identity(opened) or size != opened.st_size:
                        raise OSError("Source changed during archival")
                    if expected_sha256 is not None and digest.hexdigest() != expected_sha256:
                        raise ValueError("Source SHA-256 no longer matches scanned content; source retained")
                    metadata = {
                        "schema_version": 1, "id": result["id"],
                        "source_path": source_path, "original_name": os.path.basename(source_path),
                        "archived_at": datetime.now(timezone.utc).isoformat(),
                        "payload": _PAYLOAD, "size": size, "sha256": digest.hexdigest(),
                        "source_identity": dict(zip(
                            ("device", "inode", "size", "mtime_ns", "ctime_ns"), _identity(opened))),
                    }
                    archive.writestr(_METADATA, json.dumps(metadata, ensure_ascii=True))
                output.flush()
                os.fsync(output.fileno())
                if restore_context is not None:
                    try:
                        archive_identity = _stream_identity(output, links=1)
                    except Exception:
                        restore_context = None
            _verify_archive(temporary, metadata)


            os.link(temporary, archive_path)
            published = True
            result["archive_path"] = archive_path
            result["status"] = "copied_not_removed"
            _verify_archive(archive_path, metadata)
            current = os.lstat(source_path)
            _require_regular(current)
            if (_identity(current) != _identity(opened)
                    or _identity(os.fstat(source.fileno())) != _identity(opened)):
                raise OSError("Source identity changed before removal; source retained")
            _delete_open_source(source, may_delete)
        result["status"] = "isolated"
    except Exception as exc:
        result["status"] = "copied_not_removed" if published else "failed"
        result["error"] = str(exc) or type(exc).__name__
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError as exc:

                warning = "Temporary archive cleanup failed: " + str(exc)
                result["error"] = (result["error"] + "; " + warning
                                   if result["error"] else warning)
    try:
        if result["status"] == "isolated" and archive_identity is not None and restore_context is not None:
            _write_restore_proof(restore_context, result["id"], metadata, archive_identity)
    except Exception as exc:
        result["restore_warning"] = str(exc) or type(exc).__name__
    finally:
        restore_guards.close()
    return result


_RECORD_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_RESERVED = re.compile(r"CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]|CONIN\$|CONOUT\$", re.I)
_MAX_METADATA = 16 * 1024
_MAX_PROOF = 64 * 1024
_MAX_PAYLOAD = 2**30
_REPARSE_POINT = 0x400
_OPEN_REPARSE_POINT = 0x00200000
_LIST_AND_READ_ATTRIBUTES = 0x1 | 0x80
_DIRECTORY = 0x10
_PROOF_ACL = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"


def _windows_path(value):
    if not isinstance(value, str) or len(value) > 4096 or not re.match(r"^[A-Za-z]:\\", value):
        raise ValueError("Expected a local absolute drive path")
    for part in value[3:].split("\\") if len(value) > 3 else ():
        if (not part or part[-1] in ". " or re.search(r'[<>:"/|?*\x00-\x1f]', part)
                or _RESERVED.fullmatch(part.split(".", 1)[0].rstrip())):
            raise ValueError("Unsafe Windows path component")
    return PureWindowsPath(value)


def _object_info(handle, *, directory=False, links=1):
    attributes, created, _, _, volume, hi, lo, nlink, index_hi, index_lo = (
        win32file.GetFileInformationByHandle(handle))
    if (attributes & _REPARSE_POINT or bool(attributes & _DIRECTORY) != directory
            or win32file.GetFileType(handle) != win32con.FILE_TYPE_DISK
            or not (index_hi or index_lo) or (not directory and nlink != links)):
        raise ValueError("Unsafe filesystem object (reparse point, file type or link count)")
    identity = [volume, (index_hi << 32) | index_lo, created.isoformat()]
    return identity, (hi << 32) | lo


def _stream_identity(stream, *, links):
    import msvcrt
    return _object_info(msvcrt.get_osfhandle(stream.fileno()), links=links)[0]


def _pin_windows_dir(stack, path):
    """Keep the ancestor chain open without delete sharing; return the exact parent handle."""
    path = _windows_path(os.fspath(path))
    if win32file.GetDriveType(path.anchor) != 3 or win32api.GetVolumeInformation(path.anchor)[4] != "NTFS":
        raise ValueError("Quarantine restore requires a fixed local NTFS volume")
    ids = []
    native = path.anchor
    for item in [*reversed(path.parents), path]:
        handle = win32file.CreateFile(str(item), _LIST_AND_READ_ATTRIBUTES,
                                      win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE, None, win32con.OPEN_EXISTING,
                                      win32con.FILE_FLAG_BACKUP_SEMANTICS | _OPEN_REPARSE_POINT,
                                      None)
        stack.callback(handle.Close)
        identity, _ = _object_info(handle, directory=True)
        dos = win32file.GetFinalPathNameByHandle(handle, 0)
        if os.path.normcase(dos) != os.path.normcase("\\\\?\\" + str(item)):
            raise ValueError("Unexpected directory alias")
        native = win32file.GetFinalPathNameByHandle(handle, 1)
        if not native.startswith("\\\\?\\Volume{"):
            raise ValueError("No stable NTFS volume path")
        ids.append(identity)
    return ids, native, handle


def _capture_restore_context(stack, source_path, source, quarantine_dir):
    import msvcrt
    path = _windows_path(source_path)
    proof_root = _pin_windows_dir(stack, quarantine_dir)
    parent = _pin_windows_dir(stack, path.parent)
    if path.is_relative_to(_windows_path(quarantine_dir)):
        raise ValueError("Destination is inside quarantine")
    with _open_locked(os.path.join(parent[1], path.name), share_delete=True) as same_path:
        old = msvcrt.get_osfhandle(source.fileno())
        if _object_info(old) != _object_info(same_path):
            raise ValueError("Source no longer matches the locked directory entry")
        # The archive captures only the default stream. Refuse restoration if
        # it would lose named streams such as the Windows mark-of-the-web.
        if [name for _, name in win32file.FindStreams(os.path.join(parent[1], path.name))] != ["::$DATA"]:
            raise ValueError("Original file has named NTFS data streams")
    return proof_root, parent


@contextmanager
def _create_file(path, access, attrs):
    handle = win32file.CreateFile(path, access, 0, attrs, win32con.CREATE_NEW,
                                  win32con.FILE_ATTRIBUTE_NORMAL, None)
    try:
        yield handle
    finally:
        handle.Close()


@contextmanager
def _open_locked(path, *, delete=False, share_delete=False):
    access = win32con.GENERIC_READ | (win32con.DELETE if delete else 0)
    share = win32con.FILE_SHARE_READ | (win32con.FILE_SHARE_DELETE if share_delete else 0)
    handle = win32file.CreateFile(path, access, share, None,
                                  win32con.OPEN_EXISTING, _OPEN_REPARSE_POINT, None)
    try:
        _object_info(handle)
        yield handle
    finally:
        handle.Close()


@contextmanager
def _archive_stream(path):
    # CRT owns the handle only after open_osfhandle succeeds. Use the existing
    # native opener's read-only fallback without requesting delete unnecessarily.
    import msvcrt
    handle = win32file.CreateFile(path, win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
                                  win32con.OPEN_EXISTING, _OPEN_REPARSE_POINT, None)
    try:
        _object_info(handle)
        fd = msvcrt.open_osfhandle(int(handle), os.O_RDONLY | os.O_BINARY)
    except BaseException:
        handle.Close()
        raise
    handle.Detach()
    with os.fdopen(fd, "rb") as stream:
        yield stream


def _bounded_metadata(stream, record_id):
    eof = zipfile._EndRecData(stream)  # Bound central directory before ZipFile allocates it.
    if (eof is None or eof[zipfile._ECD_ENTRIES_TOTAL] != 2 or eof[zipfile._ECD_SIZE] > _MAX_METADATA
            or eof[zipfile._ECD_DISK_NUMBER] != 0 or eof[zipfile._ECD_DISK_START] != 0):
        raise ValueError("Unexpected quarantine archive directory")
    with zipfile.ZipFile(stream) as archive:
        members = archive.infolist()
        if ([member.filename for member in members] != [_PAYLOAD, _METADATA]
                or any(member.flag_bits & 1 or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                       for member in members)
                or not (0 < members[1].file_size <= _MAX_METADATA)
                or members[1].compress_size > _MAX_METADATA):
            raise ValueError("Invalid quarantine members")
        data = json.loads(archive.read(members[1]))
    if (not isinstance(data, dict) or data.get("schema_version") != 1 or data.get("id") != record_id
            or data.get("payload") != _PAYLOAD or type(data.get("size")) is not int
            or data["size"] != members[0].file_size or not isinstance(data.get("sha256"), str)
            or not _SHA256.fullmatch(data["sha256"]) or not isinstance(data.get("source_path"), str)
            or not isinstance(data.get("original_name"), str) or not isinstance(data.get("archived_at"), str)):
        raise ValueError("Invalid quarantine metadata")
    return data


def _trusted_proof(handle):
    sd = win32security.GetSecurityInfo(handle, win32security.SE_FILE_OBJECT,
                                     win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
    owner = win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner())
    acl = sd.GetSecurityDescriptorDacl()
    if owner not in {"S-1-5-18", "S-1-5-32-544"} or not sd.GetSecurityDescriptorControl()[0] & 0x1000:
        raise ValueError("Restore proof has an untrusted owner or inherits permissions")
    entries = set()
    if acl is None or acl.GetAceCount() != 2:
        raise ValueError("Restore proof has an unexpected ACL")
    for index in range(2):
        kind, mask, sid = acl.GetAce(index)
        if kind != (0, 0) or mask != 0x1F01FF:
            raise ValueError("Restore proof has an unexpected ACE")
        entries.add(win32security.ConvertSidToStringSid(sid))
    if entries != {"S-1-5-18", "S-1-5-32-544"}:
        raise ValueError("Restore proof can be modified by an untrusted principal")


def _write_restore_proof(context, record_id, metadata, archive_identity):
    (root_ids, root, _), (parent_ids, parent, _) = context
    target = os.path.join(parent, _windows_path(metadata["source_path"]).name)
    if os.path.lexists(target) or metadata["size"] > _MAX_PAYLOAD:
        return
    with _archive_stream(os.path.join(root, record_id + ".zip")) as stream:
        if (_stream_identity(stream, links=1) != archive_identity
                or _bounded_metadata(stream, record_id) != metadata):
            raise ValueError("Archive changed before restore proof was created")
        raw = json.dumps({"version": 1, "metadata": metadata, "root_ids": root_ids,
                          "parent_ids": parent_ids, "archive_identity": archive_identity}, ensure_ascii=True).encode("ascii")
        if len(raw) > _MAX_PROOF:
            raise ValueError("Oversized restore proof")
        attrs = pywintypes.SECURITY_ATTRIBUTES()
        attrs.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(_PROOF_ACL, 1)
        with _create_file(os.path.join(root, record_id + ".restore"),
                          win32con.GENERIC_READ | win32con.GENERIC_WRITE | win32con.DELETE, attrs) as handle:
            try:
                _trusted_proof(handle)
                error, written = win32file.WriteFile(handle, raw)
                if error or written != len(raw):
                    raise OSError("Incomplete restore proof")
                win32file.FlushFileBuffers(handle)
            except Exception:
                _delete_handle(handle)
                raise


def _read_proof(handle, metadata, root_ids, archive_id):
    _trusted_proof(handle)
    proof_id, size = _object_info(handle)
    if not 0 < size <= _MAX_PROOF:
        raise ValueError("Invalid restore proof length")
    error, raw = win32file.ReadFile(handle, size)
    if error or len(raw) != size:
        raise OSError("Incomplete restore proof")
    proof = json.loads(raw)
    if (not isinstance(proof, dict) or proof.get("version") != 1 or proof.get("metadata") != metadata
            or proof.get("root_ids") != root_ids or proof.get("archive_identity") != archive_id
            or not isinstance(proof.get("parent_ids"), list)):
        raise ValueError("Restore proof does not match the selected archive")
    revision = hashlib.sha256(raw + json.dumps(proof_id).encode("ascii")).hexdigest()
    return proof, revision


@contextmanager
def _loaded_record(root, root_ids, record_id, *, deleting=False):
    with _archive_stream(os.path.join(root, record_id + ".zip")) as stream:
        metadata = _bounded_metadata(stream, record_id)
        if metadata["size"] > _MAX_PAYLOAD:
            raise ValueError("Restore payload exceeds the size limit")
        with _open_locked(os.path.join(root, record_id + ".restore"), delete=deleting) as handle:
            proof, revision = _read_proof(handle, metadata, root_ids, _stream_identity(stream, links=1))
            destination = _windows_path(metadata["source_path"])
            if destination.name != metadata["original_name"] or destination.is_relative_to(_windows_path(QUARANTINE_DIR)):
                raise ValueError("Invalid original destination")
            yield stream, metadata, proof, revision, destination, handle


def _delete_handle(handle):
    from ctypes import wintypes

    flag = wintypes.BOOLEAN(1)
    _set_file_info(handle, 4, flag, ctypes.sizeof(flag))


def _set_file_info(handle, operation, data, size):
    from ctypes import wintypes

    function = ctypes.WinDLL("kernel32", use_last_error=True).SetFileInformationByHandle
    function.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    function.restype = wintypes.BOOL
    if not function(int(handle), operation, ctypes.byref(data), size):
        raise ctypes.WinError(ctypes.get_last_error())


class _IoStatus(ctypes.Structure):
    _fields_ = [("status", ctypes.c_void_p), ("information", ctypes.c_size_t)]


def _check_nt(status):
    if status:
        convert = ctypes.WinDLL("ntdll").RtlNtStatusToDosError
        convert.argtypes = (ctypes.c_long,)
        convert.restype = wintypes.DWORD
        raise ctypes.WinError(convert(status))


@contextmanager
def _create_staged(parent):
    """Create a unique plain file relative to the verified directory handle."""
    class UnicodeString(ctypes.Structure):
        _fields_ = [("length", wintypes.USHORT), ("capacity", wintypes.USHORT), ("buffer", wintypes.LPWSTR)]

    class ObjectAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.ULONG), ("root", wintypes.HANDLE),
                    ("name", ctypes.POINTER(UnicodeString)), ("attributes", wintypes.ULONG),
                    ("security", ctypes.c_void_p), ("quality", ctypes.c_void_p)]

    name = ".viruswise-" + uuid.uuid4().hex + ".tmp"
    buffer = ctypes.create_unicode_buffer(name)
    relative = UnicodeString(len(name) * 2, ctypes.sizeof(buffer), ctypes.cast(buffer, wintypes.LPWSTR))
    attrs = ObjectAttributes(ctypes.sizeof(ObjectAttributes), int(parent), ctypes.pointer(relative),
                             0x1040, None, None)  # OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE
    handle, status = wintypes.HANDLE(), _IoStatus()
    create = ctypes.WinDLL("ntdll").NtCreateFile
    create.argtypes = (ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD, ctypes.POINTER(ObjectAttributes),
                       ctypes.POINTER(_IoStatus), ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
                       wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG)
    create.restype = ctypes.c_long
    _check_nt(create(ctypes.byref(handle), win32con.GENERIC_READ | win32con.GENERIC_WRITE | win32con.DELETE | win32con.SYNCHRONIZE,
                     ctypes.byref(attrs), ctypes.byref(status), None, win32con.FILE_ATTRIBUTE_NORMAL,
                     0, 2, 0x00200060, None, 0))  # FILE_CREATE, OPEN_REPARSE_POINT | NON_DIRECTORY | synchronous
    try:
        yield handle.value
    finally:
        win32file.CloseHandle(handle.value)


def _rename_no_replace(handle, parent, basename):
    name = basename.encode("utf-16-le")

    class RenameInfo(ctypes.Structure):
        _fields_ = [("replace", wintypes.DWORD), ("root", wintypes.HANDLE),
                    ("length", wintypes.DWORD), ("name", ctypes.c_char * len(name))]

    data = RenameInfo(0, int(parent), len(name))  # ReplaceIfExists is false.
    ctypes.memmove(ctypes.addressof(data) + RenameInfo.name.offset, name, len(name))
    rename = ctypes.WinDLL("ntdll").NtSetInformationFile
    rename.argtypes = (wintypes.HANDLE, ctypes.POINTER(_IoStatus), ctypes.POINTER(RenameInfo),
                       wintypes.ULONG, ctypes.c_int)
    rename.restype = ctypes.c_long
    status = _IoStatus()
    _check_nt(rename(int(handle), ctypes.byref(status), ctypes.byref(data), ctypes.sizeof(data), 10))


def _stage_payload(stream, metadata, parent, basename):
    # Nothing is materialized at the final name until the complete size and
    # digest match; both operations use the verified directory handle.
    with _create_staged(parent) as staged:
        try:
            digest = hashlib.sha256()
            remaining = metadata["size"]
            with zipfile.ZipFile(stream) as archive, archive.open(_PAYLOAD) as payload:
                while True:
                    chunk = payload.read(min(_CHUNK_SIZE, remaining + 1))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise ValueError("Unexpected quarantine payload length")
                    digest.update(chunk)
                    error, written = win32file.WriteFile(staged, chunk)
                    if error or written != len(chunk):
                        raise OSError("Incomplete restore write")
            if remaining or digest.hexdigest() != metadata["sha256"]:
                raise ValueError("Quarantine payload SHA-256 or length mismatch")
            _, size = _object_info(staged)
            if size != metadata["size"]:
                raise ValueError("Staged file has an unexpected length")
            win32file.FlushFileBuffers(staged)
            _rename_no_replace(staged, parent, basename)
        except Exception:
            _delete_handle(staged)
            raise


def restore_quarantine(record_id, expected_revision):
    """Restore only an ID + server-held listing revision; never accept a destination."""
    result = {"status": "failed", "id": None, "error": None}
    try:
        if (not isinstance(record_id, str) or not _RECORD_ID.fullmatch(record_id)
                or not isinstance(expected_revision, str) or not _SHA256.fullmatch(expected_revision)):
            raise ValueError("Invalid record selection")
        result["id"] = record_id
        if win32file is None or not ctypes.windll.shell32.IsUserAnAdmin():
            raise OSError("Restore requires an elevated Windows desktop with pywin32")
        with ExitStack() as stack:
            root_ids, root, _ = _pin_windows_dir(stack, os.path.abspath(QUARANTINE_DIR))
            with _loaded_record(root, root_ids, record_id, deleting=True) as record:
                stream, metadata, proof, revision, destination, proof_handle = record
                if revision != expected_revision:
                    raise ValueError("Record changed after selection; refresh and confirm again")
                parent_ids, parent, parent_handle = _pin_windows_dir(stack, destination.parent)
                if parent_ids != proof["parent_ids"]:
                    raise ValueError("Original destination parent changed since quarantine")
                target = os.path.join(parent, destination.name)
                if os.path.lexists(target):
                    raise FileExistsError("Original destination already exists")
                _stage_payload(stream, metadata, parent_handle, destination.name)
                result["status"] = "restored"
                # Keep the archive as history; consuming the proof prevents repeat restore.
                _delete_handle(proof_handle)
    except Exception as exc:
        result["error"] = str(exc) or type(exc).__name__
    return result


def list_quarantine_records():
    """Enumerate a bounded set without following aliases or inspecting legacy payloads."""
    result = {"records": [], "truncated": False, "error": None}
    base = os.path.abspath(QUARANTINE_DIR)
    try:
        with ExitStack() as stack:
            if win32file is not None:
                root_ids, root, _ = _pin_windows_dir(stack, base)
            else:
                if not stat.S_ISDIR(os.lstat(base).st_mode) or os.path.realpath(base) != base:
                    raise ValueError("Unsafe quarantine directory")
                root_ids, root = None, base
            can_restore = win32file is not None and bool(ctypes.windll.shell32.IsUserAnAdmin())
            with os.scandir(root) as entries:
                for index, entry in enumerate(entries):
                    if index >= 4096 or len(result["records"]) >= 200:
                        result["truncated"] = True
                        break
                    if not entry.name.lower().endswith(".zip"):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                        _require_regular(info)
                    except (OSError, ValueError):
                        continue
                    record_id = entry.name[:-4]
                    row = dict(id=entry.name, name=entry.name, source_path="", archived_at="",
                               size=None, restorable=False, revision=None)
                    if win32file is not None and _RECORD_ID.fullmatch(record_id):
                        row["id"] = record_id
                        try:
                            with _archive_stream(os.path.join(root, entry.name)) as stream:
                                data = _bounded_metadata(stream, record_id)
                            row.update(name=data["original_name"], source_path=data["source_path"],
                                       archived_at=data["archived_at"], size=data["size"])
                            if can_restore:
                                with _loaded_record(root, root_ids, record_id) as record:
                                    if record[1] == data:
                                        row.update(restorable=True, revision=record[3])
                        except Exception:
                            # An unreadable, corrupt or unproven ZIP is display-only.
                            pass
                    result["records"].append(row)
            result["records"].sort(key=lambda row: (row["archived_at"], row["id"]), reverse=True)
    except Exception as exc:
        if isinstance(exc, FileNotFoundError) or getattr(exc, "winerror", None) in (2, 3):
            return result
        result["error"] = str(exc) or type(exc).__name__
    return result
