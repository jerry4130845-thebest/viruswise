"""Inspect and configure local VirusWise native messaging registration."""

import hashlib
import json
import ntpath
from pathlib import Path
import os
import re
import sys
from contextlib import ExitStack, contextmanager
from uuid import uuid4

RELEASE_URL = (
    "https://github.com/jerry4130845-thebest/viruswise/releases/tag/"
    "VirusWiseSmartScanExtensionForChromium"
)

_HOST = "com.viruswise.download_scan"
_HOST_DESCRIPTION = "VirusWise download scan"
BROWSERS = {"ego": "ego Browser", "chrome": "Google Chrome", "edge": "Microsoft Edge"}
_BROWSER_PREFIX = {"ego": r"Software\Chromium", "chrome": r"Software\Google\Chrome",
                   "edge": r"Software\Microsoft\Edge"}
_KEY_PREFIXES = tuple(_BROWSER_PREFIX[b] for b in ("chrome", "ego", "edge"))
_HOST_EXE = "VirusWiseBrowserHost.exe"
_EXTENSION_ID = re.compile(r"[a-p]{32}")
_MAX_MANIFEST_BYTES = 64 * 1024
_ORIGIN = re.compile(r"chrome-extension://[a-p]{32}/")
_DEVICE_NAME = re.compile(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]", re.I)
_VOLUME = re.compile(r"\\Device\\HarddiskVolume[0-9]+", re.I)


def _local_path(value, suffix):
    if not isinstance(value, str) or len(value) > 1024:
        raise ValueError("invalid path")
    value = value.replace("/", "\\")
    if not re.match(r"^[A-Za-z]:\\", value) or ntpath.splitext(value)[1].lower() != suffix:
        raise ValueError("not an absolute drive path of the expected type")
    for part in value[3:].split("\\"):
        if (not part or part.endswith((".", " "))
                or any(ord(c) < 32 or c in '<>:"|?*' for c in part)
                or _DEVICE_NAME.fullmatch(part.split(".", 1)[0].rstrip(" "))):
            raise ValueError("ambiguous Windows path")
    return value


class _LocalFiles:
    """Open only directly mapped local disk files, without following reparses."""

    def __init__(self):
        import ctypes as c
        from ctypes import wintypes as w

        kernel = c.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        nt = c.WinDLL("ntdll.dll", winmode=0x800)
        dword, ptr, handle = w.DWORD, c.c_void_p, w.HANDLE
        for dll, name, result, args in (
            (kernel, "QueryDosDeviceW", dword, (w.LPCWSTR, w.LPWSTR, dword)),
            (kernel, "GetDriveTypeW", w.UINT, (w.LPCWSTR,)),
            (kernel, "GetFileType", dword, (handle,)),
            (kernel, "GetFileInformationByHandleEx", w.BOOL, (handle, c.c_int, ptr, dword)),
            (kernel, "ReadFile", w.BOOL, (handle, ptr, dword, c.POINTER(dword), ptr)),
            (kernel, "CloseHandle", w.BOOL, (handle,)),
            (nt, "NtOpenFile", w.LONG, (c.POINTER(handle), dword, ptr, ptr, dword, dword)),
            (nt, "RtlNtStatusToDosError", dword, (w.LONG,)),
        ):
            func = getattr(dll, name)
            func.restype, func.argtypes = result, args

        class UnicodeString(c.Structure):
            _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("text", ptr)]

        class ObjectAttributes(c.Structure):
            _fields_ = [("length", dword), ("root", handle), ("name", ptr),
                        ("flags", dword), ("security", ptr), ("qos", ptr)]

        self.c, self.w, self.kernel, self.nt = c, w, kernel, nt
        self.UnicodeString, self.ObjectAttributes = UnicodeString, ObjectAttributes

    def _native_path(self, path):
        c, k = self.c, self.kernel
        volume = c.create_unicode_buffer(512)
        # Reject mapped drives and SUBST before touching any path on the drive.
        if (not k.QueryDosDeviceW(path[:2], volume, len(volume))
                or not _VOLUME.fullmatch(volume.value)
                or k.GetDriveTypeW(path[:3]) != 3):  # DRIVE_FIXED
            raise ValueError("not a directly mapped fixed volume")

        # Address the checked volume directly; do not resolve the drive letter
        # again. OBJ_DONT_REPARSE rejects redirections in any path component.
        return volume.value + path[2:]

    def _object_attributes(self, path, root=None):
        c = self.c
        encoded = path.encode("utf-16-le")
        name = c.create_string_buffer(encoded + b"\0\0", len(encoded) + 2)
        name_info = self.UnicodeString(len(encoded), len(name), c.addressof(name))
        attrs = self.ObjectAttributes(c.sizeof(self.ObjectAttributes), root,
                                      c.addressof(name_info), 0x1040, None, None)
        return attrs, (name_info, name)  # Keep buffers alive across the native call.

    @contextmanager
    def open(self, path, *, read_data=False, directory=False, locked=False, exact=False,
             for_delete=False):
        c, w, k = self.c, self.w, self.kernel
        native = self._native_path(path)
        attrs, keepalive = self._object_attributes(native)
        io_status = (c.c_void_p * 2)()
        handle = w.HANDLE()
        # Hold locked files against writes/deletes, and directories against deletes.
        # The filesystem needs directory write sharing for handle-relative rename.
        access = 0x100080 | int(read_data or locked) | (0x20 if directory else 0)
        share = (3 if directory else 1) if locked else 7
        if for_delete:
            if not (read_data and locked and exact) or directory:
                raise ValueError("deletion requires a verified, locked file")
            access |= 0x10000  # DELETE
            share = 0  # No surviving data handles should delay unlink after close.
        status = self.nt.NtOpenFile(c.byref(handle), access,
                                    c.byref(attrs), io_status, share,
                                    0x21 if directory else 0x400060)
        if status < 0:
            error = self.nt.RtlNtStatusToDosError(status)
            if exact and error in (2, 3):
                raise FileNotFoundError(path)
            if error in (2, 3, 267) or status & 0xFFFFFFFF in (0xC00000BA, 0xC000050B):
                raise ValueError("missing, redirected or not a file")
            raise c.WinError(error)
        try:
            info = (w.DWORD * 2)()  # FILE_ATTRIBUTE_TAG_INFO
            if k.GetFileType(handle) != 1:  # FILE_TYPE_DISK
                raise ValueError("not a disk file")
            if not k.GetFileInformationByHandleEx(handle, 9, info, c.sizeof(info)):
                raise c.WinError(c.get_last_error())
            # DEVICE, DIRECTORY, REPARSE_POINT, OFFLINE, RECALL_ON_OPEN/DATA_ACCESS
            if (info[0] & (0x40 | 0x400 | 0x1000 | 0x40000 | 0x400000)
                    or bool(info[0] & 0x10) != directory):
                raise ValueError("not an ordinary local file or directory")
            if exact:
                self.check_name(handle, path)
                if not directory:
                    self._require_single_link(handle)
            yield handle
        finally:
            k.CloseHandle(handle)

    def check_name(self, handle, path):
        c, w = self.c, self.w
        get_name = self.kernel.GetFinalPathNameByHandleW
        get_name.argtypes = (w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)
        get_name.restype = w.DWORD
        name = c.create_unicode_buffer(2048)
        attributes = (w.DWORD * 2)()
        if not self.kernel.GetFileInformationByHandleEx(handle, 9, attributes, c.sizeof(attributes)):
            raise c.WinError(c.get_last_error())
        if attributes[0] & (0x40 | 0x400 | 0x1000 | 0x40000 | 0x400000):
            raise ValueError("path is no longer an ordinary local file or directory")
        length = get_name(handle, name, len(name), 2)  # Normalized NT device path
        if not length:
            raise c.WinError(c.get_last_error())
        compare = self.kernel.CompareStringOrdinal
        compare.argtypes = (w.LPCWSTR, c.c_int, w.LPCWSTR, c.c_int, w.BOOL)
        compare.restype = c.c_int
        # Windows ordinal case equality permits normal casing differences, but not an 8.3 alias.
        if length >= len(name) or compare(name, -1, self._native_path(path), -1, True) != 2:
            raise ValueError("path does not name the exact local file")

    def _require_single_link(self, handle):
        c, w = self.c, self.w

        class StandardInfo(c.Structure):
            _fields_ = [("allocation", c.c_int64), ("size", c.c_int64),
                        ("links", w.DWORD), ("delete_pending", w.BYTE), ("directory", w.BYTE)]

        info = StandardInfo()
        if not self.kernel.GetFileInformationByHandleEx(handle, 1, c.byref(info), c.sizeof(info)):
            raise c.WinError(c.get_last_error())
        if info.links != 1 or info.delete_pending:
            raise ValueError("file is hard-linked or pending deletion")

    @contextmanager
    def publish(self, directory, path, payload, *, max_bytes=_MAX_MANIFEST_BYTES):
        """Stage in the verified directory, atomically publish without replacing,
        and roll back by handle unless the caller commits the registry change.
        """
        if not 0 < len(payload) <= max_bytes:
            raise ValueError("invalid payload size")
        c, w, k, nt = self.c, self.w, self.kernel, self.nt
        dword, ptr, handle_t = w.DWORD, c.c_void_p, w.HANDLE
        for dll, name, result, args in (
            (nt, "NtCreateFile", w.LONG,
             (c.POINTER(handle_t), dword, ptr, ptr, ptr, dword, dword, dword, dword, ptr, dword)),
            (nt, "NtSetInformationFile", w.LONG, (handle_t, ptr, ptr, dword, dword)),
            (k, "WriteFile", w.BOOL, (handle_t, ptr, dword, c.POINTER(dword), ptr)),
            (k, "FlushFileBuffers", w.BOOL, (handle_t,)),
        ):
            func = getattr(dll, name)
            func.restype, func.argtypes = result, args

        def check_status(status):
            if status < 0:
                error = nt.RtlNtStatusToDosError(status)
                if error in (80, 183):  # ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS
                    raise _Conflict
                raise c.WinError(error)

        attrs, keepalive = self._object_attributes(".viruswise-" + uuid4().hex + ".tmp", directory)
        handle = handle_t()
        io_status = (ptr * 2)()
        # DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_DATA;
        # FILE_CREATE, never open an existing entry, no reparse traversal.
        check_status(nt.NtCreateFile(c.byref(handle), 0x110082, c.byref(attrs), io_status,
                                     None, 0x80, 1, 2, 0x400060, None, 0))
        keep = False
        try:
            written = dword()
            buf = c.create_string_buffer(payload)
            if not k.WriteFile(handle, buf, len(payload), c.byref(written), None):
                raise c.WinError(c.get_last_error())
            if written.value != len(payload):
                raise OSError("incomplete manifest write")
            if not k.FlushFileBuffers(handle):
                raise c.WinError(c.get_last_error())

            class RenameInfo(c.Structure):
                _fields_ = [("replace", dword), ("root", handle_t), ("length", dword),
                            ("name", w.WCHAR * 128)]

            name = ntpath.basename(path)
            rename = RenameInfo(0, directory, len(name.encode("utf-16-le")), name)
            check_status(nt.NtSetInformationFile(handle, io_status, c.byref(rename),
                                                c.sizeof(rename), 10))  # FileRenameInformation
            self.check_name(handle, path)
            self._require_single_link(handle)
            yield handle
            keep = True
        finally:
            try:
                if not keep:
                    delete = w.BYTE(1)
                    check_status(nt.NtSetInformationFile(handle, io_status, c.byref(delete),
                                                        c.sizeof(delete), 13))  # FileDispositionInformation
            finally:
                k.CloseHandle(handle)

    @contextmanager
    def stage_delete(self, handle):
        """Set a reversible delete disposition on the same open manifest."""
        c, w, nt = self.c, self.w, self.nt
        set_info = nt.NtSetInformationFile
        set_info.restype = w.LONG
        set_info.argtypes = (w.HANDLE, c.c_void_p, c.c_void_p, w.DWORD, w.DWORD)
        io_status = (c.c_void_p * 2)()

        def set_delete(enabled):
            flag = w.BYTE(enabled)
            status = set_info(handle, io_status, c.byref(flag), c.sizeof(flag), 13)
            if status < 0:
                raise c.WinError(nt.RtlNtStatusToDosError(status))

        self._require_single_link(handle)
        set_delete(1)
        try:
            yield  # Commit the registry before closing this handle to finalize deletion.
        except BaseException:
            set_delete(0)
            raise

    def read_manifest(self, path):
        with self.open(path, read_data=True) as handle:
            return self._read_manifest_handle(handle)

    def _read_manifest_handle(self, handle):
        buf = self.c.create_string_buffer(_MAX_MANIFEST_BYTES + 1)
        size = self.w.DWORD()
        if not self.kernel.ReadFile(handle, buf, len(buf), self.c.byref(size), None):
            error = self.c.get_last_error()
            if error != 38:  # ERROR_HANDLE_EOF
                raise self.c.WinError(error)
        if size.value > _MAX_MANIFEST_BYTES:
            raise ValueError("manifest too large")
        return buf.raw[:size.value]


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous manifest field")
        result[key] = value
    return result


def _reject_json_constant(_value):
    raise ValueError("invalid JSON constant")


def _inspect_manifest(files, value):
    try:
        raw = files.read_manifest(_local_path(value, ".json"))
        manifest = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_json_object,
                              parse_constant=_reject_json_constant)
    except (ValueError, RecursionError):
        return "manifest_missing"
    if (not isinstance(manifest, dict) or manifest.get("name") != _HOST
            or not isinstance(manifest.get("description"), str)
            or manifest.get("type") != "stdio"):
        return "manifest_missing"
    origins = manifest.get("allowed_origins")
    if (not isinstance(origins, list) or not origins
            or not all(isinstance(origin, str) and _ORIGIN.fullmatch(origin) for origin in origins)):
        return "manifest_missing"
    try:
        with files.open(_local_path(manifest.get("path"), ".exe")):
            pass  # Metadata only: do not read, load, or execute the helper.
    except ValueError:
        return "helper_missing"
    return "registered"


_ABSENT = object()


class _Conflict(Exception):
    """An existing value or path must not be changed."""


def _host_key(prefix):
    return prefix + "\\NativeMessagingHosts\\" + _HOST


def _entries(winreg, prefixes):
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            for prefix in prefixes:
                try:
                    host = winreg.OpenKey(hive, _host_key(prefix), 0, winreg.KEY_QUERY_VALUE | view)
                except FileNotFoundError:
                    yield prefix, _ABSENT
                    continue
                except OSError as error:
                    yield prefix, error
                    continue
                with host:
                    try:
                        value, kind = winreg.QueryValueEx(host, None)
                        entry = value if kind == winreg.REG_SZ and isinstance(value, str) else None
                    except FileNotFoundError:
                        entry = None  # A key without its default still conflicts with setup.
                    except OSError as error:
                        entry = error
                yield prefix, entry


def inspect_registration(browser=None) -> str:
    """Report local registration evidence, not extension install or connection.

    With no browser, preserve the generic search. A complete candidate wins;
    otherwise inspection errors take precedence over incomplete candidates.
    This does not simulate browser registration precedence, profile or policy.
    """
    if sys.platform != "win32":
        return "unsupported"
    if browser is None:
        prefixes = _KEY_PREFIXES
    elif isinstance(browser, str) and browser in _BROWSER_PREFIX:
        prefixes = (_BROWSER_PREFIX[browser],)
    else:
        return "unsupported"
    files = None
    seen = set()
    try:
        import winreg

        for _, entry in _entries(winreg, prefixes):
            if entry is _ABSENT:
                continue
            if isinstance(entry, OSError):
                seen.add("unavailable")
                continue
            if entry is None:
                seen.add("manifest_missing")
                continue
            try:
                if files is None:
                    files = _LocalFiles()
                state = _inspect_manifest(files, entry)
            except (OSError, ImportError, AttributeError):
                seen.add("unavailable")
                continue
            if state == "registered":
                return state
            seen.add(state)
    except (OSError, ImportError, AttributeError):
        return "unavailable"
    return next((state for state in ("unavailable", "helper_missing", "manifest_missing")
                 if state in seen), "not_registered")


def _write_registration(files, winreg, key, path, before_commit):
    """Create the HKCU/64-bit key and its default atomically, never reopen it for writing."""
    c, w = files.c, files.w
    adv = c.WinDLL("advapi32.dll", winmode=0x800)
    ktm = c.WinDLL("ktmw32.dll", use_last_error=True, winmode=0x800)
    h, d, s, p = w.HANDLE, w.DWORD, w.LPCWSTR, c.c_void_p
    for dll, name, result, args in (
        (adv, "RegOpenCurrentUser", w.LONG, (d, c.POINTER(h))),
        (adv, "RegCreateKeyTransactedW", w.LONG,
         (h, s, d, w.LPWSTR, d, d, p, c.POINTER(h), c.POINTER(d), h, p)),
        (adv, "RegSetValueExW", w.LONG, (h, s, d, d, p, d)),
        (adv, "RegCloseKey", w.LONG, (h,)),
        (ktm, "CreateTransaction", h, (p, p, d, d, d, d, w.LPWSTR)),
        (ktm, "CommitTransaction", w.BOOL, (h,)),
        (files.nt, "NtQueryKey", w.LONG, (h, d, p, d, c.POINTER(d))),
    ):
        func = getattr(dll, name)
        func.restype, func.argtypes = result, args

    def check(error):
        if error == 6800:  # ERROR_TRANSACTIONAL_CONFLICT
            raise _Conflict
        if error:
            raise c.WinError(error)

    def key_name(handle):
        result = c.create_string_buffer(4096)
        size = d()
        status = files.nt.NtQueryKey(handle, 3, result, len(result), c.byref(size))
        if status < 0:
            check(files.nt.RtlNtStatusToDosError(status))
        length = int.from_bytes(result.raw[:4], "little")
        if not 0 < length <= len(result) - 4 or length % 2:
            raise OSError("invalid key name")
        return result.raw[4:4 + length].decode("utf-16-le")

    with ExitStack() as cleanup:
        view = winreg.KEY_WOW64_64KEY
        root = h()
        check(adv.RegOpenCurrentUser(winreg.KEY_READ | view, c.byref(root)))
        cleanup.callback(adv.RegCloseKey, root)
        transaction = ktm.CreateTransaction(None, None, 0, 0, 0, 0, None)
        if transaction in (None, p(-1).value):
            raise c.WinError(c.get_last_error())
        # Closing an uncommitted transaction rolls back keys and values together.
        cleanup.callback(files.kernel.CloseHandle, transaction)
        host, disposition = h(), d()
        check(adv.RegCreateKeyTransactedW(root, key, 0, None, 0,
                                          winreg.KEY_SET_VALUE | view, None,
                                          c.byref(host), c.byref(disposition), transaction, None))
        cleanup.callback(adv.RegCloseKey, host)
        if disposition.value != 1 or key_name(host).lower() != (key_name(root) + "\\" + key).lower():
            raise _Conflict  # No existing keys or redirects, even if introduced mid-setup.
        data = (path + "\0").encode("utf-16-le")
        check(adv.RegSetValueExW(host, None, 0, winreg.REG_SZ, c.create_string_buffer(data), len(data)))
        before_commit()
        if not ktm.CommitTransaction(transaction):
            check(c.get_last_error() or 1)


def _remove_registry_key(files, winreg, key, path, stage_manifest):
    """Reserve and verify the exact registration before committing any deletion."""
    c, w = files.c, files.w
    adv = c.WinDLL("advapi32.dll", winmode=0x800)
    ktm = c.WinDLL("ktmw32.dll", use_last_error=True, winmode=0x800)
    h, d, s, p = w.HANDLE, w.DWORD, w.LPCWSTR, c.c_void_p
    for dll, name, result, args in (
        (adv, "RegOpenCurrentUser", w.LONG, (d, c.POINTER(h))),
        (adv, "RegOpenKeyTransactedW", w.LONG, (h, s, d, d, c.POINTER(h), h, p)),
        (adv, "RegOpenKeyExW", w.LONG, (h, s, d, d, c.POINTER(h))),
        (adv, "RegQueryValueExW", w.LONG, (h, s, p, c.POINTER(d), p, c.POINTER(d))),
        (adv, "RegDeleteValueW", w.LONG, (h, s)),
        (adv, "RegCloseKey", w.LONG, (h,)),
        (ktm, "CreateTransaction", h, (p, p, d, d, d, d, w.LPWSTR)),
        (ktm, "CommitTransaction", w.BOOL, (h,)),
        (files.nt, "NtQueryKey", w.LONG, (h, d, p, d, c.POINTER(d))),
        (files.nt, "NtDeleteKey", w.LONG, (h,)),
    ):
        func = getattr(dll, name)
        func.restype, func.argtypes = result, args

    def check(error):
        if error in (1018, 6704, 6800):  # KEY_DELETED, TRANSACTION_ALREADY_ABORTED, TRANSACTIONAL_CONFLICT
            raise _Conflict
        if error:
            raise c.WinError(error)

    def key_name(handle):
        data = c.create_string_buffer(4096)
        size = d()
        status = files.nt.NtQueryKey(handle, 3, data, len(data), c.byref(size))
        if status < 0:
            check(files.nt.RtlNtStatusToDosError(status))
        length = int.from_bytes(data.raw[:4], "little")
        if not 0 < length <= len(data) - 4 or length % 2:
            raise OSError("invalid key name")
        return data.raw[4:4 + length].decode("utf-16-le")

    expected_data = (path + "\0").encode("utf-16-le")

    def verify(handle, expected_name):
        if key_name(handle).lower() != expected_name:
            raise _Conflict  # A registry symbolic link must never select another key.
        if winreg.QueryInfoKey(handle.value)[:2] != (0, 1):
            raise _Conflict  # Do not delete any unknown values or subkeys.
        kind, size = d(), d(len(expected_data))
        data = c.create_string_buffer(len(expected_data))
        error = adv.RegQueryValueExW(handle, None, None, c.byref(kind), data, c.byref(size))
        if error in (2, 234):  # FILE_NOT_FOUND, MORE_DATA
            raise _Conflict
        check(error)
        if kind.value != winreg.REG_SZ or size.value != len(expected_data) or data.raw != expected_data:
            raise _Conflict

    with ExitStack() as cleanup:
        view = winreg.KEY_WOW64_64KEY
        root = h()
        check(adv.RegOpenCurrentUser(winreg.KEY_READ | view, c.byref(root)))
        cleanup.callback(adv.RegCloseKey, root)
        root_name = key_name(root).lower()
        if not re.fullmatch(r"\\registry\\user\\s-[0-9]+(?:-[0-9]+)+", root_name):
            raise _Conflict  # RegOpenCurrentUser can fall back to .DEFAULT without a loaded profile.
        expected_name = root_name + "\\" + key.lower()
        transaction = ktm.CreateTransaction(None, None, 0, 0, 0, 0, None)
        if transaction in (None, p(-1).value):
            raise c.WinError(c.get_last_error())
        cleanup.callback(files.kernel.CloseHandle, transaction)
        host = h()
        error = adv.RegOpenKeyTransactedW(root, key, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
                                         | 0x10000 | view, c.byref(host), transaction, None)
        if error in (2, 3):
            return False
        check(error)
        cleanup.callback(adv.RegCloseKey, host)
        verify(host, expected_name)

        committed = h()
        check(adv.RegOpenKeyExW(root, key, 0, winreg.KEY_READ | view, c.byref(committed)))
        cleanup.callback(adv.RegCloseKey, committed)
        # TxR is read-committed, not repeatable-read. Acquire write intent on
        # the pinned key first, then recheck its unchanged committed state.
        # From this point a conflicting external write aborts the transaction.
        error = adv.RegDeleteValueW(host, None)
        if error == 2:
            raise _Conflict
        check(error)
        verify(committed, expected_name)
        if winreg.QueryInfoKey(host.value)[:2] != (0, 0):
            raise _Conflict
        status = files.nt.NtDeleteKey(host)  # This exact transaction-bound handle; no path reopen.
        if status < 0:
            check(files.nt.RtlNtStatusToDosError(status))
        with stage_manifest():
            if not ktm.CommitTransaction(transaction):
                check(c.get_last_error() or 1)
    return True


def _manifest_path(directory, browser):
    return _local_path(ntpath.join(directory, f"{_HOST}.{browser}.json"), ".json")


def _open_matching_manifest(stack, files, path, payload, *, required):
    try:
        handle = stack.enter_context(files.open(path, read_data=True, exact=True, locked=True))
        if files._read_manifest_handle(handle) != payload:
            raise _Conflict
        return handle
    except FileNotFoundError:
        if required:
            raise _Conflict from None
        return None
    except ValueError:
        raise _Conflict from None


def _in_temporary_directory(directory):
    roots = [os.environ.get(name) for name in ("TEMP", "TMP")]
    roots.extend(ntpath.join(value, "Temp") for name in ("LOCALAPPDATA", "SystemRoot")
                 if (value := os.environ.get(name)))
    directory = ntpath.normcase(ntpath.normpath(directory))
    for root in roots:
        if root and ntpath.isabs(root):
            root = ntpath.normcase(ntpath.normpath(root))
            if directory == root or directory.startswith(root.rstrip("\\") + "\\"):
                return True
    return False


def _managed_manifest(raw, helper):
    """Accept the exact managed schema, including a previous extension ID."""
    manifest = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_json_object,
                          parse_constant=_reject_json_constant)
    if not isinstance(manifest, dict):
        return False
    origins = manifest.get("allowed_origins")
    return (set(manifest) == {"name", "description", "path", "type", "allowed_origins"}
            and manifest["name"] == _HOST and manifest["description"] == _HOST_DESCRIPTION
            and manifest["path"] == helper and manifest["type"] == "stdio"
            and isinstance(origins, list) and len(origins) == 1
            and isinstance(origins[0], str) and bool(_ORIGIN.fullmatch(origins[0])))


def remove_registration(browser) -> str:
    """Remove only this bundle's exact current-user registration for one browser."""
    if sys.platform != "win32" or not isinstance(browser, str) or browser not in _BROWSER_PREFIX:
        return "unsupported"
    if not getattr(sys, "frozen", False):
        return "package_missing"

    try:
        import winreg

        files = _LocalFiles()
        with ExitStack() as stack:
            try:
                app = _local_path(sys.executable, ".exe")
                directory = ntpath.dirname(app)
                if _in_temporary_directory(directory):
                    return "package_missing"
                internal = ntpath.join(directory, "_internal")
                helper = _local_path(ntpath.join(directory, _HOST_EXE), ".exe")
                path = _manifest_path(directory, browser)
                application = stack.enter_context(files.open(app, exact=True))
                folder = stack.enter_context(files.open(directory, directory=True, exact=True, locked=True))
                runtime = stack.enter_context(files.open(internal, directory=True, exact=True, locked=True))
                binary = stack.enter_context(files.open(helper, exact=True, locked=True))
            except (FileNotFoundError, ValueError):
                return "package_missing"

            @contextmanager
            def stage_manifest():
                try:
                    manifest = stack.enter_context(files.open(path, read_data=True, exact=True,
                                                              locked=True, for_delete=True))
                    if not _managed_manifest(files._read_manifest_handle(manifest), helper):
                        raise _Conflict
                    for handle, name in ((application, app), (folder, directory), (runtime, internal),
                                         (binary, helper), (manifest, path)):
                        files.check_name(handle, name)
                except (FileNotFoundError, ValueError, RecursionError):
                    raise _Conflict from None
                with files.stage_delete(manifest):
                    yield

            removed = _remove_registry_key(files, winreg, _host_key(_BROWSER_PREFIX[browser]),
                                           path, stage_manifest)
        return "removed" if removed else "not_registered"
    except _Conflict:
        return "conflict"
    except (OSError, ImportError, AttributeError, ValueError):
        return "unavailable"


def setup_registration(browser, extension_id) -> str:
    """Configure the selected Windows browser for one explicit extension ID.

    Status describes local registration only. Never start the helper, detect
    installed extensions, or claim a connection to any browser.
    """
    if sys.platform != "win32" or not isinstance(browser, str) or browser not in _BROWSER_PREFIX:
        return "unsupported"
    if not isinstance(extension_id, str) or not _EXTENSION_ID.fullmatch(extension_id):
        return "invalid_extension"
    if not getattr(sys, "frozen", False):
        return "package_missing"

    try:
        import winreg

        files = _LocalFiles()
        with ExitStack() as stack:
            try:
                app = _local_path(sys.executable, ".exe")
                directory = ntpath.dirname(app)
                if _in_temporary_directory(directory):
                    return "unstable_location"
                internal = ntpath.join(directory, "_internal")
                helper = _local_path(ntpath.join(directory, _HOST_EXE), ".exe")
                stack.enter_context(files.open(app, exact=True))
                folder = stack.enter_context(files.open(directory, directory=True, exact=True, locked=True))
                runtime = stack.enter_context(files.open(internal, directory=True, exact=True, locked=True))
                binary = stack.enter_context(files.open(helper, exact=True, locked=True))
            except (FileNotFoundError, ValueError):
                return "package_missing"

            payload = (json.dumps({
                "name": _HOST,
                "description": _HOST_DESCRIPTION,
                "path": helper,
                "type": "stdio",
                "allowed_origins": [f"chrome-extension://{extension_id}/"],
            }) + "\n").encode("utf-8")
            primary = _BROWSER_PREFIX[browser]
            path = _manifest_path(directory, browser)
            # Check Google Chrome for a possible ego shadow, but never write there for ego.
            shadow = _BROWSER_PREFIX["chrome"]
            prefixes = (primary, shadow) if browser == "ego" else (primary,)
            recognised = {primary: (path,)}
            if browser == "ego":
                recognised[shadow] = (path, _manifest_path(directory, "chrome"))
            verified = {}

            def scan():
                found = False
                for prefix, entry in _entries(winreg, prefixes):
                    if entry is _ABSENT:
                        continue
                    if isinstance(entry, OSError):
                        raise entry
                    if entry not in recognised[prefix]:
                        raise _Conflict
                    if entry not in verified:
                        verified[entry] = _open_matching_manifest(stack, files, entry, payload, required=True)
                    found |= prefix == primary
                return found

            if scan():
                return "already_configured"
            if path not in verified:
                manifest = _open_matching_manifest(stack, files, path, payload, required=False)
                if manifest is None:
                    manifest = stack.enter_context(files.publish(folder, path, payload))
                verified[path] = manifest

            def before_commit():
                if scan():
                    raise _Conflict  # Another process installed a registration during setup.
                for handle, name in ((folder, directory), (runtime, internal), (binary, helper)):
                    files.check_name(handle, name)
                for name, handle in verified.items():
                    files.check_name(handle, name)

            # On failure ExitStack passes the exception to the publication context for rollback.
            _write_registration(files, winreg, _host_key(primary), path, before_commit)
        return "configured"
    except _Conflict:
        return "conflict"
    except (OSError, ImportError, AttributeError, ValueError):
        return "unavailable"


# Source preview: the standalone helper is built from the workspace entry
# point, not obtained from an unverified older desktop installation.
_PREVIEW_HOST_SHA256 = "9f612d76c9498bea7078e776144f70a10fb4c4d2d7a928645e16da7a72aa9d3f"
_PREVIEW_HOST_LIMIT = 16 * 1024 * 1024


class _UntrustedHelper(Exception):
    pass


def _preview_binary(path):
    with open(path, "rb") as stream:
        data = stream.read(_PREVIEW_HOST_LIMIT + 1)
    if (len(data) > _PREVIEW_HOST_LIMIT or not data.startswith(b"MZ") or
            hashlib.sha256(data).hexdigest() != _PREVIEW_HOST_SHA256):
        raise _UntrustedHelper
    return data


def manage_registration(action, browser, extension_id):
    """Configure the installed bundle or a hash-verified standalone preview host."""
    if (sys.platform != "win32" or not isinstance(action, str) or
            action not in ("inspect", "setup", "remove") or not isinstance(browser, str) or
            browser not in _BROWSER_PREFIX or not isinstance(extension_id, str) or
            not _EXTENSION_ID.fullmatch(extension_id)):
        return "unsupported"
    if getattr(sys, "frozen", False):
        if action == "inspect":
            return inspect_registration(browser)
        if action == "remove":
            return remove_registration(browser)
        return setup_registration(browser, extension_id)

    try:
        import winreg

        folder_path = os.environ.get("LOCALAPPDATA")
        if not folder_path or not ntpath.isabs(folder_path):
            return "unavailable"
        folder_path = ntpath.join(folder_path, "VirusWiseBrowserHelper")
        helper = _local_path(ntpath.join(folder_path, _HOST_EXE), ".exe")
        path = _manifest_path(folder_path, browser)
        source = Path(__file__).resolve().parents[1] / "dist" / "browser-host" / _HOST_EXE
        primary = _BROWSER_PREFIX[browser]
        shadow = _BROWSER_PREFIX["chrome"]
        prefixes = (primary, shadow) if browser == "ego" else (primary,)
        payload = (json.dumps({"name": _HOST, "description": _HOST_DESCRIPTION,
                    "path": helper, "type": "stdio",
                    "allowed_origins": [f"chrome-extension://{extension_id}/"]}) + "\n").encode("utf-8")
        files = _LocalFiles()

        def entries():
            result = []
            for prefix, entry in _entries(winreg, prefixes):
                if isinstance(entry, OSError):
                    raise entry
                if entry is not _ABSENT:
                    result.append((prefix, entry))
            return result

        def owned(rows):
            # No inference based solely on the host name or extension origin.
            return bool(rows) and all(prefix == primary and entry == path for prefix, entry in rows)

        rows = entries()
        if rows and not owned(rows):
            # Leave alternate/unverified registrations untouched, including another install.
            return "conflict"
        if action == "remove" and not rows:
            return "not_registered"
        if action == "inspect" and not rows:
            return "not_registered"
        if not rows:
            with files.open(ntpath.dirname(folder_path), directory=True, exact=True, locked=True):
                os.makedirs(folder_path, exist_ok=True)

        with ExitStack() as stack:
            folder = stack.enter_context(files.open(folder_path, directory=True, exact=True, locked=True))
            if action == "remove":
                @contextmanager
                def stage_manifest():
                    with files.open(path, read_data=True, exact=True, locked=True, for_delete=True) as manifest:
                        if files._read_manifest_handle(manifest) != payload:
                            raise _Conflict
                        with files.stage_delete(manifest):
                            yield
                removed = _remove_registry_key(files, winreg, _host_key(primary), path, stage_manifest)
                return "removed" if removed else "not_registered"

            manifest = _open_matching_manifest(stack, files, path, payload, required=bool(rows))
            try:
                binary = stack.enter_context(files.open(helper, exact=True, locked=True))
            except FileNotFoundError:
                binary = None
            if binary is not None:
                _preview_binary(helper)
            if action == "inspect":
                return "registered" if binary is not None else "repairable"
            if rows and binary is not None:
                return "already_configured"
            if binary is None:
                verified_package = _preview_binary(source)
                binary = stack.enter_context(files.publish(folder, helper, verified_package,
                                                           max_bytes=_PREVIEW_HOST_LIMIT))
            if rows:
                if entries() != rows:
                    raise _Conflict
                for handle, name in ((folder, folder_path), (binary, helper), (manifest, path)):
                    files.check_name(handle, name)
                return "repaired"
            if manifest is None:
                manifest = stack.enter_context(files.publish(folder, path, payload))

            def before_commit():
                if entries():
                    raise _Conflict
                for handle, name in ((folder, folder_path), (binary, helper), (manifest, path)):
                    files.check_name(handle, name)

            _write_registration(files, winreg, _host_key(primary), path, before_commit)
            return "configured"
    except _Conflict:
        return "conflict"
    except _UntrustedHelper:
        return "package_untrusted"
    except FileNotFoundError:
        return "package_missing"
    except (OSError, ImportError, AttributeError, ValueError):
        return "unavailable"
