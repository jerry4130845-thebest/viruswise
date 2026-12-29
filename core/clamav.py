"""Offline ClamAV CLI adapter for 64-bit Windows (ClamAV 1.5.5).

An administrator must provision a patched official x64 distribution and signed CVDs
under the OS's real Program Files directory. Deployment into the protected
location is the executable trust decision; this module does not establish the
publisher cryptographically, install ClamAV, update, quarantine or fall back.
"""

import codecs
import hashlib
import math
import ntpath
import os
import re
import shutil
import sqlite3
import stat
import struct
import subprocess
import time
import uuid
from collections import Counter
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone

_MAX_ENTRIES = 4096  # protected installation tree, not scan coverage
_BATCH_FILES = 1024
_BATCH_DIRECTORIES = 1024
_MAX_BATCHES = 65536
_INVENTORY_PAGES = 262144  # 1 GiB in the task-private scratch directory
_MAX_INVENTORY_ENTRIES = 8_000_000  # visits, including skipped and repeated entries
_SKIP_EXAMPLES = 32
_MAX_DIR_DEPTH = 128
_MIB = 1024 * 1024
_MAX_FILE = 1024 * _MIB
_NORMAL_SCAN_MIB = 1024
_ARCHIVE_SCAN_MIB = 1536  # initial ClamAV aggregate scan limit per archive, not a disk quota
_MAX_BATCH_BYTES = 4 * _MAX_FILE
_BATCH_BYTES_FLOOR = 64 * _MIB
_BATCH_FILES_FLOOR = 128
_MAX_OUTPUT = 2 * 1024 * 1024
_MAX_PROCESS_MEMORY = 2 * 1024 * 1024 * 1024
_MAX_THREATS = 256
_ENGINE_VERSION = "1.5.5"
_DATABASES = ("main.cvd", "daily.cvd", "bytecode.cvd")
_SUMMARY = {
    "Known viruses": "known_viruses", "Scanned directories": "scanned_directories",
    "Scanned files": "scanned_files", "Infected files": "infected_files",
    "Total errors": "errors",
}
_MESSAGES = {
    "bad_deadline": "扫描时限无效",
    "unsupported_platform": "ClamAV 需要原生 Windows x64",
    "untrusted_installation": "无法验证 Program Files 中的 ClamAV 安装",
    "missing_database": "缺少官方病毒库或分离签名",
    "invalid_database": "病毒库加载或签名校验失败",
    "incompatible_engine": "需要官方 ClamAV 1.5.5 Windows x64 引擎",
    "setup_error": "无法在 Windows 安全限制下启动 ClamAV",
    "target_unreadable": "无法安全读取目标",
    "cancelled": "已取消 · 保留已扫描结果",
    "timeout": "扫描超时",
    "quick_timeout": "快扫线程持续超时，未完成的文件请另行检查",
    "output_limit": "ClamAV 输出超限",
    "engine_error": "ClamAV 未确认完整覆盖",
    "empty_target": "没有可扫描的文件",
    "batch_limit": "扫描批次超限",
    "target_changed": "扫描目标发生变化",
    "archive_cleanup_error": "无法清理本次扫描的临时解包目录",
    "archive_setup_error": "无法安全建立临时解包目录",
    "archive_declined": "未授权扫描归档",
    "archive_authorization_error": "无法确认归档扫描授权",
    "archive_limit": "归档或内容超过引擎扫描限制",
    "broken_content": "内容损坏或引擎无法完整解析",
    "encrypted": "文件或内容已加密",
    "file_size_limit": "文件超过 1 GiB",
    "too_small_to_scan": "文件不超过 5 字节，引擎不扫描",
    "unreadable_or_unsafe_entry": "条目无法安全读取（权限、链接或类型不受支持）",
    "directory_limit": "目录深度超限",
    "unsupported_volume_mount": "不支持无盘符的卷挂载点",
    "volume_enumeration_error": "无法完整枚举卷挂载点",
    "inventory_limit": "清点达到安全上限，未建立完整清单",
    "inventory_storage_error": "无法安全读写本次扫描清单",
    "incomplete_coverage": "引擎输出未确认全部清单项",
    "engine_unreadable": "引擎无法读取文件",
    "engine_oom": "病毒引擎分配内存失败，未完成扫描",
    "engine_errors": "引擎报告扫描错误",
    "engine_diagnostic": "引擎报告未识别的诊断",
    "invalid_output": "引擎输出无效或截断",
    "database_error": "引擎报告病毒库校验或加载错误",
    "threat_limit": "命中明细达到显示上限",
    "unfinished_batch": "已列入批次但未完成扫描",
}


class _Stop(Exception):
    def __init__(self, status, issue):
        super().__init__(issue)
        self.status, self.issue = status, issue


def _check(deadline, cancel_event):
    if cancel_event is not None and cancel_event.is_set():
        raise _Stop("cancelled", "cancelled")
    if time.monotonic() >= deadline:
        raise _Stop("timeout", "timeout")


def _path(value):
    """No UNC/devices/ADS, DOS pseudo-files, dot components, or ambiguous names."""
    value = os.fspath(value)
    if not isinstance(value, str):
        raise ValueError("expected a Unicode path")
    value = value.replace("/", "\\")
    if not re.match(r"^[A-Za-z]:\\", value):
        raise ValueError("expected an absolute drive path")
    value = value[:2].upper() + value[2:]
    if len(value) > 3:
        value = value.rstrip("\\")
    if len(value.encode("utf-8")) > 1000:
        raise ValueError("path too long for ClamAV file-list framing")
    for part in value[3:].split("\\") if len(value) > 3 else ():
        if (not part or part.endswith((".", " ")) or any(ord(c) < 32 or c in '<>:"|?*' for c in part)
                or re.fullmatch(r"(?i:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])",
                                part.split(".", 1)[0].rstrip(" "))):
            raise ValueError("ambiguous Windows path")
    return value


def _below(path, parent):
    return ntpath.normcase(path).startswith(ntpath.normcase(parent.rstrip("\\") + "\\"))


def _chain(path):
    return (*reversed(tuple(_parents(path))), path)


def _parents(path):
    while ntpath.dirname(path) != path:
        path = ntpath.dirname(path)
        yield path


class _Windows:
    """Native APIs are loaded only on demand, using System32 search semantics."""

    def __init__(self):
        import ctypes as c
        from ctypes import wintypes as w

        self.c, self.w = c, w
        self.kernel, self.advapi, self.shell, self.ole = (
            c.WinDLL(name, use_last_error=True, winmode=0x800)
            for name in ("kernel32.dll", "advapi32.dll", "shell32.dll", "ole32.dll")
        )
        self.nt = c.WinDLL("ntdll.dll", winmode=0x800)
        H, D, B, P, S, U = w.HANDLE, w.DWORD, w.BOOL, c.c_void_p, w.LPCWSTR, c.c_size_t
        # GetFileInformationByHandle and CreateProcessW use structures below.
        for dll, entries in (
            (self.kernel, (
                ("CreateFileW", H, (S, D, D, P, D, D, H)),
                ("CloseHandle", B, (H,)), ("GetFileType", D, (H,)),
                ("GetCurrentProcess", H, ()),
                ("DuplicateHandle", B, (H, H, H, P, D, B, D)),
                ("GetFileInformationByHandle", B, (H, P)),
                ("GetFileInformationByHandleEx", B, (H, c.c_int, P, D)),
                ("GetLogicalDrives", D, ()),
                ("FindFirstVolumeW", H, (w.LPWSTR, D)),
                ("FindNextVolumeW", B, (H, w.LPWSTR, D)),
                ("FindVolumeClose", B, (H,)),
                ("GetVolumePathNamesForVolumeNameW", B, (S, w.LPWSTR, D, P)),
                ("GetFinalPathNameByHandleW", D, (H, w.LPWSTR, D, D)),
                ("GetVolumeInformationByHandleW", B, (H, P, D, P, P, P, w.LPWSTR, D)),
                ("QueryDosDeviceW", D, (S, w.LPWSTR, D)), ("GetDriveTypeW", D, (S,)),
                ("GetSystemWindowsDirectoryW", D, (w.LPWSTR, D)),
                ("GetNativeSystemInfo", None, (P,)), ("LocalFree", P, (P,)),
                ("CreateDirectoryW", B, (S, P)),
                ("GlobalMemoryStatusEx", B, (P,)),
                ("SetFileInformationByHandle", B, (H, c.c_int, P, D)),
                ("CreateJobObjectW", H, (P, S)), ("SetInformationJobObject", B, (H, D, P, D)),
                ("AssignProcessToJobObject", B, (H, H)), ("TerminateProcess", B, (H, D)),
                ("ResumeThread", D, (H,)), ("WaitForSingleObject", D, (H, D)),
                ("GetExitCodeProcess", B, (H, P)),
                ("CreatePipe", B, (P, P, P, D)), ("SetHandleInformation", B, (H, D, D)),
                ("PeekNamedPipe", B, (H, P, D, P, P, P)), ("ReadFile", B, (H, P, D, P, P)),
                ("InitializeProcThreadAttributeList", B, (P, D, D, P)),
                ("UpdateProcThreadAttribute", B, (P, D, U, P, U, P, P)),
                ("DeleteProcThreadAttributeList", None, (P,)),
                ("CreateProcessW", B, (S, w.LPWSTR, P, P, B, D, P, S, P, P)),
            )),
            (self.advapi, (
                ("GetSecurityInfo", D, (H, D, D, P, P, P, P, P)),
                ("ConvertSidToStringSidW", B, (P, P)), ("GetAce", B, (P, D, P)),
                ("ConvertStringSecurityDescriptorToSecurityDescriptorW", B, (S, D, P, P)),
            )),
            (self.nt, (
                ("NtCreateFile", c.c_long, (P, D, P, P, P, D, D, D, D, P, D)),
                ("RtlNtStatusToDosError", D, (c.c_long,)),
            )),
            (self.shell, (("SHGetKnownFolderPath", c.c_long, (P, D, H, P)),)),
            (self.ole, (("CoTaskMemFree", None, (P,)),)),
        ):
            for name, restype, args in entries:
                fn = getattr(dll, name)
                fn.restype, fn.argtypes = restype, args

        class FileInfo(c.Structure):
            _fields_ = [("attributes", D), ("creation", w.FILETIME), ("access", w.FILETIME),
                        ("modified", w.FILETIME), ("serial", D), ("size_hi", D), ("size_lo", D),
                        ("links", D), ("id_hi", D), ("id_lo", D)]

        class Security(c.Structure):
            _fields_ = [("length", D), ("descriptor", P), ("inherit", B)]

        self.FileInfo, self.Security = FileInfo, Security

    def require(self, success):
        if not success:
            raise self.c.WinError(self.c.get_last_error())

    def x64(self):
        # SYSTEM_INFO starts with a WORD processor architecture; AMD64 == 9.
        info = self.c.create_string_buffer(64)
        self.kernel.GetNativeSystemInfo(info)
        return struct.calcsize("P") == 8 and struct.unpack_from("<H", info)[0] == 9

    def memory_headroom(self):
        # Windows already counts reclaimable standby pages in avail_phys.
        c = self.c
        class MemoryStatus(c.Structure):
            _fields_ = [("length", self.w.DWORD), ("load", self.w.DWORD),
                        ("total_phys", c.c_ulonglong), ("avail_phys", c.c_ulonglong),
                        ("total_page", c.c_ulonglong), ("avail_page", c.c_ulonglong),
                        ("total_virtual", c.c_ulonglong), ("avail_virtual", c.c_ulonglong),
                        ("avail_extended", c.c_ulonglong)]
        status = MemoryStatus()
        status.length = c.sizeof(status)
        if self.kernel.GlobalMemoryStatusEx(c.byref(status)):
            return status.avail_phys, status.avail_page
        return 0, 0

    def available_memory(self):
        return min(self.memory_headroom())  # keep conservative inventory batch limits

    def program_files(self):
        return self.known_folder("6d809377-6af0-444b-8957-a3773f02200e")

    def known_folder(self, folder_id):
        p = self.c.c_void_p()
        folder = self.c.create_string_buffer(uuid.UUID(folder_id).bytes_le)
        try:
            if self.shell.SHGetKnownFolderPath(folder, 0x4000, None, self.c.byref(p)) != 0 or not p:
                raise OSError("Cannot resolve Windows known folder")
            return _path(self.c.wstring_at(p))
        finally:
            self.ole.CoTaskMemFree(p)

    def windows_dir(self):
        buf = self.c.create_unicode_buffer(1024)
        n = self.kernel.GetSystemWindowsDirectoryW(buf, len(buf))
        self.require(0 < n < len(buf))
        return _path(buf.value)

    def volume(self, root):
        buf = self.c.create_unicode_buffer(256)
        if (self.kernel.GetDriveTypeW(root) != 3
                or not self.kernel.QueryDosDeviceW(root[:2], buf, len(buf))
                or not re.fullmatch(r"\\Device\\HarddiskVolume[0-9]+", buf.value, re.I)):
            raise ValueError("not a fixed, directly mapped local volume")
        return buf.value

    def fixed_roots(self, check):
        """Enumerate drive letters only; do not touch remote/removable paths."""
        mask = self.kernel.GetLogicalDrives()
        self.require(mask)
        for n in range(26):
            if mask & (1 << n):
                check()
                root = chr(ord("A") + n) + ":\\"
                if self.kernel.GetDriveTypeW(root) in (0, 1, 3):
                    # QueryDosDevice + handle validation separate real fixed
                    # roots from unknown, stale or redirected mappings.
                    yield root

    def folder_mounts(self, check):
        """Report fixed volumes mounted only at junctions, without opening them."""
        c, k = self.c, self.kernel
        name = c.create_unicode_buffer(64)
        h = k.FindFirstVolumeW(name, len(name))
        if h == c.c_void_p(-1).value:
            if c.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                self.require(False)
            return
        try:
            # Reused and bounded even on systems with many mount aliases.
            names = c.create_unicode_buffer(32768)
            size = self.w.DWORD()
            while True:
                check()
                guid = name.value
                if k.GetDriveTypeW(guid) == 3:
                    if k.GetVolumePathNamesForVolumeNameW(guid, names, len(names), c.byref(size)):
                        paths = names[:size.value].rstrip("\0").split("\0")
                        if paths[0] and not any(re.fullmatch(r"[A-Za-z]:\\", p) for p in paths):
                            yield paths[0]
                    else:
                        # Cannot establish what is mounted under this GUID.
                        yield guid
                if not k.FindNextVolumeW(h, name, len(name)):
                    if c.get_last_error() != 18:
                        self.require(False)
                    return
        finally:
            k.FindVolumeClose(h)

    def identity(self, handle, info):
        """Versioned physical ID. An unsupported query means rescan, not skip."""
        c = self.c
        ident = c.create_string_buffer(24)  # FILE_ID_INFO (serial + 128-bit ID)
        basic = c.create_string_buffer(40)  # FILE_BASIC_INFO (includes ChangeTime)
        if (self.kernel.GetFileInformationByHandleEx(handle, 18, ident, len(ident))
                and self.kernel.GetFileInformationByHandleEx(handle, 0, basic, len(basic))):
            created, _, modified, changed = struct.unpack_from("<4q", basic.raw)
            if any(ident.raw[8:]) and changed:
                return ident.raw, created, modified, changed, _size(info)
        return None

    def info(self, handle):
        info = self.FileInfo()
        self.require(self.kernel.GetFileInformationByHandle(handle, self.c.byref(info)))
        return info

    def read_prefix(self, handle):
        # Fresh synchronous handles have offset zero; no path reopen or decoder.
        c = self.c
        buf = c.create_string_buffer(512)
        n = self.w.DWORD()
        self.require(self.kernel.ReadFile(handle, buf, len(buf), c.byref(n), None))
        return buf.raw[:n.value]

    @contextmanager
    def file_descriptor(self, handle):
        # os.fstat must describe the same object as the Win32 pin, not a
        # second open by name. The CRT owns only this noninheritable duplicate.
        import msvcrt

        process = self.kernel.GetCurrentProcess()
        duplicate = self.w.HANDLE()
        self.require(self.kernel.DuplicateHandle(process, handle, process, self.c.byref(duplicate), 0, False, 2))
        try:
            fd = msvcrt.open_osfhandle(duplicate.value, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            self.kernel.CloseHandle(duplicate)
            raise
        try:
            yield fd
        finally:
            os.close(fd)

    def lock(self, path, volume, stack, *, trusted=False, directory=None, data=True,
             publish_parent=False, require_single_link=True):
        # OPEN_REPARSE_POINT, BACKUP_SEMANTICS, OPEN_NO_RECALL. Never share DELETE;
        # never share writes for payload files. Parent handles are kept open.
        if publish_parent and not (trusted and directory is True):
            raise ValueError("Publication requires trusted directory handles")
        # Permit publishing into a locked destination parent without sharing DELETE.
        access = (0x80000000 if data else 0x80) | (0x20000 if trusted else 0)
        h = self.kernel.CreateFileW("\\\\?\\" + path, access, 3 if publish_parent else 1,
                                    None, 3, 0x02300000, None)
        self.require(h != self.c.c_void_p(-1).value and bool(h))
        try:
            i = self.info(h)
            is_dir = bool(i.attributes & 0x10)
            if (self.kernel.GetFileType(h) != 1 or (directory is not None and directory != is_dir)
                    or i.attributes & (0x400 | 0x1000 | 0x40000 | 0x400000)):
                raise ValueError("reparse/offline/non-disk or unexpected file type")
            # In addition to rejecting junctions, reject device mappings that do
            # not actually resolve to the expected fixed volume and path.
            final = self.c.create_unicode_buffer(1024)
            n = self.kernel.GetFinalPathNameByHandleW(h, final, len(final), 2)  # VOLUME_NAME_NT
            self.require(0 < n < len(final))
            if ntpath.normcase(final.value.rstrip("\\")) != ntpath.normcase((volume + path[2:]).rstrip("\\")):
                raise ValueError("noncanonical path or changed volume")
            if len(path) == 3 and trusted:
                fs = self.c.create_unicode_buffer(32)
                self.require(self.kernel.GetVolumeInformationByHandleW(h, None, 0, None, None, None, fs, len(fs)))
                if fs.value != "NTFS":
                    raise ValueError("trusted paths must be on NTFS")
            if trusted:
                if not is_dir and require_single_link and i.links != 1:
                    raise ValueError("trusted file has multiple links")
                self.check_acl(h, root=len(path) == 3)
        except BaseException:
            self.kernel.CloseHandle(h)
            raise
        stack.callback(self.kernel.CloseHandle, h)
        # ClamAV canonicalizes paths using GetFinalPathNameByHandleW as well.
        return h, i, path[:2] + (final.value[len(volume):] or "\\")

    def _sid(self, value):
        result = self.c.c_void_p()
        self.require(value and self.advapi.ConvertSidToStringSidW(value, self.c.byref(result)))
        try:
            return self.c.wstring_at(result.value)
        finally:
            self.kernel.LocalFree(result)

    def check_acl(self, handle, *, root=False):
        """Fail closed on null DACL, nonprivileged owners and unknown ACEs."""
        c = self.c
        admins = {"S-1-5-18", "S-1-5-32-544",  # SYSTEM, BUILTIN\Administrators
                  "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}  # TrustedInstaller
        owner, dacl, sd = c.c_void_p(), c.c_void_p(), c.c_void_p()
        error = self.advapi.GetSecurityInfo(handle, 1, 5, c.byref(owner), None,
                                            c.byref(dacl), None, c.byref(sd))
        try:
            if error:
                raise c.WinError(error)
            if self._sid(owner) not in admins or not dacl:
                raise ValueError("untrusted owner or missing ACL")
            _, _, _, count, _ = struct.unpack("<BBHHH", c.string_at(dacl, 8))
            # All mutation, including append/replace, EA/attributes (reparse),
            # deleting children, and rewriting security. Root may let Users
            # create unrelated sibling dirs (Windows defaults); never delete.
            mutation = 0x500D0156 if not root else 0x500D0152
            for index in range(count):
                ace = c.c_void_p()
                self.require(self.advapi.GetAce(dacl, index, c.byref(ace)))
                kind, flags, size, mask = struct.unpack("<BBHI", c.string_at(ace, 8))
                if flags & 8 or kind in (1, 6, 10, 12):  # inherit-only or deny
                    continue
                if kind != 0 or size < 16:
                    raise ValueError("unsupported ACL entry")
                if mask & mutation and self._sid(ace.value + 8) not in admins:
                    raise ValueError("ordinary principals can mutate a trusted path")
        finally:
            self.kernel.LocalFree(sd)

    @contextmanager
    def security_attributes(self, sddl):
        c = self.c
        sd = c.c_void_p()
        self.require(self.advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, c.byref(sd), None))
        try:
            yield c.byref(self.Security(c.sizeof(self.Security), sd, False))
        finally:
            self.kernel.LocalFree(sd)

    @contextmanager
    def scratch(self, program_files):
        # Atomically install a private DACL; do not use user TEMP or inherited
        # world-readable permissions for archive scratch / target lists.
        path = program_files + "\\VirusWise-ClamAV-" + uuid.uuid4().hex
        with self.security_attributes("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") as attrs:
            self.require(self.kernel.CreateDirectoryW(path, attrs))
        try:
            yield path
        finally:
            # Python 3.8+ rmtree on Windows does not descend into junctions.
            shutil.rmtree(path)

    @contextmanager
    def _scratch_entry(self, parent, name, *, descriptor=None):
        """Atomically create the root or pin one child relative to its parent."""
        c, w = self.c, self.w

        class UnicodeName(c.Structure):
            _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("buffer", c.c_void_p)]

        class Attributes(c.Structure):
            _fields_ = [("length", w.ULONG), ("root", w.HANDLE), ("name", c.c_void_p),
                        ("attributes", w.ULONG), ("descriptor", c.c_void_p), ("qos", c.c_void_p)]

        # Never pass a path, only a single component from our UUID or NTFS.
        if not name or name in (".", "..") or any(i in name for i in ("\\", "/", ":", "\0")):
            raise ValueError("invalid scratch entry")
        encoded = name.encode("utf-16-le", "surrogatepass")
        raw = c.create_string_buffer(encoded + b"\0\0")
        un = UnicodeName(len(encoded), len(encoded) + 2, c.addressof(raw))
        obj = Attributes(c.sizeof(Attributes), parent, c.addressof(un), 0, descriptor, None)
        io = (c.c_void_p * 2)()
        handle = w.HANDLE()
        create = descriptor is not None
        # LIST_DIRECTORY on the created root, READ_ATTRIBUTES, READ_CONTROL,
        # SYNCHRONIZE, DELETE; no FILE_SHARE_DELETE or FILE_SHARE_WRITE.
        # FILE_OPEN_REPARSE_POINT + FILE_SYNCHRONOUS_IO_NONALERT.
        status = self.nt.NtCreateFile(c.byref(handle), 0x130080 | int(create), c.byref(obj),
                                      io, None, 0, 1, 2 if create else 1,
                                      0x200020 | int(create), None, 0)
        if status < 0:
            raise c.WinError(self.nt.RtlNtStatusToDosError(status))
        try:
            yield handle.value
        finally:
            self.kernel.CloseHandle(handle)

    def _erase_scratch(self, handle, guid_path):
        # Read attributes from the pinned object. Never descend through any
        # reparse tag, chmod extracted files, or reopen objects to delete them.
        attrs = self.info(handle).attributes
        if attrs & 0x410 == 0x10:
            # Close the enumeration before removing its directory. Use the
            # volume GUID path (not a potentially rebound DOS drive letter).
            with os.scandir(guid_path) as entries:
                for entry in entries:
                    with self._scratch_entry(handle, entry.name) as child:
                        self._erase_scratch(child, ntpath.join(guid_path, entry.name))
        flags = self.w.DWORD(0x13)  # DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE
        self.require(self.kernel.SetFileInformationByHandle(handle, 21, self.c.byref(flags),
                                                           self.c.sizeof(flags)))

    @contextmanager
    def extraction_scratch(self, check, issues, *, interactive=False, parent=None):
        if parent is None:
            from utils.storage_paths import temp_override
            parent = temp_override()
        if not parent:
            local = self.known_folder("f1b32785-6fba-4fcf-9d55-7b8e7f157091")  # FOLDERID_LocalAppData
            parent = ntpath.join(local, "Temp")
        parent = _path(parent)
        name = "VirusWise-ClamAV-" + uuid.uuid4().hex
        path = _path(ntpath.join(parent, name))
        with ExitStack() as dirs:
            volume = self.volume(parent[:3])
            # A user-owned parent may grant DELETE_CHILD even when the target
            # has a protected DACL. Pin every ancestor without DELETE sharing.
            for part in _chain(parent):
                check()
                h, _, _ = self.lock(part, volume, dirs, directory=True)
            c, k = self.c, self.kernel
            fs = c.create_unicode_buffer(32)
            self.require(k.GetVolumeInformationByHandleW(h, None, 0, None, None, None, fs, len(fs)))
            if fs.value != "NTFS":
                raise ValueError("extraction scratch must be on NTFS")
            descriptor = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
            if interactive:
                import win32api, win32con, win32security
                token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
                try:
                    sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
                    elevated = win32security.GetTokenInformation(token, win32security.TokenElevation)
                finally:
                    token.Close()
                if elevated or not re.fullmatch(r"S-1-5-21(?:-[0-9]+){4}", sid):
                    raise ValueError("interactive scratch requires a non-elevated user")
                descriptor = f"O:{sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})"
            with self.security_attributes(descriptor) as attrs:
                sd = c.cast(attrs, c.POINTER(self.Security)).contents.descriptor
                root = dirs.enter_context(self._scratch_entry(h, name, descriptor=sd))
            guid = c.create_unicode_buffer(1024)
            # Capture the path from the handle. Even if this lookup fails,
            # deletion of the still-empty root uses the root handle alone.
            guid_path = None
            try:
                if not interactive:
                    self.check_acl(root)
                actual = c.create_unicode_buffer(1024)
                n = k.GetFinalPathNameByHandleW(root, actual, len(actual), 2)
                self.require(0 < n < len(actual))
                if ntpath.normcase(actual.value) != ntpath.normcase(volume + path[2:]):
                    raise ValueError("unexpected extraction scratch identity")
                n = k.GetFinalPathNameByHandleW(root, guid, len(guid), 1)
                self.require(0 < n < len(guid))
                guid_path = guid.value
                check()
                yield path
            finally:
                try:
                    if guid_path is None:
                        flags = self.w.DWORD(0x13)
                        self.require(k.SetFileInformationByHandle(root, 21, c.byref(flags), c.sizeof(flags)))
                    else:
                        self._erase_scratch(root, guid_path)
                except (OSError, ValueError, RecursionError):
                    # Never fall back to path-based deletion after an unsafe or
                    # failed cleanup, and don't hide scan/cancel progress.
                    issues.add("archive_cleanup_error")

    def run(self, exe, args, cwd, deadline, cancel_event, *, on_output=None, extraction=False):
        """Launch suspended, contain before executing, and drain a bounded pipe."""
        c, w, k = self.c, self.w, self.kernel
        D, H, P, U = w.DWORD, w.HANDLE, c.c_void_p, c.c_size_t

        class BasicLimits(c.Structure):
            _fields_ = [("per_process_time", c.c_longlong), ("job_time", c.c_longlong), ("flags", D),
                        ("min_ws", U), ("max_ws", U), ("active", D), ("affinity", U),
                        ("priority", D), ("scheduling", D)]

        class ExtendedLimits(c.Structure):
            _fields_ = [("basic", BasicLimits), ("io", c.c_ulonglong * 6), ("process_memory", U),
                        ("job_memory", U), ("peak_process_memory", U), ("peak_job_memory", U)]

        class Startup(c.Structure):
            _fields_ = [("size", D), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                        ("x", D), ("y", D), ("xsize", D), ("ysize", D), ("xchars", D), ("ychars", D),
                        ("fill", D), ("flags", D), ("show", w.WORD), ("reserved2_size", w.WORD),
                        ("reserved2", P), ("stdin", H), ("stdout", H), ("stderr", H), ("attributes", P)]

        class Process(c.Structure):
            _fields_ = [("process", H), ("thread", H), ("pid", D), ("tid", D)]

        _check(deadline, cancel_event)
        proc, read, write, input_read, input_write = Process(), H(), H(), H(), H()
        output = bytearray()
        job = None
        attributes = None
        try:
            job = k.CreateJobObjectW(None, None)
            self.require(job)
            limits = ExtendedLimits()
            limits.basic.flags = 0x2000 | 0x100 | 0x8  # KILL_ON_JOB_CLOSE, PROCESS_MEMORY, ACTIVE_PROCESS
            limits.basic.active, limits.process_memory = 1, _MAX_PROCESS_MEMORY
            self.require(k.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits)))
            self.require(k.CreatePipe(c.byref(read), c.byref(write), None, 65536))
            self.require(k.CreatePipe(c.byref(input_read), c.byref(input_write), None, 4096))
            k.CloseHandle(input_write)
            input_write = H()
            self.require(k.SetHandleInformation(write, 1, 1))
            self.require(k.SetHandleInformation(input_read, 1, 1))
            size = U()
            k.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
            self.require(size.value)
            storage = c.create_string_buffer(size.value)
            self.require(k.InitializeProcThreadAttributeList(storage, 2, 0, c.byref(size)))
            attributes = storage
            handles = (H * 2)(write, input_read)
            self.require(k.UpdateProcThreadAttribute(attributes, 0, 0x20002, handles, c.sizeof(handles), None, None))
            # IMAGE_LOAD_NO_REMOTE, NO_LOW_LABEL, PREFER_SYSTEM32 (Win10+).
            mitigation = c.c_ulonglong((1 << 52) | (1 << 56) | (1 << 60))
            self.require(k.UpdateProcThreadAttribute(attributes, 0, 0x20007, c.byref(mitigation),
                                                     c.sizeof(mitigation), None, None))
            startup = Startup()
            startup.size, startup.flags = c.sizeof(startup), 0x100  # STARTF_USESTDHANDLES
            startup.stdin, startup.stdout, startup.stderr = input_read.value, write.value, write.value
            startup.attributes = c.addressof(attributes)
            windows = self.windows_dir()
            # Nothing inherited: no PATH, user current directory, OpenSSL
            # overlays/providers, proxy variables or ClamAV config overrides.
            env = c.create_unicode_buffer(
                f"OPENSSL_CONF={cwd}\\openssl.cnf\0SystemRoot={windows}\0TEMP={cwd}\0TMP={cwd}\0WINDIR={windows}\0\0")
            cmd = c.create_unicode_buffer(subprocess.list2cmdline([exe, *args]))
            _check(deadline, cancel_event)
            # CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | UNICODE_ENVIRONMENT | SUSPENDED.
            self.require(k.CreateProcessW(exe, cmd, None, None, True, 0x08080404, env, ntpath.dirname(exe),
                                         c.byref(startup), c.byref(proc)))
            k.CloseHandle(write)
            write = H()
            self.require(k.AssignProcessToJobObject(job, proc.process))
            _check(deadline, cancel_event)
            self.require(k.ResumeThread(proc.thread) != 0xFFFFFFFF)
            while True:
                _check(deadline, cancel_event)
                available = D()
                if not k.PeekNamedPipe(read, None, 0, None, c.byref(available), None):
                    if c.get_last_error() != 109:  # ERROR_BROKEN_PIPE: writer closed
                        self.require(False)
                if available.value:
                    if len(output) + available.value > _MAX_OUTPUT:
                        return None, bytes(output), "output_limit"
                    chunk = c.create_string_buffer(available.value)
                    n = D()
                    self.require(k.ReadFile(read, chunk, len(chunk), c.byref(n), None))
                    data = chunk.raw[:n.value]
                    output.extend(data)
                    if on_output is not None and on_output(data):
                        on_output = None  # no further progress parsing is needed
                    continue
                wait = k.WaitForSingleObject(proc.process, 0)
                if wait == 0:
                    # Recheck availability after observing exit, to close the
                    # race between an empty peek and the process's final write.
                    if k.PeekNamedPipe(read, None, 0, None, c.byref(available), None) and available.value:
                        continue
                    code = D()
                    self.require(k.GetExitCodeProcess(proc.process, c.byref(code)))
                    return code.value, bytes(output), None
                self.require(wait == 258)  # WAIT_TIMEOUT
                time.sleep(min(0.025, max(0.0, deadline - time.monotonic())))
        except _Stop as e:
            return None, bytes(output), e.issue
        finally:
            if proc.process:
                # Also kills a suspended process if assigning the job failed.
                if k.WaitForSingleObject(proc.process, 0) != 0:
                    k.TerminateProcess(proc.process, 1)
            if job:
                k.CloseHandle(job)
            if proc.process:
                # Extraction and reused worker slots must outlive all child
                # operations, including asynchronous termination.
                k.WaitForSingleObject(proc.process, 0xFFFFFFFF if extraction else 1000)
            if attributes is not None:
                k.DeleteProcThreadAttributeList(attributes)
            for handle in (proc.thread, proc.process, read, write, input_read, input_write):
                if handle:
                    k.CloseHandle(handle)


def _size(info):
    return (info.size_hi << 32) | info.size_lo


def _snapshot(info):
    return (info.modified.dwHighDateTime, info.modified.dwLowDateTime,
            info.attributes, info.serial, info.id_hi, info.id_lo, _size(info))


def _dir_chain(win, path, stack, check, trusted=False, *, publish_parent=False):
    vol = win.volume(path[:3])
    for entry in _chain(path):
        check()
        if publish_parent:
            win.lock(entry, vol, stack, trusted=trusted, directory=True, publish_parent=True)
        else:
            win.lock(entry, vol, stack, trusted=trusted, directory=True)
    return vol


def _is_directory(entry):
    # Read directory listing metadata without following links. The subsequent
    # handle open must still match the tentative classification.
    return entry.is_dir(follow_symlinks=False)


def _windows_path(path):
    return "\\\\?\\" + path


def _trusted_engine(win, root, engine, stack, check):
    if not _below(engine, root):
        raise ValueError("engine outside Program Files")
    vol = _dir_chain(win, engine, stack, check, trusted=True)
    exe = ntpath.join(engine, "clamscan.exe")
    pending = [engine]
    count = 0
    found = False
    # Inspect the package, including side-by-side DLLs, provider and manifest
    # directories. All package directory ACLs must also reject ordinary adds.
    while pending:
        directory = pending.pop()
        with os.scandir(_windows_path(directory)) as entries:
            for item in entries:
                check()
                count += 1
                if count > _MAX_ENTRIES:
                    raise ValueError("installation tree too large")
                path = _path(ntpath.join(directory, item.name))
                is_dir = _is_directory(item)
                win.lock(path, vol, stack, trusted=True, directory=is_dir)
                if is_dir:
                    pending.append(path)
                elif ntpath.normcase(path) == ntpath.normcase(exe):
                    exe, found = path, True
    if not found:
        raise FileNotFoundError("clamscan.exe")
    with open(_windows_path(exe), "rb") as stream:
        mz = stream.read(64)
        if len(mz) != 64 or mz[:2] != b"MZ":
            raise _Stop("unavailable", "incompatible_engine")
        stream.seek(struct.unpack_from("<I", mz, 60)[0])
        if stream.read(6) != b"PE\0\0\x64\x86":
            raise _Stop("unavailable", "incompatible_engine")
    certs = ntpath.join(engine, "certs")
    win.lock(ntpath.join(certs, "clamav.crt"), vol, stack, trusted=True, directory=False)
    return exe, certs


def _trusted_databases(win, root, folder, stack, check):
    if not _below(folder, root):
        raise ValueError("database directory outside Program Files")
    try:
        vol = _dir_chain(win, folder, stack, check, trusted=True)
    except FileNotFoundError as exc:
        raise _Stop("unavailable", "missing_database") from exc
    databases, metadata = [], {}
    for name in _DATABASES:
        check()
        db = ntpath.join(folder, name)
        # Never allow a sibling CLD to replace a selected signed CVD.
        # Open directly: access denied is not evidence of absence.
        try:
            win.lock(db[:-2] + "ld", vol, stack, directory=False, data=False)
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            raise _Stop("unavailable", "invalid_database") from exc
        else:
            raise _Stop("unavailable", "invalid_database")
        try:
            win.lock(db, vol, stack, trusted=True, directory=False)
        except FileNotFoundError as exc:
            raise _Stop("unavailable", "missing_database") from exc
        try:
            with open(_windows_path(db), "rb") as stream:
                header = stream.read(512)
            fields = header.rstrip(b" \n\r").split(b":")
            if (len(header) != 512 or len(fields) != 9 or fields[0] != b"ClamAV-VDB"
                    or not all(re.fullmatch(rb"[0-9]{1,10}", fields[i]) for i in (2, 3, 4, 8))
                    or not re.fullmatch(rb"[0-9a-fA-F]{32}", fields[5]) or not fields[6]):
                raise ValueError("bad CVD header")
            metadata[name] = {"version": int(fields[2]), "build_time": datetime.fromtimestamp(
                int(fields[8]), timezone.utc).isoformat()}
        except (OSError, ValueError, OverflowError) as exc:
            raise _Stop("unavailable", "invalid_database") from exc
        signature = ntpath.join(folder, f"{name[:-4]}-{metadata[name]['version']}.cvd.sign")
        try:
            win.lock(signature, vol, stack, trusted=True, directory=False)
        except FileNotFoundError as exc:
            raise _Stop("unavailable", "missing_database") from exc
        databases.append(db)
    # These metadata fields are returned only after the scanning CLI verifies
    # each CVD's signature and the associated contents during cl_load().
    return databases, metadata


def _eligible(info):
    if info.attributes & 0x4000:  # EFS
        return "encrypted"
    if _size(info) > _MAX_FILE:
        return "file_size_limit"
    if _size(info) <= 5:  # cl_scandesc_callback does not scan these bytes
        return "too_small_to_scan"
    return None


_ARCHIVE_SUFFIXES = frozenset({
    ".zip", ".zipx", ".rar", ".7z", ".tar", ".tgz", ".tbz", ".tbz2", ".txz", ".tzst",
    ".gz", ".gzip", ".bz2", ".xz", ".zst", ".cab", ".arj", ".lha", ".lzh", ".cpio",
    ".apk", ".jar", ".war", ".ear", ".nupkg", ".whl", ".msix", ".appx", ".deb", ".rpm",
    ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp", ".epub",
})
_ARCHIVE_MAGICS = (
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c",
    b"\x1f\x8b\x08", b"BZh", b"\xfd7zXZ\0", b"\x28\xb5\x2f\xfd", b"MSCF", b"\x60\xea",
    b"070701", b"070702", b"070707", b"!<arch>\n", b"\xed\xab\xee\xdb",
)


def _has_archive_magic(prefix):
    return (prefix.startswith(_ARCHIVE_MAGICS) or prefix[257:262] == b"ustar"
            or prefix[2:5] in (b"-lh", b"-lz") and prefix[6:7] == b"-")


def _archive_candidate(path, prefix):
    # Never let a filename hide a recognized archive. Treat known suffixes
    # conservatively too (e.g. ZIP variants with a leading stub).
    return _has_archive_magic(prefix) or ntpath.splitext(path)[1].lower() in _ARCHIVE_SUFFIXES


def _batch_budgets(available):
    # This limits queued logical input, not the engine's working set. Available
    # physical/commit memory influences batch dimensions, never eligibility.
    return (min(_BATCH_FILES, max(_BATCH_FILES_FLOOR, available // (4 * _MIB))),
            min(_MAX_BATCH_BYTES, max(_BATCH_BYTES_FLOOR, available // 4)))


_BATCH_FULL = object()


def _inventory(win, target, volume, check, skip, visit, excluded):
    """Depth-first stream: one directory iterator/handle per active level."""
    def walk(path, is_dir, depth):
        check()
        visit()
        if ntpath.normcase(path) in excluded:
            return  # our own private manifest and archive scratch, not input data
        unreadable = "target_unreadable" if depth == 0 else "unreadable_or_unsafe_entry"
        if is_dir is False:
            yield path
            return
        with ExitStack() as holder:
            try:
                h, info, canonical = win.lock(path, volume, holder, directory=is_dir)
            except (OSError, ValueError):
                skip(unreadable, path)
                return
            if not info.attributes & 0x10:
                yield canonical
                return
            if info.attributes & 0x4000:
                skip("encrypted", canonical)
                return
            if depth >= _MAX_DIR_DEPTH:
                skip("directory_limit", canonical)
                return
            try:
                entries = holder.enter_context(os.scandir(_windows_path(canonical)))
            except OSError:
                skip(unreadable, canonical)
                return
            while True:
                check()
                try:
                    item = next(entries, None)
                except OSError:
                    skip(unreadable, canonical)
                    break
                if item is None:
                    break
                try:
                    child = _path(ntpath.join(canonical, item.name))
                    child_is_dir = _is_directory(item)
                except (OSError, ValueError):
                    visit()
                    skip("unreadable_or_unsafe_entry", ntpath.join(canonical, item.name))
                    continue
                yield from walk(child, child_is_dir, depth + 1)
            if _changed(win, h, _snapshot(info)):
                skip("target_changed", canonical)

    with ExitStack() as parents:
        try:
            for parent in reversed(tuple(_parents(target))):
                check()
                win.lock(parent, volume, parents, directory=True)
        except (OSError, ValueError):
            skip("target_unreadable", target)
            return
        yield from walk(target, None, 0)


def _file_stamp(win, h, info):
    ident = win.identity(h, info)
    stamp = struct.pack("<7Q", *_snapshot(info))
    if ident is None:
        return stamp, None
    return stamp, struct.pack("<24s3qQ", *ident)


@contextmanager
def _inventory_store(scratch):
    # This is disposable task state, never resumed or shared. Keep both the
    # page cache and on-disk size bounded, without a rollback/WAL side file.
    with closing(sqlite3.connect(ntpath.join(scratch, "inventory.sqlite"), timeout=0)) as db:
        db.executescript(f"""
            PRAGMA page_size = 4096;
            PRAGMA max_page_count = {_INVENTORY_PAGES};
            PRAGMA cache_size = -4096;
            PRAGMA journal_mode = OFF;
            CREATE TABLE candidates (
                seq INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE, volume TEXT NOT NULL,
                stamp BLOB NOT NULL, identity BLOB, archive INTEGER NOT NULL
            );
            CREATE TABLE selected (seq INTEGER PRIMARY KEY, physical BLOB UNIQUE);
        """)
        yield db


class _Batch:
    """Pin all listed payloads AND ancestors until clamscan finishes."""

    def __init__(self):
        self.stack = ExitStack()
        self.directories, self.files = set(), {}
        self.bytes = 0
        self.file_limit, self.byte_limit = _batch_budgets(0)

    def clear(self):
        self.stack.close()
        self.directories.clear()
        self.files.clear()
        self.bytes = 0

    def add(self, win, candidate, volume, stamp, identity, check, *, archives):
        with ExitStack() as holder:
            dirs = set()
            for parent in reversed(tuple(_parents(candidate))):
                check()
                if parent not in self.directories:
                    win.lock(parent, volume, holder, directory=True)
                    dirs.add(parent)
            h, info, path = win.lock(candidate, volume, holder, directory=False)
            if (_path(path) != candidate or _file_stamp(win, h, info) != (stamp, identity)
                    or _eligible(info) or (not archives and _archive_candidate(path, win.read_prefix(h)))):
                return "target_changed"
            check()
            size = _size(info)
            if self.files and (len(self.files) >= self.file_limit or self.bytes + size > self.byte_limit
                               or len(self.directories) + len(dirs) > _BATCH_DIRECTORIES):
                return _BATCH_FULL
            # An eligible file larger than the aggregate budget runs alone.
            self.stack.enter_context(holder.pop_all())
            self.bytes += size
            self.directories.update(dirs)
            ident = win.identity(h, info)
            self.files[path] = h, _snapshot(info), (volume, ident) if ident is not None else None
            return None


_SCAN_OPTIONS = (
    "--stdout", "--nocerts", "--official-db-only=yes", "--bytecode-unsigned=no",
    "--allmatch=yes", "--disable-cache", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
    "--alert-encrypted=yes", "--alert-exceeds-max=yes", "--alert-broken=yes", "--alert-broken-media=yes",
    "--max-scantime=0",  # process deadline instead; internal timeout can silently assume clean
    f"--max-filesize={_MAX_FILE // _MIB}M", "--max-recursion=16", "--max-files=4096",
    "--pcre-max-filesize=192M", "--max-embeddedpe=192M", "--max-htmlnormalize=192M",
    "--max-htmlnotags=192M", "--max-scriptnormalize=192M", "--max-ziptypercg=192M",
)


_READ_ERROR = re.compile(r"(?i)\b(?:CL_)?ENOTREAD\b|can(?:not|'t) (?:read|open|access)|(?:read|open) error|permission denied|access (?:is )?denied")


# Restrict disposition to known flat input types. A root path in FOUND is
# not evidence that a container/member or unpacked executable was the hit.
_FLAT_TYPES = {"CL_TYPE_TEXT_ASCII", "CL_TYPE_TEXT_UTF8"}
_NON_TEXT_BYTES = re.compile(rb"[\x00-\x08\x0e-\x1f\x7f]")
_DISPOSITION_RECORDS = (
    (" FileHash: ", re.compile(r"([0-9a-fA-F]{64}) \(sha2-256\)")),
    (" FileType: ", re.compile(r"(CL_TYPE_[A-Z0-9_]{1,96})")),
)


# Ignore only ClamAV's age notice, never signature or load diagnostics.
_AGE_NOTICE = re.compile(
    rb'(?m)^(?:LibClamAV Warning: \*{50}\r?\n'
    rb'LibClamAV Warning: \*{3}  The virus database is older than 7 days!  \*{3}\r?\n'
    rb'LibClamAV Warning: \*{3}   Please update it as soon as possible\.    \*{3}\r?\n'
    rb'LibClamAV Warning: \*{50}|(?:LibClamAV Warning|WARNING): The virus database is older than 7 days!)\r?\n')


def _analyse(output, files, issues, statistics, *, skipped_paths=None, hit_paths=None, disposition=None):
    """Only match complete result records for independently inventoried paths."""
    expected = set(files)
    found, clean, threat_keys, threats = set(), set(), set(), []
    skipped_paths = skipped_paths if skipped_paths is not None else {}
    hit_paths = hit_paths if hit_paths is not None else set()
    records = ({}, {}) if disposition is not None else ()
    in_summary = False
    fields = {}
    engine_version = None
    if b"database is older than 7 days" in output:
        output = _AGE_NOTICE.sub(b"", output)
    for line in output.split(b"\n")[:-1]:  # last fragment may be a killed child's partial line
        try:
            line = line.removesuffix(b"\r").decode("utf-8")
        except UnicodeDecodeError:
            issues.add("invalid_output")
            continue
        if not line:
            continue
        if line == "----------- SCAN SUMMARY -----------":
            if in_summary:
                issues.add("invalid_output")
            in_summary = True
            continue
        key, sep, value = line.partition(": ")
        if in_summary:
            if sep and key in _SUMMARY and re.fullmatch(r"[0-9]{1,10}", value):
                field = _SUMMARY[key]
                if field in fields:
                    issues.add("invalid_output")
                fields[field] = int(value)
            elif sep and key == "Engine version" and value == _ENGINE_VERSION:
                if engine_version is not None:
                    issues.add("invalid_output")
                engine_version = value
            elif sep and key in ("Data scanned", "Data read", "Time", "Start Date", "End Date"):
                continue
            else:
                issues.add("engine_diagnostic")
            continue
        if sep and key in expected:
            if value == "OK":
                if key in clean or key in found or key in skipped_paths:
                    issues.add("invalid_output")
                clean.add(key)
                continue
            if value.endswith(" FOUND") and re.fullmatch(r"[A-Za-z0-9_.+@-]{1,256}", value[:-6]):
                name = value[:-6]
                if key in clean or (key in skipped_paths and skipped_paths[key] == "engine_unreadable"):
                    issues.add("invalid_output")
                found.add(key)
                if name.startswith("Heuristics.Encrypted."):
                    skipped_paths.setdefault(key, "encrypted")
                    issues.add("encrypted")
                elif name.startswith("Heuristics.Limits."):
                    skipped_paths.setdefault(key, "archive_limit")
                    issues.add("archive_limit")
                elif name.startswith("Heuristics.Broken.") or name.startswith("Heuristics.BrokenMedia"):
                    skipped_paths.setdefault(key, "broken_content")
                    issues.add("broken_content")
                else:
                    hit_paths.add(key)
                    if (key, name) not in threat_keys:
                        if len(threats) == _MAX_THREATS:
                            issues.add("threat_limit")
                        else:
                            threat_keys.add((key, name))
                            threats.append({"path": key, "name": name})
                continue
            if value.endswith(" ERROR") or value == "ERROR":
                if key in clean or key in found or key in skipped_paths:
                    issues.add("invalid_output")
                reason = "engine_unreadable" if _READ_ERROR.search(value) else "engine_errors"
                skipped_paths[key] = reason
                issues.add(reason)
                continue
        for candidates, (separator, pattern) in zip(records, _DISPOSITION_RECORDS):
            file, split, value = line.rpartition(separator)
            if split and file in expected:
                match = pattern.fullmatch(value)
                candidates[file] = match[1] if match and file not in candidates else None
                break
        else:
            candidates = None
        if candidates is not None:
            continue
        if line.startswith(("LibClamAV Error:", "ERROR:")) and re.search(
                r"(?i)database|(?:cli_)?cvd|(?:verify|verifying) (?:the )?(?:signature|integrity)", line):
            issues.add("database_error")
        elif line.startswith(("LibClamAV Error:", "ERROR:", "WARNING:")) and _READ_ERROR.search(line):
            issues.add("engine_unreadable")
        else:
            issues.add("engine_diagnostic")
    if output and not output.endswith(b"\n"):
        issues.add("invalid_output")
    if in_summary and "errors" not in fields:
        fields["errors"] = 0  # ClamAV omits Total errors when zero
    statistics.update(fields)
    if fields.get("errors"):
        issues.add("engine_errors")
    if records:
        hashes, types = records
        disposition.update((file, digest.lower()) for file, digest in hashes.items()
                           if digest is not None and types.get(file) in _FLAT_TYPES)
    return threats, found, clean, engine_version


def _status(exit_code, issues, statistics, found, clean, engine_version):
    if exit_code == 2 and "database_error" in issues:
        return "unavailable", "invalid_database"
    if exit_code not in (0, 1, 2):
        return "failed", "engine_error"
    if (exit_code == 2 or engine_version is None or not statistics["expected_files"]
            or not statistics["known_viruses"]
            or statistics["scanned_directories"] != 0
            or statistics["scanned_files"] != statistics["expected_files"]
            or statistics["infected_files"] != len(found)
            or len(found | clean) != statistics["expected_files"]
            or exit_code != bool(found)):
        issues.add("incomplete_coverage")
    if issues:
        if not (found or clean or exit_code in (0, 1)):
            return "failed", "engine_error"
        return "partial", None
    return "completed", None


def _changed(win, handle, before):
    try:
        return _snapshot(win.info(handle)) != before
    except OSError:
        return True


def _disposition_stat(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_dev or not info.st_ino
            or getattr(info, "st_file_attributes", 0) & 0x400):
        return None
    # Same tuple as utils.quarantine._identity, including Python's Windows
    # timestamp semantics. Do not substitute NT FILE_BASIC_INFO ChangeTime.
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _disposition_identity(win, path, handle, before, pinned, engine_digest, check):
    """Bind the CLI's digest to the exact file held open across the scan."""
    if pinned is None:
        return None
    try:
        info = win.info(handle)
        if info.links != 1 or _snapshot(info) != before or win.identity(handle, info) != pinned[1]:
            return None
        with win.file_descriptor(handle) as fd:
            identity = _disposition_stat(os.fstat(fd))
            if identity is None or identity[2] != _size(info):
                return None
            os.lseek(fd, 0, os.SEEK_SET)  # inventory may have already consumed a prefix
            digest = hashlib.sha256()
            decoder = codecs.getincrementaldecoder("utf-8")()
            offset = 0
            while True:
                check()
                chunk = os.read(fd, _MIB)
                if not chunk:
                    break
                if ((not offset and _archive_candidate(path, chunk[:512]))
                        or _NON_TEXT_BYTES.search(chunk)):
                    return None
                # ClamAV type identification can use only a prefix. Reject
                # binary/truncated text anywhere in the complete stream.
                decoder.decode(chunk)
                offset += len(chunk)
                if offset > identity[2]:
                    return None
                digest.update(chunk)
            decoder.decode(b"", final=True)
            if (offset != identity[2] or digest.hexdigest() != engine_digest
                    or _disposition_stat(os.fstat(fd)) != identity
                    or _disposition_stat(os.lstat(path)) != identity):
                return None
            after = win.info(handle)
            if after.links == 1 and _snapshot(after) == before and win.identity(handle, after) == pinned[1]:
                return identity
    except (OSError, ValueError):
        pass  # Optional evidence failure does not change the detection.
    return None



class _EngineStart:
    """Own one isolated reader from inventory start until all target handles are released."""

    def __init__(self, cancel_event):
        from threading import Event
        self.cancel_event = cancel_event
        self.abort = Event()
        self.resources = ExitStack()
        self.ready = None

    def is_set(self):
        return self.abort.is_set() or (self.cancel_event is not None and self.cancel_event.is_set())

    def close(self):
        self.abort.set()
        self.resources.close()

    def start(self, deadline, exe, databases, scratch, *, boost=False, profile=None):
        from concurrent.futures import ThreadPoolExecutor
        from .clamav_host import worker
        self.profile = profile
        self.channel = self.resources.enter_context(worker(deadline, self, boost=boost, profile=profile))
        loader = self.resources.enter_context(ThreadPoolExecutor(max_workers=1, thread_name_prefix='ClamAV-init'))
        # Before consent the worker only knows the verified engine, signed DBs and private scratch.
        self.ready = loader.submit(self.channel, dict(op='prepare', engine=ntpath.dirname(exe),
                                                     databases=databases, work=scratch, profile=profile is not None))

    def connect(self, width, extraction):
        ready = self.ready.result()
        if self.profile is not None:
            for key in ('verify_db_ms', 'load_ms', 'compile_ms'):
                value = ready.get(key)
                if type(value) is int and 0 <= value <= 86_400_000:
                    self.profile[key] = value
        count = ready.get('signatures')
        if type(count) is not int or count <= 0:
            raise OSError('Invalid native initialization')
        reply = self.channel(dict(op='begin', width=width, extract=extraction))
        if reply.get('ready') is not True:
            raise OSError('Invalid worker acknowledgement')
        return self.channel, count


class _QuickTimeline:
    """Use worker transition counters; only queue pressure remains sampled."""
    def __init__(self, stats):
        self.data = stats.setdefault('quick_profile', {})
        self.start = self.last = time.monotonic_ns()
        self.busy = Counter()
        self.limits = Counter()
        self.parent_ns = 0
        self.tail = None
        self.completed = 0
        self.total = stats['total_files']
        self.cut = max(1, (self.total * 9 + 9) // 10)

    def observe(self, row, sent):
        now = time.monotonic_ns()
        self.parent_ns += sent - self.last
        self.last = now
        elapsed = now - sent
        if 'worker_ns' in row:
            self.busy = dict(zip(('0', '1', '2–4', '5+'), row['worker_ns']))
        if row.get('queued'):
            reason = row['pressure']['reason'] if row['limit'] == 1 else ''
            reason = reason or row.get('blocked')
            if reason:
                self.limits[reason] += elapsed
        if row.get('pulse'):
            return
        self.completed += 1
        self.data.setdefault('first_ms', (now - self.start) // 1_000_000)
        self.data['last_ms'] = (now - self.start) // 1_000_000
        if self.completed == self.cut:
            self.tail = now
        self.data['backlog_peak'] = max(self.data.get('backlog_peak', 0), row.get('completed_waiting', 0))

    def finish(self):
        now = time.monotonic_ns()
        self.data.update(window_ms=(now - self.start) // 1_000_000, parent_ms=self.parent_ns // 1_000_000,
                         workers_ms={k: v // 1_000_000 for k, v in self.busy.items()},
                         blocked_ms={k: v // 1_000_000 for k, v in self.limits.items()})
        if self.tail is not None and self.completed == self.total:
            self.data['tail_ms'] = (now - self.tail) // 1_000_000


class _Scan:
    def __init__(self, on_progress, *, collect_disposition=False):
        self.collect_disposition = collect_disposition
        self.on_progress = on_progress
        self.progress_stage, self.last_progress = None, -math.inf
        self.statistics = dict.fromkeys(_SUMMARY.values())
        self.statistics.update(expected_files=0, skipped_files=0, confirmed_files=0,
                               hit_files=0, duplicate_files=0, batches=0, dedup_evicted=0,
                               total_files=None, unconfirmed_files=None)
        self.issues, self.threats, self.database = set(), [], {}
        self.skip_counts, self.skip_examples, self.volumes = Counter(), [], {}
        self.exit_code = self.engine_version = self.current = None
        self.scan_mode, self.parallel_fallback_reason = "serial", None

    def progress(self, stage, *, force=False, current=None, current_kind=None):
        if self.on_progress is None:
            return
        now = time.monotonic()
        if force or stage != self.progress_stage or now - self.last_progress >= 0.25:
            self.last_progress, self.progress_stage = now, stage
            self.on_progress(stage=stage, scanned=self.statistics["confirmed_files"],
                             total=self.statistics["total_files"],
                             skipped=self.statistics["skipped_files"], hits=self.statistics["hit_files"],
                             current=current, current_kind=current_kind, scan_mode=self.scan_mode,
                             parallel_fallback_reason=self.parallel_fallback_reason,
                             **{k: self.statistics[k] for k in ('thread_limit', 'active_workers', 'admission_limit',
                                                               'quick_wait', 'slow_path', 'running_ms', 'pressure',
                                                               'cache_hits', 'oom_retries', 'job_limit',
                                                               'boost', 'budget_bytes',
                                                               'native_active', 'cache_waiters',
                                                               'prepare_ms', 'load_wait_ms')
                                if k in self.statistics})

    def counters(self):
        return self.volumes.setdefault(self.current, dict(scanned=0, skipped=0, hits=0, duplicate_files=0))

    def skip(self, reason, path, *, count=1):
        self.issues.add(reason)
        self.skip_counts[reason] += count
        self.statistics["skipped_files"] += count
        if self.current is not None:
            self.counters()["skipped"] += count
        if len(self.skip_examples) < _SKIP_EXAMPLES:
            self.skip_examples.append({"path": path, "reason": reason})

    def finish(self, status, note, logger):
        if note:
            self.issues.add(note)
        verdict = "malicious" if self.threats else "not_flagged" if status == "completed" else "unknown"
        s = self.statistics
        scanned = f"{s['confirmed_files']:,}"
        if s["total_files"] is not None:
            s["unconfirmed_files"] = s["total_files"] - s["confirmed_files"]
            scanned += f"/{s['total_files']:,}"
        counts = f"已扫描 {scanned} 项 · 命中 {s['hit_files']:,} · 跳过 {s['skipped_files']:,}"
        reasons = [{"code": issue, "label": _MESSAGES.get(issue, issue), "count": self.skip_counts.get(issue)}
                   for issue in sorted(self.issues)]
        label = _MESSAGES.get(note) or {"completed": "扫描完成", "partial": "扫描不完整",
                                        "failed": "扫描失败", "unavailable": "扫描不可用"}[status]
        message = f"{label} · {counts}"
        if reasons:
            details = [r["label"] + (f"（{r['count']:,}）" if r["count"] is not None else "")
                       for r in reasons if r["code"] != note or r["count"] is not None]
            if details:
                message += "；原因：" + "、".join(details)
        if logger is not None:
            try:
                log = logger if callable(logger) else logger.debug
                log(f"ClamAV: {status} / {verdict} (exit={self.exit_code})")
            except Exception:
                pass  # Diagnostics must not affect the scan outcome.
        return dict(status=status, verdict=verdict, message=message, threats=self.threats,
                    exit_code=self.exit_code, statistics=s, database=self.database,
                    engine_version=self.engine_version, issues=sorted(self.issues), volumes=self.volumes,
                    skip_counts=dict(self.skip_counts), skip_examples=self.skip_examples, reasons=reasons,
                    scan_mode=self.scan_mode, parallel_fallback_reason=self.parallel_fallback_reason)

    def targets(self, win, path, scope, check):
        if scope == "full":
            try:
                with closing(win.folder_mounts(check)) as mounts:
                    for mount in mounts:
                        self.skip("unsupported_volume_mount", mount)
                        self.progress("inventory")
            except OSError:
                self.skip("volume_enumeration_error", None)
            yield from win.fixed_roots(check)
        elif scope == "custom":
            yield from path
        else:
            yield path

    def inventory(self, db, win, path, scope, scratch, check):
        self.progress("inventory")
        excluded = {ntpath.normcase(scratch)}
        found_archive = False
        visits = 0

        def visit():
            nonlocal visits
            visits += 1
            if visits > _MAX_INVENTORY_ENTRIES:
                raise _Stop("partial", "inventory_limit")
            self.progress("inventory")

        with closing(self.targets(win, path, scope, check)) as selections:
            for target in selections:
                check()
                visit()  # also bound invalid or repeated selections
                self.current = None
                try:
                    target = _path(target)
                    self.current = target[:3]
                    volume = win.volume(self.current)
                    self.counters()
                except (OSError, TypeError, ValueError):
                    self.skip("target_unreadable", target if isinstance(target, str) else None)
                    continue
                with closing(_inventory(win, target, volume, check, self.skip, visit, excluded)) as files:
                    for candidate in files:
                        check()
                        with ExitStack() as pinned:
                            try:
                                # The suspended walk pins the ancestor chain.
                                h, info, canonical = win.lock(candidate, volume, pinned, directory=False)
                                canonical = _path(canonical)
                                issue = _eligible(info)
                                if issue:
                                    self.skip(issue, canonical)
                                    continue
                                archive = _archive_candidate(canonical, win.read_prefix(h))
                                stamp, identity = _file_stamp(win, h, info)
                            except (OSError, ValueError):
                                self.skip("target_unreadable" if candidate == target else
                                          "unreadable_or_unsafe_entry", candidate)
                                continue
                        inserted = db.execute("INSERT OR IGNORE INTO candidates(path, volume, stamp, identity, archive) "
                                              "VALUES (?, ?, ?, ?, ?)", (canonical, volume, stamp, identity, archive))
                        if not inserted.rowcount:
                            prior = db.execute("SELECT volume, stamp, identity, archive FROM candidates WHERE path=?",
                                               (canonical,)).fetchone()
                            if prior != (volume, stamp, identity, archive):
                                self.skip("target_changed", canonical)
                            else:
                                self.statistics["duplicate_files"] += 1
                                self.counters()["duplicate_files"] += 1
                        found_archive |= archive
        self.current = None
        db.commit()
        return found_archive

    def seal_inventory(self, db, check, archive_skip, *, quick=False):
        count = 0
        self._quick_sizes = Counter() if quick else None
        # Apply consent before physical deduplication: an unapproved archive
        # suffix must not suppress an eligible non-archive alias of a flat file.
        stamp_field = "stamp" if quick else "NULL"
        for seq, path, volume, identity, archive, stamp in db.execute(
                f"SELECT seq, path, volume, identity, archive, {stamp_field} FROM candidates ORDER BY seq"):
            check()
            self.current = path[:3]
            if archive and archive_skip:
                self.skip(archive_skip, path)
            else:
                key = volume.lower().encode("ascii") + b"\0" + identity if identity is not None else None
                if db.execute("INSERT OR IGNORE INTO selected VALUES (?, ?)", (seq, key)).rowcount:
                    count += 1
                    if self._quick_sizes is not None:
                        # _file_stamp stores size last. Count the entire sealed selection,
                        # never just a scheduling window or an additional file read.
                        if count > 4096 or type(stamp) is not bytes or len(stamp) != 56:
                            self._quick_sizes = None
                        else:
                            self._quick_sizes[struct.unpack('<7Q', stamp)[-1]] += 1
                else:
                    self.statistics["duplicate_files"] += 1
                    self.counters()["duplicate_files"] += 1
            self.progress("inventory")
        self.current = None
        check()
        db.commit()
        self.statistics["total_files"] = count

    def record_batch(self, win, batch, code, output, stop, mapped, metadata, check, *,
                     collect_disposition=False, directory=None):
        s = self.statistics
        if code is not None:
            self.exit_code = code if self.exit_code is None else max(self.exit_code, code)
        stats = dict.fromkeys(_SUMMARY.values())
        stats["expected_files"] = len(batch.files)
        issues, skips, hits = set(), {}, set()
        engine_digests = {} if collect_disposition else None
        threats, found, clean, version = _analyse(output, batch.files, issues, stats,
                                                 skipped_paths=skips, hit_paths=hits, disposition=engine_digests)
        if version and stats["known_viruses"]:
            self.engine_version, self.database = version, metadata
        for key in _SUMMARY.values():
            value = stats[key]
            if value is not None:
                if key == "known_viruses":
                    if s[key] is not None and value != s[key]:
                        issues.add("incomplete_coverage")
                    s[key] = value
                else:
                    s[key] = (s[key] or 0) + value
        # Preserve validated, complete FOUND lines even on timeout/cancel.
        remaining = _MAX_THREATS - len(self.threats)
        self.threats.extend(threats[:remaining])
        if len(threats) > remaining:
            issues.add("threat_limit")
        s["hit_files"] += len(hits)
        counters = self.counters()
        counters["hits"] += len(hits)
        status, note = _status(code, issues, stats, found, clean, version)
        if stop is None and note:
            issues.add(note)
        confirmed = (found ^ clean) - skips.keys()

        def stopping():
            nonlocal stop
            if stop not in ("cancelled", "timeout"):
                try:
                    check()
                except _Stop as exc:
                    stop = exc.issue
            return stop in ("cancelled", "timeout")

        # Once stopped, preserve results without adding Win32 metadata I/O.
        changed = not stopping() and not mapped()
        if changed:
            issues.add("target_changed")
        # Actual enumerated directories are checked by _inventory; pinned
        # ancestors outside the selection can change unrelated siblings.
        fallback = "engine_unreadable" if "engine_unreadable" in issues else "incomplete_coverage"
        last_confirmed = None
        for file, (h, before, _) in batch.files.items():
            if changed or (file in confirmed and not stopping() and _changed(win, h, before)):
                if engine_digests is not None:
                    engine_digests.pop(file, None)
                self.skip("target_changed", file)
            elif file not in confirmed:
                self.skip(skips.get(file, stop or fallback), file)
            else:
                s["confirmed_files"] += 1
                counters["scanned"] += 1
                last_confirmed = file
                self.progress("scan", current=file, current_kind="file")
        if engine_digests and status == "completed" and not stop and not changed:
            by_path = {}
            for threat in threats[:remaining]:
                file = threat["path"]
                if file not in engine_digests or file not in confirmed or stopping():
                    continue
                if file not in by_path:
                    h, before, pinned = batch.files[file]
                    try:
                        by_path[file] = _disposition_identity(win, file, h, before, pinned, engine_digests[file], check)
                    except _Stop as exc:
                        stop = exc.issue
                        break
            if not stopping() and mapped():
                for threat in threats[:remaining]:
                    file = threat["path"]
                    if by_path.get(file) is not None:
                        threat.update(disposition_identity=by_path[file], sha256=engine_digests[file])
        self.issues.update(issues)
        batch.clear()
        self.progress("scan", force=True, current=last_confirmed or directory,
                      current_kind="file" if last_confirmed else "batch" if directory else None)
        if stop:
            raise _Stop(stop if stop in ("cancelled", "timeout") else "partial", stop)
        if changed:
            raise _Stop("partial", "target_changed")
        if status in ("failed", "unavailable") and (code != 2 or "engine_unreadable" not in issues
                                                     or status == "unavailable" or not version):
            if s["confirmed_files"] or self.threats:
                status = "partial"
            raise _Stop(status, note or "engine_error")

    def _native_result(self, win, batch, mapped, check, collect, path, status, name, digest, kind):
        stats, counters = self.statistics, self.counters()
        handle, before, pinned = batch.files[path]
        if not mapped():
            raise _Stop('partial', 'target_changed')
        reason = None
        if _changed(win, handle, before):
            reason = 'target_changed'
        elif status == 'error':
            reason = 'engine_oom' if name == 'oom' else 'engine_unreadable'
            stats['errors'] += 1
        elif name.startswith('Heuristics.Encrypted.'):
            reason = 'encrypted'
        elif name.startswith('Heuristics.Limits.'):
            reason = 'archive_limit'
        elif name.startswith(('Heuristics.Broken.', 'Heuristics.BrokenMedia')):
            reason = 'broken_content'
        else:
            if status == 'hit':
                stats['hit_files'] += 1
                stats['infected_files'] += 1
                counters['hits'] += 1
                if len(self.threats) >= _MAX_THREATS:
                    self.issues.add('threat_limit')
                else:
                    threat = dict(path=path, name=name)
                    self.threats.append(threat)
                    if collect and kind in _FLAT_TYPES and re.fullmatch('[0-9a-f]{64}', digest):
                        ident = _disposition_identity(win, path, handle, before, pinned, digest, check)
                        if ident and mapped():
                            threat.update(disposition_identity=ident, sha256=digest)
            if kind == 'oom':
                # Preserve an alert, but never mark a failed scan complete.
                stats['errors'] += 1
                reason = 'engine_oom'
            else:
                stats['confirmed_files'] += 1
                stats['scanned_files'] += 1
                counters['scanned'] += 1

        if reason:
            self.skip(reason, path)
        return reason or ('hit' if status == 'hit' else 'completed')

    def _activity(self, row):
        stats = self.statistics
        width = stats['thread_limit']
        for key, minimum, maximum in (('active', 0, width), ('peak', 0, width),
                                      ('limit', 1, width), ('rss', 0, 1 << 48)):
            if type(row.get(key)) is not int or not minimum <= row[key] <= maximum:
                raise OSError('Invalid concurrency report')
        boost = row.get('boost', False)
        if type(boost) is not bool:
            raise OSError('Invalid engine boost mode')
        for field in ('cache_hits', 'oom_retries', 'job_limit'):
            value = row.get(field)
            if type(value) is not int or not 0 <= value <= 1 << 40:
                raise OSError('Invalid engine resource statistics')
            if field == 'job_limit' and not (3 << 30) <= value <= ((64 if boost else 6) << 30):
                raise OSError('Invalid engine cap')
        if 'budget_bytes' in row:
            budget = row['budget_bytes']
            if type(budget) is not int or not 0 <= budget <= row['job_limit']:
                raise OSError('Invalid engine budget')
        if row['active'] > row['peak']:
            raise OSError('Inconsistent active worker count')
        stats['peak_workers'] = max(stats.get('peak_workers', 0), row['peak'])
        stats['peak_rss_bytes'] = max(stats.get('peak_rss_bytes', 0), row['rss'])
        pressure = row.get('pressure')
        if (not isinstance(pressure, dict) or type(pressure.get('holding')) is not bool
                or pressure.get('reason') not in ('', 'physical', 'commit', 'job', 'recovering', 'oom', 'reserve_ram')
                or any(type(pressure.get(k)) is not int or not 0 <= pressure[k] <= 1 << 60
                       for k in ('physical', 'commit', 'job', 'cost'))):
            raise OSError('Invalid memory report')
        for field in ('cache_hits', 'oom_retries', 'job_limit', 'boost', 'budget_bytes'):
            if field in row:
                stats[field] = row[field]
            else:
                stats.pop(field, None)
        stats['pressure'] = {k: pressure[k] for k in ('physical', 'commit', 'job', 'cost', 'reason', 'holding')}
        if pressure['reason'] in ('physical', 'commit', 'job', 'reserve_ram'):
            stats['last_pressure'] = dict(stats['pressure'], limit=row['limit'])
        stats.update(active_workers=row['active'], admission_limit=row['limit'])
        if row['peak'] > 1:
            self.scan_mode = 'threaded'

    def _native_batch(self, win, batch, exchange, mapped, check, collect):
        from .clamav_pool import results
        last = None
        def telemetry(row):
            check()
            self._activity(row)
            if row.get('pulse') is True:
                self.progress('scan', current=last, current_kind='file' if last else None)

        sizes = [before[-1] for _, before, _ in batch.files.values()]
        for path, status, name, overlap, digest, kind in results(exchange, tuple(batch.files), sizes, telemetry):
            check()
            if overlap:
                self.scan_mode = 'threaded'
            result = self._native_result(win, batch, mapped, check, collect, path, status, name, digest, kind)
            if result in ('completed', 'hit'):
                last = path
            del batch.files[path]  # handles remain pinned in batch.stack
            self.progress('scan', current=last, current_kind='file' if last else None)
        batch.clear()
        self.progress('scan', force=True, current=last, current_kind='file' if last else None)

    def _quick_window(self, rows, win, exchange, priorities, check, collect, archives, lifetime):
        from .clamav_pool import quick_window, validate_quick
        stats = self.statistics
        if stats['total_files'] > 4096:
            raise _Stop('partial', 'inventory_limit')
        stats.update(quick_timings=[], peak_workers=0, peak_rss_bytes=0)
        timeline = _QuickTimeline(stats)
        ranks = {ntpath.normcase(p): v for p, v in priorities.items()}
        pending, expired = {}, set()
        last = None
        records = enumerate(rows)
        try:
            while True:
                additions = []
                while len(pending) < quick_window(stats['thread_limit']):
                    check()
                    record = next(records, None)
                    if record is None:
                        break
                    index, (path, volume, stamp, identity) = record
                    self.current = path[:3]
                    pin = _Batch()
                    try:
                        if win.volume(self.current) != volume:
                            raise _Stop('partial', 'target_changed')
                        reason = pin.add(win, path, volume, stamp, identity, check, archives=archives)
                    except (OSError, ValueError):
                        reason = 'target_changed'
                    if reason:
                        pin.clear()
                        self.skip(reason, path)
                        continue
                    pending[index] = path, volume, pin
                    sizes = getattr(self, '_quick_sizes', None)
                    unique = sizes is not None and sizes.get(pin.bytes) == 1
                    additions.append((index, path, pin.bytes, ranks.get(ntpath.normcase(path), 2), unique))
                    stats['expected_files'] += 1
                if not pending:
                    break
                if additions:
                    stats['batches'] += 1
                sent = time.monotonic_ns()
                row = exchange(dict(op='quick', add=additions))
                check()
                validate_quick(row, pending, stats['thread_limit'])
                self._activity(row)
                timeline.observe(row, sent)
                for key in ('native_active', 'cache_waiters'):
                    if key in row:
                        stats[key] = row[key]
                    else:
                        stats.pop(key, None)
                if row.get('pulse'):
                    reason = row['reason']
                    if not row['waiting'] and row['active'] < stats['thread_limit']:
                        reason = 'tail'
                    stats.update(quick_wait=reason, slow_path=pending[row['longest']][0],
                                 running_ms=row['running_ms'])
                    for i, elapsed, budget in row['stalled']:
                        expired.add(i)
                        stats['quick_timings'].append(dict(path=pending[i][0], elapsed_ms=elapsed,
                            budget_ms=budget, workers=len(row['stalled']), status='quick_timeout', phases={}))
                    if expired:
                        raise _Stop('partial', 'quick_timeout')
                else:
                    for field in ('quick_wait', 'slow_path', 'running_ms'):
                        stats.pop(field, None)
                    i = row['i']
                    path, volume, pin = pending[i]
                    self.current = path[:3]
                    verify_start = time.monotonic_ns()
                    result = self._native_result(win, pin, lambda: win.volume(path[:3]) == volume,
                                                 check, collect, path, row['status'], row['name'],
                                                 row['digest'], row['kind'])
                    verify_ms = (time.monotonic_ns() - verify_start) // 1_000_000
                    phases = dict(row.get('phases') or {}, verify_ms=verify_ms)
                    stats['quick_timings'].append(dict(path=path, elapsed_ms=row['elapsed'],
                        budget_ms=row['budget'], workers=row['workers'], status=result, phases=phases,
                        size=pin.bytes, hashed_bytes=row.get('hashed_bytes', 0)))
                    if result in ('completed', 'hit'):
                        last = path
                    pin.clear()
                    del pending[i]
                self.progress('scan', current=last, current_kind='file' if last else None)
            self.progress('scan', force=True, current=last, current_kind='file' if last else None)
        finally:
            timeline.finish()
            # Stop the contained reader before releasing any unfinished handles.
            closing_at = time.monotonic_ns()
            lifetime.close()
            timeline.data['exit_ms'] = (time.monotonic_ns() - closing_at) // 1_000_000
            for i, (path, _, pin) in pending.items():
                self.current = path[:3]
                self.skip('quick_timeout' if i in expired else 'unfinished_batch', path)
                pin.clear()

    def run(self, db, win, exe, scratch, args, metadata, deadline, cancel_event, *, extraction,
            prepared=None, quick_priorities=None, thread_limit=0):
        s, batch = self.statistics, _Batch()
        lifetime = ExitStack()
        exchange = volume = None

        def check():
            _check(deadline, cancel_event)

        def mapped():
            try:
                return win.volume(self.current) == volume
            except (OSError, ValueError):
                return False

        collect = self.collect_disposition and extraction is None
        if collect:
            args = [*args, '--log-hash=yes', '--hash-alg=sha2-256', '--log-file-type=yes']

        def flush():
            if not batch.files:
                return
            check()
            if s['batches'] >= _MAX_BATCHES:
                raise _Stop('partial', 'batch_limit')
            if not mapped():
                raise _Stop('partial', 'target_changed')
            s['expected_files'] += len(batch.files)
            s['batches'] += 1
            if exchange is not None:
                self._native_batch(win, batch, exchange, mapped, check, collect)
                return
            directory = ntpath.commonpath([ntpath.dirname(file) for file in batch.files])
            self.progress('loading', force=True, current=directory, current_kind='batch')
            manifest = ntpath.join(scratch, 'targets.txt')
            with open(manifest, 'wb') as stream:
                for file in batch.files:
                    check()
                    stream.write(file.encode('utf-8') + b'\n')
            child_args = [*args, '--tempdir=' + (extraction or scratch), '--file-list=' + manifest]
            fragment = b''

            def started_scanning(data):
                nonlocal fragment
                *lines, fragment = (fragment + data).split(b'\n')
                for raw in lines:
                    file, sep, value = raw.rstrip(b'\r').decode('utf-8', 'replace').partition(': ')
                    if sep and file in batch.files and (value == 'OK' or value.endswith((' FOUND', ' ERROR'))):
                        self.progress('scan', force=True, current=directory, current_kind='batch')
                        return True
                return False

            options = {'on_output': started_scanning} if self.on_progress is not None else {}
            if extraction is not None:
                options['extraction'] = True
            result = win.run(exe, child_args, scratch, deadline, cancel_event, **options)
            self.record_batch(win, batch, *result, mapped, metadata, check,
                              collect_disposition=collect, directory=directory)
            check()

        try:
            if prepared is not None:
                from .clamav_pool import capacity
                width = capacity(s['total_files'], thread_limit)
                lifetime.callback(prepared.close)
                connect_start = time.monotonic_ns()
                try:
                    exchange, count = prepared.connect(width, extraction)
                except (ImportError, OSError, RuntimeError, ValueError):
                    if quick_priorities is not None:
                        s['load_wait_ms'] = (time.monotonic_ns() - connect_start) // 1_000_000
                    lifetime.close()
                    check()
                    self.parallel_fallback_reason = 'native_unavailable'
                else:
                    if quick_priorities is not None:
                        s['load_wait_ms'] = (time.monotonic_ns() - connect_start) // 1_000_000
                    self.engine_version, self.database = _ENGINE_VERSION, metadata
                    s.update(known_viruses=count, scanned_directories=0, scanned_files=0,
                             infected_files=0, errors=0, thread_limit=width)
                    self.progress('scan', force=True)
            rows = db.execute(
                    "SELECT c.path, c.volume, c.stamp, c.identity FROM selected AS s "
                    "CROSS JOIN candidates AS c ON c.seq=s.seq ORDER BY s.seq")
            if exchange is not None and quick_priorities is not None:
                return self._quick_window(rows, win, exchange, quick_priorities, check, collect,
                                          extraction is not None, lifetime)
            for candidate, selected_volume, stamp, identity in rows:
                check()
                drive = candidate[:3]
                if self.current != drive or volume != selected_volume:
                    flush()
                    self.current, volume = drive, selected_volume
                    if not mapped():
                        raise _Stop("partial", "target_changed")
                while True:
                    if not batch.files:
                        batch.file_limit, batch.byte_limit = _batch_budgets(win.available_memory())
                    try:
                        reason = batch.add(win, candidate, volume, stamp, identity, check,
                                           archives=extraction is not None)
                    except (OSError, ValueError):
                        reason = "target_changed"  # was readable when inventoried
                    if reason is not _BATCH_FULL:
                        break
                    flush()
                if reason:
                    self.skip(reason, candidate)
                    self.progress("scan")
                elif len(batch.files) >= batch.file_limit or batch.bytes >= batch.byte_limit:
                    flush()
            flush()
            check()
        finally:
            try:
                lifetime.close()  # stop all native reads before releasing the batch locks
            finally:
                pending = len(batch.files)
                if pending:
                    self.skip('unfinished_batch', next(iter(batch.files)), count=pending)
                batch.clear()
                if pending:
                    self.progress(self.progress_stage or 'scan', force=True)



def scan_clamav(path, *, engine_dir, database_dir, deadline, cancel_event, logger=None,
                scope=None, on_progress=None, authorize_archives=None, interactive=False, collect_disposition=False,
                parallel=False, quick_priorities=None, thread_limit=0, quick_prepare=None, boost=False):
    """Offline scan of default file streams using verified clamscan batches.

    Deadline covers inventory and every child. The sealed inventory is the
    exact denominator for that snapshot, not a count of the live filesystem.
    Skipped subtrees count as one entry; unknown descendants are not counted.
    A synchronous authorize_archives() must return True to allow archive
    extraction. It is called at most once, before dispatching targets; the caller
    should honor the same cancellation/deadline while awaiting user input.
    Without consent (including late discoveries), known archives are skipped as
    archive_declined and ClamAV's native archive parsing is disabled.
    scan_mode records observed overlap, not the requested preference. A non-null
    parallel_fallback_reason explains serial operation of some or all batches.
    """
    scan = _Scan(on_progress, collect_disposition=collect_disposition is True)
    profile = {} if quick_prepare is not None or quick_priorities is not None else None
    if profile is not None:
        scan.statistics['quick_profile'] = profile
    stage = "unsupported_platform"

    def finish(status, note=None):
        return scan.finish(status, note, logger)

    def check():
        _check(deadline, cancel_event)

    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        return finish("failed", "bad_deadline")
    try:
        if not math.isfinite(deadline):
            return finish("failed", "bad_deadline")
    except OverflowError:
        return finish("failed", "bad_deadline")
    try:
        check()
        if os.name != "nt":
            return finish("unavailable", "unsupported_platform")
        win = _Windows()
        if not win.x64():
            return finish("unavailable", "unsupported_platform")
        stage = "untrusted_installation"
        scan.progress("preflight")
        with ExitStack() as trusted:
            root = win.program_files()
            if parallel is True:
                from . import clamav_deploy
                try:
                    exe, certs = clamav_deploy._trusted_engine(win, root, _path(engine_dir), trusted, check)
                except clamav_deploy._Problem as exc:
                    raise _Stop('unavailable', 'untrusted_installation') from exc
            else:
                exe, certs = _trusted_engine(win, root, _path(engine_dir), trusted, check)
            databases, metadata = _trusted_databases(win, root, _path(database_dir), trusted, check)
            stage = "setup_error"
            with ExitStack() as scratch_space:
                if interactive and scope is not None:
                    return finish("unavailable", "setup_error")
                from utils.storage_paths import temp_override
                temp_parent = temp_override() or ""  # Snapshot the preference for the entire scan.
                scratch = scratch_space.enter_context(
                    win.extraction_scratch(check, scan.issues, interactive=interactive, parent=temp_parent)
                    if interactive or temp_parent else win.scratch(root))
                with open(ntpath.join(scratch, 'openssl.cnf'), 'xb'):
                    pass  # no environment- or installation-wide OpenSSL config
                prepared = None
                if parallel is True:
                    prepared = _EngineStart(cancel_event)
                    scratch_space.callback(prepared.close)
                    try:
                        # A bare path can be a file or directory. Never follow links or
                        # probe network paths to decide whether to expand the budget.
                        use_boost = boost is True and scope in ('custom', 'full')
                        if boost is True and scope is None:
                            try:
                                with ExitStack() as probe:
                                    _dir_chain(win, _path(path), probe, check)
                                use_boost = True
                            except (OSError, TypeError, ValueError):
                                pass  # Single file or uncertain target: keep the normal cap.
                        prepared.start(deadline, exe, databases, scratch, boost=use_boost, profile=profile)
                    except (ImportError, OSError, RuntimeError, ValueError):
                        prepared.close()
                        check()
                        prepared = None
                        scan.parallel_fallback_reason = 'native_unavailable'
                prepare_start = time.monotonic_ns()
                if quick_prepare is not None:
                    targets = quick_prepare()
                    profile['selection_ms'] = (time.monotonic_ns() - prepare_start) // 1_000_000
                    profile.update(getattr(targets, 'stage_ms', {}))
                    check()
                    path, quick_priorities = targets.paths, targets.priorities
                    if not path:
                        return finish('partial', 'empty_target')
                    if not isinstance(path, tuple) or len(path) > 4096:
                        raise _Stop('partial', 'inventory_limit')
                    for target in path:
                        check()
                        _path(target)
                with _inventory_store(scratch) as db:
                    stage = "target_unreadable"
                    has_archives = scan.inventory(db, win, path, scope, scratch, check)
                    check()
                    inventory_ns = time.monotonic_ns() - prepare_start
                    consent = False
                    if has_archives and authorize_archives is not None:
                        prompt_at = time.monotonic_ns()
                        try:
                            consent = authorize_archives() is True
                        except Exception:
                            scan.issues.add("archive_authorization_error")
                        if profile is not None:
                            profile['consent_ms'] = (time.monotonic_ns() - prompt_at) // 1_000_000
                        check()
                    extraction = None
                    if consent:
                        try:
                            extraction = scratch_space.enter_context(
                                win.extraction_scratch(check, scan.issues, interactive=interactive, parent=temp_parent))
                        except (OSError, ValueError):
                            scan.issues.add("archive_setup_error")  # still scan non-archives
                    seal_start = time.monotonic_ns()
                    scan.seal_inventory(db, check, None if extraction is not None else
                                        "archive_setup_error" if consent else "archive_declined",
                                        quick=quick_priorities is not None)
                    if quick_priorities is not None:
                        scan.statistics['prepare_ms'] = (inventory_ns + time.monotonic_ns() - seal_start) // 1_000_000
                    total = scan.statistics["total_files"]
                    if parallel is True and total <= 1:
                        scan.parallel_fallback_reason = ("no_batches" if not total else
                                                         "single_file")
                    scan.progress("loading", force=True)
                    check()
                    if total:
                        stage = "setup_error"
                        code, version_output, stop = win.run(exe, ["--version", "--database=" + scratch],
                                                             scratch, deadline, cancel_event)
                        if stop:
                            raise _Stop(stop if stop in ("cancelled", "timeout") else "unavailable", stop)
                        version = re.fullmatch(rb"ClamAV ([0-9.]+)(?:/[^\r\n]*)?", version_output.strip())
                        if code != 0 or not version or version[1].decode("ascii") != _ENGINE_VERSION:
                            raise _Stop("unavailable", "incompatible_engine")
                        budget = _ARCHIVE_SCAN_MIB if extraction is not None else _NORMAL_SCAN_MIB
                        args = [*_SCAN_OPTIONS, "--cvdcertsdir=" + certs, f"--max-scansize={budget}M",
                                *("--database=" + db_path for db_path in databases)]
                        if parallel is True:
                            args.append('--fips-limits')  # also require detached signatures on serial fallback
                        if extraction is not None:
                            args.extend(("--scan-archive=yes", "--force-to-disk=yes"))
                        else:
                            args.append("--scan-archive=no")
                        stage = "engine_error"
                        run_at = time.monotonic_ns()
                        scan.run(db, win, exe, scratch, args, metadata, deadline, cancel_event, extraction=extraction,
                                 prepared=prepared,
                                 quick_priorities=quick_priorities, thread_limit=thread_limit)
                        if profile is not None:
                            profile['run_ms'] = (time.monotonic_ns() - run_at) // 1_000_000
        check()
        if not scan.statistics["expected_files"]:
            if scope is None and "target_unreadable" in scan.issues:
                return finish("failed", "target_unreadable")
            if not scan.issues:
                return finish("partial", "empty_target")
        if scan.statistics["confirmed_files"] != scan.statistics["total_files"] and not scan.issues:
            scan.issues.add("incomplete_coverage")
        if not scan.issues and scan.statistics["confirmed_files"]:
            return finish("completed")
        return finish("partial")
    except _Stop as exc:
        return finish(exc.status, exc.issue)
    except sqlite3.Error as exc:
        try:
            check()
        except _Stop as stop:
            return finish(stop.status, stop.issue)
        return finish("partial", "inventory_limit" if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL
                      else "inventory_storage_error")
    except (OSError, ValueError, TypeError, AttributeError, ImportError, OverflowError):
        try:
            check()
        except _Stop as exc:
            return finish(exc.status, exc.issue)
        if scan.statistics["confirmed_files"] or scan.threats:
            return finish("partial", stage)
        return finish("unavailable" if stage in ("unsupported_platform", "untrusted_installation", "setup_error")
                      else "failed", stage)
