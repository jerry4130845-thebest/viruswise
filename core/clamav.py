"""Offline ClamAV CLI adapter for 64-bit Windows (ClamAV 1.5.5).

An administrator must provision a patched official x64 distribution and signed CVDs
under the OS's real Program Files directory. Deployment into the protected
location is the executable trust decision; this module does not establish the
publisher cryptographically, install ClamAV, update, quarantine or fall back.
"""

import math
import ntpath
import os
import re
import shutil
import struct
import subprocess
import time
import uuid
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone

_MAX_ENTRIES = 4096
_MAX_DIR_DEPTH = 24
_MAX_FILE = 64 * 1024 * 1024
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
    "bad_deadline": "ClamAV requires a finite monotonic deadline.",
    "unsupported_platform": "ClamAV requires native Windows x64.",
    "untrusted_installation": "Use an administrator-provisioned, protected ClamAV installation under Program Files.",
    "missing_database": "需准备官方 main.cvd、daily.cvd、bytecode.cvd 及匹配的 .cvd.sign 文件。",
    "invalid_database": "ClamAV could not load and verify the selected signed CVD databases.",
    "incompatible_engine": "需要 ClamAV 1.5.5 Windows x64 官方便携引擎。",
    "setup_error": "ClamAV could not start with its required Windows security settings.",
    "target_unreadable": "The local scan target could not be read safely.",
    "cancelled": "ClamAV scan cancelled.",
    "timeout": "ClamAV scan deadline exceeded.",
    "output_limit": "ClamAV output exceeded its limit; scan coverage is incomplete.",
    "engine_error": "ClamAV stopped without confirming scan coverage.",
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
        H, D, B, P, S, U = w.HANDLE, w.DWORD, w.BOOL, c.c_void_p, w.LPCWSTR, c.c_size_t
        # GetFileInformationByHandle and CreateProcessW use structures below.
        for dll, entries in (
            (self.kernel, (
                ("CreateFileW", H, (S, D, D, P, D, D, H)),
                ("CloseHandle", B, (H,)), ("GetFileType", D, (H,)),
                ("GetFileInformationByHandle", B, (H, P)),
                ("GetFinalPathNameByHandleW", D, (H, w.LPWSTR, D, D)),
                ("GetVolumeInformationByHandleW", B, (H, P, D, P, P, P, w.LPWSTR, D)),
                ("QueryDosDeviceW", D, (S, w.LPWSTR, D)), ("GetDriveTypeW", D, (S,)),
                ("GetSystemWindowsDirectoryW", D, (w.LPWSTR, D)),
                ("GetNativeSystemInfo", None, (P,)), ("LocalFree", P, (P,)),
                ("CreateDirectoryW", B, (S, P)),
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

    def program_files(self):
        p = self.c.c_void_p()
        folder = self.c.create_string_buffer(uuid.UUID("6d809377-6af0-444b-8957-a3773f02200e").bytes_le)
        try:
            if self.shell.SHGetKnownFolderPath(folder, 0x4000, None, self.c.byref(p)) != 0 or not p:
                raise OSError("Cannot locate native Program Files")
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

    def info(self, handle):
        info = self.FileInfo()
        self.require(self.kernel.GetFileInformationByHandle(handle, self.c.byref(info)))
        return info

    def lock(self, path, volume, stack, *, trusted=False, directory=None, data=True):
        # OPEN_REPARSE_POINT, BACKUP_SEMANTICS, OPEN_NO_RECALL. Never share DELETE;
        # never share writes for payload files. Parent handles are kept open.
        access = (0x80000000 if data else 0x80) | (0x20000 if trusted else 0)
        h = self.kernel.CreateFileW("\\\\?\\" + path, access, 1,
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
                if not is_dir and i.links != 1:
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
    def scratch(self, program_files):
        # Atomically install a private DACL; do not use user TEMP or inherited
        # world-readable permissions for archive scratch / target lists.
        c = self.c
        sd = c.c_void_p()
        self.require(self.advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", 1, c.byref(sd), None))
        path = program_files + "\\VirusWise-ClamAV-" + uuid.uuid4().hex
        try:
            attrs = self.Security(c.sizeof(self.Security), sd, False)
            self.require(self.kernel.CreateDirectoryW(path, c.byref(attrs)))
        finally:
            self.kernel.LocalFree(sd)
        try:
            yield path
        finally:
            # Python 3.8+ rmtree on Windows does not descend into junctions.
            shutil.rmtree(path)

    def run(self, exe, args, cwd, deadline, cancel_event):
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
                    output.extend(chunk.raw[:n.value])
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
                k.WaitForSingleObject(proc.process, 1000)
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


def _dir_chain(win, path, stack, check, trusted=False):
    vol = win.volume(path[:3])
    for entry in _chain(path):
        check()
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


def _inventory(win, target, stack, check, issues, statistics):
    parent = ntpath.dirname(target)
    if parent == target:
        vol = win.volume(target[:3])
    else:
        vol = _dir_chain(win, parent, stack, check)
    pending = [(target, None, 0)]
    visited = 1
    files, snapshots = [], []

    def skip(reason):
        issues.add(reason)
        statistics["skipped_files"] += 1  # skipped entries; a subtree can be one entry

    while pending:
        check()
        path, is_dir, depth = pending.pop()
        try:
            # The top-level type need not be known, nor can following a link be
            # allowed when querying it. The handle policy rejects reparse points.
            h, info, path = win.lock(path, vol, stack, directory=is_dir)
        except (OSError, ValueError):
            skip("target_unreadable" if depth == 0 else "unreadable_or_unsafe_entry")
            continue
        if info.attributes & 0x4000:  # encrypted (EFS)
            skip("encrypted")
            continue
        if info.attributes & 0x10:
            snapshots.append((h, _snapshot(info)))
            if depth >= _MAX_DIR_DEPTH:
                skip("directory_limit")
                continue
            try:
                with os.scandir(_windows_path(path)) as entries:
                    for item in entries:
                        check()
                        if visited >= _MAX_ENTRIES:
                            skip("entry_limit")
                            break
                        visited += 1
                        try:
                            pending.append((_path(ntpath.join(path, item.name)), _is_directory(item), depth + 1))
                        except (OSError, ValueError):
                            skip("unreadable_or_unsafe_entry")
            except OSError:
                skip("unreadable_or_unsafe_entry")
        elif _size(info) > _MAX_FILE:
            skip("file_size_limit")
        elif _size(info) <= 5:  # cl_scandesc_callback does not scan these bytes
            skip("too_small_to_scan")
        else:
            files.append(path)
            snapshots.append((h, _snapshot(info)))
    statistics["expected_files"] = len(files)
    return files, snapshots


_SCAN_OPTIONS = (
    "--stdout", "--nocerts", "--official-db-only=yes", "--bytecode-unsigned=no",
    "--allmatch=yes", "--disable-cache", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
    "--alert-encrypted=yes", "--alert-exceeds-max=yes", "--alert-broken=yes", "--alert-broken-media=yes",
    "--max-scantime=0",  # process deadline instead; internal timeout can silently assume clean
    "--max-filesize=64M", "--max-scansize=192M", "--max-recursion=16", "--max-files=4096",
    "--pcre-max-filesize=192M", "--max-embeddedpe=192M", "--max-htmlnormalize=192M",
    "--max-htmlnotags=192M", "--max-scriptnormalize=192M", "--max-ziptypercg=192M",
)


def _analyse(output, files, issues, statistics):
    """Only match complete result records for independently inventoried paths."""
    expected = set(files)
    found, clean, threat_keys, threats = set(), set(), set(), []
    in_summary = False
    fields = {}
    engine_version = None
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
                if key in clean or key in found:
                    issues.add("invalid_output")
                clean.add(key)
                continue
            if value.endswith(" FOUND") and re.fullmatch(r"[A-Za-z0-9_.+@-]{1,256}", value[:-6]):
                name = value[:-6]
                if key in clean:
                    issues.add("invalid_output")
                found.add(key)
                if name.startswith("Heuristics.Encrypted."):
                    issues.add("encrypted")
                elif name.startswith("Heuristics.Limits."):
                    issues.add("archive_limit")
                elif name.startswith("Heuristics.Broken.") or name.startswith("Heuristics.BrokenMedia"):
                    issues.add("broken_content")
                elif (key, name) not in threat_keys:
                    if len(threats) == _MAX_THREATS:
                        issues.add("threat_limit")
                    else:
                        threat_keys.add((key, name))
                        threats.append({"path": key, "name": name})
                continue
        if line.startswith(("LibClamAV Warning:", "WARNING:")) and "database is older than 7 days" in line:
            issues.add("stale_database")
        elif line.startswith(("LibClamAV Error:", "ERROR:")) and re.search(
                r"(?i)database|(?:cli_)?cvd|(?:verify|verifying) (?:the )?(?:signature|integrity)", line):
            issues.add("database_error")
        else:
            issues.add("engine_diagnostic")
    if output and not output.endswith(b"\n"):
        issues.add("invalid_output")
    if in_summary and "errors" not in fields:
        fields["errors"] = 0  # ClamAV omits Total errors when zero
    statistics.update(fields)
    if fields.get("errors"):
        issues.add("engine_errors")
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


def scan_clamav(path, *, engine_dir, database_dir, deadline, cancel_event, logger=None):
    """Scan ordinary local file data streams without modifying the target.

    Coverage is of the default stream, subject to the formats ClamAV supports;
    this does not prove that every member of a container was analyzable.

    deadline is a finite absolute time.monotonic() value; cancel_event is a
    threading.Event or equivalent (None disables cancellation). Optional logger
    is a callable or logging.Logger-like. Statistics use None for unavailable engine counters;
    expected_files is submitted files and skipped_files counts observed skipped
    entries (a whole skipped subtree can count as one). exit_code belongs to
    clamscan, not the adapter. Paths in threats refer to top-level scan inputs.
    """
    statistics = dict.fromkeys(_SUMMARY.values())
    statistics.update(expected_files=0, skipped_files=0)
    issues, threats, database = set(), [], {}
    exit_code = engine_version = None
    stage = "unsupported_platform"

    def check():
        _check(deadline, cancel_event)

    def finish(status, note=None):
        if note:
            issues.add(note)
        verdict = "malicious" if threats else "not_flagged" if status == "completed" else "unknown"
        issue_messages = {
            "encrypted": "encrypted content", "archive_limit": "archive or scan limits",
            "broken_content": "damaged content", "file_size_limit": "file size limits",
            "directory_limit": "directory depth limit", "entry_limit": "entry limit",
            "unreadable_or_unsafe_entry": "unreadable or unsafe entries",
            "too_small_to_scan": "files too small for ClamAV", "empty_target": "no eligible file data",
            "target_changed": "target changed during the scan", "engine_errors": "engine errors",
            "engine_diagnostic": "engine diagnostics", "incomplete_coverage": "unconfirmed coverage",
            "invalid_output": "unrecognized engine output", "stale_database": "outdated signatures",
        }
        details = ", ".join(issue_messages[k] for k in sorted(issues) if k in issue_messages)
        if note in _MESSAGES:
            message = _MESSAGES[note]
        elif status == "partial":
            message = "ClamAV coverage was incomplete" + (": " + details if details else "") + "."
        elif threats:
            message = "ClamAV reported malware signatures."
        else:
            message = "ClamAV did not flag any scanned files."
        if threats and status != "completed":
            message += " Malware signatures were reported before completion."
        if logger is not None:
            try:
                log = logger if callable(logger) else logger.debug
                log(f"ClamAV: {status} / {verdict} (exit={exit_code})")
            except Exception:
                pass  # Diagnostics must not affect the scan outcome.
        return {"status": status, "verdict": verdict, "message": message, "threats": threats,
                "exit_code": exit_code, "statistics": statistics, "database": database,
                "engine_version": engine_version, "issues": sorted(issues)}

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
        with ExitStack() as trusted, ExitStack() as targets:
            root = win.program_files()
            exe, certs = _trusted_engine(win, root, _path(engine_dir), trusted, check)
            databases, metadata = _trusted_databases(win, root, _path(database_dir), trusted, check)
            stage = "target_unreadable"
            files, snapshots = _inventory(win, _path(path), targets, check, issues, statistics)
            check()
            if not files:
                return (finish("failed", "target_unreadable") if "target_unreadable" in issues
                        else finish("partial", "empty_target"))
            stage = "setup_error"
            with win.scratch(root) as scratch:
                # Use the UTF-8 list interface for target file paths.
                with open(ntpath.join(scratch, "openssl.cnf"), "xb"):
                    pass  # no environment- or installation-wide OpenSSL config
                code, version_output, stop = win.run(exe, ["--version", "--database=" + scratch],
                                                     scratch, deadline, cancel_event)
                if stop in ("cancelled", "timeout"):
                    return finish(stop, stop)
                version = re.fullmatch(rb"ClamAV ([0-9.]+)(?:/[^\r\n]*)?", version_output.strip())
                if code != 0 or not version or version[1].decode("ascii") != _ENGINE_VERSION:
                    return finish("unavailable", "incompatible_engine")
                manifest = ntpath.join(scratch, "targets.txt")
                with open(manifest, "xb") as stream:
                    for file in files:
                        check()
                        stream.write(file.encode("utf-8") + b"\n")
                args = [*_SCAN_OPTIONS, "--cvdcertsdir=" + certs, "--tempdir=" + scratch, "--file-list=" + manifest,
                        *("--database=" + db for db in databases)]
                exit_code, output, stop = win.run(exe, args, scratch, deadline, cancel_event)
                threats, found, clean, engine_version = _analyse(output, files, issues, statistics)
                if engine_version and engine_version.encode("ascii") == version[1] and statistics["known_viruses"]:
                    database = metadata
                else:
                    engine_version = None
                if stop is not None:
                    return finish(stop if stop in ("cancelled", "timeout") else "partial", stop)
            stage = "engine_error"
            for h, info in snapshots:
                check()
                if _snapshot(win.info(h)) != info:
                    issues.add("target_changed")
                    break
            check()
            status, note = _status(exit_code, issues, statistics, found, clean, engine_version)
            return finish(status, note)
    except _Stop as exc:
        return finish(exc.status, exc.issue)
    except (OSError, ValueError, TypeError, AttributeError, ImportError, OverflowError):
        try:
            check()
        except _Stop as exc:
            return finish(exc.status, exc.issue)
        return finish("unavailable" if stage in ("unsupported_platform", "untrusted_installation", "setup_error")
                      else "failed", stage)
