"""Explicit Windows x64 ClamAV discovery and transactional portable deployment.

Only deploy_clamav can publish files or use the network. No elevation, service,
PATH, registry or app configuration changes. Paths in inputs are hints, not trust.
"""

import errno
import hashlib
import ntpath
import os
import queue
import re
import shutil
import stat
import threading
import time
import zipfile
from contextlib import ExitStack, contextmanager
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from . import clamav as _cli

_RELEASE_DIR = "clamav-1.5.5.win.x64"
_ZIP_NAME = _RELEASE_DIR + ".zip"
_RELEASE_URL = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/" + _ZIP_NAME
_RELEASE_SIZE = 225800047
_RELEASE_SHA256 = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4"
_CERT_SHA256 = "60200e4b4b1b1b7257bb4550487aeb142034341f3300a8526e77a3134a940e9d"
_CACHE = "clamav-win-smoke-f135f2a7"
_TEMP_CACHE = "VirusWise-ClamAV-ZIP"
_TEMP_ZIP = "release.zip"
_LOCAL_APP_DATA = "f1b32785-6fba-4fcf-9d55-7b8e7f157091"
_MANAGED = "VirusWise-ClamAV"
_CHUNK = 1024 * 1024
_MAX_CVD = 256 * _CHUNK
_MAX_SIGN = 64 * 1024
_MAX_EXPANDED = 1024 * _CHUNK
_PROBE_LIMIT = 90
_LOCAL_PROBE_LIMIT = 2
_DEPLOY_LIMIT = 900
_READY = "ClamAV 1.5.5 已就绪；官方签名病毒库已验证并成功加载。"
_MISSING = "未找到受保护的 ClamAV 1.5.5 x64 引擎。"
_DB_MISSING = "已有兼容的 ClamAV 引擎；缺少完整的官方签名病毒库。"
_DB_INVALID = "ClamAV 无法验证或加载所选病毒库的官方分离签名。"
_PROTECTED = "ClamAV 位置不受信任；请使用受保护的 Program Files 下的目录。"
# Create explicitly: inheriting the DACL alone does not pin the NTFS owner.
_PUBLISH_SD = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"


class _Problem(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class _BadDatabase(_Problem):
    def __init__(self, status="failed", message=_DB_INVALID):
        super().__init__(status, message)


class _BadSource(Exception):
    """An optional cache source failed; do not catch destination write errors."""


def _result(status, message, engine=None, database=None, custom=False):
    return dict(status=status, message=message, engine_dir=engine, database_dir=database, custom=bool(custom))


def _failure(exc, engine=None, database=None, custom=False):
    if isinstance(exc, _Problem):
        status, text = exc.status, str(exc)
    elif isinstance(exc, _cli._Stop):
        status = "cancelled" if exc.issue == "cancelled" else "failed"
        text = {"cancelled": "已取消 ClamAV 操作。", "timeout": "ClamAV 操作超时。",
                "output_limit": "ClamAV 输出超出安全限制。",
                "incompatible_engine": _cli._MESSAGES["incompatible_engine"]}.get(exc.issue, _PROTECTED)
    else:
        status = "failed"
        winerror = getattr(exc, "winerror", None)
        if getattr(exc, "errno", None) == errno.ENOSPC or winerror in (39, 112):
            text = "Program Files 所在磁盘空间不足；原有安装未被覆盖。"
        elif isinstance(exc, PermissionError):
            text = "无法访问受保护的 ClamAV 路径；请检查目录权限，并使用已获管理员权限的可信程序。"
        elif winerror in (32, 33):
            text = "ClamAV 文件正在使用；请关闭相关进程后重试。"
        else:
            text = "ClamAV 操作失败；路径或文件无法安全访问。"
    result = _result(status, text, engine, database, custom)
    result['diagnostic'] = getattr(exc, 'diagnostic', None) or _diagnostic(
        'filesystem' if isinstance(exc, OSError) else 'setup',
        getattr(exc, 'issue', type(exc).__name__),
        winerror=getattr(exc, 'winerror', None), errno=getattr(exc, 'errno', None))
    return result


def _windows():
    if os.name == "nt":
        win = _cli._Windows()
        if win.x64():
            return win, win.program_files()
    raise _Problem("failed", "ClamAV 需要原生 Windows x64。")


def _diagnostic(stage, reason, *, code=None, output=b'', winerror=None, errno=None):
    # Do not log child-controlled text, including URLs, paths or terminal escapes.
    # Retain only fixed hints detected in a bounded prefix and tail.
    sample = (output[:32768] + b'\n' + output[-32768:]).lower()
    hints = {
        b'too many requests': 'rate_limit', b'forbidden': 'http_forbidden',
        b'timed out': 'timeout', b'could not resolve': 'dns',
        b'certificate': 'certificate', b'signature': 'signature',
        b'access is denied': 'access_denied', b'permission denied': 'access_denied',
        b'no such file': 'file_missing', b'failed to load': 'load_failed',
    }
    detail = dict(stage=stage, reason=reason)
    for name, value in (('exit_code', code), ('winerror', winerror), ('errno', errno)):
        if type(value) is int:
            detail[name] = value
    if output or reason == 'output_limit':
        detail['captured_bytes'] = len(output)
    matches = sorted({label for token, label in hints.items() if token in sample})
    if matches:
        detail['output_hints'] = ','.join(matches)
    return detail


def _annotate(exc, stage, reason, code=None, output=b''):
    exc.diagnostic = _diagnostic(stage, reason, code=code, output=output)
    return exc


def _probe_check(code, stop, stage, output):
    if stop:
        raise _annotate(_cli._Stop("failed", stop), stage, stop, code, output)
    if code is None:
        raise _annotate(_Problem("failed", "ClamAV 无法启动安全验证进程。"),
                        stage, 'launch_failed', code, output)


def _diagnostic_run(win, stage, *args):
    try:
        return win.run(*args)
    except OSError as exc:
        exc.diagnostic = _diagnostic(stage, type(exc).__name__, winerror=getattr(exc, 'winerror', None),
                                     errno=exc.errno)
        raise


def _trusted_engine(win, root, engine, locks, check):
    try:
        exe, certs = _cli._trusted_engine(win, root, engine, locks, check)
    except FileNotFoundError as exc:
        if exc.args == ("clamscan.exe",) or not _exists(engine):
            raise _Problem("missing", _MISSING) from exc
        raise _Problem("failed", "ClamAV 引擎目录缺少必要的证书或程序文件。") from exc
    except ValueError as exc:
        raise _Problem("failed", _PROTECTED) from exc
    # The trusted path protects binaries and DLLs. Pin Cisco's actual CA as
    # well, so a custom certificate directory cannot redefine "official".
    with os.scandir(_cli._windows_path(certs)) as entries:
        names = [entry.name.casefold() for entry in entries]  # engine walk is already bounded and locked
    with open(_cli._windows_path(ntpath.join(certs, "clamav.crt")), "rb") as stream:
        digest = hashlib.sha256(stream.read(_MAX_SIGN + 1)).hexdigest()
    if names != ["clamav.crt"] or digest != _CERT_SHA256:
        raise _Problem("failed", "ClamAV 未使用发行版内置的官方 CVD 验签根证书。")
    return exe, certs


def _probe_engine(win, exe, scratch, deadline, cancel_event):
    code, output, stop = _diagnostic_run(win, 'engine_version', exe, ["--version", "--database=" + scratch],
                                         scratch, deadline, cancel_event)
    _probe_check(code, stop, 'engine_version', output)
    version = rb"ClamAV " + re.escape(_cli._ENGINE_VERSION.encode("ascii")) + rb"(?:/[^\r\n]*)?"
    if code != 0 or not re.fullmatch(version, output.strip()):
        raise _annotate(_Problem("failed", _cli._MESSAGES["incompatible_engine"]),
                        'engine_version', 'unexpected_version', code, output)


def _db_signature(db, version):
    return f"{db[:-4]}-{version}.cvd.sign"


def _probe_database(win, root, exe, certs, database, scratch, deadline, cancel_event):
    def check():
        _cli._check(deadline, cancel_event)

    with ExitStack() as locks:
        try:
            dbs, metadata = _cli._trusted_databases(win, root, database, locks, check)
            for db in dbs:
                sig = _db_signature(db, metadata[ntpath.basename(db)]["version"])
                if (not 512 < os.stat(_cli._windows_path(db)).st_size <= _MAX_CVD
                        or not 0 < os.stat(_cli._windows_path(sig)).st_size <= _MAX_SIGN):
                    raise _BadDatabase()
        except _cli._Stop as exc:
            if exc.issue == "missing_database":
                raise _BadDatabase("database_missing", _DB_MISSING) from exc
            if exc.issue == "invalid_database":
                raise _BadDatabase() from exc
            raise
        except ValueError as exc:
            raise _BadDatabase("failed", _PROTECTED) from exc
        probe = ntpath.join(scratch, "probe.txt")
        manifest = ntpath.join(scratch, "probe-list.txt")
        if not _exists(probe):
            with open(probe, "xb") as stream:
                stream.write(b"VirusWise ClamAV readiness check: harmless local text.\n")
            with open(manifest, "xb") as stream:
                stream.write(probe.encode("utf-8") + b"\n")
        # This switch disables the legacy embedded MD5/RSA fallback. Each
        # explicit CVD must pass its detached signature and the real cl_load.
        args = [*_cli._SCAN_OPTIONS, "--fips-limits", "--cvdcertsdir=" + certs, "--tempdir=" + scratch,
                "--file-list=" + manifest, *("--database=" + db for db in dbs)]
        code, output, stop = _diagnostic_run(win, 'database_load', exe, args, scratch, deadline, cancel_event)
        _probe_check(code, stop, 'database_load', output)
        statistics = dict.fromkeys(_cli._SUMMARY.values())
        statistics["expected_files"] = 1
        issues = set()
        _, found, clean, version = _cli._analyse(output, [probe], issues, statistics)
        if _cli._status(code, issues, statistics, found, clean, version)[0] != "completed" or code != 0:
            raise _annotate(_BadDatabase(), 'database_load', 'validation_failed', code, output)
        check()


def _inspect(win, root, engine, databases, deadline, cancel_event, custom):
    """Validate one engine, then try the ordered database paths against it."""
    selected = None
    def check():
        _cli._check(deadline, cancel_event)

    try:
        engine = _cli._path(engine)
        with ExitStack() as locks:
            exe, certs = _trusted_engine(win, root, engine, locks, check)
            # Keep a protected ancestor locked throughout scratch creation/use.
            with win.scratch(root) as scratch:
                with open(ntpath.join(scratch, "openssl.cnf"), "xb"):
                    pass
                _probe_engine(win, exe, scratch, min(deadline, time.monotonic() + 15), cancel_event)
                for folder in databases:
                    check()
                    try:
                        folder = _cli._path(folder)
                        _probe_database(win, root, exe, certs, folder, scratch, deadline, cancel_event)
                        return _result("ready", _READY, engine, folder, custom), True
                    except _BadDatabase as exc:
                        failure = _failure(exc, engine, folder, custom)
                    except (ValueError, TypeError, OSError) as exc:
                        failure = _failure(exc, engine, folder if isinstance(folder, str) else None, custom)
                    if selected is None or (selected['status'] == "database_missing" and failure['status'] == "failed"):
                        selected = failure
        return selected or _result("database_missing", _DB_MISSING, engine, custom=custom), True
    except (_Problem, _cli._Stop, OSError, ValueError, TypeError) as exc:
        result = _failure(exc, engine if isinstance(engine, str) else None, custom=custom)
        return result, False


def _defaults(root):
    managed = ntpath.join(root, _MANAGED)
    return managed, ntpath.join(managed, "engine"), ntpath.join(managed, "database")


def _discovery_candidates(root, saved):
    _, managed_engine, managed_db = _defaults(root)
    official = ntpath.join(root, "ClamAV")
    candidates = []
    if isinstance(saved, dict) and saved.get("engine_dir"):
        candidates.append((saved["engine_dir"], (saved.get("database_dir"), managed_db), saved.get("custom") is True))
    candidates.extend(((managed_engine, (managed_db,), False),
                       (official, (ntpath.join(official, "database"), official, managed_db), False)))
    seen = set()
    for engine, folders, custom in candidates:
        # Avoid checking the same pair twice when saved equals the default.
        normalized = ntpath.normcase(engine) if isinstance(engine, str) else None
        folders = tuple(dict.fromkeys(folder for folder in folders if isinstance(folder, str) and folder))
        folders = tuple(folder for folder in folders if (normalized, ntpath.normcase(folder)) not in seen)
        seen.update((normalized, ntpath.normcase(folder)) for folder in folders)
        if folders:
            yield engine, folders, custom


def _discover(win, root, saved, deadline, cancel_event):
    problem = engine_only = None
    for engine, folders, custom in _discovery_candidates(root, saved):
        _cli._check(deadline, cancel_event)
        result, engine_ok = _inspect(win, root, engine, folders, deadline, cancel_event, custom)
        if result["status"] in ("ready", "cancelled"):
            return result
        if engine_ok and engine_only is None:
            engine_only = dict(result, status="database_missing")
        elif result["status"] == "failed" and problem is None:
            problem = result
    _cli._check(deadline, cancel_event)
    return engine_only or problem or _result("missing", _MISSING)


def probe_local_clamav(saved=None, *, cancel_event=None):
    """Look for readable local files, not a ready or validated installation.

    Only fixed paths, handles and CVD headers; no tree walk, process, scratch,
    download, signature verification or full CVD reads. Manual operations must
    perform their existing independent validation.
    """
    deadline = time.monotonic() + _LOCAL_PROBE_LIMIT

    def check():
        _cli._check(deadline, cancel_event)

    incomplete = unreadable = False
    try:
        check()
        win, root = _windows()
        for engine, folders, custom in _discovery_candidates(root, saved):
            check()
            try:
                engine = _cli._path(engine)
                if not _cli._below(engine, root):
                    raise ValueError("engine outside Program Files")
                with ExitStack() as locks:
                    volume = _cli._dir_chain(win, engine, locks, check, trusted=True)
                    exe = ntpath.join(engine, "clamscan.exe")
                    check()
                    _, info, _ = win.lock(exe, volume, locks, trusted=True, directory=False)
                    if not _cli._size(info):
                        raise ValueError("empty executable")
                    certs = ntpath.join(engine, "certs")
                    check()
                    win.lock(certs, volume, locks, trusted=True, directory=True)
                    check()
                    _, info, _ = win.lock(ntpath.join(certs, "clamav.crt"), volume, locks,
                                          trusted=True, directory=False)
                    if not 0 < _cli._size(info) <= _MAX_SIGN:
                        raise ValueError("unexpected certificate size")
            except FileNotFoundError:
                continue
            except (OSError, ValueError, TypeError):
                unreadable = True
                continue
            incomplete = True
            for folder in folders:
                check()
                try:
                    folder = _cli._path(folder)
                    with ExitStack() as locks:
                        # Validates paths and reads only the fixed 512-byte headers;
                        # detached signatures are opened, not read or authenticated.
                        _cli._trusted_databases(win, root, folder, locks, check)
                except _cli._Stop as exc:
                    if exc.issue not in ("missing_database", "invalid_database"):
                        raise
                    unreadable |= exc.issue == "invalid_database"
                except (OSError, ValueError, TypeError):
                    unreadable = True
                else:
                    check()
                    return _result("files_found", "已找到 ClamAV 本地文件；扫描时将完整验证。",
                                   engine, folder, custom)
        check()
        if not unreadable:
            if incomplete:
                return _result("database_missing", "已找到 ClamAV 引擎，但本地病毒库文件不完整。")
            return _result("missing", "未找到完整的 ClamAV 本地引擎文件。")
    except (_Problem, _cli._Stop, OSError, ValueError, TypeError, ImportError) as exc:
        if isinstance(exc, _cli._Stop) and exc.issue == "cancelled":
            return _result("cancelled", "已取消 ClamAV 本地文件检查。")
        if isinstance(exc, _cli._Stop) and exc.issue == "timeout":
            return _result("failed", "ClamAV 本地文件检查超时；扫描时将重新检查。")
    return _result("failed", "无法读取 ClamAV 本地文件；扫描时将重新检查。")


def discover_clamav(saved=None, *, cancel_event=None):
    """Check saved, managed, then conventional Program Files installations offline."""
    deadline = time.monotonic() + _PROBE_LIMIT
    try:
        _cli._check(deadline, cancel_event)
        win, root = _windows()
        return _discover(win, root, saved, deadline, cancel_event)
    except (_Problem, _cli._Stop, OSError, ValueError, TypeError, ImportError) as exc:
        return _failure(exc)


def validate_clamav(engine_dir, database_dir, *, cancel_event=None):
    """Verify one user-selected pair offline, without saving the selection."""
    deadline = time.monotonic() + _PROBE_LIMIT
    try:
        _cli._check(deadline, cancel_event)
        win, root = _windows()
        result, _ = _inspect(win, root, _cli._path(engine_dir), (_cli._path(database_dir),),
                                deadline, cancel_event, True)
        return result
    except (_Problem, _cli._Stop, OSError, ValueError, TypeError, ImportError) as exc:
        return _failure(exc, custom=True)


def _exists(path):
    try:
        os.lstat(_cli._windows_path(path))
        return True
    except FileNotFoundError:
        return False


def _progress(callback, message):
    if callback is not None:
        try:
            callback(message)
        except Exception:
            pass  # A status observer cannot affect publication or rollback.


@contextmanager
def _deployment_lock(win, root):
    # Protected parent is already pinned. No named kernel-object squatting or
    # stale lock after a crash; DELETE_ON_CLOSE is scoped to this new file only.
    path = _cli._windows_path(ntpath.join(root, ".VirusWise-ClamAV.deploy.lock"))
    handle = win.kernel.CreateFileW(path, 0x10000, 0, None, 1, 0x04000100, None)
    if handle == win.c.c_void_p(-1).value or not handle:
        if win.c.get_last_error() in (32, 80, 183):
            raise _Problem("failed", "另一个 ClamAV 部署正在进行，或部署锁发生冲突。")
        win.require(False)
    try:
        yield
    finally:
        win.kernel.CloseHandle(handle)


class _Staged:
    def __init__(self, win, attrs):
        self.win, self.attrs = win, attrs

    def mkdir(self, path):
        self.win.require(self.win.kernel.CreateDirectoryW(_cli._windows_path(path), self.attrs))
        return path

    @contextmanager
    def create(self, path):
        import msvcrt
        win = self.win
        handle = win.kernel.CreateFileW(_cli._windows_path(path), 0x40000000, 0, self.attrs, 1, 0x80, None)
        win.require(handle and handle != win.c.c_void_p(-1).value)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
        except BaseException:
            win.kernel.CloseHandle(handle)
            raise
        with os.fdopen(fd, "wb") as stream:
            yield stream


@contextmanager
def _source(win, path, check, minimum, maximum, *, exact=None):
    with ExitStack() as stack:
        try:
            vol = _cli._dir_chain(win, ntpath.dirname(path), stack, check)
            _, info, _ = win.lock(path, vol, stack, directory=False)
            size = _cli._size(info)
            if not minimum <= size <= maximum or exact is not None and size != exact:
                raise _BadSource("unexpected input size")
            stream = stack.enter_context(open(_cli._windows_path(path), "rb"))
        except (OSError, ValueError) as exc:
            raise _BadSource("cannot safely open input") from exc
        yield stream, size


def _read_source(stream, size):
    try:
        return stream.read(size)
    except OSError as exc:
        raise _BadSource("cannot read input") from exc


def _copy(read, output, size, check, digest=None):
    written = 0
    while True:
        check()
        chunk = read(_CHUNK)
        if not chunk:
            break
        written += len(chunk)
        if written > size:
            raise _BadSource("input exceeds its size bound")
        output.write(chunk)
        if digest is not None:
            digest.update(chunk)
    if written != size:
        raise _BadSource("truncated input")


class _ReleaseRedirect(HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if (target.scheme != "https" or target.netloc.lower() not in
                ("release-assets.githubusercontent.com", "objects.githubusercontent.com")):
            raise URLError("unexpected release redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_download_gate = threading.Lock()


def _download(output, check, digest):
    # The worker only reads the network, never touches files, and cannot hold
    # cancellation hostage in DNS/TLS. Back-pressure caps queued body bytes.
    chunks = queue.Queue(maxsize=2)
    stopped = threading.Event()
    if not _download_gate.acquire(blocking=False):
        raise _Problem("failed", "上一项 ClamAV 下载尚在关闭，请稍后重试。")

    def send(value):
        while not stopped.is_set():
            try:
                chunks.put(value, timeout=0.1)
                return
            except queue.Full:
                pass

    def fetch():
        try:
            opener = build_opener(ProxyHandler({}), _ReleaseRedirect())
            req = Request(_RELEASE_URL, headers={"User-Agent": "VirusWise ClamAV Deployment",
                                                 "Accept-Encoding": "identity"})
            with opener.open(req, timeout=10) as response:
                length = response.headers.get("Content-Length")
                if response.status != 200 or (length is not None and length != str(_RELEASE_SIZE)):
                    raise _BadSource("unexpected release response")
                while not stopped.is_set():
                    chunk = response.read1(_CHUNK)
                    send(chunk)
                    if not chunk:
                        break
        except Exception as exc:
            send(exc)
        finally:
            _download_gate.release()

    try:
        threading.Thread(target=fetch, daemon=True, name="ClamAV release download").start()
    except BaseException:
        _download_gate.release()
        raise

    deadline = time.monotonic() + 360

    def read(_size):
        while True:
            check()
            _cli._check(deadline, None)
            try:
                value = chunks.get(timeout=0.1)
            except queue.Empty:
                continue
            if isinstance(value, Exception):
                raise _Problem("failed", "无法从 Cisco 的固定发布地址下载 ClamAV ZIP。") from value
            return value

    try:
        _copy(read, output, _RELEASE_SIZE, check, digest)
    finally:
        stopped.set()


def _zip_entry(win, stack, parent, name, *, directory=False, disposition=1, access=1,
               share=1):
    """Pin one component. Never perform a writable open through a DOS path."""
    c, w = win.c, win.w

    class UnicodeName(c.Structure):
        _fields_ = [("length", w.USHORT), ("capacity", w.USHORT), ("buffer", c.c_void_p)]

    class Attributes(c.Structure):
        _fields_ = [("length", w.ULONG), ("root", w.HANDLE), ("name", c.c_void_p),
                    ("flags", w.ULONG), ("descriptor", c.c_void_p), ("qos", c.c_void_p)]

    if not name or name in (".", "..") or any(part in name for part in ("\\", "/", ":", "\0")):
        raise ValueError("invalid cache component")
    encoded = name.encode("utf-16-le", "surrogatepass")
    raw = c.create_string_buffer(encoded + b"\0\0")
    un = UnicodeName(len(encoded), len(encoded) + 2, c.addressof(raw))
    # OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE. Open (not follow) reparse
    # points and do not recall offline file data. All names are single components.
    attrs = Attributes(c.sizeof(Attributes), parent, c.addressof(un), 0x1040, None, None)
    io, handle = (c.c_void_p * 2)(), w.HANDLE()
    status = win.nt.NtCreateFile(c.byref(handle), 0x100080 | access, c.byref(attrs), io, None,
                                 0, share, disposition, 0x200020 | (1 if directory else 0x400040), None, 0)
    if status < 0:
        raise c.WinError(win.nt.RtlNtStatusToDosError(status))
    stack.callback(win.kernel.CloseHandle, handle.value)
    info = win.info(handle)
    if (win.kernel.GetFileType(handle) != 1 or bool(info.attributes & 0x10) != directory
            or info.attributes & (0x400 | 0x1000 | 0x40000 | 0x400000)
            or not directory and info.links != 1):
        raise ValueError("unsafe cache entry")
    return handle.value, info


def _zip_parent(win, stack, path, check):
    # Only open the fixed-volume drive root by path, then walk relative
    # handles. Ancestor aliases and concurrent renames cannot redirect opens.
    root = path[:3]
    check()
    handle, _, _ = win.lock(root, win.volume(root), stack, directory=True, data=False)
    for name in path[3:].split("\\") if path[3:] else ():
        check()
        handle, _ = _zip_entry(win, stack, handle, name, directory=True)
    return handle


@contextmanager
def _zip_source(win, path, check):
    with ExitStack() as stack:
        try:
            parent = _zip_parent(win, stack, ntpath.dirname(path), check)
            handle, info = _zip_entry(win, stack, parent, ntpath.basename(path))
            if _cli._size(info) != _RELEASE_SIZE:
                raise _BadSource("unexpected cache size")
        except (OSError, ValueError) as exc:
            raise _BadSource("cannot safely open ZIP cache") from exc
        c = win.c
        buf, got = c.create_string_buffer(_CHUNK), win.w.DWORD()

        def read(n):
            if not win.kernel.ReadFile(handle, buf, n, c.byref(got), None):
                if c.get_last_error() == 38:  # ERROR_HANDLE_EOF
                    return b""
                raise _BadSource("cannot read ZIP cache")
            return buf.raw[:got.value]

        yield read


def _cache_rename(win, handle, parent):
    c, w = win.c, win.w

    class Rename(c.Structure):
        _fields_ = [("replace", w.BOOL), ("root", w.HANDLE), ("length", w.DWORD),
                    ("name", c.c_wchar * len(_TEMP_ZIP))]

    # Native FileRenameInformation accepts a directory handle as RootDirectory.
    # The Win32 SetFileInformationByHandle wrapper does not. Never replace.
    info = Rename(False, parent, len(_TEMP_ZIP.encode("utf-16-le")), _TEMP_ZIP)
    rename = win.nt.NtSetInformationFile
    rename.argtypes = (w.HANDLE, c.c_void_p, c.c_void_p, w.ULONG, c.c_int)
    rename.restype = c.c_long
    io = (c.c_void_p * 2)()
    status = rename(handle, io, c.byref(info), c.sizeof(info), 10)
    if status < 0:
        raise c.WinError(win.nt.RtlNtStatusToDosError(status))


def _retain_zip(win, path, cache_dir, check, progress):
    try:
        with ExitStack() as stack:
            parent = _zip_parent(win, stack, ntpath.dirname(cache_dir), check)
            # Native rename opens this destination directory for write internally.
            # Never share DELETE; the rename is still relative to this exact handle.
            slot, _ = _zip_entry(win, stack, parent, _TEMP_CACHE, directory=True, disposition=3, share=3)
            try:
                # A pre-existing slot (valid or not) belongs to someone else
                # from this operation's perspective. Do not write over it.
                _zip_entry(win, stack, slot, _TEMP_ZIP, access=0)
            except FileNotFoundError:
                pass
            else:
                return

            c, w = win.c, win.w
            write_file = win.kernel.WriteFile
            write_file.argtypes = (w.HANDLE, c.c_void_p, w.DWORD, c.c_void_p, c.c_void_p)
            write_file.restype = w.BOOL
            handle, _ = _zip_entry(win, stack, slot, "release.pending", disposition=2,
                                   access=0x10002, share=0)  # FILE_CREATE, DELETE | FILE_WRITE_DATA
            published = False
            try:
                _progress(progress, "保存已验证的 ClamAV 发布 ZIP 到临时缓存…")
                count = w.DWORD()

                class Pending:
                    def write(self, chunk):
                        win.require(write_file(handle, chunk, len(chunk), c.byref(count), None))
                        if count.value != len(chunk):
                            raise _BadSource("short cache write")

                digest = hashlib.sha256()
                with open(_cli._windows_path(path), "rb") as source:
                    _copy(source.read, Pending(), _RELEASE_SIZE, check, digest)
                if digest.hexdigest() != _RELEASE_SHA256:
                    raise _BadSource("unexpected staging digest")
                check()
                _cache_rename(win, handle, slot)
                published = True
            finally:
                if not published:
                    # Clean up only this exact newly-created file; never unlink
                    # by name in the user-owned directory. Do not mask cancellation.
                    delete = c.c_ubyte(1)
                    win.kernel.SetFileInformationByHandle(handle, 4, c.byref(delete), c.sizeof(delete))
    except (OSError, ValueError, _BadSource):
        _progress(progress, "未能保存 ClamAV ZIP 缓存；继续本次部署。")


def _copy_cached_zip(win, stage, path, candidate, check, progress):
    created = False
    try:
        with _zip_source(win, candidate, check) as read:
            _progress(progress, "校验本机缓存的 ClamAV 发布 ZIP…")
            digest = hashlib.sha256()
            with stage.create(path) as output:
                created = True
                _copy(read, output, _RELEASE_SIZE, check, digest)
            if digest.hexdigest() == _RELEASE_SHA256:
                return True
            raise _BadSource("wrong archive digest")
    except _BadSource:
        if created:
            os.unlink(_cli._windows_path(path))  # Only our copy in protected staging.
            _progress(progress, "ClamAV ZIP 缓存未通过校验；将尝试其他来源。")
        return False


def _verified_zip(win, stage, path, cache, check, progress):
    check()
    try:
        from utils.storage_paths import temp_override
        parent = temp_override() or ntpath.join(win.known_folder(_LOCAL_APP_DATA), "Temp")
        temp_cache = _cli._path(ntpath.join(parent, _TEMP_CACHE))
    except (OSError, ValueError):
        temp_cache = None
    if temp_cache and _copy_cached_zip(win, stage, path, ntpath.join(temp_cache, _TEMP_ZIP), check, progress):
        return
    if not cache or not _copy_cached_zip(win, stage, path, ntpath.join(cache, _ZIP_NAME), check, progress):
        check()
        _progress(progress, "下载 Cisco 的固定版本 ClamAV ZIP…")
        digest = hashlib.sha256()
        try:
            with stage.create(path) as output:
                _download(output, check, digest)
        except _BadSource as exc:
            raise _Problem("failed", "下载的 ClamAV ZIP 长度不符合固定发布版本。") from exc
        if digest.hexdigest() != _RELEASE_SHA256:
            raise _Problem("failed", "下载的 ClamAV ZIP SHA-256 不符合固定发布版本。")
    if temp_cache:
        _retain_zip(win, path, temp_cache, check, progress)
        check()


def _zip_plan(archive, check):
    """Preflight the whole central directory before writing anything from it."""
    entries = archive.infolist()
    if not 1 <= len(entries) <= 1024:
        raise _BadSource("unexpected ZIP entries")
    planned, names, directories = [], {}, {}
    total = 0
    for info in entries:
        check()
        name, is_dir = info.orig_filename, info.is_dir()
        attrs = info.external_attr & 0xffff
        kind = stat.S_IFMT(info.external_attr >> 16)
        if (name != info.filename or not re.fullmatch(r"[A-Za-z0-9_ .+()/\-]{1,200}", name)
                or attrs & (0x400 | 0x40) or attrs & 0x10 and not is_dir
                or kind not in (0, stat.S_IFDIR if is_dir else stat.S_IFREG)
                or info.flag_bits & ~0x80e or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            raise _BadSource("unsafe ZIP metadata")
        parts = tuple((name[:-1] if is_dir else name).split("/"))
        if parts[0] != _RELEASE_DIR or len(parts) > 12 or (len(parts) == 1 and not is_dir):
            raise _BadSource("unexpected ZIP layout")
        # Exercising the adapter's Windows path grammar rejects DOS devices,
        # empty/dot components, trailing dot/space and ADS. ASCII excludes
        # Windows short-name aliases (tilde) and Unicode case surprises.
        try:
            _cli._path("C:\\" + "\\".join(parts))
        except ValueError as exc:
            raise _BadSource("ambiguous ZIP member path") from exc
        relative = parts[1:]
        key = tuple(part.lower() for part in relative)
        if key in names:
            raise _BadSource("duplicate ZIP entry")
        names[key] = is_dir
        for depth in range(1, len(relative) + 1 if is_dir else len(relative)):
            upper = relative[:depth]
            lower = key[:depth]
            if directories.setdefault(lower, upper) != upper:
                raise _BadSource("conflicting ZIP directory spelling")
        total += info.file_size
        if (total > _MAX_EXPANDED or info.file_size > 320 * _CHUNK
                or is_dir and (info.file_size or info.compress_size)):
            raise _BadSource("ZIP expansion exceeds safety limit")
        if not is_dir:
            planned.append((info, relative))
    if any(key in names and not names[key] for key in directories):
        raise _BadSource("ZIP file/directory collision")
    files = {relative for _, relative in planned}
    if not {(name,) for name in ("clamscan.exe", "freshclam.exe", "libclamav.dll", "libfreshclam.dll")} <= files \
            or ("certs", "clamav.crt") not in files:
        raise _BadSource("incomplete release payload")
    return sorted(directories.values(), key=lambda parts: (len(parts), parts)), planned


def _extract(win, stage, zip_path, destination, check):
    with ExitStack() as locks:
        vol = _cli._dir_chain(win, ntpath.dirname(zip_path), locks, check, trusted=True)
        win.lock(zip_path, vol, locks, trusted=True, directory=False)
        try:
            with open(_cli._windows_path(zip_path), "rb") as stream, zipfile.ZipFile(stream) as archive:
                directories, files = _zip_plan(archive, check)
                stage.mkdir(destination)
                for parts in directories:
                    check()
                    stage.mkdir(_cli._path(ntpath.join(destination, *parts)))
                for info, parts in files:
                    check()
                    path = _cli._path(ntpath.join(destination, *parts))
                    with archive.open(info) as source, stage.create(path) as output:
                        _copy(source.read, output, info.file_size, check)
        except (_BadSource, zipfile.BadZipFile, NotImplementedError) as exc:
            raise _Problem("failed", "ClamAV ZIP 结构或路径不安全，已拒绝解压。") from exc


def _copy_databases(win, stage, source, destination, check):
    for name in _cli._DATABASES:
        source_db = ntpath.join(source, name)
        with _source(win, source_db, check, 513, _MAX_CVD) as (stream, size):
            header = _read_source(stream, 512)
            match = re.match(rb"ClamAV-VDB:[^:]+:([0-9]{1,10}):", header)
            if not match:
                raise _BadSource("invalid CVD header")
            sign = _db_signature(name, int(match[1]))
            stream.seek(0)
            with stage.create(ntpath.join(destination, name)) as output:
                _copy(lambda n: _read_source(stream, n), output, size, check)
        with _source(win, ntpath.join(source, sign), check, 1, _MAX_SIGN) as (stream, size):
            with stage.create(ntpath.join(destination, sign)) as output:
                _copy(lambda n: _read_source(stream, n), output, size, check)


def _freshclam(win, root, updater, work, scratch, deadline, cancel_event):
    with ExitStack() as locks:
        def check():
            _cli._check(deadline, cancel_event)

        _, certs = _trusted_engine(win, root, updater, locks, check)
        exe = ntpath.join(updater, "freshclam.exe")
        # This directory is from the just-verified, locked ZIP only; no external
        # updater, existing FreshClam configuration, or cache executable is used.
        config = ntpath.join(scratch, "freshclam.conf")
        # The bounded, detached-only clamscan probe handles the actual load.
        with open(config, "xb") as stream:
            stream.write(b"DatabaseMirror database.clamav.net\nMaxAttempts 1\nConnectTimeout 10\n"
                         b"ReceiveTimeout 35\nScriptedUpdates no\nTestDatabases no\n")
        # Windows FreshClam can emit progress even when stdout is a pipe.
        # Keep errors, but avoid spending the output budget on progress updates.
        args = ["--config-file=" + config, "--datadir=" + work, "--cvdcertsdir=" + certs,
                "--stdout", "--quiet"]
        code, output, stop = _diagnostic_run(win, 'freshclam_download', exe, args, scratch,
                                             min(deadline, time.monotonic() + 240), cancel_event)
        _probe_check(code, stop, 'freshclam_download', output)
        if code != 0:
            raise _annotate(_Problem("failed", f"FreshClam 未能取得官方病毒库（退出码 {code}）；请检查网络后重试。"),
                            'freshclam_download', 'nonzero_exit', code, output)


def _cache_path(cache_root):
    if cache_root is None:
        return None
    try:
        return ntpath.join(_cli._path(cache_root), _CACHE)
    except (TypeError, ValueError):
        return None  # Never turn a relative, network or device path into a source.


def _prepare(win, root, stage, scratch, cache, engine, database, release, check, deadline, cancel_event, progress):
    """Prepare only missing components; verify the actual selected pair."""
    probe_dir = stage.mkdir(ntpath.join(scratch, "probe"))
    with open(ntpath.join(probe_dir, "openssl.cnf"), "xb"):
        pass

    def get_release():
        zip_path = ntpath.join(scratch, _ZIP_NAME)
        _verified_zip(win, stage, zip_path, cache, check, progress)
        _progress(progress, "在受保护的暂存目录中检查并解压已验证的 ZIP…")
        _extract(win, stage, zip_path, release, check)
        os.unlink(_cli._windows_path(zip_path))

    if engine == release:
        get_release()

    with ExitStack() as locks:
        exe, certs = _trusted_engine(win, root, engine, locks, check)
        _probe_engine(win, exe, probe_dir, min(deadline, time.monotonic() + 15), cancel_event)

        def probe_db(path):
            _progress(progress, "验证官方分离签名，并测试 ClamAV 病毒库加载…")
            _probe_database(win, root, exe, certs, path, probe_dir,
                            min(deadline, time.monotonic() + _PROBE_LIMIT), cancel_event)

        if _exists(database):
            # Caller only supplies an already-existing managed database here
            # when adding an engine. Never remove it if validation fails.
            probe_db(database)
            return
        stage.mkdir(database)
        if cache:
            _progress(progress, "在受保护的暂存目录中验证本机缓存病毒库…")
            try:
                _copy_databases(win, stage, ntpath.join(cache, "official-db"), database, check)
                probe_db(database)
                return
            except (_BadSource, _BadDatabase):
                # Stage-owned only, no touching the original cached files.
                shutil.rmtree(_cli._windows_path(database))
                stage.mkdir(database)
                _progress(progress, "本机缓存缺失或未通过验证；将尝试获取官方病毒库。")
        check()
        if engine != release:
            get_release()  # External engine is preserved; updater stays temporary.
        _progress(progress, "通过已验证的 FreshClam 获取官方签名病毒库…")
        fresh = stage.mkdir(ntpath.join(scratch, "fresh-db"))
        _freshclam(win, root, release, fresh, probe_dir, deadline, cancel_event)
        try:
            _copy_databases(win, stage, fresh, database, check)
        except _BadSource as exc:
            raise _Problem("failed", "FreshClam 未提供完整的官方 CVD 和匹配的分离签名。") from exc
        probe_db(database)


def deploy_clamav(*, cache_root=None, existing=None, cancel_event=None, progress=None):
    """Explicitly prepare missing ClamAV components and commit by a non-replacing rename.

    existing is an untrusted discovery hint; cache_root is the optional DATA_DIR.
    progress(message) runs on the calling thread and must be nonblocking.
    Once the final rename succeeds, cancellation is too late and ready is returned.
    """
    deadline = time.monotonic() + _DEPLOY_LIMIT
    ready = None
    preserved_engine = None
    custom = False

    def check():
        _cli._check(deadline, cancel_event)

    try:
        check()
        win, root = _windows()
        with ExitStack() as parents:
            _cli._dir_chain(win, root, parents, check, trusted=True, publish_parent=True)
            with _deployment_lock(win, root):
                _progress(progress, "检查现有 ClamAV 安装…")
                current = _discover(win, root, existing, min(deadline, time.monotonic() + _PROBE_LIMIT), cancel_event)
                check()
                if current["status"] in ("ready", "cancelled"):
                    return current
                if current["status"] == "database_missing":
                    preserved_engine, custom = current["engine_dir"], current["custom"]
                managed, managed_engine, managed_db = _defaults(root)
                managed_exists = _exists(managed)
                need_engine = preserved_engine is None
                if managed_exists:
                    _cli._dir_chain(win, managed, parents, check, trusted=True, publish_parent=True)
                    db_exists = _exists(managed_db)
                    if (need_engine and (_exists(managed_engine) or not db_exists)) or (not need_engine and db_exists):
                        raise _Problem("failed", "托管 ClamAV 目标已存在或发生冲突；未覆盖现有文件。")
                else:
                    db_exists = False

                cache = _cache_path(cache_root)
                with win.scratch(root) as scratch, win.security_attributes(_PUBLISH_SD) as attrs:
                    stage = _Staged(win, attrs)
                    publish = stage.mkdir(ntpath.join(scratch, "publish"))
                    staged_engine = ntpath.join(publish, "engine")
                    staged_db = ntpath.join(publish, "database")
                    engine = staged_engine if need_engine else preserved_engine
                    database = managed_db if db_exists else staged_db
                    release = staged_engine if need_engine else ntpath.join(scratch, "temporary-updater")
                    _prepare(win, root, stage, scratch, cache, engine, database, release,
                             check, deadline, cancel_event, progress)
                    if not managed_exists:
                        source, target = publish, managed
                    elif need_engine:
                        source, target = staged_engine, managed_engine
                    else:
                        source, target = staged_db, managed_db
                    _progress(progress, "检查已通过，正在发布托管 ClamAV 文件…")
                    check()
                    try:
                        # On Windows os.rename does not replace existing paths.
                        # Avoid os.replace, copytree, or multi-rename commits.
                        os.rename(_cli._windows_path(source), _cli._windows_path(target))
                    except FileExistsError as exc:
                        raise _Problem("failed", "托管 ClamAV 目标已出现；未覆盖现有文件。") from exc
                    ready = _result("ready", _READY, preserved_engine or managed_engine, managed_db, custom)
        return ready
    except (_Problem, _cli._Stop, OSError, ValueError, TypeError, ImportError) as exc:
        if ready is not None:
            # Publication succeeded, but the private stage couldn't be removed.
            ready["message"] += " 受保护的临时目录未能完全清理。"
            return ready
        if cancel_event is not None and cancel_event.is_set():
            return _result("cancelled", "已取消 ClamAV 操作。", preserved_engine, custom=custom)
        result = _failure(exc, preserved_engine, custom=custom)
        if isinstance(exc, _BadDatabase):
            result['status'] = 'failed'
        return result
