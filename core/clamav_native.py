"""ClamAV 1.5.5 x64 binding for an isolated, resource-limited scan worker.

The parent pins the trusted installation, databases and each target, enforces
archive consent, owns temporary storage and imposes the hard process deadline.
"""
import ctypes as c
import ntpath
import os
import re
import stat
import sys
import time
from threading import Lock, local

from core import clamav


class _Options(c.Structure):
    _fields_ = [(name, c.c_uint32) for name in ('general', 'parse', 'heuristic', 'mail', 'dev')]


_P, _S, _U, _I = c.c_void_p, c.c_char_p, c.c_uint, c.c_int
_FOUND = c.CFUNCTYPE(None, _I, _S, _P)
_MESSAGE = c.CFUNCTYPE(None, _I, _S, _S, _P)
_CL_EMEM = 20  # cl_error_t, pinned ClamAV 1.5.5 ABI
_current = local()


@_MESSAGE
def _message(severity, full, message, context):
    # Avoid dereferencing opaque pointers for unrelated library diagnostics.
    alerts = getattr(_current, 'alerts', None)
    raw = (message or full or b'').lower()
    if alerts is not None and any(s in raw for s in (b"can't allocate memory", b'cannot allocate memory',
                                                   b'out of memory', b'memory allocation failed')):
        alerts.oom = True
    if full and sys.stderr is not None:
        try:
            sys.stderr.write(full.decode('utf-8', 'replace'))
        except (OSError, ValueError):
            pass


_DB_FLAGS = 0x2 | 0x8 | 0x2000 | 0x1000  # CL_DB_STDOPT | CL_DB_OFFICIAL_ONLY
_INIT = Lock()
_INITIALIZED = set()
_PARTIAL = ('Heuristics.Encrypted.', 'Heuristics.Limits.', 'Heuristics.Broken.', 'Heuristics.BrokenMedia')


def _bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = args, result
    return fn


def _library(directory):
    # LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
    lib = c.CDLL(ntpath.join(directory, 'libclamav.dll'), winmode=0x900)
    if _bind(lib, 'cl_retver', _S)() != b'1.5.5' or c.sizeof(_P) != 8:
        raise RuntimeError('unsupported libclamav ABI')
    _bind(lib, 'cl_strerror', _S, _I)
    _bind(lib, 'cl_init', _I, _U)
    _bind(lib, 'cl_set_clcb_msg', None, _MESSAGE)
    _bind(lib, 'cl_engine_new', _P)
    _bind(lib, 'cl_engine_set_num', _I, _P, _I, c.c_longlong)
    _bind(lib, 'cl_engine_set_str', _I, _P, _I, _S)
    _bind(lib, 'cl_engine_set_clcb_virus_found', None, _P, _FOUND)
    _bind(lib, 'cl_cvdverify_ex', _I, _S, _S, _U)
    _bind(lib, 'cl_load', _I, _S, _P, c.POINTER(_U), _U)
    _bind(lib, 'cl_engine_compile', _I, _P)
    _bind(lib, 'cl_engine_addref', _I, _P)
    _bind(lib, 'cl_engine_free', _I, _P)
    _bind(lib, 'cl_scanfile_ex', _I, _S, c.POINTER(_I), c.POINTER(_S), c.POINTER(c.c_uint64),
          _P, c.POINTER(_Options), _P, _S, c.POINTER(_P), _S, _S, c.POINTER(_P))
    return lib


class _Alerts:
    # Keep memory bounded even for adversarial inputs with many matching signatures.
    hit = partial = ''
    oom = False

    def add(self, raw):
        if not raw or not re.fullmatch(rb'[A-Za-z0-9_.+@-]{1,256}', raw):
            self.partial = 'invalid alert'
            return
        name = raw.decode('ascii')
        if name.startswith(_PARTIAL):
            self.partial = name
        elif not self.hit:
            self.hit = name


@_FOUND
def _found(fd, raw, context):
    if context:
        alerts = c.cast(context, c.POINTER(c.py_object)).contents.value
        try:
            alerts.add(raw)
        except BaseException:
            alerts.partial = 'callback error'


class Engine:
    def __init__(self, engine_dir, databases, temp_dir, archives):
        self._directory = clamav._path(engine_dir)
        self._databases = tuple(clamav._path(db) for db in databases)
        self._temp = clamav._path(temp_dir)
        if (type(archives) is not bool or len(self._databases) != 3
                or tuple(ntpath.basename(p).lower() for p in self._databases) != clamav._DATABASES
                or len({ntpath.normcase(ntpath.dirname(p)) for p in self._databases}) != 1):
            raise ValueError('expected pinned main, daily and bytecode CVD files')
        self._archives = archives
        self._guard = Lock()
        self.native_active = 0
        self._engine = None
        self.signatures = 0
        self._started = False

    def _check(self, code):
        if code:
            error = self._lib.cl_strerror(code) or b'ClamAV error'
            raise RuntimeError(f'libclamav ({code}): {error.decode("utf-8", "replace")[:200]}')

    def __enter__(self):
        with self._guard:
            if self._engine:
                raise RuntimeError('engine already open')
            lib = self._lib = _library(self._directory)
            # Official Windows x64 1.5.5 imports malloc/free from the shared UCRT.
            self._free = _bind(c.CDLL('ucrtbase.dll', winmode=0x800), 'free', None, _P)
            with _INIT:
                if lib._handle not in _INITIALIZED:
                    lib.cl_set_clcb_msg(_message)
                    self._check(lib.cl_init(0))
                    _INITIALIZED.add(lib._handle)
            engine = lib.cl_engine_new()
            if not engine:
                raise MemoryError('cl_engine_new')
            try:
                self._configure(engine)
                self._engine = engine
            except BaseException:
                lib.cl_engine_free(engine)
                raise
        return self

    def _configure(self, engine):
        lib = self._lib
        certs = ntpath.join(self._directory, 'certs').encode('utf-8')
        self._check(lib.cl_engine_set_str(engine, 13, self._temp.encode('utf-8')))  # TMPDIR
        self._check(lib.cl_engine_set_str(engine, 37, certs))  # CVDCERTSDIR
        mib = clamav._MIB
        budget = clamav._ARCHIVE_SCAN_MIB if self._archives else clamav._NORMAL_SCAN_MIB
        # enum cl_engine_field from clamav.h 1.5.5. Use the CLI budgets; MAX_SCANTIME
        # is zero because the parent job timeout, not a silent skip, must end a scan.
        fields = {0: budget * mib, 1: clamav._MAX_FILE, 2: 16, 3: 4096,
                  15: 1,  # CL_BYTECODE_TRUST_SIGNED; never use CL_DB_BYTECODE_UNSIGNED
                  23: int(self._archives), 25: 1, 31: 0, 34: 192 * mib, 35: 1}
        for field in range(18, 23):  # embedded PE, HTML, HTML tags, scripts, ZIP
            fields[field] = 192 * mib
        for field, value in fields.items():
            self._check(lib.cl_engine_set_num(engine, field, value))
        lib.cl_engine_set_clcb_virus_found(engine, _found)
        count = _U()
        self.verify_ms = self.load_ms = 0
        for db in self._databases:
            path = db.encode('utf-8')
            # Require a detached CA-verified signature, not a legacy CVD MD5 fallback.
            started = time.monotonic_ns()
            self._check(lib.cl_cvdverify_ex(path, certs, 0x400000))  # CL_DB_FIPS_LIMITS
            self.verify_ms += (time.monotonic_ns() - started) // 1_000_000
            started = time.monotonic_ns()
            self._check(lib.cl_load(path, engine, c.byref(count), _DB_FLAGS))
            self.load_ms += (time.monotonic_ns() - started) // 1_000_000
        if not count.value:
            raise RuntimeError('empty database')
        started = time.monotonic_ns()
        self._check(lib.cl_engine_compile(engine))
        self.compile_ms = (time.monotonic_ns() - started) // 1_000_000
        self.signatures = count.value

    def __exit__(self, *exc):
        with self._guard:
            engine, self._engine = self._engine, None
            if engine:
                self._check(self._lib.cl_engine_free(engine))

    def enable_archives(self, directory):
        # Called only after explicit consent, before publishing the engine to any thread.
        with self._guard:
            if not self._engine or self._started or self._archives:
                raise RuntimeError('Archive mode must be set before dispatch')
            temp = clamav._path(directory)
            self._check(self._lib.cl_engine_set_str(self._engine, 13, temp.encode('utf-8')))
            self._check(self._lib.cl_engine_set_num(self._engine, 0, clamav._ARCHIVE_SCAN_MIB * clamav._MIB))
            self._check(self._lib.cl_engine_set_num(self._engine, 23, 1))
            self._temp, self._archives = temp, True

    def scan(self, path):
        return self._scan(path, False)[:2]

    @property
    def last_native_ms(self):
        return _current.native_ms

    def scan_evidence(self, path):
        _current.native_ms = 0
        return self._scan(path, True)

    def _scan(self, path, evidence):
        try:
            path = clamav._path(path)
            before = os.stat(path, follow_symlinks=False)
            if (not stat.S_ISREG(before.st_mode) or before.st_file_attributes & 0x445400
                    or not 5 < before.st_size <= clamav._MAX_FILE):
                return 'error', 'unsupported or outside file size limits', '', ''
            with self._guard:
                engine = self._engine
                if not engine:
                    raise RuntimeError('engine is not open')
                self._started = True
                self._check(self._lib.cl_engine_addref(engine))
            try:
                return self._run(engine, path, evidence)
            finally:
                self._check(self._lib.cl_engine_free(engine))
        except MemoryError:
            return 'error', 'oom', '', ''
        except (ValueError, OSError, RuntimeError) as exc:
            return 'error', str(exc)[:256], '', ''

    def _run(self, engine, path, evidence):
        # All-matches and heuristics; parse every supported format except unapproved
        # archive contents. Limits, encryption and malformed data are incomplete.
        options = _Options(0x5, 0x1ffe | int(self._archives), 0x2 | 0x4 | 0x40 | 0x80 | 0x2000, 0, 0)
        verdict, last, scanned = _I(-1), _S(), c.c_uint64()
        digest, kind = _P(), _P()
        alerts = _Alerts()
        context = c.py_object(alerts)
        _current.alerts = alerts
        try:
            with self._guard:
                self.native_active += 1
            start = time.monotonic_ns()
            try:
                code = self._lib.cl_scanfile_ex(
                    path.encode('utf-8'), c.byref(verdict), c.byref(last), c.byref(scanned),
                    engine, c.byref(options), c.byref(context), None,
                    c.byref(digest) if evidence else None, b'sha2-256' if evidence else None,
                    None, c.byref(kind) if evidence else None)
            finally:
                _current.native_ms = (time.monotonic_ns() - start) // 1_000_000
                with self._guard:
                    self.native_active -= 1
            if last.value:
                alerts.add(last.value)
            if code == _CL_EMEM or alerts.oom:
                if alerts.hit:
                    return 'hit', alerts.hit, '', 'oom'
                return 'error', 'oom', '', ''
            if alerts.hit:
                if not code and verdict.value in (2, 3) and not alerts.partial and digest and kind:
                    sha, label = c.string_at(digest), c.string_at(kind)
                    if re.fullmatch(rb'[0-9a-fA-F]{64}', sha) and re.fullmatch(rb'CL_TYPE_[A-Z0-9_]{1,96}', label):
                        return 'hit', alerts.hit, sha.decode().lower(), label.decode()
                return 'hit', alerts.hit, '', ''
            if alerts.partial:
                return 'error', alerts.partial, '', ''
            self._check(code)
            if verdict.value not in (0, 1):
                return 'error', 'unexpected verdict or missing alert', '', ''
            if not scanned.value and verdict.value == 0:
                return 'error', 'no bytes scanned', '', ''
            if digest and kind and scanned.value:
                sha, label = c.string_at(digest), c.string_at(kind)
                if re.fullmatch(rb'[0-9a-fA-F]{64}', sha) and re.fullmatch(rb'CL_TYPE_[A-Z0-9_]{1,96}', label):
                    return 'clean', '', sha.decode().lower(), label.decode()
            return 'clean', '', '', ''
        finally:
            del _current.alerts
            if digest:
                self._free(digest)
            if kind:
                self._free(kind)
