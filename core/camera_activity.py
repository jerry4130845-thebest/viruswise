"""Read-only Media Foundation camera activity. No source activation or media samples."""
from contextlib import closing, contextmanager
import ctypes as c
from functools import lru_cache
import ntpath
import re
import threading
from uuid import UUID

_P = c.c_void_p
_U = c.c_uint32
_TIME = c.c_uint64
# ks.h: KSCATEGORY_VIDEO_CAMERA, SENSOR_CAMERA and NETWORK_CAMERA. Never
# classify a generic capture device (which could be audio) by its friendly name.
_CAMERA = re.compile(
    r"#\{(?:e5323777-f976-4f5b-9b55-b94699c46e44|24e552d7-6523-47f7-a647-d3465bf1f5ca|"
    r"b8238652-b500-41eb-b4f3-4234f7f5ae99)\}(?:\\|$)", re.I | re.ASCII
)


def _check(hr):
    if hr < 0:
        raise OSError("Camera metadata unavailable")


def _call(obj, slot, types=(), args=()):
    # mfidl.h: IMFSensor* methods all follow the three IUnknown slots.
    table = c.cast(obj, c.POINTER(c.POINTER(_P))).contents
    fn = c.WINFUNCTYPE(c.c_long, _P, *types)(table[slot])
    _check(fn(obj, *args))


def _number(obj, slot, kind=_U):
    value = kind()
    _call(obj, slot, (c.POINTER(kind),), (c.byref(value),))
    return value.value


@contextmanager
def _item(parent, slot, index):
    item = _P()
    _call(parent, slot, (_U, c.POINTER(_P)), (index, c.byref(item)))
    if not item:
        raise OSError("Missing activity report")
    try:
        yield item
    finally:
        _call(item, 2)


def _reports(batch):
    streams = {}
    count = _number(batch, 3)
    if count > 1024:
        raise ValueError
    for i in range(count):
        with _item(batch, 4, i) as sensor:
            link = c.create_unicode_buffer(32768)
            written = _U()
            _call(sensor, 4, (c.c_wchar_p, _U, c.POINTER(_U)),
                  (link, len(link), c.byref(written)))
            if not _CAMERA.search(link.value):
                continue
            processes = _number(sensor, 5)
            if processes > 4096:
                raise ValueError
            for j in range(processes):
                with _item(sensor, 6, j) as activity:
                    if _number(activity, 4):  # GetStreamingState, not mere ownership
                        pid = _number(activity, 3)
                        stamp = _number(activity, 6, _TIME)  # GetReportTime (FILETIME)
                        if pid <= 4 or not stamp:
                            raise ValueError
                        streams[pid] = max(stamp, streams.get(pid, 0))
    return streams


# COM may release its last reference asynchronously. Keep both the native
# thunks and the individual callback objects alive through that Release.
_callbacks = {}
_lock = threading.Lock()


@lru_cache(maxsize=1)
def _vtable():
    interfaces = {UUID(value).bytes_le for value in (
        "00000000-0000-0000-c000-000000000046",  # IUnknown
        "de5072ee-dbe3-46dc-8a87-b6f631194751",  # IMFSensorActivitiesReportCallback
    )}

    @c.WINFUNCTYPE(_U, _P)
    def addref(this):
        with _lock:
            state = _callbacks[this]
            state.refs += 1
            return state.refs

    @c.WINFUNCTYPE(_U, _P)
    def release(this):
        with _lock:
            state = _callbacks[this]
            state.refs -= 1
            if not state.refs:
                del _callbacks[this]
            return state.refs

    @c.WINFUNCTYPE(c.c_long, _P, _P, c.POINTER(_P))
    def query(this, iid, out):
        if not out:
            return -2147467261  # E_POINTER
        out[0] = None
        if not iid or c.string_at(iid, 16) not in interfaces:
            return -2147467262  # E_NOINTERFACE
        addref(this)
        out[0] = this
        return 0

    @c.WINFUNCTYPE(c.c_long, _P, _P)
    def report(this, batch):
        with _lock:
            state = _callbacks[this]
        try:
            state.streams = _reports(batch)
        except Exception:
            state.streams = None
        # Windows can send an empty batch before the initial active report.
        if state.streams:
            state.ready.set()
        return 0

    return (_P * 4)(*(c.cast(fn, _P) for fn in (query, addref, release, report)))


class _Callback:
    def __init__(self):
        self.ready = threading.Event()
        self.streams = None
        self.refs = 1
        self.table = _vtable()
        self.obj = _P(c.addressof(self.table))
        self.address = c.addressof(self.obj)
        with _lock:
            _callbacks[self.address] = self


def _snapshot():
    create = c.WinDLL("mfsensorgroup.dll", winmode=0x800).MFCreateSensorActivityMonitor
    create.argtypes = [_P, c.POINTER(_P)]
    create.restype = c.c_long
    monitor = _P()
    callback = _Callback()
    try:
        _check(create(callback.address, c.byref(monitor)))
        if not monitor:
            return None
        _call(monitor, 3)  # Start monitoring activity, not capture
        try:
            callback.ready.wait(0.5)
        finally:
            _call(monitor, 4)  # Stop
        return callback.streams
    finally:
        if monitor:
            _call(monitor, 2)
        _call(callback.address, 2)


def _owner(pid, stamp, identity):
    import win32api, win32security as security
    from .process_pause import _token_identity

    with closing(win32api.OpenProcess(0x1000, False, pid)) as process:
        with closing(security.OpenProcessToken(process, security.TOKEN_QUERY)) as token:
            owner = _token_identity(token, security)
            if owner[:2] != identity[:2]:
                return None
            if owner != identity:  # UAC can split one login into two logon IDs.
                with closing(security.GetTokenInformation(token, security.TokenLinkedToken)) as linked:
                    if _token_identity(linked, security) != identity:
                        return None

        kernel = c.WinDLL("kernel32")
        times = kernel.GetProcessTimes
        times.argtypes = [_P] + [c.POINTER(_TIME)] * 4
        stamps = [_TIME() for _ in range(4)]
        handle = int(process)
        if not times(handle, *(c.byref(t) for t in stamps)):
            raise OSError
        status = kernel.GetExitCodeProcess
        status.argtypes = [_P, c.POINTER(_U)]
        code = _U()
        if not 0 < stamps[0].value <= stamp or not status(handle, c.byref(code)) or code.value != 259:
            raise ValueError  # exited process or PID reused after the report

        buf = c.create_unicode_buffer(32768)
        size = _U(len(buf))
        family = kernel.GetPackageFamilyName
        family.argtypes = [_P, c.POINTER(_U), c.c_wchar_p]
        result = family(handle, c.byref(size), buf)
        if result == 0 and re.fullmatch(r"[A-Za-z0-9.-]+_[A-Za-z0-9]+", buf.value):
            return buf.value.casefold(), buf.value
        if result != 15700:  # APPMODEL_ERROR_NO_PACKAGE
            raise OSError
        image = kernel.QueryFullProcessImageNameW
        image.argtypes = [_P, _U, c.c_wchar_p, c.POINTER(_U)]
        size = _U(len(buf))
        if not image(handle, 0, buf, c.byref(size)):
            raise OSError
        name = ntpath.basename(buf.value)
        if not ntpath.isabs(buf.value) or not name.isprintable() or not name.lower().endswith(".exe"):
            raise ValueError
        return ntpath.normcase(buf.value).casefold(), name


def sample(identity) -> dict[str, str] | None:
    """Sample on the MTA worker outside impersonation. None means unknown, not idle."""
    try:
        if not identity or not identity[1]:
            return None
        ole = c.WinDLL("ole32")
        ole.CoInitializeEx.argtypes = [_P, _U]
        ole.CoUninitialize.restype = None
        _check(ole.CoInitializeEx(None, 0))
        try:
            streams = _snapshot()
        finally:
            ole.CoUninitialize()
        if streams is None:
            return None
        apps = {}
        incomplete = False
        for pid, stamp in streams.items():
            try:
                owner = _owner(pid, stamp, identity)
            except Exception:
                incomplete = True
                continue
            if owner:
                apps[owner[0]] = owner[1]
        return apps if apps or not incomplete else None
    except Exception:
        return None
