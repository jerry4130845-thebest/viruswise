"""Real-time Microsoft-Windows-Kernel-File capture for Windows x64."""

import ctypes as C
import sys
import threading
import time
import uuid
from contextlib import contextmanager


_U8, _U16, _U32, _U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64
_GUID = _U32 * 4
_PROVIDER = uuid.UUID('edd08927-9cc4-4e65-b970-c2560fb5c289').bytes_le
_IDS = (13, 14, 24, 26)  # Cleanup, Close, OperationEnd, DeletePath
# OperationEnd: FILEIO | OP_END; DeletePath: DELETE_PATH. The channel
# keyword (bit 63) is shared by unrelated events and is not requested.
_KEYWORDS = 0x20 | 0x40 | 0x400
_WRITE_IDS = (12, 13, 14, 16)  # Create, Cleanup, Close, Write
_WRITE_KEYWORDS = 0x20 | 0x80 | 0x200
_EVENT_FILTER_TYPE_EVENT_ID = 0x80000200
_INVALID_TRACE = _U64(-1).value


class _Wnode(C.Structure):
    _fields_ = [
        ('BufferSize', _U32), ('ProviderId', _U32), ('HistoricalContext', _U64),
        ('TimeStamp', _U64), ('Guid', _GUID), ('ClientContext', _U32), ('Flags', _U32),
    ]


class _Properties(C.Structure):
    _fields_ = [
        ('Wnode', _Wnode), ('BufferSize', _U32), ('MinimumBuffers', _U32),
        ('MaximumBuffers', _U32), ('MaximumFileSize', _U32), ('LogFileMode', _U32),
        ('FlushTimer', _U32), ('EnableFlags', _U32), ('AgeLimit', _U32),
        ('NumberOfBuffers', _U32), ('FreeBuffers', _U32), ('EventsLost', _U32),
        ('BuffersWritten', _U32), ('LogBuffersLost', _U32), ('RealTimeBuffersLost', _U32),
        ('LoggerThreadId', C.c_void_p), ('LogFileNameOffset', _U32), ('LoggerNameOffset', _U32),
    ]


class _SessionBuffer(C.Structure):
    _fields_ = [('props', _Properties), ('name', C.c_wchar * 1025)]


class _EventIds(C.Structure):
    _fields_ = [('FilterIn', _U8), ('Reserved', _U8), ('Count', _U16),
                ('Events', _U16 * len(_IDS))]


class _Filter(C.Structure):
    _fields_ = [('Ptr', _U64), ('Size', _U32), ('Type', _U32)]


class _EnableParams(C.Structure):
    _fields_ = [
        ('Version', _U32), ('EnableProperty', _U32), ('ControlFlags', _U32),
        ('SourceId', _GUID), ('EnableFilterDesc', C.POINTER(_Filter)), ('FilterDescCount', _U32),
    ]


class _Header(C.Structure):
    _fields_ = [
        ('Size', _U16), ('HeaderType', _U16), ('Flags', _U16), ('EventProperty', _U16),
        ('ThreadId', _U32), ('ProcessId', _U32), ('TimeStamp', C.c_int64), ('ProviderId', _GUID),
        ('Id', _U16), ('Version', _U8), ('Channel', _U8), ('Level', _U8), ('Opcode', _U8),
        ('Task', _U16), ('Keyword', _U64), ('ProcessorTime', _U64), ('ActivityId', _GUID),
    ]


class _Record(C.Structure):
    _fields_ = [
        ('EventHeader', _Header), ('BufferContext', _U32), ('ExtendedDataCount', _U16),
        ('UserDataLength', _U16), ('ExtendedData', C.c_void_p),
        ('UserData', C.c_void_p), ('UserContext', C.c_void_p),
    ]


_RecordCallback = getattr(C, 'WINFUNCTYPE', C.CFUNCTYPE)(None, C.POINTER(_Record))


class _Logfile(C.Structure):
    # EVENT_TRACE_LOGFILEW: leave unused embedded x64 structures opaque.
    _fields_ = [
        ('LogFileName', C.c_wchar_p), ('LoggerName', C.c_wchar_p), ('CurrentTime', _U64),
        ('BuffersRead', _U32), ('ProcessTraceMode', _U32), ('CurrentEvent', _U64 * 11),
        ('LogfileHeader', _U64 * 35), ('BufferCallback', C.c_void_p), ('BufferSize', _U32),
        ('Filled', _U32), ('EventsLost', _U32), ('EventRecordCallback', _RecordCallback),
        ('IsKernelTrace', _U32), ('Context', C.c_void_p),
    ]


def _api():
    dll = C.WinDLL('advapi32', use_last_error=True)
    handle = C.POINTER(_U64)
    dll.StartTraceW.argtypes = [handle, C.c_wchar_p, C.POINTER(_Properties)]
    dll.ControlTraceW.argtypes = [_U64, C.c_wchar_p, C.POINTER(_Properties), _U32]
    dll.EnableTraceEx2.argtypes = [_U64, C.POINTER(_GUID), _U32, _U8, _U64, _U64,
                                    _U32, C.POINTER(_EnableParams)]
    dll.OpenTraceW.argtypes = [C.POINTER(_Logfile)]
    dll.OpenTraceW.restype = _U64
    dll.ProcessTrace.argtypes = [handle, _U32, C.c_void_p, C.c_void_p]
    dll.CloseTrace.argtypes = [_U64]
    for func in (dll.StartTraceW, dll.ControlTraceW, dll.EnableTraceEx2,
                 dll.ProcessTrace, dll.CloseTrace):
        func.restype = _U32
    return dll


@contextmanager
def capture(callback, *, flush_ms=0, writes=False, delete_only=False):
    """Yield counters, final after exit. The consumer thread calls callback
    with (event_id, version, pid, tid, raw_qpc, payload_bytes); keep it fast.
    Startup errors raise OSError. Callback failures are counted, not retried.
    """
    if sys.platform != 'win32' or C.sizeof(C.c_void_p) != 8:
        raise OSError('ETW capture requires 64-bit Windows Python')
    if not callable(callback):
        raise TypeError('callback must be callable')

    api = _api()
    stats = dict(events_lost=0, buffers_lost=0, errors=0)
    name = 'VirusWise-' + uuid.uuid4().hex
    provider = _GUID.from_buffer_copy(_PROVIDER)
    selected, keywords = (_WRITE_IDS, _WRITE_KEYWORDS) if writes else (_IDS, _KEYWORDS)
    if delete_only:
        if writes:
            raise ValueError('incompatible event filters')
        selected, keywords = (26,), 0x400
    ids = _EventIds(1, 0, len(selected), selected)
    size = _EventIds.Events.offset + C.sizeof(_U16) * len(selected)
    desc = _Filter(C.addressof(ids), size, _EVENT_FILTER_TYPE_EVENT_ID)
    params = _EnableParams(Version=2, EnableFilterDesc=C.pointer(desc), FilterDescCount=1)
    storage = _SessionBuffer()
    props = storage.props
    props.Wnode.BufferSize = C.sizeof(storage)
    props.Wnode.ClientContext = 1  # QPC
    props.Wnode.Flags = 0x20000  # WNODE_FLAG_TRACED_GUID
    props.LoggerNameOffset = _SessionBuffer.name.offset
    props.LogFileMode = 0x100  # EVENT_TRACE_REAL_TIME_MODE; no file name
    props.FlushTimer = 1

    @_RecordCallback
    def on_record(ptr):
        try:
            record = ptr.contents
            header = record.EventHeader
            if header.Id not in selected or bytes(header.ProviderId) != _PROVIDER:
                return
            if header.Flags & 0x20:  # EVENT_HEADER_FLAG_32_BIT_HEADER
                raise ValueError('unexpected 32-bit payload')
            size = record.UserDataLength
            if size and not record.UserData:
                raise ValueError('missing payload')
            payload = C.string_at(record.UserData, size) if size else b''
            callback(header.Id, header.Version, header.ProcessId, header.ThreadId,
                     header.TimeStamp, payload)
        except BaseException:  # Never unwind through the native callback.
            stats['errors'] += 1

    log = _Logfile(LoggerName=name, EventRecordCallback=on_record)
    log.ProcessTraceMode = 0x100 | 0x1000 | 0x10000000  # real-time, raw timestamp, record
    session = _U64()
    consumer = _U64(_INVALID_TRACE)
    stopping = threading.Event()

    def consume(keepalive):
        # Retain the callback and its logger storage until ProcessTrace returns.
        try:
            status = api.ProcessTrace(C.byref(consumer), 1, None, None)
            if status or not stopping.is_set():
                stats['errors'] += 1
        except Exception:
            stats['errors'] += 1

    worker = threading.Thread(target=consume, args=(log,), name=name)
    status = api.StartTraceW(C.byref(session), name, C.byref(props))
    if status:
        raise C.WinError(status)
    try:
        consumer.value = api.OpenTraceW(C.byref(log))
        if consumer.value == _INVALID_TRACE:
            raise C.WinError(C.get_last_error())
        worker.start()
        status = api.EnableTraceEx2(session, C.byref(provider), 1, 5, keywords,
                                    0, 5000, C.byref(params))
        if status:
            raise C.WinError(status)
        stats['flush_ms'] = flush_ms
        stats['flushes'] = 0
        stats['flush_error'] = 0

        def flush_loop():
            # Separate output storage: never overwrite the STOP properties.
            first = time.perf_counter_ns()
            # Windows CPython 3.11+ uses a high-resolution timer for sleep.
            # The previous Event.wait(0.005) took ~15.5 ms on the test host.
            flush_ns = 0
            while not stopping.is_set():
                time.sleep(flush_ms / 1000)
                if stopping.is_set():
                    break
                started = time.perf_counter_ns()
                buf = _SessionBuffer()
                buf.props.Wnode.BufferSize = C.sizeof(buf)
                buf.props.LoggerNameOffset = _SessionBuffer.name.offset
                code = api.ControlTraceW(session, None, C.byref(buf.props), 3)  # FLUSH
                if code:
                    stats['flush_error'] = code
                    stats['errors'] += 1
                    return
                # Expose cumulative loss before shutdown for long-lived sessions.
                stats['events_lost'] = buf.props.EventsLost
                stats['buffers_lost'] = buf.props.RealTimeBuffersLost + buf.props.LogBuffersLost
                flush_ns += time.perf_counter_ns() - started
                stats['flushes'] += 1
                stats['mean_flush_ms'] = round(flush_ns / stats['flushes'] / 1e6, 3)
                stats['mean_cycle_ms'] = round((time.perf_counter_ns() - first) / stats['flushes'] / 1e6, 3)

        def flush_worker():
            try:
                flush_loop()
            except Exception:
                stats['errors'] += 1  # A dead flusher invalidates live evidence.

        flusher = None
        if flush_ms:
            flusher = threading.Thread(target=flush_worker, name=name + '-flush')
            flusher.start()
        try:
            yield stats
        finally:
            stopping.set()
            if flusher is not None:
                flusher.join()
    finally:
        stopping.set()
        # STOP disables our provider, flushes outstanding buffers and returns
        # cumulative session counts. Never stop another session by name.
        try:
            props.Wnode.BufferSize = C.sizeof(storage)
            status = api.ControlTraceW(session, None, C.byref(props), 1)
            if status:
                stats['errors'] += 1
            else:
                stats['events_lost'] = props.EventsLost
                stats['buffers_lost'] = props.RealTimeBuffersLost + props.LogBuffersLost
                if worker.ident is not None:
                    worker.join()
        finally:
            if consumer.value != _INVALID_TRACE:
                # If STOP failed, CloseTrace also unblocks a live ProcessTrace.
                if api.CloseTrace(consumer) not in (0, 7007):  # ERROR_CTX_CLOSE_PENDING
                    stats['errors'] += 1
                if worker.ident is not None:
                    worker.join()
