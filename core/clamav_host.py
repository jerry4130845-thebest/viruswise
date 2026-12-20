"""One Windows spawn per scan, contained before loading the scanning engine."""
import json
import math
import multiprocessing
import os
import queue
import threading
import time
from contextlib import contextmanager, suppress

from core.clamav import _check

_FRAME = 1 << 20
_MEMORY = 3 << 30
_MAX_MEMORY = 6 << 30
_RESERVE = 2 << 30
_START = b'{"op":"start"}'
_CLOSE = b'{"op":"close"}'


def _child(connection, live_limit):
    with connection:
        # No engine imports or application requests before Job assignment.
        if connection.recv_bytes(len(_START)) != _START:
            return
        from core.clamav_pool import serve
        serve(connection, live_limit)


def _headroom():
    """Raise the cap only if both physical RAM and commit have headroom."""
    import ctypes

    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32),
                    ("total", ctypes.c_uint64), ("available", ctypes.c_uint64),
                    ("commit_limit", ctypes.c_uint64), ("commit_free", ctypes.c_uint64),
                    ("virtual", ctypes.c_uint64 * 3)]

    status = MemoryStatus(length=ctypes.sizeof(MemoryStatus))
    try:
        query = ctypes.WinDLL('kernel32').GlobalMemoryStatusEx
        query.argtypes = [ctypes.POINTER(MemoryStatus)]
        query.restype = ctypes.c_int
        if not query(ctypes.byref(status)):
            return None
    except (OSError, AttributeError):
        return None
    if status.available > status.total or status.commit_free > status.commit_limit:
        return None
    return status.available, status.commit_free


def _memory_limit(boost=False, private=0):
    sample = _headroom()
    if sample is None:
        return _MEMORY
    physical, commit = sample
    if boost:
        # Available memory already excludes committed/resident usage. Only
        # grant additional room based on measurements from the parent.
        budget = private + min(physical - (4 << 30), commit - (1 << 30))
        ceiling = 64 << 30
    else:
        free = min(physical, commit)
        budget = free - max(_RESERVE, free // 4)
        ceiling = _MAX_MEMORY
    return max(_MEMORY, min(ceiling, (budget >> 20) << 20))


def _set_limit(job, requested):
    import win32job as api
    level = api.JobObjectExtendedLimitInformation
    limits = api.QueryInformationJobObject(job, level)
    flags = (api.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | api.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
             api.JOB_OBJECT_LIMIT_PROCESS_MEMORY)
    limits['BasicLimitInformation'].update(LimitFlags=flags, ActiveProcessLimit=1)
    limits['ProcessMemoryLimit'] = requested
    api.SetInformationJobObject(job, level, limits)
    actual = api.QueryInformationJobObject(job, level)
    basic = actual['BasicLimitInformation']
    if (basic['LimitFlags'] & flags != flags or basic['ActiveProcessLimit'] != 1
            or actual['ProcessMemoryLimit'] != requested):
        raise OSError('ClamAV worker limits could not be verified')
    return requested


def _private_bytes(handle):
    # Use PROCESS_MEMORY_COUNTERS_EX: older pywin32 wrappers omit PrivateUsage.
    import ctypes

    class Counters(ctypes.Structure):
        _fields_ = [('cb', ctypes.c_uint32), ('faults', ctypes.c_uint32),
                    ('sizes', ctypes.c_size_t * 8), ('private', ctypes.c_size_t)]

    info = Counters(cb=ctypes.sizeof(Counters))
    try:
        query = ctypes.WinDLL('psapi').GetProcessMemoryInfo
        query.argtypes = [ctypes.c_void_p, ctypes.POINTER(Counters), ctypes.c_uint32]
        query.restype = ctypes.c_int
        if query(handle, ctypes.byref(info), info.cb):
            return info.private
    except (AttributeError, OSError):
        pass
    return None


def _adjust(job, handle, current, width, row):
    private = _private_bytes(handle)
    if type(private) is not int or not 0 < private <= current:
        return current
    target = _memory_limit(True, private)
    if target > current:
        active, limit = row.get('active'), row.get('limit')
        # A full admission ceiling is not a full pool: large inputs can still
        # be budget-blocked while the light-slot estimate already equals width.
        if (type(active) is not int or type(limit) is not int or not 1 <= limit <= width
                or not 0 <= active < width or active > limit):
            return current
    elif target < current:
        # Leave working space for in-flight allocations; never shrink below usage.
        target = min(current, max(target, ((private + (257 << 20) - 1) >> 20) << 20))
    if abs(target - current) < 64 << 20:
        return current
    try:
        return _set_limit(job, target)
    except Exception as exc:
        raise OSError('ClamAV dynamic worker limit was not verified') from exc


def _job(boost=False):
    import win32job as api
    import uuid
    job = api.CreateJobObject(None, 'VirusWiseScan-' + uuid.uuid4().hex)
    try:
        return job, _set_limit(job, _memory_limit(boost))
    except BaseException:
        job.Close()
        raise


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('Duplicate worker key')
    return obj


def _number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError('Invalid worker number')
    return number


def _decode(frame):
    if not 0 < len(frame) <= _FRAME:
        raise ValueError('Invalid worker frame length')
    reply = json.loads(frame.decode('utf-8'), object_pairs_hook=_object,
                       parse_constant=_number, parse_float=_number)
    if type(reply) is not dict:
        raise ValueError('Expected a worker object')
    return reply


def _io(connection, commands, replies):
    # Even a send can block if the child stalls. Only this daemon owns pipe I/O.
    try:
        connection.send_bytes(_START)
        while True:
            frame = commands.get()
            if frame is not None:
                connection.send_bytes(frame)
            if frame is _CLOSE:
                return
            replies.put_nowait(_decode(connection.recv_bytes(_FRAME)))
    except Exception as exc:
        with suppress(queue.Full):
            replies.put_nowait(exc)


class _QuickMeter:
    """Sample the desktop tree in the parent. Never let counters gate a scan."""
    def __init__(self, profile, pid):
        self.profile = profile
        self.pid = pid
        self.last = {}
        self.start = self.previous = time.monotonic()
        self.samples = []
        self.cpu = 0.0
        self.next = 0

    def sample(self, *, ready=False, final=False):
        now = time.monotonic()
        if not ready and not final and now < self.next:
            return
        self.next = now + 1
        try:
            import psutil
            parent = psutil.Process()
            rss = private = 0
            current = {}
            for proc in [parent, *parent.children(recursive=True)]:
                try:
                    with proc.oneshot():
                        memory = proc.memory_info()
                        used = sum(proc.cpu_times()[:2])
                        key = (proc.pid, proc.create_time())
                except psutil.Error:
                    continue
                current[key] = used
                rss += memory.rss
                private += memory.private
                if proc.pid == self.pid:
                    self.profile["worker_commit_peak"] = memory.peak_pagefile
                if ready and proc.pid == self.pid:
                    self.profile.update(idle_rss=memory.rss, idle_private=memory.private)
            headroom = _headroom()
            if headroom is not None:
                for name, value in zip(("free_ram", "free_commit"), headroom):
                    self.profile.setdefault(name, value)
                    low = "min_" + name
                    self.profile[low] = min(value, self.profile.get(low, value))
            for name, value in (("tree_rss", rss), ("tree_private", private)):
                self.profile[name] = max(value, self.profile.get(name, 0))
            if self.last:
                delta = sum(max(0, v - self.last.get(k, v)) for k, v in current.items())
                self.cpu += delta
                if now - self.previous >= .5:
                    self.samples.append(100 * delta / (now - self.previous) / (os.cpu_count() or 1))
            self.last, self.previous = current, now
            if final and now > self.start:
                self.profile.update(cpu_s=round(self.cpu, 2),
                                    cpu_avg=round(100 * self.cpu / (now - self.start) / (os.cpu_count() or 1), 1))
                if self.samples:
                    ordered = sorted(self.samples)
                    self.profile.update(cpu_p95=round(ordered[math.ceil(.95 * len(ordered)) - 1], 1),
                                        cpu_peak=round(ordered[-1], 1))
        except Exception:
            self.profile["sample_error"] = True


@contextmanager
def worker(deadline, cancel_event, *, boost=False, profile=None):
    """Yield a serial exchange callable; None receives one additional JSON frame."""
    _check(deadline, cancel_event)
    if os.name != 'nt':
        raise OSError('ClamAV worker requires Windows')
    parent = child = process = job = io = None
    commands, replies = queue.Queue(2), queue.Queue(1)
    failed = False
    width = 0
    next_sample = 0.0
    boost = boost is True
    meter = None

    def exchange(request):
        nonlocal failed, width, next_sample, job_limit
        if failed:
            raise OSError('ClamAV worker is no longer available')
        failed = True
        _check(deadline, cancel_event)
        try:
            frame = None
            if request is not None:
                if type(request) is not dict:
                    raise ValueError('Expected a request object')
                if request.get('op') == 'prepare':
                    request = dict(request, job_limit=job_limit, boost=boost)
                elif request.get('op') == 'begin':
                    value = request.get('width')
                    width = value if type(value) is int and 1 <= value <= 64 else 0
                frame = json.dumps(request, ensure_ascii=False, allow_nan=False,
                                   separators=(',', ':')).encode('utf-8')
                if len(frame) > _FRAME:
                    raise ValueError('Worker request too large')
            commands.put_nowait(frame)
        except Exception as exc:
            raise OSError('Invalid ClamAV worker request') from exc
        while True:
            _check(deadline, cancel_event)
            try:
                result = replies.get(timeout=.05)
            except queue.Empty:
                if meter is not None:
                    meter.sample()
                if not io.is_alive() and replies.empty():
                    raise OSError('ClamAV worker disconnected')
                continue
            _check(deadline, cancel_event)
            if isinstance(result, Exception):
                raise OSError('ClamAV worker communication failed') from result
            if meter is not None:
                ready = request is not None and request.get('op') == 'prepare'
                if ready:
                    profile['ready_ms'] = int((time.monotonic() - meter.start) * 1000)
                meter.sample(ready=ready)
            if live_limit is not None and width and 'active' in result and time.monotonic() >= next_sample:
                next_sample = time.monotonic() + .5
                job_limit = _adjust(job, process.sentinel, job_limit, width, result)
                live_limit.value = job_limit >> 20
            failed = False
            return result

    try:
        try:
            import win32job
            context = multiprocessing.get_context('spawn')
            job, job_limit = _job(boost)
            live_limit = context.RawValue('I', job_limit >> 20) if boost else None
            parent, child = context.Pipe(duplex=True)
            process = context.Process(target=_child, args=(child, live_limit), daemon=True, name='ClamAV worker')
            process.start()
            child.close()
            # On Windows the sentinel is the original process HANDLE, not a PID.
            win32job.AssignProcessToJobObject(job, process.sentinel)
            if boost:
                with suppress(Exception):
                    import win32process
                    win32process.SetPriorityClass(process.sentinel, win32process.ABOVE_NORMAL_PRIORITY_CLASS)
        except Exception as exc:
            raise OSError('Unable to contain ClamAV worker') from exc
        _check(deadline, cancel_event)
        if profile is not None:
            meter = _QuickMeter(profile, process.pid)
            meter.sample()
        try:
            io = threading.Thread(target=_io, args=(parent, commands, replies),
                                  daemon=True, name='ClamAV worker pipe')
            io.start()
        except Exception as exc:
            raise OSError('Unable to start ClamAV worker transport') from exc
        yield exchange
    finally:
        failed = True
        if meter is not None:
            meter.sample(final=True)
        if io is not None and io.is_alive():
            with suppress(queue.Full):
                commands.put_nowait(_CLOSE)
            io.join(.25)
        if process is not None and process.pid is not None:
            process.join(.25)
        if job is not None:
            with suppress(OSError):
                job.Close()
        if process is not None and process.pid is not None:
            # Also covers failure to assign to the Job, before the start frame.
            if process.is_alive():
                with suppress(OSError):
                    process.terminate()
                process.join(.5)
            if not process.is_alive():
                process.close()
        for endpoint in (parent, child):
            if endpoint is not None:
                with suppress(OSError):
                    endpoint.close()
