"""Standalone x64 Kernel-File diagnostic. No scoring, audit logs or arbitrary PID control.
Run python -B -m core.etw_probe [--live]. Only --live opens an ETW session.
"""
import argparse
import ctypes
import json
import math
import ntpath
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path


def decode(version, payload):
    # Microsoft-Windows-Kernel-File, 26, 64-bit pointer layout.
    layout = {0: '<QQQQQI', 1: '<QQQQII'}.get(version)
    if not layout or len(payload) > 65536:
        return None
    size = struct.calcsize(layout)
    if len(payload) <= size or not payload.endswith(b'\0\0'):
        return None
    try:
        path = payload[size:-2].decode('utf-16-le')
    except UnicodeDecodeError:
        return None
    fields = struct.unpack_from(layout, payload)
    if not fields[0] or not path or '\0' in path:
        return None
    return fields[0], fields[1 if version == 0 else 4], fields[-1], path


class Observation:
    """One live worker, one thread, distinct paths. Never used for enforcement."""
    def __init__(self, pid, tid, aliases, count, frequency):
        self.pid, self.tid = pid, tid
        self.frequency = frequency
        self.paths = {ntpath.join(root, f'{i}.tmp').casefold(): i
                      for root in aliases for i in range(count)}
        self.samples = {}
        self.ends = {}
        self.objects = {}
        self.boundaries = []
        self.end_count = 0
        self.end_limit = 65536  # Shared across IRPs; a hot pointer can be reused thousands of times.
        self.finish_qpc = None
        self.overflow = False
        self.counts = Counter()

    def __call__(self, event, version, pid, tid, stamp, data, *, decoded=None):
        # Drain late deliveries by event time, excluding post-trial pointer reuse.
        if self.finish_qpc is not None and stamp > self.finish_qpc:
            return
        if event in (13, 14):
            if (pid, tid) != (self.pid, self.tid):
                return
            if version == 0 and len(data) == 32:
                _, issuer, obj, _ = struct.unpack('<QQQQ', data)
            elif version == 1 and len(data) == 28:
                _, obj, _, issuer = struct.unpack('<QQQI', data)
            else:
                self.counts['unsupported_boundary'] += 1
                return
            if issuer == self.tid and obj:
                if len(self.boundaries) < 4096:
                    self.boundaries.append((stamp, obj, event))
                else:
                    self.counts['boundary_dropped'] += 1
                    self.overflow = True
            return
        if event == 24:
            if version == 0 and len(data) == 20:
                irp, _, status = struct.unpack('<QQI', data)
                # Preserve worker completions even if their callback beats DeletePath.
                # Keep other contexts for known IRPs: filtering them out can turn
                # an ambiguous match into a falsely unique one.
                if irp not in self.ends and (pid, tid) != (self.pid, self.tid):
                    return
                if self.end_count >= self.end_limit:
                    self.counts['end_dropped'] += 1
                    self.overflow = True
                    return
                self.ends.setdefault(irp, []).append((stamp, status, pid, tid))
                self.end_count += 1
            return
        if event != 26 or pid != self.pid:
            return
        record = decoded if decoded is not None else decode(version, data)
        if record is None:
            self.counts['unsupported'] += 1
            return
        irp, issuer, info, path = record
        index = self.paths.get(path.casefold())
        if index is None:
            return
        if issuer != self.tid or tid != self.tid:
            self.counts['thread_mismatch'] += 1
            return
        if index in self.samples:
            self.counts['duplicate'] += 1
            return
        self.objects[index] = struct.unpack_from('<Q', data, 16 if version == 0 else 8)[0]
        self.ends.setdefault(irp, [])
        self.samples[index] = (irp, stamp, time.perf_counter_ns())
        self.counts[f'info_class_{info}'] += 1

    def summary(self, truth, stats):
        # Only controlled worker results establish deletion. IRPs can be reused;
        # ambiguous or unordered completions must never be counted as success.
        before_finish = 0
        before_stop = 0
        delays = []
        arrivals = []
        counts = self.counts.copy()
        paired = 0
        from bisect import bisect_left, bisect_right
        for records in self.ends.values():
            records.sort()
        for i, (irp, stamp, arrival) in self.samples.items():
            start, finish = truth[i]
            if not start <= stamp <= finish:
                counts['outside_call'] += 1
                continue
            arrivals.append(arrival)
            delays.append((arrival - start * 1e9 / self.frequency) / 1e6)
            before_finish += arrival * self.frequency <= truth[-1][1] * 10**9
            before_stop += arrival < getattr(self, 'stop_ns', math.inf)
            # The same IRP may be reused across sequential operations.
            records = self.ends[irp]
            lo = bisect_left(records, (stamp,))
            hi = bisect_right(records, (finish + 1,))
            ends = records[lo:hi]
            # Diagnostic comparison only. A cleanup/close is not proof of deletion.
            obj = self.objects.get(i)
            boundary = min(((ts, kind) for ts, file_obj, kind in self.boundaries
                            if file_obj == obj and stamp < ts <= finish), default=None)
            if boundary is None:
                counts['no_boundary'] += 1
            else:
                cutoff, kind = boundary
                counts['cleanup_first' if kind == 13 else 'close_first'] += 1
                early = [end for end in ends if end[0] < cutoff]
                if any(end[0] == cutoff for end in ends):
                    counts['boundary_tie'] += 1
                elif len(early) == 1:
                    counts['one_before_ok' if early[0][1] == 0 else 'one_before_failed'] += 1
                else:
                    counts['many_before' if early else 'none_before'] += 1
            if not ends:
                counts['missing_end'] += 1
            elif len(ends) != 1:
                counts['ambiguous_end'] += 1
                same = [end for end in ends if end[2:] == (self.pid, self.tid)]
                counts['same_thread_' + ('none' if not same else 'one' if len(same) == 1 else 'many')] += 1
                if len(set(ends)) == 1:
                    counts['identical_ends'] += 1
            else:
                if ends[0][1] == 0:
                    paired += 1
                else:
                    counts['failed_status'] += 1
        delays.sort()
        arrivals.sort()
        # Diagnostic only: four distinct delete notices, without claiming success.
        fourth = arrivals[3] if len(arrivals) >= 4 else None
        not_started = (sum(start * 10**9 > fourth * self.frequency for start, _ in truth)
                       if fourth is not None else None)
        return dict(expected=len(truth), matched=len(delays), missed=len(truth)-len(delays),
                    before_finish=before_finish, before_stop=before_stop,
                    paired_success=paired, details=dict(counts),
                    batch_ms=round((truth[-1][1] - truth[0][0]) * 1000 / self.frequency, 3),
                    fourth_ms=(round(fourth / 1e6 - truth[0][0] * 1000 / self.frequency, 3)
                               if fourth is not None else None),
                    not_started_at_fourth=not_started,
                    latency_ms=[round(delays[math.ceil(q*len(delays))-1], 3)
                                for q in (.5, .95, 1)] if delays else None,
                    end_peak=max(map(len, self.ends.values()), default=0),
                    end_count=self.end_count, boundary_count=len(self.boundaries),
                    diagnostic_overflow=self.overflow,
                    degraded=self.overflow or any(stats.get(k, -1) != 0 for k in ('events_lost','buffers_lost','errors')),
                    capture=stats)


def replay():
    root = 'C:/probe'.replace('/', chr(92))
    for version in (0, 1):
        obs = Observation(123, 42, [root], 2, 10**9)
        now = time.perf_counter_ns()
        def event(i):
            header = (struct.pack('<QQQQQI', i+1, 42, 1, 1, 0, 13) if not version else
                      struct.pack('<QQQQII', i+1, 1, 1, 0, 42, 13))
            return header + (ntpath.join(root, str(i)+'.tmp')+'\0').encode('utf-16-le')
        obs(26, version, 999, 42, now, event(0))
        obs(26, version, 123, 77, now, event(0))
        obs(26, version, 123, 42, now, event(99))
        assert not obs.samples
        for i in (0, 1, 0):
            obs(26, version, 123, 42, now, event(i))
        for i in (1, 0):
            obs(24, 0, 4, 1, now+1, struct.pack('<QQI', i+1, 0, i))
        result = obs.summary([(now, now+2)]*2, dict(events_lost=0,buffers_lost=0,errors=0))
        assert result['matched'] == 2 and result['paired_success'] == 1 and not result['degraded']
        assert obs.counts['duplicate'] == obs.counts['thread_mismatch'] == 1
        assert obs.summary([(now+3, now+4)]*2, {'errors':1})['matched'] == 0
        assert not decode(version, event(0)[:-1]) and not decode(2, event(0))
        print('PASS DeletePath v%d: scope, thread, duplicate, time, status, malformed' % version)


_WORKER = '''
import ctypes, json, os, sys, threading, time
from pathlib import Path
files = [Path(str(i)+'.tmp') for i in range(int(sys.argv[1]))]
mode = sys.argv[3] if len(sys.argv) > 3 else 'delete'
pause = None
if len(sys.argv) > 4:
    import win32event
    pause = int(sys.argv[4])
    receipt = None
if mode in ('cancel', 'commit'):
    kernel = ctypes.windll.kernel32
    open_delete = kernel.CreateFileW
    open_delete.restype = ctypes.c_void_p
    set_info = kernel.SetFileInformationByHandle
    set_info.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
for path in files:
    path.touch(exist_ok=False)
    if mode == 'denied': path.chmod(0o444)
print(threading.get_native_id(), flush=True)
if sys.stdin.readline().strip() != 'go': sys.exit(0)
clock = ctypes.windll.kernel32.QueryPerformanceCounter
t = ctypes.c_longlong()
truth = []
for path in files:
    if pause is not None and receipt is None and win32event.WaitForSingleObject(pause, 0) == 0:
        # No parent handshake required for release. Even if it exits, resume locally.
        stopped = time.perf_counter_ns()
        untouched = sum(item.is_file() for item in files[len(truth):])
        time.sleep(.25)
        receipt = [len(truth), untouched, stopped, time.perf_counter_ns()]
    clock(ctypes.byref(t)); start = t.value
    if mode == 'denied':
        try:
            path.unlink()
        except PermissionError:
            pass
        else:
            raise RuntimeError('read-only delete unexpectedly succeeded')
    elif mode in ('cancel', 'commit'):
        handle = open_delete(str(path), 0x10000, 7, None, 3, 0, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError()
        try:
            for flag in ((1, 0) if mode == 'cancel' else (1,)):
                value = ctypes.c_ubyte(flag)
                if not set_info(handle, 4, ctypes.byref(value), 1):
                    raise ctypes.WinError()
        finally:
            kernel.CloseHandle(ctypes.c_void_p(handle))
    else:
        path.unlink()
    clock(ctypes.byref(t)); truth.append((start, t.value))
    if int(sys.argv[2]): time.sleep(.1)
print(json.dumps(truth if pause is None else [truth, receipt]), flush=True)
sys.stdin.readline()
'''


class LivePairs:
    """Bounded to known sample paths, with no expected PID or worker clock input."""
    def __init__(self, aliases, gate=None, profile=None):
        self.profile = profile
        self.gate = gate
        import threading
        self.aliases = aliases
        self.lock = threading.Lock()
        self.requests = {}
        self.notices = {}
        self.matches = {}
        self.conflicts = set()

    def feed(self, name, pid=None):
        # One operation per sample path. Exclude duplicate or conflicting evidence.
        path = self.aliases.get(ntpath.normcase(name))
        if path is None:
            return
        if self.profile is not None:
            entered = time.perf_counter_ns()
        with self.lock:
            now = time.perf_counter_ns()
            if self.profile is not None and len(self.profile['lock_us']) < 4096:
                self.profile['lock_us'].append((now - entered) / 1000)
            source = self.notices if pid is None else self.requests
            if path in source:
                self.conflicts.add(path)
                self.matches.pop(path, None)
                return
            source[path] = now, pid
            if path in self.conflicts or path not in self.requests or path not in self.notices:
                return
            stamp, actor = self.requests[path]
            if actor and abs(self.notices[path][0] - stamp) <= 100_000_000:
                self.matches[path] = actor, now
                if self.gate and not self.conflicts:
                    self.gate(path, actor, now)

    def score(self, mode, pid, truth, frequency):
        delays = []
        arrivals = []
        wrong = before = 0
        for i, (start, _) in enumerate(truth):
            key = ntpath.join(mode, f'{i}.tmp')
            if key not in self.matches:
                continue
            actor, when = self.matches[key]
            if actor != pid:
                wrong += 1
                continue
            delays.append((when * frequency - start * 10**9) / frequency / 1e6)
            arrivals.append(when)
            before += when * frequency <= truth[-1][1] * 10**9
        delays.sort()
        fourth = sorted(arrivals)[3] if len(arrivals) >= 4 else None
        return dict(live=len(delays), live_wrong=wrong, live_before_finish=before,
                    live_fourth_ms=(round((fourth * frequency - truth[0][0] * 10**9) / frequency / 1e6, 3)
                                    if fourth is not None else None),
                    live_not_started=(sum(start * 10**9 > fourth * frequency for start, _ in truth)
                                      if fourth is not None else None),
                    live_ms=[round(delays[math.ceil(len(delays)*q)-1], 3)
                             for q in (.5, .95, 1)] if delays else None)


def watch_removals(base, stack, pairs):
    """Directory notifications for the private tree only; never infer PID here."""
    import pywintypes
    import win32event
    import win32file
    handle = win32file.CreateFile(str(base), 1, 7, None, 3, 0x42000000, None)
    stack.callback(handle.Close)
    ov = pywintypes.OVERLAPPED()
    ov.hEvent = win32event.CreateEvent(None, True, False, None)
    buf = win32file.AllocateReadBuffer(32768)
    pending = False

    def arm():
        nonlocal pending
        win32event.ResetEvent(ov.hEvent)
        win32file.ReadDirectoryChangesW(handle, buf, True, 1, ov, None)
        pending = True

    def close():
        if pending:
            # The reader thread may have rearmed this private handle.
            ctypes.windll.kernel32.CancelIoEx(ctypes.c_void_p(int(handle)), None)
            try:
                win32file.GetOverlappedResult(handle, ov, True)
            except pywintypes.error as exc:
                if exc.winerror != 995:
                    raise

    def collect():
        nonlocal pending
        removed = Counter()
        marker = base / 'end.marker'
        # Two positive groups of up to 200 files, possibly one read per notification.
        for _ in range(1024):
            if win32event.WaitForSingleObject(ov.hEvent, 1500) != 0:
                raise TimeoutError('directory notification incomplete')
            size = win32file.GetOverlappedResult(handle, ov, True)
            pending = False
            if not size:
                raise RuntimeError('directory notification overflow')
            for action, name in win32file.FILE_NOTIFY_INFORMATION(buf, size):
                if action == 1 and name == marker.name:
                    return removed
                if action == 2:
                    pairs.feed(name)
                    removed[ntpath.normcase(name)] += 1
            arm()
        raise RuntimeError('directory notification limit')

    stack.callback(close)
    arm()
    return collect


def _spawn_worker(stack, root, count, mode, protect):
    # Anonymous event inherited only by this child. No process is opened by PID.
    import os
    args = [sys.executable, '-I', '-B', '-c', _WORKER, str(count), '0', mode]
    event = startup = None
    if protect:
        import win32event
        event = win32event.CreateEvent(None, True, False, None)
        stack.callback(event.Close)
        args.append(str(int(event)))
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {'handle_list': [int(event)]}
        os.set_handle_inheritable(int(event), True)
    try:
        child = stack.enter_context(subprocess.Popen(
            args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            startupinfo=startup, close_fds=True))
    finally:
        if event is not None:
            os.set_handle_inheritable(int(event), False)
    stack.callback(child.stdin.close)
    return child, event


def _preflight():
    # No kernel signals or subprocesses: ambiguous paths and single-source
    # evidence must be rejected even at a threshold of one.
    calls = []
    pairs = LivePairs({'a': 'a', 'b': 'b'}, lambda *args: calls.append(args))
    pairs.feed('a', 1)
    pairs.feed('a', 2)
    pairs.feed('a')
    pairs.feed('b')
    pairs.feed('untracked', 1)
    if pairs.conflicts != {'a'} or calls or pairs.matches:
        raise RuntimeError('conflicting or incomplete evidence accepted')


class BatchComparison:
    """Observe both deadlines on one stream; never signal a worker."""
    def __init__(self, limit, seconds):
        from collections import deque
        self.pending = deque()
        self.peak_pending = 0
        self.limit = limit
        self.window = seconds * 10**9
        self.recent = {}
        self.triggered = {}

    def submit(self, path, pid, stamp):
        # Called under LivePairs.lock. Keep the evidence time for both arms.
        self.pending.append((path, pid, stamp))
        self.peak_pending = max(self.peak_pending, len(self.pending))
        self._record(0, path, pid, stamp, stamp)

    def _record(self, delay, path, pid, stamp, decision):
        key = delay, pid
        if key in self.triggered:
            return
        recent = self.recent.setdefault(key, {})
        for old in list(recent):
            if stamp - recent[old] >= self.window:
                del recent[old]
        recent[path] = stamp
        if len(recent) >= self.limit:
            self.triggered[key] = decision, frozenset(recent)

    def advance(self, pairs, now):
        while self.pending and now - self.pending[0][2] >= 20_000_000:
            path, pid, stamp = self.pending.popleft()
            if not pairs.conflicts and pairs.matches.get(path) == (pid, stamp):
                if pairs.profile is not None:
                    pairs.profile['timer_late_ms'].append((now - stamp) / 1e6 - 20)
                self._record(20, path, pid, stamp, now)

    def observe(self, pairs, done):
        while not done.is_set():
            with pairs.lock:
                self.advance(pairs, time.perf_counter_ns())
            time.sleep(.001)

    def score(self, pid, truth, frequency, conflicts):
        result = {}
        for delay in (0, 20):
            trigger = self.triggered.get((delay, pid))
            if not trigger:
                result[str(delay)] = None
                continue
            when, used = trigger
            result[str(delay)] = dict(
                trigger_ms=round((when * frequency - truth[0][0] * 10**9) / frequency / 1e6, 3),
                not_started=sum(start * 10**9 > when * frequency for start, _ in truth),
                late_conflict=bool(used & conflicts))
        return result


def _percentiles(values):
    ordered = sorted(values)
    return [round(ordered[math.ceil(len(ordered)*q)-1], 3) for q in (.5, .95, 1)] if ordered else None


def _source_lags(pairs, mode, rows, frequency):
    # Both arrival times use perf_counter_ns; worker start is raw QPC.
    etw, notice, delta = [], [], []
    for i, (start, _) in enumerate(rows):
        key = ntpath.join(mode, f'{i}.tmp')
        # Include timed-out pairs, not just successful matches.
        if key not in pairs.requests or key not in pairs.notices or key in pairs.conflicts:
            continue
        request = pairs.requests[key][0]
        change = pairs.notices[key][0]
        etw.append((request*frequency - start*10**9) / frequency / 1e6)
        notice.append((change*frequency - start*10**9) / frequency / 1e6)
        delta.append((request-change)/1e6)
    return dict(both=len(delta), over_100ms=sum(abs(x) > 100 for x in delta),
                etw_ms=_percentiles(etw), directory_ms=_percentiles(notice),
                etw_minus_directory_ms=_percentiles(delta), etw_last=sum(x > 0 for x in delta))


def controls(flush_ms, count=20, *, protect=False, compare=False, window_seconds=1, delete_threshold=5,
             profile=False, delete_only=False):
    """Independent workers, same filenames in private sibling directories."""
    from contextlib import ExitStack
    from .etw_capture import capture
    if delete_only and not (profile and compare):
        raise ValueError('delete-only requires observation profile')
    if compare and protect:
        raise ValueError('comparison is observation only')
    if protect:
        import win32event
        _preflight()
    events, sent, receipts = {}, {}, {}
    modes = ('delete', 'denied', 'cancel', 'commit')
    with tempfile.TemporaryDirectory(prefix='VirusWise-ETW-') as temp, ExitStack() as stack:
        base = Path(temp).resolve()
        device = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.QueryDosDeviceW(base.drive, device, len(device)):
            raise ctypes.WinError()
        freq = ctypes.c_longlong()
        ctypes.windll.kernel32.QueryPerformanceFrequency(ctypes.byref(freq))
        workers = {}
        for mode in modes:
            root = base / mode
            root.mkdir()
            child, events[mode] = _spawn_worker(stack, root, count, mode, protect)
            tid = int(child.stdout.readline())
            workers[mode] = child, Observation(child.pid, tid, [str(root), device.value+str(root)[2:]],
                                               count, freq.value)
        owners = {path: obs.pid for _, obs in workers.values() for path in obs.paths}
        aliases = {}
        for mode, (_, obs) in workers.items():
            for path, i in obs.paths.items():
                relative = ntpath.join(mode, f'{i}.tmp')
                aliases[ntpath.normcase(path)] = relative
                aliases[relative] = relative
        wrong = Counter()
        recent = {mode: {} for mode in modes}

        def gate(path, actor, now):
            mode = ntpath.dirname(path)
            child, obs = workers[mode]
            if (actor != child.pid or mode in sent or wrong or obs.overflow or child.poll() is not None
                    or any(stats.get(key) != 0 for key in ('events_lost', 'buffers_lost', 'errors'))):
                return
            window = recent[mode]
            for expired in [key for key, stamp in window.items() if now-stamp >= window_seconds*10**9]:
                del window[expired]
            window[path] = now
            if len(window) >= delete_threshold:
                win32event.SetEvent(events[mode])
                sent[mode] = now

        comparison = BatchComparison(delete_threshold, window_seconds) if compare else None
        timings = {k: [] for k in ('lock_us', 'timer_late_ms', 'dispatch_us', 'decode_us', 'delivery_ms')} if profile else None
        pairs = LivePairs(aliases, comparison.submit if compare else gate if protect else None, timings)
        by_pid = {child.pid: obs for child, obs in workers.values()}

        def dispatch(event, version, pid, tid, stamp, data):
            if event != 26:
                # OperationEnd may run on another thread/process. Never filter it by PID.
                if event == 24:
                    for obs in by_pid.values():
                        obs(event, version, pid, tid, stamp, data)
                elif pid in by_pid:
                    by_pid[pid](event, version, pid, tid, stamp, data)
                return
            started = time.perf_counter_ns() if profile else 0
            record = decode(version, data)
            if record:
                owner = owners.get(record[-1].casefold())
                if profile and owner is not None and len(timings['decode_us']) < 4096:
                    timings['decode_us'].append((time.perf_counter_ns()-started)/1000)
                    timings['delivery_ms'].append((started*freq.value-stamp*10**9)/freq.value/1e6)
                if owner is not None:
                    if owner != pid:
                        wrong['pid'] += 1
                    if protect and owner == pid:
                        if tid != record[1] or not any(obs.pid == pid and obs.tid == tid
                                                      for _, obs in workers.values()):
                            wrong['thread'] += 1
                            return
                    pairs.feed(record[-1], pid)
            if pid in by_pid:
                by_pid[pid](event, version, pid, tid, stamp, data, decoded=record)
                if profile and len(timings['dispatch_us']) < 4096:
                    timings['dispatch_us'].append((time.perf_counter_ns()-started)/1000)

        truth = {}
        from concurrent.futures import ThreadPoolExecutor
        collect = watch_removals(base, stack, pairs)
        session = capture(dispatch, flush_ms=flush_ms, delete_only=delete_only)
        with session as stats, ThreadPoolExecutor(max_workers=2) as reader, ExitStack() as timers:
            if compare:
                from threading import Event
                done = Event()
                timer = reader.submit(comparison.observe, pairs, done)
                timers.callback(timer.result)
                timers.callback(done.set)
            # Consume directory notifications during the workload, not after all workers exit.
            notices_task = reader.submit(collect)
            for child, _ in workers.values():
                print('go', file=child.stdin, flush=True)
            for mode, (child, obs) in workers.items():
                rows = json.loads(child.stdout.readline())
                if protect:
                    rows, receipts[mode] = rows
                truth[mode] = rows
                if len(rows) != count or child.poll() is not None:
                    raise RuntimeError('worker failed')
                obs.finish_qpc = rows[-1][1]
            (base / 'end.marker').touch(exist_ok=False)
            removed = notices_task.result()
            time.sleep(1.2)
        report = dict(wrong_pid=wrong['pid'], conflicts=len(pairs.conflicts), capture=stats)
        if profile:
            report['profile'] = {key: _percentiles(values) for key, values in timings.items()}
            report['profile']['peak_pending'] = comparison.peak_pending
            report['profile']['delete_only'] = delete_only
        if protect or compare:
            report.update(window_seconds=window_seconds, delete_threshold=delete_threshold,
                          wrong_thread=wrong['thread'])
        report['overlap'] = max(t[0][0] for t in truth.values()) < min(t[-1][1] for t in truth.values())
        for mode, (_, obs) in workers.items():
            paths = [base / mode / f'{i}.tmp' for i in range(count)]
            remaining = sum(path.is_file() for path in paths)
            if remaining != (0 if mode in ('delete', 'commit') else count):
                raise RuntimeError('unexpected final file state: ' + mode)
            if mode == 'denied':
                for path in paths:
                    path.chmod(0o600)
            result = obs.summary(truth[mode], stats)
            notices = {i for i in range(count) if removed[ntpath.join(mode, f'{i}.tmp')] == 1}
            hits = {i for i, (_, stamp, _) in obs.samples.items()
                    if truth[mode][i][0] <= stamp <= truth[mode][i][1]}
            report[mode] = dict(**pairs.score(mode, obs.pid, truth[mode], freq.value),
                                removed=len(notices), corroborated=len(hits & notices),
                                remaining=remaining, matched=result['matched'],
                                candidates=result['details'].get('one_before_ok', 0),
                                degraded=result['degraded'], details=result['details'])
            if delete_only:
                report[mode].pop('candidates')
                report[mode]['details'].pop('missing_end', None)
                report[mode]['details'].pop('no_boundary', None)
            if profile:
                sources = _source_lags(pairs, mode, truth[mode], freq.value)
                report[mode]['sources'] = sources
                if sources['over_100ms'] or report[mode]['live'] != len(notices):
                    report[mode]['degraded'] = True
            if compare:
                report[mode]['compare'] = comparison.score(obs.pid, truth[mode], freq.value, pairs.conflicts)
            if protect:
                receipt = receipts[mode]
                pause = report[mode]['pause'] = dict(requested=mode in sent, acknowledged=receipt is not None,
                                                    untouched=None, resumed=False)
                if receipt is not None:
                    done, untouched, stopped, resumed = receipt
                    if (mode not in sent or not 0 <= done < count or untouched != count-done or
                            not sent[mode] <= stopped < resumed or
                            truth[mode][done][0]*10**9 < resumed*freq.value):
                        raise RuntimeError('invalid worker pause receipt')
                    pause.update(untouched=untouched, resumed=True,
                                 pause_ms=round((resumed-stopped)/1e6, 3),
                                 response_ms=round((stopped-sent[mode])/1e6, 3))
        print(json.dumps(report), flush=True)


def trial(count, slow, flush_ms):
    from .etw_capture import capture
    with tempfile.TemporaryDirectory(prefix='VirusWise-ETW-') as temp:
        root = Path(temp).resolve()
        device = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.QueryDosDeviceW(root.drive, device, len(device)):
            raise ctypes.WinError()
        freq = ctypes.c_longlong()
        ctypes.windll.kernel32.QueryPerformanceFrequency(ctypes.byref(freq))
        with subprocess.Popen([sys.executable, '-I', '-B', '-c', _WORKER, str(count), str(slow)],
                              cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            try:
                tid = int(child.stdout.readline())
                obs = Observation(child.pid, tid, [str(root), device.value+str(root)[2:]], count, freq.value)
                with capture(obs, flush_ms=flush_ms) as stats:
                    print('go', file=child.stdin, flush=True)
                    truth = json.loads(child.stdout.readline())
                    obs.finish_qpc = truth[-1][1]
                    time.sleep(1.2)  # same drain interval as the control
                    obs.stop_ns = time.perf_counter_ns()
                if child.poll() is not None or len(truth) != count or any(root.iterdir()):
                    raise RuntimeError('sample truth unavailable')
                print(json.dumps(dict(interval_ms=100*slow, **obs.summary(truth, stats))), flush=True)
            finally:
                child.stdin.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live', action='store_true')
    parser.add_argument('--flush-ms', type=int, choices=(0, 5, 20, 50), default=0)
    parser.add_argument('--controls', action='store_true', help='compare actual deletion, denial and cancellation')
    parser.add_argument('--control-count', type=int, choices=(20, 200),
                        help='temporary files per worker, only with --controls')
    parser.add_argument('--protect', action='store_true', help='cooperative pause in temporary workers only')
    parser.add_argument('--window-seconds', type=float, default=1)
    parser.add_argument('--delete-threshold', type=int, default=5)
    parser.add_argument('--stage-two', choices=('race', 'modify', 'both', 'heartbeat'),
                        help='isolated experiments; heartbeat uses only its own child and no ETW')
    parser.add_argument('--modify-threshold', type=int, default=10)
    parser.add_argument('--compare-wait', action='store_true', help='observe 0 and 20 ms on the same batch')
    parser.add_argument('--profile', action='store_true', help='time the observation-only wait comparison')
    parser.add_argument('--delete-only', action='store_true', help='profile DeletePath without IRP diagnostics')
    args = parser.parse_args()
    if args.delete_only and args.stage_two != 'race':
        args.profile = True
    if args.profile:
        args.compare_wait = True
    if args.compare_wait:
        if args.protect or args.stage_two:
            parser.error('--compare-wait is observation only and cannot combine with other trials')
        args.controls = True
    if args.stage_two:
        if args.controls or args.protect:
            parser.error('stage-two observations cannot be combined with deletion protection')
        if args.stage_two == 'heartbeat':
            if args.live or args.control_count:
                parser.error('heartbeat is a standalone self-test; omit --live and --control-count')
            from .etw_pause_trial import run
            run()
            sys.exit(0)
        if not args.live:
            parser.error('race and modify require --live')
        if not 1 <= args.modify_threshold <= 512 or not 1 <= args.window_seconds <= 60:
            parser.error('expected window 1..60 and modification threshold 1..512')
        try:
            for _ in range(3):
                if args.stage_two in ('race', 'both'):
                    from .etw_race import run as race
                    race(args.flush_ms, delete_only=args.delete_only)
                if args.stage_two in ('modify', 'both'):
                    from .etw_modify import run as modify
                    modify(args.flush_ms, args.control_count or 20, args.window_seconds, args.modify_threshold)
        except OSError as exc:
            sys.exit(f'ETW unavailable: {exc}')
        sys.exit(0)
    if args.protect:
        args.controls = True
    if not 0 < args.window_seconds <= 3600 or not 1 <= args.delete_threshold <= 512:
        parser.error('expected 0 < window seconds <= 3600 and threshold 1..512')
    if args.control_count and not args.controls:
        parser.error('--control-count requires --controls')
    if args.controls and not args.live:
        parser.error('--controls requires --live')
    if args.live:
        try:
            if args.controls:
                for _ in range(3):
                    controls(args.flush_ms, args.control_count or 20, protect=args.protect,
                             compare=args.compare_wait, profile=args.profile, delete_only=args.delete_only,
                             window_seconds=args.window_seconds, delete_threshold=args.delete_threshold)
                sys.exit(0)
            for n, slow in ((20, 1), (20, 0), (200, 0)):
                for _ in range(3):
                    trial(n, slow, args.flush_ms)
        except OSError as exc:
            sys.exit(f'ETW unavailable: {exc}')
    else:
        replay()
