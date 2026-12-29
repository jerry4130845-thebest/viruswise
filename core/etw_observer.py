"""Correlate ETW file events with directory notifications; never act on a process here."""

import ctypes as C
import hashlib
import heapq
import ntpath
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass
from uuid import uuid4

from core.etw_capture import capture


_PAIR = .100
_SETTLE = .020
_HISTORY = .500
_LIMIT = 16384


class _Gap(threading.Event):
    """Keep the first diagnostic per capture, without logging from native callbacks."""
    def __init__(self):
        super().__init__()
        self._first = None
        self._reason_lock = threading.Lock()
        self.reused = self.discarded = 0

    def set(self, reason="unspecified"):
        with self._reason_lock:
            if self._first is None:
                self._first = reason
        super().set()


def _windows(paths):
    api = C.WinDLL('kernel32', use_last_error=True)
    freq = C.c_longlong()
    if not api.QueryPerformanceFrequency(C.byref(freq)) or not freq.value:
        raise OSError('QPC')
    devices = {}
    buf = C.create_unicode_buffer(32768)
    for drive in {ntpath.splitdrive(p)[0] for p in paths}:
        if len(drive) != 2 or not api.QueryDosDeviceW(drive, buf, len(buf)):
            raise OSError('drive mapping')
        devices[drive] = ntpath.normcase(buf.value)

    api.OpenProcess.restype = C.c_void_p

    def identity(pid, stamp):
        # One query-only handle for both values; reject post-event PID reuse.
        handle = C.c_void_p(api.OpenProcess(0x1000, False, pid))
        if not handle:
            return None
        try:
            times = (C.c_ulonglong * 4)()
            size = C.c_ulong(len(buf))
            if not api.GetProcessTimes(handle, *(C.byref(times, i*8) for i in range(4))):
                return None
            utc = C.c_ulonglong()
            api.GetSystemTimePreciseAsFileTime(C.byref(utc))
            if not 0 < times[0] <= utc.value - (time.perf_counter() - stamp)*1e7:
                return None
            if api.QueryFullProcessImageNameW(handle, 0, buf, C.byref(size)) and size.value:
                return pid, times[0], buf.value
        finally:
            api.CloseHandle(handle)

    return freq.value, devices, identity


def _normal(path):
    path = ntpath.normcase(path)
    if path.startswith(('\\\\?\\', '\\??\\')):
        path = path[4:]
    return ntpath.normpath(path)


def _path_key(path):
    return hashlib.blake2s(path.encode('utf-16-le'), digest_size=16).digest()


@dataclass(slots=True)
class _Pair:
    first: float
    stamp: float = 0
    pid: int = 0
    removed: float = 0
    conflict: bool = False
    owner: tuple | None = None
    sample: tuple | None = None


class _Matcher:
    """Single writer. A path can have several non-overlapping lifetimes."""

    def __init__(self, window, threshold, identity, log, *, evidence=None, writes=False):
        self.writes = writes
        self.verb = '修改' if writes else '删除'
        self.evidence = evidence
        self.activity = None
        self.include_details = False
        self.critical_keys = frozenset()
        self.window, self.threshold = window, threshold
        self.identity, self.log = identity, log
        self.matched = self.conflicts = self.retracted = self.unknown = 0
        self.namespace_changes = self.unknown_writes = 0
        self.delay = 0
        self.reset()

    def reset(self):
        self.recent = {}
        self.retire = deque()
        self.pending = deque()
        self.batches = {}
        self.expiry = []
        self.watermark = 0
        self.hits = {}
        self.hit_expiry = deque()

    def _forget(self, key, pair):
        batch = self.batches.get(pair.owner)
        if batch and batch.get(key) is pair:
            del batch[key]
            if not batch:
                del self.batches[pair.owner]

    def _conflict(self, key, pair):
        if pair.conflict:
            return
        pair.conflict = True
        self.conflicts += 1
        if pair.owner:
            self._forget(key, pair)
            # Even if a path was refreshed or its batch expired, a late
            # conflict may invalidate an already dispatched crossing.
            for token, (count, stamp) in self.hits.pop(pair.owner, {}).items():
                self.evidence('retract', token, pair.owner, count, stamp)
            self.retracted += 1
            self.log(f'迟到冲突，更正：撤销 PID {pair.pid} 的一条{self.verb}归因')

    def feed(self, key, stamp, pid, now, sample=None):
        if self.writes and pid == -2:
            # Local invalidation: include still-counted rows older than recent.
            for pair in self.recent.get(key, ()):
                if sample <= pair.stamp <= stamp:
                    self._conflict(key, pair)
            for batch in tuple(self.batches.values()):
                pair = batch.get(key)
                if pair and sample <= pair.stamp <= stamp:
                    self._conflict(key, pair)
            return
        # pid=None denotes the directory notice. An unverified issuer (0) still competes.
        if self.writes and pid == -1:
            self.namespace_changes += 1
            pid = 0  # still a competing add/remove/rename, never a writer
        elif self.writes and pid == 0:
            self.unknown_writes += 1
        rows = self.recent.setdefault(key, [])
        hits = [p for p in rows if abs(stamp - p.first) <= _PAIR
                or (p.removed and abs(stamp - p.removed) <= _PAIR)
                or (p.stamp and abs(stamp - p.stamp) <= _PAIR)]
        if not hits:
            if now - stamp > _PAIR:
                if not rows:
                    del self.recent[key]
                return
            if len(self.retire) >= _LIMIT:
                raise OverflowError
            pair = _Pair(stamp)
            rows.append(pair)
            self.retire.append((now + _HISTORY, key, pair))
        else:
            # Multiple writes / directory notifications from one owner are common.
            # Neither a different writer nor an unknown issuer may be coalesced.
            if self.writes and len(hits) == 1:
                pair = hits[0]
                if (pid is None and pair.removed) or (pid and pair.pid == pid):
                    return
            for pair in hits:
                repeated = pair.removed if pid is None else bool(pair.stamp)
                if (repeated or len(hits) > 1) and not pair.conflict:
                    self._conflict(key, pair)
            if pair.conflict or now - stamp > _PAIR:
                return
        if pid is None:
            pair.removed = stamp
            pair.sample = sample
        else:
            pair.stamp, pair.pid = stamp, pid
        if pair.removed and pair.stamp:
            self.pending.append((now + _SETTLE, key, pair))

    def tick(self, now, interrupted=None):
        while self.retire and self.retire[0][0] <= now:
            _, key, pair = self.retire.popleft()
            rows = self.recent[key]
            rows.remove(pair)
            if not rows:
                del self.recent[key]
        while self.hit_expiry and self.hit_expiry[0][0] <= now:
            _, owner, token = self.hit_expiry.popleft()
            active = self.hits.get(owner)
            if active:
                active.pop(token, None)
                if not active:
                    del self.hits[owner]
        while self.pending and self.pending[0][0] <= now:
            if interrupted and interrupted():
                return
            _, key, pair = self.pending.popleft()
            if pair.conflict or now - pair.stamp > _HISTORY:
                continue
            owner = pair.pid and self.identity(pair.pid, pair.stamp)
            if not owner:
                self.unknown += 1
                continue
            self.watermark = max(self.watermark, pair.stamp)
            cutoff = self.watermark - self.window
            while self.expiry and self.expiry[0][0] <= cutoff:
                _, _, old_key, old = heapq.heappop(self.expiry)
                self._forget(old_key, old)
            if pair.stamp <= cutoff:
                continue
            if len(self.expiry) >= _LIMIT:
                raise OverflowError
            pair.owner = owner
            self.matched += 1
            self.delay = (now - pair.stamp)*1000
            batch = self.batches.setdefault(owner, {})
            before = len(batch)
            if key not in batch or batch[key].stamp < pair.stamp:
                batch[key] = pair
                heapq.heappush(self.expiry, (pair.stamp, self.matched, key, pair))
            crossing = before < self.threshold <= len(batch)
            critical = key in self.critical_keys
            # A deferred batch needs a new distinct path, never a replayed crossing.
            recheck = False
            if self.activity and self.evidence:
                fresh = len(batch) >= self.threshold and len(batch) > before and not critical and not crossing
                recheck = self.activity(owner, pair.stamp, fresh, batch)
            # Keep counting all paths, but never dispatch two actions for one pair.
            if self.evidence and (critical or crossing or recheck):
                if len(self.hit_expiry) >= _LIMIT:
                    raise OverflowError
                token = uuid4().hex
                count = 1 if critical else len(batch)
                stamp = pair.stamp if critical or recheck else max(item.stamp for item in batch.values())
                self.hits.setdefault(owner, {})[token] = (count, stamp)
                self.hit_expiry.append((now + _HISTORY, owner, token))
                action = 'critical_hit' if critical else 'recheck' if recheck else 'hit'
                self.evidence(action, token, owner, count, stamp,
                              **({'trigger': pair} if self.include_details else {}))
            if crossing:
                name = ''.join(c for c in ntpath.basename(owner[2]) if c.isprintable())[:120]
                self.log(f'{name}（PID {pair.pid}）{self.window:g} 秒内{self.verb} {len(batch)} 个不同路径，'
                         f'达到批量阈值，观察延迟 {self.delay:.1f} ms')


class _Observer:
    _writes = False

    def __init__(self, roots, window_seconds, threshold, log, *, files=(), critical_files=(),
                 evidence=None, trial_scope=None):
        self._roots = tuple(map(_normal, roots))
        self._critical_files = tuple(map(_normal, critical_files))
        self._files = tuple(map(_normal, files)) + self._critical_files
        self._window, self._threshold, self._log = window_seconds, threshold, log
        self._trial_scope = trial_scope
        self._evidence = evidence
        self._lock = threading.Lock()
        self._thread = self._inbox = self._gap = None
        self._stop = threading.Event()
        self._snapshot = ('stopped', '已停止 配对 0，冲突 0，丢失 0')

    def state(self):
        return self._snapshot[0]

    def status(self):
        return self._snapshot[1]

    def _report(self, text):
        try:
            self._log('[ETW 观察] ' + text)
        except Exception:
            pass  # Never fail the directory monitor because of its log sink.

    def start(self):
        with self._lock:
            if self._thread is not None or not (self._roots or self._files):
                return
            self._stop.clear()
            self._gap = _Gap()
            self._thread = threading.Thread(target=self._run, name='ETW-observer', daemon=True)
            self._thread.start()

    def stop(self):
        with self._lock:
            thread = self._thread
            if not thread:
                return
            self._stop.set()
        if thread is not threading.current_thread():
            thread.join()
            with self._lock:
                if self._thread is not thread:
                    return
                self._thread = None
                self._snapshot = ('stopped', '已停止 ' + self.status().partition(' ')[2])
                summary = self.status()
            self._report(summary)

    def _notice(self, absolute_path, pid=None):
        inbox = self._inbox
        if inbox:
            inbox(absolute_path, time.perf_counter(), pid)

    def lost(self):
        gap = self._gap
        if gap is not None:
            gap.set('directory_monitor')

    def _run(self):
        events = queue.Queue(maxsize=4096)
        gap = self._gap
        stats = {}
        losses = 0
        sink = self._evidence
        channel = 'modify' if self._writes else 'delete'

        def diagnostic():
            origin = gap._first or ('capture_error' if stats.get('errors') else 'native')
            return (f'{channel} 缺口={origin}，'
                    f"ETW事件丢失={stats.get('events_lost', 0)}，缓冲丢失={stats.get('buffers_lost', 0)}，"
                    f"采集错误={stats.get('errors', 0)}，队列={events.qsize()}/{events.maxsize}")

        def invalidate(action='loss'):
            nonlocal sink
            callback, sink = sink, None  # Fail closed until the next start().
            if callback is not None:
                try:
                    callback(action, None, None, None, None)
                except Exception:
                    self._report('证据撤回通知失败')

        def evidence(action, key, owner, count, stamp, *, trigger=None):
            if sink is None:
                return
            if action == 'retract' and not self._trial_scope:
                # A concurrent gap must not swallow an already established conflict.
                try:
                    sink(action, key, owner, count, stamp)
                except Exception as exc:
                    gap.set('retract_callback:' + type(exc).__name__)
                    invalidate('conflict')
                return
            if self._stop.is_set() or gap.is_set() or stats.get('errors') or (
                    stats.get('events_lost') or stats.get('buffers_lost')):
                invalidate()
                return
            try:
                if self._trial_scope:
                    sink(action, key, owner, count, stamp, scope=scope)
                else:
                    if trigger is None:
                        sink(action, key, owner, count, stamp)
                    else:
                        rows = (trigger,) if action == 'critical_hit' else matcher.batches[owner].values()
                        # Snapshot only matching rows; formatting stays off the observer thread.
                        samples = tuple(row.sample for row in rows if row.sample)
                        sink(action, key, owner, count, stamp, samples=samples, trigger_sample=trigger.sample)
            except Exception as exc:
                gap.set('evidence_callback:' + type(exc).__name__)
                invalidate()

        scope = trial = None
        matcher = _Matcher(self._window, self._threshold, None, self._report,
                           evidence=evidence if sink and not self._trial_scope else None,
                           writes=self._writes)
        matcher.include_details = bool(sink and not self._trial_scope)
        if matcher.include_details:
            matcher.activity = getattr(self, 'activity', None)

        def publish(reason=''):
            failed = reason or losses or stats.get('errors')
            title = '降级' if failed else '运行中'
            text = (f'{title} {reason}配对 {matcher.matched}，冲突 {matcher.conflicts}，'
                    f'撤销 {matcher.retracted}，身份未知 {matcher.unknown}，丢失 {losses}，'
                    f'错误 {stats.get("errors", 0)}，最近延迟 {matcher.delay:.1f} ms')
            if self._writes:
                text += (f'，对象复用 {gap.reused}，乱序丢弃 {gap.discarded}，'
                         f'增删改名通知 {matcher.namespace_changes}，未知写入 {matcher.unknown_writes}')
            self._snapshot = ('degraded' if failed else 'running', text)

        try:
            freq, devices, matcher.identity = _windows(self._roots + self._files)

            def canonical(path):
                drive, tail = ntpath.splitdrive(_normal(path))
                return devices.get(drive, drive) + tail

            roots = tuple(canonical(p).rstrip('\\') + '\\' for p in self._roots)
            files = {canonical(p) for p in self._files}
            matcher.critical_keys = frozenset(_path_key(canonical(p)) for p in self._critical_files)

            def select(path):
                path = canonical(path)
                if path in files or path.startswith(roots):
                    key = _path_key(path)
                    index = -1
                    if self._trial_scope:
                        index = next((i for i, prefix in enumerate(roots) if path.startswith(prefix)), -1)
                    return key, index

            def submit(target, stamp, pid, sample=None):
                if target is not None:
                    try:
                        events.put_nowait((target[0], stamp, pid, target[1], sample))
                    except queue.Full:
                        gap.set('queue_full')

            def enqueue(path, stamp, pid):
                target = select(path)
                sample = None
                if target and pid is None and matcher.include_details and matcher.evidence:
                    folder, filename = ntpath.split(path)
                    sample = (_path_key(canonical(folder)), filename)
                submit(target, stamp, pid, sample)

            with self._capture(freq, select, submit, gap) as stats:
                def interrupted():
                    return (self._stop.is_set() or gap.is_set() or not events.empty()
                            or stats.get('errors') or previous != stats.get('events_lost', 0)
                            + stats.get('buffers_lost', 0))

                self._inbox = enqueue
                since = time.perf_counter()
                previous = 0
                reported_local = False
                publish()
                while not self._stop.is_set():
                    if stats.get('errors'):
                        invalidate()
                        self._report(diagnostic())
                        raise OSError('capture')
                    total = stats.get('events_lost', 0) + stats.get('buffers_lost', 0)
                    if gap.is_set() or total != previous:
                        invalidate()
                        matcher.evidence = None
                        first_gap = not losses
                        losses += int(gap.is_set()) + max(0, total - previous)
                        previous = total
                        gap.clear()
                        since = time.perf_counter()
                        matcher.reset()
                        publish()
                        if first_gap:
                            self._report(self.status() + '；' + diagnostic())
                    # The general observer still aggregates across all protected paths.
                    # Never combine its counters with the one authorized directory.
                    selected = self._trial_scope() if sink and self._trial_scope else None
                    if selected is not scope:
                        scope, trial = selected, None
                        if scope and scope.root in self._roots:
                            selected_index = self._roots.index(scope.root)
                            trial = _Matcher(self._window, self._threshold, matcher.identity,
                                             lambda message: None, evidence=evidence)
                    try:
                        item = events.get(timeout=0 if matcher.pending or (trial and trial.pending) else .05)
                    except queue.Empty:
                        item = None
                    try:
                        now = time.perf_counter()
                        if item and since <= item[1] <= now:
                            matcher.feed(*item[:3], now, item[4])
                            if trial and item[3] == selected_index:
                                trial.feed(*item[:3], now)
                        if events.empty():
                            if trial:
                                trial.tick(now, interrupted)
                            matcher.tick(now, interrupted)
                    except OverflowError:
                        gap.set('matcher_capacity')
                    publish()
                    if self._writes and not reported_local and (gap.reused or gap.discarded):
                        reported_local = True
                        self._report('modify 文件对象局部更替；' + self.status())
                    if not item and (matcher.pending or (trial and trial.pending)):
                        time.sleep(.002)
                self._inbox = None
                invalidate()
            losses += max(0, stats.get('events_lost', 0) + stats.get('buffers_lost', 0) - previous)
            publish()
        except Exception as exc:
            invalidate()
            code = getattr(exc, 'winerror', None) or type(exc).__name__
            publish(f'采集不可用（{code}），')
            self._report(self.status())
        finally:
            self._inbox = None
            invalidate()


class DeleteObserver(_Observer):
    def removed(self, absolute_path):
        self._notice(absolute_path)

    def _capture(self, freq, select, submit, gap):
        from core.etw_probe import decode

        def receive(event, version, pid, tid, stamp, payload):
            if event != 26:
                return
            row = decode(version, payload)
            if not row:
                gap.set('delete_decode')
                return
            issuer = pid if tid and row[1] == tid and pid != 0xffffffff else 0
            submit(select(row[3]), stamp / freq, issuer)

        return capture(receive, flush_ms=5, delete_only=True)
