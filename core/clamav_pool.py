"""One task-local engine, one bounded pool. Only the coordinator writes the pipe."""
import json
import os
import re
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait


THREAD_KEY = 'nicegui_clamav_threads'
_MIB = 1 << 20


def quick_window(width):
    # Bound parent file pins and fit the initial request inside one IPC frame.
    return min(128, max(16, 8 * width))


def cpu_limit():
    # The ordinary scanner sends at most 64 paths in one bounded IPC frame.
    return min(64, max(1, os.cpu_count() or 1))


def auto_limit():
    return min(8, max(2, cpu_limit() // 2), cpu_limit())


def read_limit(config):
    value = config.get(THREAD_KEY, '0')
    if type(value) is int or (isinstance(value, str) and re.fullmatch('[0-9]{1,2}', value)):
        return min(cpu_limit(), max(0, int(value)))
    return 0


def capacity(files, requested=0):
    # ThreadPoolExecutor starts threads lazily. A low initial memory sample must
    # not permanently cap the pool; admission is recalculated after DB load.
    return min(files, cpu_limit(), requested or auto_limit())


_PHASES = ('queue_ms', 'hash_ms', 'cache_ms', 'memory_ms', 'native_ms', 'retry_ms')


class _QuickWork:
    """One pinned input; deferred cache hits retain no executor thread."""
    def __init__(self, unique):
        self.unique = unique
        self.phases = dict.fromkeys(_PHASES, 0)
        self.queued = time.monotonic_ns()
        self.started = None
        self.dependency = None
        self.hashed_bytes = 0

    def begin(self):
        now = time.monotonic_ns()
        if self.started is None:
            self.started = now
        self.phases['queue_ms'] += (now - self.queued) // 1_000_000


class _TaskEngine:
    """One worker/DB/options lifetime. The parent pins every input until its reply."""

    def __init__(self, engine, job_limit, boost=False, live_limit=None):
        self.boost, self.live_limit = boost, live_limit
        from collections import OrderedDict
        from threading import Condition
        self.engine = engine
        self.job_limit = job_limit
        self.cache = OrderedDict()
        self.inflight = {}
        self.gate = Condition()
        self.busy = self.retrying = 0
        self.cache_hits = self.oom_retries = 0
        self.cooldown = 0.0

    def _call(self, path, work, phase, since):
        if work is None:
            return self.engine.scan_evidence(path)
        start = time.monotonic_ns()
        work.phases['memory_ms'] += (start - since) // 1_000_000
        result = self.engine.scan_evidence(path)
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        work.phases[phase] = getattr(self.engine, 'last_native_ms', elapsed)
        return result

    def _invoke(self, path, work=None):
        since = time.monotonic_ns()
        with self.gate:
            self.gate.wait_for(lambda: not self.retrying)
            self.busy += 1
        try:
            result = self._call(path, work, 'native_ms', since)
        except BaseException:
            with self.gate:
                self.busy -= 1
                self.gate.notify_all()
            raise
        with self.gate:
            self.busy -= 1
            self.gate.notify_all()
            if result[:2] != ('error', 'oom'):
                if result[3] == 'oom':
                    self.cooldown = time.monotonic() + 5
                return result
            since = time.monotonic_ns()
            self.retrying += 1
            try:
                self.gate.wait_for(lambda: self.busy == 0)
                self.busy = 1
                self.oom_retries += 1
                self.cooldown = time.monotonic() + 5
            except BaseException:
                self.retrying -= 1
                self.gate.notify_all()
                raise
        try:
            return self._call(path, work, 'retry_ms', since)
        finally:
            with self.gate:
                self.cooldown = time.monotonic() + 5
                self.busy = 0
                self.retrying -= 1
                self.gate.notify_all()

    @staticmethod
    def _fingerprint(path):
        import hashlib
        from .clamav import _archive_candidate
        # Never trust a name/size/mtime as proof. Hash in bounded chunks, not a file-sized buffer.
        with open(path, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if _archive_candidate(path, stream.peek(512)[:512]):
                return None
            sha = hashlib.file_digest(stream, 'sha256').hexdigest()
            after = os.fstat(stream.fileno())
            if not os.path.samestat(info, after) or info.st_size != after.st_size or info.st_mtime_ns != after.st_mtime_ns:
                return None
            return info.st_size, sha

    def scan_evidence(self, path, work=None):
        from concurrent.futures import Future
        from .clamav import _FLAT_TYPES
        if work is not None:
            if work.unique:
                return self._invoke(path, work)
            if work.dependency is not None:
                entry = work.dependency.result()  # coordinator only resubmits completed dependencies
                if entry is None:
                    return self._invoke(path, work)
                with self.gate:
                    self.cache_hits += 1
                return entry[1]
        start = time.monotonic_ns()
        try:
            key = self._fingerprint(path)
        except OSError:
            key = None
        if work is not None:
            work.phases['hash_ms'] = (time.monotonic_ns() - start) // 1_000_000
            if key is not None:
                work.hashed_bytes = key[0]
        if key is None:
            return self._invoke(path, work)
        name = os.path.basename(path)
        # A different basename must never queue behind a potential PE miss.
        # Only a verified positive flat-text result is shared across names.
        named = (key, name) if work is not None else key
        with self.gate:
            slot = key if key in self.cache else named
            entry = self.cache.get(slot)
            if entry is not None:
                self.cache.move_to_end(slot)
            future = self.inflight.get(named)
            owner = future is None and entry is None
            if owner:
                self.inflight[named] = future = Future()
        if not owner:
            if entry is None:
                if work is not None:
                    work.dependency = future
                    work.deferred = time.monotonic_ns()
                    return None
                entry = future.result()
            if entry is not None:
                previous, result = entry
                if previous == name or (result[0] == 'hit' and result[3] in _FLAT_TYPES):
                    with self.gate:
                        self.cache_hits += 1
                    return result
            return self._invoke(path, work)
        try:
            result = self._invoke(path, work)
            status, _, digest, kind = result
            if (status in ('clean', 'hit') and digest == key[1] and kind in _FLAT_TYPES | {'CL_TYPE_MSEXE'}):
                entry = (name, result)
            return result
        finally:
            with self.gate:
                if entry is not None:
                    shared = result[0] == 'hit' and result[3] in _FLAT_TYPES
                    self.cache[key if shared else named] = entry
                    if len(self.cache) > 8192:
                        self.cache.popitem(last=False)
                self.inflight.pop(named).set_result(entry)


class _Pressure:
    """Per-engine feedback. Never count standby pages twice or evict system caches."""

    def __init__(self, boost=False):
        self.boost = boost
        self.base = tuple(n * _MIB for n in ((80, 144, 288, 512, 960) if boost else
                                               (96, 192, 384, 640, 1152)))
        self.estimate = {}  # (size band, format) -> budget for a new file
        self.pending = {}  # future -> [class, reserved bytes, already charged bytes]
        self.previous = self.peak = None
        self.stable_since = self.last_probe = None
        self.previous_room = None
        self.limit = None
        self.room = 0

    def cost(self, kind):
        return self.estimate.get(kind, self.base[kind[0]])

    def reserve(self, job, kind):
        self.pending[job] = [kind, self.cost(kind), 0]

    def _observe(self, private, peak):
        # Process counters are aggregate. Never charge one growth event to every
        # thread or multiply a PE spike into the price of an unrelated script.
        if self.previous is not None and self.pending:
            change = private - self.previous
            group = max(entry[0][0] for entry in self.pending.values())
            largest = [entry for entry in self.pending.values() if entry[0][0] == group]
            growth = max(0, change, peak - self.peak) // len(largest)
            for kind in {entry[0] for entry in largest}:
                base = self.base[group]
                target = max(base, min(base * 2, growth + growth // 2))
                old = self.cost(kind)
                if target > old or any(j.done() and v[0] == kind for j, v in self.pending.items()):
                    self.estimate[kind] = max(target, (7 * old + target) // 8)
            # Credit a measured increase once, never more than 75% of a
            # reservation. Reverse credits when private memory is released.
            for entry in sorted(self.pending.values(), key=lambda e: -e[1]):
                delta = max(-entry[2], min(change, entry[1] * 3 // 4 - entry[2]))
                entry[2] += delta
                change -= delta
                if not change:
                    break
        self.previous, self.peak = private, peak
        self.pending = {j: entry for j, entry in self.pending.items() if not j.done()}

    @property
    def budget(self):
        return max(0, self.room - sum(cost - used for _, cost, used in self.pending.values()))

    def sample(self, physical, commit, memory, active, width, now, job_limit=None):
        from .clamav_host import _MEMORY
        private = getattr(memory, 'private', memory.rss)
        peak = getattr(memory, 'peak_pagefile', private)
        self._observe(private, peak)
        job = max(0, (job_limit or _MEMORY) - private)
        rooms = {'physical': physical - (4096 if self.boost else 512) * _MIB,
                 'commit': commit - (1024 if self.boost else 512) * _MIB,
                 'job': job - 256 * _MIB}
        cause = min(rooms, key=rooms.get)
        self.room = max(0, rooms[cause])
        if self.boost and cause == 'physical':
            cause = 'reserve_ram'
        # Only NEW admissions consume the remaining budget. When below the
        # reserve, drain to one worker rather than suspending an active call.
        cost = self.base[0]
        target = min(width, max(1, len(self.pending) + self.budget // cost))
        if self.room < cost:
            target = 1
        if self.limit is None or target <= self.limit:
            self.limit = target
        else:
            self.limit = min(target, self.limit + (4 if self.boost else 2))
        self.report = dict(physical=physical, commit=commit, job=job, cost=cost,
                           reason=(cause if target < width else 'recovering' if self.limit < width else ''),
                           holding=False)
        falling = self.previous_room is not None and self.room + 64 * _MIB < self.previous_room
        self.previous_room = self.room
        if (falling or not hasattr(memory, 'private') or not hasattr(memory, 'peak_pagefile')
                or not 0 < private <= peak or self.budget < 256 * _MIB):
            self.stable_since = None
        elif self.stable_since is None:
            self.stable_since = now
        return self.limit, self.room

    def allowed(self, kind, running):
        if not running:
            return True  # make progress even if only one file fits the hard cap
        tier = kind[0]
        peers = [t for t in running if t >= 2]
        if tier < 2:
            return self.cost(kind) <= self.budget
        if self.cost(kind) + 128 * _MIB > self.budget:
            return False
        if not peers:
            return True
        if tier == 4 or 4 in peers:
            return False
        normal = 1 if max(tier, max(peers)) >= 3 else 2
        if len(peers) < normal:
            return True
        if not self.boost and len(peers) >= normal + 1:
            return False
        now = time.monotonic()
        interval = .5 if self.boost else 1.0
        return (self.stable_since is not None and now - self.stable_since >= interval
                and (self.last_probe is None or now - self.last_probe >= interval)
                and self.budget >= self.cost(kind) + 256 * _MIB)

    def submitted(self, job, kind, running):
        peers = [t for t in running if t >= 2]
        if kind[0] >= 2 and peers and (max(kind[0], max(peers)) >= 3 or len(peers) >= 2):
            self.last_probe = time.monotonic()
        self.reserve(job, kind)


class _Activity:
    def __init__(self, engine, width, available):
        import psutil
        import threading
        self.process = psutil.Process()
        self.job_limit = getattr(engine, 'job_limit', 3 << 30)
        self.engine, self.width, self.available = engine, width, available
        self.lock = threading.Lock()
        self.active = self.peak = 0
        self.limit = 1
        self.boost = getattr(engine, 'boost', False)
        self.live_limit = getattr(engine, 'live_limit', None)
        self.pressure = _Pressure(self.boost)

    def admission(self):
        if self.boost and self.live_limit is not None:
            mib = self.live_limit.value
            if not 3072 <= mib <= 65536:
                raise OSError('Invalid live ClamAV cap')
            self.job_limit = mib * _MIB
        physical, commit = self.available()
        memory = self.process.memory_info()
        with self.lock:
            active = self.active
        now = time.monotonic()
        self.limit, room = self.pressure.sample(physical, commit, memory, active, self.width, now, self.job_limit)
        if now < getattr(self.engine, 'cooldown', 0) or getattr(self.engine, 'retrying', 0):
            self.pressure.stable_since = None
            self.limit = self.pressure.limit = 1
            self.pressure.report.update(reason='oom', holding=False)
        return min(physical, commit), self.limit

    def can_start(self, kind, running):
        return self.pressure.allowed(kind, running)

    def telemetry(self):
        memory = self.process.memory_info()
        with self.lock:
            return dict(active=self.active, peak=self.peak, limit=self.limit, pressure=self.pressure.report,
                        boost=self.boost, budget_bytes=self.pressure.budget,
                        job_limit=self.job_limit, cache_hits=getattr(self.engine, 'cache_hits', 0),
                        oom_retries=getattr(self.engine, 'oom_retries', 0),
                        rss=getattr(memory, 'peak_wset', memory.rss))

    def _scan(self, path, work=None):
        with self.lock:
            if work is not None:
                self._account_workers()
            self.active += 1
            workers = self.active
            self.peak = max(self.peak, workers)
        try:
            start = time.monotonic_ns()
            if work is not None:
                work.begin()
                start = work.started
            if work is not None and isinstance(self.engine, _TaskEngine):
                result = self.engine.scan_evidence(path, work)
            else:
                result = self.engine.scan_evidence(path)
            return result, (time.monotonic_ns() - start) // 1_000_000, workers
        finally:
            with self.lock:
                if work is not None:
                    self._account_workers()
                self.active -= 1


def _schedule(activity, pool, paths, sizes):
    kinds = [(_policy(path, size, 1)[0], _family(path)) for path, size in zip(paths, sizes)]
    pending = {}
    waiting = list(range(len(paths)))
    while pending or waiting:
        _, limit = activity.admission()
        while waiting and len(pending) < limit:
            running = [kinds[i][0] for i in pending.values()]
            # Keep the original result index; bypass a blocked heavy head
            # only with lighter work. The batch is finite (<=64).
            head = waiting[0]
            index = next((i for i in waiting if (i == head or kinds[i][0] < 2)
                          and activity.can_start(kinds[i], running)), None)
            if index is None:
                break
            waiting.remove(index)
            job = pool.submit(activity._scan, paths[index])
            pending[job] = index
            activity.pressure.submitted(job, kinds[index], running)
        done, _ = wait(pending, timeout=.5, return_when=FIRST_COMPLETED)
        telemetry = activity.telemetry()
        if not done:
            yield dict(pulse=True, **telemetry)
        for job in done:
            (status, name, digest, kind), _, _ = job.result()
            yield dict(i=pending.pop(job), status=status, name=name or '', overlap=telemetry['peak'] > 1,
                       digest=digest, kind=kind, **telemetry)


def _policy(path, size, priority):
    tier = sum(size > limit * _MIB for limit in (5, 50, 200, 500))
    budget = (10, 20, 40, 60, 90)[tier]
    if path.lower().endswith(('.msi', '.msix', '.jar', '.zip', '.cab', '.exe')):
        budget += 10
    if priority == 0:
        budget += 10
    return tier, budget * 1000


def _family(path):
    suffix = os.path.splitext(path)[1].lower()
    if suffix in ('.exe', '.com', '.scr', '.sys'):
        return 'program'
    if suffix in ('.dll', '.ocx', '.cpl'):
        return 'library'
    if suffix in ('.msi', '.msix', '.jar', '.zip', '.cab', '.rar', '.7z'):
        return 'container'
    return 'other'


class _Rolling(_Activity):
    """Group similar work, but never wait for a group to finish."""

    def __init__(self, engine, pool, width, available):
        super().__init__(engine, width, available)
        self.pool = pool
        self.waiting, self.running = {}, {}
        self.turn = 0
        self.window = quick_window(width)
        self.costs = {}  # per-scan EWMA, milliseconds per size unit by format and tier
        self.anchor = None
        self.reason = None
        self.work = {}
        self.deferred = {}
        self._worker_ns = [0, 0, 0, 0]
        self._changed_at = time.monotonic_ns()

    def _account_workers(self):
        # Called under self.lock, before changing active or taking a snapshot.
        now = time.monotonic_ns()
        band = self.active if self.active < 2 else 2 if self.active <= 4 else 3
        self._worker_ns[band] += now - self._changed_at
        self._changed_at = now

    def _resume(self):
        for i, item in list(self.deferred.items()):
            work = self.work[i]
            if work.dependency.done():
                work.queued = time.monotonic_ns()
                work.phases['cache_ms'] = (work.queued - work.deferred) // 1_000_000
                self.waiting[i] = item
                del self.deferred[i]

    def telemetry(self):
        data = super().telemetry()
        with self.lock:
            self._account_workers()
            data['worker_ns'] = self._worker_ns.copy()
        engine = getattr(self.engine, 'engine', None)
        data['native_active'] = getattr(engine, 'native_active', getattr(self.engine, 'busy', 0))
        data['cache_waiters'] = len(self.deferred)
        data['queued'] = len(self.waiting)
        data['completed_waiting'] = sum(job.done() for job in self.running)
        data['blocked'] = self.reason
        return data

    def _order(self, i):
        _, priority, tier, _, queued, family, size = self.waiting[i]
        age = self.turn - queued
        rank = max(0, priority - age // self.window)
        # After three windows, use FIFO among eligible aged items regardless of size.
        if age >= 3 * self.window:
            return (-1, i)
        if self.anchor is None or self.anchor[0] != rank:
            return (rank, 0, i)
        _, previous, target, previous_tier = self.anchor
        ratio = max(size, target) / min(size, target)
        # Only compare measured times when both classes have samples.
        rate = self.costs.get((family, tier))
        reference = self.costs.get((previous, previous_tier))
        distance = ratio
        if rate and reference:
            a, b = rate * size, reference * target
            distance = max(a, b) / min(a, b)
        return (rank, ratio > 1.25, distance * (1 if family == previous else 1.15), ratio, i)

    def _fill(self):
        _, limit = self.admission()
        self.reason = None
        self._resume()
        if getattr(self.engine, 'retrying', 0):
            self.reason = 'memory'
            return
        if not self.running:
            self.anchor = None
        while self.waiting and len(self.running) < limit:
            tiers = [entry[1] for entry in self.running.values()]
            oldest = min(self.waiting, key=lambda k: (self.waiting[k][4], k))
            first = self.waiting[oldest]
            aged = self.turn - first[4] >= 3 * self.window
            # Do not require a queued heavy peer to fit alongside a running
            # one. Backfill until that peer exits, then drain light work if
            # necessary so the oldest file can take the very next free slot.
            blocked = aged and not self.can_start((first[2], first[5]), tiers)
            if blocked and max(tiers, default=0) < 2:
                self.reason = 'reserve'
                break
            eligible = {}
            for item in self.waiting.values():
                kind = item[2], item[5]
                if kind not in eligible:
                    eligible[kind] = (not blocked or kind[0] < 2) and self.can_start(kind, tiers)
            i = min((i for i, job in self.waiting.items() if eligible[job[2], job[5]]),
                    key=self._order, default=None)
            if i is None:
                self.reason = 'memory' if any(x[2] < 2 for x in self.waiting.values()) else 'large'
                break
            item = self.waiting.pop(i)
            path, priority, tier, budget, queued, family, size = item
            rank = max(0, priority - (self.turn - queued) // self.window)
            self.anchor = rank, family, size, tier
            self.turn += 1
            job = self.pool.submit(self._scan, path, self.work[i])
            self.pressure.submitted(job, (tier, family), tiers)
            self.running[job] = i, tier, budget, time.monotonic(), family, size, item

    def step(self, additions):
        if len(self.work) + len(additions) > self.window:
            raise ValueError('quick scan window exceeded')
        for record in additions:
            i, path, size, priority = record[:4]
            unique = record[4] if len(record) == 5 else False
            if len(record) not in (4, 5) or type(unique) is not bool or i in self.work:
                raise ValueError('invalid quick scan record')
            self.work[i] = _QuickWork(unique)
            tier, budget = _policy(path, size, priority)
            self.waiting[i] = path, priority, tier, budget, self.turn, _family(path), max(1, size)
        while True:
            self._fill()
            if not self.running:
                raise ValueError('empty scan window')
            done, _ = wait(self.running, timeout=.5, return_when=FIRST_COMPLETED)
            telemetry = self.telemetry()  # sample active calls before collecting a reply
            if not done:
                # No safe per-thread interruption in libclamav. If every active call has
                # exhausted its grace period, the parent must close the entire Job.
                now = time.monotonic()
                expired = [[i, int((now - start) * 1000), budget]
                           for i, _, budget, start, _, _, _ in self.running.values()
                           if (now - start) * 1000 >= max(120000, 3 * budget)]
                slow = min(self.running.values(), key=lambda item: item[3])
                telemetry.update(longest=slow[0], running_ms=int((now - slow[3]) * 1000),
                                 waiting=len(self.waiting) + len(self.deferred), reason=self.reason)
                return dict(pulse=True, stalled=expired if len(expired) == len(self.running) else [], **telemetry)
            job = next(iter(done))
            i, tier, budget, _, family, size, item = self.running.pop(job)
            result, elapsed, workers = job.result()
            if result is not None:
                break
            self.deferred[i] = item
        status, name, digest, kind = result
        work = self.work.pop(i)
        if status in ('clean', 'hit') and work.phases['native_ms']:
            key = family, tier
            sample = work.phases['native_ms'] / size
            self.costs[key] = .75 * self.costs.get(key, sample) + .25 * sample
        # Reuse the freed slot while the parent rechecks identity and delivers progress.
        self._fill()
        return dict(i=i, status=status, name=name or '', digest=digest, kind=kind,
                    hashed_bytes=work.hashed_bytes, elapsed=elapsed, budget=budget, workers=workers,
                    phases=work.phases, **telemetry)

def validate_quick(row, pending, width):
    def integer(value, low=0, high=2**63-1):
        return type(value) is int and low <= value <= high

    def valid_id(i):
        return type(i) is int and i in pending

    if not integer(row.get('peak'), 0, width) or not integer(row.get('rss')):
        raise OSError('Invalid worker telemetry')
    if (not integer(row.get('queued', 0), 0, len(pending))
            or not integer(row.get('completed_waiting', 0), 0, width)
            or not integer(row.get('hashed_bytes', 0), 0, 1 << 30)
            or row.get('blocked') not in (None, 'large', 'reserve', 'memory')):
        raise OSError('Invalid quick profile')
    if 'worker_ns' in row:
        spans = row['worker_ns']
        if type(spans) is not list or len(spans) != 4 or not all(integer(x) for x in spans):
            raise OSError('Invalid quick worker timeline')
    for field, bound in (('native_active', width), ('cache_waiters', len(pending))):
        if field in row and not integer(row[field], 0, bound):
            raise OSError('Invalid quick concurrency')
    if 'phases' in row:
        phases = row['phases']
        if (row.get('pulse') or type(phases) is not dict or set(phases) != set(_PHASES)
                or not all(integer(value) for value in phases.values())):
            raise OSError('Invalid quick timings')
    if 'pulse' in row and row['pulse'] is not True:
        raise OSError('Invalid worker heartbeat')
    if row.get('pulse') is True:
        if (not valid_id(row.get('longest')) or not integer(row.get('running_ms'))
                or not integer(row.get('waiting'), 0, len(pending))
                or row.get('reason') not in (None, 'large', 'reserve', 'memory')):
            raise OSError('Invalid active scan report')
        stalled = row.get('stalled')
        if not isinstance(stalled, list) or len(stalled) > width:
            raise OSError('Invalid timeout report')
        seen = set()
        for entry in stalled:
            if not isinstance(entry, list) or len(entry) != 3:
                raise OSError('Invalid timeout entry')
            i, elapsed, budget = entry
            if (not valid_id(i) or i in seen or not integer(budget, 1, 120000)
                    or not integer(elapsed, max(120000, 3 * budget))):
                raise OSError('Invalid timeout data')
            seen.add(i)
        return
    status, name = row.get('status'), row.get('name')
    if (not valid_id(row.get('i')) or not integer(row.get('workers'), 1, width)
            or not integer(row.get('elapsed')) or not integer(row.get('budget'), 1, 120000)
            or status not in ('clean', 'hit', 'error') or not isinstance(name, str)
            or (status == 'hit' and not re.fullmatch(r'[a-zA-Z0-9_.+@-]{1,256}', name))
            or (status == 'clean' and name) or not isinstance(row.get('digest'), str)
            or not isinstance(row.get('kind'), str)):
        raise OSError('Invalid native quick scan response')

def serve(connection, live_limit=None):
    from core.clamav import _Windows
    from core.clamav_native import Engine

    def receive():
        return json.loads(connection.recv_bytes(1 << 20))

    def reply(**data):
        connection.send_bytes(json.dumps(data, ensure_ascii=True).encode('ascii'))

    request = receive()
    if request.get('op') != 'prepare':
        return
    win = _Windows()
    work = request['work']
    system = win.windows_dir()
    os.chdir(work)
    os.environ.clear()
    os.environ.update(SystemRoot=system, WINDIR=system, TEMP=work, TMP=work,
                      OPENSSL_CONF=os.path.join(work, 'openssl.cnf'))
    with Engine(request['engine'], request['databases'], work, False) as engine:
        if request.get('profile') is True:
            reply(signatures=engine.signatures, verify_db_ms=engine.verify_ms,
                  load_ms=engine.load_ms, compile_ms=engine.compile_ms)
        else:
            reply(signatures=engine.signatures)
        begin = receive()
        if begin.get('op') != 'begin':
            return
        width = begin['width']
        if type(width) is not int or not 1 <= width <= cpu_limit():
            return
        if begin['extract'] is not None:
            engine.enable_archives(begin['extract'])
        limit = request['job_limit']
        boost = request.get('boost', False)
        if type(boost) is not bool or type(limit) is not int or not (3 << 30) <= limit <= ((64 if boost else 6) << 30):
            return
        reply(ready=True)
        _dispatch(_TaskEngine(engine, limit, boost, live_limit), win, width, receive, reply)


def _dispatch(engine, win, width, receive, reply):
    with ThreadPoolExecutor(max_workers=width) as pool:
        rolling = None
        ordinary = None
        while True:
            request = receive()
            if request.get('op') == 'quick':
                if rolling is None:
                    rolling = _Rolling(engine, pool, width, win.memory_headroom)
                reply(**rolling.step(request['add']))
                continue
            if request.get('op') != 'scan':
                return
            paths = request['paths']
            if not 1 <= len(paths) <= 64:
                return
            if ordinary is None:
                ordinary = _Activity(engine, width, win.memory_headroom)
            for result in _schedule(ordinary, pool, paths, request['sizes']):
                reply(**result)


def results(exchange, files, sizes, telemetry):
    """Associate replies only with parent-owned paths. Reject duplicates and bad frames."""
    for offset in range(0, len(files), 64):
        paths = files[offset:offset + 64]
        request = dict(op='scan', paths=paths, sizes=sizes[offset:offset + 64])
        pending = set(range(len(paths)))
        while pending:
            row = exchange(request)
            request = None
            telemetry(row)
            if row.get('pulse') is True:
                continue
            index, status, name = row.get('i'), row.get('status'), row.get('name')
            if (type(index) is not int or index not in pending or type(row.get('overlap')) is not bool
                    or status not in ('clean', 'hit', 'error') or not isinstance(name, str)
                    or (status == 'hit' and not re.fullmatch(r'[a-zA-Z0-9_.+@-]{1,256}', name))
                    or (status == 'clean' and name)):
                raise OSError('Invalid native scanner response')
            digest, kind = row.get('digest'), row.get('kind')
            if not isinstance(digest, str) or not isinstance(kind, str):
                raise OSError('Invalid native scan evidence')
            pending.remove(index)
            yield paths[index], status, name, row['overlap'], digest, kind
