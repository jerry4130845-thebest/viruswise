"""Observe two controlled workers requesting deletion of the same temporary files."""
import ctypes
import json
import ntpath
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from .etw_capture import capture
from .etw_probe import decode, watch_removals

_COUNT = 20
_WORKER = '''
import ctypes as c
from pathlib import Path
import sys
k = c.windll.kernel32
k.CreateFileW.restype = c.c_void_p
print('ready', flush=True)
if sys.stdin.readline().strip() != 'go': sys.exit(0)
for i in range(int(sys.argv[2])):
    path = Path(str(i) + '.tmp')
    if sys.argv[1] == 'cancel':
        h = k.CreateFileW(str(path), 0x10000, 7, None, 3, 0, None)
        if h == c.c_void_p(-1).value: raise c.WinError()
        try:
            for bit in (1, 0):
                flag = c.c_ubyte(bit)
                if not k.SetFileInformationByHandle(c.c_void_p(h), 4, c.byref(flag), 1):
                    raise c.WinError()
        finally:
            k.CloseHandle(c.c_void_p(h))
        if not path.is_file(): raise RuntimeError('cancel failed')
    else:
        path.unlink()
print('done', flush=True)
sys.stdin.readline()
'''


class Race:
    """Conflicting actors invalidate even earlier matches; no PID truth until score."""
    def __init__(self, aliases):
        self.aliases = aliases
        self.lock = threading.Lock()
        self.requests = {}
        self.notices = {}
        self.first = {}
        self.first_at = {}
        self.invalid_at = {}
        self.observed = {}  # Retain late mistakes instead of erasing them.
        self.conflicts = set()
        self.duplicates = set()

    def dispatch(self, event, version, pid, tid, stamp, data):
        if event == 26:
            record = decode(version, data)
            if record:
                self.feed(record[-1], pid)

    def feed(self, name, pid=None):
        key = self.aliases.get(ntpath.normcase(name))
        if key is None:
            return
        with self.lock:
            now = time.perf_counter_ns()
            actors = self.requests.setdefault(key, {})
            if pid is None:
                if key in self.notices:
                    self.duplicates.add(key)
                self.notices[key] = now
            else:
                actors.setdefault(pid, now)
            if len(actors) > 1:
                self.conflicts.add(key)
            if key in self.conflicts or key in self.duplicates:
                self.invalid_at.setdefault(key, now)
            if len(actors) == 1 and key in self.notices and key not in self.duplicates:
                actor, arrived = next(iter(actors.items()))
                if actor and abs(self.notices[key] - arrived) <= 100_000_000:
                    self.first.setdefault(key, actor)
                    self.first_at.setdefault(key, now)

    def observe_due(self):
        # Observation only: this intentionally has no process-control callback.
        with self.lock:
            now = time.perf_counter_ns()
            for key, started in self.first_at.items():
                if key not in self.invalid_at and key not in self.observed and now - started >= 20_000_000:
                    self.observed[key] = self.first[key], now - started

    def score(self, deleter, canceller):
        invalid = self.conflicts | self.duplicates
        final = {k: pid for k, pid in self.first.items() if k not in invalid}
        # Replay the observed arrival order; no timer can guarantee attribution.
        gaps = sorted((self.invalid_at[k] - ts) / 1e6 for k, ts in self.first_at.items()
                      if k in self.invalid_at)
        wrong_after = {str(ms): sum(pid != deleter and
                                   self.invalid_at.get(k, float('inf')) > self.first_at[k] + ms * 1_000_000
                                   for k, pid in self.first.items()) for ms in (1, 5, 10, 20, 50, 100)}
        waits = sorted(ns / 1e6 for _, ns in self.observed.values())
        live = dict(emitted=len(waits), wrong=sum(p != deleter for p, _ in self.observed.values()),
                    late_conflict=len(self.observed.keys() & invalid),
                    pending=len(self.first.keys() - invalid - self.observed.keys()),
                    wait_ms=[round(waits[(len(waits)-1)//2], 3), round(waits[-1], 3)] if waits else None)
        return dict(expected=_COUNT, removed=len(self.notices), live20=live,
                    conflict_gap_ms=[round(gaps[(len(gaps)-1)//2], 3), round(gaps[-1], 3)] if gaps else None,
                    wrong_after_ms=wrong_after,
                    both_seen=sum(deleter in a and canceller in a for a in self.requests.values()),
                    conflicts=len(self.conflicts), duplicate_notice=len(self.duplicates),
                    provisional=len(self.first), provisional_wrong=sum(p != deleter for p in self.first.values()),
                    late_retracted=len(self.first.keys() & invalid),
                    late_wrong_retracted=sum(k in invalid and p != deleter for k, p in self.first.items()),
                    final=len(final), final_wrong=sum(p != deleter for p in final.values()),
                    unresolved=_COUNT-len(invalid | final.keys()))


def run(flush_ms, *, delete_only=False):
    """Print a single aggregate. No process suspension or external path inputs."""
    with tempfile.TemporaryDirectory(prefix='VirusWise-race-') as tmp, ExitStack() as stack:
        root = Path(tmp).resolve()
        device = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.QueryDosDeviceW(root.drive, device, len(device)):
            raise ctypes.WinError()
        aliases = {}
        for i in range(2 * _COUNT):
            path = root / f'{i}.tmp'
            path.touch(exist_ok=False)
            for name in (path.name, str(path), device.value + str(path)[2:]):
                aliases[ntpath.normcase(name)] = i
        race = Race({k: i for k, i in aliases.items() if i < _COUNT})
        solo = Race({k: i for k, i in aliases.items() if i >= _COUNT})
        workers = []
        for role in ('cancel', 'delete'):
            child = stack.enter_context(subprocess.Popen(
                [sys.executable, '-I', '-B', '-c', _WORKER, role, str(_COUNT if role == 'cancel' else 2 * _COUNT)], cwd=root,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            stack.callback(child.stdin.close)
            if child.stdout.readline().strip() != 'ready':
                raise RuntimeError('race worker unavailable')
            workers.append(child)
        class Both:
            def feed(self, name, pid=None):
                key = aliases.get(ntpath.normcase(name))
                if key is not None:
                    (race if key < _COUNT else solo).feed(name, pid)

        combined = Both()
        def dispatch(event, version, pid, tid, stamp, data):
            if event == 26:
                record = decode(version, data)
                if record:
                    combined.feed(record[-1], pid)

        collect = watch_removals(root, stack, combined)
        def drive():
            for child in workers:
                print('go', file=child.stdin, flush=True)
                if child.stdout.readline().strip() != 'done':
                    raise RuntimeError('race operation failed')
            if any(root.iterdir()) or any(p.poll() is not None for p in workers):
                raise RuntimeError('unexpected race outcome')
            (root / 'end.marker').touch(exist_ok=False)
        with capture(dispatch, flush_ms=flush_ms, delete_only=delete_only) as stats, ThreadPoolExecutor(2) as reader:
            result = reader.submit(collect)
            producer = reader.submit(drive)
            drain_until = None
            while drain_until is None or time.monotonic() < drain_until:
                race.observe_due()
                solo.observe_due()
                if drain_until is None and producer.done():
                    producer.result()
                    drain_until = time.monotonic() + 1.2
                time.sleep(.001)
            result.result()
        report = race.score(workers[1].pid, workers[0].pid)
        control = solo.score(workers[1].pid, workers[0].pid)
        report['solo'] = {key: control[key] for key in ('expected', 'removed', 'final', 'final_wrong', 'conflicts', 'live20')}
        report.update(delete_only=delete_only, capture=stats, degraded=any(stats.get(k, -1) != 0
                                                for k in ('events_lost', 'buffers_lost', 'errors')))
        print(json.dumps({'race': report}), flush=True)
