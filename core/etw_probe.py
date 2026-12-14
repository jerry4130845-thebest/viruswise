"""Standalone x64 Kernel-File diagnostic. No scoring, audit logs or process control.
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
        self.overflow = False
        self.counts = Counter()

    def __call__(self, event, version, pid, tid, stamp, data):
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
                    self.overflow = True
            return
        if event == 24:
            if version == 0 and len(data) == 20:
                irp, _, status = struct.unpack('<QQI', data)
                if irp in self.ends:
                    if len(self.ends[irp]) < 512:
                        self.ends[irp].append((stamp, status, pid, tid))
                    else:
                        self.overflow = True
            return
        if event != 26 or pid != self.pid:
            return
        record = decode(version, data)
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
            ends = [end for end in self.ends[irp] if stamp <= end[0] <= finish]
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
for path in files:
    path.touch(exist_ok=False)
print(threading.get_native_id(), flush=True)
if sys.stdin.readline().strip() != 'go': sys.exit(0)
clock = ctypes.windll.kernel32.QueryPerformanceCounter
t = ctypes.c_longlong()
truth = []
for path in files:
    clock(ctypes.byref(t)); start = t.value
    path.unlink()
    clock(ctypes.byref(t)); truth.append((start, t.value))
    if int(sys.argv[2]): time.sleep(.1)
print(json.dumps(truth), flush=True)
sys.stdin.readline()
'''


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
    args = parser.parse_args()
    if args.live:
        try:
            for n, slow in ((20, 1), (20, 0), (200, 0)):
                for _ in range(3):
                    trial(n, slow, args.flush_ms)
        except OSError as exc:
            sys.exit(f'ETW unavailable: {exc}')
    else:
        replay()
