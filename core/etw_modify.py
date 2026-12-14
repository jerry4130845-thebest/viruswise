"""One controlled x64 write trial. No service, policy or process-control hooks."""
import ctypes
import json
import ntpath
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from . import etw_capture


_WORKER = '''
import json, sys, threading, time
from pathlib import Path
mode, count = sys.argv[1], int(sys.argv[2])
print(threading.get_native_id(), flush=True)
if sys.stdin.readline().strip() != 'go': sys.exit(0)
start = time.perf_counter_ns()
for i in range(count):
    p = Path(str(0 if mode == 'repeat' else i) + '.tmp')
    if mode == 'read':
        with p.open('rb', buffering=0) as f:
            if f.read(4) != bytes(4): raise RuntimeError('invalid sample')
    else:
        with p.open('r+b', buffering=0) as f:
            if f.write((i+1).to_bytes(4, 'little')) != 4: raise RuntimeError('short write')
print(json.dumps([start, time.perf_counter_ns()]), flush=True)
sys.stdin.readline()
'''


class _Observe:
    def __init__(self, aliases, workers, window, limit):
        self.aliases = aliases  # exact, controlled paths only
        self.workers = workers  # PID -> (native thread ID, group)
        self.window = window * 1_000_000_000
        self.limit = limit
        self.lock = threading.Lock()
        self.objects = {}
        self.writes = {}
        self.changes = {}
        self.live = set()
        self.recent = {name: {} for _, name in workers.values()}
        self.peak = Counter()
        self.trigger = {}
        self.errors = Counter()
        self.counts = Counter()

    def _pair(self, key, now):
        if key not in self.writes or key not in self.changes:
            return
        if abs(self.writes[key] - self.changes[key]) > 100_000_000:
            return
        self.live.add(key)
        mode, index = key
        recent = self.recent[mode]
        for old in [k for k, stamp in recent.items() if now - stamp >= self.window]:
            del recent[old]
        recent[index] = now
        self.peak[mode] = max(self.peak[mode], len(recent))
        if len(recent) >= self.limit:
            self.trigger.setdefault(mode, now)

    def change(self, relative):
        key = self.aliases.get(ntpath.normcase(relative))
        if key is not None:
            with self.lock:
                now = time.perf_counter_ns()
                self.changes[key] = now
                self._pair(key, now)

    def __call__(self, event, version, pid, tid, stamp, data):
        # Create and retirement must invalidate mappings even on a different thread.
        actor = self.workers.get(pid)
        if event not in (12, 13, 14, 16):
            return
        if version not in (0, 1):
            self.objects.clear()
            self.errors['unknown_version'] += 1
            return
        offset = (16 if version == 0 else 8) + (8 if event == 16 else 0)
        if len(data) < offset + 8:
            self.objects.clear()
            self.errors['short_payload'] += 1
            return
        obj, = struct.unpack_from('<Q', data, offset)
        if event in (13, 14):
            old = self.objects.pop(obj, None)
            if old and stamp < old[0]:
                self.errors['stale_close'] += 1
            return
        if event == 12:
            if self.objects.pop(obj, None) is not None:
                self.errors['unclosed_object'] += 1
            if not actor:
                return
            size = 36 if version == 0 else 32
            if len(data) <= size or not data.endswith(b'\0\0'):
                self.errors['malformed_create'] += 1
                return
            try:
                key = self.aliases.get(ntpath.normcase(data[size:-2].decode('utf-16-le')))
            except UnicodeError:
                self.errors['invalid_path'] += 1
                return
            if key is None:
                return
            issuer, = struct.unpack_from('<Q' if not version else '<I', data, 8 if not version else 16)
            if not obj or actor != (tid, key[0]) or issuer != tid:
                self.errors['create_identity'] += 1
                return
            if len(self.objects) >= 1024:
                self.errors['object_overflow'] += 1
                return
            self.objects[obj] = stamp, pid, tid, key
            self.counts[key[0], 'creates'] += 1
            return
        if not actor:
            return
        if len(data) != 48:
            self.errors['malformed_write'] += 1
            return
        issuer, = struct.unpack_from('<Q' if not version else '<I', data, 16 if not version else 32)
        length, = struct.unpack_from('<I', data, 40 if not version else 36)
        if not length:
            return
        source = self.objects.get(obj)
        if not source:
            self.errors['unmapped_write'] += 1
            return
        opened, owner, thread, key = source
        if (pid, tid) != (owner, thread) or issuer != tid or stamp < opened:
            self.errors['write_identity'] += 1
            return
        if length != 4 or struct.unpack_from('<Q', data)[0] != 0:
            self.errors['unexpected_range'] += 1
            return
        with self.lock:
            now = time.perf_counter_ns()
            self.counts[key[0], 'writes'] += 1
            self.writes[key] = now
            self._pair(key, now)


def _watch(root, observer, ready, done):
    import pywintypes
    import win32event
    import win32file
    handle = win32file.CreateFile(str(root), 1, 7, None, 3, 0x42000000, None)
    with ExitStack() as stack:
        stack.callback(handle.Close)
        ov = pywintypes.OVERLAPPED()
        ov.hEvent = win32event.CreateEvent(None, True, False, None)
        buf = win32file.AllocateReadBuffer(32768)
        while not done.is_set():
            win32event.ResetEvent(ov.hEvent)
            win32file.ReadDirectoryChangesW(handle, buf, True, 0x18, ov, None)
            ready.set()
            while win32event.WaitForSingleObject(ov.hEvent, 50) == 258:
                if done.is_set():
                    win32file.CancelIo(handle)
                    break
            try:
                size = win32file.GetOverlappedResult(handle, ov, True)
            except pywintypes.error as exc:
                if done.is_set() and exc.winerror == 995:
                    return
                raise
            if not size:
                observer.errors['directory_overflow'] += 1
                return
            for action, name in win32file.FILE_NOTIFY_INFORMATION(buf, size):
                if action == 3:
                    observer.change(name)


def run(flush_ms, count, window_seconds, modify_threshold):
    """Print one observation-only report for three concurrent sample processes."""
    if not (type(count) is int and 1 <= count <= 512 and 0 < window_seconds <= 60
            and type(modify_threshold) is int and 1 <= modify_threshold <= 512):
        raise ValueError('invalid write trial parameters')
    with tempfile.TemporaryDirectory(prefix='VirusWise-Write-') as temp, ExitStack() as stack:
        root = Path(temp).resolve()
        device = ctypes.create_unicode_buffer(32768)
        if not ctypes.windll.kernel32.QueryDosDeviceW(root.drive, device, len(device)):
            raise ctypes.WinError()
        workers, children, aliases, expected = {}, {}, {}, {}
        for mode in ('modify', 'repeat', 'read'):
            folder = root / mode
            folder.mkdir()
            for i in range(1 if mode == 'repeat' else count):
                path = folder / f'{i}.tmp'
                with path.open('xb') as f:
                    f.write(bytes(4))
                key = mode, i
                expected[key] = 0 if mode == 'read' else count if mode == 'repeat' else i+1
                for alias in (str(path), device.value + str(path)[2:], str(path.relative_to(root))):
                    aliases[ntpath.normcase(alias)] = key
            child = stack.enter_context(subprocess.Popen(
                [sys.executable, '-I', '-B', '-c', _WORKER, mode, str(count)], cwd=folder,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            stack.callback(child.stdin.close)
            workers[child.pid] = int(child.stdout.readline()), mode
            children[mode] = child
        observer = _Observe(aliases, workers, window_seconds, modify_threshold)
        ready, done = threading.Event(), threading.Event()
        with ThreadPoolExecutor(max_workers=1) as reader:
            future = reader.submit(_watch, root, observer, ready, done)
            try:
                if not ready.wait(3):
                    if future.done():
                        future.result()
                    raise TimeoutError('directory watcher startup')
                with etw_capture.capture(observer, flush_ms=flush_ms, writes=True) as stats:
                    for child in children.values():
                        print('go', file=child.stdin, flush=True)
                    times = {mode: json.loads(child.stdout.readline()) for mode, child in children.items()}
                    time.sleep(1.2)
            finally:
                done.set()
            future.result()
        report = dict(capture=stats, count=count, window_seconds=window_seconds,
                      modify_threshold=modify_threshold,
                      overlap=max(t[0] for t in times.values()) < min(t[1] for t in times.values()))
        for mode, child in children.items():
            if child.poll() is not None:
                observer.errors['worker_exited'] += 1
            keys = {k for k in expected if k[0] == mode}
            changed = set()
            for key in keys:
                path = root / mode / f'{key[1]}.tmp'
                if path.is_symlink() or path.stat().st_nlink != 1:
                    raise RuntimeError('sample replaced')
                data = path.read_bytes()
                if data != expected[key].to_bytes(4, 'little'):
                    observer.errors['content_mismatch'] += 1
                if data != bytes(4):
                    changed.add(key)
            hits = keys & observer.live
            if hits != changed:
                observer.errors['missing_or_false_match'] += len(hits ^ changed)
            trigger = observer.trigger.get(mode)
            start, finish = times[mode]
            report[mode] = dict(changed=len(changed), writes=observer.counts[mode,'writes'],
                                creates=observer.counts[mode,'creates'], notices=len(keys & observer.changes.keys()),
                                live=len(hits), false_positive=len(hits-changed), missed=len(changed-hits),
                                peak_distinct=observer.peak[mode], threshold_met=trigger is not None,
                                threshold_ms=round((trigger-start)/1e6, 3) if trigger else None,
                                before_finish=bool(trigger and trigger <= finish))
        report['errors'] = dict(observer.errors)
        report['degraded'] = bool(observer.errors) or any(stats.get(k, -1) != 0 for k in (
            'events_lost', 'buffers_lost', 'errors'))
        print(json.dumps(report), flush=True)
