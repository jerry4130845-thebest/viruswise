"""Service-owned metadata-only file observation and private policy."""
from collections import deque
from contextlib import ExitStack, contextmanager
from functools import partial
import json
import ntpath
import re
from threading import Lock
from time import monotonic, time

from core import service_baseline as storage

_KEY = 'VirusWiseFileMonitor'
_VALUE = 'FilePolicyV1'
MAX_ROOTS = 8
MAX_EVENTS = 32

_LOCAL_PATH = re.compile(r'[A-Za-z]:\\[^\x00-\x1f\ud800-\udfff<>:"|?*/]+')
_DOS_DEVICE = re.compile(r'CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]', re.I)
_POLICY_FIELDS = {'roots', 'watch_delete', 'watch_modify', 'threshold'}


@contextmanager
def _key(*, write=False, validate=None):
    api, con, security, pytypes = storage._windows()
    if write:
        with storage._storage_errors(pytypes):
            storage._require_admin(api, con, security, allow_system=False)
        if validate is not None:
            validate()  # No filesystem work before authorization, no key creation before validation.
    with storage._storage_errors(pytypes):
        with storage._open_key(api, con, security, pytypes, write=write, create=write,
                               leaf_name=_KEY, private=True) as key:
            yield api, con, key


def _below(path, parent):
    return path.startswith(parent.rstrip('\\') + '\\')


def _clean_paths(paths):
    clean = set()
    for path in paths:
        if (not isinstance(path, str) or len(path) > 500 or not _LOCAL_PATH.fullmatch(path)
                or any(not part or part.endswith((' ', '.'))
                       or _DOS_DEVICE.fullmatch(part.split('.', 1)[0].rstrip(' '))
                       for part in path[3:].split('\\'))):
            raise ValueError('Only unambiguous local drive paths are supported')
        clean.add(ntpath.normcase(path))
    return sorted(clean)


def _policy(roots, watch_delete, watch_modify, threshold=5, *, files=(), modify_threshold=10, window_seconds=1):
    if (not isinstance(roots, (list, tuple)) or not isinstance(files, (list, tuple))
            or len(roots) + len(files) > MAX_ROOTS
            or type(watch_delete) is not bool or type(watch_modify) is not bool
            or type(threshold) is not int or not 1 <= threshold <= 512
            or type(modify_threshold) is not int or not 1 <= modify_threshold <= 512
            or type(window_seconds) is not int or not 1 <= window_seconds <= 60):
        raise ValueError('Invalid file monitoring settings')
    roots, files = _clean_paths(roots), _clean_paths(files)
    if any(any(_below(root, parent) for parent in roots) for root in roots):
        raise ValueError('Remove overlapping directories')
    if set(roots).intersection(files) or any(_below(path, file) for file in files for path in roots + files):
        raise ValueError('A protected file cannot be used as a directory')
    return dict(roots=roots, files=files, watch_delete=watch_delete, watch_modify=watch_modify,
                threshold=threshold, modify_threshold=modify_threshold, window_seconds=window_seconds)


def read_file_policy():
    try:
        with _key() as (api, con, key):
            blob, kind = api.RegQueryValueEx(key, _VALUE)
            if kind != con.REG_BINARY or not isinstance(blob, bytes) or len(blob) > 24576:
                raise ValueError('Invalid file monitoring policy')
    except storage.BootBaselineError as exc:
        if exc.code != 'baseline_missing':
            raise
        return _policy([], True, True, 5)
    data = json.loads(blob)
    if (not isinstance(data, dict) or not _POLICY_FIELDS <= data.keys()
            or data.keys() - _POLICY_FIELDS - {'files', 'modify_threshold', 'window_seconds'}):
        raise ValueError('Invalid file monitoring policy schema')
    return _policy(**data)


def _pin_policy(policy, stack, *, allow_missing_files=False):
    from core.clamav import _Windows, _chain

    roots, files = policy['roots'], policy['files']
    if not roots and not files:
        return
    win = _Windows()
    directories = set(roots) | {ntpath.dirname(path) for path in files}
    volumes, pinned = {}, set()
    for directory in sorted(directories):
        drive = directory[:3]
        if drive not in volumes:
            volume = win.volume(drive)
            if any(ntpath.normcase(other) == ntpath.normcase(volume) for other in volumes.values()):
                raise ValueError('Multiple drive letters refer to the same volume')
            volumes[drive] = volume
        for entry in _chain(directory):
            if entry not in pinned:
                handle, _, _ = win.lock(entry, volumes[drive], stack, directory=True)
                # Windows can enable case sensitivity per directory. Such a tree
                # cannot safely use the policy's case-insensitive path matching.
                flags = win.w.DWORD()
                if win.kernel.GetFileInformationByHandleEx(handle, 23, win.c.byref(flags), win.c.sizeof(flags)):
                    if flags.value:
                        raise ValueError('Case-sensitive directories are not supported')
                elif win.c.get_last_error() not in (1, 50, 87):  # Unsupported information class/filesystem.
                    win.require(False)
                pinned.add(entry)
    # A leaf is checked with a metadata-only, open-reparse-point handle and
    # immediately released. Only directories remain pinned while observing.
    for path in files:
        with ExitStack() as check:
            try:
                _, info, _ = win.lock(path, volumes[path[:3]], check, directory=False, data=False)
            except FileNotFoundError:
                if not allow_missing_files:
                    raise
            else:
                if info.links != 1:
                    raise ValueError('Protected files cannot have multiple hard links')


def save_file_policy(roots, watch_delete, watch_modify, threshold=5, *, files=(),
                     modify_threshold=10, window_seconds=1):
    policy = _policy(roots, watch_delete, watch_modify, threshold, files=files,
                     modify_threshold=modify_threshold, window_seconds=window_seconds)
    with ExitStack() as stack:
        with _key(write=True, validate=lambda: _pin_policy(policy, stack)) as (api, con, key):
            blob = json.dumps(policy, ensure_ascii=False).encode('utf-8')
            api.RegSetValueEx(key, _VALUE, 0, con.REG_BINARY, blob)
    return policy


def _watch_directories(roots, files):
    # The native watchers are recursive, so the outermost candidate covers all
    # nested candidates. This does not grant permission to report the full tree.
    candidates = set(roots) | {ntpath.dirname(path) for path in files}
    return sorted(path for path in candidates if not any(_below(path, other) for other in candidates))


class FileObservation:
    """Fixed roots and files, bounded path-free history; no file contents or process actions."""

    def __init__(self, *, etw_log=None, trial_factory=None):
        self._trial_factory = trial_factory
        self._trial = self._channel = None
        self._etw_log = etw_log
        self._etw = None
        self._etw_failed = False
        self._lock = Lock()
        self._watches = []
        self._pins = ExitStack()
        self._rows = deque(maxlen=MAX_EVENTS)
        self._dropped = 0
        self._state = 'idle'
        self._policy = None
        self._batches = {'deleted': {}, 'modified': {}}

    def start(self):
        try:
            self._policy = p = read_file_policy()
            roots, files = p['roots'], p['files']
            if not (roots or files) or not (p['watch_modify'] or p['watch_delete']):
                self._state = 'disabled'
                return
            from core.active_defense import _DirectoryWatch
            from core.clamav import _windows_path

            _pin_policy(p, self._pins, allow_missing_files=True)
            self._state = 'observing'
            protected_files = frozenset(files)
            for root in _watch_directories(roots, files):
                callback = partial(self._observe, root, tuple(roots), protected_files)
                watcher = _DirectoryWatch(_windows_path(root), self, p['watch_delete'], p['watch_modify'],
                                          on_observation=callback)
                self._watches.append(watcher)
                watcher.start()
            if p['watch_delete'] and self._etw_log is not None:
                self._start_etw(p)
        except Exception:
            self.close()
            self._state = 'failed'

    def _log(self, message):
        try:
            self._etw_log('VirusWise: ' + message)
        except Exception:
            pass  # Event log failure must not interrupt the directory watchers.

    def _start_etw(self, policy):
        try:
            from core.etw_observer import DeleteObserver

            if self._trial_factory:
                try:
                    self._trial = self._trial_factory(policy, self._trial_healthy)
                except Exception:
                    self._log('[ETW 观察] 暂停试验初始化失败')
            self._etw = DeleteObserver(tuple(policy['roots']), policy['window_seconds'],
                                       policy['threshold'], self._log, files=tuple(policy['files']),
                                       evidence=self._trial.evidence if self._trial else None,
                                       trial_scope=self._trial.current_scope if self._trial else None)
            self._etw.start()
            if self._trial:
                try:
                    from core.delete_trial_channel import TrialChannel
                    self._channel = TrialChannel(self._trial)
                except Exception:
                    self._trial.disable('授权通道不可用')
        except Exception as exc:
            self._etw_failed = True
            self._stop_etw()
            self._log(f'[ETW 观察] 无法启动：{type(exc).__name__}，保留目录观察')

    def _trial_healthy(self):
        observer = self._etw
        return (self._state == 'observing' and not self._etw_failed and observer is not None
                and observer.state() == 'running' and self.policy_current())

    def _stop_etw(self):
        if self._trial:
            self._trial.close()
            self._trial = None
        if self._channel:
            self._channel.close()
            self._channel = None
        observer, self._etw = self._etw, None
        if observer is not None:
            try:
                observer.stop()
            except Exception:
                self._log('[ETW 观察] 停止异常')

    def policy_current(self):
        try:
            return self._policy is not None and self._policy == read_file_policy()
        except Exception:
            return False

    def _observe(self, watch_root, roots, files, kind, path):
        if kind == 'monitor_error':
            self._record(kind)
            self._forward_delete(None)
            return
        # Native callbacks are absolute names; never open or resolve them.
        if not isinstance(path, str):
            return
        path = path.removeprefix('\\\\?\\')
        if (not _LOCAL_PATH.fullmatch(path)
                or any(part in ('', '.', '..') for part in path[3:].split('\\'))):
            return
        path = ntpath.normcase(path)
        if _below(path, watch_root) and (path in files or any(_below(path, root) for root in roots)):
            if kind == 'deleted':
                self._forward_delete(path)
            self._record(kind, path)

    def _forward_delete(self, path):
        observer = self._etw
        if observer is None or self._etw_failed:
            return
        try:
            if path is None:
                observer.lost()
            else:
                observer.removed(path)
        except Exception:
            self._etw_failed = True  # No retries on the native watcher thread.

    def _record(self, kind, path=None):
        with self._lock:
            if self._state not in ('observing', 'interrupted') or kind not in ('modified', 'deleted', 'monitor_error'):
                return
            now, elapsed = int(time()), monotonic()
            count = 1
            if kind == 'monitor_error':
                self._state = 'interrupted'
                for batch in self._batches.values():
                    batch.clear()
            else:
                policy = self._policy
                deleting = kind == 'deleted'
                if not path or not policy or not policy['watch_delete' if deleting else 'watch_modify']:
                    return
                # A directory notification has no process identity. Count distinct
                # paths for anonymous history only, never for process enforcement.
                batch = self._batches[kind]
                while batch and elapsed - next(iter(batch.values())) >= policy['window_seconds']:
                    del batch[next(iter(batch))]
                batch.pop(path, None)
                batch[path] = elapsed
                if len(batch) < policy['threshold' if deleting else 'modify_threshold']:
                    return
                count = len(batch)
                batch.clear()
            if self._rows and self._rows[-1]['kind'] == kind and self._rows[-1]['time'] == now:
                self._rows[-1]['count'] = min(2**31-1, self._rows[-1]['count'] + count)
                return
            if len(self._rows) == MAX_EVENTS:
                self._dropped = min(2**31-1, self._dropped + 1)
            self._rows.append(dict(kind=kind, time=now, count=count))

    def snapshot(self):
        with self._lock:
            return dict(file_state=self._state, events=[dict(row) for row in reversed(self._rows)], dropped=self._dropped)

    def history(self):
        # Preserve the authenticated history schema. Only expose a finite state,
        # never process identities or arbitrary log text over the pause endpoint.
        data = self.snapshot()
        observer = self._etw
        state = 'stopped'
        if self._etw_failed or (observer and data['file_state'] == 'interrupted'):
            state = 'degraded'
        elif observer is not None:
            state = observer.state()
        data['file_state'] += '_etw_' + state
        return data

    def close(self):
        with self._lock:
            self._state = 'closed'
            self._rows.clear()
            for batch in self._batches.values():
                batch.clear()
        if self._trial:
            self._trial.disable('目录监控关闭')
        for watcher in self._watches:
            watcher.stop_event.set()
        try:
            for watcher in self._watches:
                watcher.stop()
        finally:
            self._stop_etw()
            self._pins.close()
