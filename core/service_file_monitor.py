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


def validate_critical_files(paths):
    """Pure preflight; trusted Windows paths and file handles are checked at pin time."""
    if not isinstance(paths, (list, tuple)) or len(paths) > MAX_ROOTS:
        raise ValueError('核心文件列表无效')
    clean = _clean_paths(paths)
    if len(clean) != len(paths):
        raise ValueError('核心文件不能重复')
    reserved = {'windows', 'windows.old', 'program files', 'program files (x86)', 'programdata',
                'system volume information', '$recycle.bin', 'recovery', 'boot', 'efi', 'system32',
                'documents and settings', '$windows.~bt', '$windows.~ws'}
    for path in clean:
        parts = path[3:].split('\\')
        if (len(parts) < 2 or parts[0] in reserved or 'appdata' in parts[:-1]
                or parts[-1] in {'ntuser.dat', 'usrclass.dat', 'bootmgr', 'boot.ini', 'bcd',
                                 'pagefile.sys', 'hiberfil.sys', 'swapfile.sys'}):
            raise ValueError('核心文件不能位于盘根、系统或应用程序目录，也不能是系统保留文件')
    return clean


def _policy(roots, watch_delete, watch_modify, threshold=5, *, files=(), critical_files=(),
            modify_threshold=10, window_seconds=1,
            enforce_delete=False, enforce_modify=False, enforce_sid=None):
    if type(enforce_delete) is not bool or type(enforce_modify) is not bool:
        raise ValueError('Invalid enforcement switches')
    if enforce_delete or enforce_modify:
        storage._account_sid(enforce_sid)
        if ((enforce_delete and not watch_delete) or (enforce_modify and not watch_modify)
                or not (roots or files or critical_files)):
            raise ValueError('缺少保护范围或相应监控未开启')
    elif enforce_sid is not None:
        raise ValueError('Unexpected enforcement owner')
    if (not isinstance(roots, (list, tuple)) or not isinstance(files, (list, tuple))
            or not isinstance(critical_files, (list, tuple))
            or len(roots) + len(files) + len(critical_files) > MAX_ROOTS
            or type(watch_delete) is not bool or type(watch_modify) is not bool
            or type(threshold) is not int or not 1 <= threshold <= 512
            or type(modify_threshold) is not int or not 1 <= modify_threshold <= 512
            or type(window_seconds) is not int or not 1 <= window_seconds <= 60):
        raise ValueError('Invalid file monitoring settings')
    roots, files = _clean_paths(roots), _clean_paths(files)
    critical_files = validate_critical_files(critical_files)
    if set(files).intersection(critical_files):
        raise ValueError('同一文件不能同时列入普通和核心文件')
    leaves = files + critical_files
    if any(any(_below(root, parent) for parent in roots) for root in roots):
        raise ValueError('Remove overlapping directories')
    if set(roots).intersection(leaves) or any(_below(path, file) for file in leaves for path in roots + leaves):
        raise ValueError('A protected file cannot be used as a directory')
    return dict(roots=roots, files=files, critical_files=critical_files,
                watch_delete=watch_delete, watch_modify=watch_modify,
                threshold=threshold, modify_threshold=modify_threshold, window_seconds=window_seconds,
                enforce_delete=enforce_delete, enforce_modify=enforce_modify, enforce_sid=enforce_sid)


def account_sid():
    import win32api
    import win32security as sec
    token = sec.OpenProcessToken(win32api.GetCurrentProcess(), sec.TOKEN_QUERY)
    try:
        sid = sec.GetTokenInformation(token, sec.TokenUser)[0]
        return storage._account_sid(sec.ConvertSidToStringSid(sid))
    finally:
        token.Close()


def file_policy_exists():
    try:
        with _key() as (api, _, key):
            api.RegQueryValueEx(key, _VALUE)
            return True
    except storage.BootBaselineError as exc:
        if exc.code == 'baseline_missing':
            return False
        raise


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
            or data.keys() - _POLICY_FIELDS - {'files', 'critical_files', 'modify_threshold', 'window_seconds',
                                            'enforce_delete', 'enforce_modify', 'enforce_sid'}):
        raise ValueError('Invalid file monitoring policy schema')
    return _policy(**data)


def _pin_policy(policy, stack, *, allow_missing_files=False):
    from core.clamav import _Windows, _chain

    critical = policy.get('critical_files', [])
    roots, files = policy['roots'], policy['files'] + critical
    if not roots and not files:
        return
    win = _Windows()
    if critical:
        # System folders can be relocated. Do not trust environment variables.
        reserved = (win.windows_dir(), win.program_files(),
                    win.known_folder('7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e'),  # ProgramFilesX86
                    win.known_folder('62ab5d82-fdc1-4dc3-a9dd-070d1d495d97'))  # ProgramData
        for directory in map(ntpath.normcase, reserved):
            if any(path == directory or _below(path, directory) for path in critical):
                raise ValueError('核心文件不能位于系统或程序目录')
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
                if path in critical and info.attributes & 0x4:  # FILE_ATTRIBUTE_SYSTEM
                    raise ValueError('核心文件不能是系统属性文件')


def save_file_policy(roots, watch_delete, watch_modify, threshold=5, *, files=(), critical_files=(),
                     modify_threshold=10, window_seconds=1, enforce_delete=False, enforce_modify=False):
    sid = account_sid() if enforce_delete or enforce_modify else None
    if sid and read_file_policy()['enforce_sid'] not in (None, sid):
        raise ValueError('请先关闭原账号的处置授权并保存')
    policy = _policy(roots, watch_delete, watch_modify, threshold, files=files, critical_files=critical_files,
                     modify_threshold=modify_threshold, window_seconds=window_seconds,
                     enforce_delete=enforce_delete, enforce_modify=enforce_modify, enforce_sid=sid)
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

    def __init__(self, *, etw_log=None, guard_factory=None):
        self._guard_factory = guard_factory
        self._guard = None
        self._etw_log = etw_log
        self._sources = {}
        self._failed = set()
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
            roots, files = p['roots'], p['files'] + p.get('critical_files', [])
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
            if self._guard_factory:
                self._guard = self._guard_factory(p, self.source_ready)
            for kind in ('delete', 'modify'):
                if p['watch_' + kind] and self._etw_log is not None:
                    self._start_etw(p, kind)
        except Exception:
            self.close()
            self._state = 'failed'

    def _log(self, message):
        try:
            self._etw_log('VirusWise: ' + message)
        except Exception:
            pass  # Event log failure must not interrupt the directory watchers.

    def _start_etw(self, policy, kind):
        try:
            if kind == 'delete':
                from core.etw_observer import DeleteObserver as Observer
            else:
                from core.etw_modify_observer import ModifyObserver as Observer
            threshold = policy['threshold' if kind == 'delete' else 'modify_threshold']
            callback = partial(self._guard.evidence, kind) if self._guard else None
            source = Observer(tuple(policy['roots']), policy['window_seconds'], threshold,
                              self._log, files=tuple(policy['files']),
                              critical_files=tuple(policy.get('critical_files', ())), evidence=callback)
            if self._guard and hasattr(self._guard, 'activity'):
                source.activity = partial(self._guard.activity, kind)
            self._sources[kind] = source
            source.start()
        except Exception as exc:
            self._failed.add(kind)
            self._log(f'[ETW 观察] {kind} 无法启动：{type(exc).__name__}，保留目录观察')

    def source_ready(self, kind):
        source = self._sources.get(kind)
        return (self._state == 'observing' and kind not in self._failed and source is not None
                and source.state() == 'running')  # FileGuard checks policy separately

    def _stop_etw(self):
        for source in self._sources.values():
            try:
                source.stop()
            except Exception:
                self._log('[ETW 观察] 停止异常')
        self._sources.clear()

    def policy_current(self):
        try:
            return self._policy is not None and self._policy == read_file_policy()
        except Exception:
            return False

    def _observe(self, watch_root, roots, files, kind, path):
        if kind == 'monitor_error':
            self._record(kind)
            self._forward(kind, None)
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
            self._forward(kind, path)
            self._record(kind, path)

    def _forward(self, kind, path):
        for channel in ('delete', 'modify'):
            source = self._sources.get(channel)
            if not source or channel in self._failed:
                continue
            try:
                if kind == 'monitor_error':
                    source.lost()
                elif channel == 'modify':
                    if kind == 'modified':
                        source.modified(path)
                    else:
                        source.invalidated(path)
                elif kind == 'deleted':
                    source.removed(path)
            except Exception:
                self._failed.add(channel)
                if self._guard:
                    self._guard.evidence(channel, 'loss', None, None, None, None)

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
        sources = {k: source.state() for k, source in tuple(self._sources.items())}
        states = set(sources.values())
        failed = self._failed.union(k for k, state in sources.items() if state == 'degraded')
        if failed or self._state == 'interrupted':
            state = 'degraded'
        elif self._guard and getattr(self._guard, 'audit_disabled', None):
            state = 'blocked'
        elif self._guard and getattr(self._guard, 'audit_gap', False):
            state = 'audit'
        elif self._guard and getattr(self._guard, 'impaired', False):
            state = 'degraded'
        else:
            state = 'running' if 'running' in states else 'stopped'
        channels = ('delete', 'modify')
        flags = ''.join(k[0] for k in channels if self._guard and self._guard.eligible(k))
        if self._state == 'observing' and self._policy:
            requested = {k[0] for k in channels if self._policy.get('enforce_' + k)}
            if failed and state == 'degraded':
                # Keep the existing 32-character history field; identify affected sources.
                broken = ''.join(k[0] for k in channels if k in failed)
                flags = (flags + '_' if flags else '') + 'x' + broken
            elif not requested:
                flags = 'off'
            elif requested.difference(flags):
                flags += '_pending' if flags else 'pending'
        data['file_state'] += '_etw_' + state + ('_' + flags if flags else '')
        return data

    def close(self):
        with self._lock:
            self._state = 'closed'
            self._rows.clear()
            for batch in self._batches.values():
                batch.clear()
        if self._guard:
            self._guard.close()
        for watcher in self._watches:
            watcher.stop_event.set()
        try:
            for watcher in self._watches:
                watcher.stop()
        finally:
            self._stop_etw()
            self._pins.close()
