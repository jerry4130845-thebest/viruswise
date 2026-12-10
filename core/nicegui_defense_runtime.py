"""Desktop-only observation. No service arbitration or enforcement authority."""
from collections import OrderedDict, deque
from dataclasses import dataclass
import logging
import ntpath
import os
import stat
from threading import Lock
from time import monotonic
from unicodedata import category
from uuid import uuid4


_LIMIT = 32
_TTL = 30
_DELETE_WINDOW = 5
_MAX_ROOTS = 8


def _ordinary_tree(drive, tail):
    """Validate configured roots without following existing junctions or links."""
    parent = drive + '\\'
    try:
        for part in tail.strip('\\').split('\\'):
            parent = ntpath.join(parent, part)
            info = os.lstat(parent)
            if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                return False
    except OSError:
        return False
    return True


@dataclass(frozen=True)
class DefenseEvent:
    event_id: str
    kind: str
    name: str
    count: int
    expires_at: float


class DefenseRuntime:
    """One lifecycle per Desktop; only that process's Win32 watcher feeds it.

    Acknowledgement removes exactly one observation. There are deliberately no
    process action APIs: directory notifications lack a process identity, and
    SCM status cannot prove exclusive ownership against legacy instances.
    """

    def __init__(self):
        self._lock = Lock()
        self._lifecycle = Lock()
        self._watches = []
        self._generation = None
        self._events = OrderedDict()
        self._deletions = deque()
        self._state = 'idle'
        self._closed = False
        self._threshold = 5

    def start(self):
        """Opt in using saved directory settings, never a client-supplied path."""
        with self._lifecycle:
            with self._lock:
                if self._closed or self._generation is not None:
                    return
            if not self._join_watches():
                return
            generation = object()
            with self._lock:
                if self._closed:
                    return
                self._generation = generation
                self._state = 'starting'
            try:
                self._start_watches(generation)
            except Exception:
                logging.getLogger(__name__).exception('Directory observation startup failed')
                with self._lock:
                    if self._generation is generation:
                        self._revoke('failed')
            finally:
                with self._lock:
                    count_as_running = self._generation is generation and self._state == 'observing'
                if not count_as_running:
                    self._join_watches()

    def _start_watches(self, generation):
        import win32file

        from core.active_defense import _DirectoryWatch
        from utils.config import load_config

        config = load_config(strict=True)
        delete, modify = config['delete_protection'], config['modify_protection']
        threshold = config['batch_delete_threshold']
        if not (delete or modify) or not 1 <= threshold <= 512:
            self._reject_settings(generation)
            return
        roots = set()
        for path in config['monitor_dirs']:
            root = ntpath.normcase(ntpath.normpath(path))
            drive, tail = ntpath.splitdrive(root)
            if (len(drive) != 2 or drive[1] != ':' or not tail.startswith('\\') or
                    tail == '\\' or win32file.GetDriveType(drive + '\\') != win32file.DRIVE_FIXED or
                    not _ordinary_tree(drive, tail)):
                self._reject_settings(generation)
                return
            roots.add(root)
            if len(roots) > _MAX_ROOTS:
                self._reject_settings(generation)
                return
        if not roots:
            self._reject_settings(generation)
            return
        roots = sorted(root for root in roots if not any(
            root.startswith(parent + '\\') for parent in roots if parent != root
        ))
        for root in roots:
            watch = _DirectoryWatch(root, self, delete, modify,
                                    on_observation=lambda kind, path: self._observe(generation, kind, path))
            with self._lock:
                if self._generation is not generation:
                    return
                self._watches.append(watch)
            watch.start()
        with self._lock:
            if self._generation is generation:
                self._threshold = threshold
                self._state = 'observing'

    def _reject_settings(self, generation):
        with self._lock:
            if generation is self._generation:
                self._revoke('settings_required')

    def _revoke(self, state):
        """Caller holds _lock; worker callbacks never acquire _lifecycle."""
        self._generation = None
        self._state = state
        self._events.clear()
        self._deletions.clear()
        for watch in self._watches:
            watch.stop_event.set()

    def _join_watches(self):
        with self._lock:
            watches = tuple(self._watches)
        remaining = []
        for watch in watches:
            try:
                watch.stop()
            except Exception:
                remaining.append(watch)
                logging.getLogger(__name__).exception('Directory observer shutdown incomplete')
        with self._lock:
            self._watches[:] = remaining
            if remaining and not self._closed:
                self._state = 'failed'
        return not remaining

    def stop(self):
        with self._lifecycle:
            with self._lock:
                self._revoke('closed' if self._closed else 'idle')
            self._join_watches()

    def invalidate(self):
        """Immediately revoke on disconnect/exit, before offloading close()."""
        with self._lock:
            self._closed = True
            self._revoke('closed')

    def close(self):
        self.invalidate()
        self.stop()

    def _expire(self, now):
        while self._events and next(iter(self._events.values())).expires_at <= now:
            self._events.popitem(last=False)

    def _observe(self, generation, kind, path):
        with self._lock:
            if generation is not self._generation:
                return
            if kind == 'monitor_error':
                self._revoke('interrupted')
                return
            if self._state != 'observing' or kind not in ('deleted', 'modified'):
                return
            now = monotonic()
            count = 1
            if kind == 'deleted':
                while self._deletions and now - self._deletions[0] > _DELETE_WINDOW:
                    self._deletions.popleft()
                self._deletions.append(now)
                if len(self._deletions) < self._threshold:
                    return
                count = len(self._deletions)
                self._deletions.clear()
            name = ''.join(ch for ch in ntpath.basename(path)
                           if category(ch) not in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'})
            event = DefenseEvent(uuid4().hex, kind, name[:180] or '—', count, now + _TTL)
            self._expire(now)
            if len(self._events) >= _LIMIT:
                self._events.popitem(last=False)
            self._events[event.event_id] = event

    def status(self):
        with self._lock:
            return self._state

    def next_event(self):
        with self._lock:
            self._expire(monotonic())
            return next(iter(self._events.values()), None)

    def acknowledge(self, event_id: str) -> bool:
        if not isinstance(event_id, str) or len(event_id) != 32:
            return False
        with self._lock:
            self._expire(monotonic())
            return self._events.pop(event_id, None) is not None
