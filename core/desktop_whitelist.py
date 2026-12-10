"""Desktop-only file inventory. Nothing here grants trust or changes service policy."""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
from threading import Lock
from time import monotonic

from core import folder_prescan as paths
from core.whitelist_recording import MIN_RECORDING_SECONDS, _enumerate_processes
from utils.config import load_config, save_config

CONFIG_KEY = 'desktop_whitelist'
MAX_ENTRIES = 512
_MAX_JSON = 4 * 1024 * 1024
_MAX_FILE = 1024 ** 3
_MAX_PATH = 1024
_UNSAFE = re.compile(r'[\x00-\x1f\x7f-\x9f\ud800-\udfff\u202a-\u202e\u2066-\u2069]')
_SHA256 = re.compile(r'[0-9a-f]{64}')
# The desktop is single-instance. Serialize its read/modify/write sequences;
# save_config itself merges this key into the latest unrelated settings.
_mutation_lock = Lock()


class WhitelistError(ValueError):
    """An operation did not modify the desktop whitelist."""


@dataclass(frozen=True)
class Entry:
    size: int
    hash: str
    name: str
    path: str

    @property
    def key(self):
        return os.path.normcase(self.path), self.hash


def _local_path(text):
    if not isinstance(text, str) or len(text) > _MAX_PATH or _UNSAFE.search(text):
        raise WhitelistError('Unsafe file path')
    if os.name == 'nt':
        text = text.replace('\\', '/')
        if not re.match(r'^[a-zA-Z]:/', text):
            raise WhitelistError('Expected an absolute local drive path')
        tail = text[3:]
    elif text.startswith('/') and '\\' not in text:
        tail = text[1:]
    else:
        raise WhitelistError('Expected an absolute local path')
    parts = tuple(tail.split('/'))
    if not paths._safe_components(parts):
        raise WhitelistError('Unsafe file path components')
    return Path(text)


def _validate(raw):
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise WhitelistError('Invalid desktop whitelist size')
    result = {}
    for fields in raw:
        if not isinstance(fields, dict) or set(fields) != {'size', 'hash', 'name', 'path'}:
            raise WhitelistError('Invalid desktop whitelist fields')
        entry = Entry(**fields)
        path = _local_path(entry.path)
        if (type(entry.size) is not int or not 0 <= entry.size <= _MAX_FILE
                or not isinstance(entry.hash, str) or not _SHA256.fullmatch(entry.hash)
                or entry.name != path.name or entry.path != str(path) or entry.key in result):
            raise WhitelistError('Invalid desktop whitelist entry')
        result[entry.key] = entry
    return tuple(result.values())


def load_entries():
    config = load_config(strict=True)
    payload = config.get(CONFIG_KEY, '[]')
    if not isinstance(payload, str) or len(payload) > _MAX_JSON:
        raise WhitelistError('Invalid desktop whitelist payload')
    return _validate(json.loads(payload))


def _save(entries, cancel):
    raw = [asdict(entry) for entry in entries]
    _validate(raw)
    payload = json.dumps(raw, ensure_ascii=True, separators=(',', ':'))
    if len(payload) > _MAX_JSON:
        raise WhitelistError('Desktop whitelist is full')
    _check_cancel(cancel)
    if save_config({CONFIG_KEY: payload}, strict=True) is not True:
        raise WhitelistError('Desktop whitelist save failed')


def _check_cancel(cancel):
    if cancel.is_set():
        raise InterruptedError('Cancelled')


def _check(cancel, deadline):
    _check_cancel(cancel)
    if monotonic() >= deadline:
        raise TimeoutError('Desktop whitelist operation timed out')


@contextmanager
def _open_regular(path):
    """Open without following reparse points, symlinks or non-regular files."""
    with ExitStack() as stack:
        ancestors = list(reversed(path.parents))
        if os.name == 'nt':
            if not paths._local_drive(path.anchor):
                raise WhitelistError('This is not a local drive')
            for parent in ancestors[1:]:
                stack.enter_context(paths._guard(parent, stable=False))
                paths._checked_stat(parent, directory=True)
            stack.enter_context(paths._guard(path, stable=True))
            expected = paths._checked_stat(path, directory=False)
            stream = stack.enter_context(path.open('rb'))
        else:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            parent_fd = os.open(path.anchor, flags | os.O_DIRECTORY)
            stack.callback(os.close, parent_fd)
            for parent in ancestors[1:]:
                parent_fd = os.open(parent.name, flags | os.O_DIRECTORY, dir_fd=parent_fd)
                stack.callback(os.close, parent_fd)
            expected = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            fd = os.open(path.name, flags, dir_fd=parent_fd)
            stack.callback(os.close, fd)
            stream = stack.enter_context(os.fdopen(fd, 'rb', closefd=False))
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or paths._stamp(expected) != paths._stamp(before)):
            raise WhitelistError('File is unsafe or changed while opening')
        yield stream, before.st_size
        if (paths._stamp(before) != paths._stamp(os.fstat(stream.fileno()))
                or paths._stamp(before) != paths._stamp(paths._checked_stat(path, directory=False))):
            raise WhitelistError('File changed while reading')


def fingerprint(text, cancel, *, deadline=None):
    """Fingerprint only a stable, bounded regular file; do not trust client data."""
    deadline = monotonic() + 45 if deadline is None else deadline
    _check(cancel, deadline)
    path = _local_path(text)
    digest = sha256()
    count = 0
    with _open_regular(path) as (stream, size):
        if not 0 <= size <= _MAX_FILE:
            raise WhitelistError('File exceeds size limit')
        while True:
            _check(cancel, deadline)
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            if count > size:
                raise WhitelistError('File grew while reading')
            digest.update(chunk)
        if count != size:
            raise WhitelistError('File shrank while reading')
    _check(cancel, deadline)
    return Entry(size, digest.hexdigest(), path.name, str(path))


def record_candidates(cancel):
    """Reuse process enumeration, not the service-capable legacy recorder/commit."""
    stop = monotonic() + MIN_RECORDING_SECONDS
    found, skipped = {}, set()
    while monotonic() < stop:
        _check_cancel(cancel)
        for proc in _enumerate_processes():
            _check_cancel(cancel)
            if monotonic() >= stop or len(found) + len(skipped) >= MAX_ENTRIES:
                break
            executable = proc.info.get('exe')
            key = os.path.normcase(executable) if isinstance(executable, str) else ('pid', proc.pid)
            if key in found or key in skipped:
                continue
            try:
                found[key] = fingerprint(executable, cancel, deadline=stop)
            except (InterruptedError, TimeoutError):
                if cancel.is_set():
                    raise
                skipped.add(key)
                break
            except (OSError, ValueError, paths._UnsafePath):
                skipped.add(key)
        cancel.wait(min(1, max(0, stop - monotonic())))
    _check_cancel(cancel)
    return tuple(found.values()), len(skipped), len(found) + len(skipped) >= MAX_ENTRIES


def legacy_candidates(cancel):
    """Opt-in copy of independently corroborated legacy paths and SHA-256 only."""
    from utils.whitelist import whitelist_path

    _check_cancel(cancel)
    try:
        with _open_regular(_local_path(whitelist_path())) as (stream, size):
            if size > _MAX_JSON:
                raise WhitelistError('Legacy whitelist exceeds size limit')
            raw = stream.read(_MAX_JSON + 1)
            if len(raw) != size:
                raise WhitelistError('Legacy whitelist changed')
    except FileNotFoundError:
        return (), 0, False
    old = json.loads(raw)
    if not isinstance(old, list):
        raise WhitelistError('Invalid legacy whitelist')
    deadline = monotonic() + 45
    verified = {}
    skipped = 0
    for item in old[:MAX_ENTRIES]:
        _check_cancel(cancel)
        expected = item.get('hash') if isinstance(item, dict) else None
        if isinstance(expected, str) and _SHA256.fullmatch(expected.lower()):
            try:
                entry = fingerprint(item.get('path'), cancel, deadline=deadline)
                if entry.hash == expected.lower() and entry.name.casefold() == str(item.get('name')).casefold():
                    verified[entry.key] = entry
                    continue
            except InterruptedError:
                raise
            except (OSError, ValueError, paths._UnsafePath):
                pass
        skipped += 1
    return tuple(verified.values()), skipped, len(old) > MAX_ENTRIES


def add_entries(approved, cancel):
    """Recheck reviewed evidence before saving; report changed/unreadable items."""
    deadline = monotonic() + 60
    with _mutation_lock:
        current = {entry.key: entry for entry in load_entries()}
        count = skipped = 0
        for entry in approved:
            _check_cancel(cancel)
            if entry.key in current:
                continue
            if len(current) >= MAX_ENTRIES:
                raise WhitelistError('Desktop whitelist is full')
            try:
                if fingerprint(entry.path, cancel, deadline=deadline) != entry:
                    skipped += 1
                    continue
            except InterruptedError:
                raise
            except (OSError, ValueError, paths._UnsafePath):
                skipped += 1
                continue
            current[entry.key] = entry
            count += 1
        if count:
            _save(current.values(), cancel)
        return tuple(current.values()), count, skipped


def remove_entry(approved, cancel):
    """Remove one reviewed snapshot; never delete the actual file."""
    with _mutation_lock:
        current = {entry.key: entry for entry in load_entries()}
        if current.get(approved.key) != approved:
            raise WhitelistError('Selected entry is no longer current')
        del current[approved.key]
        _save(current.values(), cancel)
        return tuple(current.values())
