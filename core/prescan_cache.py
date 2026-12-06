"""Per-user scan observations, never executable allowlist decisions."""

import hashlib
import json
import os
import re
import stat
import struct
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from utils.config import config_path

_LIMIT = 512
_MAX_BYTES = 192 * 1024
_TTL = 7 * 24 * 3600
_HEX = re.compile(r"[a-f0-9]{64}")
_STATES = {"not_flagged", "threat", "unavailable"}
_MACROS = {"present", "not_detected", "unknown"}


def content_hash(path, check):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        while True:
            check()
            block = stream.read(1024 * 1024)
            if not block:
                return h.hexdigest()
            h.update(block)


def macro_hint(path, check):
    """Inspect only the bounded ZIP directory; never extract or execute VBA."""
    suffix = Path(path).suffix.lower()
    if suffix in {'.doc', '.dot'}:
        return 'unknown'
    if suffix not in {'.docx', '.docm', '.dotx', '.dotm'}:
        return None
    try:
        check()
        with open(path, 'rb') as stream:
            if stream.read(4) != b'PK\x03\x04':
                return 'unknown'
            stream.seek(0, 2)
            end = stream.tell()
            amount = min(end, 65557)
            stream.seek(end - amount)
            footer = stream.read(amount)
            pos = footer.rfind(b'PK\x05\x06')
            if pos < 0 or pos + 22 > len(footer):
                return 'unknown'
            disk, cd_disk, here, count, size, offset, comment = struct.unpack_from('<4H2IH', footer, pos + 4)
            if (disk or cd_disk or here != count or count > 4096 or size > 1024 * 1024
                    or pos + 22 + comment != len(footer) or offset + size != end - amount + pos):
                return 'unknown'
            stream.seek(offset)
            entries = stream.read(size)
            index = 0
            macros = word = False
            for _ in range(count):
                check()
                if len(entries) - index < 46 or entries[index:index + 4] != b'PK\x01\x02':
                    return 'unknown'
                flag = struct.unpack_from('<H', entries, index + 8)[0]
                n, extra, note = struct.unpack_from('<3H', entries, index + 28)
                new_index = index + 46 + n + extra + note
                if new_index > len(entries) or flag & 1:
                    return 'unknown'
                name = entries[index + 46:index + 46 + n].lower()
                word |= name == b'word/document.xml'
                macros |= name == b'word/vbaproject.bin'
                index = new_index
            if index != len(entries) or not word:
                return 'unknown'
            return 'present' if macros else 'not_detected'
    except (OSError, ValueError, struct.error):
        return 'unknown'


def key_for(digest, engine_identity, confirmed):
    if not _HEX.fullmatch(digest) or engine_identity is None:
        raise ValueError('unverifiable cache identity')
    key = json.dumps([1, digest, engine_identity, bool(confirmed)], sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(key.encode('utf-8')).hexdigest()


@contextmanager
def _writer(path):
    if os.name != 'nt':
        yield
        return
    import pywintypes
    import win32event
    name = hashlib.sha256(os.fsencode(os.path.normcase(os.path.abspath(path)))).hexdigest()
    try:
        mutex = win32event.CreateMutex(None, False, 'Local\\VirusWisePrescan-' + name)
        try:
            result = win32event.WaitForSingleObject(mutex, 1000)
            if result not in (0, 0x80):
                raise TimeoutError('Scan history is busy')
            try:
                yield
            finally:
                win32event.ReleaseMutex(mutex)
        finally:
            mutex.Close()
    except pywintypes.error as exc:
        raise OSError('Scan history lock is unavailable') from exc


class ScanCache:
    def __init__(self, path=None):
        self.path = Path(path) if path is not None else Path(config_path()).with_name('cache')

    @staticmethod
    def _ordinary(info):
        return not (getattr(info, 'st_file_attributes', 0) & 0x400)

    def _load(self, now):
        try:
            info = self.path.lstat()
            if not (stat.S_ISREG(info.st_mode) and self._ordinary(info) and info.st_nlink == 1
                    and info.st_size <= _MAX_BYTES):
                return {}
            with self.path.open('rb') as stream:
                opened = os.fstat(stream.fileno())
                if not self._ordinary(opened) or not os.path.samestat(info, opened):
                    return {}
                data = json.loads(stream.read(_MAX_BYTES + 1))
            if not isinstance(data, dict) or len(data) > _LIMIT:
                return {}
            return {key: row for key, row in data.items()
                    if _HEX.fullmatch(key) and isinstance(row, dict)
                    and type(row.get('at')) in (int, float) and 0 <= now - row['at'] <= _TTL
                    and isinstance(row.get('status'), str) and row['status'] in _STATES
                    and (row.get('macro') is None or
                         isinstance(row['macro'], str) and row['macro'] in _MACROS)
                    and (row.get('reason') is None or
                         isinstance(row['reason'], str) and re.fullmatch(r'[a-z_]{1,60}', row['reason']))}
        except (OSError, ValueError, RecursionError, OverflowError):
            return {}

    def get(self, key):
        row = self._load(time.time()).get(key)
        # A hit is always rescanned before notification; unavailable is history only.
        return row is not None and row['status'] == 'not_flagged'

    def record(self, key, response):
        status = response.get('status')
        if status not in _STATES:
            return
        target = None
        try:
            folder = self.path.parent
            # Never traverse a redirected directory for persistent history.
            for parent in reversed((folder, *folder.parents)):
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or not self._ordinary(info):
                    return
            with _writer(self.path):
                if self.path.exists() and not self._ordinary(self.path.lstat()):
                    return
                now = time.time()
                rows = self._load(now)
                rows[key] = {'at': now, 'status': status, 'macro': response.get('macro'),
                             'reason': response.get('reason')}
                rows = dict(sorted(rows.items(), key=lambda entry: entry[1]['at'], reverse=True)[:_LIMIT])
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=folder, prefix='.vw-cache-', delete=False) as stream:
                    target = stream.name
                    json.dump(rows, stream, separators=(',', ':'))
                os.replace(target, self.path)
                target = None
        except OSError:
            pass
        finally:
            if target is not None:
                try:
                    os.unlink(target)
                except OSError:
                    pass
