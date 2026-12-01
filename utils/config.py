# 文件作用：config：属于工具模块，提供本文件相关的功能。
import math
import ntpath
import os
import re
import sys
import tempfile
import threading
import time
from contextlib import contextmanager

_config_lock = threading.RLock()
_RECORDING_KEYS = ('last_whitelist_recorded_at', 'last_whitelist_snapshot_id')
UPDATE_CHECK_INTERVAL = 24 * 60 * 60
_CLAMAV_PATH_KEYS = ('clamav_engine_dir', 'clamav_database_dir', 'clamav_custom_paths')
_PROTECTED_METADATA_KEYS = _RECORDING_KEYS + ('last_update_check_at',) + _CLAMAV_PATH_KEYS
_DEFAULTS = {
    'apikey': '', 'sensitive': False, 'auto_process': False, 'virustotal': True,
    'windows_defender': False, 'windows_defender_offline_only': True,
    'windows_defender_force': False, 'ad_enabled': False,
    'delete_protection': True, 'batch_delete_threshold': 5,
    'modify_protection': True, 'monitor_dirs': [], 'wl_by_name': False,
    'wl_by_hash': True, 'ad_warned_on_enable': False,
    'autoruns_prompted': False, 'theme': 'default',
    'last_whitelist_recorded_at': None, 'last_whitelist_snapshot_id': '',
    'last_update_check_at': None,
    'clamav_engine_dir': '', 'clamav_database_dir': '', 'clamav_custom_paths': False,
}


# 说明：下面名为 config path 的函数负责实现本模块中的一项具体功能。
def config_path():
    override = globals().get('CONFIG_FILE')
    if override is not None:
        return os.fspath(override)
    base = os.path.dirname(sys.executable if getattr(sys, 'frozen', False)
                           else os.path.abspath(__file__))
    return os.path.join(base, 'data', 'config.txt')


# 说明：下面名为 config lines 的函数负责实现本模块中的一项具体功能。
def _config_lines(path):
    try:
        with open(path, 'r', encoding='utf-8-sig') as stream:
            return stream.readlines()
    except UnicodeDecodeError:

        with open(path, 'r') as stream:
            return stream.readlines()


# 说明：下面名为 read config 的函数负责实现本模块中的一项具体功能。
def _read_config(path, strict):
    config = dict(_DEFAULTS, monitor_dirs=[])
    try:
        for line in _config_lines(path):
            line = line.strip()
            if not line or '=' not in line:
                continue
            key, value = line.split('=', 1)
            if key in ('last_whitelist_recorded_at', 'last_update_check_at'):
                try:
                    stamp = float(value)
                    config[key] = stamp if math.isfinite(stamp) else None
                except ValueError:
                    config[key] = None
            elif key == 'monitor_dirs':
                config[key] = [d for d in value.split('|') if d]
            elif isinstance(_DEFAULTS.get(key), bool):
                config[key] = value == '1'
            elif key == 'batch_delete_threshold':
                try:
                    config[key] = int(value)
                except ValueError:
                    if strict:
                        raise
            else:
                config[key] = value
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError, ValueError):
        if strict:
            raise
    return config


# 说明：下面名为 load config 的函数负责实现本模块中的一项具体功能。
def load_config(*, path=None, strict=False):
    with _config_lock:
        return _read_config(path or config_path(), strict)


# 说明：下面名为 write lock 的函数负责实现本模块中的一项具体功能。
@contextmanager
def _write_lock(path):
    """Lock a stable sidecar, not the atomically replaced configuration inode."""
    with _config_lock:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(os.fspath(path) + '.lock', 'a+b') as lock:
            if os.name == 'nt':
                import msvcrt
                lock.seek(0, os.SEEK_END)
                if lock.tell() == 0:
                    lock.write(b'0')
                    lock.flush()
                deadline = time.monotonic() + 5
                while True:
                    lock.seek(0)
                    try:
                        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError('Configuration writer lock timed out')
                        time.sleep(0.05)
                try:
                    yield
                finally:
                    try:
                        lock.seek(0)
                        msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    try:
                        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass


# 说明：下面名为 atomic save 的函数负责实现本模块中的一项具体功能。
def _atomic_save(config, path, before_replace=None):
    lines = []
    for key, value in config.items():
        if key == 'monitor_dirs':
            value = '|'.join(value)
        elif isinstance(value, bool):
            value = '1' if value else '0'
        elif value is None:
            value = ''
        text = str(value)
        if '\n' in key or '\r' in key or '=' in key or '\n' in text or '\r' in text:
            raise ValueError('Configuration keys and values must be single-line')
        lines.append(f'{key}={text}\n')
    fd, temporary = tempfile.mkstemp(prefix='.config-', dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
            stream.writelines(lines)
            stream.flush()
            os.fsync(stream.fileno())
        if before_replace is not None:
            before_replace()
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


# 说明：下面名为 save config 的函数负责实现本模块中的一项具体功能。
def save_config(config, *, path=None, strict=False):
    path = path or config_path()
    try:
        with _write_lock(path):
            current = _read_config(path, True)
            merged = dict(current, **config)
            for key in _PROTECTED_METADATA_KEYS:
                merged[key] = current[key]
            _atomic_save(merged, path)
        return True
    except (OSError, UnicodeError, ValueError) as exc:
        if strict:
            raise
        print(f'Configuration save failed: {exc}')
        return False


def clamav_paths(config):
    """Extract the scanner selection without copying any other settings."""
    return dict(engine_dir=config.get('clamav_engine_dir', ''),
                database_dir=config.get('clamav_database_dir', ''),
                custom=config.get('clamav_custom_paths', False) is True)


def save_clamav_paths(engine_dir, database_dir, *, custom=False, expected=None,
                      path=None, cancel_event=None):
    """Commit a validated result only if no other instance changed the selection."""
    values = (engine_dir, database_dir)
    if type(custom) is not bool or any(
        not isinstance(value, str) or not re.fullmatch(r'[A-Za-z]:', ntpath.splitdrive(value)[0])
        or not value[2:3] in ('\\', '/') or any(ord(ch) < 32 for ch in value) for value in values
    ):
        raise ValueError('ClamAV locations must be absolute local Windows paths')
    path = path or config_path()

    def check_cancel():
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError('ClamAV configuration cancelled')

    with _write_lock(path):
        check_cancel()
        config = _read_config(path, True)
        current = clamav_paths(config)
        if current == dict(engine_dir=engine_dir, database_dir=database_dir, custom=custom):
            return True
        if expected is not None and expected != current:
            return False
        config.update(zip(_CLAMAV_PATH_KEYS, (*values, custom)))
        _atomic_save(config, path, before_replace=check_cancel)
        return True


# 说明：下面名为 commit whitelist recording 的函数负责实现本模块中的一项具体功能。
def commit_whitelist_recording(recorded_at, snapshot_id, *, path=None, before_commit=None):
    if isinstance(recorded_at, bool) or not isinstance(recorded_at, (int, float)) or not math.isfinite(recorded_at) or recorded_at <= 0:
        raise ValueError('Invalid recording success timestamp')
    if not isinstance(snapshot_id, str) or len(snapshot_id) != 64 or any(c not in '0123456789abcdef' for c in snapshot_id):
        raise ValueError('Invalid whitelist snapshot identity')
    path = path or config_path()
    with _write_lock(path):
        config = _read_config(path, True)
        config['last_whitelist_recorded_at'] = recorded_at
        config['last_whitelist_snapshot_id'] = snapshot_id
        _atomic_save(config, path, before_replace=before_commit)
    return True


# 说明：下面名为 claim update check 的函数负责实现本模块中的一项具体功能。
def claim_update_check(checked_at=None, *, force=False, path=None):
    path = path or config_path()
    with _write_lock(path):
        checked_at = time.time() if checked_at is None else checked_at
        if (isinstance(checked_at, bool) or not isinstance(checked_at, (int, float))
                or not math.isfinite(checked_at) or checked_at <= 0):
            raise ValueError('Invalid update-check timestamp')
        config = _read_config(path, True)
        previous = config['last_update_check_at']
        if (not force and previous is not None and 0 < previous <= checked_at
                and checked_at - previous < UPDATE_CHECK_INTERVAL):
            return False, previous
        config['last_update_check_at'] = checked_at
        _atomic_save(config, path)
    return True, checked_at
