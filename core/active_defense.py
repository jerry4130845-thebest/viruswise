# 文件作用：active defense：属于核心功能模块，提供本文件相关的功能。
import os
import sys
import time
import threading
import traceback
import sqlite3
import hmac
import hashlib
import json
from datetime import datetime, timedelta
import queue
import itertools
import math
from collections import deque
import win32serviceutil
import win32service
import win32event
import servicemanager
import win32security
import ntsecuritycon as con
import win32con
import win32api
import win32process
import psutil
import pythoncom
import win32com.client
import pywintypes
import winerror

try:
    import win32file
except ImportError:
    win32file = None


alerted_processes = set()
alert_lock = threading.Lock()
TEMPORARY_ALLOWED = set()
ad_queue = queue.Queue()
SUSPENDED_PROCS = {}
suspended_lock = threading.Lock()
MONITOR_DIRS = []



GUI_FILE_MONITOR_AVAILABLE = win32file is not None
# Compatibility with older callers; the backend does not use watchdog.
WATCHDOG_AVAILABLE = GUI_FILE_MONITOR_AVAILABLE
_file_queue_lock = threading.Lock()
_FILE_QUEUE_LIMIT = 512

# 说明：下面名为 WhitelistGuard 的类负责实现本模块中的一项具体功能。
class WhitelistGuard:
    """Content-hash exemptions shared by GUI and service enforcement paths.

    Never trust a PID, name, cached caller hash, or SYSTEM-profile whitelist.
    Hash the executable resolved from the current process before each action.
    """
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, entries):
        self.replace(entries)

    # 说明：下面名为 replace 的函数负责实现本模块中的一项具体功能。
    def replace(self, entries):
        from utils.whitelist import snapshot_identity
        identity = snapshot_identity(entries)
        hashes = frozenset(item['hash'].lower() for item in entries if item.get('hash'))
        self._snapshot = (identity, hashes)
        return identity

    # 说明：下面名为 snapshot id 的函数负责实现本模块中的一项具体功能。
    @property
    def snapshot_id(self):
        return self._snapshot[0]

    # 说明：下面名为 allows 的函数负责实现本模块中的一项具体功能。
    def allows_hash(self, digest):
        """Check a SHA-256 computed from an already pinned trusted image."""
        return digest in self._snapshot[1]

    def allows(self, proc_info):
        try:
            process = psutil.Process(proc_info['pid'])
            expected_created = proc_info.get('create_time')
            if expected_created is None or process.create_time() != expected_created:

                raise RuntimeError('Process identity changed before whitelist check')
            path = process.exe()
            digest = hashlib.sha256()
            with open(path, 'rb') as stream:
                before = os.fstat(stream.fileno())
                for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(chunk)
                after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise RuntimeError('Executable changed during whitelist check')
            return digest.hexdigest() in self._snapshot[1]
        except RuntimeError:
            raise
        except Exception as exc:
            log_block(f"Whitelist lookup failed for PID {proc_info.get('pid')}: {exc}")

            raise RuntimeError('Cannot verify process against whitelist') from exc


# 说明：下面名为 baseline from service args 的函数负责实现本模块中的一项具体功能。
def _baseline_from_service_args(args):
    """Use only caller's SCM handoff, never LocalSystem profile defaults."""
    from core.defense_control import _service_payload
    from utils.whitelist import snapshot_identity
    payload = json.loads(_service_payload(args))
    if not isinstance(payload, dict) or payload.get('version') != 1:
        raise ValueError('Unsupported whitelist handoff')
    stamp = payload.get('recorded_at')
    if isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not 0 <= time.time() - stamp <= 3600:
        raise ValueError('Whitelist handoff is expired or has an invalid timestamp')
    entries = payload.get('entries')
    identity = snapshot_identity(entries)
    expected = payload.get('snapshot_id')
    if not isinstance(expected, str) or not hmac.compare_digest(identity, expected):
        raise ValueError('Whitelist handoff identity mismatch')
    result = WhitelistGuard(entries)
    # CLI payloads without a verified desktop owner remain observation-only.
    if 'desktop_sid' in payload:
        from core.service_baseline import _account_sid
        result.desktop_sid = _account_sid(payload['desktop_sid'])
    return result


# 说明：下面名为 observe process creation 的函数负责实现本模块中的一项具体功能。
def observe_process_creation(proc_info):



    log_wmi(f"Observed process creation PID {proc_info.get('pid')}; no enforcement")


# 说明：下面名为 join threads 的函数负责实现本模块中的一项具体功能。
def _join_threads(threads, timeout=5.0):
    deadline = time.monotonic() + timeout
    for thread in threads:
        if thread.ident is not None and thread is not threading.current_thread():
            thread.join(max(0.0, deadline - time.monotonic()))
    if any(thread.is_alive() for thread in threads):
        raise TimeoutError("Defense workers did not stop; database must remain open")


# 说明：下面名为 stop workers 的函数负责实现本模块中的一项具体功能。
def _stop_workers(workers):
    workers = [worker for worker in workers if worker is not None]

    for worker in workers:
        worker.running = False
        worker.stop_event.set()
    failures = []
    for worker in workers:
        try:
            worker.stop()
        except Exception as exc:
            failures.append(exc)
    if failures:
        raise RuntimeError("Defense shutdown incomplete; database left open") from failures[0]


class _DirectoryWatch:
    """One recursive Win32 notification stream; no PID or enforcement."""

    # ReadDirectoryChangesW action codes are not exported by win32con.
    _REMOVED = 2
    _MODIFIED = 3

    def __init__(self, root, source, watch_delete, watch_modify, *, on_candidate=None, on_observation=None):
        self.root = root
        self.source = source
        self.actions = {}
        self.mask = 0
        self.on_candidate = on_candidate
        self.on_observation = on_observation
        if on_candidate is not None:
            self.mask |= (win32con.FILE_NOTIFY_CHANGE_FILE_NAME |
                          win32con.FILE_NOTIFY_CHANGE_LAST_WRITE | win32con.FILE_NOTIFY_CHANGE_SIZE)
        if watch_delete:
            self.actions[self._REMOVED] = "deleted"
            self.mask |= win32con.FILE_NOTIFY_CHANGE_FILE_NAME
        if watch_modify:
            if on_observation is not None:
                self.mask |= win32con.FILE_NOTIFY_CHANGE_FILE_NAME
                for action in (1, 2, 4, 5):
                    self.actions.setdefault(action, 'invalidated')
            self.actions[self._MODIFIED] = "modified"
            self.mask |= win32con.FILE_NOTIFY_CHANGE_LAST_WRITE | win32con.FILE_NOTIFY_CHANGE_SIZE
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.failure = None
        self.running = False
        self._loss_reported = False
        self.thread = threading.Thread(target=self._watch, name="VirusWise directory watch", daemon=True)

    def start(self):
        self.thread.start()
        if not self.ready.wait(5):
            raise TimeoutError(f"Directory monitor did not start: {self.root}")
        if self.failure is not None:
            raise RuntimeError(f"Cannot watch {self.root}: {self.failure}") from self.failure

    def stop(self):
        self.stop_event.set()
        _join_threads((self.thread,))

    def _emit_error(self, detail, *, fatal=False):
        # A fatal report must not be dropped behind a burst of path events.
        if self.on_observation is not None:
            self.on_observation("monitor_error", self.root)
            return
        ad_queue.put({"type": "file_monitor_error", "path": self.root, "root": self.root,
                      "detail": detail, "fatal": fatal, "source": self.source})

    def _emit_change(self, action, relative_path):
        if self.stop_event.is_set():
            return
        if self.on_candidate is not None and action in (1, 3, 5):
            self.on_candidate(relative_path, {1: "created", 3: "modified", 5: "renamed-into"}[action])
        event = self.actions.get(action)
        if event is None or self.stop_event.is_set():
            return
        path = os.path.join(self.root, relative_path)
        if self.on_observation is not None:
            # Observation is metadata-only: do not resolve or open event paths.
            self.on_observation(event, path)
            return
        # Directory metadata can appear as a modification under LAST_WRITE.
        if event == "modified" and os.path.isdir(path):
            return
        with _file_queue_lock:
            if ad_queue.qsize() < _FILE_QUEUE_LIMIT:
                self._loss_reported = False
                ad_queue.put({"type": "file_event", "event": event, "path": path,
                              "root": self.root, "source": self.source})
            elif not self._loss_reported:
                self._loss_reported = True
                self._emit_error("File event queue full; some changes were not reported.")

    def _watch(self):
        directory = io_event = None
        pending = False
        try:
            directory = win32file.CreateFile(
                self.root, con.FILE_LIST_DIRECTORY,
                win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
                None, win32con.OPEN_EXISTING,
                win32con.FILE_FLAG_BACKUP_SEMANTICS | win32con.FILE_FLAG_OVERLAPPED, None,
            )
            io_event = win32event.CreateEvent(None, True, False, None)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = io_event
            buffer = win32file.AllocateReadBuffer(64 * 1024)
            while not self.stop_event.is_set():
                win32event.ResetEvent(io_event)
                win32file.ReadDirectoryChangesW(directory, buffer, True, self.mask, overlapped)
                pending = True
                self.running = True
                self.ready.set()
                while win32event.WaitForSingleObject(io_event, 100) == win32event.WAIT_TIMEOUT:
                    if self.stop_event.is_set():
                        return
                pending = False
                try:
                    size = win32file.GetOverlappedResult(directory, overlapped, False)
                except pywintypes.error as exc:
                    if exc.winerror != winerror.ERROR_NOTIFY_ENUM_DIR:
                        raise
                    size = 0
                if not size:
                    self._emit_error("Windows file notification buffer overflowed; some changes were not reported.")
                    continue
                for action, relative_path in win32file.FILE_NOTIFY_INFORMATION(buffer, size):
                    self._emit_change(action, relative_path)
        except Exception as exc:
            self.failure = exc
            if self.ready.is_set() and not self.stop_event.is_set():
                self._emit_error(str(exc), fatal=True)
        finally:
            self.running = False
            self.ready.set()
            try:
                if pending:
                    # CancelIo only cancels I/O issued by this thread. Keep the
                    # overlapped object and buffer alive until completion.
                    win32file.CancelIo(directory)
                    try:
                        win32file.GetOverlappedResult(directory, overlapped, True)
                    except pywintypes.error as exc:
                        if exc.winerror != winerror.ERROR_OPERATION_ABORTED:
                            raise
            finally:
                if directory is not None:
                    directory.Close()
                if io_event is not None:
                    io_event.Close()


class GuiWhitelistError(RuntimeError):
    """The GUI cannot start without a valid hashed whitelist."""


# 说明：下面名为 ActiveDefense 的类负责实现本模块中的一项具体功能。
class ActiveDefense:
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self):
        self.running = False
        self.monitor = None
        self.pipeline = None
        self.whitelist = None
        self.directory_watches = []
        self.command_observer = None

    # 说明：下面名为 start 的函数负责实现本模块中的一项具体功能。
    def start(self, monitor_dirs=None, *, delete_protection=True, modify_protection=True):
        if self.running:
            return
        if self.monitor is not None or self.pipeline is not None or self.directory_watches:
            raise RuntimeError("Previous defense shutdown is incomplete")
        if not GUI_FILE_MONITOR_AVAILABLE:
            raise RuntimeError("Windows directory monitoring is unavailable")
        if not (delete_protection or modify_protection):
            raise ValueError("Select at least one file activity to monitor")
        roots = {}
        for directory in monitor_dirs if monitor_dirs is not None else MONITOR_DIRS:
            if not os.path.isabs(directory) or not os.path.isdir(directory):
                raise ValueError(f"Invalid monitor directory: {directory}")
            root = os.path.normpath(directory)
            roots.setdefault(os.path.normcase(root), root)
        if not roots:
            raise ValueError("Select at least one directory to monitor")

        try:
            self.refresh_whitelist()
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            raise GuiWhitelistError(str(exc)) from exc
        try:
            # GUI observations need neither privileged service storage nor scoring.
            self.pipeline = TwoTierPipeline(self._observe_gui_process)
            self.monitor = ProcessMonitor(lambda p: self.pipeline.push(0, "created", p),
                                          fast_poll=lambda: self.command_observer is not None)
            self.monitor.start()
            for root in roots.values():
                watch = _DirectoryWatch(root, self, delete_protection, modify_protection)
                self.directory_watches.append(watch)
                watch.start()
            self.running = True
            log_wmi("ActiveDefense 进程观察和 GUI 目录监控已启动；不执行自动阻断。")
        except Exception:
            self.stop()
            raise

    def _observe_gui_process(self, info):
        observe_process_creation(info)
        observer = self.command_observer
        if observer is None or not self.running:
            return
        matched = observer.observe(info)
        if matched is None:
            return
        rule, pause = matched
        if self.running and self.command_observer is observer:
            with _file_queue_lock:
                if ad_queue.qsize() < _FILE_QUEUE_LIMIT:
                    ad_queue.put({'type': 'command_audit', 'source': self, 'observer': observer,
                                  'rule': rule, 'pid': info['pid'], 'pause': pause})
                    return
        if pause is not None:
            pause.close()

    # 说明：下面名为 stop 的函数负责实现本模块中的一项具体功能。
    def stop(self):
        self.running = False
        observer, self.command_observer = self.command_observer, None
        try:
            if observer is not None:
                observer.close()
        finally:
            _stop_workers((*self.directory_watches, self.monitor, self.pipeline))
        self.directory_watches.clear()
        self.monitor = self.pipeline = None
        log_wmi("ActiveDefense 已停止。")

    # 说明：下面名为 refresh whitelist 的函数负责实现本模块中的一项具体功能。
    def refresh_whitelist(self):
        from utils.whitelist import load_whitelist
        entries = load_whitelist(strict=True, require_hashes=True)
        if self.whitelist is None:
            self.whitelist = WhitelistGuard(entries)
        else:
            self.whitelist.replace(entries)
        return self.whitelist.snapshot_id



# 说明：下面名为 log wmi 的函数负责实现本模块中的一项具体功能。
def log_wmi(msg):
    print(f"[WMI] [{datetime.now().strftime('%H:%M:%S')}] {msg}")

# 说明：下面名为 log attrib 的函数负责实现本模块中的一项具体功能。
def log_attrib(msg):
    print(f"[归因] [{datetime.now().strftime('%H:%M:%S')}] {msg}")

# 说明：下面名为 log fingerprint 的函数负责实现本模块中的一项具体功能。
def log_fingerprint(msg):
    print(f"[指纹] [{datetime.now().strftime('%H:%M:%S')}] {msg}")

# 说明：下面名为 log block 的函数负责实现本模块中的一项具体功能。
def log_block(msg):
    print(f"[阻断] [{datetime.now().strftime('%H:%M:%S')}] {msg}")

# 说明：下面名为 log queue 的函数负责实现本模块中的一项具体功能。
def log_queue(msg):
    print(f"[队列] [{datetime.now().strftime('%H:%M:%S')}] {msg}")



SERVICE_NAME = "VirusWiseActiveDefense"
SERVICE_DISPLAY_NAME = "VirusWise Active Defense Service"
SERVICE_DESC = "Python-based Active Defense Service without ETW"

PROGRAM_DATA = os.environ.get("ProgramData", "C:\\ProgramData")
SERVICE_DIR = os.path.join(PROGRAM_DATA, "VirusWise")
DATA_DIR = os.path.join(SERVICE_DIR, "data")
QUARANTINE_DIR = os.path.join(SERVICE_DIR, "quarantine")
CONFIG_FILE = os.path.join(DATA_DIR, "config.json")
DB_FILE = os.path.join(DATA_DIR, "defense.db")
HMAC_KEY = b"VirusWiseSecretMasterKey2026"

# 说明：下面名为 init service environment 的函数负责实现本模块中的一项具体功能。
def init_service_environment():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    try:
        sd = win32security.SECURITY_DESCRIPTOR()
        sid_system = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid)
        sid_admin = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
        
        dacl = win32security.ACL()
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.GENERIC_ALL, sid_system)
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, con.GENERIC_READ | con.GENERIC_EXECUTE, sid_admin)
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        
        win32security.SetFileSecurity(SERVICE_DIR, win32security.DACL_SECURITY_INFORMATION, sd)
    except Exception as e:
        print(f"设置 ACL 异常: {e}")

# 说明：下面名为 check localsystem 的函数负责实现本模块中的一项具体功能。
def check_localsystem():
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        user, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
        if win32security.ConvertSidToStringSid(user) != 'S-1-5-18':
            raise PermissionError('Windows service must run as LocalSystem')
    finally:
        token.Close()


# 说明：下面名为 verify or create config 的函数负责实现本模块中的一项具体功能。
def verify_or_create_config():
    os.makedirs(DATA_DIR, exist_ok=True)
    default_config = {
        "weights": {
            "delete": 25,
            "modify": 10,
            "system_write": 30
        },
        "elevated_weight": 1.5,
        "location_weights": {
            "temp": 1.8,
            "downloads": 1.5,
            "recycle": 1.6,
            "normal": 1.0
        }
    }
    
    config_bytes = json.dumps(default_config, sort_keys=True).encode('utf-8')
    signature = hmac.new(HMAC_KEY, config_bytes, hashlib.sha256).hexdigest()
    
    payload = {
        "config": default_config,
        "hmac": signature
    }
    
    if not os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
            json.dump(payload, f, indent=2)
    else:
        try:
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            cfg_data = data.get("config")
            stored_hmac = data.get("hmac")
            cfg_bytes = json.dumps(cfg_data, sort_keys=True).encode('utf-8')
            calc_hmac = hmac.new(HMAC_KEY, cfg_bytes, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc_hmac, stored_hmac):
                log_block("核心配置 HMAC 校验失败！配置被篡改，拒绝启动。")
                raise ValueError("Core configuration HMAC validation failed")
            return cfg_data
        except Exception as e:
            log_block(f"核心配置解析失败: {e}")
            raise ValueError("Invalid core configuration") from e
    return default_config

# 说明：下面名为 init db 的函数负责实现本模块中的一项具体功能。
def init_db():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS fingerprints (
                        fingerprint TEXT PRIMARY KEY,
                        score REAL,
                        blocked INTEGER,
                        last_updated TIMESTAMP
                    )''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS block_rules (
                        fingerprint TEXT PRIMARY KEY,
                        reason TEXT,
                        created_at TIMESTAMP
                    )''')
    conn.commit()
    return conn



# 说明：下面名为 TwoTierPipeline 的类负责实现本模块中的一项具体功能。
class TwoTierPipeline:
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, worker_callback):
        self.ring_buffer = queue.Queue(maxsize=100000)
        self.high_queue = queue.PriorityQueue(maxsize=10000)
        self.sequence = itertools.count()
        self.low_queue = queue.Queue(maxsize=10000)
        self.last_worker_tick = 0.0
        self.worker_callback = worker_callback
        self.dropped_count = 0
        self.running = True
        self.stop_event = threading.Event()
        
        self.worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self.worker_thread.start()

    # 说明：下面名为 push 的函数负责实现本模块中的一项具体功能。
    def push(self, priority, event_type, data):
        if not self.running:
            return
        if self.ring_buffer.full():
            try:
                self.ring_buffer.get_nowait()
                self.dropped_count += 1
            except queue.Empty:
                pass
        try:
            self.ring_buffer.put_nowait((priority, event_type, data))
        except queue.Full:
            self.dropped_count += 1
            return

        if priority == 0:
            try:
                self.high_queue.put_nowait((0, next(self.sequence), data))
            except queue.Full:
                self.dropped_count += 1
                log_queue("高优先级队列满！")
        else:
            try:
                self.low_queue.put_nowait(data)
            except queue.Full:
                self.dropped_count += 1
                log_queue("低优先级队列满，丢弃低优先级事件。")

    # 说明：下面名为 worker loop 的函数负责实现本模块中的一项具体功能。
    def _worker_loop(self):
        while self.running:
            self.last_worker_tick = time.monotonic()
            try:
                if not self.high_queue.empty():
                    _, _, data = self.high_queue.get(timeout=0.05)
                    self.worker_callback(data)
                    continue
                
                if not self.low_queue.empty():
                    data = self.low_queue.get(timeout=0.05)
                    self.worker_callback(data)
                    continue
                
                self.stop_event.wait(0.01)
            except queue.Empty:
                continue
            except Exception as e:
                log_queue(f"Worker 异常: {e}")

    # 说明：下面名为 stop 的函数负责实现本模块中的一项具体功能。
    def stop(self, timeout=5.0):
        self.running = False
        self.stop_event.set()
        _join_threads((self.worker_thread,), timeout)



# 说明：下面名为 ProcessMonitor 的类负责实现本模块中的一项具体功能。
class ProcessMonitor:
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, event_callback, *, fast_poll=None, install_event=None):
        self.event_callback = event_callback
        self._install_event = install_event
        self._fast_poll = fast_poll
        self.last_wmi_tick = 0.0
        self.process_table = {}
        self.explorer_children = {}  # PID -> creation time; observation only
        self.lock = threading.Lock()
        self.running = True
        self.stop_event = threading.Event()
        
        self.wmi_thread = threading.Thread(target=self._wmi_listener_loop, daemon=True)
        self.fallback_thread = threading.Thread(target=self._polling_fallback_loop, daemon=True)

    # 说明：下面名为 start 的函数负责实现本模块中的一项具体功能。
    def start(self):
        self.wmi_thread.start()
        self.fallback_thread.start()

    # 说明：下面名为 wmi listener loop 的函数负责实现本模块中的一项具体功能。
    def _wmi_listener_loop(self):
        backoff = 1
        while self.running:
            try:
                pythoncom.CoInitialize()
                icom = win32com.client.Dispatch("WbemScripting.SWbemLocator")
                conn = icom.ConnectServer(".", "root\\cimv2")
                watcher = conn.ExecNotificationQuery("SELECT * FROM Win32_ProcessStartTrace")
                backoff = 1
                
                while self.running:
                    try:
                        event = watcher.NextEvent(1000)
                    except pywintypes.com_error as exc:
                        # SWbemEventSource wraps wbemErrTimedOut in EXCEPINFO.
                        status = exc.excepinfo[5] if exc.excepinfo else None
                        if any(isinstance(code, int) and (code & 0xFFFFFFFF) == 0x80043001
                               for code in (exc.hresult, status)):
                            self.last_wmi_tick = time.monotonic()
                            continue
                        raise
                    self.last_wmi_tick = time.monotonic()
                    if event:
                        pid = int(event.ProcessID)
                        ppid = int(event.ParentProcessID)
                        name = str(event.ProcessName)
                        
                        # Optional WMI event timestamp is for audit freshness only.
                        # Missing data cannot interrupt PowerShell observation.
                        try:
                            event_filetime = int(event.TIME_CREATED)
                        except (AttributeError, TypeError, ValueError, OverflowError, pywintypes.com_error):
                            event_filetime = None
                        if self._install_event is not None:
                            try:
                                self._install_event(pid, ppid, name, event_filetime)
                            except Exception:
                                pass  # Installation hints must not interrupt command auditing.
                        self._async_fill_cmdline(pid, ppid, name, event_filetime=event_filetime)
            except Exception as e:
                self.last_wmi_tick = 0.0
                log_wmi(f"WMI 订阅断开或异常: {e}, {backoff}秒后重连...")
                self.stop_event.wait(backoff)
                backoff = min(backoff * 2, 30)
            finally:
                try:
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    @staticmethod
    def _is_explorer_child(proc, ppid, created, name):
        from utils.risk import SYSTEM_PROCESSES
        if not name or name.casefold() in SYSTEM_PROCESSES or not created or not ppid:
            return False
        try:
            parent = proc.parent()
            return bool(parent and parent.pid == ppid and parent.create_time() <= created
                        and parent.name().casefold() == 'explorer.exe'
                        and proc.is_running() and parent.is_running())
        except (psutil.Error, OSError):
            return False

    def _record_creation(self, info, proc):
        pid, created = info['pid'], info['create_time']
        child = proc is not None and self._is_explorer_child(proc, info['ppid'], created, info['name'])
        with self.lock:
            previous = self.process_table.get(pid)
            if previous and previous.get('create_time') and created and previous['create_time'] > created:
                return
            self.process_table[pid] = info
            if child:
                self.explorer_children[pid] = created
            elif self.explorer_children.get(pid) != created:
                self.explorer_children.pop(pid, None)
        self.event_callback(info)

    def _async_fill_cmdline(self, pid, ppid, name, *, event_filetime=None):
        cmdline = "cmdline_unknown"
        created = None
        p = None
        try:
            p = psutil.Process(pid)
            created = p.create_time()
            cmdline = " ".join(p.cmdline())
        except Exception:
            pass
        
        proc_info = {
            "pid": pid,
            "create_time": created,
            "ppid": ppid,
            "name": name,
            "cmdline": cmdline,
            "time": datetime.now(),
            "source": "wmi",
            "event_filetime": event_filetime,
        }
        self._record_creation(proc_info, p)

    # 说明：下面名为 polling fallback loop 的函数负责实现本模块中的一项具体功能。
    def _polling_fallback_loop(self):
        while self.running:
            try:
                with self.lock:
                    previous = dict(self.process_table)
                current_pids = set(psutil.pids())
                with self.lock:
                    for pid in previous.keys() - current_pids:
                        if self.process_table.get(pid) is previous[pid]:
                            self.process_table.pop(pid, None)
                            self.explorer_children.pop(pid, None)
                    known_pids = set(self.process_table)
                
                missing_pids = current_pids - known_pids
                for pid in missing_pids:
                    try:
                        p = psutil.Process(pid)
                        created = p.create_time()
                        name = p.name()
                        ppid = p.ppid()
                        try:
                            cmdline = " ".join(p.cmdline())
                        except Exception:
                            cmdline = "cmdline_unknown"
                        
                        proc_info = {
                            "pid": pid,
                            "create_time": created,
                            "ppid": ppid,
                            "name": name,
                            "cmdline": cmdline,
                            "time": datetime.now()
                        }
                        self._record_creation(proc_info, p)
                    except Exception:
                        pass
            except Exception as e:
                log_wmi(f"轮询兜底异常: {e}")
            # Only the opt-in desktop command observer needs the short cadence.
            self.stop_event.wait(0.25 if self._fast_poll is not None and self._fast_poll() else 2)

    # 说明：下面名为 stop 的函数负责实现本模块中的一项具体功能。
    def stop(self, timeout=5.0):
        self.running = False
        self.stop_event.set()
        _join_threads((self.wmi_thread, self.fallback_thread), timeout)



# 说明：下面名为 AttributionEngine 的类负责实现本模块中的一项具体功能。
class AttributionEngine:
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self):
        self.handle_cache = {}
        self.running = True
        self.stop_event = threading.Event()
        self.cache_thread = threading.Thread(target=self._snapshot_loop, daemon=True)
        self.cache_thread.start()

    # 说明：下面名为 snapshot loop 的函数负责实现本模块中的一项具体功能。
    def _snapshot_loop(self):
        while self.running:
            try:
                new_cache = {}
                for p in psutil.process_iter(attrs=['pid']):
                    try:
                        for f in p.open_files():
                            new_cache[f.path.lower()] = (p.pid, datetime.now())
                    except Exception:
                        pass
                self.handle_cache = new_cache
            except Exception as e:
                log_attrib(f"快照线程异常: {e}")
            self.stop_event.wait(2)

    # 说明：下面名为 attribute event 的函数负责实现本模块中的一项具体功能。
    def attribute_event(self, event_type, path):
        if event_type in ["modified", "system_write", "created"]:
            pid = self._query_restart_manager(path)
            if pid:
                log_attrib(f"Restart Manager 成功归因 {path} -> PID {pid}")
                return pid

        lower_path = path.lower()
        if lower_path in self.handle_cache:
            pid, ts = self.handle_cache[lower_path]
            if datetime.now() - ts <= timedelta(seconds=5):
                log_attrib(f"句柄快照缓存命中 {path} -> PID {pid}")
                return pid

        log_attrib(f"无法归因文件路径: {path} (标记为 unknown_operator)")
        return None

    # 说明：下面名为 query restart manager 的函数负责实现本模块中的一项具体功能。
    def _query_restart_manager(self, path):
        try:
            return None
        except Exception:
            return None

    # 说明：下面名为 stop 的函数负责实现本模块中的一项具体功能。
    def stop(self, timeout=5.0):
        self.running = False
        self.stop_event.set()
        _join_threads((self.cache_thread,), timeout)



# 说明：下面名为 ScoringEngine 的类负责实现本模块中的一项具体功能。
class ScoringEngine:
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, db_conn, config, whitelist=None):
        self.whitelist = whitelist
        self.conn = db_conn
        self.config = config
        self.window_seconds = float(config.get("score_window_seconds", 60.0))
        if not math.isfinite(self.window_seconds) or self.window_seconds <= 0:
            raise ValueError("score_window_seconds must be finite and positive")
        self.score_events = {}
        self.lock = threading.Lock()

    # 说明：下面名为 compute fingerprint 的函数负责实现本模块中的一项具体功能。
    def compute_fingerprint(self, proc_info):
        path = proc_info.get("name", "unknown")
        cmdline = proc_info.get("cmdline", "")
        norm_cmd = cmdline.replace("\\", "/")
        return hashlib.sha256(f"{path}:{norm_cmd}".encode('utf-8')).hexdigest()[:16]

    # 说明：下面名为 evaluate 的函数负责实现本模块中的一项具体功能。
    def evaluate(self, proc_info, action_type):
        if action_type not in {"delete", "modify", "system_write"}:
            return
        if proc_info.get("create_time") is None:
            return
        if self.whitelist is None:
            raise RuntimeError("No whitelist loaded; enforcement is disabled")
        if self.whitelist.allows(proc_info):
            return
        fingerprint = self.compute_fingerprint(proc_info)
        weights = self.config.get("weights", {})
        base_score = weights.get(action_type, 10)
        
        elevated_weight = self.config.get("elevated_weight", 1.5) if self._is_elevated(proc_info.get("pid")) else 1.0
        
        path = proc_info.get("name", "").lower()
        loc_weights = self.config.get("location_weights", {})
        loc_w = loc_weights.get("normal", 1.0)
        if "temp" in path or "tmp" in path:
            loc_w = loc_weights.get("temp", 1.8)
        elif "downloads" in path:
            loc_w = loc_weights.get("downloads", 1.5)
        elif "recycler" in path or "$recycle.bin" in path:
            loc_w = loc_weights.get("recycle", 1.6)

        score_increment = base_score * elevated_weight * loc_w
        
        with self.lock:
            cursor = self.conn.cursor()
            now = time.monotonic()
            cutoff = now - self.window_seconds
            for key, events in list(self.score_events.items()):
                while events and events[0][0] <= cutoff:
                    events.popleft()
                if not events:
                    del self.score_events[key]

            key = (fingerprint, proc_info['pid'], proc_info['create_time'])
            events = self.score_events.setdefault(key, deque())
            events.append((now, score_increment))
            new_score = sum(value for _, value in events)
            
            cursor.execute("INSERT OR REPLACE INTO fingerprints (fingerprint, score, blocked, last_updated) VALUES (?, ?, ?, ?)",
                           (fingerprint, new_score, 1 if new_score >= 80 else 0, datetime.now()))
            self.conn.commit()
            
        log_fingerprint(f"指纹 {fingerprint} 积分累加 +{score_increment:.1f} -> 总分 {new_score:.1f}")
        self.action_ladder(proc_info, new_score, fingerprint)

    # 说明：下面名为 is elevated 的函数负责实现本模块中的一项具体功能。
    def _is_elevated(self, pid):
        process = token = None
        try:
            process = win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            token = win32security.OpenProcessToken(process, win32con.TOKEN_QUERY)
            return bool(win32security.GetTokenInformation(token, win32security.TokenElevation))
        except Exception:

            return False
        finally:
            if token is not None:
                token.Close()
            if process is not None:
                process.Close()

    # 说明：下面名为 action ladder 的函数负责实现本模块中的一项具体功能。
    def action_ladder(self, proc_info, score, fingerprint):
        if score < 20:
            log_block(f"动作 [0-20]: 记录日志。")
        elif score < 50:
            log_block(f"动作 [20-50]: 告警提示。")
        elif score < 80:
            log_block(f"动作 [50-80]: 高优告警 + 标记进程。")
        else:
            log_block('动作 [80+]: 高风险提醒；普通文件积分不触发处置。')


# 说明：下面名为 VirusWiseService 的类负责实现本模块中的一项具体功能。
class VirusWiseService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESC

    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, args):
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.is_running = True
        self.baseline_args = tuple(args)
        self.whitelist = None

    # 说明：下面名为 SvcStop 的函数负责实现本模块中的一项具体功能。
    def SvcStop(self):
        self.is_running = False
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_event)

    def _wait_for_protection_window(self, publisher, current_policy):
        from core.defense_control import installed_protection_delay
        from core.service_readiness import boot_uptime_ms

        try:
            seconds = installed_protection_delay()
        except Exception:
            servicemanager.LogInfoMsg('VirusWise: no verified protection delay configuration.')
            return
        if seconds is None:
            return

        deadline_ms = seconds * 1000
        attempted_publish = False
        try:
            previous = None
            while self.is_running:
                now = boot_uptime_ms()
                if previous is not None and now < previous:
                    raise RuntimeError('Boot uptime went backwards during protection delay')
                previous = now
                remaining = deadline_ms - now
                if remaining <= 0:
                    return
                if publisher is not None:
                    if not current_policy():
                        if attempted_publish:
                            publisher.clear_delay_waiting()
                            attempted_publish = False
                        publisher = None
                    else:
                        first = not attempted_publish
                        attempted_publish = True
                        if not publisher.publish_delay_waiting(deadline_ms):
                            return  # The boot window may expire while checking the baseline.
                        if first:
                            servicemanager.LogInfoMsg('VirusWise: waiting for the boot protection window.')
                after_publish = boot_uptime_ms()
                if after_publish < previous:
                    raise RuntimeError('Boot uptime went backwards during protection delay')
                previous = after_publish
                remaining = deadline_ms - after_publish
                if remaining <= 0:
                    return
                if not self.is_running:
                    return
                result = win32event.WaitForSingleObject(self.stop_event, min(1000, remaining))
                if result == win32event.WAIT_OBJECT_0:
                    return
                if result != win32event.WAIT_TIMEOUT:
                    raise RuntimeError('Protection delay wait failed')
                # Switching to manual withdraws this deployment's opt-in.
                if installed_protection_delay() != seconds:
                    return
        finally:
            if attempted_publish:
                # If clearing the marker fails, stop rather than initialize while a
                # still-fresh marker could be read. Status gates on the live SCM instance.
                publisher.clear_delay_waiting()

    # 说明：下面名为 SvcDoRun 的函数负责实现本模块中的一项具体功能。
    def SvcDoRun(self):
        from core.service_baseline import load_boot_baseline
        from core.service_readiness import MAX_AGE_NS, ServiceReadiness

        monitor = pipeline = guard = publisher = baseline = None
        published_at = None
        cmd_audit = pause_endpoint = file_observation = None
        software = alerts = account = privacy = None

        def file_authorized(*, diagnostic=False):
            if not (self.is_running and account and self.whitelist):
                return False
            if baseline is None:
                return len(self.baseline_args) > 1
            if diagnostic:
                return load_boot_baseline().revision_id == baseline.revision_id
            return current_policy()

        def current_policy():
            try:
                return baseline is not None and load_boot_baseline().revision_id == baseline.revision_id
            except Exception:
                return False

        def healthy():
            if not self.is_running or pipeline is None or monitor is None:
                return False
            worker_tick, wmi_tick = pipeline.last_worker_tick, monitor.last_wmi_tick
            now = time.monotonic()
            return (pipeline.worker_thread.is_alive() and monitor.wmi_thread.is_alive()
                    and 0 < worker_tick <= now <= worker_tick + 4
                    and 0 < wmi_tick <= now <= wmi_tick + 4)

        def can_enforce():
            stamp = published_at
            return (stamp is not None and 0 <= time.monotonic_ns() - stamp <= MAX_AGE_NS
                    and current_policy() and healthy())

        def history():
            # History is independent of enforcement readiness, but not of the
            # machine policy that authorizes the endpoint's reader.
            if not file_authorized():
                return None
            snapshot = (file_observation.history() if file_observation is not None
                        else dict(file_state='failed', events=[], dropped=0))
            # WMI and polling are independent process observation sources.
            monitoring = (pipeline.worker_thread.is_alive()
                          and (monitor.wmi_thread.is_alive() or monitor.fallback_thread.is_alive()))
            if file_authorized():
                return dict(snapshot, process_state='monitoring' if monitoring else 'failed')
            return None

        def audit(event):
            if event.get('summary') and event.get('event_id'):
                from core.security_history import log_event
                log_event(f"VirusWise: [安全事件] id={event['event_id']} {event['summary']}")
                return True
            servicemanager.LogInfoMsg('VirusWise command protection: ' + json.dumps(event, ensure_ascii=True))
            return True

        def process_created(info):
            handler = guard
            created = info.get('create_time')
            if (handler is not None and info.get('source') == 'wmi' and created is not None
                    and created >= observation_start and 0 <= time.time() - created <= 5):
                handler.observe(info)
                cmd_handler = cmd_audit
                if (cmd_handler is not None and str(info.get('name', '')).lower() == 'curl.exe'
                        and can_enforce()):
                    cmd_handler.observe(info)
            else:
                observe_process_creation(info)

        def clear_readiness():
            nonlocal published_at
            was_published = published_at is not None
            published_at = None
            if publisher is not None and was_published:
                try:
                    publisher.clear()
                except Exception:
                    # A failed delete cannot keep the short-lived signal fresh.
                    pass
            return was_published

        try:
            check_localsystem()
            from core.defense_control import ensure_recovery
            if not ensure_recovery(allow_system_effects=True).get('ok'):
                servicemanager.LogInfoMsg('VirusWise: crash recovery policy not verified; check service health.')
            if len(self.baseline_args) == 1:
                # SCM starts (boot or Services UI) use only the published machine policy.
                try:
                    baseline = load_boot_baseline()
                except Exception:
                    servicemanager.LogInfoMsg('VirusWise: no usable boot policy.')
                if baseline is not None:
                    try:
                        from core.service_command_guard import ServiceCommandGuard
                        self.whitelist = WhitelistGuard(baseline.entries)
                        publisher = ServiceReadiness(baseline.revision_id)
                        guard = ServiceCommandGuard(user_sid=baseline.user_sid, sources=baseline.sources,
                                                    whitelist=self.whitelist, notify=audit, can_enforce=can_enforce)
                    except Exception:
                        servicemanager.LogInfoMsg('VirusWise: enforcement backend unavailable.')
                if guard is not None:
                    try:
                        from core.service_cmd_audit import ServiceCmdAudit
                        cmd_audit = ServiceCmdAudit(user_sid=baseline.user_sid, sources=baseline.sources,
                                                    notify=audit, whitelist=self.whitelist, can_enforce=can_enforce)
                    except Exception:
                        servicemanager.LogInfoMsg('VirusWise: CMD audit unavailable.')
            else:
                # CLI test handoff cannot authorize enforcement of a different policy.
                try:
                    self.whitelist = _baseline_from_service_args(self.baseline_args)
                except (ValueError, TypeError, OverflowError, RecursionError):
                    pass

            self._wait_for_protection_window(publisher if guard is not None else None, current_policy)
            if not self.is_running:
                return

            from core.security_history import log_event
            account = baseline.user_sid if baseline else getattr(self.whitelist, 'desktop_sid', None)
            try:
                from core.privacy_monitor import start_privacy_monitor
                privacy = start_privacy_monitor(service=True)
            except Exception:
                servicemanager.LogInfoMsg('VirusWise: privacy monitoring unavailable.')
            try:
                from core.delete_trial_channel import start_alerts
                alerts = start_alerts()
            except Exception:
                servicemanager.LogInfoMsg('VirusWise: using lightweight alerts only.')
            try:
                from core.software_changes import start_service_changes
                def software_log(message):
                    try:
                        log_event(message)
                    except Exception:
                        servicemanager.LogInfoMsg('VirusWise: software event log unavailable.')
                software = start_service_changes(software_log)
            except Exception:
                servicemanager.LogInfoMsg('VirusWise: software change monitoring unavailable.')

            observation_start = time.time()
            pipeline = TwoTierPipeline(process_created)
            monitor = ProcessMonitor(lambda p: pipeline.push(0, 'created', p),
                                     install_event=getattr(software, 'submit', None))
            monitor.start()

            try:
                from core.service_file_monitor import FileObservation, read_file_policy
                def guard_factory(policy, source_ok):
                    from core.service_delete_guard import FileGuard
                    return FileGuard(policy, account, self.whitelist, lambda: file_authorized(diagnostic=True),
                                     source_ok, log_event,
                                     policy_current=lambda: policy == read_file_policy())

                file_observation = FileObservation(etw_log=servicemanager.LogInfoMsg, guard_factory=guard_factory)
                file_observation.start()
                servicemanager.LogInfoMsg('VirusWise: file observation ' + file_observation.snapshot()['file_state'])
            except Exception:
                if file_observation is not None:
                    file_observation.close()
                    file_observation = None
                servicemanager.LogInfoMsg('VirusWise: service file observation unavailable.')

            if file_authorized():
                try:
                    from core.defense_pause_protocol import ServicePauseEndpoint
                    pause_endpoint = ServicePauseEndpoint(account, guard, history=history)
                except Exception:
                    servicemanager.LogInfoMsg('VirusWise: desktop pause control and file history unavailable.')

            while self.is_running:
                if pause_endpoint is not None and pause_endpoint.failed.is_set():
                    if pause_endpoint.identity_lost.is_set():
                        raise RuntimeError('Pause control could not restore its worker identity')
                    pause_endpoint.close()
                    pause_endpoint = None
                    servicemanager.LogInfoMsg('VirusWise: desktop pause control and file history unavailable.')
                if baseline is not None and (guard is not None or pause_endpoint is not None) and not current_policy():
                    clear_readiness()
                    if guard is not None:
                        guard.close()
                    if pause_endpoint is not None:
                        pause_endpoint.close()
                        pause_endpoint = None
                    if cmd_audit is not None:
                        cmd_audit.close()
                        cmd_audit = None
                    if file_observation is not None:
                        file_observation.close()
                        file_observation = None
                    guard = None  # Changing the baseline requires the next service start.
                    servicemanager.LogInfoMsg('VirusWise: boot policy changed; observation only until restart.')
                if file_observation is not None and file_observation.snapshot()['file_state'] in ('observing', 'interrupted'):
                    if not file_observation.policy_current():
                        file_observation.close()
                        servicemanager.LogInfoMsg('VirusWise: file policy changed; restart service to apply.')
                if guard is not None and healthy():
                    try:
                        if published_at is None:
                            servicemanager.LogInfoMsg('VirusWise: PowerShell enforcement initialized for the authorized account.')
                        published_at = publisher.publish()
                    except Exception:
                        clear_readiness()
                elif clear_readiness():
                    servicemanager.LogInfoMsg('VirusWise: event source unhealthy; defense not ready.')
                if win32event.WaitForSingleObject(self.stop_event, 1000) == win32event.WAIT_OBJECT_0:
                    break
        except Exception:
            try:
                servicemanager.LogErrorMsg(traceback.format_exc())
            except Exception:
                pass
            raise
        finally:
            self.is_running = False
            clear_readiness()
            if privacy is not None:
                try:
                    privacy.close()
                except Exception:
                    servicemanager.LogInfoMsg('VirusWise: privacy monitoring shutdown failed.')
            try:
                if guard is not None:
                    guard.close()
            finally:
                try:
                    if pause_endpoint is not None:
                        pause_endpoint.close()
                finally:
                    try:
                        if cmd_audit is not None:
                            cmd_audit.close()
                    finally:
                        try:
                            if file_observation is not None:
                                file_observation.close()
                        finally:
                            try:
                                if alerts is not None:
                                    alerts.close()
                            finally:
                                try:
                                    if software is not None:
                                        software.close()
                                finally:
                                    _stop_workers((monitor, pipeline))


# 说明：下面名为 run service host 的函数负责实现本模块中的一项具体功能。
def run_service_host():
    """Host the service under SCM, independently of GUI/source/frozen startup.

    StartService arguments arrive in ServiceFramework.__init__, not sys.argv.
    Only a separately published machine policy enables enforcement for an unmarked SCM start.
    A direct interactive invocation fails in StartServiceCtrlDispatcher.
    """
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(VirusWiseService)
    servicemanager.StartServiceCtrlDispatcher()


if __name__ == '__main__':
    if len(sys.argv) == 1:
        run_service_host()
    else:
        raise SystemExit('Use VirusWise service settings or the defense CLI; legacy service commands are unsupported')
