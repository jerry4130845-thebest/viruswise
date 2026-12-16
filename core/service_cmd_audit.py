"""CMD is context, not creator evidence. Only the independently verified
curl child may receive a short reversible lease for an explicit origin rule.
"""

import ctypes
import ntpath
import os
import re
import threading
import time
from contextlib import ExitStack

from core.command_protection import CommandObserver, CommandProtection
from core.process_pause import read_handle_arguments
from core.service_command_guard import _checked_logon

_RULE = 'shell_child_quiet_literal_download'
_FILETIME_EPOCH = 116444736000000000
_TICKS_PER_SECOND = 10000000
_MAX_AGE = 2
_MAX_SEEN = 128


def _filetime_now():
    return _FILETIME_EPOCH + time.time_ns() // 100


class _ProcessQuery:
    """Query and synchronize against pinned Windows process handles only."""

    def __init__(self):
        from ctypes import wintypes as w
        import win32api

        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        nt = ctypes.WinDLL('ntdll')
        self._w = w
        self._open = win32api.OpenProcess
        self._times = kernel.GetProcessTimes
        self._times.argtypes = [w.HANDLE, *([ctypes.POINTER(w.FILETIME)] * 4)]
        self._times.restype = w.BOOL
        self._image = kernel.QueryFullProcessImageNameW
        self._image.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
        self._image.restype = w.BOOL
        self._wait = kernel.WaitForSingleObject
        self._wait.argtypes = [w.HANDLE, w.DWORD]
        self._wait.restype = w.DWORD
        self._basic = nt.NtQueryInformationProcess
        self._basic.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.ULONG,
                                ctypes.POINTER(w.ULONG)]
        self._basic.restype = ctypes.c_long

    def open_image(self, pid, expected_image, stack, *, limited=False):
        rights = 0x1000 if limited else 0x0400  # PROCESS_QUERY_(LIMITED_)INFORMATION
        process = self._open(0x00100000 | rights, False, pid)  # SYNCHRONIZE
        stack.callback(process.Close)
        handle = int(process)
        times = [self._w.FILETIME() for _ in range(4)]
        if not self._times(handle, *(ctypes.byref(stamp) for stamp in times)):
            raise ctypes.WinError(ctypes.get_last_error())
        created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        image = ctypes.create_unicode_buffer(32768)
        length = self._w.DWORD(len(image))
        if not self._image(handle, 0, image, ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        if ntpath.normcase(image.value) != ntpath.normcase(expected_image):
            raise ValueError('Unexpected process image')
        return process, created

    def recorded_parent(self, process, pid):
        # PROCESS_BASIC_INFORMATION has six pointer-width slots; the last
        # stores InheritedFromUniqueProcessId, not the creating process ID.
        data = (ctypes.c_size_t * 6)()
        size = self._w.ULONG()
        if (self._basic(int(process), 0, data, ctypes.sizeof(data), ctypes.byref(size)) != 0
                or size.value != ctypes.sizeof(data) or data[4] != pid):
            raise ValueError('Process identity unavailable')
        return data[5]

    def live(self, process):
        return self._wait(int(process), 0) == 0x102  # WAIT_TIMEOUT


class ServiceCmdAudit:
    """Report only verified CMD-associated curl matches for the authorized logon.

    observe() accepts source=wmi, pid, ppid, name, create_time (Unix seconds),
    and event_filetime (the integer Win32_ProcessStartTrace.TIME_CREATED).
    Polling is not admitted. No command text from the event is used.
    """

    def __init__(self, *, user_sid, sources, notify, whitelist=None, can_enforce=None):
        if (not isinstance(user_sid, str) or not re.fullmatch(r'S-1-(?:[0-9]+-)*[0-9]+', user_sid)
                or user_sid in {'S-1-5-18', 'S-1-5-19', 'S-1-5-20'}):
            raise ValueError('A baseline-authorized ordinary user SID is required')
        if not callable(notify):
            raise TypeError('A local audit sink is required')
        self._policy = CommandProtection(sources)
        self._user_sid = user_sid
        self._notify = notify
        self._whitelist = whitelist
        self._can_enforce = can_enforce
        self._cancel = threading.Event()
        self._worker = None
        self._next_alert = 0.0
        self._started = _filetime_now()
        self._lock = threading.RLock()
        self._closed = False
        self._seen = set()

    def close(self):
        with self._lock:
            self._closed = True
            self._seen.clear()
            self._cancel.set()
            worker = self._worker
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=2)

    def _fresh(self, stamp, now):
        return self._started <= stamp <= now and now - stamp <= _MAX_AGE * _TICKS_PER_SECOND

    def observe(self, info):
        if not self._policy.enabled or os.name != 'nt' or info.get('source') != 'wmi':
            return None
        pid, ppid = info.get('pid'), info.get('ppid')
        name, created = info.get('name'), info.get('create_time')
        stamp = info.get('event_filetime')
        if (type(pid) is not int or type(ppid) is not int or not 4 < pid < 0xffffffff
                or not 4 < ppid < 0xffffffff or pid == ppid or os.getpid() in (pid, ppid)
                or not isinstance(name, str) or name.lower() != 'curl.exe'
                or type(created) not in (int, float) or type(stamp) is not int
                or not self._fresh(stamp, _filetime_now())):
            return None
        with self._lock:
            if self._closed:
                return None
        try:
            from core.clamav import _Windows

            query, win = _ProcessQuery(), _Windows()
            system32 = ntpath.join(win.windows_dir(), 'System32')
            curl = ntpath.join(system32, 'curl.exe')
            cmd = ntpath.join(system32, 'cmd.exe')
            with ExitStack() as handles:
                child, child_time = query.open_image(pid, curl, handles)
                now = _filetime_now()
                if (not self._fresh(child_time, now) or stamp < child_time
                        or not abs((child_time - _FILETIME_EPOCH) / _TICKS_PER_SECOND - created) <= 0.000004
                        or query.recorded_parent(child, pid) != ppid):
                    return None
                parent, parent_time = query.open_image(ppid, cmd, handles, limited=True)
                if not _FILETIME_EPOCH < parent_time < child_time:
                    return None
                image = CommandObserver._pin_image(win, curl, handles)
                CommandObserver._pin_image(win, cmd, handles)
                logon = _checked_logon(child, self._user_sid)
                if logon != _checked_logon(parent, self._user_sid):
                    return None
                argv = read_handle_arguments(int(child))
                decision = self._policy.evaluate('curl.exe', argv[1:], image_verified=True,
                                                 verified_parent_shell='cmd.exe')
                if (decision.status != 'match' or decision.rule_id != _RULE
                        or not query.live(child) or not query.live(parent)):
                    return None
                if not self._reserve(pid, child_time, stamp):
                    return None
                return self._dispatch(handles, pid, child_time, child, parent, logon,
                                      query, win, image, curl, argv, ppid)
        except Exception:
            # A process can exit or become unverifiable at any point. Log
            # neither failed candidates nor exception text containing evidence.
            return None

    def _reserve(self, pid, child_time, stamp):
        with self._lock:
            now = _filetime_now()
            if self._closed or not self._fresh(child_time, now) or not self._fresh(stamp, now):
                return None
            key = (pid, child_time)
            self._seen = {item for item in self._seen if self._fresh(item[1], now)}
            if key in self._seen or len(self._seen) >= _MAX_SEEN:
                return None
            self._seen.add(key)
            return True

    def _emit(self, pid, stamp, status, reason, action, result):
        event = dict(pid=pid, status=status, reason=reason, rule_id=_RULE,
                     event_id=f'cmd.{pid}.{stamp}', pause_seconds=30 if status == 'paused' else None,
                     summary=f'CMD 关联的 curl.exe（PID {pid}）命中指定来源静默下载规则 · {action} · {result}')
        try:
            if self._notify(event.copy()) is not False:
                return event
        except Exception:
            pass
        return None

    def _audit(self, pid, stamp, child, logon, result):
        alert = '未发送提醒'
        try:
            if not self._cancel.is_set() and _checked_logon(child, self._user_sid) == logon:
                with self._lock:
                    now = time.monotonic()
                    send = now >= self._next_alert
                    if send:
                        self._next_alert = now + 10
                if not send:
                    alert = '已合并近期提醒'
                elif _warn(logon[1]):
                    alert = '已提交会话提醒'
        except Exception:
            pass
        return self._emit(pid, stamp, 'audit', 'creator_unverified', '仅观察', f'{result}；{alert}')

    def _dispatch(self, handles, pid, stamp, child, parent, logon, query, win, image, curl, argv, ppid):
        # Only a narrow executable/script output subset qualifies for a lease.
        # Other exact rule matches remain visible without affecting execution.
        def audit(reason):
            return self._audit(pid, stamp, child, logon, reason)

        if (self._whitelist is None or not callable(self._can_enforce)
                or not argv[4].lower().endswith(('.exe', '.msi', '.cmd', '.bat', '.ps1', '.vbs', '.js'))):
            return audit('未启用处置或不属于高风险输出')

        def work():
            with owned:
                paused = finished = False

                def report(stage, text):
                    nonlocal paused, finished
                    if stage == 'paused':
                        paused = True
                    else:
                        finished = True
                        if not paused:
                            return audit(text)
                    return self._emit(pid, stamp, stage, 'cmd_download', '临时暂停', text)

                try:
                    self._lease(pid, stamp, child, parent, logon, query, win, image,
                                curl, argv, ppid, report, lambda: paused)
                except Exception:
                    pass  # Never log exception text, argv, URLs or output paths.
                if not finished:
                    report('final', '暂停结果待核实' if paused else '处置条件未通过，未暂停')

        with self._lock:
            if self._closed:
                return None
            if self._worker is None or not self._worker.is_alive():
                owned = handles.pop_all()
                try:
                    worker = threading.Thread(target=work, name='VirusWise CMD lease', daemon=True)
                    worker.start()
                    self._worker = worker
                    return None  # asynchronous results go to notify()
                except Exception:
                    handles.enter_context(owned)
        return audit('处置线程不可用，未暂停')

    def _lease(self, pid, stamp, child, parent, logon, query, win, image, curl, argv,
               ppid, report, paused):
        import psutil
        from core.delete_trial_identity import claim, _timestamp
        from core.delete_trial_lease import run_lease
        from core.process_pause import _api, _open_process_instance
        from core.service_command_guard import _pinned_image_digest

        whitelist = self._whitelist
        snapshot = whitelist.snapshot_id
        if not snapshot or self._can_enforce() is not True or self._cancel.is_set():
            return
        version = win.identity(image, win.info(image))
        if not version or not all(0 < tick <= stamp for tick in version[1:4]):
            return
        digest = _pinned_image_digest(win, image)
        if whitelist.allows_hash(digest) is not False:
            return report('final', '白名单已信任或状态不明，未暂停')
        creation = psutil.Process(pid).create_time()
        if not abs(creation - (stamp - _FILETIME_EPOCH) / _TICKS_PER_SECOND) <= 0.000004:
            return
        kernel, _, _, w = _api()
        with ExitStack() as stack:
            if stack.enter_context(claim(pid, creation)) is not True:
                return report('final', '未取得独占处置权，本规则未暂停')
            target = stack.enter_context(_open_process_instance(
                pid, expected_creation=creation, expected_image=curl))
            handle = int(target)

            def validate():
                critical = w.BOOL()
                return (not self._cancel.is_set() and self._can_enforce() is True
                        and _timestamp(kernel, target) == stamp and kernel.GetProcessId(handle) == pid
                        and _checked_logon(target, self._user_sid) == logon
                        and _checked_logon(parent, self._user_sid) == logon
                        and query.recorded_parent(child, pid) == ppid
                        and win.identity(image, win.info(image)) == version
                        and whitelist.snapshot_id == snapshot and whitelist.allows_hash(digest) is False
                        and read_handle_arguments(int(child)) == argv
                        and query.live(child) and query.live(parent) and query.live(target)
                        and kernel.IsProcessCritical(handle, ctypes.byref(critical)) and not critical.value
                        and (paused() or self._fresh(stamp, _filetime_now()))
                        and not self._cancel.is_set())

            if validate() is True:
                run_lease(handle, pid, logon[1], 'curl.exe', self._cancel, validate, report, kind='CMD 下载')


def _warn(session):
    """Nonblocking notification only; no response can affect a process."""
    from ctypes import wintypes as w
    send = ctypes.WinDLL('wtsapi32', use_last_error=True).WTSSendMessageW
    send.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, w.DWORD, w.LPWSTR, w.DWORD,
                     w.DWORD, w.DWORD, ctypes.POINTER(w.DWORD), w.BOOL]
    send.restype = w.BOOL
    title = 'VirusWise 安全提醒'
    text = 'CMD 关联的 curl.exe 命中指定来源静默下载规则。本规则未暂停进程，请核查下载来源。'
    return bool(send(None, session, title, len(title.encode('utf-16-le')), text,
                     len(text.encode('utf-16-le')), 0x30, 15, ctypes.byref(w.DWORD()), False))
