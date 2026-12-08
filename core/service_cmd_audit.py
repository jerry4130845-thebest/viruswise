"""Audit a narrow curl rule associated with a recorded CMD parent.

WMI parentage is not actual-creator evidence. This observer never pauses
anything and requires no process mutation rights.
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

    def __init__(self, *, user_sid, sources, notify):
        if (not isinstance(user_sid, str) or not re.fullmatch(r'S-1-(?:[0-9]+-)*[0-9]+', user_sid)
                or user_sid in {'S-1-5-18', 'S-1-5-19', 'S-1-5-20'}):
            raise ValueError('A baseline-authorized ordinary user SID is required')
        if not callable(notify):
            raise TypeError('A local audit sink is required')
        self._policy = CommandProtection(sources)
        self._user_sid = user_sid
        self._notify = notify
        self._started = _filetime_now()
        self._lock = threading.RLock()
        self._closed = False
        self._seen = set()

    def close(self):
        with self._lock:
            self._closed = True
            self._seen.clear()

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
                for image in (curl, cmd):
                    CommandObserver._pin_image(win, image, handles)
                logon = _checked_logon(child, self._user_sid)
                if logon != _checked_logon(parent, self._user_sid):
                    return None
                argv = read_handle_arguments(int(child))
                decision = self._policy.evaluate('curl.exe', argv[1:], image_verified=True,
                                                 verified_parent_shell='cmd.exe')
                if (decision.status != 'match' or decision.rule_id != _RULE
                        or not query.live(child) or not query.live(parent)):
                    return None
                return self._report(pid, child_time, stamp)
        except Exception:
            # A process can exit or become unverifiable at any point. Log
            # neither failed candidates nor exception text containing evidence.
            return None

    def _report(self, pid, child_time, stamp):
        with self._lock:
            now = _filetime_now()
            if self._closed or not self._fresh(child_time, now) or not self._fresh(stamp, now):
                return None
            key = (pid, child_time)
            self._seen = {item for item in self._seen if self._fresh(item[1], now)}
            if key in self._seen or len(self._seen) >= _MAX_SEEN:
                return None
            self._seen.add(key)
            event = dict(pid=pid, status='audit', reason='creator_unverified',
                         rule_id=_RULE, pause_seconds=None)
            try:
                if self._notify(event.copy()) is False:
                    return None
            except Exception:
                return None
            return event
