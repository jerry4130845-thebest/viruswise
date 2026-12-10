"""Service-only, bounded command protection for an authorized WTS logon."""

import hashlib
import math
import ntpath
import os
import re
import secrets
import threading
import time
from contextlib import ExitStack

from core.command_protection import CommandObserver, CommandProtection
from core.process_pause import (
    DEFAULT_PAUSE_SECONDS,
    PauseUnavailable,
    ProcessPause,
    _api,
    _is_standard_target,
    _open_process_instance,
    _token_identity,
    read_handle_arguments,
)

_SYSTEM = 'S-1-5-18'
_RULE = 'powershell_quiet_literal_download'
_MAX_AGE = 2.0
_IMAGE = ('System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
_MAX_IMAGE_BYTES = 16 * 1024 * 1024


def _preflight():
    """Resolve required entry points only; no target or token operations."""
    try:
        import win32ts as wts

        _api()
        if not callable(wts.WTSQuerySessionInformation) or not callable(wts.WTSQueryUserToken):
            raise PauseUnavailable('WTS query APIs are unavailable')
        if any(type(value) is not int for value in (
                wts.WTS_CURRENT_SERVER_HANDLE, wts.WTSConnectState, wts.WTSActive)):
            raise PauseUnavailable('WTS query constants are unavailable')
    except (ImportError, AttributeError, OSError) as exc:
        raise PauseUnavailable('Service command protection APIs are unavailable') from exc


def _pinned_image_digest(win, handle):
    """Hash only the fresh non-write-shared executable handle, never a path."""
    digest = hashlib.sha256()
    buf = win.c.create_string_buffer(64 * 1024)
    count = win.w.DWORD()
    total = 0
    while True:
        win.require(win.kernel.ReadFile(handle, buf, len(buf), win.c.byref(count), None))
        size = count.value
        if not size:
            if total == 0:
                raise PauseUnavailable('Pinned executable is empty')
            return digest.hexdigest()
        total += size
        if size > len(buf) or total > _MAX_IMAGE_BYTES:
            raise PauseUnavailable('Pinned executable exceeds hash bounds')
        digest.update(buf.raw[:size])


def _checked_logon(process, authorized_sid):
    """Get identity from both the pinned process and the active WTS user."""
    import win32api
    import win32security as security
    import win32ts as wts

    with ExitStack() as tokens:
        controller = security.OpenProcessToken(win32api.GetCurrentProcess(), security.TOKEN_QUERY)
        tokens.callback(controller.Close)
        if _token_identity(controller, security)[:2] != (_SYSTEM, 0):
            raise PauseUnavailable('Controller is not running as LocalSystem in Session 0')

        candidate = security.OpenProcessToken(process, security.TOKEN_QUERY)
        tokens.callback(candidate.Close)
        sid, session, auth = _token_identity(candidate, security)
        if (sid != authorized_sid or type(session) is not int or not 0 < session < 0xffffffff
                or type(auth) is not int or auth in {0, 0x3e4, 0x3e5, 0x3e7}
                or not _is_standard_target(candidate, security)):
            raise PauseUnavailable('Target is outside the authorized standard-user logon')

        def active():
            state = wts.WTSQuerySessionInformation(wts.WTS_CURRENT_SERVER_HANDLE,
                                                   session, wts.WTSConnectState)
            return type(state) is int and state == wts.WTSActive

        if not active():
            raise PauseUnavailable('Target session is not active')
        desktop = wts.WTSQueryUserToken(session)
        tokens.callback(desktop.Close)
        if (_token_identity(desktop, security) != (sid, session, auth)
                or not _is_standard_target(desktop, security) or not active()):
            raise PauseUnavailable('Active WTS logon identity does not match the target')
        return sid, session, auth


def _event(pid, status, reason, rule_id=None):
    return dict(pid=pid, status=status, reason=reason, rule_id=rule_id,
                pause_seconds=DEFAULT_PAUSE_SECONDS if status == 'paused' else None)


class ServiceCommandGuard:
    """Audit the configured logon's requests and own at most one pause lease.

    notify(event) is a synchronous local audit sink; False or an exception
    means delivery failed. can_enforce() must return True and should remain
    cheap and non-reentrant. Host shutdown must call close(). No raw arguments,
    output paths, sources, SIDs, or logon IDs are emitted.
    """

    def __init__(self, *, user_sid, sources, whitelist, notify, can_enforce):
        if (not isinstance(user_sid, str) or not re.fullmatch(r'S-1-(?:[0-9]+-)*[0-9]+', user_sid)
                or user_sid in {_SYSTEM, 'S-1-5-19', 'S-1-5-20'}):
            raise ValueError('A baseline-authorized ordinary user SID is required')
        if not callable(notify) or not callable(can_enforce):
            raise TypeError('Service audit and readiness callbacks are required')
        if not callable(getattr(whitelist, 'allows_hash', None)):
            raise ValueError('A validated baseline with pinned image hash lookup is required')
        self._policy = CommandProtection(sources)
        if not self._policy.enabled:
            raise ValueError('At least one configured origin is required')
        _preflight()
        self._user_sid = user_sid
        self._whitelist = whitelist
        self._notify = notify
        self._can_enforce = can_enforce
        self._lock = threading.Lock()
        self._closed = False
        self._lease = None
        self._active_notice = None
        self._started = time.time()
        self._seen = {}

    def close(self):
        """Stop new actions and release any current suspension."""
        with self._lock:
            self._closed = True
            self._seen.clear()
            self._active_notice = None
            if self._lease is not None:
                self._lease.close()
                self._lease = None

    def _view_locked(self, verified_logon):
        notice = self._active_notice
        if self._closed or notice is None or self._lease is None:
            return None
        if not self._lease.active:
            self._active_notice = None
            self._lease = None
            return None
        event_id, owner = notice
        if type(verified_logon) is not tuple or verified_logon != owner or not self._ready():
            return None
        return event_id

    def active_pause(self, *, verified_logon):
        """Return only an opaque notice for an OS-authenticated logon.

        Internal API: the caller must derive the SID/session/authentication
        identity from a trusted Windows token, never a request payload.
        """
        with self._lock:
            return self._view_locked(verified_logon)

    def resume_pause(self, *, verified_logon, event_id):
        """Release the current lease, never a caller-supplied process ID."""
        if type(event_id) is not str or re.fullmatch(r'[0-9a-f]{32}', event_id) is None:
            return False
        with self._lock:
            current = self._view_locked(verified_logon)
            if current is None or not secrets.compare_digest(current, event_id):
                return False
            self._lease.close()
            self._lease = None
            self._active_notice = None
            return True

    def _emit(self, event):
        try:
            return self._notify(event.copy()) is not False
        except Exception:
            return False

    def _ready(self):
        try:
            return self._can_enforce() is True
        except Exception:
            return False

    def _claim(self, key):
        with self._lock:
            if self._closed or key in self._seen:
                return False
            now = time.time()
            self._seen = {k: True for k in self._seen if 0 <= now - k[1] <= _MAX_AGE}
            if len(self._seen) >= 128:
                return False
            self._seen[key] = True
            return True

    def _audit(self, pid, reason, rule_id=None):
        event = _event(pid, 'audit', reason, rule_id)
        self._emit(event)
        return event

    def observe(self, proc_info):
        """Consume a new-process observation, returning a sanitized event or None."""
        pid, created = proc_info.get('pid'), proc_info.get('create_time')
        name = proc_info.get('name')
        if (not self._policy.enabled or os.name != 'nt' or type(pid) is not int
                or not 4 < pid < 0xffffffff or pid == os.getpid()
                or type(created) not in (int, float) or not math.isfinite(created)
                or created < self._started or not 0 <= time.time() - created <= _MAX_AGE
                or not isinstance(name, str) or name.lower() != _IMAGE[-1]):
            return None
        name = name.lower()
        reported_match = False
        lease = None
        notice_id = None
        try:
            from core.clamav import _Windows

            win = _Windows()
            image = ntpath.join(win.windows_dir(), *_IMAGE)
            with ExitStack() as handles:
                image_handle = CommandObserver._pin_image(win, image, handles)
                process = handles.enter_context(_open_process_instance(
                    pid, expected_creation=created, expected_image=image))
                identity = _checked_logon(process, self._user_sid)
                if not self._claim((pid, created)):
                    return None
                handle = int(process)
                argv = read_handle_arguments(handle)
                decision = self._policy.evaluate(name, argv[1:], image_verified=True)
                if decision.status != 'match' or decision.rule_id != _RULE:
                    return None
                reported_match = True
                if not self._ready():
                    return self._audit(pid, 'not_ready', _RULE)
                if self._whitelist.allows_hash(_pinned_image_digest(win, image_handle)) is not False:
                    return self._audit(pid, 'whitelist_exemption_or_uncertainty', _RULE)
                # Require the local sink to accept the observation before a pause.
                event = _event(pid, 'audit', 'verified_match', _RULE)
                if not self._emit(event):
                    return _event(pid, 'audit', 'notification_unavailable', _RULE)

                if (_checked_logon(process, self._user_sid) != identity
                        or read_handle_arguments(handle) != argv):
                    return self._audit(pid, 'evidence_changed', _RULE)
                with self._lock:
                    if (not self._closed and (self._lease is None or not self._lease.active)
                            and self._ready() and 0 <= time.time() - created <= _MAX_AGE):
                        notice_id = secrets.token_hex(16)
                        lease = ProcessPause(handle, expected_pid=pid)
                        self._active_notice = None
                        self._lease = lease
        except Exception:
            if lease is not None:
                self._release(lease)
            return self._audit(pid, 'verification_or_pause_failed', _RULE) if reported_match else None

        if lease is None:
            return self._audit(pid, 'not_actionable', _RULE)
        event = _event(pid, 'paused', 'bounded_pause_started', _RULE)
        if not self._emit(event):
            self._release(lease)
            return _event(pid, 'audit', 'notification_unavailable', _RULE)
        with self._lock:
            if not self._closed and self._lease is lease and lease.active:
                self._active_notice = (notice_id, identity)
        return event

    def _release(self, lease):
        with self._lock:
            if self._lease is lease:
                self._active_notice = None
                lease.close()
                self._lease = None
