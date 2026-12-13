"""Windows session-wide desktop reservation. No privileged operations cross it."""

import ctypes
from ctypes import wintypes
from contextlib import contextmanager, ExitStack
import hashlib
import re
import secrets

# Local kernel objects span user tokens (including over-the-shoulder UAC)
# within the session but are independent of other Windows sessions and paths.
_NAME = r'Local\VirusWise.Desktop.5092f088-d3eb-4206-8bb3-6f0c4841c882'
_SIZE = 32
_ALREADY_EXISTS = 183
_ACCESS_DENIED = 5
_NOT_FOUND = 2
_READ = 4  # FILE_MAP_READ
_WRITE = 2  # FILE_MAP_WRITE
_SYNC = 0x00100000
_MODIFY = 2  # EVENT_MODIFY_STATE
_TIMEOUT = 258


class DesktopBusy(Exception):
    """Another desktop is starting or already running in this session."""


class InvalidHandoff(Exception):
    """No live, unclaimed reservation matches this internal launch."""


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [('size', wintypes.DWORD), ('descriptor', ctypes.c_void_p),
                ('inheritable', wintypes.BOOL)]


class _Windows:
    def __init__(self):
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        advapi = ctypes.WinDLL('advapi32', use_last_error=True)
        ptr = ctypes.c_void_p
        sa = ctypes.POINTER(_SecurityAttributes)
        handle, dword, boolean, string = (wintypes.HANDLE, wintypes.DWORD,
                                         wintypes.BOOL, wintypes.LPCWSTR)
        self.create_mapping = self._bind(kernel, 'CreateFileMappingW', handle,
                                         handle, sa, dword, dword, dword, string)
        self.open_mapping = self._bind(kernel, 'OpenFileMappingW', handle, dword, boolean, string)
        self.map = self._bind(kernel, 'MapViewOfFile', ptr, handle, dword, dword, dword, ctypes.c_size_t)
        self.unmap = self._bind(kernel, 'UnmapViewOfFile', boolean, ptr)
        self.create_event = self._bind(kernel, 'CreateEventW', handle, sa, boolean, boolean, string)
        self.open_event = self._bind(kernel, 'OpenEventW', handle, dword, boolean, string)
        self.signal = self._bind(kernel, 'SetEvent', boolean, handle)
        self.wait = self._bind(kernel, 'WaitForSingleObject', dword, handle, dword)
        self.close = self._bind(kernel, 'CloseHandle', boolean, handle)
        self.free = self._bind(kernel, 'LocalFree', ptr, ptr)
        self.parse_sd = self._bind(advapi, 'ConvertStringSecurityDescriptorToSecurityDescriptorW',
                                   boolean, string, dword, ctypes.POINTER(ptr), ptr)

    @staticmethod
    def _bind(dll, name, result, *parameters):
        function = getattr(dll, name)
        function.restype = result
        function.argtypes = parameters
        return function

    @contextmanager
    def security(self, dacl):
        descriptor = ctypes.c_void_p()
        # Medium suffices for the ordinary launcher; low-integrity WebView
        # descendants cannot write or signal these objects.
        if not self.parse_sd('D:P' + dacl + 'S:(ML;;NW;;;ME)', 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        finally:
            self.free(descriptor)

    def signaled(self, event, milliseconds):
        result = self.wait(event, milliseconds)
        if result == 0:
            return True
        if result == _TIMEOUT:
            return False
        raise ctypes.WinError(ctypes.get_last_error())


class DesktopLease:
    def __init__(self, api, handle):
        self._api = api
        self._handle = handle
        self._baton = None
        self._ack = None
        self._commit = None
        self._abort = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for handle in (self._ack, self._baton, self._commit, self._abort, self._handle):
            if handle:
                self._api.close(handle)

    @classmethod
    def reserve(cls):
        api = _Windows()
        # CreateFileMapping opens an existing mapping with wide access. Other
        # interactive accounts only get READ; use a read-only probe on denial.
        with api.security('(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x4;;;IU)(A;;0x4;;;BA)') as sa:
            ctypes.set_last_error(0)
            handle = api.create_mapping(ctypes.c_void_p(-1), ctypes.byref(sa),
                                        4, 0, _SIZE, _NAME)  # PAGE_READWRITE
            error = ctypes.get_last_error()
        if handle:
            if error != _ALREADY_EXISTS:
                return cls(api, handle)
            api.close(handle)
            raise DesktopBusy
        if error == _ACCESS_DENIED:
            existing = api.open_mapping(_READ, False, _NAME)
            if existing:
                api.close(existing)
                raise DesktopBusy
        # Unexpected namespace collisions or security errors fail closed.
        raise ctypes.WinError(error)

    @contextmanager
    def _view(self, access):
        view = self._api.map(self._handle, access, 0, 0, _SIZE)
        if not view:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield view
        finally:
            self._api.unmap(view)

    @staticmethod
    def _digest(ticket):
        return hashlib.sha256(bytes.fromhex(ticket)).digest()

    @staticmethod
    def _event_name(ticket, kind):
        # Do not expose a redeemable ticket in enumerable object names.
        key = hashlib.sha256(b'VirusWise event:' + bytes.fromhex(ticket)).hexdigest()
        return f'{_NAME}.{kind}.{key}'

    def _new_event(self, ticket, kind, manual, initial, admin_mask, principal='BA'):
        api = self._api
        with api.security(f'(A;;GA;;;SY)(A;;GA;;;OW)(A;;{admin_mask};;;{principal})') as sa:
            ctypes.set_last_error(0)
            event = api.create_event(ctypes.byref(sa), manual, initial, self._event_name(ticket, kind))
            error = ctypes.get_last_error()
        if not event:
            raise ctypes.WinError(error)
        if error == _ALREADY_EXISTS:
            api.close(event)
            raise ctypes.WinError(error)
        return event

    def arm(self):
        """Publish a one-use handoff only for this reservation generation."""
        ticket = secrets.token_hex(32)
        self._baton = self._new_event(ticket, 'baton', False, True, '0x100000')
        self._ack = self._new_event(ticket, 'ack', True, False, '0x2')
        with self._view(_WRITE) as view:
            ctypes.memmove(view, self._digest(ticket), _SIZE)
        return ticket

    def child_ready(self, timeout_ms):
        return self._api.signaled(self._ack, timeout_ms)

    def cancel_handoff(self):
        # The child and cancellation compete for the same auto-reset signal.
        # A failed cancel means the child may run, so no restricted fallback.
        return self._api.signaled(self._baton, 0)

    @classmethod
    def accept(cls, ticket):
        """The caller must separately verify its elevated Windows token."""
        if not re.fullmatch(r'[0-9a-f]{64}', ticket):
            raise InvalidHandoff
        api = _Windows()
        with ExitStack() as stack:
            # Open, never create. Hold a reference before consuming the baton
            # so the reservation survives the launcher's exit without a gap.
            handle = api.open_mapping(_READ, False, _NAME)
            if not handle:
                error = ctypes.get_last_error()
                if error in (_NOT_FOUND, _ACCESS_DENIED):
                    raise InvalidHandoff
                raise ctypes.WinError(error)
            on_error = stack.enter_context(ExitStack())
            on_error.callback(api.close, handle)
            lease = cls(api, handle)
            with lease._view(_READ) as view:
                if not secrets.compare_digest(ctypes.string_at(view, _SIZE), cls._digest(ticket)):
                    raise InvalidHandoff
            baton = api.open_event(_SYNC, False, cls._event_name(ticket, 'baton'))
            if not baton:
                raise InvalidHandoff
            stack.callback(api.close, baton)
            ack = api.open_event(_MODIFY, False, cls._event_name(ticket, 'ack'))
            if not ack:
                raise InvalidHandoff
            stack.callback(api.close, ack)
            if not api.signaled(baton, 0):
                raise InvalidHandoff
            if not api.signal(ack):
                raise ctypes.WinError(ctypes.get_last_error())
            on_error.pop_all()
            return lease

    @contextmanager
    def standard_transfer(self, user_sid):
        """Pin the existing lease while an ordinary window is starting."""
        api = self._api
        # The UAC recipient only holds a read view. Reopen under its own
        # identity, without granting additional rights to other accounts.
        handle = api.open_mapping(_WRITE, False, _NAME)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        with DesktopLease(api, handle) as transfer:
            ticket = secrets.token_hex(32)
            transfer._baton = self._new_event(ticket, 'standard', False, True, '0x100000', user_sid)
            transfer._ack = self._new_event(ticket, 'rendered', True, False, '0x2', user_sid)
            transfer._commit = self._new_event(ticket, 'commit', True, False, '0x100000', user_sid)
            transfer._abort = self._new_event(ticket, 'abort', True, False, '0x100000', user_sid)
            with transfer._view(_WRITE) as view:
                ctypes.memmove(view, self._digest(ticket), _SIZE)
                try:
                    yield ticket, transfer
                finally:
                    ctypes.memset(view, 0, _SIZE)
                    if not transfer.child_committed():
                        api.signal(transfer._abort)

    @classmethod
    def accept_standard(cls, ticket):
        if not re.fullmatch(r'[0-9a-f]{64}', ticket):
            raise InvalidHandoff
        api = _Windows()
        handle = api.open_mapping(_READ, False, _NAME)
        if not handle:
            raise InvalidHandoff
        with ExitStack() as stack:
            lease = stack.enter_context(cls(api, handle))
            with lease._view(_READ) as view:
                if not secrets.compare_digest(ctypes.string_at(view, _SIZE), cls._digest(ticket)):
                    raise InvalidHandoff
            lease._baton = api.open_event(_SYNC, False, cls._event_name(ticket, 'standard'))
            lease._ack = api.open_event(_MODIFY, False, cls._event_name(ticket, 'rendered'))
            lease._commit = api.open_event(_SYNC, False, cls._event_name(ticket, 'commit'))
            lease._abort = api.open_event(_SYNC, False, cls._event_name(ticket, 'abort'))
            if not all((lease._baton, lease._ack, lease._commit, lease._abort)):
                raise InvalidHandoff
            if not api.signaled(lease._baton, 0) or lease.child_aborted():
                raise InvalidHandoff
            stack.pop_all()
            return lease

    @property
    def standard_pending(self):
        return self._commit is not None

    def rendered(self):
        if not self._api.signal(self._ack):
            raise ctypes.WinError(ctypes.get_last_error())

    def commit(self):
        if not self._api.signal(self._commit):
            raise ctypes.WinError(ctypes.get_last_error())

    def child_committed(self):
        return self._api.signaled(self._commit, 0)

    def child_aborted(self):
        return self._api.signaled(self._abort, 0)

    def native_callback(self, callback):
        return _NativeCallback(self._handle, callback)


class _NativeCallback:
    """Pin the reservation in the native worker, before its target runs."""

    def __init__(self, handle, callback):
        self._handle = handle
        self._callback = callback

    def __reduce__(self):
        from multiprocessing.context import get_spawning_popen

        # NiceGUI probes picklability before the real Windows spawn. Duplicate
        # only in actual spawn; never serialize a parent-local handle value.
        popen = get_spawning_popen()
        handle = popen.duplicate_for_child(self._handle) if popen is not None else None
        return _native_callback_in_child, (handle, self._callback)


def _native_callback_in_child(handle, callback):
    if handle is None:
        raise RuntimeError('Desktop reservation was not transferred by Windows spawn')
    # The non-inheritable handle is already in the worker's handle table.
    # Keep it open until worker exit, even if its server or tray handler dies.
    return callback
