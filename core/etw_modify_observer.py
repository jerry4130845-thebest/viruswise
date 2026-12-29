"""Independent Kernel-File write observation; no process control or file reads."""

import struct

from core.etw_capture import capture
from core.etw_observer import _Gap, _LIMIT, _Observer


class _Writes:
    """One ProcessTrace consumer owns the bounded FileObject table."""

    def __init__(self, freq, select, submit, gap):
        self.freq, self.select, self.submit, self.gap = freq, select, submit, gap
        self.objects = {}

    def _lost(self, reason):
        self.objects.clear()
        if isinstance(self.gap, _Gap):
            self.gap.set(reason)
        else:
            self.gap.set()

    def __call__(self, event, version, pid, tid, stamp, data):
        if event not in (12, 13, 14, 16):
            return
        if version not in (0, 1):
            return self._lost('write_version')
        offset = (8 if version else 16) + (8 if event == 16 else 0)
        if len(data) < offset + 8:
            return self._lost('short_record')
        obj, = struct.unpack_from('<Q', data, offset)
        if event != 16:
            # Always retire an old address, including on an out-of-scope open.
            old = self.objects.pop(obj, None)
            if old and (event == 12 or stamp < old[0]):
                return self._lost('object_reuse' if event == 12 else 'object_order')
            if event in (13, 14):
                return
            size = 32 if version else 36
            if len(data) <= size or not data.endswith(bytes(2)):
                return self._lost('create_size')
            try:
                path = data[size:-2].decode('utf-16-le')
            except UnicodeError:
                return self._lost('path_encoding')
            if not path or chr(0) in path:
                return self._lost('invalid_path')
            target = self.select(path)
            if target is None:
                return
            if not obj or len(self.objects) >= _LIMIT:
                return self._lost('object_capacity' if obj else 'null_object')
            issuer, = struct.unpack_from('<I' if version else '<Q', data, 16 if version else 8)
            owner = pid if tid and issuer == tid and pid != 0xffffffff else 0
            self.objects[obj] = stamp, owner, tid, target
            return

        source = self.objects.get(obj)
        if not source:
            return  # No observed protected Create: do not guess the filename.
        opened, owner, thread, target = source
        if len(data) != 48 or stamp < opened:
            return self._lost('write_size' if len(data) != 48 else 'write_order')
        length, = struct.unpack_from('<I', data, 36 if version else 40)
        if not length:
            return
        issuer, = struct.unpack_from('<I' if version else '<Q', data, 32 if version else 16)
        # Unknown writers still contradict any simultaneous attribution.
        known = owner == pid and thread == tid == issuer
        self.submit(target, stamp / self.freq, owner if known else 0)


class ModifyObserver(_Observer):
    _writes = True

    def __init__(self, roots, window_seconds, threshold, log, *, files=(), critical_files=(), evidence=None):
        super().__init__(roots, window_seconds, threshold, log, files=files,
                         critical_files=critical_files, evidence=evidence)

    def modified(self, absolute_path):
        self._notice(absolute_path)

    def invalidated(self, absolute_path):
        """An add, remove or rename competes with a nearby in-place write."""
        self._notice(absolute_path, 0)

    def _capture(self, freq, select, submit, gap):
        return capture(_Writes(freq, select, submit, gap), flush_ms=5, writes=True)
