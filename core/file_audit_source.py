"""Read future local Security events only; never configure audit policy or SACLs."""

from __future__ import annotations

import re
import threading
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Literal

_PROVIDER = "Microsoft-Windows-Security-Auditing"
_GUID = "{54849625-5478-4994-a5ba-3e3b0328c30d}"
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_QUERY = f"*[System[Provider[@Name='{_PROVIDER}'] and (EventID=4663 or EventID=4660)]]"
_MAX_AGE = 5.0
_PAIR_WINDOW = 2.0
_MAX_PENDING = 512
_WRITE_DATA = 0x0002 | 0x0004  # WriteData or AppendData, not metadata
_DELETE = 0x10000  # DELETE, not DELETE_CHILD on a parent directory


@dataclass(frozen=True, slots=True)
class FileEvidence:
    pid: int
    image: str
    path: str
    kind: Literal["delete", "modify"]
    timestamp: float
    record_id: int


def _number(text: str, bits: int = 64) -> int:
    if not re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20}", text):
        raise ValueError
    value = int(text, 16 if text[:2].lower() == "0x" else 10)
    if not 0 < value < (1 << bits):
        raise ValueError
    return value


def _path(text: str) -> str:
    # Do not stat, resolve or open paths supplied by an event.
    if len(text) > 4096 or not re.fullmatch(r"[a-zA-Z]:\\[^\x00-\x1f]+", text):
        raise ValueError
    return text


def _one(parent: ET.Element, name: str) -> ET.Element:
    node, = parent.findall(_NS + name)
    return node


class _Stream:
    """Single-worker, ordered stream. A handle is local to its process."""

    def __init__(self, started: float):
        self.started = started
        self.last_id = 0
        self.pending = OrderedDict()

    def feed(self, xml: str, now: float) -> FileEvidence | None:
        try:
            if len(xml) > 65536 or "<!" in xml:
                raise ValueError
            return self._accept(ET.fromstring(xml), now)
        except (ET.ParseError, ValueError, TypeError, KeyError, OverflowError, OSError):
            # Do not correlate through an unreadable event (possible handle reuse).
            self.pending.clear()
            return None

    def _accept(self, root: ET.Element, now: float) -> FileEvidence | None:
        if root.tag != _NS + "Event":
            return None
        system = _one(root, "System")
        provider = _one(system, "Provider")
        event_id = _one(system, "EventID").text
        if (event_id not in ("4663", "4660")
                or _one(system, "Channel").text != "Security"
                or provider.get("Name") != _PROVIDER
                or provider.get("Guid", "").lower() != _GUID):
            return None
        # Require Audit Success and exclude Audit Failure.
        if _number(_one(system, "Keywords").text) & 0x0030000000000000 != 0x0020000000000000:
            return None
        rid = _number(_one(system, "EventRecordID").text)
        if rid <= self.last_id:
            return None
        self.last_id = rid
        utc = _one(system, "TimeCreated").attrib["SystemTime"]
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z", utc):
            raise ValueError
        stamp = datetime.fromisoformat(utc[:-1] + "+00:00").timestamp()
        if not max(self.started, now - _MAX_AGE) <= stamp <= now:
            self.pending.clear()
            return None

        data = {}
        for field in _one(root, "EventData"):
            name = field.attrib["Name"]
            if field.tag != _NS + "Data" or name in data or len(field):
                raise ValueError
            data[name] = field.text or ""
        pid = _number(data["ProcessId"], 32)
        key = pid, _number(data["HandleId"])
        previous = self.pending.pop(key, None)
        if data.get("ObjectServer") != "Security" or data.get("ObjectType", "File") != "File":
            return None
        image = _path(data["ProcessName"])
        logon = _number(data["SubjectLogonId"])
        sid = data.get("SubjectUserSid", "")
        if not re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", sid):
            return None
        identity = image.casefold(), logon, sid

        if event_id == "4660":
            # 4660 normally has neither ObjectType nor ObjectName. Never guess a path.
            if previous is None:
                return None
            when, owner, path = previous
            if (owner != identity or not 0 <= stamp - when <= _PAIR_WINDOW
                    or now - when > _MAX_AGE or data.get("ObjectName", path) != path):
                return None
            return FileEvidence(pid, image, path, "delete", stamp, rid)

        if data.get("ObjectType") != "File":
            return None
        path = _path(data["ObjectName"])
        mask = _number(data["AccessMask"], 32)
        if mask & _DELETE:
            # Conflicting live candidates on a reused handle are ambiguous.
            if (previous is None or stamp - previous[0] > _PAIR_WINDOW
                    or previous[1:] == (identity, path)):
                if len(self.pending) >= _MAX_PENDING:
                    self.pending.popitem(last=False)
                self.pending[key] = stamp, identity, path
        if mask & _WRITE_DATA:
            return FileEvidence(pid, image, path, "modify", stamp, rid)
        return None


class FileAuditSource:
    """One-shot source. on_event runs on the worker and should return promptly."""

    def __init__(self, on_event: Callable[[FileEvidence], None]):
        self._on_event = on_event
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._worker = None
        self._status = "starting"

    @property
    def status(self) -> str:
        return "unavailable" if self._stop.is_set() else self._status

    def start(self) -> None:
        with self._lock:
            if self._worker is not None or self._stop.is_set():
                return
            self._worker = threading.Thread(target=self._run, name="FileAuditSource", daemon=True)
            try:
                self._worker.start()
            except RuntimeError:
                self._worker = None
                self._stop.set()

    def close(self) -> None:
        with self._lock:
            self._stop.set()
            worker = self._worker
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=1.0)

    def _run(self) -> None:
        try:
            import win32event
            import win32evtlog as log

            if self._stop.is_set():
                return
            with ExitStack() as handles:
                signal = win32event.CreateEvent(None, False, False, None)
                handles.callback(signal.Close)
                stream = _Stream(time.time())
                subscription = log.EvtSubscribe(
                    "Security", log.EvtSubscribeToFutureEvents,
                    SignalEvent=signal, Query=_QUERY,
                )
                handles.callback(subscription.Close)
                self._status = "waiting"
                while not self._stop.is_set():
                    result = win32event.WaitForSingleObject(signal, 200)
                    if result == win32event.WAIT_TIMEOUT:
                        continue
                    if result != win32event.WAIT_OBJECT_0:
                        return
                    self._drain(log, subscription, stream)
        except Exception:
            # Missing bindings, access denied or subscription loss: no fallback.
            pass
        finally:
            self._status = "unavailable"

    def _drain(self, log, subscription, stream: _Stream) -> None:
        while not self._stop.is_set():
            try:
                batch = log.EvtNext(subscription, 16, 0)
            except Exception as exc:
                if getattr(exc, "winerror", None) in (259, 1460):  # exhausted, timeout
                    return
                raise
            if not batch:
                return
            with ExitStack() as handles:
                for event in batch:
                    handles.callback(event.Close)
                for event in batch:
                    if self._stop.is_set():
                        return
                    xml = log.EvtRender(event, log.EvtRenderEventXml)
                    evidence = stream.feed(xml, time.time())
                    if evidence is not None and not self._stop.is_set():
                        self._status = "active"
                        self._on_event(evidence)
            self._stop.wait(0.005)  # yield even under continuous load
