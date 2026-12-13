"""Single-threaded scoring for one Windows audit log, using event times in seconds."""

from __future__ import annotations

import heapq
import ntpath
from hashlib import sha256


_POINTS = {"delete": 25, "modify": 10, "system_write": 30}
_SECONDS = 60
_MAX_RECORDS = 16384


def _valid_time(value: float) -> bool:
    # Positive Unix seconds through year 9999; also excludes NaN and infinities.
    return type(value) in (int, float) and 0 < value < 253402300800


def _valid_process(pid: int, created: float) -> bool:
    return type(pid) is int and 0 < pid < 2**32 and _valid_time(created)


class BehaviorWindow:
    """Score events in (now - 60, now]. Record IDs are log-wide, not per PID."""

    def __init__(self) -> None:
        self._now = 0.0
        self._expiry = []
        self._seen = set()
        self._active = {}
        self._scores = {}

    def _expire(self, now: float) -> None:
        # A heap allows late arrivals without relying on delivery order.
        while self._expiry and now - self._expiry[0][0] >= _SECONDS:
            _, record_id, process, action = heapq.heappop(self._expiry)
            self._seen.remove(record_id)
            active = self._active.get(process)
            if active is None or active.get(action) != record_id:
                continue  # Suppressed duplicate or a pre-reset entry.
            del active[action]
            self._scores[process] -= _POINTS[action[0]]
            if not active:
                del self._active[process]
                del self._scores[process]

    def record(
        self, pid: int, created: float, record_id: int, timestamp: float,
        kind: str, path: str, *, now: float,
    ) -> tuple[int, int] | None:
        """Return (score, newly crossed threshold), or None for ignored input."""
        if (
            not _valid_process(pid, created)
            or type(record_id) is not int or not 0 < record_id < 2**64
            or not _valid_time(timestamp) or not _valid_time(now)
            or now < self._now or not created <= timestamp <= now
            or now - timestamp >= _SECONDS
            or type(kind) is not str or kind not in _POINTS
            or type(path) is not str or len(path) > 32767
            or not path.strip() or "\x00" in path
        ):
            return None

        self._now = now
        self._expire(now)
        # Never evict live replay protection to admit another record.
        if record_id in self._seen or len(self._seen) >= _MAX_RECORDS:
            return None

        process = (pid, created)
        normalized = ntpath.normcase(ntpath.normpath(path))
        action = (kind, sha256(normalized.encode("utf-8", "surrogatepass")).digest())
        # Consume even suppressed IDs so they cannot score after reset.
        self._seen.add(record_id)
        heapq.heappush(self._expiry, (timestamp, record_id, process, action))
        active = self._active.setdefault(process, {})
        if action in active:
            return None

        active[action] = record_id
        previous = self._scores.get(process, 0)
        total = previous + _POINTS[kind]
        self._scores[process] = total
        level = next((n for n in (80, 50, 20) if previous < n <= total), 0)
        return total, level

    def reset(self, pid: int, created: float) -> None:
        """Clear one process's score and path keys, retaining replay protection."""
        if _valid_process(pid, created):
            process = (pid, created)
            self._active.pop(process, None)
            self._scores.pop(process, None)
