"""ClamAV display prediction and local, path-free throughput learning."""
from math import exp, isfinite

from utils.config import save_config

RATE_KEY = 'nicegui_clamav_rate_v1'
_MIN_RATE, _MAX_RATE = .01, 100_000
_MAX_DISPLAY = .99


def _rate(value):
    try:
        rate = float(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return rate if isfinite(rate) and _MIN_RATE <= rate <= _MAX_RATE else None


def initial_rate(config, mode):
    return (_rate(config.get(RATE_KEY + '_' + mode))
            or (1 / 13.51 if mode == 'file' else 64 / 15.31))


def save_rate(mode, rate):
    if _rate(rate) is not None:
        try:
            save_config({RATE_KEY + '_' + mode: f'{rate:.6g}'}, strict=True)
        except (OSError, ValueError, UnicodeError):
            pass  # Learning failure must not change the scan result.


class ScanPrediction:
    """One task, externally synchronized; shown units never move backwards."""

    def __init__(self, rate, now):
        self.rate = rate
        self.total = None
        self.confirmed = 0
        self.shown = 0.0
        self.scanning = False
        self.frozen = False
        self._updated = now
        self._lead_elapsed = 0.0
        self._sample_seconds = 0.0
        self._sample_units = 0
        self._window_seconds = 0.0
        self._window_units = 0

    def tick(self, now):
        dt = max(0., now - self._updated)
        self._updated = max(now, self._updated)
        if not self.scanning or not self.total:
            return self.value
        self._window_seconds += dt
        self._lead_elapsed += dt
        if self.frozen:
            return self.value
        # At most two seconds of extrapolation or 8% of this task, whichever is smaller.
        lead = min(self.rate * min(self._lead_elapsed, 2), self.total * .08)
        target = min(self.total * _MAX_DISPLAY, self.confirmed + lead)
        self.shown += max(0., target - self.shown) * (1 - exp(-dt / .35))
        return self.value

    @property
    def value(self):
        return self.shown / self.total if self.total else 0.

    def observe(self, stage, confirmed, total, now):
        was_scanning = self.scanning
        self.tick(now)
        self.scanning = stage in ('scan', 'scanning') and total is not None
        if total is not None:
            self.total = total  # Backend seals one denominator per task.
        delta = max(0, confirmed - self.confirmed)
        self.confirmed = max(self.confirmed, confirmed)
        if was_scanning and delta:
            self._window_units += delta
            if self._window_seconds >= .25:
                self._sample_seconds += self._window_seconds
                self._sample_units += self._window_units
                learned = self.sample_rate
                if learned is not None:
                    self.rate = learned
                self._window_seconds = 0.
                self._window_units = 0
        if delta or self.scanning != was_scanning:
            self._lead_elapsed = 0.
        if self.scanning and (was_scanning or delta):
            self.frozen = self.confirmed < self.shown

    @property
    def sample_rate(self):
        return _rate(self._sample_units / self._sample_seconds) if self._sample_seconds else None

    def finish(self, status, confirmed, total):
        self.scanning = False
        if status == 'completed':
            return 1.
        actual = confirmed / total if total else 0.
        return min(_MAX_DISPLAY, max(self.value, actual))
