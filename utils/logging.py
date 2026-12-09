"""Publish log and progress events without depending on a GUI."""
from datetime import datetime

_event_sink = None


def set_event_sink(sink):
    """Register a thread-safe callable receiving (kind, payload) events."""
    global _event_sink
    _event_sink = sink


def clear_event_sink(sink):
    """Detach the current consumer, without clearing a different one."""
    global _event_sink
    if _event_sink is sink:
        _event_sink = None


def _emit(kind, payload):
    sink = _event_sink
    if sink is not None:
        sink((kind, payload))


def _timestamped(msg):
    return f"[{datetime.now():%H:%M:%S}] {msg}"


def main_log(msg):
    _emit("main_log", _timestamped(msg))


def scan_log(msg):
    _emit("scan_log", msg if msg.startswith(("=", "-")) else _timestamped(msg))


def update_progress(value, text):
    _emit("progress", (value, text))
