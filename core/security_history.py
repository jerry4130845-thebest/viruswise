"""Bounded Application log view. Display-only; never accept log rows as commands."""
import base64
import ctypes
import json
import time
from datetime import datetime
import hashlib
import ntpath
import re
import sys
from xml.etree import ElementTree as ET


_NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
_MESSAGE = re.compile(r'VirusWise: \[安全事件\] id=([a-zA-Z0-9_.:-]{1,128}) (.{1,2000})')


def event_source():
    image = ntpath.normcase(ntpath.normpath(sys.executable))
    return 'VirusWiseActiveDefense-' + hashlib.sha256(image.encode('utf-16-le')).hexdigest()[:16]


def log_event(message):
    """Service-side only. No source registration or changes to event log policy."""
    if not _MESSAGE.fullmatch(message):
        raise ValueError('Invalid security event')
    _report(255, message)


_PRIVATE_ID = 256
_DEVICES = {"microphone": "麦克风", "webcam": "摄像头"}


def _entropy(source, sid=None):
    """Bind to this installation and account, never machine-scope DPAPI."""
    if sid is None:
        from contextlib import closing
        import win32api, win32security
        with closing(win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                                    win32security.TOKEN_QUERY)) as token:
            user, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
            sid = win32security.ConvertSidToStringSid(user)
    return (source + ":privacy:v1:" + sid).encode("ascii")


def _valid_label(label):
    return (isinstance(label, str) and 0 < len(label) <= 255 and label.isprintable()
            and not any(c in label for c in ("/", "\\", ":", "|", "?", "*", '"', "<", ">")))


def log_privacy(sid, device, label, app_key, toast):
    """Called as the interactive user. The shared Application channel gets no plaintext."""
    import win32crypt
    from uuid import uuid4
    if device not in _DEVICES or not _valid_label(label):
        raise ValueError("Invalid privacy event")
    entry = [uuid4().hex, device, label, app_key, time.time_ns() // 1_000_000 if toast else 0]
    raw = json.dumps(entry, ensure_ascii=False).encode("utf-8")
    blob = win32crypt.CryptProtectData(raw, "", _entropy(event_source(), sid), None, None, 1)
    _report(_PRIVATE_ID, base64.b64encode(blob).decode("ascii"))


def _private_row(text, entropy):
    import win32crypt
    try:
        blob = base64.b64decode(text, validate=True)
        _, raw = win32crypt.CryptUnprotectData(blob, entropy, None, None, 1)
        key, device, label, app_key, toast = json.loads(raw.decode("utf-8"))
        if (not re.fullmatch("[a-f0-9]{32}", key) or not re.fullmatch("[a-f0-9]{64}", app_key)
                or not _valid_label(label) or type(toast) is not int or toast < 0):
            return None
        return dict(id="privacy-" + key, event=f"{_DEVICES[device]} · {label}",
                    action="开始使用", result="仅记录，不拦截", _app=app_key, _toast=toast)
    except Exception:
        return None  # Different account, invalid envelope or corrupt payload.


def _report(event_id, message):
    import win32evtlog as log
    handle = log.RegisterEventSource(None, event_source())
    try:
        log.ReportEvent(handle, log.EVENTLOG_INFORMATION_TYPE, 0, event_id, None, [message], None)
    finally:
        log.DeregisterEventSource(handle)


def _row(xml, source, *, entropy=None, private_only=False):
    if len(xml) > 16384 or '<!' in xml:
        return None
    try:
        root = ET.fromstring(xml)
        system = root.find(_NS + 'System')
        if (root.tag != _NS + 'Event' or system.findtext(_NS + 'Channel') != 'Application'
                or system.find(_NS + 'Provider').get('Name') != source
                or system.findtext(_NS + 'EventID') not in ('255', str(_PRIVATE_ID))):
            return None
        stamp = datetime.fromisoformat(system.find(_NS + 'TimeCreated').get('SystemTime'))
        if stamp.tzinfo is None:
            return None
        data = root.findall(_NS + 'EventData/' + _NS + 'Data')
        if len(data) != 1:
            return None
        if system.findtext(_NS + 'EventID') == str(_PRIVATE_ID):
            row = _private_row(data[0].text, entropy) if entropy else None
            if row:
                row['time'] = stamp.astimezone().strftime('%Y-%m-%d %H:%M:%S')
            return row
        if private_only:
            return None
        match = _MESSAGE.fullmatch(data[0].text or '')
        if not match:
            return None
        key, body = match.groups()
        event, action, result = (s.strip() for s in body.rsplit(' · ', 2))
        if not (event and action and result) or any(not c.isprintable() for c in body):
            return None
        return dict(id=key, event=event, action=action, result=result,
                    time=stamp.astimezone().strftime('%Y-%m-%d %H:%M:%S'))
    except (ET.ParseError, AttributeError, TypeError, ValueError, OverflowError, OSError):
        return None


def _authorize():
    from core.defense_control import status_for_ui
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError('Administrator required')
    status = status_for_ui()
    if status.get('ok') is not True or status.get('deployment_matches') is not True:
        raise PermissionError('Cannot verify service deployment')


def _merge_event(rows, row):
    """Newest first from Windows. Keep the latest verdict and bounded earlier steps."""
    latest = rows.setdefault(row['id'], row)
    if not re.fullmatch(r'[0-9a-f]{32}', row['id']) or row['event'] != latest['event']:
        return
    timeline = latest.setdefault('timeline', [])
    if len(timeline) < 8:
        timeline.insert(0, f"{row['time']}  {row['action']}：{row['result']}")


def _recent(*, private_only, sid=None):
    import win32evtlog as log
    if not private_only:
        _authorize()
    source = event_source()
    entropy = _entropy(source, sid)
    ids = f"EventID={_PRIVATE_ID}" if private_only else f"(EventID=255 or EventID={_PRIVATE_ID})"
    query = f"*[System[Provider[@Name='{source}'] and {ids}]]"
    handle = log.EvtQuery('Application', log.EvtQueryChannelPath | log.EvtQueryReverseDirection, query)
    rows = {}
    try:
        for _ in range(16):
            try:
                batch = log.EvtNext(handle, 32, 500)
            except Exception as exc:
                if getattr(exc, 'winerror', None) == 259:
                    break
                raise
            if not batch:
                break
            try:
                for event in batch:
                    row = _row(log.EvtRender(event, log.EvtRenderEventXml), source,
                               entropy=entropy, private_only=private_only)
                    if row:
                        _merge_event(rows, row)
            finally:
                for event in batch:
                    event.Close()
            if len(rows) >= 100:
                break
    finally:
        handle.Close()
    if not private_only:
        _authorize()
    return list(rows.values())[:100]


def _display(rows):
    return [{k: v for k, v in row.items() if not k.startswith("_")} for row in rows]


def recent_events():
    """Admin-only mixed view; private rows still require the same account."""
    return _display(_recent(private_only=False))


def recent_privacy_events():
    """No service required. Only display private records decrypted by this account."""
    return _display(_recent(private_only=True))


def last_privacy_toast(sid, app_key):
    """Last Toast claim in Unix milliseconds, for bounded restart recovery only."""
    rows = _recent(private_only=True, sid=sid)
    return max((r["_toast"] for r in rows if r["_app"] == app_key), default=0)
