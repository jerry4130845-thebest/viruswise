"""Bounded Application log view. Display-only; never accept log rows as commands."""
import ctypes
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
    import win32evtlog as log
    if not _MESSAGE.fullmatch(message):
        raise ValueError('Invalid security event')
    handle = log.RegisterEventSource(None, event_source())
    try:
        log.ReportEvent(handle, log.EVENTLOG_INFORMATION_TYPE, 0, 255, None, [message], None)
    finally:
        log.DeregisterEventSource(handle)


def _row(xml, source):
    if len(xml) > 16384 or '<!' in xml:
        return None
    try:
        root = ET.fromstring(xml)
        system = root.find(_NS + 'System')
        if (root.tag != _NS + 'Event' or system.findtext(_NS + 'Channel') != 'Application'
                or system.find(_NS + 'Provider').get('Name') != source
                or system.findtext(_NS + 'EventID') != '255'):
            return None
        stamp = datetime.fromisoformat(system.find(_NS + 'TimeCreated').get('SystemTime'))
        if stamp.tzinfo is None:
            return None
        data = root.findall(_NS + 'EventData/' + _NS + 'Data')
        if len(data) != 1:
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


def recent_events():
    """Read newest first. Keep the latest result per event within a bounded scan."""
    import win32evtlog as log
    _authorize()
    source = event_source()
    query = f"*[System[Provider[@Name='{source}'] and EventID=255]]"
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
                    row = _row(log.EvtRender(event, log.EvtRenderEventXml), source)
                    if row:
                        rows.setdefault(row['id'], row)
            finally:
                for event in batch:
                    event.Close()
            if len(rows) >= 100:
                break
    finally:
        handle.Close()
    _authorize()
    return list(rows.values())[:100]
