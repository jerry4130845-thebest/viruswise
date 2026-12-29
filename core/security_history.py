"""Bounded Application log view. Display-only; never accept log rows as commands."""
import base64
import ctypes
import json
from itertools import count as counter
import time
from datetime import datetime
import hashlib
import ntpath
import re
import sys
from xml.etree import ElementTree as ET


_NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
_MESSAGE = re.compile(r'VirusWise: \[安全事件\] id=([a-zA-Z0-9_.:-]{1,128}) (.{1,2000})')


_SEQUENCE = counter()
_LABELS = {
    'no_list': '本次服务启动未载入白名单，无法暂停。请在主动防御页停止服务，再用已核实的名单启动',
    'no_sid': '本次启动未提供授权账户',
    'sid_mismatch': '服务账户与文件防御授权账户不一致',
    'list_changed': '白名单快照已变更',
    'auth_missing': '服务授权未生效或开机基线已变更',
    'policy_changed': '文件保护策略已变更，请重启服务',
    'channel_off': '该通道未启用自动处置',
    'check_list': '白名单核验异常',
    'check_auth': '服务授权核验异常',
    'check_policy': '文件策略读取异常',
    'check_source': '采集源状态查询异常',
    'check_target': '目标白名单复核异常',
    'cancelled': '本次处置已撤回',
    'merged': '同一进程已暂停，本次等待结束',
    'capacity': '处置名额已满，等待新路径复核', 'busy': '同实例正在核验，等待新路径复核',
    'critical_busy': '核心文件处置繁忙，需人工核查', 'expired': '复核窗口已过期',
    'evicted': '等待表已满，淘汰最久未活动记录', 'conflict': '文件归因冲突，撤回证据',
    'recheck': '收到新路径，重新核验', 'verified': '已核验，准备暂停', 'owned': '未取得独占处置权',
    'invalid': '处置依据已失效', 'session': '登录会话发生变化', 'timeout': '核验超时，证据过期',
    'origin': '启动来源不在可核验范围内', 'identity': '目标身份发生变化', 'denied': '权限不足',
    'gone': '目标进程已退出', 'unverified': '无法核实目标信息', 'error': '处置出现异常',
    'paused': '已暂停，默认 30 秒后释放', 'extended': '已续挂至 300 秒', 'extend_failed': '续挂失败',
    'pause_failed': '暂停未成功', 'terminate_failed': '结束进程失败', 'unconfirmed': '已请求结束，未确认退出',
    'activity': '暂停后观察到新活动', 'threshold': '暂停后独立再次达标',
    'other_activity': '同期其他进程有活动，仅时间关联', 'other_threshold': '同期其他进程达标，仅时间关联',
    'loss': '采集中断，无法确认后续活动', 'audit': '关键审计不可写，已停用处置',
    'stop': '防御停止或策略变更', 'deadline': '等待到期', 'released': '已释放暂停，目标仍存活',
    'exit': '已释放暂停，目标已退出', 'unknown': '已释放暂停，目标状态未知',
    'retry': '释放失败，独立看护继续重试', 'allow': '用户选择仅本次放行', 'terminate': '用户确认结束进程',
    'extend': '用户选择继续挂起', 'terminated': '已确认结束进程', 'inactive': '暂停已失效',
    'decision': '已收到用户决定', 'finish': '处置结束', 'resumed': '用户放行',
    'interrupt': '处置中断', 'source': '处置通道不可用', 'repeat': '同映像新实例',
}
_STAGES = {'wait': '等待复核', 'verify': '核验中', 'skip': '未暂停', 'paused': '已暂停',
           'observe': '活动记录', 'decision': '用户决定', 'final': '曾暂停', 'health': '处置停用'}


def file_record(incident, channel, pid, stage, code, *, name='', count=0, elapsed=0, related=None,
                reason=None, decision=None, critical=False, event_id=None, error_type=None):
    from uuid import uuid4
    eid = event_id or uuid4().hex
    severity = 'error' if stage == 'health' or code in ('retry', 'error') else (
        'warning' if stage in ('skip', 'wait', 'observe') else 'info')
    data = dict(schema_version=2, event_id=eid, incident_id=incident, related_event_id=related,
                event_type='critical' if critical else 'batch', channel=channel, pid=pid, name=name,
                stage=stage, result_code=code, reason=reason, decision=decision, severity=severity,
                sequence=next(_SEQUENCE), time_ns=time.time_ns(), path_count=count, elapsed_ms=max(0, round(elapsed)))
    if error_type and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', error_type):
        data['error_type'] = error_type
    return f'VirusWise: [安全事件] id=vw2-{eid} ' + json.dumps(data, ensure_ascii=False, separators=(',', ':'))


def _file_row(key, body):
    d = json.loads(body)
    if (not isinstance(d, dict) or d['schema_version'] != 2 or key != 'vw2-' + d['event_id']
            or any(not re.fullmatch('[a-f0-9]{32}', d[k]) for k in ('incident_id', 'event_id'))
            or (d['related_event_id'] is not None and not re.fullmatch('[a-f0-9]{32}', d['related_event_id']))
            or any(type(d[k]) is not int or not 0 <= d[k] < 2**63
                   for k in ('pid', 'time_ns', 'sequence', 'path_count', 'elapsed_ms'))
            or not isinstance(d['name'], str) or len(d['name']) > 100 or any(not c.isprintable() for c in d['name'])):
        return None
    verb = {'modify': '修改', 'delete': '删除'}[d['channel']]
    kind = {'batch': '批量', 'critical': '核心文件'}[d['event_type']]
    if d['stage'] == 'observe':
        kind = '文件'
    title = f"{d['name']}（PID {d['pid']}）{kind}{verb}" if d['pid'] else '文件' + verb + '防御'
    if d['path_count']:
        title += f" {d['path_count']} 个不同路径"
    reason = None if d['decision'] == 'allow' and d['reason'] == 'resumed' else d['reason']
    parts = [_LABELS[c] for c in (d['decision'], reason, d['result_code']) if c is not None]
    error = d.get('error_type')
    if isinstance(error, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', error):
        parts.append(error)
    if d['stage'] == 'paused' and d['result_code'] == 'paused':
        parts.append(f"阈值至回报 {d['elapsed_ms']} ms")
    if d['related_event_id']:
        parts.append('关联事件 ' + d['related_event_id'])
    when = datetime.fromtimestamp(d['time_ns'] / 1e9).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
    return dict(id='vw2-' + d['incident_id'], event=title.strip(), action=_STAGES[d['stage']],
                result='；'.join(parts), time=when, event_id=d['event_id'], _order=d['sequence'])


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
        if key.startswith('vw2-'):
            return _file_row(key, body)
        event, action, result = (s.strip() for s in body.rsplit(' · ', 2))
        if not (event and action and result) or any(not c.isprintable() for c in body):
            return None
        return dict(id=key, event=event, action=action, result=result,
                    time=stamp.astimezone().strftime('%Y-%m-%d %H:%M:%S'))
    except (ET.ParseError, AttributeError, TypeError, ValueError, OverflowError, OSError, KeyError, RecursionError):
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
    if '_order' in row:
        steps = latest.setdefault('_steps', {})
        steps[row['_order']] = f"{row['time']}  {row['action']}：{row['result']}（{row['event_id']}）"
        if len(steps) > 8:
            del steps[min(steps)]
        if row['_order'] > latest['_order']:
            latest.update(row)
        latest['timeline'] = [steps[k] for k in sorted(steps)]
        return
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
