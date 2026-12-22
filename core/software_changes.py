"""Read-only, service-owned software and startup change notifications."""
import ctypes
from ctypes import wintypes as w
from contextlib import closing
from uuid import uuid4
import os
import re
import threading
import time
import winreg as reg
from datetime import datetime
from xml.etree import ElementTree as ET


_CURRENT = 'Software\\Microsoft\\Windows\\CurrentVersion\\'
_INSTALL = '安装登记'
_GUID = re.compile(r'\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}', re.I)


def _text(value):
    return ''.join(c for c in str(value)[:100] if c.isprintable()).strip()


def _value(key, name):
    try:
        return reg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def _registry(root, path, view, kind, previous):
    rows = {}
    try:
        parent = reg.OpenKey(root, path, 0, reg.KEY_READ | view)
    except FileNotFoundError:
        return rows
    with parent:
        children, values, _ = reg.QueryInfoKey(parent)
        if kind in ('Run', 'RunOnce'):
            for i in range(values):
                name, command, typ = reg.EnumValue(parent, i)
                if command and typ in (reg.REG_SZ, reg.REG_EXPAND_SZ):
                    rows[name.casefold()] = _text(name) or '默认项'
            return rows
        for i in range(children):
            name = reg.EnumKey(parent, i)
            ident = name.casefold()
            try:
                with reg.OpenKey(parent, name, 0, reg.KEY_QUERY_VALUE | view) as item:
                    if kind == _INSTALL:
                        label = _value(item, 'DisplayName')
                        if (isinstance(label, str) and _text(label) and _value(item, 'SystemComponent') != 1
                                and not _value(item, 'ParentKeyName')):
                            rows[ident] = _text(label)
                    elif _value(item, 'Start') == 2 and (_value(item, 'Type') or 0) & 0x30:
                        rows[ident] = _text(name)
            except OSError:
                # Protected services must not invalidate the rest of the snapshot.
                rows[ident] = previous.get(ident)
    return rows


def _startup(folder, token, previous):
    from win32com.shell import shell
    path = shell.SHGetFolderPath(0, folder, token, 0)
    with os.scandir(path) as entries:
        return {e.name.casefold(): _text(e.name) for e in entries
                if e.name.casefold() != 'desktop.ini' and e.is_file(follow_symlinks=False)}


def _tasks(previous):
    import pythoncom
    import win32com.client
    service = win32com.client.Dispatch('Schedule.Service')
    service.Connect()
    folders = [service.GetFolder('\\')]
    rows = {}
    while folders:
        folder = folders.pop()
        try:
            folders.extend(folder.GetFolders(0))
            tasks = folder.GetTasks(1)  # Include hidden tasks.
        except pythoncom.com_error:
            prefix = folder.Path.casefold().rstrip('\\') + '\\'
            rows.update((k, v) for k, v in previous.items() if k.startswith(prefix))
            continue
        for task in tasks:
            key = task.Path.casefold()
            try:
                if task.Enabled and any(t.Enabled and t.Type in (8, 9) for t in task.Definition.Triggers):
                    rows[key] = _text(task.Path)
            except pythoncom.com_error:
                rows[key] = previous.get(key)
    return rows


def _client(pid, started):
    # 1040 identifies the client, not the event provider's service PID.
    import psutil
    try:
        proc = psutil.Process(int(pid))
        if proc.create_time() <= started and proc.is_running():
            name = _text(os.path.basename(proc.exe()))
            if proc.is_running():
                return name
    except (ValueError, OSError, psutil.Error):
        pass
    return ''


def _msi_records():
    import win32evtlog as log
    query = ("*[System[Provider[@Name='MsiInstaller'] and (EventID=1033 or EventID=1034 "
             "or EventID=1040 or EventID=1042) and TimeCreated[timediff(@SystemTime) <= 300000]]]")
    handle = log.EvtQuery('Application', log.EvtQueryChannelPath | log.EvtQueryReverseDirection, query)
    records = []
    try:
        for _ in range(8):
            try:
                batch = log.EvtNext(handle, 32, 1000)
            except Exception as exc:
                if getattr(exc, 'winerror', None) == 259:
                    break
                raise
            if not batch:
                break
            try:
                records.extend(log.EvtRender(e, log.EvtRenderEventXml) for e in batch)
            finally:
                for event in batch:
                    event.Close()
    finally:
        handle.Close()
    return reversed(records)


def _evidence(records, since):
    """Join only an exact MSI product code; never infer a client from nearby installs."""
    active, results = {}, {}
    for xml in records:
        node = ET.fromstring(xml)
        system = node.find('{*}System')
        when = datetime.fromisoformat(system.find('{*}TimeCreated').get('SystemTime')).timestamp()
        event = system.findtext('{*}EventID')
        data = [v.text or '' for v in node.findall('{*}EventData/{*}Data')]
        if event in ('1040', '1042') and len(data) >= 2:
            key = data[0].casefold()
            if event == '1042':
                active.pop(key, None)
            elif _GUID.fullmatch(key):
                active[key] = (data[1], when) if key not in active else None
            continue
        if when < since or len(data) < 4:
            continue
        binary = bytes.fromhex(node.findtext('{*}EventData/{*}Binary') or '')
        code = binary.replace(b'\0', b'').decode('ascii', 'replace').casefold()
        if not _GUID.fullmatch(code):
            continue
        if event == '1033' and data[3] in ('0', '3010', '1641'):
            tx = active.get(code)
            source = _client(*tx) if tx and tx[1] <= when else ''
            results[code] = (_text(data[0]), source)
        else:
            results[code] = None
    return results


def _product(label):
    return re.sub(r'\s+v?\d+(?:\.\d+)+$', '', label.casefold())


class Changes:
    """Only commit additions that survive a second good sample of their source."""
    def __init__(self):
        self.snapshots = {}
        self.pending = {}
        self.recent = {}

    def update(self, source, rows, now):
        old = self.snapshots.get(source)
        self.snapshots[source] = rows
        if old is None:
            return []
        kind = source[0]
        changes = []
        self.recent = {k: t for k, t in self.recent.items() if now - t < 120}
        for key, label in old.items():
            if label and key not in rows:
                self.recent[source, key] = now
                if kind == _INSTALL:
                    self.recent[source, _product(label)] = now
        products = {_product(v) for v in old.values() if v} if kind == _INSTALL else set()
        pending = self.pending.pop(source, {})
        for key, label in rows.items():
            if not label:
                continue
            if key in pending:
                if kind != _INSTALL or (source, _product(label)) not in self.recent:
                    changes.append((kind, key, label, pending[key]))
            elif key not in old and (source, key) not in self.recent:
                if kind != _INSTALL or (_product(label) not in products and (source, _product(label)) not in self.recent):
                    self.pending.setdefault(source, {})[key] = now
        return changes


def _messages(changes, since, records=None):
    evidence = {}
    if any(kind == _INSTALL and _GUID.fullmatch(key) for kind, key, *_ in changes):
        try:
            evidence = _evidence(_msi_records(), since)
        except Exception:
            pass  # Registry additions are still useful without Application log access.
    for kind, key, label, _ in changes:
        if kind != _INSTALL:
            yield f'新增自启动项（{kind}）：{label}'
            continue
        if key not in evidence or (evidence[key] and evidence[key][0] != label):
            line = f'新增软件安装登记：{label}'
        elif evidence[key]:
            source = evidence[key][1]
            line = f'{label} 已安装' + (f'，MSI 发起进程：{source}' if source else '')
        else:
            continue
        if records is not None:
            records[line] = {_product(label)}
            if _GUID.fullmatch(key):
                records[line].add(key)
        yield line


def _collect(state, now, stop, *, sid=None, token=None):
    changes = []

    def sample(source, read, *args):
        if stop.is_set():
            return
        try:
            rows = read(*args, state.snapshots.get(source, {}))
        except Exception:
            return  # Keep this source's last known state on transient errors.
        changes.extend(state.update(source, rows, now))

    if sid is None:
        root, prefix = reg.HKEY_LOCAL_MACHINE, ''
        sample(('自动服务',), _registry, root, r'SYSTEM\CurrentControlSet\Services', 0, '自动服务')
        sample(('启动文件夹',), _startup, 24, 0)  # CSIDL_COMMON_STARTUP
        sample(('开机或登录计划任务',), _tasks)
    else:
        if not token:
            return []
        root, prefix = reg.HKEY_USERS, sid + '\\'
        sample(('启动文件夹',), _startup, 7, token)  # CSIDL_STARTUP, never SYSTEM
    for view in (reg.KEY_WOW64_64KEY, reg.KEY_WOW64_32KEY):
        for kind, suffix in ((_INSTALL, 'Uninstall'), ('Run', 'Run'), ('RunOnce', 'RunOnce')):
            sample((kind, view), _registry, root, prefix + _CURRENT + suffix, view, kind)
    return changes


def _active():
    """Only a unique, verified interactive logon may receive a notification."""
    return _active_status()[0]


def _active_status():
    import win32ts as wts
    import win32security as security
    from .process_pause import _token_identity

    sessions = [row['SessionId'] for row in wts.WTSEnumerateSessions(wts.WTS_CURRENT_SERVER_HANDLE)
                if row['State'] == wts.WTSActive and 0 < row['SessionId'] < 0xffffffff]
    if len(sessions) != 1:
        return None, '未通知：存在多个活动会话' if sessions else '未通知：无活动会话'
    with closing(wts.WTSQueryUserToken(sessions[0])) as token:
        sid, session, auth = _token_identity(token, security)
        if (session == sessions[0] and sid.startswith(('S-1-5-21-', 'S-1-12-1-'))
                and type(auth) is int and auth not in (0, 0x3e4, 0x3e5, 0x3e7)):
            return (sid, session, auth), None
    return None, '未通知：活动会话身份核验未通过'


def _recipient():
    try:
        return _active_status()
    except Exception as exc:
        from .notifier import _diagnosis
        return None, f'未通知：活动会话身份读取失败（{_diagnosis(exc)}）'


def _user_rows(identity, state, now, stop):
    import win32ts as wts
    import win32security as security
    from .process_pause import _token_identity

    with closing(wts.WTSQueryUserToken(identity[1])) as token:
        if _token_identity(token, security) != identity:
            raise _SessionChanged
        # Never resolve a user's redirected folders with the service's access rights.
        security.ImpersonateLoggedOnUser(token)
        try:
            return _collect(state, now, stop, sid=identity[0], token=token)
        finally:
            try:
                security.RevertToSelf()
            except Exception as exc:
                raise _IdentityLost from exc


class _SessionChanged(RuntimeError):
    pass


class _IdentityLost(RuntimeError):
    pass


_SENT = '已提交 Windows 会话通知'
_TOAST = '已提交 Windows Toast 通知'


def _notify(identity, text, *, title='VirusWise · 软件变更', warning=False, report=None):
    if not identity or not identity[1]:
        return '未通知：无法归属交互账户（非交互会话）'
    from .notifier import Level, service_notice
    current, reason = _recipient()
    if current != identity:
        return reason or '未通知：无法归属当前活动账户或登录会话已变化'

    def fallback():
        current, reason = _recipient()
        if current != identity:
            return reason or '未通知：会话已变化'
        return _message_box(identity[1], title, text, warning)

    level = Level.WARNING if warning else Level.INFO
    result = service_notice(identity, title, text, level, fallback, report)
    return _TOAST if result == 'Toast' else result


def _message_box(session, title, text, warning):
    send = ctypes.WinDLL('wtsapi32', use_last_error=True).WTSSendMessageW
    send.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, w.DWORD, w.LPWSTR, w.DWORD,
                     w.DWORD, w.DWORD, ctypes.POINTER(w.DWORD), w.BOOL]
    send.restype = w.BOOL
    response = w.DWORD()
    if send(None, session, title, len(title.encode('utf-16-le')), text, len(text.encode('utf-16-le')),
            0x30 if warning else 0x40, 8, ctypes.byref(response), False):
        return _SENT
    return f'通知失败（Windows {ctypes.get_last_error()}）'


def _publish(lines, log, identity, skip=None, *, body=None, **options):
    lines = list(dict.fromkeys(lines))
    if not lines:
        return
    message = '\n'.join(lines[:3])
    if len(lines) > 3:
        message += f'\n共 {len(lines)} 项，详情见安全日志。'
    diagnostics = []
    try:
        result = skip or _notify(identity, body or message, report=diagnostics.append, **options)
    except Exception as exc:
        from .notifier import _diagnosis
        result = f'通知失败：{_diagnosis(exc)}'
    detail = '；'.join([*diagnostics, result])
    if not skip and len(lines) > 1 and result in (_SENT, _TOAST):
        detail += f'（已合并通知，共 {len(lines)} 项）'
    for line in lines:
        log(f'VirusWise: [安全事件] id=software-{uuid4().hex} {line.replace("·", "・")} · 仅提醒，不拦截 · {detail}')
    return result in (_SENT, _TOAST)


def _watch(stop, log, awareness=None):
    import pythoncom
    pythoncom.CoInitialize()
    try:
        machine, user, identity = Changes(), Changes(), None
        since = time.time()
        while not stop.is_set():
            now = time.time()
            changes = _collect(machine, now, stop)
            current, skip = _recipient()
            if current != identity:
                identity, user = current, Changes()
            try:
                if identity and not stop.is_set():
                    changes.extend(_user_rows(identity, user, now, stop))
            except _IdentityLost:
                return  # Terminate the worker; do not run another operation as this user.
            except _SessionChanged:
                skip = '未通知：会话已变化'
                identity, user = None, Changes()
            except Exception as exc:
                from .notifier import _diagnosis
                skip = f'未通知：用户会话采样失败（{_diagnosis(exc)}）'
                identity, user = None, Changes()
            if awareness:
                awareness.snapshot(identity, (
                    _product(label) for state in (machine, user)
                    for source, rows in state.snapshots.items() if source[0] == _INSTALL
                    for label in rows.values() if label))
            if changes and not stop.is_set():
                records = {}
                lines = list(_messages(changes, max(since, now - 60), records))
                if not stop.is_set():
                    if awareness and records:
                        awareness.registrations(identity, lines, records,
                                                lambda batch, merged: _publish(batch, log, identity, skip or merged))
                    else:
                        _publish(lines, log, identity, skip)
            stop.wait(8)
    finally:
        pythoncom.CoUninitialize()


class _Monitor:
    def __init__(self, log):
        self.stop = threading.Event()
        self.worker = self.submit = awareness = None
        try:
            from .install_awareness import Awareness

            def publish(owner, details, update, warning):
                return _publish(['；'.join(details)], log, owner,
                                '常规更新，仅记录' if update else None,
                                body='\n'.join(details) + '\n\n仅提醒，不拦截。',
                                title='VirusWise · 安装感知', warning=warning)

            awareness = Awareness(self.stop, publish)
            worker = threading.Thread(target=awareness.run, name="service-install-awareness", daemon=True)
            worker.start()
            self.worker, self.submit = worker, awareness.submit
        except Exception:
            awareness = None
            # Optional fast path: the existing watcher must still start.
            self.worker = self.submit = None
        self.thread = threading.Thread(target=_watch, args=(self.stop, log, awareness),
                                       name='service-software-changes', daemon=True)
        try:
            self.thread.start()
        except Exception:
            self.stop.set()
            raise

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)
        if self.worker:
            self.worker.join(timeout=2)


def start_service_changes(log):
    return _Monitor(log)
