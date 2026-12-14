"""Read-only, desktop-lifetime software and startup change notifications."""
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


def _startup(folder):
    from win32com.shell import shell
    path = shell.SHGetFolderPath(0, folder, 0, 0)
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


def _messages(changes, since):
    evidence = {}
    if any(kind == _INSTALL and _GUID.fullmatch(key) for kind, key, *_ in changes):
        try:
            evidence = _evidence(_msi_records(), since)
        except Exception:
            pass  # Registry additions are still useful without Application log access.
    for kind, key, label, _ in changes:
        if kind != _INSTALL:
            yield f'新增自启动项（{kind}）：{label}'
        elif key not in evidence or (evidence[key] and evidence[key][0] != label):
            yield f'新增软件安装登记：{label}'
        elif evidence[key]:
            source = evidence[key][1]
            yield f'{label} 已安装' + (f' · MSI 发起进程：{source}' if source else '')


def _collect(state, now, stop):
    changes = []

    def sample(source, read, *args):
        if stop.is_set():
            return
        try:
            rows = read(*args, state.snapshots.get(source, {}))
        except Exception:
            return  # Keep this source's last known state on transient errors.
        changes.extend(state.update(source, rows, now))

    for root in (reg.HKEY_CURRENT_USER, reg.HKEY_LOCAL_MACHINE):
        for view in (reg.KEY_WOW64_64KEY, reg.KEY_WOW64_32KEY):
            for kind, suffix in ((_INSTALL, 'Uninstall'), ('Run', 'Run'), ('RunOnce', 'RunOnce')):
                sample((kind, root, view), _registry, root, _CURRENT + suffix, view, kind)
    sample(('自动服务',), _registry, reg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services', 0, '自动服务')
    for folder in (7, 24):  # CSIDL_STARTUP / CSIDL_COMMON_STARTUP
        sample(('启动文件夹', folder), lambda f, _: _startup(f), folder)
    sample(('开机或登录计划任务',), _tasks)
    return changes


def _publish(lines, log, notify):
    lines = list(dict.fromkeys(lines))
    if not lines:
        return
    for line in lines:
        log('软件变更 · ' + line)
    try:
        notify(lines[0] if len(lines) == 1 else f'检测到 {len(lines)} 项软件或自启动变更，详情见主日志。')
    except Exception:
        log('软件变更 · Windows 通知不可用，请查看主日志。')


def watch(stop: threading.Event, log, notify):
    import pythoncom
    pythoncom.CoInitialize()
    try:
        state = Changes()
        since = time.time()
        while not stop.is_set():
            changes = _collect(state, time.time(), stop)
            lines = list(_messages(changes, max(since, time.time() - 60)))
            if not stop.is_set():
                _publish(lines, log, notify)
            stop.wait(8)
    finally:
        pythoncom.CoUninitialize()
