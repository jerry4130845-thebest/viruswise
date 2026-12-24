"""Desktop-only, read-only snapshots. No persistent baseline or SCM control rights."""

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import stat
import sys
import threading
import xml.etree.ElementTree as ET

from core.defense_control import SERVICE_NAME, recovery_status


_DISPLAY = "VirusWise Active Defense Service"
_STATES = {1: "已停止", 2: "正在启动", 3: "正在停止", 4: "运行中（仅 SCM 状态）",
           5: "正在继续", 6: "正在暂停", 7: "已暂停"}
_MAX_HASH = 8 * 1024 * 1024
_SENSITIVE = ("System32/drivers/etc/hosts", "System32/winload.efi",
              "Boot/EFI/bootmgfw.efi", "System32/ntoskrnl.exe")


def _service():
    import win32service as scm

    with ExitStack() as stack:
        manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
        stack.callback(scm.CloseServiceHandle, manager)
        try:
            handle = scm.OpenService(manager, SERVICE_NAME, scm.SERVICE_QUERY_STATUS)
        except Exception as exc:
            if getattr(exc, "winerror", None) == 1060:
                return "未安装", False
            raise
        stack.callback(scm.CloseServiceHandle, handle)
        state = scm.QueryServiceStatus(handle)[1]
        label = _STATES.get(state, "状态未知")
        running = state == 4 if state in _STATES else None
        return label, running


def _recovery():
    policy = recovery_status()
    enabled = policy.get("recovery_enabled")
    if policy.get("ok") is True and type(enabled) is bool:
        return ("已配置故障重启" if enabled else "未配置故障重启"), enabled
    if policy.get("code") == "custom_recovery":
        return "已有自定义恢复策略", None
    if policy.get("code") == "deployment_mismatch":
        return "服务与当前部署不匹配", None
    return "恢复配置不可读", None


def _exits():
    """Only SCM crash records for our service. Do not interpret normal stops as crashes."""
    import win32evtlog as log

    query = ("*[System[Provider[@Name='Service Control Manager'] and "
             "(EventID=7031 or EventID=7034)] and EventData["
             f"Data='{_DISPLAY}' or Data='{SERVICE_NAME}']]")
    with ExitStack() as stack:
        flags = log.EvtQueryChannelPath | log.EvtQueryReverseDirection
        result = log.EvtQuery("System", flags, query)
        stack.callback(result.Close)
        try:
            batch = log.EvtNext(result, 32, 500) or ()
        except Exception as exc:
            if getattr(exc, "winerror", None) == 259:
                return []
            raise
        for event in batch:
            stack.callback(event.Close)
        records = []
        for event in reversed(batch):
            xml = ET.fromstring(log.EvtRender(event, log.EvtRenderEventXml))
            system = xml.find("{*}System")
            code = int(system.findtext("{*}EventID"))
            name = xml.findtext("{*}EventData/{*}Data")
            if code in (7031, 7034) and name in (_DISPLAY, SERVICE_NAME):
                records.append((int(system.findtext("{*}EventRecordID")),
                                system.find("{*}TimeCreated").get("SystemTime"), code))
        return records


def _programs():
    if getattr(sys, "frozen", False):
        root = Path(sys.executable).parent
        return (root / "VirusWise.exe", root / "VirusWiseLauncher.exe")
    root = Path(__file__).absolute().parent.parent
    return (root / "main.py", root / "core/active_defense.py", root / "core/defense_control.py")


def _metadata(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _snapshot(path, program):
    """Sensitive OS files: metadata only. Hash only bounded, regular program files."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ("missing",)
    if (not stat.S_ISREG(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        return ("unexpected",)
    metadata = _metadata(info)
    if not program or info.st_size > _MAX_HASH or info.st_nlink != 1:
        return ("metadata", metadata)
    digest = hashlib.sha256()
    with path.open("rb", buffering=0) as handle:
        if _metadata(os.fstat(handle.fileno())) != metadata:
            raise OSError("Changed before read")
        remaining = info.st_size
        while remaining:
            block = handle.read(min(remaining, 131072))
            if not block:
                raise OSError("Short read")
            remaining -= len(block)
            digest.update(block)
        if _metadata(os.fstat(handle.fileno())) != metadata:
            raise OSError("Changed during read")
    return ("hash", metadata, digest.digest())


class ProtectionHealth:
    """One instance per desktop session. Call poll() on a worker, not the UI loop."""

    def __init__(self):
        self._lock = threading.Lock()
        self._baseline = {}
        self._last = {}
        self._records = None
        self._state = None

    def _files(self, kind, paths, events):
        changed = missing = unknown = hashed = 0
        program = kind == "integrity"
        title = "程序组件" if program else "敏感对象"
        for path in paths:
            try:
                now = _snapshot(path, program)
            except OSError:
                unknown += 1
                continue
            first = self._baseline.setdefault(path, now)
            old = self._last.get(path, now)
            self._last[path] = now
            if now != old:
                detail = {"missing": "已缺失", "unexpected": "类型异常"}.get(now[0], "发生变化")
                if now == first:
                    detail = "恢复至会话基线"
                events.append(dict(kind=kind, message=f"{title} {path.name} {detail}（只读观察）"))
            changed += now != first
            hashed += now[0] == "hash"
            missing += now[0] == "missing"
            unknown += now[0] == "unexpected"
        scope = f"哈希 {hashed}/{len(paths)}，其余仅元数据" if program else "仅元数据"
        return f"{scope}；变化 {changed}，缺失 {missing}，未知 {unknown}"

    def _history(self, events):
        records = _exits()
        if self._records is not None:
            for number, when, code in records:
                if (number, when, code) not in self._records:
                    events.append(dict(kind="service_exit", message=
                                       f"主动防御服务异常退出（SCM {code}，记录 {number}，{when}）"))
        self._records = set(records)
        if not records:
            return "未查到服务异常退出记录"
        _, when, code = records[-1]
        return f"最近异常退出：{when}（SCM {code}）"

    def poll(self):
        with self._lock:
            events = []
            try:
                service, running = _service()
            except Exception:
                service, running = "服务状态不可读", None
            recovery, enabled = ("不适用", None) if service == "未安装" else _recovery()
            if running is not None:
                if self._state is not None and service != self._state:
                    events.append(dict(kind="service_state", message=f"主动防御服务：{self._state} → {service}"))
                self._state = service
            try:
                event_log = self._history(events)
            except Exception:
                event_log = "系统事件日志不可读"
            integrity = self._files("integrity", _programs(), events)
            try:
                import win32api
                root = Path(win32api.GetWindowsDirectory())
                sensitive = self._files("sensitive", [root / p for p in _SENSITIVE], events)
            except Exception:
                sensitive = "系统对象不可读"
            return dict(service=service, running=running, recovery=recovery, recovery_enabled=enabled,
                        integrity=integrity, sensitive=sensitive, event_log=event_log, events=events,
                        baseline="仅会话基线：各项首次可读快照，不验证来源可信性，不拦截操作。")
