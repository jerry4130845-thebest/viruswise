"""Recovery acceptance: authenticated read-only probes; no service control."""
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import ntpath
import re
import sys
import tempfile
import time
from xml.etree import ElementTree as ET


def instance(info):
    if info.get("ok") is not True or info.get("service_state") != "running":
        return None
    from core.service_readiness import _creation_time
    import win32api
    import ctypes as c
    import win32service as scm
    from core.defense_control import SERVICE_NAME, _deployment_config
    pid = info["process_id"]
    with ExitStack() as stack:
        proc = win32api.OpenProcess(0x1000, False, pid)
        stack.callback(proc.Close)
        size = c.c_ulong(32768)
        buf = c.create_unicode_buffer(size.value)
        query = c.WinDLL("kernel32").QueryFullProcessImageNameW
        if not query(c.c_void_p(int(proc)), 0, buf, c.byref(size)):
            return None
        image = buf.value
        if ntpath.basename(image).lower() != "viruswise.exe":
            return None
        manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
        stack.callback(scm.CloseServiceHandle, manager)
        handle = scm.OpenService(manager, SERVICE_NAME, scm.SERVICE_QUERY_CONFIG | scm.SERVICE_QUERY_STATUS)
        stack.callback(scm.CloseServiceHandle, handle)
        _deployment_config(scm, handle, chr(34) + image + chr(34) + " --service")
        created = _creation_time(pid)
        status = scm.QueryServiceStatusEx(handle)
        if status["CurrentState"] == scm.SERVICE_RUNNING and status["ProcessId"] == pid:
            return pid, created, ntpath.normcase(ntpath.normpath(image))


def probe():
    from core.defense_control import status_for_ui
    from core.defense_pause_protocol import desktop_defense_history
    info = status_for_ui()
    state = info.get("service_state") if info.get("ok") else info.get("code", "unknown")
    try:
        token = instance(info)
        if token:
            history = desktop_defense_history()
            latest = status_for_ui()
            if instance(latest) == token:
                return state, token, latest, history or {}
    except Exception:
        pass
    return state, None, {}, {}


def sample_event(xml, source, since, pid):
    from core.security_history import _row
    row = _row(xml, source)
    if not row or not row["action"].startswith("已暂停（阈值至回报 "):
        return None
    if not re.fullmatch(r"VWLab[.]exe（PID [0-9]+）(?:核心文件|批量)(?:修改|删除) [0-9]+ 个不同路径",
                        row["event"], re.IGNORECASE):
        return None
    system = ET.fromstring(xml).find("{*}System")
    when = datetime.fromisoformat(system.find("{*}TimeCreated").get("SystemTime").replace("Z", "+00:00"))
    origin = system.find("{*}Execution")
    if origin is not None and origin.get("ProcessID") not in (None, "0", str(pid)):
        return None
    if since <= when <= datetime.now(timezone.utc) and row["result"].startswith("已暂停，默认 30 秒"):
        return row["id"], row["event"]


def lab_hit(token, since):
    import win32evtlog as log
    source = "VirusWiseActiveDefense-" + hashlib.sha256(token[2].encode("utf-16-le")).hexdigest()[:16]
    query = f"*[System[Provider[@Name='{source}'] and EventID=255]]"
    with ExitStack() as stack:
        handle = log.EvtQuery("Application", log.EvtQueryChannelPath | log.EvtQueryReverseDirection, query)
        stack.callback(handle.Close)
        try:
            batch = log.EvtNext(handle, 64, 500) or ()
        except Exception as exc:
            if getattr(exc, "winerror", None) == 259:
                return None
            raise
        for event in batch:
            stack.callback(event.Close)
        for event in batch:
            hit = sample_event(log.EvtRender(event, log.EvtRenderEventXml), source, since, token[0])
            if hit:
                return hit


def checks(info, history):
    base, _, suffix = history.get("file_state", "").partition("_etw_")
    flags = {"running_d": "d", "running_m": "m", "running_dm": "dm"}.get(suffix, "") if base == "observing" else ""
    unavailable = base in ("failed", "disabled", "interrupted") or suffix.startswith(("degraded", "stopped"))
    boot = info.get("ready") is True and info.get("baseline_source") == "protected_boot" and info.get("readiness") == "powershell"
    return {
        "白名单已核验": "PASS" if boot or flags else "待确认",
        "进程监控": {"monitoring": "PASS", "failed": "FAIL"}.get(history.get("process_state"), "待确认"),
        "ETW 删除可处置": "PASS" if "d" in flags else "FAIL" if unavailable else "待确认",
        "ETW 修改可处置": "PASS" if "m" in flags else "FAIL" if unavailable else "待确认",
        "删改双项授权": "PASS" if flags == "dm" else "FAIL" if history else "待确认",
        "桌面历史通信": "PASS" if history else "待确认",
        "PowerShell 就绪": "PASS" if boot else "待确认",
    }


class Recovery:
    def __init__(self):
        self.previous = self.crash = self.last = None
        self.reset()

    def reset(self):
        self.crash = self.token = self.hit = self.since = None
        self.popup = False
        self.elapsed = None

    def feed(self, sample, crash, now, utc, log_ok=True, key="", lookup=lab_hit):
        state, token, info, history = sample
        lines = []
        if not log_ok or state in ("not_installed", "pending_delete"):
            if self.crash:
                lines.append("验收中断：服务注册或异常日志不可用。禁止开香槟。")
            self.reset()
            self.previous = None
        elif crash and self.previous:
            self.reset()
            self.crash = crash, self.previous
            self.started = now
            lines.append(f"SCM 异常退出 #{crash}，原 PID {self.previous[0]}。等待新实例及防护证据。")
        if token and log_ok:
            self.previous = token
        elif state == "stopped" and not self.crash:
            self.previous = None
        status = checks(info, history)
        fresh = False
        if self.crash:
            old = self.crash[1]
            fresh = bool(token and token[0] != old[0] and token[1] > old[1] and token[2] == old[2])
            if token and self.token and token != self.token:
                lines.append("实例再次变化，本轮证据作废。")
                self.reset()
                fresh = False
            if fresh and not self.token and now - self.started > 180:
                fresh = False
            if fresh and not self.token:
                self.token, self.since = token, utc
                self.elapsed = now - self.started
                lines.append(f"发现新实例 PID {token[0]}，距观察到异常 {self.elapsed:.1f} 秒（轮询估算）。")
        status = {"服务实例恢复": "PASS" if fresh else "等待" if self.crash else "未触发", **status}
        if fresh and not self.hit:
            try:
                self.hit = lookup(token, self.since)
                if self.hit:
                    lines.append(f"本轮挂起证据：{self.hit[1]}，事件 {self.hit[0]}。")
                    lines.append("若亲眼看到对应 VirusWise 桌面拦截窗口，请按 Y 确认；未看到按 N。")
            except Exception:
                status["应用日志"] = "不可读"
        elif fresh and self.hit and key in ("y", "n"):
            self.popup = key == "y"
            lines.append("人工确认：" + ("已看到对应窗口。" if self.popup else "未看到对应窗口。"))
        status["VWLab 实际挂起"] = "PASS" if fresh and self.hit else "待实测"
        status["桌面弹窗（人工）"] = "PASS" if fresh and self.popup else "待确认"
        view = (state, token, status, log_ok, history.get("file_state"))
        if view != self.last:
            self.last = view
            lines.append(f"服务={state}  PID={token[0] if token else '未核验'}  SCM 日志={'可读' if log_ok else '不可读'}  文件状态={history.get('file_state', '未取得')}")
            lines.extend(f"  {label}：{value}" for label, value in status.items())
            if fresh and not self.hit and status["删改双项授权"] == "PASS":
                lines.append("请在实验室对已纳入保护的自建测试文件做一次无害测试，等待真实挂起记录。")
        if self.crash:
            elapsed = now - self.started
            if elapsed > (600 if self.token else 180):
                lines.append("超时，未完整验收。禁止开香槟。")
                self.reset()
            elif all(v == "PASS" for v in status.values()):
                lines.append(f"🍾 开香槟！本轮各项通过。实例恢复约 {self.elapsed:.1f} 秒，含人工验收共 {elapsed:.1f} 秒；未判定恢复原因。")
                self.reset()
            elif lines:
                lines.append("尚未完整验收，禁止开香槟。")
        return lines


def main():
    import ctypes
    import msvcrt
    from core.protection_health import _exits
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    with ExitStack() as stack:
        try:
            log = stack.enter_context(tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix="VWLab-watch-", suffix=".log", delete=False))
        except OSError:
            log = None
        def report(text):
            nonlocal log
            row = f"{datetime.now().isoformat(timespec='seconds')} [实机只读] {text}"
            print(row, flush=True)
            if log is not None:
                try:
                    print(row, file=log, flush=True)
                except OSError:
                    log = None
                    print("日志写入失败，仅输出到控制台。", flush=True)
        location = str(Path(log.name)) if log is not None else "无法创建日志，仅控制台输出"
        report(f"日志：{location}。Ctrl+C 结束。不会停止、删除或启动服务。")
        if not ctypes.windll.shell32.IsUserAnAdmin():
            report("当前未提升权限，历史管道可能拒绝访问。完整验收需授权账户以管理员身份打开本观察器。")
        report("严格验收：只查询真实服务，收到新实例后的实验室挂起证据再确认窗口。")
        tracker = Recovery()
        seen = None
        last_check = datetime.now(timezone.utc)
        try:
            while True:
                start = datetime.now(timezone.utc)
                crash = None
                try:
                    records = _exits()
                    if seen is not None:
                        for row in records:
                            when = datetime.fromisoformat(row[1].replace("Z", "+00:00"))
                            if row not in seen and last_check <= when <= datetime.now(timezone.utc):
                                crash = row[0]
                    seen = set(records)
                except Exception:
                    if seen is not None or tracker.last is None:
                        report("系统事件日志不可用；暂停恢复判定。")
                    seen = None
                last_check = start
                key = ""
                if sys.stdin and sys.stdin.isatty() and msvcrt.kbhit():
                    key = msvcrt.getwch().lower()
                sample = probe()
                for message in tracker.feed(sample, crash, time.monotonic(), datetime.now(timezone.utc),
                                            log_ok=seen is not None, key=key):
                    report(message)
                if sys.argv[1:] == ["--once"]:
                    return
                time.sleep(2)
        except KeyboardInterrupt:
            report("已停止观察。")


if __name__ == "__main__":
    main()