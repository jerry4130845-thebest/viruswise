"""Read-only home diagnostics. Unknown and optional features are never alarms."""
import asyncio
from dataclasses import dataclass
from threading import Event
from time import strftime

from nicegui import ui


@dataclass(frozen=True)
class Check:
    name: str
    text: str
    state: str = "unknown"


def service_checks(result, changed=None):
    state = result.get("service_state")
    if changed:
        return [Check("防御服务", changed, "issue")]
    if result.get("code") == "not_installed":
        return [Check("防御服务", "未安装，可在设置中安装", "off")]
    if result.get("ok") is not True:
        return [Check("防御服务", "暂时无法查询 Windows 服务")]
    if result.get("deployment_matches") is not True:
        return [Check("服务归属", "服务指向其他安装" if result.get("deployment_matches") is False
                      else "无法核实服务路径")]
    if result.get("startup_mode") == "disabled" and state != "running":
        return [Check("防御服务", "已禁用", "off")]
    if state == "stopped":
        if result.get("service_exit_code") not in (None, 0, 1077):
            return [Check("防御服务", "服务异常退出，请检查设置", "issue")]
        return [Check("防御服务", "当前未运行", "off")]
    if state != "running" or result.get("readiness") == "delay_waiting":
        return [Check("防御服务", "等待防护启动" if state in ("running", "start_pending") else "状态变化中")]
    rows = [Check("防御服务", "当前安装的服务正在运行", "ok")]
    if result.get("ready") is True and result.get("baseline_source") == "protected_boot":
        rows.append(Check("防御白名单", "开机名单已验证", "ok"))
    elif result.get("file_guard_active"):
        rows.append(Check("防御白名单", "文件保护已核验名单", "ok"))
    else:
        rows.append(Check("防御白名单", "尚未确认服务载入的名单"))
    process = result.get("process_state")
    if process == "failed":
        rows.append(Check("进程监控", "后台监控失败", "issue"))
    elif process == "monitoring":
        rows.append(Check("进程监控", "正在监控", "ok"))
    elif result.get("ready") and result.get("readiness") == "powershell":
        rows.append(Check("进程监控", "PowerShell 规则已就绪", "ok"))
    else:
        rows.append(Check("进程监控", "尚未收到监控状态"))
    base, _, source = (result.get("file_state") or "").partition("_etw_")
    if base == "disabled":
        rows.append(Check("文件监控", "未启用", "off"))
    elif base in ("failed", "interrupted") or source.startswith("degraded"):
        rows.append(Check("文件监控", "监控中断或部分功能受限", "issue"))
    elif base == "observing":
        rows.append(Check("文件监控", "正在监控", "ok"))
    else:
        rows.append(Check("文件监控", "未取得活动记录"))
    if result.get("file_guard_active"):
        rows.append(Check("批量暂停", "可暂停" + result["file_guard_active"], "ok"))
    elif base != "disabled":
        rows.append(Check("批量暂停", "未确认可用，请核对保护范围与授权"))
    return rows


def notification_check():
    """Read opt-out flags only. Calling the Toast registration path would write HKCU."""
    try:
        import winreg
        from core.windows_toast import _suffix
        keys = ((r"Software\Microsoft\Windows\CurrentVersion\PushNotifications", "ToastEnabled"),
                (r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\VirusWise.Desktop." + _suffix(),
                 "Enabled"))
        for path, field in keys:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
                    if winreg.QueryValueEx(key, field) == (0, winreg.REG_DWORD):
                        return Check("Windows 通知", "已关闭，可在 Windows 设置中开启", "off")
            except FileNotFoundError:
                continue
        return Check("Windows 通知", "未发现关闭设置，实际送达取决于系统")
    except (ImportError, OSError):
        return Check("Windows 通知", "无法读取通知设置")


def local_checks(engine, browser, privacy, popup):
    rows = []
    if engine in ("ready", "files_found"):
        rows.append(Check("ClamAV 病毒库", "已找到引擎与病毒库文件，扫描时验证", "ok"))
    elif engine == "database_missing":
        rows.append(Check("ClamAV 病毒库", "文件不完整，请在扫描页准备病毒库", "issue"))
    elif engine == "missing":
        rows.append(Check("ClamAV 病毒库", "未找到完整引擎，可在扫描页部署", "off"))
    else:
        rows.append(Check("ClamAV 病毒库", "暂无法核实本地文件"))
    for device, label in (("microphone", "麦克风提醒"), ("webcam", "摄像头提醒"), ("popup", "防御弹窗")):
        state = popup if device == "popup" else privacy.get(device)
        text, status = {"active": ("监测可用" if device != "popup" else "桌面提醒已启动", "ok"),
                        "failed": ("暂不可用，请查看会话日志", "issue"),
                        "disabled": ("未启用", "off")}.get(state, ("尚未确认", "unknown"))
        rows.append(Check(label, text, status))
    if browser == "receiving":
        rows.append(Check("浏览器扩展", "接收端已就绪，实际连接请在扩展中测试"))
    elif browser == "unbound":
        rows.append(Check("浏览器扩展", "未配置助手", "off"))
    else:
        rows.append(Check("浏览器扩展", "暂未确认连接"))
    return rows


def _toast(names):
    from core.windows_toast import show
    from utils.logging import main_log
    try:
        if show("VirusWise · 自检发现异常", "、".join(names) + "需要注意。打开主页查看自检详情。", True, "home"):
            return
    except Exception:
        pass
    main_log("自检通知未能送达，请在首页查看结果。")


class HomeCheck:
    def __init__(self, desktop):
        self.desktop = desktop
        self.busy = self.started = False
        self.local = []
        self.service = [Check("防御服务", "等待后台查询")]
        self.warned = set()
        self.changed = None
        self.last_good = False
        self.pending = None
        self.since = ""
        self.worker = None
        with ui.card().classes("vw-card w-full gap-1"):
            with ui.row().classes("w-full justify-between items-center gap-1"):
                self.summary = ui.label("准备自检…").classes("font-semibold").props("role=status")
                self.button = ui.button("重新自检", icon="refresh", on_click=self.run).props("flat rounded no-caps")
            self.panel = ui.expansion("自检详情", icon="fact_check").classes("w-full")
            with self.panel:
                self.detail = ui.label().classes("whitespace-pre-line vw-muted text-sm leading-loose")
        ui.timer(2.5, self.start, once=True)

    async def start(self):
        if not self.started:
            await self.run(initial=True)

    def observe(self, result, intent=None):
        """Only flag confirmed changes after two matching samples of this installation."""
        if intent in ("stop", "uninstall", "install"):
            self.last_good = False
            self.changed = self.pending = None
        state = result.get("service_state")
        suspected = None
        if self.last_good:
            if result.get("code") == "not_installed":
                suspected = "原有服务已找不到，请核对安装"
            elif result.get("ok") is True:
                if result.get("deployment_matches") is False:
                    suspected = "服务路径已变化，请核对安装"
                elif result.get("deployment_matches") is True:
                    if result.get("startup_mode") == "disabled":
                        suspected = "原有服务已被禁用"
                    elif state == "stopped":
                        suspected = "服务已停止，请检查防护状态"
        if suspected and suspected != self.pending:
            self.pending = suspected
            self.service = [Check("防御服务", "状态已变化，正在复核")]
            if self.since and not self.busy:
                self._render()
            return
        self.pending = suspected
        if suspected:
            self.changed = suspected
        elif (result.get("ok") and result.get("deployment_matches") and state == "running"
              and result.get("startup_mode") != "disabled" and result.get("readiness") != "delay_waiting"):
            self.last_good = True
            self.changed = None
        self.service = service_checks(result, self.changed)
        if self.since and not self.busy:
            self._render()

    def _render(self):
        rows = self.service + self.local
        issues = [r.name for r in rows if r.state == "issue"]
        unknown = sum(r.state == "unknown" for r in rows)
        title = f"自检发现 {len(issues)} 项异常" if issues else "自检完成，未发现异常"
        if unknown:
            title += f" · {unknown} 项待确认"
        self.summary.set_text(title)
        badges = {"ok": "正常", "unknown": "待确认", "off": "未启用", "issue": "异常"}
        self.detail.set_text("本地自检 · " + self.since + "\n" + "\n".join(
            f"{badges[r.state]}　{r.name}：{r.text}" for r in rows))
        # Unavailable evidence never re-arms the same alert.
        self.warned.difference_update(r.name for r in rows if r.state in ("ok", "off"))
        if set(issues) - self.warned:
            self.warned.update(issues)
            self.panel.open()
            from utils.logging import main_log
            main_log("自检异常：" + "、".join(issues))
            self.notice_task = asyncio.create_task(asyncio.to_thread(_toast, issues))

    async def run(self, *, initial=False):
        desk = self.desktop
        if self.busy or desk._stopping or (self.worker and not self.worker.done()):
            return
        self.busy = self.started = True
        self.button.disable()
        self.summary.set_text("正在自检…")
        cancel = Event()
        try:
            scan = desk._scan
            engine = getattr(scan, "_engine_status", None)
            repeat = not initial and not desk._restricted_reason and scan and not scan.busy and engine != "checking"

            def inspect_local():
                from ui.nicegui_scan import _run_startup_probe
                current = (_run_startup_probe(cancel) or {}).get("status") if repeat else engine
                return current, notification_check()

            self.worker = asyncio.create_task(asyncio.to_thread(inspect_local))
            try:
                status, notice = await asyncio.wait_for(asyncio.shield(self.worker), 4)
            except Exception:
                status, notice = None, Check("Windows 通知", "暂无法核实")
            if not desk._stopping:
                await desk._poll_service_log()
            if desk._stopping:
                return
            privacy = {}
            popup = "disabled" if desk._restricted_reason else "unknown"
            if desk._privacy_monitor is not None:
                privacy = desk._privacy_monitor.health()
            if desk._service_alerts is not None:
                popup = desk._service_alerts.health()
            self.local = local_checks(status, getattr(desk._downloads, "_state", None), privacy, popup) + [notice]
            self.since = strftime("%H:%M:%S")
            self._render()
            if not initial:
                self.panel.open()
        except Exception:
            self.summary.set_text("自检未完成，请稍后重试。")
        finally:
            cancel.set()
            self.busy = False
            if not desk._stopping:
                self.button.enable()
