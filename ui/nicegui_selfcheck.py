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


@dataclass(frozen=True)
class Protection:
    level: str
    title: str
    detail: str
    issues: tuple
    pending: tuple
    available: tuple


def file_modes(state):
    base, _, source = state.partition('_etw_')
    phase, _, suffix = source.partition('_')
    flags, _, extra = suffix.partition('_')
    live = base == 'observing' and phase in ('running', 'degraded', 'audit', 'blocked')
    confirmed = flags if live and flags in ('d', 'm', 'dm') else ''
    return confirmed, flags == 'off', flags == 'pending' or extra == 'pending'


def protection(service, local, complete):
    rows = service + local
    issues = tuple(r for r in rows if r.state == 'issue')
    pending = tuple(r for r in rows if r.state == 'unknown')
    available = tuple(r.name for r in service if r.state == 'ok' and r.name in (
        'PowerShell 规则', '批量删除', '批量修改', '进程监控', '文件监控'))
    counts = '，'.join(s for s in (f'{len(issues)} 项异常' if issues else '',
                                   f'{len(pending)} 项待确认' if pending else '') if s)
    if issues:
        level, title = 'error', '部分保护出现异常'
    elif not complete:
        return Protection('neutral', '正在检查保护状态', '正在核对防御服务和本地组件。', issues, pending, available)
    elif service and all(r.state == 'off' for r in service):
        return Protection('neutral', '主动防御未开启', service[0].text, issues, pending, available)
    elif pending or not available:
        level, title = 'warning', '部分保护需要确认'
    else:
        level, title = 'ok', '保护已生效'
    primary = issues or pending
    detail = counts + ' · ' + primary[0].name + '：' + primary[0].text if primary else ''
    if available:
        suffix = ('仍可用：' if primary else '已确认可用：') + '、'.join(available)
        detail = ' · '.join(filter(None, (detail, suffix)))
    return Protection(level, title, detail or '暂未确认可用的保护能力', issues, pending, available)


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
    file_state = result.get("file_state") or ""
    flags, off, partial = file_modes(file_state)
    if result.get("ready") is True and result.get("readiness") == "powershell":
        rows.append(Check("PowerShell 规则", "服务已准备好", "ok"))
    if result.get("ready") is True and result.get("baseline_source") == "protected_boot":
        rows.append(Check("防御白名单", "开机名单已验证", "ok"))
    elif flags:
        rows.append(Check("防御白名单", "文件保护已核验名单", "ok"))
    else:
        rows.append(Check("防御白名单", "尚未确认服务载入的名单"))
        if not file_state and result.get("readiness") == "unconfirmed":
            rows.append(Check("批量暂停", "未确认授权。若升级后只观察，请在主动防御页停止服务，再用已核实的名单启动"))
    process = result.get("process_state")
    if process == "failed":
        rows.append(Check("进程监控", "后台监控失败", "issue"))
    elif process == "monitoring":
        rows.append(Check("进程监控", "正在监控", "ok"))
    else:
        rows.append(Check("进程监控", "尚未收到监控状态"))
    base, _, source = file_state.partition("_etw_")
    phase = source.partition("_")[0]
    if base == "disabled":
        rows.append(Check("文件监控", "未启用", "off"))
        return rows
    if base in ("failed", "interrupted") or phase == "degraded":
        affected = {"xd": "删除监控", "xm": "修改监控", "xdm": "删除和修改监控"}
        name = affected.get(source.rsplit("_", 1)[-1], "文件监控")
        rows.append(Check(name, "启动失败" if base == "failed" else "采集中断或部分功能受限", "issue"))
    elif phase == "blocked":
        rows.append(Check("文件处置", "关键审计失败，相关处置已停用", "issue"))
    elif base == "observing" and phase in ("running", "audit"):
        rows.append(Check("文件监控", "正在监控", "ok"))
        if phase == "audit":
            rows.append(Check("安全日志", "部分审计记录缺失"))
    else:
        rows.append(Check("文件监控", "暂未取得有效监控状态"))
    for key, label in (("d", "批量删除"), ("m", "批量修改")):
        if key in flags:
            rows.append(Check(label, "可暂停", "ok"))
    if off:
        rows.append(Check("批量暂停", "仅观察，未启用自动处置", "off"))
    elif phase == "degraded" and not flags and base == "observing":
        rows.append(Check("批量暂停", "没有确认可用的通道，请核对采集和授权"))
    elif (partial or not flags) and phase not in ("blocked", "degraded") and base == "observing":
        rows.append(Check("批量暂停", "部分能力未确认，请核对范围与授权"))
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
        return Check("Windows 通知设置", "未发现关闭设置，实际送达取决于系统", "ok")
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
        rows.append(Check("浏览器扩展接收端", "接收端已就绪，实际连接请在扩展中测试", "ok"))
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
        if state == "stopped" and result.get("service_exit_code") not in (None, 0, 1077):
            suspected = None  # A confirmed failure does not need two samples.
        if suspected and suspected != self.pending:
            self.pending = suspected
            self.service = [Check("防御服务", "状态已变化，正在复核")]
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
        self._render()

    def _render(self):
        rows = self.service + self.local
        status = protection(self.service, self.local, bool(self.since))
        issues = [r.name for r in status.issues]
        self.summary.set_text(status.title)
        self.desktop.publish_protection(status)
        badges = {"ok": "正常", "unknown": "待确认", "off": "未启用", "issue": "异常"}
        self.detail.set_text("本地自检 · " + self.since + "\n" + "\n".join(
            f"{badges[r.state]}　{r.name}：{r.text}" for r in rows))
        # Unavailable evidence never re-arms the same alert.
        self.warned.difference_update(r.name for r in rows if r.state in ("ok", "off"))
        if self.since and set(issues) - self.warned:
            self.warned.update(issues)
            self.panel.open()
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
            self.local = [Check("本地自检", "自检未完成，请稍后重试")]
            self.since = strftime("%H:%M:%S")
            self._render()
        finally:
            cancel.set()
            self.busy = False
            if not desk._stopping:
                self.button.enable()
