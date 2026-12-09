# 文件作用：app：属于界面模块，提供本文件相关的功能。
import os, sys, time, threading, queue, hashlib, random, ctypes, zipfile
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
import math
import ntpath
import webbrowser
import tkinter as tk
from tkinter import messagebox, filedialog, simpledialog, ttk
from types import SimpleNamespace, MappingProxyType
from collections import deque
from uuid import uuid4
import customtkinter as ctk
import psutil
import requests
from utils.paths import BASE_DIR, DATA_DIR, QUARANTINE_DIR, WHITELIST_FILE, THEME_WARM_YELLOW
from utils.config import clamav_paths, load_config, save_clamav_paths, save_config
from updater import can_auto_update, prepare_update
from utils.update_checker import (REPOSITORY, UPDATE_CHECK_INTERVAL,
                                  UpdateCheckResult, check_for_updates,
                                  seconds_until_update_check)
from versions import CURRENT_VERSION
from utils.whitelist import load_whitelist, save_whitelist
from utils.hash import get_file_hash
from utils.quarantine import quarantine
from utils.risk import get_risk_level, SYSTEM_PROCESSES
from utils.signature import check_digital_signature
from utils.fake_log import is_fake_log
from utils.logging import clear_event_sink, main_log, set_event_sink
from core.notifier import notifier
from core.scoring import ProcessAnalyzer, ProcessScoreTracker
from core.active_defense import ActiveDefense, GuiWhitelistError
from ui.i18n import LANGUAGE_CONFIG_KEY, LANGUAGE_NAMES, normalize_locale, set_locale, t
from ui.theme import THEME_PRESETS, apply_startup_theme
from ui.tool_icons import tool_icon
from core.disk_health import ProcessWriteSampler, query_physical_disks
from core.temp_cleanup import apply_cleanup, preview_cleanup
from core.active_defense import TEMPORARY_ALLOWED, SUSPENDED_PROCS, suspended_lock, alerted_processes, alert_lock
from core.active_defense import ad_queue


BASE_URL = "https://www.virustotal.com/api/v3"
MAX_UPLOAD_SIZE = 30 * 1024 * 1024
API_KEY = ""

_DOWNLOAD_ROW_LIMIT = 50
_DOWNLOAD_POLL_MS = 200
_DOWNLOAD_STATES = {
    "connecting": ("正在连接…", "Connecting…"),
    "unbound": ("尚未绑定浏览器助手。请点本页的「测试连接」。", "Browser assistant not bound. Use Test Connection on this page."),
    "receiving": ("正在接收浏览器下载任务。", "Receiving browser download tasks."),
    "unavailable": ("下载扫描暂不可用。", "Download scanning is unavailable."),
}
_DOWNLOAD_ROW_STATUSES = {
    "queued": ("已排队", "Queued"),
    "scanning": ("扫描中", "Scanning"),
    "confirm": ("压缩包待确认", "Archive confirmation needed"),
    "threat": ("发现威胁", "Threat detected"),
    "not_flagged": ("未发现已知威胁", "No known threat detected"),
    "unavailable": ("未完成扫描", "Scan unavailable"),
}


# 说明：下面名为 record processes for 30 seconds 的函数负责实现本模块中的一项具体功能。
def record_processes_for_30_seconds():
    from core.whitelist_recording import record_whitelist
    from core.defense_control import require_service_stopped

    # 说明：下面名为 recording guard 的函数负责实现本模块中的一项具体功能。
    def recording_guard():
        require_service_stopped(allow_not_installed=True)
    app = getattr(sys, 'app', None)
    if app is None or getattr(app, '_closing', False):
        return
    if app.ad_restarting or getattr(app, '_record_cancel', None) is not None:
        main_log('主动防御正在切换或白名单记录已在进行中')
        return
    try:
        recording_guard()
    except Exception as exc:
        main_log(f"无法确认 Windows 防御服务已停止，拒绝记录白名单: {exc}")
        messagebox.showwarning(t("无法记录白名单"), t("请先停止 Windows 防御服务；服务状态未知或无查询权限时不能学习白名单。"))
        return
    cancel = threading.Event()
    app._record_cancel = cancel
    if app.ad is not None:
        try:

            app.ad.stop()
        except Exception:
            app._record_cancel = None
            main_log('GUI主动防御未能暂停，拒绝开始白名单记录')
            return
    main_log("开始30秒白名单记录；记录期间不要启动测试程序")
    popup = ctk.CTkToplevel(app)
    popup.title(t("白名单记录中"))
    popup.geometry("300x150")
    popup.attributes("-topmost", True)
    popup.protocol("WM_DELETE_WINDOW", cancel.set)
    ctk.CTkLabel(popup, text=t("正在记录进程到白名单\n持续时间: 至少30秒\n本次GUI主动防御已暂停"), font=("Arial", 12), wraplength=275).pack(pady=20)
    popup.update()

    # 说明：下面名为 finish 的函数负责实现本模块中的一项具体功能。
    def finish(result):
        try:
            if result['ok']:
                main_log(f"白名单记录成功，新增 {result['added']} 项，已更新成功时间")
                if result.get('error_count'):
                    main_log(f"未记录：{result['error_count']} 个进程")
                if hasattr(app, 'refresh_whitelist_display'):
                    app.refresh_whitelist_display()
                if not app._closing and app.config['ad_enabled']:
                    if app._ad_start_timer is not None:
                        app.after_cancel(app._ad_start_timer)
                        app._ad_start_timer = None
                    app._apply_ad_settings()
            else:
                main_log(f"白名单记录失败，未更新成功时间，防御不自动恢复: {result.get('code')}")
        finally:
            if getattr(app, '_record_cancel', None) is cancel:
                app._record_cancel = None
            if popup.winfo_exists():
                popup.destroy()

    # 说明：下面名为 record 的函数负责实现本模块中的一项具体功能。
    def record():

        result = record_whitelist(cancel_event=cancel, guard=recording_guard)
        try:
            app.after(0, lambda: finish(result))
        except (RuntimeError, tk.TclError):
            pass

    threading.Thread(target=record, daemon=True).start()


# 说明：下面名为 VirusWiseApp 的类负责实现本模块中的一项具体功能。
class VirusWiseApp(ctk.CTk):
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, *, on_ready=None, inbox_session=None):
        super().__init__()
        sys.app = self
        self._set_version_title()
        self.geometry("900x650")
        self.minsize(900, 650)

        self.config = load_config()
        self._session_locale = set_locale(self.config.get(LANGUAGE_CONFIG_KEY))
        global API_KEY
        API_KEY = self.config.get('apikey', '').strip()

        theme = self.config.get('theme', 'default')

        warm_yellow = THEME_WARM_YELLOW
        bundle = getattr(sys, '_MEIPASS', None)
        if bundle and not os.path.isfile(warm_yellow):
            bundled_theme = os.path.join(bundle, 'resources', 'warm_yellow.json')
            if os.path.isfile(bundled_theme):
                warm_yellow = bundled_theme
        THEME_PRESETS['深色暖黄'] = (THEME_PRESETS['深色暖黄'][0], warm_yellow)
        apply_startup_theme(theme)

        self.danger_files = []
        self.file_checkbuttons = []
        self.scan_results = []
        self._checkboxes = {}
        self._selection = {}
        self._scan_id = 0
        self._render_generation = 0
        self._render_timer = None
        self._scan_ui_timer = None
        self._service_ui_timer = None
        self._service_busy = False
        self._service_probe_timer = None
        self._service_probe_running = False
        self._service_probe_results = queue.SimpleQueue()
        self._service_observed = None
        self._cleanup_preview = None
        self._cleanup_job = None
        self._cleanup_timer = None
        self._disk_stop = None
        self._disk_timer = None
        self._update_busy = False
        self._update_timer = None
        self._update_poll_timer = None
        self._update_results = queue.Queue(maxsize=1)
        self._update_install_timer = None
        self._update_cancel = None
        self._update_ready_session = None
        self._close_prompt_open = False
        self._scan_events = queue.Queue(maxsize=256)
        self._scan_cancel = threading.Event()
        self._signature_cancel = threading.Event()
        self._scan_workers = set()
        self._clamav_events = queue.SimpleQueue()
        self._clamav_job = None
        self._clamav_info = None
        self._clamav_message = t("等待检查 ClamAV")
        self._closing = False
        self._inbox_session = inbox_session
        self._inbox_state = "connecting" if inbox_session is not None else "unavailable"
        self._inbox_timer = None
        self._inbox_rows = {}
        self._inbox_confirm_pending = set()
        self._inbox_confirmation_open = False
        self._inbox_threat_popup = None
        self.ad = None
        self.scanning = False
        self.ad_restarting = False
        self._ad_apply_results = queue.SimpleQueue()
        self._ad_result_lock = threading.Lock()
        self._ad_start_timer = None
        self._ad_deletions = deque()
        self._folder_prescan = None
        self._folder_scan_events = queue.SimpleQueue()
        self._prescan_last_hit = None
        self._prescan_archive = None
        self._prescan_archive_busy = False
        self._prescan_isolation_busy = False
        self._prescan_isolation_events = queue.SimpleQueue()
        self.alert_cooldown = {}
        self._rick_cleanup_done = False
        self._rick_popups = []
        self._log_events = queue.SimpleQueue()
        self._log_sink = self._log_events.put
        self._build_ui()
        set_event_sink(self._log_sink)
        self._log_timer = self.after(50, self._drain_log_events)
        self._start_timers()
        self._start_clamav_setup("discover")
        self._update_timer = self.after(1500, self._auto_check_updates)
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        if on_ready is not None:
            self.after_idle(on_ready)

        if self.config['ad_enabled']:
            self._ad_start_timer = self.after(1000, self._delayed_start_active_defense)

    def _drain_log_events(self):
        if self._closing:
            return
        for _ in range(100):
            try:
                kind, payload = self._log_events.get_nowait()
            except queue.Empty:
                break
            if kind == "main_log":
                self.main_log_box.insert("end", payload + "\n")
            elif kind == "scan_log":
                self.scan_log_box.insert("end", payload + "\n")
            elif kind == "progress":
                self._set_progress(*payload)
        self._log_timer = self.after(50, self._drain_log_events)

    # 说明：下面名为 build ui 的函数负责实现本模块中的一项具体功能。
    def _build_ui(self):
        nav_button_width = 174
        self.nav_frame = ctk.CTkFrame(self, width=nav_button_width + 20, corner_radius=0)
        self.nav_frame.pack(side="left", fill="y")
        self.nav_frame.pack_propagate(False)

        nav_buttons = [
            (t("🏠 主页"), self.show_main),
            (t("🔎 扫描"), self.show_scan),
            (self._download_text("下载扫描", "Download Scan"), self.show_download_scan),
            (t("⚙ 设置"), self.show_settings),
            (t("🔧 工具"), self.show_tools),
            (t("⏸️ 已挂起的进程"), self.show_suspended),
            (t("📃 白名单"), self.show_whitelist),
        ]
        for text, cmd in nav_buttons:
            btn = ctk.CTkButton(self.nav_frame, text=text, command=cmd, width=nav_button_width)
            btn.pack(pady=5, padx=10)

        ctk.CTkButton(self.nav_frame, text=t("垃圾清理"), image=tool_icon("cleanup"),
                      command=self.show_cleanup, width=nav_button_width).pack(pady=5, padx=10)

        self.update_check_btn = ctk.CTkButton(
            self.nav_frame, text=t("检查更新"), command=self.check_updates, width=nav_button_width)
        self.update_check_btn.pack(side="bottom", padx=10, pady=10)
        ctk.CTkButton(self.nav_frame, text=t("关于"), command=self.show_about, width=nav_button_width).pack(
            side="bottom", padx=10)

        self.content_frame = ctk.CTkFrame(self)
        self.content_frame.pack(side="right", expand=True, fill="both")

        self.pages = {}
        self.pages["main"] = self._build_main_page()
        self.pages["scan"] = self._build_scan_page()
        self.pages["download_scan"] = self._build_download_scan_page()
        self.pages["settings"] = self._build_settings_page()
        self.pages["tools"] = self._build_tools_page()
        self.pages["cleanup"] = self._build_cleanup_page()
        self.pages["disk_health"] = self._build_disk_health_page()
        self.pages["suspended"] = self._build_suspended_page()
        self.pages["whitelist"] = self._build_whitelist_page()

        self.show_main()


    # 说明：下面名为 show about 的函数负责实现本模块中的一项具体功能。
    def show_about(self):
        if self._closing:
            return
        dialog = getattr(self, "_about_dialog", None)
        if dialog is not None and dialog.winfo_exists():
            dialog.lift()
            dialog.focus_set()
            return

        dialog = self._about_dialog = ctk.CTkToplevel(self)
        dialog.title(t("关于 VirusWise"))
        dialog.transient(self)
        dialog.resizable(False, False)
        ctk.CTkLabel(dialog, text="VirusWise", font=ctk.CTkFont(size=20, weight="bold")).pack(
            padx=28, pady=(18, 4))
        ctk.CTkLabel(dialog, text=t("当前版本：{version}", version=CURRENT_VERSION)).pack(padx=28, pady=(0, 12))

        # 说明：下面名为 open link 的函数负责实现本模块中的一项具体功能。
        def open_link(url):
            try:
                if webbrowser.open(url):
                    return
            except (OSError, webbrowser.Error):
                pass
            messagebox.showwarning(t("无法打开浏览器"), url, parent=dialog)

        for text, url in ((t("GitHub 项目主页"), f"https://github.com/{REPOSITORY}"),
                          (t("B 站空间"), "https://space.bilibili.com/435616692")):
            ctk.CTkButton(dialog, text=text, command=lambda url=url: open_link(url)).pack(
                padx=28, pady=4)
        ctk.CTkButton(dialog, text=t("关闭"), command=dialog.destroy).pack(padx=28, pady=(10, 18))

    # 说明：下面名为 check updates 的函数负责实现本模块中的一项具体功能。
    def check_updates(self):
        self._start_update_check(manual=True)

    # 说明：下面名为 auto check updates 的函数负责实现本模块中的一项具体功能。
    def _auto_check_updates(self):
        self._update_timer = None
        if self._closing:
            return
        if self._update_busy or self._close_prompt_open:
            self._update_timer = self.after(1000, self._auto_check_updates)
        else:
            self._start_update_check(manual=False)

    # 说明：下面名为 schedule update check 的函数负责实现本模块中的一项具体功能。
    def _schedule_update_check(self, checked_at=None):
        if self._closing:
            return
        if self._update_timer is not None:
            self.after_cancel(self._update_timer)

        delay = (UPDATE_CHECK_INTERVAL if checked_at is None
                 else seconds_until_update_check(checked_at))
        self._update_timer = self.after(max(1000, math.ceil(delay * 1000)),
                                       self._auto_check_updates)

    # 说明：下面名为 start update check 的函数负责实现本模块中的一项具体功能。
    def _start_update_check(self, *, manual):
        if self._closing or self._update_busy or self._close_prompt_open:
            return
        if self._update_timer is not None:
            self.after_cancel(self._update_timer)
            self._update_timer = None
        self._update_busy = True
        self.update_check_btn.configure(state="disabled", text=t("正在检查…"))
        results = self._update_results

        # 说明：下面名为 work 的函数负责实现本模块中的一项具体功能。
        def work():

            try:
                result = check_for_updates(force=manual)
            except Exception as exc:
                result = UpdateCheckResult("error", f"更新检查失败：{exc}")
            results.put_nowait(result)

        try:
            threading.Thread(target=work, name="VirusWiseUpdateCheck", daemon=True).start()
        except Exception as exc:
            try:
                main_log(f"无法启动更新检查：{exc}")
                if manual:
                    messagebox.showwarning(t("检查更新失败"), str(exc), parent=self)
            finally:
                self._finish_update_flow()
                self._schedule_update_check()
            return
        self._update_poll_timer = self.after(100, self._poll_update_check, manual)

    def _set_version_title(self, available=False):
        marker = "+" if available else ""
        self.title(f"VirusWise V{CURRENT_VERSION}{marker}")

    def _poll_update_check(self, manual):
        self._update_poll_timer = None
        if self._closing:
            return
        if self._close_prompt_open:
            self._update_poll_timer = self.after(100, self._poll_update_check, manual)
            return
        try:
            result = self._update_results.get_nowait()
        except queue.Empty:
            self._update_poll_timer = self.after(100, self._poll_update_check, manual)
            return
        if result.checked_at is not None:
            self.config['last_update_check_at'] = result.checked_at
        try:
            if result.status in ("available", "up_to_date"):
                self._set_version_title(result.status == "available")
            if result.status == "available":
                self._offer_update(result)
            elif result.status == "up_to_date" and manual:
                messagebox.showinfo(t("检查更新"), t("当前版本 {version} 已是最新，或高于最新正式发布版。", version=CURRENT_VERSION),
                                    parent=self)
            elif result.status not in ("skipped", "up_to_date"):
                main_log(f"更新检查：{result.message}")
                if manual:
                    dialog = messagebox.showwarning if result.status == "error" else messagebox.showinfo
                    title = t("检查更新失败") if result.status == "error" else t("检查更新")
                    dialog(title, self._localize_update_message(result.message), parent=self)
        finally:

            if self._update_install_timer is None:
                self._finish_update_flow()
            self._schedule_update_check(result.checked_at)

    # 说明：下面名为 finish update flow 的函数负责实现本模块中的一项具体功能。
    def _finish_update_flow(self):
        self._update_busy = False
        self._update_cancel = None
        self._update_ready_session = None
        if not self._closing:
            self.update_check_btn.configure(state="normal", text=t("检查更新"))

    # 说明：下面名为 offer update 的函数负责实现本模块中的一项具体功能。
    def _offer_update(self, result):
        version = result.latest_version
        main_log(f"发现 VirusWise 新版本：{version}")
        asset = result.asset
        if asset is None or not can_auto_update():
            reason = (t("此发布没有符合要求的自动更新包。") if asset is None
                      else t("当前运行方式或安装不支持自动更新。"))
            if messagebox.askyesno(
                    t("发现新版本"), t("当前版本：{current_version}\n最新版本：{latest_version}\n\n{reason}\n是否打开 GitHub 发布页面？不会自动下载或安装。", current_version=CURRENT_VERSION, latest_version=version, reason=reason),
                    parent=self):
                if not self._closing and not self._close_prompt_open:
                    try:
                        opened = webbrowser.open(result.release_url)
                    except Exception:
                        opened = False
                    if not opened:
                        messagebox.showwarning(t("无法打开浏览器"), result.release_url, parent=self)
            return
        if self._update_blocked_by_work():
            self._report_update_failure(self._update_busy_message(version),
                                        display_message=self._update_busy_message(version, localized=True))
            return


        cancel = self._update_cancel = threading.Event()
        if not messagebox.askyesno(
                t("发现新版本"), t("可用更新，版本 {version}，是否下载并更新？\n\n更新包大小：{size:,} 字节\n准备就绪后，VirusWise 将退出以安装更新。\n若 Windows 防御服务正在运行，请先手动停止；更新不会替你停止服务。", version=version, size=asset.size),
                parent=self, default="no"):
            return
        if self._closing or self._close_prompt_open or cancel.is_set():
            return
        if self._update_blocked_by_work():
            self._report_update_failure(self._update_busy_message(version),
                                        display_message=self._update_busy_message(version, localized=True))
            return
        try:
            self._start_update_install(version, asset, cancel)
        except Exception as exc:
            self._report_update_failure(f"无法启动更新准备：{exc}")

    # 说明：下面名为 update blocked by work 的函数负责实现本模块中的一项具体功能。
    def _update_blocked_by_work(self):
        return (self._service_busy or self.scanning or self.ad_restarting
                or getattr(self, '_record_cancel', None) is not None
                or any(worker.is_alive() for worker in self._scan_workers))

    # 说明：下面名为 update busy message 的函数负责实现本模块中的一项具体功能。
    def _update_busy_message(self, version=None, *, localized=False):
        if localized:
            prefix = t("可用更新，版本 {version}。\n", version=version) if version else ""
            return prefix + t("服务操作、扫描、主动防御重启或白名单记录尚未完成。请稍后重试更新。")
        prefix = f"可用更新，版本 {version}。\n" if version else ""
        return prefix + "服务操作、扫描、主动防御重启或白名单记录尚未完成。请稍后重试更新。"

    @staticmethod
    def _localize_update_message(message):
        # Translate known summary text only; leave exception and external diagnostic details intact.
        if message == "服务操作、扫描、主动防御重启或白名单记录尚未完成。请稍后重试更新。":
            return t("服务操作、扫描、主动防御重启或白名单记录尚未完成。请稍后重试更新。")
        if message == "仓库暂时没有可用的正式 Release，或当前无法访问。":
            return t("仓库暂时没有可用的正式 Release，或当前无法访问。")
        if message == "GitHub 拒绝了请求或触发访问频率限制，请稍后手动重试。":
            return t("GitHub 拒绝了请求或触发访问频率限制，请稍后手动重试。")
        if message == "当前 Release 标签不符合 Vx.y.z 格式，暂时无法判断更新。":
            return t("当前 Release 标签不符合 Vx.y.z 格式，暂时无法判断更新。")
        if message == "连接 GitHub 超时，请检查网络后手动重试。":
            return t("连接 GitHub 超时，请检查网络后手动重试。")
        prefix, separator, detail = message.partition("：")
        if separator:
            if prefix == "更新检查失败":
                return t("更新检查失败：{detail}", detail=detail)
            if prefix == "无法保存更新检查时间，未发送请求":
                return t("无法保存更新检查时间，未发送请求：{detail}", detail=detail)
            if prefix == "无法连接 GitHub，请稍后手动重试":
                return t("无法连接 GitHub，请稍后手动重试：{detail}", detail=detail)
            if prefix == "GitHub 更新数据无效":
                return t("GitHub 更新数据无效：{detail}", detail=detail)
            if prefix == "无法启动更新准备":
                return t("无法启动更新准备：{detail}", detail=detail)
            if prefix == "更新准备失败":
                return t("更新准备失败：{detail}", detail=detail)
            if prefix == "无法提交更新":
                return t("无法提交更新：{detail}", detail=detail)
        return message

    # 说明：下面名为 report update failure 的函数负责实现本模块中的一项具体功能。
    def _report_update_failure(self, message, *, display_message=None):
        main_log(f"更新未提交：{message}")
        if not self._closing:
            if display_message is None:
                display_message = self._localize_update_message(message)
            messagebox.showwarning(t("未能更新"), display_message, parent=self)

    # 说明：下面名为 start update install 的函数负责实现本模块中的一项具体功能。
    def _start_update_install(self, version, asset, cancel):
        progress_updates = queue.Queue(maxsize=1)
        outcomes = queue.Queue(maxsize=1)

        # 说明：下面名为 progress 的函数负责实现本模块中的一项具体功能。
        def progress(received, total):

            try:
                progress_updates.get_nowait()
            except queue.Empty:
                pass
            progress_updates.put_nowait((received, total))

        # 说明：下面名为 work 的函数负责实现本模块中的一项具体功能。
        def work():

            try:
                session = prepare_update(version=version, url=asset.url, size=asset.size,
                                         sha256=asset.sha256, cancel=cancel, progress=progress)
            except Exception as exc:
                outcomes.put_nowait((None, f"更新准备失败：{exc}"))
            else:
                outcomes.put_nowait((session, None))

        popup = ctk.CTkToplevel(self)
        try:
            popup.title(t("准备更新到 {version}", version=version))
            popup.transient(self)
            popup.resizable(False, False)
            status = ctk.CTkLabel(popup, text=t("正在准备下载更新…"), width=320, wraplength=320)
            status.pack(padx=20, pady=(16, 8))
            bar = ctk.CTkProgressBar(popup, width=300)
            bar.set(0)
            bar.pack(padx=20, pady=8)

            # 说明：下面名为 request cancel 的函数负责实现本模块中的一项具体功能。
            def request_cancel():
                cancel.set()
                status.configure(text=t("正在取消更新…"))
                button.configure(state="disabled")

            button = ctk.CTkButton(popup, text=t("取消更新"), command=request_cancel)
            button.pack(pady=(8, 16))
            popup.protocol("WM_DELETE_WINDOW", request_cancel)
            self.update_check_btn.configure(text=t("正在准备更新…"))


            threading.Thread(target=work, name="VirusWisePrepareUpdate").start()
            self._update_install_timer = self.after(100, self._poll_update_install, cancel, outcomes,
                                                   progress_updates, popup, status, bar)
        except Exception:
            cancel.set()
            popup.destroy()
            raise

    # 说明：下面名为 poll update install 的函数负责实现本模块中的一项具体功能。
    def _poll_update_install(self, cancel, outcomes, progress_updates, popup, status, bar):
        self._update_install_timer = None
        if self._closing or self._update_cancel is not cancel:
            return
        try:
            session, error = outcomes.get_nowait()
        except queue.Empty:
            if cancel.is_set():
                status.configure(text=t("正在取消更新…"))
            else:
                try:
                    received, total = progress_updates.get_nowait()
                except queue.Empty:
                    pass
                else:
                    bar.set(min(1, max(0, received / total)) if total > 0 else 0)
                    status.configure(text=(t("下载完成，正在验证并准备安装…") if total > 0 and received >= total
                                           else t("正在下载：{received:,} / {total:,} 字节", received=received, total=total)))
            self._update_install_timer = self.after(100, self._poll_update_install, cancel, outcomes,
                                                   progress_updates, popup, status, bar)
            return
        try:
            popup.destroy()
            if cancel.is_set():
                if session is not None:
                    self._cancel_update_session(session)
            elif error is not None:
                self._report_update_failure(error)
            elif session is not None:
                self._update_ready_session = session
                self.destroy(update_session=session)
        finally:
            self._finish_update_flow()

    # 说明：下面名为 cancel update session 的函数负责实现本模块中的一项具体功能。
    def _cancel_update_session(self, session):
        try:
            session.cancel()
        except Exception as exc:
            main_log(f"未能写入更新取消标记（未提交安装）：{exc}")

    # 说明：下面名为 show page 的函数负责实现本模块中的一项具体功能。
    def _show_page(self, name):
        if name != "disk_health":
            self._stop_disk_health()
        for page in self.pages.values(): page.pack_forget()
        self.pages[name].pack(expand=True, fill="both")

    # 说明：下面名为 show main 的函数负责实现本模块中的一项具体功能。
    def show_main(self): self._show_page("main")
    # 说明：下面名为 show scan 的函数负责实现本模块中的一项具体功能。
    def show_scan(self): self._show_page("scan")

    def show_download_scan(self):
        self._show_page("download_scan")

    # 说明：下面名为 show settings 的函数负责实现本模块中的一项具体功能。
    def show_settings(self): self._show_page("settings")
    # 说明：下面名为 show tools 的函数负责实现本模块中的一项具体功能。
    def show_tools(self): self._show_page("tools")
    # 说明：下面名为 show suspended 的函数负责实现本模块中的一项具体功能。
    def show_suspended(self):
        self.refresh_suspended_table()
        self._show_page("suspended")
    # 说明：下面名为 show whitelist 的函数负责实现本模块中的一项具体功能。
    def show_whitelist(self):
        self.refresh_whitelist_display()
        self._show_page("whitelist")

    # 说明：下面名为 build main page 的函数负责实现本模块中的一项具体功能。
    def _build_main_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        self.main_log_box = ctk.CTkTextbox(frame, wrap="word")
        self.main_log_box.pack(expand=True, fill="both", padx=10, pady=10)
        ctk.CTkButton(frame, text=t("退出程序"), command=self.destroy).pack(pady=10)
        return frame
    # 说明：下面名为 build scan page 的函数负责实现本模块中的一项具体功能。
    def _build_scan_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        ctk.CTkLabel(frame, text=t("病毒查杀"), font=("Arial", 16, "bold")).pack(anchor="w", padx=10, pady=5)

        mode_frame = ctk.CTkFrame(frame)
        mode_frame.pack(fill="x", padx=10, pady=5)
        self.scan_engine = ctk.CTkComboBox(
            mode_frame, width=170, state="readonly",
            values=["ClamAV", "VirusTotal"], command=self._on_scan_engine_changed)
        self.scan_engine.pack(side="left", padx=5)
        self.scan_engine.set("ClamAV")
        self.scan_mode = ctk.CTkComboBox(
            mode_frame, width=145, state="readonly", values=list(self._scan_mode_labels("ClamAV")),
            command=self._on_scan_mode_changed)
        self.scan_mode.pack(side="left", padx=5)
        self.scan_mode.set(t("单文件"))
        self.sig_var = ctk.CTkCheckBox(mode_frame, text=t("数字签名验证"))
        self.sig_var.pack(side="left", padx=10)
        self._clamav_panel = ctk.CTkFrame(frame)
        self._clamav_status = ctk.CTkLabel(self._clamav_panel, text="", wraplength=480, justify="left")
        self._clamav_status.pack(anchor="w", padx=8, pady=(5, 1))
        clamav_actions = ctk.CTkFrame(self._clamav_panel, fg_color="transparent")
        clamav_actions.pack(fill="x", padx=8, pady=(0, 5))
        self._clamav_deploy_btn = ctk.CTkButton(
            clamav_actions, text=t("一键部署 ClamAV"), width=125, command=self._deploy_clamav)
        self._clamav_custom_btn = ctk.CTkButton(
            clamav_actions, text=t("自定义 ClamAV 位置"), width=150,
            fg_color="transparent", text_color=("#1e5982", "#8bcfff"), command=self._select_clamav_paths)
        self._clamav_custom_btn.pack(side="right")
        self._clamav_cancel_btn = ctk.CTkButton(
            clamav_actions, text=t("取消准备"), width=75, command=self._cancel_clamav_setup)

        prog_frame = ctk.CTkFrame(frame)
        prog_frame.pack(fill="x", padx=10, pady=5)
        self.prog_label = ctk.CTkLabel(prog_frame, text="")
        self.prog_bar = ctk.CTkProgressBar(prog_frame)
        self.prog_bar.pack(fill="x", padx=10, pady=(5, 3))
        self.prog_bar.set(0)
        self._progress_active = False
        self._progress_value = 0
        self._clamav_rate_sample = None
        self._clamav_rate = None

        self.scan_log_box = ctk.CTkTextbox(frame, height=100)
        self.scan_log_box.pack(fill="x", padx=10, pady=5)

        self.file_scroll_frame = ctk.CTkScrollableFrame(frame, height=200)
        self.file_scroll_frame.pack(expand=True, fill="both", padx=10, pady=5)

        btn_frame = ctk.CTkFrame(frame)
        btn_frame.pack(fill="x", padx=10, pady=5)
        self.exec_btn = ctk.CTkButton(btn_frame, text=t("执行扫描"), command=self.start_scan_thread)
        self.exec_btn.pack(side="left", padx=5)
        self.cancel_btn = ctk.CTkButton(btn_frame, text=t("取消扫描"), width=90, command=self.cancel_scan, state="disabled")
        self.cancel_btn.pack(side="left", padx=5)
        self.sel_btn = ctk.CTkButton(btn_frame, text=t("全选/取消"), width=100, command=self.toggle_all)
        self.sel_btn.pack(side="left", padx=5)
        self.proc_btn = ctk.CTkButton(btn_frame, text=t("一键处理"), width=100, command=self.process_selected)
        self.proc_btn.pack(side="left", padx=5)
        self.proc_btn.configure(state="disabled")
        self._clamav_details = None
        self._scan_details_btn = ctk.CTkButton(btn_frame, text=t("扫描详情"), width=85,
                                               command=self._show_scan_details)
        return frame
    def _download_text(self, chinese, english):
        # Keep this feature's copy local to app.py; English is the fallback.
        return chinese if self._session_locale == "zh-CN" else english

    def _build_download_scan_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        text = self._download_text
        ctk.CTkLabel(frame, text=text("下载扫描", "Download Scan"),
                     font=("Arial", 16, "bold")).pack(anchor="w", padx=12, pady=(12, 4))
        self._inbox_state_label = ctk.CTkLabel(frame, text=text(*_DOWNLOAD_STATES[self._inbox_state]))
        self._inbox_state_label.pack(anchor="w", padx=12, pady=(0, 6))
        extension_frame = ctk.CTkFrame(frame)
        extension_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(extension_frame, text=t("浏览器扩展"), font=("Arial", 13, "bold")).pack(anchor="w", padx=8)
        extension_buttons = ctk.CTkFrame(extension_frame, fg_color="transparent")
        extension_buttons.pack(fill="x", padx=8, pady=4)
        ctk.CTkButton(extension_buttons, text=t("一键下载"), width=100, command=self._open_browser_extension_release).pack(side="left", padx=3)
        ctk.CTkButton(extension_buttons, text=t("使用说明"), width=100, command=self._show_browser_extension_help).pack(side="left", padx=3)
        self._extension_test_btn = ctk.CTkButton(extension_buttons, text=t("测试连接"), width=100, command=self._test_browser_extension)
        self._extension_test_btn.pack(side="left", padx=3)
        self._extension_unbind_btn = ctk.CTkButton(extension_buttons, text=t("解除绑定助手"), width=100, command=self._unbind_browser_extension)
        self._extension_unbind_btn.pack(side="left", padx=3)
        self._extension_status = ctk.CTkLabel(extension_frame, text="", wraplength=540, justify="left")
        self._extension_status.pack(anchor="w", padx=8, pady=(0, 5))
        container, self._inbox_table = self._tool_table(
            frame, ("name", "status"), (text("文件名", "File name"), text("扫描状态", "Scan status")), (380, 245))
        self._inbox_table.configure(selectmode="browse")
        self._inbox_table.bind("<<TreeviewSelect>>", self._refresh_download_confirmation)
        container.pack(expand=True, fill="both", padx=12)
        ctk.CTkLabel(frame, text=text(
            "仅显示最近 50 项。请勿打开或解压尚未完成扫描的文件。",
            "Only the 50 most recent tasks are shown. Do not open or extract files before the scan completes."),
            wraplength=610, justify="left").pack(anchor="w", padx=12, pady=(8, 2))
        self._inbox_confirm_button = ctk.CTkButton(
            frame, text=text("确认扫描所选压缩包…", "Confirm selected archive scan…"),
            command=self._confirm_download_archive, state="disabled")
        self._inbox_confirm_button.pack(anchor="w", padx=12, pady=(4, 0))
        self._inbox_confirmation_note = ctk.CTkLabel(frame, text="", wraplength=610, justify="left")
        self._inbox_confirmation_note.pack(anchor="w", padx=12, pady=(0, 8))
        return frame

    def _poll_download_inbox(self):
        self._inbox_timer = None
        session = self._inbox_session
        if self._closing or session is None:
            return
        threat_count = 0
        latest_threat = None
        try:
            for event in session.read_events():
                if not isinstance(event, dict):
                    continue
                if event.get("kind") == "state":
                    state = event.get("state")
                    if isinstance(state, str) and state in _DOWNLOAD_STATES:
                        self._set_download_state(state)
                elif event.get("kind") == "row":
                    new_threat = self._apply_download_row(event)
                    if new_threat is not None:
                        threat_count += 1
                        latest_threat = new_threat
        except Exception:
            # Transport errors must not expose paths, credentials, or other diagnostics.
            self._set_download_state("unavailable")
        if not self._closing:
            self._refresh_download_confirmation()
            self._inbox_timer = self.after(_DOWNLOAD_POLL_MS, self._poll_download_inbox)
            if threat_count:
                self._show_download_threat(latest_threat, threat_count)

    def _set_download_state(self, state):
        if state != "receiving":
            self._inbox_confirm_pending.clear()
        if state != self._inbox_state:
            self._inbox_state = state
            self._inbox_state_label.configure(text=self._download_text(*_DOWNLOAD_STATES[state]))

    def _apply_download_row(self, event):
        task_id, name, status = event.get("id"), event.get("name"), event.get("status")
        if (type(task_id) is not int or not isinstance(name, str)
                or not isinstance(status, str) or status not in _DOWNLOAD_ROW_STATUSES):
            return None
        # Defensive display sanitization only; the GUI never accesses the download file.
        name = "".join(c if c.isprintable() else "�" for c in ntpath.basename(name)[:255])
        name = name or self._download_text("未知文件", "Unknown file")
        self._inbox_confirm_pending.discard(task_id)
        previous = self._inbox_rows.get(task_id)
        if previous == (name, status):
            return None
        self._inbox_rows.pop(task_id, None)
        self._inbox_rows[task_id] = (name, status)
        iid = str(task_id)
        values = (name, self._download_text(*_DOWNLOAD_ROW_STATUSES[status]))
        if previous is None:
            self._inbox_table.insert("", 0, iid=iid, values=values)
        else:
            self._inbox_table.item(iid, values=values)
            self._inbox_table.move(iid, "", 0)
        if len(self._inbox_rows) > _DOWNLOAD_ROW_LIMIT:
            oldest = next(iter(self._inbox_rows))
            del self._inbox_rows[oldest]
            self._inbox_confirm_pending.discard(oldest)
            self._inbox_table.delete(str(oldest))
        if status == "threat" and (previous is None or previous[1] != "threat"):
            return name
        return None

    def _selected_download_confirmation(self):
        if self._closing or self._inbox_session is None or self._inbox_state != "receiving":
            return None
        selection = self._inbox_table.selection()
        if selection:
            task_id = int(selection[0])
            row = self._inbox_rows.get(task_id)
            if row is not None and row[1] == "confirm" and task_id not in self._inbox_confirm_pending:
                return task_id
        return None

    def _refresh_download_confirmation(self, _event=None):
        enabled = not self._inbox_confirmation_open and self._selected_download_confirmation() is not None
        self._inbox_confirm_button.configure(state="normal" if enabled else "disabled")

    def _confirm_download_archive(self):
        if self._inbox_confirmation_open:
            return
        task_id = self._selected_download_confirmation()
        if task_id is None:
            return
        row = self._inbox_rows[task_id]
        text = self._download_text
        self._inbox_confirmation_open = True
        self._inbox_confirmation_note.configure(text="")
        self._refresh_download_confirmation()
        try:
            confirmed = messagebox.askyesno(
                text("确认扫描压缩包", "Confirm archive scan"),
                text("仅扫描，不打开文件。是否继续？", "Scan this archive without opening it?") + f"\n\n{row[0]}",
                default="no", parent=self)
            # Tk keeps polling during the question. Do not confirm stale or evicted rows.
            if (not confirmed or self._selected_download_confirmation() != task_id
                    or self._inbox_rows.get(task_id) is not row):
                return
            try:
                submitted = self._inbox_session.confirm(task_id) is not False
            except Exception:
                submitted = False
            if submitted:
                self._inbox_confirm_pending.add(task_id)
            else:
                self._inbox_confirmation_note.configure(text=text(
                    "未能提交确认，请稍后重试。", "Confirmation could not be submitted. Try again shortly."))
        finally:
            self._inbox_confirmation_open = False
            if not self._closing:
                self._refresh_download_confirmation()

    def _show_download_threat(self, name, count):
        text = self._download_text
        popup = self._inbox_threat_popup
        if popup is None or not popup.winfo_exists():
            # A non-modal, non-transient window remains independent of the minimized main window.
            popup = self._inbox_threat_popup = ctk.CTkToplevel(self)
            popup.title(text("VirusWise · 下载威胁", "VirusWise · Download Threat"))
            popup.resizable(False, False)
            popup.notice = ctk.CTkLabel(popup, text="", wraplength=380, justify="left")
            popup.notice.pack(padx=18, pady=(16, 6))
            ctk.CTkButton(popup, text=t("关闭"), command=popup.destroy).pack(padx=18, pady=(4, 14))
            popup.count = 0
        popup.count += count
        popup.notice.configure(text=text(
            f"发现 {popup.count} 项下载威胁。请勿打开或解压。\n最近命中：{name}",
            f"Download threats detected: {popup.count}. Do not open or extract.\nMost recent: {name}"))
        popup.deiconify()
        popup.lift()

    def _close_download_inbox(self):
        if self._inbox_timer is not None:
            self.after_cancel(self._inbox_timer)
            self._inbox_timer = None
        popup, self._inbox_threat_popup = self._inbox_threat_popup, None
        if popup is not None and popup.winfo_exists():
            popup.destroy()
        session, self._inbox_session = self._inbox_session, None
        if session is not None:
            try:
                session.close()
            except Exception:
                pass

    # 说明：下面名为 build settings page 的函数负责实现本模块中的一项具体功能。
    def _build_settings_page(self):
        frame = ctk.CTkScrollableFrame(self.content_frame)

        language_frame = ctk.CTkFrame(frame)
        language_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(language_frame, text="Language / 语言", font=("Arial", 13, "bold")).pack(
            anchor="w", padx=8, pady=(4, 0))
        self.language_menu = ctk.CTkOptionMenu(
            language_frame, values=list(LANGUAGE_NAMES.values()), command=self._save_language)
        self.language_menu.set(LANGUAGE_NAMES[self._session_locale])
        self.language_menu.pack(anchor="w", padx=8, pady=4)
        self.language_status = ctk.CTkLabel(language_frame, text="", wraplength=550, justify="left")
        self.language_status.pack(anchor="w", padx=8, pady=(0, 4))

        mode_frame = ctk.CTkFrame(frame)
        mode_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(mode_frame, text=t("扫描模式"), font=("Arial", 13, "bold")).pack(anchor="w", pady=(0,5))
        self.sensitive_var = ctk.CTkCheckBox(mode_frame, text=t("高灵敏模式"),
                                            command=lambda: self.save_config_key('sensitive', self.sensitive_var.get()))
        self.sensitive_var.pack(anchor="w", pady=2)
        if self.config.get('sensitive'): self.sensitive_var.select()
        self.auto_var = ctk.CTkCheckBox(mode_frame, text=t("自动处理"),
                                    command=lambda: self.save_config_key('auto_process', self.auto_var.get()))
        self.auto_var.pack(anchor="w", pady=2)
        if self.config.get('auto_process'): self.auto_var.select()

        engine_frame = ctk.CTkFrame(frame)
        engine_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(engine_frame, text=t("扫描引擎设置"), font=("Arial", 13, "bold")).pack(anchor="w", pady=(0,5))

        api_frame = ctk.CTkFrame(engine_frame)
        api_frame.pack(fill="x", pady=5)
        ctk.CTkLabel(api_frame, text=t("API 密钥:")).pack(side="left", padx=(0,5))
        self.api_key_var = ctk.CTkEntry(api_frame, width=300, show="*")
        self.api_key_var.pack(side="left", padx=5)
        self.api_key_var.insert(0, self.config.get('apikey', ''))
        self.api_show_hide_btn = ctk.CTkButton(api_frame, text=t("显示"), width=60, command=self.toggle_api_visibility)
        self.api_show_hide_btn.pack(side="left", padx=5)
        ctk.CTkButton(api_frame, text=t("保存API"), width=96, command=self.save_api_key).pack(side="left", padx=5)

        ad_frame = ctk.CTkFrame(frame)
        ad_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(ad_frame, text=t("主动防御设置"), font=("Arial", 13, "bold")).pack(anchor="w", pady=(0,5))
        self.ad_enabled_var = ctk.CTkCheckBox(ad_frame, text=t("启用主动防御"))
        self.ad_enabled_var.pack(anchor="w", pady=2)
        if self.config.get('ad_enabled'): self.ad_enabled_var.select()

        dir_frame = ctk.CTkFrame(ad_frame)
        dir_frame.pack(fill="x", pady=5)
        self.dir_listbox = tk.Listbox(dir_frame, height=4, font=("Arial", 12))
        self.dir_listbox.pack(side="left", fill="x", expand=True, padx=(0,5))
        for d in self.config.get('monitor_dirs', []): self.dir_listbox.insert("end", d)
        btn_col = ctk.CTkFrame(dir_frame)
        btn_col.pack(side="right", padx=5)
        ctk.CTkButton(btn_col, text="+", width=30, command=self.add_dir).pack(pady=2)
        ctk.CTkButton(btn_col, text="-", width=30, command=self.remove_dir).pack(pady=2)

        protection_row = ctk.CTkFrame(ad_frame)
        protection_row.pack(fill="x", pady=5)
        self.delete_var = ctk.CTkCheckBox(protection_row, text=t("监控删除"))
        self.delete_var.pack(side="left", padx=5)
        if self.config.get('delete_protection'): self.delete_var.select()

        thresh_frame = ctk.CTkFrame(protection_row)
        thresh_frame.pack(side="left", padx=5)
        ctk.CTkLabel(thresh_frame, text=t("批量删除阈值:")).pack(side="left", padx=(0,5))
        self.threshold_var = ctk.CTkEntry(thresh_frame, width=50)
        self.threshold_var.pack(side="left", padx=5)
        self.threshold_var.insert(0, str(self.config.get('batch_delete_threshold', 5)))

        self.modify_var = ctk.CTkCheckBox(protection_row, text=t("监控修改"))
        self.modify_var.pack(side="left", padx=5)
        if self.config.get('modify_protection'): self.modify_var.select()

        ad_btn_row = ctk.CTkFrame(ad_frame)
        ad_btn_row.pack(fill="x", pady=10)
        ctk.CTkButton(ad_btn_row, text=t("保存主动防御设置"), command=self.save_ad).pack(side="left", padx=5)

        prescan_row = ctk.CTkFrame(frame)
        prescan_row.pack(fill="x", padx=10, pady=5)
        ctk.CTkButton(prescan_row, text=t("选择目录预扫"), command=self._choose_folder_prescan).pack(side="left", padx=5)
        ctk.CTkButton(prescan_row, text=t("停止目录预扫"), command=self._stop_folder_prescan).pack(side="left", padx=5)
        self._prescan_isolation_btn = ctk.CTkButton(prescan_row, text=t("查看最近一次命中"),
                                                    command=self._review_prescan_hit, state="disabled")
        self._prescan_isolation_btn.pack(side="left", padx=5)
        self._prescan_archive_btn = ctk.CTkButton(prescan_row, text=t("确认扫描最近压缩文档"),
                                                  command=self._review_prescan_archive, state="disabled")
        self._prescan_archive_btn.pack(side="left", padx=5)

        command_row = ctk.CTkFrame(frame)
        command_row.pack(fill="x", padx=10, pady=5)
        ctk.CTkButton(command_row, text=t("设置命令规则观察"), command=self._configure_command_audit).pack(side="left", padx=5)
        ctk.CTkButton(command_row, text=t("停止命令规则观察"), command=self._stop_command_audit).pack(side="left", padx=5)
        ctk.CTkButton(command_row, text=t("恢复命令进程"), command=self._resume_command_pause).pack(side="left", padx=5)

        service_frame = ctk.CTkFrame(frame)
        service_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(service_frame, text=t("Windows 防御服务"), font=("Arial", 13, "bold")).pack(anchor="w", pady=(0,5))
        self.service_status = ctk.CTkLabel(
            service_frame, text=t("运行不代表防护就绪。开机防护需要管理员发布白名单；手动启停请使用 Windows 服务管理器。"),
            wraplength=660, justify="left")
        self.service_status.pack(anchor="w", padx=5, pady=5)
        self.service_live_status = ctk.CTkLabel(service_frame, text="", wraplength=660, justify="left")
        self.service_live_status.pack(anchor="w", padx=5)
        service_buttons = ctk.CTkFrame(service_frame)
        service_buttons.pack(fill="x", pady=5)
        self.install_service_btn = ctk.CTkButton(
            service_buttons, text=t("安装服务"), command=lambda: self._manage_windows_service("install"))
        self.install_service_btn.pack(side="left", padx=5)
        self.uninstall_service_btn = ctk.CTkButton(
            service_buttons, text=t("卸载服务"), command=lambda: self._manage_windows_service("uninstall"))
        self.uninstall_service_btn.pack(side="left", padx=5)
        self.manual_service_btn = ctk.CTkButton(
            service_buttons, text=t("改为手动启动"), command=lambda: self._manage_windows_service("set_manual"))
        self.manual_service_btn.pack(side="left", padx=5)

        baseline_buttons = ctk.CTkFrame(service_frame)
        baseline_buttons.pack(fill="x", pady=5)
        ctk.CTkButton(baseline_buttons, text=t("发布开机白名单"),
                      command=lambda: self._manage_boot_baseline(False)).pack(side="left", padx=5)
        ctk.CTkButton(baseline_buttons, text=t("撤销开机白名单"),
                      command=lambda: self._manage_boot_baseline(True)).pack(side="left", padx=5)

        wl_frame = ctk.CTkFrame(frame)
        wl_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(wl_frame, text=t("白名单放行策略"), font=("Arial", 13, "bold")).pack(anchor="w", pady=(0,5))
        self.wl_name_var = ctk.CTkCheckBox(wl_frame, text=t("文件名相同放行"),
                                        command=lambda: self.save_config_key('wl_by_name', self.wl_name_var.get()))
        self.wl_name_var.pack(anchor="w", pady=2)
        if self.config.get('wl_by_name'): self.wl_name_var.select()
        self.wl_hash_var = ctk.CTkCheckBox(wl_frame, text=t("文件哈希相同放行"),
                                        command=lambda: self.save_config_key('wl_by_hash', self.wl_hash_var.get()))
        self.wl_hash_var.pack(anchor="w", pady=2)
        if self.config.get('wl_by_hash'): self.wl_hash_var.select()

        theme_frame = ctk.CTkFrame(frame)
        theme_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(theme_frame, text=t("界面主题 (重启生效)"), font=("Arial", 13, "bold")).pack(anchor="w", pady=(0,5))
        theme_labels = {
            "default": t("默认"),
            "绿色 (暗绿)": t("绿色 (暗绿)"),
            "深色暖黄": t("深色暖黄"),
            "浅色蓝": t("浅色蓝"),
            "浅色绿": t("浅色绿"),
        }
        # Theme presets are persisted by ID; only their display labels are translated.
        self._theme_ids_by_label = {theme_labels.get(key, key): key for key in THEME_PRESETS}
        self.theme_var = ctk.CTkComboBox(theme_frame, values=list(self._theme_ids_by_label))
        current_theme = self.config.get('theme', 'default')
        self.theme_var.set(theme_labels.get(current_theme, current_theme))
        self.theme_var.pack(anchor="w", pady=5)
        ctk.CTkButton(theme_frame, text=t("保存主题 (需重启)"), command=self.save_theme).pack(anchor="w", pady=5)

        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(fill="x", padx=10, pady=10)
        ctk.CTkButton(
            btn_row,
            text=t("开始30秒白名单记录"),
            command=self.record_processes_for_30_seconds,
        ).pack(side="left", padx=5)

        return frame

    # 说明：下面名为 record processes for 30 seconds 的函数负责实现本模块中的一项具体功能。
    def record_processes_for_30_seconds(self):
        record_processes_for_30_seconds()

    def _open_browser_extension_release(self):
        from core.browser_extension_setup import RELEASE_URL

        try:
            if webbrowser.open(RELEASE_URL):
                return
        except (OSError, webbrowser.Error):
            pass
        messagebox.showwarning(t("无法打开浏览器"), RELEASE_URL, parent=self)

    def _show_browser_extension_help(self):
        messagebox.showinfo(t("浏览器扩展使用说明"), t(
            "1. 点「一键下载」，在 GitHub 的 Assets 下载扩展 ZIP 并解压。\n"
            "2. 到实际用来下载的浏览器加载扩展：ego lite 或 Chrome 打开 chrome://extensions/，"
            "Edge 打开 edge://extensions/。开启开发者模式，加载包含 manifest.json 的解压目录。\n"
            "3. 在 VirusWise 的「下载扫描」页点「测试连接」，选择浏览器。如果缺助手，确认自动配置。请使用同一份新版扩展包。\n"
            "4. 助手配好后，在扩展面板开启「下载完成后提交扫描任务」，再点「测试本机连接」。"
            "5. 请保持 VirusWise 主窗口运行（可以最小化）。在左侧「下载扫描」查看连接状态和结果。"
            "扩展里的「已提交」不代表已扫描。"), parent=self)

    def _choose_extension_browser(self, title):
        from core.browser_extension_setup import BROWSERS

        if self._closing:
            return None
        choice = simpledialog.askstring(t(title), t(
            "用哪个浏览器？请输入 ego、chrome 或 edge。\nego 代表 ego lite。"),
            initialvalue="ego", parent=self)
        if choice is None:
            return None
        browser = choice.strip().lower()
        if browser not in BROWSERS:
            self._extension_status.configure(text=t("请输入 ego、chrome 或 edge。"))
            return None
        return browser, BROWSERS[browser]

    def _extension_operation(self, operation, message, completed):
        replies = queue.Queue(maxsize=1)
        buttons = (self._extension_test_btn, self._extension_unbind_btn)
        for button in buttons:
            button.configure(state="disabled")
        self._extension_status.configure(text=t(message))

        def run():
            try:
                replies.put_nowait(operation())
            except Exception:
                replies.put_nowait('unavailable')

        def finish(code):
            for button in buttons:
                button.configure(state="normal")
            completed(code)

        def poll():
            if self._closing:
                return
            try:
                code = replies.get_nowait()
            except queue.Empty:
                self.after(100, poll)
            else:
                finish(code)

        try:
            threading.Thread(target=run, daemon=True, name="VirusWise browser assistant setup").start()
        except RuntimeError:
            finish('unavailable')
            return
        self.after(100, poll)

    def _test_browser_extension(self):
        from core.browser_extension_setup import inspect_registration, setup_registration

        selected = self._choose_extension_browser("测试浏览器扩展连接")
        if selected is None:
            return
        browser, label = selected

        def finish(code):
            messages = {
                'not_registered': "未找到本机助手注册。本次未配置。",
                'manifest_missing': "已有注册，但助手清单不存在或不可用。没有覆盖旧注册。",
                'helper_missing': "已有注册，但助手程序不存在或位置不可用。没有覆盖旧注册。",
                'registered': "已有助手绑定，尚未验证浏览器连接。换了新版扩展时，可先解除旧绑定再配置。",
                'configured': "已为新版扩展配置助手。请在扩展里点「测试本机连接」。",
                'already_configured': "新版扩展助手已配置。请在扩展里点「测试本机连接」。",
                'package_missing': "源码版或此安装缺少随包助手，请使用完整 Windows 包。",
                'unstable_location': "不能从临时目录注册。请把整份 VirusWise 放到固定目录再试。",
                'conflict': "发现已有或冲突的助手注册，未覆盖。",
                'unsupported': "只支持 Windows 上的本机助手。",
            }
            self._extension_status.configure(text=t(messages.get(code, "未能确认助手设置，请检查后重试。")))

        def setup_if_missing(code):
            if code != 'not_registered':
                finish(code)
                return
            if not messagebox.askyesno(t("自动配置本机助手"), t(
                    "为当前 Windows 账户的 {browser} 配置新版 VirusWise 扩展助手？不会覆盖已有注册。",
                    browser=label), parent=self, default="no"):
                finish(code)
                return
            self._extension_operation(lambda: setup_registration(browser, "jhngpmceggokjfkcjogeehimdphehpio"),
                                      "正在配置本机助手…", finish)

        self._extension_operation(lambda: inspect_registration(browser), "正在检查本机助手设置…", setup_if_missing)

    def _unbind_browser_extension(self):
        from core.browser_extension_setup import remove_registration

        selected = self._choose_extension_browser("解除绑定助手")
        if selected is None:
            return
        browser, label = selected
        if not messagebox.askyesno(t("解除绑定助手"), t(
                "解除当前账户中 {browser} 的 VirusWise 助手绑定？不会卸载扩展或删除助手程序。",
                browser=label), parent=self, default="no"):
            return

        def finish(code):
            messages = {
                'removed': "助手已解绑。可用「测试连接」重新配置。",
                'not_registered': "当前账户没有这项助手绑定。",
                'conflict': "无法确认这项绑定由当前 VirusWise 管理，未移除。",
                'package_missing': "请用创建这项绑定的完整 VirusWise 程序解除绑定。",
                'unsupported': "只支持 Windows 上的本机助手。",
            }
            self._extension_status.configure(text=t(messages.get(code, "无法确认解绑完成，请检查后重试。")))

        self._extension_operation(lambda: remove_registration(browser), "正在解除助手绑定…", finish)


    def _manage_boot_baseline(self, revoke):
        import ctypes
        import pywintypes
        from core.service_baseline import BootBaselineError, publish_boot_baseline, revoke_boot_baseline

        caption = t("开机防护白名单")
        if not ctypes.windll.shell32.IsUserAnAdmin():
            messagebox.showwarning(caption, t("请用要保护的账号以管理员身份打开 VirusWise。"), parent=self)
            return
        try:
            if revoke:
                if not messagebox.askyesno(caption, t("撤销开机白名单？后台服务会退回观察，不会停止。"),
                                           parent=self, default="no"):
                    return
                changed = revoke_boot_baseline()
                message = t("已撤销开机白名单。" if changed else "没有已发布的开机白名单。")
            else:
                import win32api
                import win32security
                from core.command_protection import CommandProtection

                token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
                try:
                    sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
                    user_sid = win32security.ConvertSidToStringSid(sid)
                finally:
                    token.Close()
                account, domain, _ = win32security.LookupAccountSid(None, sid)
                rows = load_whitelist(strict=True, require_hashes=True)
                entries = [{'name': row['name'], 'hash': row['hash'].lower()} for row in rows if row.get('hash')]
                value = simpledialog.askstring(caption, t("输入要监测的 HTTP(S) 来源，多个用逗号分隔；不带路径。"), parent=self)
                if not value:
                    return
                sources = tuple(part.strip() for part in value.split(','))
                if len(value) > 4096 or any(not item for item in sources) or not CommandProtection(sources).enabled:
                    raise ValueError('Invalid origin list')
                if not messagebox.askyesno(caption, t(
                        "账号：{account}\n来源：{sources}\n白名单：当前桌面白名单中的 {count} 条哈希。\n\n"
                        "仅在你已检查这份白名单时发布。哈希命中将豁免暂停。"
                        "新版服务下次启动时加载，不会自动重启服务。",
                        account=domain + "/" + account, sources=", ".join(sources), count=len(entries)),
                        parent=self, default="no"):
                    return
                publish_boot_baseline(entries, sources, user_sid)
                message = t("开机白名单已发布；新版服务下次启动加载。")
        except (BootBaselineError, OSError, ValueError, RuntimeError, pywintypes.error) as exc:
            messagebox.showwarning(caption, t("操作未完成（{code}）。", code=getattr(exc, 'code', 'invalid_or_denied')),
                                   parent=self)
            return
        main_log(message)
        messagebox.showinfo(caption, message, parent=self)

    def _service_install_wizard(self):
        from core.defense_control import service_install_options, startup_delay_hint

        def ask(step, text, **kw):
            return messagebox.askyesnocancel(t("创建 Windows 服务 · 步骤 {step}/4", step=step),
                                             t(text), parent=self, **kw)

        automatic = ask(1, "添加开机自动启动？\n选择“否”保留手动启动。")
        if automatic is None:
            return None
        mode = "manual"
        seconds = None
        if automatic:
            count = startup_delay_hint()
            prompt = t("添加开机延迟？\n选择“否”立即启动服务并初始化防护。")
            if count is not None:
                prompt += "\n" + t("检测到 {count} 个 Run 注册项（不代表全部自启动程序）。", count=count)
            if count is None or count >= 5:
                prompt += "\n" + t("建议使用延迟启动；可以按需关闭。")
            delayed = messagebox.askyesnocancel(t("创建 Windows 服务 · 步骤 {step}/4", step=2),
                                                 prompt, parent=self)
            if delayed is None:
                return None
            mode = "delayed" if delayed else "automatic"
            if delayed:
                custom = ask(3, "让服务先启动，防护等到开机后指定时间再生效？\n选择“是”设置时长（推荐 60 秒）；选择“否”使用 Windows 管理的服务延迟。", default="yes")
                if custom is None:
                    return None
                if custom:
                    mode = "protection_delay"
                    seconds = simpledialog.askinteger(t("开机防护延迟"), t("从 Windows 开机算起，等待多少秒（1–3600）？"),
                                                      parent=self, initialvalue=60, minvalue=1, maxvalue=3600)
                    if seconds is None:
                        return None
        cli_enabled = ask(4, "添加命令行启停功能？（推荐开启）\n选择“否”仍可查询状态；不会改变 Windows 管理员的服务权限。", default="yes")
        if cli_enabled is None:
            return None
        startup = {"manual": t("手动"), "automatic": t("开机自动"),
                   "delayed": t("开机自动（Windows 管理的延迟）"),
                   "protection_delay": t("服务开机启动 · 防护等到开机后 {seconds} 秒", seconds=seconds)}[mode]
        if not messagebox.askyesno(t("确认创建服务"), t(
                "启动方式：{startup}\n命令行启停：{cli}\n\n只注册服务，本次不启动。要启用开机防护，还需发布开机白名单。",
                startup=startup, cli=t("开启") if cli_enabled else t("关闭")), parent=self, default="no"):
            return None
        return service_install_options(mode, cli_enabled, delay_seconds=seconds)

    # 说明：下面名为 manage windows service 的函数负责实现本模块中的一项具体功能。
    def _manage_windows_service(self, action):
        if action not in ("install", "uninstall", "set_manual") or self._closing or self._service_busy:
            return
        label = t({"install": "安装", "uninstall": "卸载", "set_manual": "设置手动启动"}[action])
        self._service_busy = True
        for button in (self.install_service_btn, self.uninstall_service_btn, self.manual_service_btn):
            button.configure(state="disabled")
        confirmed = False
        options = {}
        try:
            if action == "install":
                options = self._service_install_wizard()
                confirmed = options is not None
            else:
                prompt = (t("是否改为手动启动？不会启动或停止当前服务。") if action == "set_manual" else
                          t("是否卸载当前程序的 Windows 防御服务？\n服务必须已停止；本操作不会替你停止服务。"))
                confirmed = messagebox.askyesno(t("确认{label}服务", label=label), prompt, parent=self, default="no")
        finally:
            if not confirmed or self._closing:
                self._service_busy = False
                if not self._closing:
                    for button in (self.install_service_btn, self.uninstall_service_btn, self.manual_service_btn):
                        button.configure(state="normal")
        if not confirmed or self._closing:
            return
        self.service_status.configure(text=t("正在{label}服务，请等待；不会自动启动或停止服务。", label=label))
        results = queue.Queue(maxsize=1)

        # 说明：下面名为 work 的函数负责实现本模块中的一项具体功能。
        def work():

            try:
                from core import defense_control
                operation = getattr(defense_control, action)
                result = operation(allow_system_effects=True, **options)
                if not isinstance(result, dict):
                    raise ValueError("Invalid service controller result")
            except Exception as exc:
                result = {"ok": False, "code": "service_error", "error": str(exc)}
            results.put_nowait(result)

        try:
            threading.Thread(target=work, daemon=True).start()
        except Exception as exc:
            self._finish_service_action(action, {"ok": False, "code": "worker_start_failed", "error": str(exc)})
            return
        self._service_ui_timer = self.after(100, self._poll_service_action, action, results)

    # 说明：下面名为 poll service action 的函数负责实现本模块中的一项具体功能。
    def _poll_service_action(self, action, results):
        self._service_ui_timer = None
        if self._closing:
            return
        try:
            result = results.get_nowait()
        except queue.Empty:
            self._service_ui_timer = self.after(100, self._poll_service_action, action, results)
            return
        self._finish_service_action(action, result)

    # 说明：下面名为 finish service action 的函数负责实现本模块中的一项具体功能。
    def _finish_service_action(self, action, result):
        self._service_busy = False
        if self._closing:
            return
        self.install_service_btn.configure(state="normal")
        self.uninstall_service_btn.configure(state="normal")
        self.manual_service_btn.configure(state="normal")
        label = {"install": "安装", "uninstall": "卸载", "set_manual": "设置手动启动"}[action]
        code = str(result.get("code", "unknown"))
        successes = {
            "install": {"installed": "服务已安装 · 未启动",
                        "already_installed": "当前程序的服务已经安装，本次未修改或启动服务。"},
            "uninstall": {"uninstalled": "服务已卸载；本次没有自动停止任何服务。"},
            "set_manual": {"manual_configured": "已改为手动启动；未启动或停止服务。"},
        }
        failures = {
            "not_installed": "未找到已安装的防御服务，无需卸载。",
            "authorization_required": "服务操作未获得明确授权，未执行。",
            "invalid_deployment": "服务需要安装在本机固定磁盘、由管理员拥有和保护的正式 onedir 发布目录。",
            "access_denied": "权限不足，无法完成操作。请以管理员身份重新打开 VirusWise。",
            "service_busy": "服务尚未停止，拒绝卸载。请先明确停止服务后再试；本次未请求停止。",
            "deployment_mismatch": "同名服务不属于当前程序路径或配置，未擅自修改。请先核对已有服务。",
            "pending_delete": "服务处于等待删除状态，尚未确认卸载完成。请等待占用句柄释放后再检查。",
            "dependency_missing": "缺少 Windows 服务运行依赖（pywin32），操作未完成。",
            "unsupported_platform": "此功能仅支持 Windows。",
            "cancelled": "操作被中断，结果未确认；已提交的请求不一定撤回，请检查服务状态。",
            "worker_start_failed": "后台任务未能启动，未发送服务操作请求。",
        }
        message = successes[action].get(code) if result.get("ok") is True else None
        confirmed = message is not None
        if not confirmed:
            message = failures.get(code)
        display_label = t(label)
        if message is None:
            message = f"未能确认{label}完成（代码：{code}）。请检查服务状态，不要把它视为成功。"
            display_message = t("未能确认{label}完成（代码：{code}）。请检查服务状态，不要把它视为成功。", label=display_label, code=code)
        else:
            display_message = t(message)
        if not confirmed and (result.get("install_requested") or result.get("uninstall_requested")):
            message += "\n请先刷新服务状态再重试。"
            display_message += t("\n请先刷新服务状态再重试。")
        self.service_status.configure(text=display_message)
        main_log(f"服务{label}结果 [{code}]: {message}; {result.get('error', '')}")
        dialog = messagebox.showinfo if confirmed else messagebox.showwarning
        dialog(t("服务{label}结果", label=display_label), display_message, parent=self)

    def _poll_service_live_status(self):
        if self._closing:
            return
        try:
            result = self._service_probe_results.get_nowait()
        except queue.Empty:
            result = None
        if result is not None:
            self._service_probe_running = False
            code = result.get('code')
            state = result.get('service_state')
            if result.get('ready') is True and state == 'running':
                message = '服务已准备好 · 已授权账号的 PowerShell 规则防护'
            elif state == 'running' and result.get('readiness') == 'delay_waiting':
                message = '服务已延迟-等待中'
            elif state == 'running':
                message = '服务正在运行 · 防护尚未就绪'
            elif state == 'start_pending':
                message = 'Windows 防御服务正在启动'
            elif state == 'stopped' and result.get('startup_mode') == 'delayed':
                message = '服务未运行 · 已设置延迟自启'
            elif state == 'stopped':
                message = 'Windows 防御服务已停止'
            elif code == 'not_installed':
                message = '未安装 Windows 防御服务'
            else:
                message = '无法确认 Windows 防御服务状态'
            if message != self._service_observed:
                self._service_observed = message
                self.service_live_status.configure(text=t(message))
                main_log(t(message))
            delay = 5000
        else:
            delay = 200
            if not self._service_probe_running and not self._service_busy:
                self._service_probe_running = True

                def read_status():
                    try:
                        from core.defense_control import status
                        self._service_probe_results.put(status())
                    except Exception:
                        self._service_probe_results.put({'code': 'service_error'})

                try:
                    threading.Thread(target=read_status, daemon=True, name='VirusWise service status').start()
                except RuntimeError:
                    self._service_probe_results.put({'code': 'service_error'})
        self._service_probe_timer = self.after(delay, self._poll_service_live_status)

    # 说明：下面名为 build tools page 的函数负责实现本模块中的一项具体功能。
    def _build_tools_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        ctk.CTkLabel(frame, text=t("小工具"), font=("Arial", 14, "bold")).pack(pady=10)

        grp1 = ctk.CTkFrame(frame)
        grp1.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(grp1, text=t("通用工具"), font=("Arial", 12, "bold")).pack(anchor="w", padx=5, pady=(5,0))
        ctk.CTkButton(grp1, text=t("创建桌面快捷方式"), command=self.create_shortcut).pack(pady=5, padx=10, anchor="w")
        ctk.CTkButton(grp1, text=t("打开隔离区文件夹"), command=self.open_quarantine).pack(pady=5, padx=10, anchor="w")
        ctk.CTkButton(grp1, text=t("硬盘健康"), image=tool_icon("disk"),
                      command=self.show_disk_health).pack(pady=5, padx=10, anchor="w")

        grp2 = ctk.CTkFrame(frame)
        grp2.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(grp2, text=t("彩蛋 & 娱乐"), font=("Arial", 12, "bold")).pack(anchor="w", padx=5, pady=(5,0))
        ctk.CTkButton(grp2, text=t("千万别点"), command=self.play_rickroll, fg_color="red").pack(pady=5, padx=10, anchor="w")

        grp3 = ctk.CTkFrame(frame)
        grp3.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(grp3, text=t("高级工具"), font=("Arial", 12, "bold")).pack(anchor="w", padx=5, pady=(5,0))
        ctk.CTkButton(grp3, text=t("管理自启动"), command=self.manage_autoruns).pack(pady=5, padx=10, anchor="w")

        return frame

    @staticmethod
    def _tool_bytes(size):
        if size is None:
            return "—"
        for unit, factor in (("TiB", 2**40), ("GiB", 2**30), ("MiB", 2**20), ("KiB", 2**10)):
            if size >= factor:
                return f"{size / factor:.2f} {unit}"
        return f"{size} B"

    @staticmethod
    def _tool_table(parent, columns, headers, widths, *, height=10):
        container = ctk.CTkFrame(parent, fg_color="transparent")
        container.grid_columnconfigure(0, weight=1)
        container.grid_rowconfigure(0, weight=1)
        table = ttk.Treeview(container, columns=columns, show="headings", height=height)
        for column, header, width in zip(columns, headers, widths):
            table.heading(column, text=header)
            table.column(column, width=width, minwidth=min(60, width), stretch=column == columns[0])
        vertical = ttk.Scrollbar(container, orient="vertical", command=table.yview)
        horizontal = ttk.Scrollbar(container, orient="horizontal", command=table.xview)
        table.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        table.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        return container, table

    def _build_cleanup_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        ctk.CTkLabel(frame, text=t("垃圾清理"), font=("Arial", 16, "bold")).pack(pady=(14, 4))
        ctk.CTkLabel(frame, text=t("仅扫描当前用户临时目录中至少 24 小时未修改的文件。"),
                     wraplength=620).pack(padx=12, pady=4)
        actions = ctk.CTkFrame(frame, fg_color="transparent")
        actions.pack(pady=6)
        self._cleanup_scan_btn = ctk.CTkButton(actions, text=t("预览可清理文件"),
                                               command=self._start_cleanup_job)
        self._cleanup_delete_btn = ctk.CTkButton(actions, text=t("确认清理"), state="disabled",
                                                 command=self._confirm_cleanup)
        self._cleanup_scan_btn.pack(side="left", padx=6)
        self._cleanup_delete_btn.pack(side="left", padx=6)
        self._cleanup_status = ctk.CTkLabel(frame, text="")
        self._cleanup_status.pack(pady=4)
        container, self._cleanup_table = self._tool_table(
            frame, ("path", "size"), (t("文件路径"), t("大小")), (500, 100))
        container.pack(fill="both", expand=True, padx=14, pady=(0, 4))
        pager = ctk.CTkFrame(frame, fg_color="transparent")
        pager.pack(pady=(0, 10))
        self._cleanup_prev = ctk.CTkButton(pager, text="‹", width=40, state="disabled",
                                           command=lambda: self._render_cleanup_page(self._cleanup_page - 1))
        self._cleanup_prev.pack(side="left", padx=6)
        self._cleanup_page_text = ctk.CTkLabel(pager, text="—")
        self._cleanup_page_text.pack(side="left", padx=6)
        self._cleanup_next = ctk.CTkButton(pager, text="›", width=40, state="disabled",
                                           command=lambda: self._render_cleanup_page(self._cleanup_page + 1))
        self._cleanup_next.pack(side="left", padx=6)
        return frame

    def show_cleanup(self):
        self._show_page("cleanup")

    def _render_cleanup_page(self, page):
        preview = self._cleanup_preview
        entries = preview.candidates if preview is not None else ()
        page_size = 200
        total = (len(entries) + page_size - 1) // page_size
        page = min(max(page, 0), max(total - 1, 0))
        self._cleanup_page = page
        self._cleanup_prev.configure(state="normal" if page else "disabled")
        self._cleanup_next.configure(state="normal" if page + 1 < total else "disabled")
        self._cleanup_page_text.configure(text=f"{page + 1} / {total}" if total else "—")
        table = self._cleanup_table
        table.delete(*table.get_children())
        for entry in entries[page * page_size : (page + 1) * page_size]:
            table.insert("", "end", values=(entry.path, self._tool_bytes(entry.size)))
        table.yview_moveto(0)

    def _confirm_cleanup(self):
        preview = self._cleanup_preview
        if self._closing or self._cleanup_job is not None or preview is None or not preview.total_files:
            return
        if messagebox.askyesno(t("垃圾清理"), t("确定永久删除预览中的 {count} 个文件（{size}）？",
                                count=preview.total_files, size=self._tool_bytes(preview.total_bytes)),
                               default="no", parent=self) and self._cleanup_preview is preview:
            self._start_cleanup_job(preview)

    def _start_cleanup_job(self, preview=None):
        if self._closing or self._cleanup_job is not None:
            return
        self._cleanup_preview = None
        self._render_cleanup_page(0)
        self._cleanup_scan_btn.configure(state="disabled")
        self._cleanup_delete_btn.configure(state="disabled")
        deleting = preview is not None
        self._cleanup_status.configure(text=t("正在清理临时文件…") if deleting else t("正在扫描临时文件…"))
        cancel = self._cleanup_job = threading.Event()
        results = queue.SimpleQueue()

        def worker():
            try:
                result = apply_cleanup(preview, cancel_event=cancel) if deleting else preview_cleanup(cancel_event=cancel)
            except Exception as exc:
                results.put((None, exc))
            else:
                results.put((result, None))

        threading.Thread(target=worker, daemon=True).start()
        self._cleanup_timer = self.after(100, self._poll_cleanup_job, results, deleting)

    def _poll_cleanup_job(self, results, deleting):
        self._cleanup_timer = None
        if self._closing:
            return
        try:
            result, error = results.get_nowait()
        except queue.Empty:
            self._cleanup_timer = self.after(100, self._poll_cleanup_job, results, deleting)
            return
        self._cleanup_job = None
        self._cleanup_scan_btn.configure(state="normal")
        if error is not None:
            main_log(f"临时文件清理：{error}")
            text = t("无法扫描或清理临时文件。")
        elif deleting:
            text = t("已删除 {count} 个文件 · {size} · 跳过 {skipped} 项",
                     count=result.deleted_count, size=self._tool_bytes(result.deleted_bytes), skipped=result.skipped_count)
        else:
            if not result.cancelled:
                self._cleanup_preview = result
                self._render_cleanup_page(0)
                if result.total_files:
                    self._cleanup_delete_btn.configure(state="normal")
            text = t("预览：{count} 个文件 · {size} · 跳过 {skipped} 项",
                     count=result.total_files, size=self._tool_bytes(result.total_bytes), skipped=result.skipped_count)
        self._cleanup_status.configure(text=text)

    def _build_disk_health_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        header = ctk.CTkFrame(frame, fg_color="transparent")
        header.pack(fill="x", padx=14, pady=(12, 4))
        ctk.CTkLabel(header, text=t("硬盘健康"), font=("Arial", 16, "bold")).pack(side="left")
        ctk.CTkButton(header, text=t("返回小工具"), command=self.show_tools).pack(side="right")
        self._disk_status = ctk.CTkLabel(frame, text="")
        self._disk_status.pack(anchor="w", padx=14)
        disks, self._disk_table = self._tool_table(
            frame, ("disk", "size", "health"), (t("物理硬盘"), t("大小"), t("健康")), (330, 112, 130), height=4)
        disks.pack(fill="x", padx=14, pady=(0, 6))
        ctk.CTkLabel(frame, text=t("写入排行榜"), font=("Arial", 14, "bold")).pack(anchor="w", padx=14)
        ctk.CTkLabel(frame, justify="left", wraplength=620,
                     text=t("按进程统计本次打开后的 I/O 写入，不等于实际落盘量；可能漏记短时或无权读取的进程。")
                     ).pack(anchor="w", padx=14)
        self._disk_write_status = ctk.CTkLabel(frame, text="")
        self._disk_write_status.pack(anchor="w", padx=14)
        writes, self._disk_write_table = self._tool_table(
            frame, ("process", "pid", "bytes"), (t("进程"), "PID", t("累计写入")), (320, 74, 140))
        writes.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        return frame

    def show_disk_health(self):
        if self._closing or self._disk_stop is not None:
            return
        self._show_page("disk_health")
        for table in (self._disk_table, self._disk_write_table):
            table.delete(*table.get_children())
        self._disk_status.configure(text=t("正在读取硬盘状态…"))
        self._disk_write_status.configure(text=t("正在采样…"))
        stop = self._disk_stop = threading.Event()
        health, writes = deque(maxlen=1), deque(maxlen=1)

        def read_disks():
            try:
                health.append(query_physical_disks())
            except Exception as exc:
                health.append(exc)

        def sample_writes():
            sampler = ProcessWriteSampler()
            while not stop.is_set():
                try:
                    writes.append(sampler.sample())
                except Exception as exc:
                    writes.append(exc)
                stop.wait(2)

        threading.Thread(target=read_disks, daemon=True).start()
        threading.Thread(target=sample_writes, daemon=True).start()
        self._disk_timer = self.after(150, self._poll_disk_health, health, writes)

    def _stop_disk_health(self):
        if self._disk_stop is not None:
            self._disk_stop.set()
            self._disk_stop = None
        if self._disk_timer is not None:
            self.after_cancel(self._disk_timer)
            self._disk_timer = None

    def _poll_disk_health(self, health, writes):
        self._disk_timer = None
        if self._closing or self._disk_stop is None:
            return
        if health:
            result = health.popleft()
            if isinstance(result, Exception) or result.error:
                main_log(f"硬盘健康：{result if isinstance(result, Exception) else result.error}")
                self._disk_status.configure(text=t("无法读取硬盘状态。"))
            else:
                self._disk_status.configure(text="" if result.disks else t("未发现可读取的物理硬盘。"))
                for disk in result.disks:
                    status = (disk.health_status or "").casefold()
                    label = {"healthy": t("健康"), "warning": t("警告"), "unhealthy": t("不健康")}
                    self._disk_table.insert("", "end", values=(disk.name or disk.device_id or "—",
                                                              self._tool_bytes(disk.size_bytes),
                                                              label.get(status, t("未知"))))
        if writes:
            rows = writes.popleft()
            table = self._disk_write_table
            offset = table.yview()[0]
            table.delete(*table.get_children())
            if isinstance(rows, Exception):
                self._disk_write_status.configure(text=t("无法读取进程写入统计。"))
            else:
                self._disk_write_status.configure(text="" if rows else t("暂无写入记录。"))
                for row in rows:
                    table.insert("", "end", values=(row.name, row.pid, self._tool_bytes(row.write_bytes)))
                table.yview_moveto(offset)
        self._disk_timer = self.after(150, self._poll_disk_health, health, writes)

    # 说明：下面名为 build whitelist page 的函数负责实现本模块中的一项具体功能。
    def _build_whitelist_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        ctk.CTkLabel(frame, text=t("进程白名单"), font=("Arial", 14, "bold")).pack(pady=10)
        search_frame = ctk.CTkFrame(frame)
        search_frame.pack(fill="x", padx=10, pady=5)
        self.search_entry = ctk.CTkEntry(search_frame, width=200)
        self.search_entry.pack(side="left", padx=5)
        ctk.CTkButton(search_frame, text=t("搜索"), width=60,
                    command=lambda: self.refresh_whitelist_display(self.search_entry.get())).pack(side="left", padx=5)
        ctk.CTkButton(search_frame, text=t("重置"), width=60,
                    command=lambda: self.refresh_whitelist_display("")).pack(side="left", padx=5)
        self.wl_listbox = tk.Listbox(frame, font=("Arial", 12))
        self.wl_listbox.pack(expand=True, fill="both", padx=10, pady=10)
        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(fill="x", padx=10)
        ctk.CTkButton(btn_row, text=t("移除选中"), fg_color="red", command=self.remove_whitelist_item).pack(side="left", padx=5)
        ctk.CTkButton(btn_row, text=t("返回设置"), command=self.show_settings).pack(side="left", padx=5)
        return frame

    # 说明：下面名为 build suspended page 的函数负责实现本模块中的一项具体功能。
    def _build_suspended_page(self):
        frame = ctk.CTkFrame(self.content_frame)
        ctk.CTkLabel(frame, text=t("已挂起的进程"), font=("Arial", 14, "bold")).pack(pady=10)
        act_frame = ctk.CTkFrame(frame)
        act_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkButton(act_frame, text=t("放行(选中)"), font=("Arial", 11), command=self.suspended_resume).pack(side="left", padx=2)
        ctk.CTkButton(act_frame, text=t("加入白名单"), font=("Arial", 11), command=self.suspended_add_white).pack(side="left", padx=2)
        ctk.CTkButton(act_frame, text=t("结束进程"), font=("Arial", 11), fg_color="red", command=self.suspended_kill).pack(side="left", padx=2)
        ctk.CTkButton(act_frame, text=t("打开位置"), font=("Arial", 11), command=self.suspended_open_loc).pack(side="left", padx=2)
        ctk.CTkButton(act_frame, text=t("手动刷新"), font=("Arial", 11), command=self.refresh_suspended_table).pack(side="right", padx=2)

        style = ttk.Style()
        style.configure("Treeview", font=("Arial", 12), rowheight=25)
        style.configure("Treeview.Heading", font=("Arial", 12, "bold"))

        self.susp_tree = ttk.Treeview(frame, columns=("name","pid","reason","path"), show="headings", selectmode="extended", style="Treeview")
        self.susp_tree.heading("name", text=t("进程名")); self.susp_tree.column("name", width=120)
        self.susp_tree.heading("pid", text="PID"); self.susp_tree.column("pid", width=80)
        self.susp_tree.heading("reason", text=t("拦截原因")); self.susp_tree.column("reason", width=200)
        self.susp_tree.heading("path", text=t("文件路径")); self.susp_tree.column("path", width=300)
        self.susp_tree.pack(expand=True, fill="both", padx=10, pady=5)
        return frame
    # 说明：下面名为 save config key 的函数负责实现本模块中的一项具体功能。
    def _save_language(self, label):
        selected = next((code for code, name in LANGUAGE_NAMES.items() if name == label), None)
        previous = normalize_locale(self.config.get(LANGUAGE_CONFIG_KEY))
        if selected is None:
            self.language_menu.set(LANGUAGE_NAMES[previous])
            return
        if selected != previous:
            if not save_config({LANGUAGE_CONFIG_KEY: selected}):
                self.language_menu.set(LANGUAGE_NAMES[previous])
                self.language_status.configure(text=t("无法保存语言设置，请重试。"))
                return
            self.config[LANGUAGE_CONFIG_KEY] = selected
        self.language_status.configure(text=(
            t("语言将在下次启动时生效。") if selected != self._session_locale else ""))

    def save_config_key(self, key, val):
        self.config[key] = val
        save_config(self.config)

    # 说明：下面名为 save api key 的函数负责实现本模块中的一项具体功能。
    def save_api_key(self):
        self.config['apikey'] = self.api_key_var.get().strip()
        save_config(self.config)
        global API_KEY; API_KEY = self.config['apikey']
        main_log("API Key已保存")
        messagebox.showinfo(t("成功"), t("API Key已保存"))

    # 说明：下面名为 toggle api visibility 的函数负责实现本模块中的一项具体功能。
    def toggle_api_visibility(self):
        current_show = self.api_key_var.cget("show")
        if current_show == "*":
            self.api_key_var.configure(show="")
            self.api_show_hide_btn.configure(text=t("隐藏"))
        else:
            self.api_key_var.configure(show="*")
            self.api_show_hide_btn.configure(text=t("显示"))

    # 说明：下面名为 add dir 的函数负责实现本模块中的一项具体功能。
    def add_dir(self):
        d = filedialog.askdirectory(title=t("选择监控文件夹"))
        if d:
            d = os.path.normpath(d)
            if not any(d == self.dir_listbox.get(i) for i in range(self.dir_listbox.size())):
                self.dir_listbox.insert("end", d)

    # 说明：下面名为 remove dir 的函数负责实现本模块中的一项具体功能。
    def remove_dir(self):
        sel = self.dir_listbox.curselection()
        if sel: self.dir_listbox.delete(sel[0])

    # 说明：下面名为 save ad 的函数负责实现本模块中的一项具体功能。
    def save_ad(self):
        if self._closing or self.ad_restarting:
            return
        if getattr(self, '_record_cancel', None) is not None:
            messagebox.showwarning(t("提示"), t("请等白名单记录结束后再保存。"), parent=self)
            return
        settings = dict(self.config, ad_enabled=bool(self.ad_enabled_var.get()),
                        delete_protection=bool(self.delete_var.get()),
                        modify_protection=bool(self.modify_var.get()),
                        monitor_dirs=list(self.dir_listbox.get(0, "end")),
                        wl_by_name=bool(self.wl_name_var.get()), wl_by_hash=bool(self.wl_hash_var.get()))
        try:
            threshold = int(self.threshold_var.get())
            if threshold > 0:
                settings['batch_delete_threshold'] = threshold
        except ValueError:
            pass
        if not save_config(settings):
            messagebox.showerror(t("错误"), t("主动防御设置保存失败。"), parent=self)
            return
        self.config.update(settings)
        if self._ad_start_timer is not None:
            self.after_cancel(self._ad_start_timer)
            self._ad_start_timer = None
        self._apply_ad_settings(show_result=True)

    def _apply_ad_settings(self, *, show_result=False):
        if self._closing or self.ad_restarting:
            return
        options = self.config.copy()
        previous = self.ad
        self._ad_deletions.clear()
        self.ad_restarting = True

        def apply():
            current = previous
            error = None
            stopping = current is not None
            try:
                if stopping:
                    current.stop()
                    current = None
                stopping = False
                if options['ad_enabled'] and not self._closing:
                    if not options['monitor_dirs']:
                        raise ValueError(t("请先添加至少一个监控目录。"))
                    if not (options['modify_protection'] or options['delete_protection']):
                        raise ValueError(t("请至少启用一种文件监控。"))
                    current = ActiveDefense()
                    current.start(options['monitor_dirs'], delete_protection=options['delete_protection'],
                                  modify_protection=options['modify_protection'])
            except GuiWhitelistError as exc:
                error = t("白名单缺失或无效，请先完成30秒白名单记录。") + f"\n{exc}"
            except Exception as exc:
                error = str(exc) or type(exc).__name__
            with self._ad_result_lock:
                if not self._closing:
                    self._ad_apply_results.put((current, error, stopping, show_result))
                    return
            if current is not None:
                current.stop()

        threading.Thread(target=apply, daemon=True).start()

    def _finish_ad_settings(self, current, error, stopping, show_result):
        self.ad = current
        self.ad_restarting = False
        if self._closing:
            return
        if error is not None:
            title = t("主动防御未能停止") if stopping else t("主动防御未启动")
            main_log(f"{title}: {error}")
            messagebox.showwarning(title, (t("主动防御设置已保存") + "\n" if show_result else "") + error,
                                   parent=self)
            return
        status = t("目录监控已启动（仅记录，不自动拦截）。") if current else t("主动防御已停止")
        main_log(status)
        if show_result:
            messagebox.showinfo(t("成功"), t("主动防御设置已保存") + "\n" + status, parent=self)

    # 说明：下面名为 save theme 的函数负责实现本模块中的一项具体功能。
    def save_theme(self):
        selected = self.theme_var.get()
        self.config['theme'] = self._theme_ids_by_label.get(selected, selected)
        save_config(self.config)
        messagebox.showinfo(t("主题已保存"), t("主题“{selected}”将在下次启动程序时生效。", selected=selected))

    # 说明：下面名为 alert popup 的函数负责实现本模块中的一项具体功能。
    def _alert_popup(self, title, info, score_bar=False, color="#ff6600", critical=False, suspicious=False, protection=False, display_title=None):
        key = f"{info.get('pid','')}_{info.get('name','')}_{title}"
        now = time.time()
        if key in self.alert_cooldown and now - self.alert_cooldown[key] < 5: return
        self.alert_cooldown[key] = now

        top = ctk.CTkToplevel(self)
        display_title = title if display_title is None else display_title
        top.title(display_title)
        top.geometry("700x600")
        top.attributes("-topmost", True)
        top.grab_set()

        frame = ctk.CTkFrame(top)
        frame.pack(expand=True, fill="both", padx=10, pady=10)

        if critical: ctk.CTkLabel(frame, text=t("发现恶意软件 - 已自动隔离"), font=("Arial",16,"bold"), text_color="red").pack()
        else: ctk.CTkLabel(frame, text=display_title, font=("Arial",14,"bold"), text_color=color).pack()

        if score_bar and 'score' in info:
            pbar = ctk.CTkProgressBar(frame, width=300)
            pbar.set(info['score'] / 120); pbar.pack(pady=5)
            ctk.CTkLabel(frame, text=t("威胁评分: {score:.0f} / 120", score=info['score'])).pack()

        details = t("进程: {name}  PID: {pid}\n路径: {path}",
                    name=info.get('name',''), pid=info.get('pid',''), path=info.get('exe',''))
        ctk.CTkLabel(frame, text=details, justify="left", wraplength=650).pack(anchor="w", pady=5)

        if info.get('rules'):
            ctk.CTkLabel(frame, text=t("触发规则:"), font=("Arial",11,"bold")).pack(anchor="w")
            rules_box = ctk.CTkTextbox(frame, height=100)
            rules_box.insert("1.0", '\n'.join(info['rules']))
            rules_box.configure(state="disabled")
            rules_box.pack(fill="x", padx=5)

        btn_frame = ctk.CTkFrame(frame)
        btn_frame.pack(pady=10)
        ctk.CTkButton(btn_frame, text=t("加入白名单"), command=lambda: self.alert_add_white(info, top)).pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text=t("终止进程"), fg_color="red", command=lambda: self.alert_term(info, top)).pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text=t("隔离病毒"), fg_color="purple", command=lambda: self.alert_quarantine(info, top)).pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text=t("允许本次操作"), command=lambda: self.allow_this_operation(info, top)).pack(side="left", padx=5)

    # 说明：下面名为 show scoring alert 的函数负责实现本模块中的一项具体功能。
    def show_scoring_alert(self, info): self._alert_popup("主动防御告警 - 可疑进程", info, score_bar=True, color="#ff6600", display_title=t("主动防御告警 - 可疑进程"))
    # 说明：下面名为 show viral alert 的函数负责实现本模块中的一项具体功能。
    def show_viral_alert(self, info): self._alert_popup("主动防御 - 发现恶意软件", info, critical=True, display_title=t("主动防御 - 发现恶意软件"))
    # 说明：下面名为 show suspicious alert 的函数负责实现本模块中的一项具体功能。
    def show_suspicious_alert(self, info): self._alert_popup("主动防御告警 - 发现可疑操作", info, suspicious=True, display_title=t("主动防御告警 - 发现可疑操作"))
    # 说明：下面名为 show protection alert 的函数负责实现本模块中的一项具体功能。
    def show_protection_alert(self, info): self._alert_popup("主动防御 - 文件保护触发", info, protection=True, display_title=t("主动防御 - 文件保护触发"))

    # 说明：下面名为 allow this operation 的函数负责实现本模块中的一项具体功能。
    def allow_this_operation(self, info, top):
        pid = info['pid']
        try: psutil.Process(pid).resume()
        except: pass
        with suspended_lock:
            if pid in SUSPENDED_PROCS: del SUSPENDED_PROCS[pid]
        with alert_lock: alerted_processes.discard(pid)
        TEMPORARY_ALLOWED.add(pid)
        top.destroy()

    # 说明：下面名为 alert add white 的函数负责实现本模块中的一项具体功能。
    def alert_add_white(self, info, top):
        wl = load_whitelist()
        h = None
        if info['exe'] and os.path.exists(info['exe']):
            with open(info['exe'],'rb') as f: h = hashlib.sha256(f.read()).hexdigest()
        wl.append({'name':info['name'], 'pid':info['pid'], 'path':info['exe'], 'hash':h, 'time':time.time()})
        save_whitelist(wl)
        try: psutil.Process(info['pid']).resume()
        except: pass
        with suspended_lock:
            if info['pid'] in SUSPENDED_PROCS: del SUSPENDED_PROCS[info['pid']]
        with alert_lock: alerted_processes.discard(info['pid'])
        if self.ad: self.ad.refresh_whitelist()
        top.destroy()

    # 说明：下面名为 alert term 的函数负责实现本模块中的一项具体功能。
    def alert_term(self, info, top):
        pid = info['pid']
        try: proc = psutil.Process(pid); proc.terminate(); proc.wait(timeout=5)
        except: pass
        with suspended_lock:
            if pid in SUSPENDED_PROCS: del SUSPENDED_PROCS[pid]
        with alert_lock: alerted_processes.discard(pid)
        top.destroy()

    # 说明：下面名为 alert quarantine 的函数负责实现本模块中的一项具体功能。
    def alert_quarantine(self, info, top):
        pid = info['pid']
        try: proc = psutil.Process(pid); proc.terminate(); proc.wait(timeout=5)
        except: pass
        with suspended_lock:
            if pid in SUSPENDED_PROCS: del SUSPENDED_PROCS[pid]
        with alert_lock: alerted_processes.discard(pid)
        result = quarantine(info['exe'])
        if result["status"] == "isolated":
            messagebox.showinfo(t("成功"), t("已隔离病毒"))
        else:
            messagebox.showerror(t("未完成隔离"), result.get("error") or t("原文件未移除"))
        top.destroy()

    # 说明：下面名为 alert online 的函数负责实现本模块中的一项具体功能。
    def alert_online(self, info):
        if not self.config.get('virustotal'): messagebox.showinfo(t("提示"),t("VirusTotal已禁用")); return
        h = None
        if info.get('exe') and os.path.exists(info['exe']):
            try:
                with open(info['exe'],'rb') as f: h = hashlib.sha256(f.read()).hexdigest()
            except: pass
        if not h: messagebox.showerror(t("错误"),t("无法计算哈希")); return
        api_key = self.config.get('apikey','').strip()
        if not api_key: messagebox.showerror(t("错误"),t("请先设置API Key")); return
        # 说明：下面名为 analyze 的函数负责实现本模块中的一项具体功能。
        def analyze():
            try:
                r = requests.get(f"{BASE_URL}/files/{h}", headers={"x-apikey":api_key}, timeout=15)
                if r.status_code == 200:
                    data = r.json()
                    stats = data.get("data",{}).get("attributes",{}).get("last_analysis_stats",{})
                    msg = t("恶意: {malicious}\n可疑: {suspicious}",
                            malicious=stats.get('malicious',0), suspicious=stats.get('suspicious',0))
                    try:
                        self.after(0, lambda: messagebox.showinfo(t("在线分析结果"), msg))
                    except RuntimeError:
                        pass
                else: 
                    try:
                        self.after(0, lambda: messagebox.showwarning(t("提示"),t("文件尚未被分析")))
                    except RuntimeError:
                        pass
            except Exception as e: 
                try:
                    self.after(0, lambda: messagebox.showerror(t("错误"),str(e)))
                except RuntimeError:
                    pass
        threading.Thread(target=analyze, daemon=True).start()

    # 说明：下面名为 refresh suspended table 的函数负责实现本模块中的一项具体功能。
    def refresh_suspended_table(self):
        for row in self.susp_tree.get_children(): self.susp_tree.delete(row)
        with suspended_lock:
            to_remove = [pid for pid in SUSPENDED_PROCS if not psutil.pid_exists(pid)]
            for pid in to_remove: del SUSPENDED_PROCS[pid]
        for pid, p in SUSPENDED_PROCS.items():
            self.susp_tree.insert("", "end", values=(p['name'], pid, p['reason'], p['exe']))

    # 说明：下面名为 get selected suspended 的函数负责实现本模块中的一项具体功能。
    def get_selected_suspended(self):
        sel = self.susp_tree.selection()
        if not sel: messagebox.showwarning(t("提示"),t("请先选择进程")); return []
        result = []
        for item in sel:
            vals = self.susp_tree.item(item, 'values')
            result.append({'pid':int(vals[1]), 'exe':vals[3], 'name':vals[0]})
        return result

    # 说明：下面名为 suspended resume 的函数负责实现本模块中的一项具体功能。
    def suspended_resume(self):
        for p in self.get_selected_suspended():
            try: psutil.Process(p['pid']).resume()
            except: pass
            with suspended_lock:
                if p['pid'] in SUSPENDED_PROCS: del SUSPENDED_PROCS[p['pid']]
        self.refresh_suspended_table()

    # 说明：下面名为 suspended add white 的函数负责实现本模块中的一项具体功能。
    def suspended_add_white(self):
        for p in self.get_selected_suspended():
            wl = load_whitelist()
            h = None
            if p['exe'] and os.path.exists(p['exe']):
                with open(p['exe'],'rb') as f: h = hashlib.sha256(f.read()).hexdigest()
            wl.append({'name':p['name'], 'pid':p['pid'], 'path':p['exe'], 'hash':h, 'time':time.time()})
            save_whitelist(wl)
            try: psutil.Process(p['pid']).resume()
            except: pass
            with suspended_lock:
                if p['pid'] in SUSPENDED_PROCS: del SUSPENDED_PROCS[p['pid']]
        self.refresh_suspended_table()

    # 说明：下面名为 suspended kill 的函数负责实现本模块中的一项具体功能。
    def suspended_kill(self):
        for p in self.get_selected_suspended():
            try: proc = psutil.Process(p['pid']); proc.terminate(); proc.wait(timeout=5)
            except: pass
            with suspended_lock:
                if p['pid'] in SUSPENDED_PROCS: del SUSPENDED_PROCS[p['pid']]
        self.refresh_suspended_table()

    # 说明：下面名为 suspended open loc 的函数负责实现本模块中的一项具体功能。
    def suspended_open_loc(self):
        for p in self.get_selected_suspended():
            if p['exe'] and os.path.exists(p['exe']):
                os.startfile(os.path.dirname(p['exe']))

    # 说明：下面名为 refresh whitelist display 的函数负责实现本模块中的一项具体功能。
    def refresh_whitelist_display(self, filter_text=""):
        self.wl_listbox.delete(0, "end")
        self._wl_source_rows = []
        whitelist = load_whitelist()
        for item in whitelist:
            raw_name = item.get('name')
            name = raw_name or '未知'
            raw_path = item.get('path')
            path = raw_path or '未知'
            if not filter_text or filter_text.lower() in name.lower() or filter_text.lower() in path.lower():
                self._wl_source_rows.append(f"{name} - {path}")
                display_name = raw_name or t("未知")
                display_path = raw_path or t("未知")
                self.wl_listbox.insert("end", f"{display_name} - {display_path}")

    # 说明：下面名为 remove whitelist item 的函数负责实现本模块中的一项具体功能。
    def remove_whitelist_item(self):
        sel = self.wl_listbox.curselection()
        if not sel: return
        idx = sel[0]
        text = self._wl_source_rows[idx]
        name, _, path = text.partition(" - ")
        wl = load_whitelist()
        new_wl = [w for w in wl if not (w.get('name')==name and w.get('path')==path)]
        save_whitelist(new_wl)
        self.refresh_whitelist_display(self.search_entry.get())
        if self.ad: self.ad.refresh_whitelist()

    # 说明：下面名为 create shortcut 的函数负责实现本模块中的一项具体功能。
    def create_shortcut(self):
        try:
            desktop = os.path.join(os.environ["USERPROFILE"], "Desktop")
            bat_path = os.path.join(desktop, "VirusWise.bat")
            target = sys.executable if getattr(sys, 'frozen', False) else sys.argv[0]
            with open(bat_path, "w", encoding="gbk") as f:
                f.write(f'@echo off\ncd /d "{BASE_DIR}"\nstart "" "{target}"')
            messagebox.showinfo(t("提示"), t("桌面启动脚本已创建"))
            main_log("已创建桌面快捷方式")
        except Exception as e: messagebox.showerror(t("错误"), str(e))

    # 说明：下面名为 open quarantine 的函数负责实现本模块中的一项具体功能。
    def open_quarantine(self): os.startfile(QUARANTINE_DIR)

    # 说明：下面名为 manage autoruns 的函数负责实现本模块中的一项具体功能。
    def manage_autoruns(self):
        if not self.config.get('autoruns_prompted', False):
            if not messagebox.askyesno(t("提示"), t("该功能由Microsoft提供，将下载Autoruns(2.8MB)。是否继续？")): return
            self.config['autoruns_prompted'] = True; save_config(self.config)
        autoruns_zip = os.path.join(DATA_DIR, "Autoruns.zip")
        try:
            exe = self._find_autoruns_executable()
            if not exe:
                if not os.path.exists(autoruns_zip): self._download_autoruns(autoruns_zip)
                self._extract_autoruns(autoruns_zip, DATA_DIR)
                exe = self._find_autoruns_executable()
            if exe:

                if not check_digital_signature(exe):
                    messagebox.showerror(t("错误"), t("Autoruns 数字签名验证失败，已放弃执行，可能是文件被篡改"))
                    return
                os.startfile(exe)
            else:
                os.startfile(DATA_DIR)
        except Exception as e: messagebox.showerror(t("错误"), str(e))

    # 说明：下面名为 download autoruns 的函数负责实现本模块中的一项具体功能。
    def _download_autoruns(self, dest):
        r = requests.get("https://download.sysinternals.com/files/Autoruns.zip", stream=True, timeout=60)
        if r.status_code != 200: raise RuntimeError(t("下载失败"))

        ctype = r.headers.get('Content-Type', '')
        if 'zip' not in ctype.lower() and 'octet-stream' not in ctype.lower():
            raise RuntimeError(t("下载内容类型异常: {content_type}", content_type=ctype))
        with open(dest, "wb") as f:
            for chunk in r.iter_content(8192): f.write(chunk)
        return dest

    # 说明：下面名为 extract autoruns 的函数负责实现本模块中的一项具体功能。
    def _extract_autoruns(self, zip_path, to):
        import zipfile as _zf
        with _zf.ZipFile(zip_path, "r") as z:
            for member in z.infolist():

                target = os.path.normpath(os.path.join(to, member.filename))
                if not target.startswith(os.path.abspath(to) + os.sep) and target != os.path.abspath(to):
                    raise RuntimeError(t("ZIP 条目路径不安全: {filename}", filename=member.filename))
            z.extractall(to)

    # 说明：下面名为 find autoruns executable 的函数负责实现本模块中的一项具体功能。
    def _find_autoruns_executable(self):
        for name in ["Autoruns64.exe", "Autoruns.exe"]:
            cand = os.path.join(DATA_DIR, name)
            if os.path.exists(cand): return cand
        for f in os.listdir(DATA_DIR):
            if f.lower().startswith("autoruns") and f.lower().endswith(".exe"):
                return os.path.join(DATA_DIR, f)
        return None

    # 说明：下面名为 play rickroll 的函数负责实现本模块中的一项具体功能。
    def play_rickroll(self):
        self._cleanup_all_rick_popups()
        try:
            VK_VOLUME_UP = 0xAF
            for _ in range(50):
                try:
                    ctypes.windll.user32.keybd_event(VK_VOLUME_UP, 0, 0, 0)
                    ctypes.windll.user32.keybd_event(VK_VOLUME_UP, 0, 0x2, 0)
                except: pass
                time.sleep(0.015)
        except: pass
        mp3_path = os.path.join(DATA_DIR, "resources", "never_gonna_give_you_up.mp3")
        if os.path.exists(mp3_path):
            try: os.startfile(mp3_path)
            except: pass
        alien_path = os.path.join(DATA_DIR, "resources", "alien.png")
        self._rick_popups = []; self._rick_cleanup_done = False; self._rick_timer_id = None

        # 说明：下面名为 spawn 的函数负责实现本模块中的一项具体功能。
        def spawn():
            try:
                if self._rick_cleanup_done: return
                if len(self._rick_popups) >= 20:
                    try:
                        old = self._rick_popups.pop(0)
                        old.destroy()
                    except: pass
                popup = ctk.CTkToplevel(self)
                popup.title(t("千万别点")); popup.attributes("-topmost", True); popup.overrideredirect(True)
                try:
                    from PIL import Image
                    if os.path.exists(alien_path):
                        img = ctk.CTkImage(Image.open(alien_path), size=(200,200))
                        ctk.CTkLabel(popup, image=img, text="").pack()
                    else:
                        ctk.CTkLabel(popup, text="👽").pack()
                except: ctk.CTkLabel(popup, text="👽").pack()
                ctk.CTkLabel(popup, text=t("你被骗了，你已急哭"), font=("Arial",14,"bold"), text_color="red", wraplength=240).pack()
                sw = self.winfo_screenwidth(); sh = self.winfo_screenheight()
                x = random.randint(0, max(0, sw-250)); y = random.randint(0, max(0, sh-230))
                popup.geometry(f"250x230+{x}+{y}"); popup.lift()
                self._rick_popups.append(popup)
                if not self._rick_cleanup_done:
                    self._rick_timer_id = self.after(1000, spawn)
            except Exception as e:
                main_log(f"rickroll生成失败: {e}")

        spawn()
        self.after(220*1000, self._cleanup_all_rick_popups)

    # 说明：下面名为 cleanup all rick popups 的函数负责实现本模块中的一项具体功能。
    def _cleanup_all_rick_popups(self):
        try:
            if self._rick_cleanup_done: return
            self._rick_cleanup_done = True
            if self._rick_timer_id:
                try: self.after_cancel(self._rick_timer_id)
                except: pass
            for p in list(self._rick_popups):
                try: p.destroy()
                except: pass
            self._rick_popups.clear()
        except Exception as e:
            main_log(f"清理rickroll弹窗失败: {e}")

    # 说明：下面名为 start timers 的函数负责实现本模块中的一项具体功能。
    def _start_timers(self):
        self._drain_scan_events()
        self._check_ad_queue()
        self._start_suspended_refresh()
        self._poll_service_live_status()
        if self._inbox_session is not None:
            self._inbox_timer = self.after(_DOWNLOAD_POLL_MS, self._poll_download_inbox)

    # 说明：下面名为 check ad queue 的函数负责实现本模块中的一项具体功能。
    def _check_ad_queue(self):
        try:
            result = self._ad_apply_results.get_nowait()
        except queue.Empty:
            pass
        else:
            self._finish_ad_settings(*result)
        if self._closing:
            return
        self._drain_folder_prescan()
        for _ in range(50):
            try:
                msg = ad_queue.get_nowait()
            except queue.Empty:
                break
            if isinstance(msg, dict):
                if not self.ad_restarting and msg.get('source') is self.ad and self.ad is not None:
                    if msg.get('type') == 'command_audit':
                        if self.ad.command_observer is msg.get('observer'):
                            pause = msg.get('pause')
                            if pause is not None and pause.active:
                                notice = t("命令规则命中，已暂时挂起 PID {pid}；30 秒内自动恢复。", pid=msg['pid'])
                                self._show_command_pause(msg['observer'], pause, notice)
                            else:
                                notice = t("命令规则观察命中：{rule}（PID {pid}，未挂起）",
                                           rule=msg['rule'], pid=msg['pid'])
                            main_log(notice)
                            notifier.send(t("命令规则观察"), notice)
                    else:
                        self._log_ad_file_event(msg)
            elif msg[0] == 'alert': self.show_suspicious_alert(msg[1])
            elif msg[0] == 'scoring_alert': self.show_scoring_alert(msg[1])
            elif msg[0] == 'viral_alert': self.show_viral_alert(msg[1])
            elif msg[0] == 'protection_alert': self.show_protection_alert(msg[1])
        if not self._closing:
            self.ad_check_timer = self.after(100, self._check_ad_queue)

    def _show_command_pause(self, observer, lease, notice):
        if self._closing or not lease.active:
            return
        top = ctk.CTkToplevel(self)
        top.title(t("命令进程已暂时挂起"))
        top.transient(self)
        ctk.CTkLabel(top, text=notice, wraplength=420, justify="left").pack(padx=18, pady=14)

        def restore():
            if not self._closing and self.ad is not None and self.ad.command_observer is observer:
                if observer.resume(expected=lease):
                    main_log(t("已恢复命令进程。"))
            top.destroy()

        ctk.CTkButton(top, text=t("立即恢复此进程"), command=restore).pack(padx=18, pady=(0, 14))

        def refresh():
            if not top.winfo_exists():
                return
            if self._closing or not lease.active:
                top.destroy()
            else:
                self.after(250, refresh)

        self.after(250, refresh)

    def _configure_command_audit(self):
        target = self.ad
        if self._closing or self.ad_restarting or target is None or not target.running:
            messagebox.showinfo(t("提示"), t("请先启动桌面主动防御。"), parent=self)
            return
        value = simpledialog.askstring(t("命令规则观察（本次会话）"),
                                      t("输入 HTTP(S) 来源，多个用逗号分隔。之后可选择仅观察或短时挂起。"), parent=self)
        if not value or self._closing or self.ad is not target or not target.running:
            return
        try:
            from core.command_protection import CommandObserver
            if len(value) > 4096:
                raise ValueError('origin list too long')
            pause_direct = messagebox.askyesno(t("临时挂起模式"),
                t("本次会话对已核验的直接 PowerShell 命中启用短时挂起？选择否只记录。"),
                parent=self, default="no")
            if self._closing or self.ad is not target or not target.running:
                return
            observer = CommandObserver((part.strip() for part in value.split(',')),
                                       pause_direct=pause_direct, whitelist=target.whitelist)
            previous = target.command_observer
            if previous is not None:
                previous.close()
            target.command_observer = observer
        except ValueError:
            messagebox.showwarning(t("提示"), t("来源格式无效，请输入不带路径的 HTTP(S) 来源。"), parent=self)
            return
        main_log(t("命令规则观察已开启，核验通过的直接 PowerShell 规则可短时挂起。" if pause_direct
                   else "命令规则观察已开启，仅记录命中，不挂起。"))

    def _resume_command_pause(self):
        observer = self.ad.command_observer if self.ad is not None else None
        if observer is not None and observer.resume():
            main_log(t("已恢复命令进程。"))

    def _stop_command_audit(self):
        if self.ad is not None and self.ad.command_observer is not None:
            observer = self.ad.command_observer
            observer.close()
            self.ad.command_observer = None
            main_log(t("命令规则观察已停止。"))

    def _choose_folder_prescan(self):
        if self._closing:
            return
        if self._folder_prescan is not None:
            messagebox.showinfo(t("提示"), t("请先停止当前目录预扫，等待后台退出。"), parent=self)
            return
        info = self._clamav_info or {}
        if info.get('status') != 'ready' or self._clamav_job is not None or self.scanning:
            messagebox.showinfo(t("提示"), t("请先准备 ClamAV 并结束当前扫描。"), parent=self)
            return
        root = filedialog.askdirectory(parent=self, mustexist=True)
        if not root or self._closing:
            return
        state = SimpleNamespace(cancel=threading.Event(), worker=None, watcher=None)
        self._folder_prescan = state
        paths = (info['engine_dir'], info['database_dir'])

        def run():
            from core.active_defense import _DirectoryWatch
            from core.folder_prescan import FolderPrescan
            try:
                state.worker = FolderPrescan(root, lambda path: self._prescan_file(path, paths, state.cancel))
                if not state.cancel.is_set():
                    state.watcher = _DirectoryWatch(root, state, False, False,
                                                    on_candidate=state.worker.submit)
                    state.watcher.start()
                    self._folder_scan_events.put((state, 'started', None))
                    while not state.cancel.wait(0.5) and state.watcher.running:
                        pass
                    if not state.cancel.is_set():
                        self._folder_scan_events.put((state, 'error', '目录监听已停止'))
            except (OSError, ValueError, RuntimeError, ImportError) as exc:
                self._folder_scan_events.put((state, 'error', str(exc)))
            finally:
                state.cancel.set()
                if state.watcher is not None:
                    try:
                        state.watcher.stop()
                    except RuntimeError:
                        pass
                if state.worker is not None:
                    state.worker.stop(wait=True)
                self._folder_scan_events.put((state, 'stopped', None))

        try:
            threading.Thread(target=run, daemon=True, name='VirusWise folder prescan').start()
        except RuntimeError:
            self._folder_prescan = None
            main_log(t("目录预扫未能启动"))

    @staticmethod
    def _prescan_file(path, paths, cancel, *, approval=None):
        import ntpath
        from contextlib import ExitStack
        from core import clamav
        from core.prescan_cache import content_hash, macro_hint
        from utils.quarantine import _identity
        from download_scan_host import _has_scan_privilege, _scan_response

        deadline = time.monotonic() + 40

        def check():
            clamav._check(deadline, cancel)

        try:
            path = clamav._path(path)
            win = clamav._Windows()
            with ExitStack() as holds:
                volume = clamav._dir_chain(win, ntpath.dirname(path), holds, check)
                handle, info, canonical = win.lock(path, volume, holds, directory=False)
                issue = clamav._eligible(info)
                if issue:
                    return {'status': 'unavailable', 'reason': issue}
                hint = macro_hint(clamav._windows_path(canonical), check)
                # Consent is bound to the exact scanned target, not just its name.
                archive = clamav._archive_candidate(canonical, win.read_prefix(handle))
                if archive or approval is not None:
                    name = clamav._windows_path(canonical)
                    identity = _identity(os.lstat(name))
                    stamp = (canonical, content_hash(name, check), identity)
                    if approval is None:
                        return {'status': 'unavailable', 'reason': 'archive_confirmation_required',
                                'macro': hint, 'archive': (stamp, paths)}
                    if stamp != approval or not archive:
                        return {'status': 'unavailable', 'reason': 'target_changed'}
                result = clamav.scan_clamav(canonical, engine_dir=paths[0], database_dir=paths[1],
                                            deadline=deadline, cancel_event=cancel,
                                            authorize_archives=(lambda: True) if approval is not None else None,
                                            interactive=not _has_scan_privilege(win))
                response = dict(_scan_response(result), macro=hint)
                if response["status"] == "threat":
                    name = clamav._windows_path(canonical)
                    initial = os.lstat(name)
                    if initial.st_nlink == 1:
                        digest = content_hash(name, check)
                        if _identity(os.lstat(name)) == _identity(initial):
                            response["target"] = (canonical, digest, _identity(initial))
                return response
        except (OSError, ValueError, clamav._Stop):
            return {'status': 'unavailable', 'reason': 'target_unreadable'}

    def _stop_folder_prescan(self):
        if self._folder_prescan is not None:
            self._folder_prescan.cancel.set()

    def _review_prescan_archive(self):
        candidate = self._prescan_archive
        if self._closing or candidate is None or self._prescan_archive_busy:
            return
        owner, target, paths = candidate
        if owner is not self._folder_prescan or owner.cancel.is_set():
            return
        if not messagebox.askyesno(t("确认扫描压缩文档"),
                                   t("仅静态扫描，不运行宏。\n{path}", path=target[0]),
                                   parent=self, default="no"):
            return
        if self._closing or candidate is not self._prescan_archive or owner.cancel.is_set():
            return
        self._prescan_archive = None
        self._prescan_archive_busy = True
        self._prescan_archive_btn.configure(state="disabled")

        def run():
            try:
                result = self._prescan_file(target[0], paths, owner.cancel, approval=target)
            except Exception:
                result = {'reason': 'scan_failed'}
            self._folder_scan_events.put((owner, 'archive_done', (os.path.basename(target[0]), result)))

        try:
            worker = threading.Thread(target=run, daemon=True, name='VirusWise approved archive scan')
            worker.start()
            self._scan_workers.add(worker)
        except RuntimeError:
            self._folder_scan_events.put((owner, 'archive_done', (os.path.basename(target[0]), {'reason': 'scan_failed'})))

    def _review_prescan_hit(self):
        target = self._prescan_last_hit
        if target is None or self._prescan_isolation_busy or self._closing:
            return
        path, digest, identity = target
        if not messagebox.askyesno(t("确认隔离"), t("ClamAV 命中此文件，要隔离吗？\n{path}", path=path),
                                   parent=self, default="no") or self._closing:
            return
        if self._prescan_last_hit is target:
            self._prescan_last_hit = None
        self._prescan_isolation_busy = True
        self._prescan_isolation_btn.configure(state="disabled")

        def run():
            import ntpath
            from contextlib import ExitStack
            from core import clamav
            try:
                win = clamav._Windows()
                with ExitStack() as parents:
                    clamav._dir_chain(win, ntpath.dirname(path), parents, lambda: None)
                    result = quarantine(clamav._windows_path(path), expected_sha256=digest,
                                        expected_identity=identity)
            except (OSError, ValueError):
                result = {"status": "failed"}
            self._prescan_isolation_events.put(result)

        try:
            threading.Thread(target=run, daemon=True, name='VirusWise prescan isolation').start()
        except RuntimeError:
            if self._prescan_last_hit is None:
                self._prescan_last_hit = target
            self._prescan_isolation_events.put({'status': 'failed'})

    def _drain_folder_prescan(self):
        try:
            outcome = self._prescan_isolation_events.get_nowait()
        except queue.Empty:
            pass
        else:
            self._prescan_isolation_busy = False
            self._prescan_isolation_btn.configure(state="normal" if self._prescan_last_hit else "disabled")
            label = {"isolated": "预扫命中文件已隔离", "copied_not_removed": "隔离区已保存副本，原文件仍保留"}
            main_log(t(label.get(outcome.get("status"), "预扫隔离失败，未确认移除原文件")))
        while True:
            try:
                owner, event, detail = self._folder_scan_events.get_nowait()
            except queue.Empty:
                break
            if event == 'archive_done':
                self._prescan_archive_busy = False
                if owner is self._folder_prescan and not owner.cancel.is_set():
                    name, report = detail
                    self._render_prescan_result(owner, name, report)
                self._prescan_archive_btn.configure(state="normal" if self._prescan_archive else "disabled")
                continue
            if owner is not self._folder_prescan:
                continue
            if event == 'started':
                main_log(t("已启动所选目录的 ClamAV 后台预扫"))
            elif event == 'error':
                main_log(t("目录预扫不可用：{error}", error=detail))
            elif event == 'stopped':
                main_log(t("目录预扫已停止"))
                self._folder_prescan = None
                self._prescan_archive = None
                self._prescan_archive_btn.configure(state="disabled")
        state = self._folder_prescan
        if state is None or state.worker is None or state.cancel.is_set():
            return
        for _ in range(20):
            try:
                result = state.worker.results.get_nowait()
            except queue.Empty:
                break
            report = result.value or {'reason': result.error}
            self._render_prescan_result(state, result.relative_path, report)

    def _render_prescan_result(self, state, name, report):
        status = report.get('status')
        if status == 'threat' and report.get('target'):
            self._prescan_last_hit = report['target']
            if not self._prescan_isolation_busy:
                self._prescan_isolation_btn.configure(state="normal")
        label = {'threat': 'ClamAV 命中 · 建议先不要打开', 'not_flagged': 'ClamAV 未命中'}.get(status, '未完成扫描')
        why = report.get('reason')
        if why == 'archive_confirmation_required':
            label = '压缩包等待确认扫描'
            why = None
            if report.get('archive'):
                self._prescan_archive = (state, *report['archive'])
                if not self._prescan_archive_busy:
                    self._prescan_archive_btn.configure(state="normal")
        macro = {'present': ' · 检测到 Word 宏，不代表恶意', 'unknown': ' · Word 宏状态未知'}.get(report.get('macro'))
        main_log(f"{t(label)}: {name}{t(macro) if macro else ''}{' · ' + str(why) if why else ''}")

    def _log_ad_file_event(self, msg):
        path = msg['path']
        if msg['type'] == 'file_monitor_error':
            text = "目录监控已中断：{path} — {error}" if msg['fatal'] else "目录监控异常：{path} — {error}"
            main_log(t(text, path=path, error=msg['detail']))
        elif msg['event'] == 'deleted':
            main_log(t("检测到删除：{path}", path=path))
            now = time.monotonic()
            deletions = self._ad_deletions
            while deletions and now - deletions[0] > 5:
                deletions.popleft()
            deletions.append(now)
            threshold = self.config['batch_delete_threshold']
            if len(deletions) >= threshold:
                main_log(t("检测到批量删除（{count} 项）：{path}", count=len(deletions), path=path))
                deletions.clear()
        elif msg['event'] == 'modified':
            main_log(t("检测到修改：{path}", path=path))

    # 说明：下面名为 start suspended refresh 的函数负责实现本模块中的一项具体功能。
    def _start_suspended_refresh(self):
        self.refresh_suspended_table()
        self.suspended_timer_id = self.after(5000, self._start_suspended_refresh)

    # 说明：下面名为 set progress 的函数负责实现本模块中的一项具体功能。
    def _set_progress(self, value, text):
        if value is None:
            if not self._progress_active:
                self.prog_bar.configure(mode="indeterminate")
                self.prog_bar.start()
                self._progress_active = True
        else:
            if self._progress_active:
                self.prog_bar.stop()
                self.prog_bar.configure(mode="determinate")
                self._progress_active = False
            self._progress_value = max(0, min(100, value))
            self.prog_bar.set(self._progress_value / 100.0)
        if text:
            self.prog_label.configure(text=text)
            self.prog_label.pack(anchor="w", padx=10, pady=(0, 4))
        else:
            self.prog_label.pack_forget()

    def _show_clamav_progress(self, event):
        scanned = event.get('scanned', 0)
        skipped = event.get('skipped', 0)
        hits = event.get('hits', 0)
        total = event.get('total')
        drive = os.path.splitdrive(event.get('current') or '')[0]
        stage = event.get('stage')
        if stage == 'preflight':
            text = t("正在检查扫描范围内的压缩包")
        elif stage == 'inventory':
            text = t("正在统计文件") if not scanned else t("正在寻找下一批文件")
        elif stage == 'loading':
            text = t("正在加载病毒库")
        else:
            text = t("正在扫描")
        label = t("{status}{drive} · 已扫 {scanned:,} · 命中 {hits:,} · 跳过 {skipped:,}",
                  status=text, drive=f' {drive}' if drive else '', scanned=scanned, hits=hits, skipped=skipped)
        pct = None
        now = time.monotonic()
        sample = self._clamav_rate_sample
        if sample is None:
            self._clamav_rate_sample = (scanned, now)
        elif scanned > sample[0] and now - sample[1] >= 1:
            rate = (scanned - sample[0]) / (now - sample[1])
            self._clamav_rate = rate if self._clamav_rate is None else 0.6 * self._clamav_rate + 0.4 * rate
            self._clamav_rate_sample = (scanned, now)
        if total and scanned <= total:
            pct = min(99, scanned * 100 / total)
            label += t(" · 共 {total:,} 项", total=total)
            if scanned >= 10 and total > scanned and self._clamav_rate:
                remaining = min(24 * 3600, math.ceil((total - scanned) / self._clamav_rate))
                duration = (t("{minutes} 分钟", minutes=math.ceil(remaining / 60)) if remaining >= 60
                            else t("{seconds} 秒", seconds=remaining))
                label += t(" · 预计剩余 {duration}", duration=duration)
        self._set_progress(pct, label)

    # 说明：下面名为 delayed start active defense 的函数负责实现本模块中的一项具体功能。
    def _delayed_start_active_defense(self):
        self._ad_start_timer = None
        if self.config['ad_enabled'] and getattr(self, '_record_cancel', None) is None:
            self._apply_ad_settings()

    # 说明：下面名为 post scan event 的函数负责实现本模块中的一项具体功能。
    def _post_scan_event(self, scan_id, kind, payload, cancel=None):

        while not self._closing and scan_id == self._scan_id:
            if cancel is not None and cancel.is_set():
                return
            try:
                self._scan_events.put((scan_id, kind, payload), timeout=0.1)
                return
            except queue.Full:
                continue

    # 说明：下面名为 drain scan events 的函数负责实现本模块中的一项具体功能。
    def _drain_scan_events(self):
        if self._closing:
            return
        self._drain_clamav_events()
        for _ in range(100):
            try:
                scan_id, kind, payload = self._scan_events.get_nowait()
            except queue.Empty:
                break
            if scan_id != self._scan_id:
                continue
            if kind == "log":
                self.scan_log_box.insert("end", str(payload) + "\n")
            elif kind == "progress":
                if not self._scan_cancel.is_set():
                    self._set_progress(*payload)
            elif kind == "clamav_progress":
                if not self._scan_cancel.is_set():
                    self._show_clamav_progress(payload)
            elif kind == "clamav_archive_confirm":
                self._confirm_clamav_archives(payload)
                if self._closing:
                    return
            elif kind == "done":
                self._finish_scan(payload)
            elif kind == "signatures":
                generation, updates = payload
                if generation == self._render_generation:
                    for item_id, text in updates:
                        cb = self._checkboxes.get(item_id)
                        if cb is not None:
                            cb.configure(text=text)
        self._scan_workers = {t for t in self._scan_workers if t.is_alive()}
        self._scan_ui_timer = self.after(50, self._drain_scan_events)

    # 说明：下面名为 start scan worker 的函数负责实现本模块中的一项具体功能。
    def _start_scan_worker(self, target, *args):
        worker = threading.Thread(target=target, args=args, daemon=True)
        self._scan_workers.add(worker)
        try:
            worker.start()
        except Exception:
            self._scan_workers.discard(worker)
            raise

    # 说明：下面名为 cancel render 的函数负责实现本模块中的一项具体功能。
    def _cancel_render(self):
        self._render_generation += 1
        self._signature_cancel.set()
        if self._render_timer is not None:
            self.after_cancel(self._render_timer)
            self._render_timer = None

    # 说明：下面名为 clear scan results 的函数负责实现本模块中的一项具体功能。
    def _clear_scan_results(self):
        self._cancel_render()
        for widget in self.file_scroll_frame.winfo_children():
            widget.destroy()
        self.file_checkbuttons.clear()
        self._checkboxes.clear()
        self._selection.clear()
        self.danger_files.clear()
        self.scan_results.clear()
        self.proc_btn.configure(state="disabled")
        self.scan_log_box.delete("1.0", "end")
        self._clamav_details = None
        self._scan_details_btn.pack_forget()
        self._clamav_rate_sample = self._clamav_rate = None
        self._set_progress(0, "")

    # 说明：下面名为 prepare scan ui 的函数负责实现本模块中的一项具体功能。
    def prepare_scan_ui(self):

        self._clear_scan_results()

    # 说明：下面名为 remember selection 的函数负责实现本模块中的一项具体功能。
    def _remember_selection(self):
        for item_id, cb in self._checkboxes.items():
            self._selection[item_id] = bool(cb.get())

    # 说明：下面名为 toggle all 的函数负责实现本模块中的一项具体功能。
    def toggle_all(self):
        self._remember_selection()
        eligible = [f['item_id'] for f in self.danger_files if f.get('can_quarantine')]
        new_state = not all(self._selection.get(item_id, False) for item_id in eligible)
        for item_id in eligible:
            self._selection[item_id] = new_state
            cb = self._checkboxes.get(item_id)
            if cb is not None:
                cb.select() if new_state else cb.deselect()
        self.update_btn_text()

    # 说明：下面名为 update btn text 的函数负责实现本模块中的一项具体功能。
    def update_btn_text(self):
        self._remember_selection()
        enabled = any(f.get('can_quarantine') and self._selection.get(f['item_id'], False)
                      for f in self.danger_files)
        self.proc_btn.configure(state="normal" if enabled and not self.scanning else "disabled")

    # 说明：下面名为 process selected 的函数负责实现本模块中的一项具体功能。
    def process_selected(self):
        if self.scanning or self._closing:
            return
        self._remember_selection()
        removed = set()
        for item in self.danger_files:
            item_id = item['item_id']
            if not item.get('can_quarantine') or not self._selection.get(item_id, False):
                continue
            try:
                expected_hash = item.get('sha256')
                if not expected_hash:
                    raise ValueError("缺少扫描时的文件摘要，请重新扫描后再隔离")
                result = quarantine(item['path'], expected_sha256=expected_hash)
            except Exception as exc:
                result = {'status': 'failed', 'error': str(exc)}
            item['quarantine_result'] = dict(result)
            item['remediation_state'] = result['status']
            item['error'] = result.get('error') or ''
            archive = result.get('archive_path') or t("无已发布归档")
            if result['status'] == 'isolated':
                removed.add(item_id)
                self.scan_log_box.insert("end", t("已隔离 {path} -> {archive}", path=item['path'], archive=archive) + "\n")
                if item['error']:
                    self.scan_log_box.insert("end", t("隔离清理提示: {error}", error=item['error']) + "\n")
            else:
                state = t("已保存副本，但原文件未确认移除") if result['status'] == 'copied_not_removed' else t("隔离失败，未确认移除原文件")
                self.scan_log_box.insert("end", t("{state} {path} -> {archive}: {error}", state=state, path=item['path'], archive=archive, error=item['error']) + "\n")

        self.danger_files = [f for f in self.danger_files if f['item_id'] not in removed]
        for item_id in removed:
            self._selection.pop(item_id, None)
        self.refresh_list()
        if removed:
            self.scan_log_box.insert("end", t("已隔离 {count} 个文件", count=len(removed)) + "\n")

    # 说明：下面名为 result text 的函数负责实现本模块中的一项具体功能。
    @staticmethod
    def _result_text(item):
        label = os.path.basename(item.get('path') or '') or item.get('engine', t("扫描结果"))
        result_type = item.get('type')
        if item.get('engine') == 'VirusTotal':
            result_type = {
                "白名单跳过（未经扫描）": t("白名单跳过（未经扫描）"),
                "恶意": t("恶意"),
                "恶意(上传分析)": t("恶意(上传分析)"),
                "未达到报警阈值": t("未达到报警阈值"),
                "未达到报警阈值(上传分析)": t("未达到报警阈值(上传分析)"),
            }.get(result_type, result_type)
        detail = ' '.join(str(part) for part in (result_type, item.get('error')) if part)
        remediation = {'copied_not_removed': t("仅保存副本，原文件未确认移除"),
                       'failed': t("隔离失败"), 'isolated': t("已隔离")}.get(item.get('remediation_state'), '')
        status = {
            "completed": t("已完成"),
            "pending": t("等待结果"),
            "partial": t("部分完成"),
            "unknown": t("未判定"),
            "failed": t("失败"),
            "cancelled": t("已取消"),
            "timeout": t("超时"),
            "unavailable": t("不可用"),
            "not_found": t("未收录"),
            "skipped": t("已跳过"),
        }.get(item['status'], item['status'])
        return t("{label} [{status}] {remediation} {detail} 恶意({malicious})", label=label, status=status,
                 remediation=remediation, detail=detail, malicious=item.get('malicious', '-'))

    # 说明：下面名为 refresh list 的函数负责实现本模块中的一项具体功能。
    def refresh_list(self):
        self._remember_selection()
        self._cancel_render()
        for widget in self.file_scroll_frame.winfo_children():
            widget.destroy()
        self.file_checkbuttons.clear()
        self._checkboxes.clear()
        self._remaining_to_add = deque(dict(f) for f in self.danger_files)
        self._render_timer = self.after(10, lambda g=self._render_generation: self._add_batch(g))

    # 说明：下面名为 add batch 的函数负责实现本模块中的一项具体功能。
    def _add_batch(self, generation):
        if self._closing or generation != self._render_generation:
            return
        self._render_timer = None
        for _ in range(20):
            if not self._remaining_to_add:
                break
            item = self._remaining_to_add.popleft()
            item_id = item['item_id']
            cb = ctk.CTkCheckBox(self.file_scroll_frame, text=self._result_text(item),
                               command=self.update_btn_text)
            cb.pack(anchor="w", padx=5)
            if item.get('can_quarantine'):
                if self._selection.setdefault(item_id, True):
                    cb.select()
            else:
                self._selection[item_id] = False
                cb.configure(state="disabled")
            self.file_checkbuttons.append(cb)
            self._checkboxes[item_id] = cb
        self.update_btn_text()
        if self._remaining_to_add:
            self._render_timer = self.after(10, lambda: self._add_batch(generation))
        elif self.sig_var.get():

            snapshot = tuple((f['item_id'], f.get('path'), self._result_text(f))
                             for f in self.danger_files if f.get('can_quarantine'))
            self._signature_cancel = threading.Event()
            self._start_scan_worker(self._update_signatures, self._scan_id, generation,
                                    snapshot, self._signature_cancel)

    # 说明：下面名为 update signatures 的函数负责实现本模块中的一项具体功能。
    def _update_signatures(self, scan_id, generation, snapshot, cancel):
        updates = []
        for item_id, path, text in snapshot:
            if cancel.is_set() or self._closing:
                return
            valid = check_digital_signature(path)
            updates.append((item_id, text + (t(" 签名有效") if valid else t(" 签名无效或无法验证"))))
        self._post_scan_event(scan_id, "signatures", (generation, updates), cancel)

    # 说明：下面名为 start scan thread 的函数负责实现本模块中的一项具体功能。
    @staticmethod
    def _scan_modes(engine):
        return {"ClamAV": ("单文件", "文件夹", "自定义", "全盘"),
                "VirusTotal": ("单文件", "文件夹")}.get(engine, ())

    def _scan_mode_labels(self, engine):
        labels = {
            "单文件": t("单文件"),
            "文件夹": t("文件夹"),
            "自定义": t("自定义"),
            "全盘": t("全盘"),
        }
        return tuple(labels[mode] for mode in self._scan_modes(engine))

    def _on_scan_engine_changed(self, engine):
        choices = self._scan_mode_labels(engine)
        if not choices:
            return
        self.scan_mode.configure(values=list(choices))
        if self.scan_mode.get() not in choices:
            self.scan_mode.set(choices[0])
        self._refresh_clamav_panel()

    def _on_scan_mode_changed(self, _mode):
        self._refresh_clamav_panel()

    def _refresh_clamav_panel(self):
        clamav = self.scan_engine.get() == "ClamAV"
        state = "disabled" if self.scanning else "readonly"
        self.scan_engine.configure(state=state)
        self.scan_mode.configure(state=state)
        busy = self._clamav_job is not None
        status = (self._clamav_info or {}).get('status')
        ready = status == 'ready'
        self.exec_btn.configure(state="normal" if not self.scanning and (not clamav or ready and not busy)
                                else "disabled")
        if not clamav:
            self._clamav_panel.pack_forget()
            return
        self._clamav_panel.pack(fill="x", padx=10, pady=(0, 4), after=self.scan_mode.master)
        self._clamav_status.configure(text=self._clamav_message)
        self._clamav_custom_btn.configure(state="disabled" if busy or self.scanning else "normal")
        self._clamav_deploy_btn.pack_forget()
        self._clamav_cancel_btn.pack_forget()
        if busy and self._clamav_job[1] != 'discover':
            self._clamav_cancel_btn.configure(state="disabled" if self._clamav_job[0].is_set() else "normal")
            self._clamav_cancel_btn.pack(side="left")
        if not ready and not busy:
            text = t("准备病毒库") if status == 'database_missing' else t("一键部署 ClamAV")
            self._clamav_deploy_btn.configure(text=text, state="disabled" if self.scanning else "normal")
            self._clamav_deploy_btn.pack(side="left")

    def _select_clamav_paths(self):
        if self.scanning or self._closing or self._clamav_job is not None:
            return
        current = self._clamav_info or clamav_paths(self.config)
        engine_dir = filedialog.askdirectory(
            parent=self, title=t("选择自定义 ClamAV 程序目录（包含 clamscan.exe）"),
            initialdir=current.get('engine_dir') or None, mustexist=True)
        if not engine_dir or self._closing:
            return
        database_dir = filedialog.askdirectory(
            parent=self, title=t("选择官方 ClamAV 病毒库目录（包含 CVD 与签名）"),
            initialdir=current.get('database_dir') or engine_dir, mustexist=True)
        if database_dir and not self._closing:
            self._start_clamav_setup('custom', (engine_dir, database_dir))

    def _deploy_clamav(self):
        if self.scanning or self._closing or self._clamav_job is not None:
            return
        if (self._clamav_info or {}).get('status') != 'ready':
            self._start_clamav_setup('deploy')

    def _cancel_clamav_setup(self):
        if self._clamav_job is not None:
            self._clamav_job[0].set()
            self._clamav_message = t("正在取消 ClamAV 准备…")
            self._refresh_clamav_panel()

    def _start_clamav_setup(self, operation, paths=None):
        if self._closing or self.scanning or self._clamav_job is not None:
            return
        cancel = threading.Event()
        self._clamav_job = (cancel, operation)
        self._clamav_message = t("正在准备 ClamAV…") if operation == 'deploy' else t("正在验证 ClamAV 和病毒库…")
        self._refresh_clamav_panel()
        try:
            self._start_scan_worker(self._clamav_setup_worker, cancel, operation, paths, self._clamav_info)
        except (RuntimeError, OSError) as exc:
            self._clamav_job = None
            self._clamav_message = t("无法开始准备 ClamAV：{error}", error=exc)
            self._refresh_clamav_panel()

    def _clamav_setup_worker(self, cancel, operation, paths, existing):
        try:
            from core.clamav_deploy import deploy_clamav, discover_clamav, validate_clamav

            saved = clamav_paths(load_config(strict=True))
            if operation == 'custom':
                result = dict(validate_clamav(*paths, cancel_event=cancel), custom=True)
            elif operation == 'deploy':
                # Source runs keep previous offline test assets under the repository's data/.
                # Packaged apps use their own data directory; either source is verified by the deployer.
                cache_root = DATA_DIR if getattr(sys, 'frozen', False) else os.path.join(
                    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
                result = deploy_clamav(cache_root=cache_root, existing=existing, cancel_event=cancel,
                                      progress=lambda msg: self._clamav_events.put((cancel, 'progress', msg)))
            else:
                result = discover_clamav(saved, cancel_event=cancel)
            if result['status'] == 'ready' and not cancel.is_set():
                try:
                    written = save_clamav_paths(result['engine_dir'], result['database_dir'],
                                                 custom=result.get('custom', False), expected=saved,
                                                 cancel_event=cancel)
                    if not written:
                        result = dict(result, message="ClamAV 已就绪；另一窗口修改了保存位置，本次可直接扫描。", ui_message=t("ClamAV 已就绪；另一窗口修改了保存位置，本次可直接扫描。"))
                except InterruptedError:
                    raise
                except (OSError, ValueError) as exc:
                    result = dict(result, message=f"ClamAV 已就绪，但未保存位置：{exc}", ui_message=t("ClamAV 已就绪，但未保存位置：{error}", error=exc))
            elif cancel.is_set() and result['status'] == 'ready':
                result = dict(status='cancelled', message="已取消保存 ClamAV 位置，重启后可重新识别。", ui_message=t("已取消保存 ClamAV 位置，重启后可重新识别。"))
        except InterruptedError:
            result = dict(status='cancelled', message="已取消准备 ClamAV。", ui_message=t("已取消准备 ClamAV。"))
        except Exception as exc:
            result = dict(status='failed', message=f"ClamAV 准备失败：{exc}", ui_message=t("ClamAV 准备失败：{error}", error=exc))
        self._clamav_events.put((cancel, 'done', result))

    @staticmethod
    def _clamav_setup_display(message):
        # Only known UI messages are translated; diagnostic details pass through verbatim.
        return {
            "ClamAV 1.5.5 已就绪；官方签名病毒库已验证并成功加载。": t("ClamAV 1.5.5 已就绪；官方签名病毒库已验证并成功加载。"),
            "未找到受保护的 ClamAV 1.5.5 x64 引擎。": t("未找到受保护的 ClamAV 1.5.5 x64 引擎。"),
            "已有兼容的 ClamAV 引擎；缺少完整的官方签名病毒库。": t("已有兼容的 ClamAV 引擎；缺少完整的官方签名病毒库。"),
            "ClamAV 无法验证或加载所选病毒库的官方分离签名。": t("ClamAV 无法验证或加载所选病毒库的官方分离签名。"),
            "ClamAV 位置不受信任；请使用受保护的 Program Files 下的目录。": t("ClamAV 位置不受信任；请使用受保护的 Program Files 下的目录。"),
            "已取消 ClamAV 操作。": t("已取消 ClamAV 操作。"),
            "ClamAV 操作超时。": t("ClamAV 操作超时。"),
            "ClamAV 输出超出安全限制。": t("ClamAV 输出超出安全限制。"),
            "校验本机缓存的 ClamAV 发布 ZIP…": t("校验本机缓存的 ClamAV 发布 ZIP…"),
            "下载 Cisco 的固定版本 ClamAV ZIP…": t("下载 Cisco 的固定版本 ClamAV ZIP…"),
            "在受保护的暂存目录中检查并解压已验证的 ZIP…": t("在受保护的暂存目录中检查并解压已验证的 ZIP…"),
            "验证官方分离签名，并测试 ClamAV 病毒库加载…": t("验证官方分离签名，并测试 ClamAV 病毒库加载…"),
            "在受保护的暂存目录中验证本机缓存病毒库…": t("在受保护的暂存目录中验证本机缓存病毒库…"),
            "本机缓存缺失或未通过验证；将尝试获取官方病毒库。": t("本机缓存缺失或未通过验证；将尝试获取官方病毒库。"),
            "通过已验证的 FreshClam 获取官方签名病毒库…": t("通过已验证的 FreshClam 获取官方签名病毒库…"),
            "检查现有 ClamAV 安装…": t("检查现有 ClamAV 安装…"),
            "检查已通过，正在发布托管 ClamAV 文件…": t("检查已通过，正在发布托管 ClamAV 文件…"),
            "ClamAV 1.5.5 已就绪；官方签名病毒库已验证并成功加载。 受保护的临时目录未能完全清理。": t("ClamAV 1.5.5 已就绪；官方签名病毒库已验证并成功加载。 受保护的临时目录未能完全清理。"),
        }.get(message, message)

    @staticmethod
    def _clamav_failure_log(diagnostic):
        stages = {
            'engine_version': '检查引擎版本', 'freshclam_download': '下载官方病毒库',
            'database_load': '验证并加载病毒库', 'filesystem': '访问文件', 'setup': '准备 ClamAV',
        }
        reasons = {
            'output_limit': '子进程输出超过 2 MiB，操作已中止',
            'timeout': '操作超时', 'launch_failed': '无法启动 ClamAV 验证进程',
            'unexpected_version': '引擎版本检查未通过',
            'validation_failed': '官方病毒库验签或加载未通过',
            'nonzero_exit': 'FreshClam 返回失败，未能取得官方病毒库',
            'PermissionError': '文件或目录访问被拒绝', 'FileNotFoundError': '未找到所需文件或目录',
            'missing_database': '缺少完整的官方病毒库或对应签名',
        }
        stage = stages.get(diagnostic.get('stage'), '阶段未确定')
        reason = reasons.get(diagnostic.get('reason'))
        if reason is None:
            if diagnostic.get('winerror') in (39, 112) or diagnostic.get('errno') == 28:
                reason = '磁盘空间不足'
            elif diagnostic.get('winerror') in (32, 33):
                reason = '文件正在被其他进程使用'
            elif diagnostic.get('winerror') == 5:
                reason = '文件或目录访问被拒绝'
            else:
                reason = '未能确定具体原因'
        detail = ' · '.join(f"{key}={value}" for key, value in diagnostic.items())
        return f"[ClamAV] 准备失败 · {stage}：{reason}" + (f" · {detail}" if detail else '')

    def _drain_clamav_events(self):
        # Worker events are independent of the selected scan and never call Tk.
        for _ in range(30):
            try:
                cancel, kind, data = self._clamav_events.get_nowait()
            except queue.Empty:
                break
            if self._clamav_job is None or self._clamav_job[0] is not cancel:
                continue
            if kind == 'progress':
                if not cancel.is_set():
                    self._clamav_message = self._clamav_setup_display(str(data))
                    main_log(f"[ClamAV] {self._clamav_message}")
            else:
                operation = self._clamav_job[1]
                self._clamav_job = None
                if (data['status'] == 'ready' or operation == 'discover' or
                        (data['status'] == 'database_missing' and (self._clamav_info or {}).get('status') != 'ready')):
                    self._clamav_info = data
                self._clamav_message = data.get('ui_message') or self._clamav_setup_display(data.get('message', ''))
                if operation != 'discover' and data['status'] not in ('ready', 'cancelled'):
                    main_log(self._clamav_failure_log(data.get('diagnostic') or {}))
                if data['status'] != 'ready' and (self._clamav_info or {}).get('status') == 'ready':
                    self._clamav_message += t(" 原 ClamAV 位置仍可用。")
            self._refresh_clamav_panel()

    def _choose_clamav_targets(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title(t("选择自定义扫描范围"))
        dialog.geometry("590x340")
        dialog.transient(self)
        ctk.CTkLabel(dialog, text=t("可以添加多个文件、文件夹或本机盘符。")).pack(anchor="w", padx=12, pady=8)
        entries = tk.Listbox(dialog, selectmode=tk.EXTENDED, exportselection=False)
        entries.pack(fill="both", expand=True, padx=12)
        controls = ctk.CTkFrame(dialog)
        controls.pack(fill="x", padx=10, pady=10)
        paths = []
        chosen = []

        def add(items):
            for item in items:
                key = os.path.normcase(os.path.normpath(item))
                if key not in (os.path.normcase(os.path.normpath(path)) for path in paths):
                    paths.append(item)
                    entries.insert(tk.END, item)
            confirm.configure(state="normal" if paths else "disabled")

        def choose_folder():
            directory = filedialog.askdirectory(parent=dialog, mustexist=True)
            if directory:
                add((directory,))

        def remove():
            for index in reversed(entries.curselection()):
                paths.pop(index)
                entries.delete(index)
            confirm.configure(state="normal" if paths else "disabled")

        def finish():
            if paths:
                chosen.extend(paths)
                dialog.destroy()

        ctk.CTkButton(controls, text=t("添加文件"), width=95,
                      command=lambda: add(filedialog.askopenfilenames(parent=dialog))).pack(side="left", padx=3)
        ctk.CTkButton(controls, text=t("添加文件夹 / 盘"), width=140, command=choose_folder).pack(side="left", padx=3)
        ctk.CTkButton(controls, text=t("移除选中"), width=125, command=remove).pack(side="left", padx=3)
        ctk.CTkButton(controls, text=t("取消"), width=65, command=dialog.destroy).pack(side="right", padx=3)
        confirm = ctk.CTkButton(controls, text=t("开始扫描"), width=90, state="disabled", command=finish)
        confirm.pack(side="right", padx=3)
        dialog.wait_visibility()
        dialog.grab_set()
        self.wait_window(dialog)
        return tuple(chosen)

    def start_scan_thread(self):
        if self.scanning or self._closing:
            messagebox.showinfo(t("提示"), t("已有扫描任务正在运行或程序正在关闭"))
            return
        engine, selected_mode = self.scan_engine.get(), self.scan_mode.get()
        mode = dict(zip(self._scan_mode_labels(engine), self._scan_modes(engine))).get(selected_mode)
        if mode not in self._scan_modes(engine):
            messagebox.showinfo(t("提示"), t("请选择有效的扫描范围"))
            return
        target = None
        allow_upload = False
        clamav_paths = None
        clamav_scope = None
        if engine == "VirusTotal":
            if not self.config.get('apikey', '').strip():
                messagebox.showerror(t("提示"), t("API Key为空"))
                return
            target = (filedialog.askopenfilename(parent=self) if mode == "单文件"
                      else filedialog.askdirectory(parent=self, mustexist=True))
            if not target:
                return
            allow_upload = messagebox.askyesno(
                t("本次任务的文件上传授权"),
                t("默认仅向VirusTotal发送文件SHA256进行查询。\n目标: {target}\n\n是否允许本次任务将未收录且不超过30MB的文件完整上传？文件夹模式包含其子目录。文件内容可能与第三方安全研究人员共享，请勿上传敏感文件。选择‘否’仍会进行哈希查询。", target=target),
                default="no")
            scan_func = self.single_file_scan if mode == "单文件" else self.folder_scan
        elif engine == "ClamAV":
            info = self._clamav_info or {}
            if info.get('status') != 'ready' or self._clamav_job is not None:
                return
            clamav_paths = (info['engine_dir'], info['database_dir'])
            if mode == "全盘":
                clamav_scope = 'full'
            elif mode == "自定义":
                clamav_scope = 'custom'
                target = self._choose_clamav_targets()
            else:
                target = (filedialog.askopenfilename(parent=self) if mode == "单文件"
                          else filedialog.askdirectory(parent=self, mustexist=True))
            if clamav_scope != 'full' and not target:
                return
            scan_func = self._scan_clamav_path
        else:
            messagebox.showinfo(t("提示"), t("请选择有效的扫描模式"))
            return
        if self._closing:
            return
        self._scan_cancel.set()
        self._scan_id += 1
        self._scan_cancel = threading.Event()
        task = MappingProxyType({'scan_id': self._scan_id, 'cancel': self._scan_cancel,
                                 'allow_network': engine == "VirusTotal",
                                 'allow_upload': bool(allow_upload),
                                 'clamav_paths': clamav_paths,
                                 'clamav_scope': clamav_scope,
                                 'config': MappingProxyType(dict(self.config))})
        self.prepare_scan_ui()
        self.scanning = True
        self._refresh_clamav_panel()
        self._set_progress(None, t("正在准备扫描"))
        self.cancel_btn.configure(state="normal")
        try:
            self._start_scan_worker(self._safe_scan, scan_func, target, task)
        except Exception as exc:
            self._finish_scan({'results': [], 'status': 'failed', 'message': f"无法启动扫描: {exc}", 'ui_message': t("无法启动扫描: {error}", error=exc)})

    # 说明：下面名为 cancel scan 的函数负责实现本模块中的一项具体功能。
    def cancel_scan(self):
        if self.scanning:
            self._scan_cancel.set()
            self.cancel_btn.configure(state="disabled")
            self._set_progress(self._progress_value, t("正在取消…"))

    # 说明：下面名为 safe scan 的函数负责实现本模块中的一项具体功能。
    def _safe_scan(self, scan_func, target, task):
        try:
            outcome = scan_func(target, task)
        except Exception as exc:
            outcome = {'results': [], 'status': 'failed', 'message': f"扫描失败: {exc}", 'ui_message': t("扫描失败: {error}", error=exc)}
        if task['cancel'].is_set() and outcome['status'] != 'cancelled':
            outcome = dict(outcome, status='cancelled', message="已取消 · 保留已扫描结果", ui_message=t("已取消 · 保留已扫描结果"))
        self._post_scan_event(task['scan_id'], "done", outcome)

    # 说明：下面名为 finish scan 的函数负责实现本模块中的一项具体功能。
    def _finish_scan(self, outcome):
        self.scanning = False
        if outcome.get('engine') == 'clamav' and outcome['status'] == 'unavailable':
            self._clamav_info = None
            self._start_clamav_setup('discover')
        self._refresh_clamav_panel()
        self.cancel_btn.configure(state="disabled")
        self.scan_results = outcome['results']
        self.danger_files = [f for f in self.scan_results
                             if f['verdict'] not in ('not_flagged', 'whitelisted')
                             and (f.get('engine') != 'ClamAV' or f['verdict'] == 'malicious')]
        self._clamav_details = outcome.get('clamav') if outcome.get('engine') == 'clamav' else None
        if self._clamav_details:
            self._scan_details_btn.pack(side="left", padx=5)
        unresolved = sum(f['status'] != 'completed' for f in self.scan_results)
        malicious = sum(f['verdict'] == 'malicious' for f in self.scan_results)
        message = outcome.get('ui_message') or self._scan_summary_display(outcome) or t("命中 {hits} 项 · 未判定或失败 {unresolved} 项", hits=malicious, unresolved=unresolved)
        self.scan_log_box.insert("end", message + "\n")
        self._set_progress(100 if outcome['status'] == 'completed' else self._progress_value, "")
        self.refresh_list()

    @staticmethod
    def _scan_summary_display(outcome):
        message = outcome.get('message') or ''
        labels = {
            "扫描时限无效": t("扫描时限无效"),
            "ClamAV 需要原生 Windows x64": t("ClamAV 需要原生 Windows x64"),
            "无法验证 Program Files 中的 ClamAV 安装": t("无法验证 Program Files 中的 ClamAV 安装"),
            "缺少官方病毒库或分离签名": t("缺少官方病毒库或分离签名"),
            "病毒库加载或签名校验失败": t("病毒库加载或签名校验失败"),
            "需要官方 ClamAV 1.5.5 Windows x64 引擎": t("需要官方 ClamAV 1.5.5 Windows x64 引擎"),
            "无法在 Windows 安全限制下启动 ClamAV": t("无法在 Windows 安全限制下启动 ClamAV"),
            "无法安全读取目标": t("无法安全读取目标"),
            "已取消 · 保留已扫描结果": t("已取消 · 保留已扫描结果"),
            "扫描超时": t("扫描超时"),
            "ClamAV 输出超限": t("ClamAV 输出超限"),
            "ClamAV 未确认完整覆盖": t("ClamAV 未确认完整覆盖"),
            "没有可扫描的文件": t("没有可扫描的文件"),
            "扫描批次超限": t("扫描批次超限"),
            "扫描目标发生变化": t("扫描目标发生变化"),
            "无法清理本次扫描的临时解包目录": t("无法清理本次扫描的临时解包目录"),
            "无法安全建立临时解包目录": t("无法安全建立临时解包目录"),
            "扫描完成": t("扫描完成"),
            "扫描不完整": t("扫描不完整"),
            "扫描失败": t("扫描失败"),
            "扫描不可用": t("扫描不可用"),
            "ClamAV 未返回可用说明": t("ClamAV 未返回可用说明"),
            "客户端协作式等待已停止；不能据此认定远端或系统服务已停止扫描": t("客户端协作式等待已停止；不能据此认定远端或系统服务已停止扫描"),
        }
        if message in labels:
            return labels[message]
        if outcome.get('engine') != 'clamav':
            return message
        summary, daily_marker, daily_detail = message.partition(' 日库版本：')
        label, separator, _ = summary.partition(' · 已扫描 ')
        report = outcome.get('clamav') or {}
        stats = report.get('statistics') or {}
        if label not in labels or (separator and not all(
                key in stats for key in ('confirmed_files', 'hit_files', 'skipped_files'))):
            return message
        result = t("{label} · 已扫描 {scanned:,} 项 · 命中 {hits:,} · 跳过 {skipped:,}", label=labels[label],
                   scanned=stats['confirmed_files'], hits=stats['hit_files'], skipped=stats['skipped_files']) if separator else labels[label]
        daily = (report.get('database') or {}).get('daily.cvd') or {}
        if daily_marker and 'version' in daily and 'build_time' in daily:
            result += t(" 日库版本：{version}（{date} UTC）。", version=daily['version'], date=daily['build_time'][:10])
        elif daily_marker:
            result += daily_marker + daily_detail
        return result

    def _show_scan_details(self):
        details = self._clamav_details
        if not details or self._closing:
            return
        dialog = ctk.CTkToplevel(self)
        dialog.title(t("ClamAV 扫描详情"))
        dialog.geometry("610x380")
        dialog.transient(self)
        box = ctk.CTkTextbox(dialog, wrap="word")
        box.pack(fill="both", expand=True, padx=10, pady=10)
        box.insert("end", self._format_clamav_details(details))
        box.configure(state="disabled")

    @staticmethod
    def _format_clamav_details(details):
        reasons = {"not_fixed_volume": t("不是本机固定盘"), "unsupported_volume_mount": t("没有独立盘符"),
                   "volume_enumeration_error": t("无法枚举卷"), "engine_unreadable": t("引擎无法读取"),
                   "unfinished_batch": t("批次未完成"), "not_accessible": t("无法读取"), "target_unreadable": t("无法读取目标"),
                   "unsafe_path": t("路径不受支持"), "unreadable_or_unsafe_entry": t("无法读取或链接路径"),
                   "encrypted": t("加密内容"), "archive_limit": t("归档超限"), "broken_content": t("文件损坏"),
                   "archive_declined": t("未授权扫描压缩包"), "archive_setup_error": t("无法创建压缩包临时目录"),
                   "archive_authorization_error": t("压缩包确认失败"), "archive_cleanup_error": t("解包临时目录未能清理"),
                   "file_size_limit": t("超过 1 GiB"), "too_small_to_scan": t("文件太小"),
                   "directory_limit": t("目录层级超限"), "target_changed": t("扫描期间文件变化"),
                   "incomplete_coverage": t("该批扫描未完成")}
        def counts(stats):
            scanned = stats.get('confirmed_files', stats.get('scanned', stats.get('scanned_files'))) or 0
            hits = stats.get('hit_files', stats.get('hits', stats.get('infected_files'))) or 0
            skipped = stats.get('skipped_files', stats.get('skipped')) or 0
            return t("已扫 {scanned:,} · 命中 {hits:,} · 跳过 {skipped:,}", scanned=scanned, hits=hits, skipped=skipped)
        lines = [counts(details.get('statistics') or {})]
        for name, stats in (details.get('volumes') or {}).items():
            lines.append(f"{name}  {counts(stats)}")
        skipped = details.get('skip_counts') or {}
        if skipped:
            lines.append("\n" + t("跳过原因"))
            lines.extend(t("{reason}：{count:,}", reason=reasons.get(reason, reason), count=count)
                         for reason, count in skipped.items())
        for issue in ('archive_setup_error', 'archive_authorization_error', 'archive_cleanup_error'):
            if issue in (details.get('issues') or ()) and issue not in skipped:
                lines.append(reasons[issue])
        return "\n".join(lines)

    # 说明：下面名为 scan result 的函数负责实现本模块中的一项具体功能。
    @staticmethod
    def _scan_result(task, path, status='unknown', verdict='unknown', engine='VirusTotal', **extra):
        return dict(scan_id=task['scan_id'], item_id=uuid4().hex, path=path,
                    status=status, verdict=verdict, engine=engine, error='',
                    remediation_state='not_attempted', can_quarantine=False, **extra)

    # 说明：下面名为 scan vt file 的函数负责实现本模块中的一项具体功能。
    def _scan_vt_file(self, path, task, whitelist_hashes, poll_attempts):
        from core.scanning import scan_vt_file
        return scan_vt_file(path, task, whitelist_hashes, poll_attempts)

    # 说明：下面名为 scan vt path 的函数负责实现本模块中的一项具体功能。
    def _scan_vt_path(self, target, task, poll_attempts):
        from core.scanning import scan_path
        whitelist = load_whitelist()
        hashes = {item.get('hash') for item in whitelist if item.get('hash')}
        completed = 0

        # 说明：下面名为 on event 的函数负责实现本模块中的一项具体功能。
        def on_event(event):
            nonlocal completed
            if event['type'] == 'result':
                completed += 1
                event['result']['scan_id'] = task['scan_id']
                self._post_scan_event(task['scan_id'], "progress", (
                    0, t("扫描中，已完成 {count} 项: {name}", count=completed, name=os.path.basename(event['result']['path']))))

        outcome = scan_path(
            target, 'virustotal', allow_network=task.get('allow_network', False),
            allow_upload=task['allow_upload'], api_key=task['config'].get('apikey', ''),
            sensitive=task['config'].get('sensitive', False), whitelist_hashes=hashes,
            cancel_event=task['cancel'], timeout=task.get('timeout', 7200),
            poll_attempts=poll_attempts, on_event=on_event)
        outcome['scan_id'] = task['scan_id']
        for item in outcome['results']:
            item['scan_id'] = task['scan_id']
        return outcome

    def _confirm_clamav_archives(self, request):
        try:
            if not self._closing and not request['cancel'].is_set():
                request['allowed'] = messagebox.askyesno(
                    t("确认压缩包扫描"),
                    t("有压缩包，扫描可能较慢。\n\n是否检查压缩包内容？选择「否」会跳过压缩包，继续扫描其他文件。"),
                    parent=self, default="no") is True
        finally:
            request['answered'].set()

    def _request_clamav_archive_consent(self, scan_id, cancel):
        # The scanner runs on a worker; only the Tk thread may show a dialog.
        request = {'answered': threading.Event(), 'allowed': False, 'cancel': cancel}
        self._post_scan_event(scan_id, "clamav_archive_confirm", request, cancel)
        while not self._closing and not cancel.is_set() and scan_id == self._scan_id:
            if request['answered'].wait(0.1):
                return request['allowed'] and not cancel.is_set() and not self._closing
        return False

    def _scan_clamav_path(self, target, task):
        from core.scanning import scan_path

        scan_id = task['scan_id']
        engine_dir, database_dir = task['clamav_paths']
        scope = task.get('clamav_scope')
        self._post_scan_event(scan_id, "progress", (None, t("正在准备 ClamAV 扫描")), task['cancel'])

        def on_event(event):
            if event.get('type') == 'progress':
                self._post_scan_event(scan_id, "clamav_progress", event, task['cancel'])

        outcome = scan_path(
            target, 'clamav', clamav_engine_dir=engine_dir, clamav_database_dir=database_dir,
            clamav_scope=scope, cancel_event=task['cancel'], on_event=on_event,
            timeout=task.get('timeout', 43200 if scope in ('full', 'custom') else 7200),
            authorize_archives=lambda: self._request_clamav_archive_consent(scan_id, task['cancel']))
        outcome['scan_id'] = scan_id
        for item in outcome['results']:
            item['scan_id'] = scan_id
        return outcome

    # 说明：下面名为 single file scan 的函数负责实现本模块中的一项具体功能。
    def single_file_scan(self, target, task):
        if not os.path.isfile(target):
            return {'results': [], 'status': 'failed', 'message': "目标不是有效文件", 'ui_message': t("目标不是有效文件")}
        return self._scan_vt_path(target, task, 20)

    # 说明：下面名为 folder scan 的函数负责实现本模块中的一项具体功能。
    def folder_scan(self, target, task):
        if not os.path.isdir(target):
            return {'results': [], 'status': 'failed', 'message': "目标不是有效文件夹", 'ui_message': t("目标不是有效文件夹")}
        return self._scan_vt_path(target, task, 6)

    # 说明：下面名为 destroy 的函数负责实现本模块中的一项具体功能。
    def destroy(self, *, update_session=None):
        if self._closing or self._close_prompt_open:
            return
        if update_session is not None:
            cancel = self._update_cancel
            if (self._update_ready_session is not update_session
                    or cancel is None or cancel.is_set()):
                return
            failure = display_failure = None
            if self._update_blocked_by_work():
                failure = self._update_busy_message()
            else:
                try:
                    update_session.commit()
                except Exception as exc:
                    failure = f"无法提交更新：{exc}"
                    display_failure = t("无法提交更新：{error}", error=exc)
            if failure is not None:
                cancel.set()
                self._cancel_update_session(update_session)
                self._report_update_failure(failure, display_message=display_failure)
                return
        else:


            if self._update_cancel is not None:
                self._update_cancel.set()
            if self._service_busy:
                self._close_prompt_open = True
                try:
                    confirmed = messagebox.askyesno(
                        t("服务操作尚未确认"), t("后台服务操作尚未返回。关闭窗口不会撤回已提交的请求，结果可能无法显示。\n仍要关闭吗？"),
                        parent=self)
                finally:
                    self._close_prompt_open = False
                if not confirmed:
                    return
        with self._ad_result_lock:
            self._closing = True
            try:
                self.ad = self._ad_apply_results.get_nowait()[0]
                self.ad_restarting = False
            except queue.Empty:
                pass
        clear_event_sink(self._log_sink)
        self.after_cancel(self._log_timer)
        self._close_download_inbox()
        self._stop_disk_health()
        self._stop_folder_prescan()
        if self._cleanup_job is not None:
            self._cleanup_job.set()
        if self._cleanup_timer is not None:
            self.after_cancel(self._cleanup_timer)
        recording_cancel = getattr(self, '_record_cancel', None)
        if recording_cancel is not None:
            recording_cancel.set()
        self._shutdown_during_scan = self.scanning
        if self._clamav_job is not None:
            self._clamav_job[0].set()
        self._scan_cancel.set()
        self._signature_cancel.set()
        self._cancel_render()
        self._set_progress(self._progress_value, "")
        self.exec_btn.configure(state="disabled")
        self.cancel_btn.configure(state="disabled")
        self.proc_btn.configure(state="disabled")
        self._cleanup_all_rick_popups()
        for timer in (getattr(self, 'ad_check_timer', None),
                      getattr(self, 'suspended_timer_id', None), self._ad_start_timer,
                      self._scan_ui_timer, self._service_ui_timer, self._service_probe_timer,
                      self._update_timer, self._update_poll_timer, self._update_install_timer):
            if timer is not None:
                self.after_cancel(timer)
        self._update_timer = None
        self._update_poll_timer = None
        self._update_install_timer = None

        if self.ad and not self.ad_restarting:
            threading.Thread(target=self.ad.stop, daemon=True).start()
        self._wait_for_scan_workers(time.monotonic() + 5)

    # 说明：下面名为 wait for scan workers 的函数负责实现本模块中的一项具体功能。
    def _wait_for_scan_workers(self, deadline):
        alive = [worker for worker in self._scan_workers if worker.is_alive()]
        if alive and time.monotonic() < deadline:
            self._set_progress(self._progress_value, t("正在取消后台扫描…"))
            self.after(50, lambda: self._wait_for_scan_workers(deadline))
            return

        if alive or self._shutdown_during_scan:
            messagebox.showwarning(
                t("关闭时的扫描状态"),
                t("已请求取消扫描。")
                + (t(" 后台任务尚未退出。") if alive else ""))
        if getattr(sys, 'app', None) is self:
            sys.app = None
        super().destroy()
