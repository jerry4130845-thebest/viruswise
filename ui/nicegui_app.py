"""VirusWise desktop home, scan workspace, and settings."""
import asyncio
import sys
from collections import deque
from contextlib import suppress
from queue import Empty, SimpleQueue

import psutil
from nicegui import app, ui

from ui.i18n import set_locale, t
from ui.nicegui_preferences import load_desktop_preferences
from ui.nicegui_about import AboutPanel
from ui.nicegui_defense import DefensePage, SecurityHistoryPage, display_service_status
from ui.nicegui_defense_alert import DefenseAlert
from ui.nicegui_download import DownloadPage
from ui.nicegui_download_alert import DownloadAlert
from ui.nicegui_scan import ScanPage
from ui.nicegui_selfcheck import HomeCheck
from ui.nicegui_popup_preview import PopupPreview
from ui.nicegui_quarantine import PENDING_TITLE, QuarantinePage
from ui.nicegui_settings import SettingsPage, settings_card, settings_card_body
from ui.nicegui_theme import apply_theme
from ui.nicegui_tools import ToolsPage
from ui.nicegui_vt import VirusTotalPage
from utils.logging import clear_event_sink, main_log, set_event_sink
from versions import CURRENT_VERSION


def _resource_sample():
    """Measure activity, not disk capacity. Run off the UI thread."""
    import time
    values = {}
    query = counter = None
    try:
        with suppress(Exception):
            import win32pdh as pdh
            query = pdh.OpenQuery()
            path = pdh.MakeCounterPath((None, 'PhysicalDisk', '_Total', None, -1, '% Idle Time'))
            counter = pdh.AddEnglishCounter(query, path)
            pdh.CollectQueryData(query)
        start = time.monotonic()
        with suppress(psutil.Error, OSError):
            values['CPU'] = psutil.cpu_percent(interval=.25)
        with suppress(psutil.Error, OSError):
            values['内存'] = psutil.virtual_memory().percent
        if counter is not None and time.monotonic() - start >= .2:
            with suppress(Exception):
                pdh.CollectQueryData(query)
                _, idle = pdh.GetFormattedCounterValue(counter, pdh.PDH_FMT_DOUBLE)
                values['磁盘'] = max(0, min(100, 100 - idle))
    finally:
        if query is not None:
            with suppress(Exception):
                pdh.CloseQuery(query)
    return values


def _resource_card(values):
    high = [name for name, limit in (('CPU', 85), ('内存', 85), ('磁盘', 90))
            if values.get(name, 0) >= limit]
    title = '、'.join(high) + '占用高' if high else ('资源占用正常' if len(values) == 3 else '资源占用')
    detail = ' · '.join(f'{name} {value:.0f}%' for name, value in values.items())
    return title, detail or '暂时无法读取'


_HERO = {
    'neutral': ('shield', '#52647c', '#e7ecf3', '#f5f7fa', '#d6dee9'),
    'ok': ('verified_user', '#24599e', '#dceafe', '#edf4ff', '#cedff7'),
    'warning': ('warning_amber', '#865500', '#ffe5a0', '#fff6db', '#eed184'),
    'error': ('cancel', '#bd2333', '#ffcdd2', '#fff0f1', '#efa3ad'),
}


class Desktop:
    def __init__(self, *, restricted_reason: str | None = None, inbox_session=None,
                 inbox_unavailable_reason: str | None = None, on_standard_restart=None, on_install_exit=None):
        # The entry point supplies None only after confirming elevation.
        self._restricted_reason = restricted_reason
        self._inbox_session = inbox_session
        self._inbox_unavailable_reason = inbox_unavailable_reason
        self._on_standard_restart = on_standard_restart
        self._on_install_exit = on_install_exit
        self._quarantine = None
        self._downloads = None
        self._defense = None
        self._security = None
        self._defense_alert = DefenseAlert() if restricted_reason is None else None
        if self._defense_alert is not None:
            from ui.nicegui_defense_popup import register_popup
            register_popup()
        self._whitelist = None
        self._about = None
        self._tools = None
        self._download_alert = DownloadAlert()
        self._website_alert = DownloadAlert(website=True)
        self._website_test_alert = DownloadAlert(website=True, test=True)
        self._queue = SimpleQueue()
        self._sink = self._queue.put
        self._history = deque(maxlen=200)
        self._scan = None
        self._vt = None
        self._client = None
        self._stopping = False
        set_event_sink(self._sink)
        main_log('VirusWise 桌面已启动。')
        self._pump = app.timer(0.15, self._read_logs)
        self._home_state = ('正在检查保护状态…', '正在查询 Windows 防御服务。')
        self._home_title = None
        self._last_service_message = None
        self._service_sample = {}
        self._check = None
        self._service_query = None
        self._service_timer = app.timer(5, self._poll_service_log)
        self._health = None
        if restricted_reason is None:
            from ui.nicegui_protection_health import HealthSession
            self._health = HealthSession()
        app.on_shutdown(self.shutdown)
        self._service_alerts = None
        self._privacy_monitor = None
        try:
            from core.privacy_monitor import start_privacy_monitor
            self._privacy_monitor = start_privacy_monitor()
        except (ImportError, OSError, RuntimeError, ValueError):
            main_log('隐私提醒未能启动。')

    async def _poll_service_log(self):
        if self._stopping:
            return
        page = self._defense
        revision = page._service_revision if page is not None else None
        if page is not None and (page._service_busy or page._busy):
            return
        if self._service_query is None or self._service_query.done():
            self._service_query = asyncio.create_task(asyncio.to_thread(display_service_status, include_history=True))
        else:
            # The timer and a manual check may overlap. Only one publishes this sample.
            with suppress(Exception):
                await asyncio.wait_for(asyncio.shield(self._service_query), 4)
            return
        try:
            result = await asyncio.wait_for(asyncio.shield(self._service_query), 4)
        except Exception:
            result = {}
        if self._stopping or (page is not None and (page._busy or page._service_busy or page._service_revision != revision)):
            return
        if not isinstance(result, dict):
            result = {}
        if page is not None and page is self._defense:
            page.accept_service_poll(result, revision)
        self._observe_service(result)

    def _observe_service(self, result):
        self._service_sample = result if isinstance(result, dict) else {}
        if self._check is None:
            return
        page = self._defense
        intent = page._service_intent if page is not None else None
        if page is not None:
            page._service_intent = None
        self._check.observe(self._service_sample, intent)

    def publish_protection(self, status):
        self._home_state = status.title, status.detail
        self._home_title.set_text(status.title)
        self._home_note.set_text(status.detail)
        icon, ink, start, end, border = _HERO[status.level]
        self._home_icon.set_name(icon)
        self._home_icon.style(replace=f'color:{ink}')
        self._hero.style(replace=f'background:linear-gradient(120deg, {start}, {end} 70%);'
                                 f'border-color:{border};color:#192337')
        self._details.set_visibility(status.level in ('warning', 'error'))
        if self._defense is not None:
            self._defense.show_protection(status)
        sample = self._service_sample
        message = status.title + ' · ' + status.detail
        if sample.get('readiness') == 'delay_waiting':
            message = '服务已延迟-等待中 · ' + message
        elif status.level == 'ok' and sample.get('ready') is True:
            message = '服务已准备好 · ' + message
        if message != self._last_service_message:
            self._last_service_message = message
            main_log(t(message))

    def _open_check(self):
        self._check.panel.open()
        ui.run_javascript(f'document.getElementById("c{self._check.panel.id}")?.scrollIntoView({{block:"nearest"}})')

    def _read_logs(self):
        for _ in range(100):
            try:
                kind, payload = self._queue.get_nowait()
            except Empty:
                return
            if kind == 'main_log':
                line = str(payload)
                self._history.append(line)
                if self._client is not None:
                    self._log.push(line)

    async def _refresh_quarantine(self):
        if self._quarantine is not None and not self._stopping:
            await self._quarantine.refresh()

    async def shutdown(self):
        if self._stopping:
            return
        self._stopping = True
        if self._service_alerts is not None:
            self._service_alerts.close()
        clear_event_sink(self._sink)
        self._pump.deactivate()
        self._service_timer.deactivate()
        if self._health is not None:
            self._health.close()
        if self._privacy_monitor is not None:
            await asyncio.to_thread(self._privacy_monitor.close)
        self._download_alert.close()
        self._website_alert.close()
        self._website_test_alert.close()
        if self._defense_alert is not None:
            self._defense_alert.close()
        if self._downloads is None and self._inbox_session is not None:
            await asyncio.to_thread(self._inbox_session.close)
        await asyncio.gather(*(page.shutdown() for page in (self._scan, self._vt, self._downloads,
                                                            self._defense, self._whitelist, self._security,
                                                            self._tools, self._about, self._quarantine)
                               if page is not None))

    def render(self):
        if self._client is not None:
            ui.label('桌面窗口已经打开。请回到原窗口。').classes('m-6')
            return
        prefs = load_desktop_preferences()
        set_locale(prefs.locale)
        apply_theme(prefs.theme)
        with ui.header().classes('vw-top items-center h-16 px-5 gap-3'):
            with ui.element('div').classes('vw-logo'):
                ui.icon('security', size='22px')
            ui.label('VirusWise').classes('text-lg font-bold')
            ui.space()
            if self._on_standard_restart is not None:
                ui.button('以普通权限重启', icon='restart_alt', on_click=self._on_standard_restart).props('flat no-caps')
            ui.label(CURRENT_VERSION).classes('vw-muted text-sm')
        with ui.element('div').classes('vw-shell'):
            with ui.column().classes('vw-nav').style('max-height: calc(100vh - 80px); overflow-y: auto; flex-wrap: nowrap'):
                ui.label('侧边栏').classes('vw-kicker px-3 pb-2')
                nav = {name: ui.button(t(label), icon=icon, on_click=lambda name=name: navigate(name))
                       for name, label, icon in (
                           ('home', '首页', 'home'),
                           ('scan', '病毒扫描', 'travel_explore'),
                           ('downloads', '下载扫描', 'file_download'),
                           ('quarantine', PENDING_TITLE, 'inventory_2'),
                           ('whitelist', '白名单', 'verified_user'),
                           ('browser', '浏览器保护', 'shield'),
                           ('security', '安全日志', 'policy'),
                           ('tools', '工具与维护', 'build'),
                           ('settings', '设置', 'settings'),
                       )}
                ui.space()
                with ui.button(t('关于'), icon='info', on_click=lambda: navigate('about')) as nav['about']:
                    update_badge = ui.badge('', color='red').props('floating rounded').classes('min-w-2 min-h-2')
                    update_badge.set_visibility(False)
                for button in nav.values():
                    button.props('flat rounded no-caps').classes('vw-nav-btn')
            with ui.column().classes('vw-workspace'):
                with ui.column().classes('w-full gap-4') as home:
                    self._render_home(lambda: navigate('scan'))
                with ui.column().classes('w-full gap-4') as scan:
                    with ui.row().classes('items-center gap-2'):
                        ui.label('扫描引擎').classes('vw-muted text-sm font-medium')
                        engine = ui.toggle({'clamav': 'ClamAV', 'vt': 'VirusTotal'}, value='clamav',
                                           on_change=lambda event: show_engine(event.value))
                        engine.props('no-caps rounded unelevated')
                    with ui.column().classes('w-full gap-4') as clamav_view:
                        self._scan = ScanPage(restricted_reason=self._restricted_reason,
                                              open_suite=lambda: navigate('tools', 'suite'),
                                              workspace_available=lambda: self._vt is None or not self._vt.busy,
                                              on_quarantine_changed=self._refresh_quarantine)
                    with ui.column().classes('w-full gap-4') as vt_view:
                        self._vt = VirusTotalPage(restricted_reason=self._restricted_reason,
                                                  open_settings=lambda: navigate('settings', 'vt'),
                                                  workspace_available=lambda: not self._scan.busy,
                                                  on_quarantine_changed=self._refresh_quarantine)
                with ui.column().classes('w-full gap-4') as downloads:
                    self._downloads = DownloadPage(session=self._inbox_session,
                                                   on_threat=self._download_alert.show,
                                                   on_web_threat=self._website_alert.show,
                                                   on_web_test=self._website_test_alert.show,
                                                   unavailable_reason=self._inbox_unavailable_reason)
                with ui.column().classes('w-full gap-4') as quarantine:
                    self._quarantine = QuarantinePage(restricted_reason=self._restricted_reason)
                with ui.column().classes('w-full gap-4') as whitelist:
                    self._whitelist = DefensePage(restricted_reason=self._restricted_reason, view='whitelist')
                with ui.column().classes('w-full gap-4') as browser:
                    if self._restricted_reason is None:
                        from ui import nicegui_browser_guard
                        nicegui_browser_guard.render()
                    else:
                        ui.label('受限模式下浏览器保护不可用。')
                with ui.column().classes('w-full gap-4') as security:
                    self._security = SecurityHistoryPage(restricted_reason=self._restricted_reason, health=self._health)
                with ui.column().classes('w-full gap-4') as tools:
                    self._tools = ToolsPage(restricted_reason=self._restricted_reason)
                with ui.column().classes('w-full gap-4') as settings:
                    popup_preview = PopupPreview()
                    settings_page = SettingsPage(open_scan=lambda: navigate('scan', 'vt'),
                                                 on_saved=self._vt.refresh_key_status,
                                                 on_popup_preview=popup_preview.show,
                                                 on_developer_change=self._scan.set_developer_mode,
                                                 restricted_reason=self._restricted_reason)
                    with settings_card('主动防御设置', icon='security'), settings_card_body():
                        self._defense = DefensePage(restricted_reason=self._restricted_reason, view='settings',
                                                    health=self._health, on_sample=self._observe_service,
                                                    behavior=self._defense_alert.behavior if self._defense_alert else None)
                with ui.column().classes('w-full gap-4') as about:
                    self._about = AboutPanel(on_update=update_badge.set_visibility,
                                                 on_install_exit=self._on_install_exit)

        def show_engine(name):
            clamav_view.set_visibility(name == 'clamav')
            vt_view.set_visibility(name == 'vt')
            if name == 'vt':
                self._vt.refresh_key_status()
            else:
                self._scan.refresh_controls()

        pages = dict(home=home, scan=scan, downloads=downloads, quarantine=quarantine,
                     whitelist=whitelist, browser=browser, security=security, tools=tools, settings=settings, about=about)
        page_controllers = dict(tools=self._tools, quarantine=self._quarantine,
                                whitelist=self._whitelist, security=self._security, settings=self._defense)
        page_refreshes = dict(settings=self._defense.refresh, security=self._security.refresh,
                              quarantine=self._quarantine.refresh, whitelist=self._whitelist.refresh)
        current_page = None
        navigation_id = 0
        for page in pages.values():
            page.set_visibility(False)
        for controller in page_controllers.values():
            controller.set_active(False)

        def navigate(name, target_engine=None):
            nonlocal current_page, navigation_id
            if current_page == name:
                if name == 'scan' and target_engine is not None and engine.value != target_engine:
                    engine.set_value(target_engine)
                elif name == 'settings' and target_engine == 'vt':
                    settings_page.open_virustotal()
                return
            previous = current_page
            current_page = name
            self._home_active = name == 'home'
            navigation_id += 1
            visit = navigation_id
            if previous is not None:
                pages[previous].set_visibility(False)
                nav[previous].classes(remove='vw-nav-active')
                if previous in page_controllers:
                    page_controllers[previous].set_active(False)
                if previous == 'settings':
                    settings_page.dismiss_consent()
            pages[name].set_visibility(True)
            nav[name].classes(add='vw-nav-active')
            if name in page_controllers:
                page_controllers[name].set_active(True)
            if name == 'scan':
                if target_engine is not None and engine.value != target_engine:
                    engine.set_value(target_engine)
                else:
                    show_engine(engine.value)
            elif name == 'tools' and target_engine == 'suite':
                self._tools.open_suite()
            elif name == 'settings':
                settings_page.refresh()
                if target_engine == 'vt':
                    settings_page.open_virustotal()
            if name in page_refreshes:
                async def refresh_current():
                    if not self._stopping and visit == navigation_id:
                        await page_refreshes[name]()

                ui.timer(0.01, refresh_current, once=True)

        last_busy = (False, False)

        def refresh_task_gate():
            nonlocal last_busy
            if self._stopping:
                return
            busy = self._scan.busy, self._vt.busy
            if last_busy != busy:
                last_busy = busy
                self._scan.refresh_controls()
                self._vt.refresh_controls()

        ui.timer(0.15, refresh_task_gate)
        if getattr(sys, 'frozen', False):
            from core.windows_toast import take_request

            def notification_click():
                target = take_request()
                if target:
                    if target in ('vt', 'scan'):
                        navigate('scan', 'vt' if target == 'vt' else 'clamav')
                    elif target == current_page == 'security':
                        ui.timer(0.01, self._security.refresh, once=True)
                    else:
                        navigate(target)
                        if target == 'home' and self._check.warned:
                            self._check.panel.open()
                    if app.native.main_window is not None:
                        app.native.main_window.show()
                        app.native.main_window.restore()

            ui.timer(0.5, notification_click)
        self._client = ui.context.client
        if self._restricted_reason is None:
            nicegui_browser_guard.start()
        if self._defense_alert is not None:
            from ui.nicegui_defense_alert import install_alerts
            if self._service_alerts is not None:
                self._service_alerts.close()
            self._service_alerts = install_alerts(self._client)
            self._client.on_delete(self._service_alerts.close)
        if self._defense_alert is not None:
            self._client.on_disconnect(self._defense_alert.close)
            self._defense_alert.start()
        show_engine('clamav')
        navigate('home')
        self._about.start_background()
        if self._restricted_reason is not None:
            ui.timer(0.2, self._show_restricted_notice, once=True)

    def _show_restricted_notice(self):
        ui.notify('未获得管理员授权，手动扫描与隔离功能已禁用。',
                  type='warning', position='bottom-right', timeout=6500, close_button='关闭')

    async def _refresh_resources(self):
        if self._stopping or not self._home_active:
            return
        try:
            values = await asyncio.to_thread(_resource_sample)
        except Exception:
            values = {}
        if not self._stopping and self._home_active:
            title, detail = _resource_card(values)
            self._resource_title.set_text(title)
            self._resource_detail.set_text(detail)

    def _render_home(self, open_scan):
        self._home_active = True
        with ui.card().classes('vw-card vw-hero gap-3') as self._hero:
            ui.label('本机安全工作台').classes('vw-kicker').style('color:#365276')
            with ui.row().classes('items-center gap-3'):
                self._home_icon = ui.icon('shield', size='38px')
                self._home_title = ui.label(self._home_state[0]).classes('vw-title').props('role=status')
            self._home_note = ui.label(self._home_state[1]).classes('text-base').style('color:#40516a')
            with ui.row().classes('items-center mt-2 gap-2'):
                ui.button('打开病毒扫描', icon='arrow_forward', on_click=open_scan).props('rounded unelevated no-caps').classes('px-4')
                self._details = ui.button('查看详情', icon='info_outline', on_click=self._open_check).props(
                    'flat rounded no-caps').style('color:#263b54 !important')
                self._details.set_visibility(False)
        with ui.element('div').classes('vw-pills'):
            for icon, label, detail in (
                ('computer', '仅在本机', '独立桌面窗口'),
                ('shield', 'ClamAV', '离线扫描引擎'),
                ('memory', '资源占用', '正在读取…'),
            ):
                with ui.column().classes('vw-pill gap-1'):
                    with ui.row().classes('items-center gap-2'):
                        ui.icon(icon, size='19px').classes('text-primary')
                        heading = ui.label(label).classes('font-semibold')
                    note = ui.label(detail).classes('vw-muted text-sm')
                    if icon == 'memory':
                        self._resource_title, self._resource_detail = heading, note
        ui.timer(5, self._refresh_resources, immediate=True)
        self._check = HomeCheck(self)
        self._check._render()
        with ui.card().classes('vw-card gap-2'):
            with ui.row().classes('items-center gap-2'):
                ui.icon('notes', size='21px').classes('text-primary')
                ui.label('会话日志').classes('text-lg font-semibold')
            ui.label('此窗口的操作记录。').classes('vw-muted text-sm')
            self._log = ui.log(max_lines=200).classes('vw-log w-full h-40')
            for line in self._history:
                self._log.push(line)
        if self._restricted_reason is not None:
            with ui.card().classes('vw-card gap-2'):
                with ui.row().classes('items-center gap-2'):
                    ui.icon('warning_amber', size='21px').classes('text-warning')
                    ui.label('注意事项').classes('text-lg font-semibold')
                ui.label(self._restricted_reason).classes('vw-muted break-words')
                ui.label('当前以普通权限运行，手动扫描与隔离功能已禁用。'
                         '如需扫描，请重启 VirusWise 并在 Windows 授权提示中允许管理员权限。').classes('vw-muted text-sm')
