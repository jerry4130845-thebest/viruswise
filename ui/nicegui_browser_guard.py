"""Desktop browser protection: one global alert area per main NiceGUI client."""
import asyncio
import os
from functools import partial
from threading import Event

from nicegui import ui

from core import browser_guard as guard
from ui.nicegui_tray import notify_changes, tray_hidden


def _controller():
    client = ui.context.client
    if not hasattr(client, "_vw_browser_guard"):
        client._vw_browser_guard = _Panel(client)
    return client._vw_browser_guard


def render():
    """Call inside the browser settings page."""
    panel = _controller()
    with ui.card().classes("vw-card gap-2"):
        with ui.row().classes("items-center w-full"):
            ui.icon("shield", size="24px")
            ui.label("浏览器保护").classes("text-xl font-semibold")
            ui.space()
            panel.button = ui.button("检测当前设置", icon="refresh", on_click=panel.inspect)
        ui.label("桌面程序运行时每 15 秒检测当前账户。先核对，再勾选信任的设置。检测到变化后提醒，不拦截写入，也不会自动更新基线。").classes("vw-muted text-sm")
        panel.status = ui.label("正在读取保护状态…").classes("font-medium")
    panel.body = ui.column().classes("w-full gap-3")
    if panel.view:
        panel.draw(panel.view)


def start():
    """Call once at page root, outside all hideable navigation containers."""
    panel = _controller()
    if panel.overlay is None:
        panel.overlay = ui.column().style(
            "position:fixed;right:18px;bottom:18px;z-index:1900;width:min(398px,90vw);"
            "max-height:80vh;overflow:auto")
        panel.overlay.set_visibility(False)
        panel.timer = ui.timer(15, panel.poll, immediate=True)


def _detail(item):
    if item.original is not None:
        ui.label("已信任：" + item.original).classes("break-all")
    ui.label("当前：" + item.value).classes("break-all")
    if item.event and item.available:
        ui.label(f"指纹：{item.original_id[:12]} → {item.fingerprint[:12]}").classes("text-xs vw-muted")


class _Panel:
    def __init__(self, client):
        self.client = client
        self.stop = Event()
        client.on_delete(self.close)
        self.timer = self.overlay = self.body = self.view = None
        self.busy = self.confirming = False
        self.dismissed = set()
        self.announced = set()
        self.error = False

    def close(self):
        self.stop.set()
        if self.timer:
            self.timer.deactivate()

    async def poll(self):
        if not self.busy and not self.stop.is_set() and self.client.has_socket_connection:
            await self.update()

    async def inspect(self):
        await self.update(manual=True)

    def notify(self, message, **options):
        with self.client:
            ui.notify(message, **options)

    def open_defaults(self):
        if not self.stop.is_set() and self.client.has_socket_connection:
            try:
                os.startfile("ms-settings:defaultapps")
            except OSError:
                self.notify("无法打开默认应用，请从 Windows 设置 → 应用手动进入。")

    async def update(self, manual=False, decision=None):
        if self.busy or self.stop.is_set():
            if decision:
                self.notify("正在检测，请稍后重新确认。")
            return
        self.busy = True
        if self.body is not None:
            self.button.disable()
        try:
            message = None
            guidance = False
            if decision:
                try:
                    message = await asyncio.to_thread(guard.decide, *decision)
                    guidance = decision[1] == "repair"
                except guard.GuardError as exc:
                    message = str(exc)
            view = await asyncio.to_thread(guard.refresh, manual)
            if self.stop.is_set():
                return
            # A disabled background poll must not discard a user-initiated preview.
            if not view.scanned and self.view and view.revision == self.view.revision and not self.error:
                return
            if view != self.view or self.error or manual:
                self.error = False
                self.view = view
                if self.body is not None:
                    self.draw(view)
                self.alert(view)
            if message:
                if guidance:
                    with self.client, ui.dialog() as dialog, ui.card().classes("max-w-md"):
                        ui.label("恢复与复查").classes("font-semibold")
                        ui.label(message).classes("break-all")
                        if decision[2][0].key.startswith("assoc:"):
                            ui.button("打开 Windows 默认应用", on_click=self.open_defaults).props("outline no-caps")
                        ui.button("知道了", on_click=dialog.close)
                    dialog.on("hide", dialog.delete)
                    dialog.open()
                else:
                    self.notify(message)
        except Exception as exc:
            if not self.stop.is_set():
                if not self.error:
                    self.notify("浏览器保护读取或操作失败，请重新检测并核对实际状态。", type="warning")
                self.error = True
                self.view = None
                if self.body is not None:
                    self.body.clear()
                    reason = str(exc) if isinstance(exc, guard.GuardError) else "请重新检测"
                    self.status.set_text("无法核实保护状态 · " + reason)
                if self.overlay is not None:
                    self.overlay.set_visibility(False)
                    self.overlay.clear()
        finally:
            self.busy = False
            if not self.stop.is_set() and self.body is not None:
                self.button.enable()

    async def confirm(self, view, action, items=()):
        if self.confirming or self.busy or self.stop.is_set():
            return
        if action == "add" and not items:
            self.notify("请先勾选已核对的项目。")
            return
        prompt = {"pause": "暂停全部浏览器监测并保留原基线？",
                  "resume": "按之前的可信基线恢复监测？",
                  "add": f"将以下 {len(items)} 项作为可信基线并开启监测？已有基线也会继续监测。",
                  "remove": "取消此项保护并移除它的基线？",
                  "allow": "信任当前设置并替换这一项的原基线？",
                  "repair": "仅在原提供商和当前设置复核通过后，尝试恢复 IE 默认搜索提供商？"}
        self.confirming = True
        try:
            if action != "repair" or items[0].recoverable:
                with self.client, ui.dialog() as dialog, ui.card().classes("w-full max-w-lg"):
                    ui.label(prompt[action]).classes("text-lg font-semibold")
                    if action in ("add", "allow") and any(
                            i.key.startswith("links:") or ":policy:" in i.key or i.key.endswith((":profiles", ":scopes", ":home"))
                            for i in items):
                        ui.label("列表、策略、主页和快捷方式按整组信任。摘要未展示所有地址或参数，请先在对应设置中核对整组内容。").classes("text-orange-700")
                    with ui.column().classes("w-full max-h-[50vh] overflow-auto gap-1"):
                        for item in items:
                            ui.label(item.title).classes("font-medium")
                            _detail(item)
                    with ui.row():
                        ui.button("取消", on_click=lambda: dialog.submit(False)).props("flat")
                        ui.button("确认", on_click=lambda: dialog.submit(True))
                try:
                    if await dialog is not True:
                        return
                finally:
                    dialog.delete()
            if self.client.has_socket_connection and not self.stop.is_set():
                await self.update(True, (view, action, items))
        finally:
            self.confirming = False

    def actions(self, view, item):
        if not item.available:
            ui.label("当前无法核实，保留原基线。请关闭相关软件后重新检测。").classes("text-sm")
            ui.button("重新检测", on_click=self.inspect).props("outline")
            return
        with ui.row().classes("gap-1 items-center"):
            ui.button("尝试恢复" if item.recoverable else "查看恢复方法",
                      on_click=partial(self.confirm, view, "repair", (item,))).props("outline")
            ui.button("允许此次修改", on_click=partial(self.confirm, view, "allow", (item,))).props("flat")

    def draw(self, view):
        self.body.clear()
        changed = sum(bool(i.event) and i.available for i in view.items)
        missing = sum(not i.available and i.original is not None for i in view.items)
        status = f"已开启 · {view.count} 项基线 · {changed} 项变化 · {missing} 项待核实" if view.enabled else (
            f"已暂停 · 保留 {view.count} 项基线" if view.count else "未开启 · 尚未确认可信基线")
        self.status.set_text(status)
        boxes = []

        async def add():
            await self.confirm(view, "add", tuple(item for item, box in boxes if box.value is True))

        with self.body:
            with ui.row().classes("items-center gap-2"):
                if view.count:
                    action = "pause" if view.enabled else "resume"
                    ui.button("暂停监测" if view.enabled else "恢复监测",
                              on_click=partial(self.confirm, view, action)).props("outline")
                if any(i.available and i.original is None for i in view.items):
                    ui.button("确认所选并开启保护", icon="verified_user", on_click=add)
            if view.history:
                with ui.expansion("变更历史 · 最近 100 条", icon="history").classes("vw-card w-full"):
                    for entry in view.history:
                        ui.label(entry).classes("break-all text-sm")
            if not view.items:
                ui.label("检测后可逐项选择默认浏览器、搜索引擎、主页、策略和快捷方式。").classes("vw-muted")
                return
            with ui.card().classes("vw-card gap-2"):
                for item in sorted(view.items, key=lambda i: not i.event):
                    with ui.row().classes("w-full items-center gap-2"):
                        if item.original is None and item.available:
                            boxes.append((item, ui.checkbox()))
                        ui.label(item.title).classes("font-medium break-all")
                        ui.space()
                        if not item.available:
                            ui.badge("待核实", color="grey")
                        elif item.event:
                            ui.badge("已变化", color="orange")
                        elif item.original is not None:
                            ui.badge("与基线一致" if view.enabled else "已暂停", color="primary")
                        if item.original is not None:
                            ui.button("取消保护", on_click=partial(self.confirm, view, "remove", (item,))).props("flat dense")
                    if item.event:
                        _detail(item)
                        self.actions(view, item)
                    else:
                        ui.label(item.value).classes("vw-muted break-all text-sm")
                    ui.separator()
                if boxes:
                    ui.button("确认所选并开启保护", on_click=add)

    def alert(self, view):
        if self.overlay is None:
            return
        pending = [i for i in view.items if i.event and i.event not in self.dismissed]
        self.overlay.clear()
        self.overlay.set_visibility(bool(pending))
        if not pending:
            return
        item = pending[0]
        if tray_hidden() and any(i.event not in self.announced for i in pending):
            notify_changes("检测到浏览器设置变化或持续无法核实，请打开 VirusWise 核对。", self.stop,
                           title="VirusWise · 浏览器保护", warning=True)
        self.announced.update(i.event for i in pending)

        def defer():
            self.dismissed.add(item.event)
            if self.view:
                self.alert(self.view)

        with self.overlay, ui.card().classes("vw-card gap-2").style("box-shadow:0 8px 30px #0003"):
            with ui.row().classes("w-full items-center gap-2"):
                ui.icon("warning_amber", color="orange", size="24px")
                ui.label(f"浏览器保护 · {len(pending)} 项待处理").classes("font-semibold")
                ui.space()
                ui.button("稍后", on_click=defer).props("flat dense")
            ui.label(item.title).classes("font-medium break-all")
            with ui.expansion("查看详细信息", icon="info_outline").classes("w-full"):
                _detail(item)
                ui.label("修改来源未确认。稍后可在浏览器保护页继续处理。").classes("vw-muted text-sm")
            self.actions(view, item)
