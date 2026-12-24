"""One desktop-only observer, kept alive while the window is in the tray."""
import asyncio
from collections import deque
from datetime import datetime
from threading import Event
from uuid import uuid4

from nicegui import app, ui

from core.protection_health import ProtectionHealth
from ui.nicegui_tray import notify_changes
from utils.logging import main_log


class HealthSession:
    def __init__(self):
        self.monitor = ProtectionHealth()
        self.stop = Event()
        self.rows = deque(maxlen=100)
        self.labels = {}
        self.sample = {}
        self.lock = asyncio.Lock()
        self.timer = app.timer(20, self.poll, immediate=True)

    def close(self):
        self.stop.set()
        self.timer.deactivate()
        self.labels.clear()

    async def poll(self):
        if self.lock.locked() or self.stop.is_set():
            return
        async with self.lock:
            try:
                sample = await asyncio.to_thread(self.monitor.poll)
            except Exception:
                sample = {}
            if self.stop.is_set():
                return
            self.sample = sample
            self._update()
            warnings = []
            for event in sample.get('events', ()):
                text = event['message']
                self.rows.appendleft(dict(id='health-' + uuid4().hex, event=text,
                    time=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    action='桌面只读监测', result='已记录（本次会话）'))
                main_log('自我保护：' + text)
                if event['kind'] != 'service_state' or sample.get('running') is False:
                    warnings.append(text)
            if warnings:
                notify_changes('；'.join(warnings), self.stop, title='VirusWise · 防护状态变化', warning=True)

    def _update(self):
        for key, label in self.labels.items():
            label.set_text(self.sample.get(key, '暂无数据'))

    def render(self):
        with ui.card().classes('vw-card w-full min-w-0 gap-2'):
            with ui.row().classes('w-full items-center justify-between'):
                ui.label('自我保护与系统变化').classes('font-semibold')
                ui.button('立即检查', icon='refresh', on_click=self.poll).props('outline rounded no-caps')
            for key, title in (('service', '服务状态'), ('recovery', '崩溃恢复'), ('event_log', '异常退出'),
                               ('integrity', '程序完整性'), ('sensitive', '系统敏感文件'), ('baseline', '检查范围')):
                with ui.row().classes('w-full gap-2'):
                    ui.label(title).classes('text-sm font-medium')
                    self.labels[key] = ui.label().classes('vw-muted text-sm flex-1 min-w-0 break-words')
            ui.label('桌面运行时每 20 秒检查，含收进托盘期间。系统文件仅观察变化，不会挂起系统进程。'
                     '系统预设：hosts、winload.efi、Windows 下的 bootmgfw.efi 和 ntoskrnl.exe，仅比对元数据。'
                     '崩溃后 Windows 按无参数方式重启，不重放手动启动的授权；请核对服务就绪状态。').classes('vw-muted text-sm')
            self._update()
