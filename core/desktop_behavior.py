"""Read-only desktop reminders based on local, attributed file audit records."""
from collections import OrderedDict
import ntpath
import os
from queue import Empty, Full, Queue
from threading import Thread
from time import monotonic, time

import psutil

from core import desktop_whitelist as whitelist
from core.behavior_window import BehaviorWindow
from core.delete_trial_identity import _EXCLUDED
from core.defense_control import status_for_ui
from core.process_pause import verified_pause_handle
from core.service_file_monitor import _clean_paths, _below, read_file_policy
from utils.logging import main_log
from utils.risk import SYSTEM_PROCESSES


def _classify(event, policy, windows):
    if event.kind not in ('modify', 'delete') or not policy['watch_' + event.kind]:
        return None
    path, = _clean_paths([event.path])
    if any(_below(path, ntpath.join(windows, part)) for part in ('system32', 'syswow64', 'boot')):
        return 'system_write'
    if path in policy['files'] or any(_below(path, root) for root in policy['roots']):
        return event.kind
    return None


def _candidate(event, windows):
    name = ntpath.basename(event.image).casefold()
    if (event.pid <= 4 or event.pid == os.getpid() or not name.endswith('.exe')
            or name in SYSTEM_PROCESSES or name in _EXCLUDED
            or _below(ntpath.normcase(event.image), windows)):
        return None
    proc = psutil.Process(event.pid)
    created = proc.create_time()
    if created > event.timestamp or ntpath.normcase(proc.exe()) != ntpath.normcase(event.image):
        return None
    parent = proc.parent()
    if (not parent or parent.create_time() > created or not parent.is_running()
            or ntpath.normcase(parent.exe()) != ntpath.join(windows, 'explorer.exe')
            or not proc.is_running() or any(p.pid == event.pid for p in psutil.Process().parents())):
        return None
    return created


def _service_id():
    state = status_for_ui()
    if (state.get('ok') and state.get('deployment_matches') is True
            and state.get('service_state') == 'running' and state.get('readiness') != 'delay_waiting'):
        return state.get('process_id')
    return None


class DesktopBehavior:
    """Only the service may initiate a pause. The desktop reports audit thresholds."""
    def __init__(self, stopped):
        self.stop = stopped
        self.events = Queue(maxsize=256)
        self._unknown = OrderedDict()
        self.status = '行为积分：等待本部署的防御服务运行。'
        self.window = BehaviorWindow()
        self.windows = ''
        self._worker = Thread(target=self.run, name='VirusWise behavior', daemon=True)

    def start(self):
        self._worker.start()

    def visible(self):
        return None  # Legacy pollers must never receive a second decision.

    def decide(self, key, choice):
        return False

    def _enqueue(self, event):
        try:
            self.events.put_nowait(event)
        except Full:
            self.status = '行为积分：审核事件过多，部分记录未处理。'

    def run(self):
        from core.file_audit_source import FileAuditSource
        import win32api
        self.windows = ntpath.normcase(win32api.GetWindowsDirectory())
        while not self.stop.is_set():
            source = None
            try:
                service = _service_id()
                if not service:
                    self.status = '行为积分：等待本部署的防御服务运行。'
                else:
                    self.window = BehaviorWindow()
                    self.events = Queue(maxsize=256)
                    source = FileAuditSource(self._enqueue)
                    source.start()
                    previous_policy = None
                    while not self.stop.is_set() and service == _service_id():
                        self.status = {
                            'active': '行为积分：已收到文件审核事件，仅覆盖已审核的路径。',
                            'waiting': '行为积分：等待 Windows 文件审核记录；未审核的路径无法计分。',
                            'starting': '行为积分：正在连接 Windows 文件审核。',
                            'unavailable': '行为积分不可用：无法读取 Windows 安全审核。',
                        }[source.status]
                        if source.status == 'unavailable':
                            break
                        policy = read_file_policy()
                        if previous_policy is not None and policy != previous_policy:
                            # Do not combine events from different protection scopes.
                            break
                        previous_policy = policy
                        until = monotonic() + 1
                        while not self.stop.is_set() and monotonic() < until:
                            try:
                                event = self.events.get(timeout=0.2)
                            except Empty:
                                continue
                            try:
                                self.process(event, policy, service)
                            except Exception:
                                self.status = '行为积分：无法验证本次审核事件。'
            except Exception:
                self.status = '行为积分不可用：未能核验服务、审核或保护范围。'
            finally:
                if source is not None:
                    source.close()
            self.stop.wait(2)

    def process(self, event, policy, service):
        now = time()
        if self.stop.is_set() or not 0 <= now - event.timestamp <= 5:
            return
        kind = _classify(event, policy, self.windows)
        if not kind:
            return
        created = _candidate(event, self.windows)
        if not created:
            return
        with verified_pause_handle(event.pid, expected_creation=created, expected_image=event.image):
            result = self.window.record(event.pid, created, event.record_id, event.timestamp,
                                        kind, event.path, now=now, batch_kind=event.kind,
                                        limit=(policy.get('threshold', 5) if event.kind == 'delete'
                                               else policy.get('modify_threshold', 10)),
                                        seconds=policy.get('window_seconds', 1))
            batch = self.window.batch_trigger
            if not result or not (batch or result[1]):
                return
            score, level = result
            entry = whitelist.fingerprint(event.image, self.stop, deadline=monotonic() + 2)
            if any(e.hash == entry.hash for e in whitelist.load_entries()):
                self.window.reset(event.pid, created)
                return
            reason = ({'delete': '批量删除', 'modify': '批量修改'}[batch] if batch else
                      {20: '提醒', 50: '高风险', 80: '高分提醒'}[level])
            if (self.stop.is_set() or service != _service_id() or read_file_policy() != policy
                    or not 0 <= time() - event.timestamp <= 5 or _candidate(event, self.windows) != created):
                return
            # Deduplicate discovery only. A repeated digest still gets all risk
            # notices and must always be checked against the current whitelist.
            first = entry.hash not in self._unknown
            self._unknown[entry.hash] = None
            self._unknown.move_to_end(entry.hash)
            if len(self._unknown) > 1024:
                self._unknown.popitem(last=False)
            marker = ' · 首次发现未收录指纹' if first else ''
            main_log(f'行为积分提醒 · {entry.name}（PID {event.pid}）{score} 分：{reason}{marker}')
            from core.notifier import Level, notifier
            notifier.send('行为积分提醒', f'{entry.name}（PID {event.pid}）{score} 分：{reason}',
                          level=Level.WARNING, page='home')
