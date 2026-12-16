"""Interactive, bounded decisions based on local, attributed file audit records."""
from dataclasses import dataclass
import ntpath
import os
from queue import Empty, Full, Queue
from threading import Lock, Thread
from time import monotonic, time
from uuid import uuid4

import psutil

from core import desktop_whitelist as whitelist
from core.behavior_window import BehaviorWindow
from core.delete_trial_identity import claim
from core.defense_control import status_for_ui
from core.process_pause import ProcessPause, verified_pause_handle
from core.service_file_monitor import _clean_paths, _below, read_file_policy
from utils.logging import main_log
from utils.risk import SYSTEM_PROCESSES


@dataclass(frozen=True)
class Notice:
    key: str
    pid: int
    created: float
    entry: whitelist.Entry
    score: int
    kind: str
    deadline: float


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
            or name in SYSTEM_PROCESSES or name in {'viruswise.exe', 'viruswiselauncher.exe',
                                                     'msedgewebview2.exe', 'onedrive.exe', 'filesynchoop.exe'}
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
    """One decision owner. Neither UI callbacks nor audit callbacks operate on PIDs."""
    def __init__(self, stopped):
        self.stop = stopped
        self.events = Queue(maxsize=256)
        self.lock = Lock()
        self.current = self.choice = None
        self.status = '行为积分：等待本部署的防御服务运行。'
        self.window = BehaviorWindow()
        self.windows = ''
        self._worker = Thread(target=self.run, name='VirusWise behavior', daemon=True)

    def start(self):
        self._worker.start()

    def visible(self):
        with self.lock:
            return self.current if not self.choice and not self.stop.is_set() else None

    def decide(self, key, choice):
        with self.lock:
            if (self.current is not None and self.current.key == key and self.choice is None
                    and choice in ('resume', 'terminate', 'allow') and not self.stop.is_set()
                    and monotonic() < self.current.deadline):
                self.choice = choice
                return True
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
                                self.status = '行为积分：无法验证本次事件或处置结果。'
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
        with verified_pause_handle(event.pid, expected_creation=created, expected_image=event.image) as pinned:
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
                      {20: '提醒', 50: '高风险', 80: '达到积分暂停阈值'}[level])
            main_log(f'主动防御 · {entry.name}（PID {event.pid}）{score} 分：{reason}')
            if (not batch and level != 80) or self.stop.is_set() or service != _service_id() or read_file_policy() != policy:
                return
            if not 0 <= time() - event.timestamp <= 5 or _candidate(event, self.windows) != created:
                return
            notice = Notice(uuid4().hex, event.pid, created, entry, score,
                            'batch_' + batch if batch else kind, monotonic() + 30)
            try:
                with claim(event.pid, created) as owned:
                    if owned and not self.stop.is_set():
                        self._pause(notice, pinned, service)
            except Exception:
                main_log('行为积分：未能确认暂停或处置结果，请检查进程状态。')
                raise
            finally:
                self.window.reset(event.pid, created)

    def _pause(self, notice, pinned, service):
        choice = None
        with ProcessPause(pinned, expected_pid=notice.pid) as pause:
            try:
                with self.lock:
                    self.current, self.choice = notice, None
                check_at = monotonic() + 1
                while pause.active and monotonic() < notice.deadline and not self.stop.wait(0.1):
                    with self.lock:
                        choice = self.choice
                    if choice:
                        break
                    if monotonic() >= check_at:
                        if _service_id() != service:
                            return
                        check_at = monotonic() + 1
                if self.stop.is_set() or not pause.active or monotonic() >= notice.deadline:
                    return
                if choice == 'terminate':
                    if _service_id() != service or self.stop.is_set():
                        return
                    with verified_pause_handle(notice.pid, expected_creation=notice.created,
                                               expected_image=notice.entry.path):
                        done = pause.terminate_confirmed(pinned, pid=notice.pid, deadline=notice.deadline)
                    main_log('已确认进程退出。' if done else '终止已请求，尚未确认退出。')
            finally:
                with self.lock:
                    self.current = self.choice = None
        if choice == 'allow' and not self.stop.is_set():
            _, count, skipped = whitelist.add_entries((notice.entry,), self.stop)
            main_log('已恢复，文件已变化或不可读，未加入白名单。' if skipped else
                     '已恢复并加入桌面白名单。' if count else '已恢复，桌面白名单已有该文件。')
