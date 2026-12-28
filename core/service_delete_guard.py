"""Bounded decisions for corroborated ETW batches and critical-file events."""
import ntpath
import queue
import threading
import time
from uuid import uuid4

import psutil

from core.delete_trial_identity import OriginUnverified, TrustedImage, claim, pin_business
from core.delete_trial_lease import run_lease
from core.process_pause import PauseUnavailable
from core.service_command_guard import _checked_logon


_VERB = {'delete': '删除', 'modify': '修改'}


class FileGuard:
    LIMIT = 8

    def __init__(self, policy, sid, whitelist, authorized, source_ready, log):
        self.policy, self.sid, self.whitelist = policy, sid, whitelist
        self.authorized, self.source_ready, self.log = authorized, source_ready, log
        self.lock = threading.Lock()
        self.active = {}
        self.disabled = set()
        self.closed = False
        self.snapshot = getattr(whitelist, 'snapshot_id', None)
        self.pending = {}  # (channel, process instance) -> (token, stamp); no handles or commands
        self.paused = {}
        self.recent = {}
        self.notices = queue.Queue(maxsize=64)
        self.stop_notes = threading.Event()
        self.audit_gap = False
        self.writer = threading.Thread(target=self._write_notes, name='VirusWise file audit', daemon=True)
        self.writer.start()

    def eligible(self, kind):
        try:
            return bool(not self.closed and kind not in self.disabled and self.snapshot
                        and self.policy['enforce_' + kind] and self.sid
                        and self.sid == self.policy['enforce_sid']
                        and self.whitelist.snapshot_id == self.snapshot
                        and self.authorized() and self.source_ready(kind))
        except Exception:
            return False

    @property
    def impaired(self):
        with self.lock:
            return self.audit_gap or any(self.policy.get('enforce_' + k) for k in self.disabled)

    def _write_notes(self):
        while not self.stop_notes.is_set() or not self.notices.empty():
            try:
                text = self.notices.get(timeout=.2)
            except queue.Empty:
                continue
            try:
                self.log(text)
            except Exception:
                self.audit_gap = True

    def _note(self, subject, action, result):
        # Matcher-side reports must not do Windows Event Log I/O.
        try:
            self.notices.put_nowait(f'VirusWise: [安全事件] id=file-{uuid4().hex} {subject} · {action} · {result}')
        except queue.Full:
            self.audit_gap = True

    def _forget_instance(self, instance):
        for channel in _VERB:
            self.pending.pop((channel, instance), None)

    def _expire(self, key, now):
        prior = self.pending.get(key)
        if prior and now - prior[1] >= self.policy['window_seconds']:
            del self.pending[key]
            return True
        return False

    def _defer(self, key, token, stamp, now, reason):
        # Called under lock. Event timestamps and perf_counter share the QPC clock.
        if key not in self.pending:
            if len(self.pending) >= 64:
                expired = sum(self._expire(k, now) for k in list(self.pending))
                if expired:
                    self._note('文件防御等待表', '复核已过期', f'清理 {expired} 条等待记录')
                else:
                    oldest = min(self.pending, key=lambda k: self.pending[k][1])
                    del self.pending[oldest]
                    self._note(f'文件{_VERB[oldest[0]]}（PID {oldest[1][0]}）', '复核已淘汰', '等待表满，最久未活动')
            self._note(f'文件{_VERB[key[0]]}达标（PID {key[1][0]}）', reason, '等待窗口内新路径复核')
        self.pending[key] = token, stamp

    def _busy(self, instance):
        return next((cancel for owner, cancel, _ in self.active.values() if owner[:2] == instance), None)

    def activity(self, kind, owner, stamp, fresh):
        """Only new attributed events can wake a deferred decision. Never act here."""
        with self.lock:
            if self.closed or kind in self.disabled or not self.policy['enforce_' + kind]:
                return False
            for token, state in self.paused.items():
                started, seen = state
                target, cancel, _ = self.active[token]
                if cancel.is_set() or stamp <= started:
                    continue
                same = owner[:2] == target[:2]
                if same in seen:
                    continue
                seen.add(same)
                who = '原进程' if same else '其他进程'
                self._note(f'暂停后{who}仍有达标活动（PID {owner[0]}）', '仅记录时间关联',
                           f'{_VERB[kind]}，距暂停 {(stamp-started)*1000:.0f} ms，关联事件 {token[1]}')
            key = kind, owner[:2]
            now = time.perf_counter()
            if self._expire(key, now):
                self._note(f'文件{_VERB[kind]}（PID {owner[0]}）', '复核已过期', '等待窗口结束')
                return False
            prior = self.pending.get(key)
            if not prior or not fresh or not prior[1] < stamp <= now:
                return False
            if len(self.active) >= self.LIMIT or self._busy(owner[:2]) is not None:
                self.pending[key] = prior[0], stamp
                return False
            return True

    def _disable(self, kind, reason='采集数据不完整'):
        with self.lock:
            if kind in self.disabled or self.closed:
                return
            self.disabled.add(kind)
            if self.policy.get('enforce_' + kind):
                self._note(f'文件{_VERB[kind]}防御降级', '暂停该类自动处置', reason + '，请检查监控状态')
            for key in list(self.pending):
                if key[0] == kind:
                    del self.pending[key]
            for (channel, _), (_, cancel, _) in self.active.items():
                if channel == kind:
                    cancel.reason = reason
                    cancel.set()

    def close(self):
        with self.lock:
            self.closed = True
            self.pending.clear()
            self.stop_notes.set()
            tasks = list(self.active.values())
            for _, cancel, _ in tasks:
                if not cancel.is_set():
                    cancel.reason = '防御停止或策略变更'
                cancel.set()
        end = time.monotonic() + 4
        for _, _, worker in tasks:
            worker.join(max(0, end - time.monotonic()))
        self.writer.join(max(0, end - time.monotonic()))

    def evidence(self, kind, action, key, owner, count, stamp, *, samples=()):
        # No process queries, registry reads, logging or UI on the matcher thread.
        if kind not in ('delete', 'modify'):
            return
        if action == 'loss':
            self._disable(kind)
            return
        token = kind, key
        with self.lock:
            if action == 'retract':
                pending = kind, owner[:2]
                if self.pending.get(pending, (None,))[0] == token:
                    del self.pending[pending]
                if token in self.active:
                    self.active[token][1].reason = '文件归因冲突'
                    self.active[token][1].set()
                return
            critical = action == 'critical_hit'
            if critical and (not self.policy.get('critical_files') or count != 1):
                return
            minimum = 1 if critical else self.policy['threshold' if kind == 'delete' else 'modify_threshold']
            now = time.perf_counter()
            if (action not in ('hit', 'critical_hit', 'recheck') or self.closed or kind in self.disabled
                    or token in self.active or not self.policy['enforce_' + kind]
                    or type(count) is not int or count < minimum
                    or not 0 <= now - stamp <= 1):
                return
            instance = owner[:2]
            pending = kind, instance
            if self._expire(pending, now):
                self._note(f'文件{_VERB[kind]}（PID {instance[0]}）', '复核已过期', '等待窗口结束')
            prior = self.pending.get(pending)
            # A successful pause or withdrawal can race the matcher callback.
            if action == 'recheck' and not prior:
                return
            if not critical and prior and (prior[0] == token or stamp <= prior[1]):
                return
            busy = self._busy(instance)
            if busy is not None and busy.did_pause:
                return
            if busy is not None or len(self.active) >= self.LIMIT:
                reason = '未暂停：同实例正在核验' if busy is not None else '未暂停：处置繁忙'
                if critical:
                    self._note(f'核心文件{_VERB[kind]}（PID {instance[0]}）', reason, '需人工核查')
                elif now - stamp < self.policy['window_seconds']:
                    self._defer(pending, token, stamp, now, reason)
                return
            cancel = threading.Event()
            cancel.did_pause = False
            cancel.rechecked = not critical and prior is not None
            if cancel.rechecked:
                del self.pending[pending]
            worker = threading.Thread(target=self._handle, args=(token, owner, count, stamp, cancel, critical, samples),
                                      name='VirusWise file decision', daemon=True)
            self.active[token] = owner, cancel, worker
            try:
                worker.start()
            except Exception:
                del self.active[token]
                raise

    def _handle(self, token, owner, count, stamp, cancel, critical=False, samples=()):
        kind, key = token
        pid = owner[0]
        name = ''.join(c for c in ntpath.basename(owner[2]) if c.isprintable())[:100].replace(' · ', ' ・ ')
        reason = ('核心文件' if critical else '批量') + {'delete': '删除', 'modify': '修改'}[kind]
        prefix = f'VirusWise: [安全事件] id={key} {name}（PID {pid}）{reason} {count} 个不同路径'
        action = '未暂停'
        history = ['新证据复核'] if getattr(cancel, 'rechecked', False) else []
        digest = None

        def describe():
            # Called after suspension. Only the verified desktop receives these labels.
            def clean(text, limit):
                text = ''.join(c if c.isprintable() else '�' for c in text)
                return text if len(text) <= limit else '…' + text[1-limit:]

            window = self.policy['window_seconds']
            verb = '删除' if kind == 'delete' else '修改'
            summary = '核心文件单次命中' if critical else f'{window} 秒内{verb} {count} 个不同路径'
            lines = [f'程序路径：{clean(owner[2], 160)}']
            try:
                parent = psutil.Process(pid).parent()
                if parent:
                    lines.append(f'父进程：{clean(parent.name(), 64)}（PID {parent.pid}）')
            except (psutil.Error, OSError):
                pass
            if samples:
                lines.append(f'涉及目录：{len({folder for folder, _ in samples})} 个')
                lines.append(f'触发时的文件（{min(6, len(samples))}/{count}）')
                lines.extend('• ' + clean(filename, 56) for _, filename in samples[:6])
            return {'summary': summary, 'lines': lines}

        def report(stage, message):
            nonlocal action
            if stage == 'paused':
                now = time.perf_counter()
                action = f'已暂停（阈值至回报 {(now-stamp)*1000:.1f} ms）'
                with self.lock:
                    cancel.did_pause = True
                    self._forget_instance(owner[:2])
                    self.paused[token] = now, set()
                    prior = self.recent.get(digest)
                    if prior and prior[1] != owner[:2] and now - prior[0] <= 300:
                        history.append(f'同映像新实例，前次事件 {prior[2]}')
                    self.recent.pop(digest, None)
                    if len(self.recent) >= 128:
                        del self.recent[next(iter(self.recent))]
                    self.recent[digest] = now, owner[:2], key
            elif stage == 'final':
                with self.lock:
                    self.paused.pop(token, None)
                if getattr(cancel, 'reason', None):
                    message = cancel.reason + '；' + message
                if action.startswith('已暂停'):
                    action = '曾暂停' + action[3:]
            try:
                result = '；'.join([*history, message.replace(' · ', ' ・ ')])
                self.log(f"{prefix} · {action} · {result}")
            except Exception:
                self._disable(kind, '安全日志不可写')

        try:
            if not self.eligible(kind) or cancel.is_set():
                report('final', '处置资格失效或证据已撤回')
                return
            with pin_business(owner, self.sid, self.whitelist, cancel) as (handle, session, digest):
                def valid():
                    return (not cancel.is_set() and self.eligible(kind)
                            and self.whitelist.allows_hash(digest) is False)

                with claim(pid, psutil.Process(pid).create_time(),
                           retain=lambda: cancel.did_pause) as owned:
                    if not owned:
                        report('final', '未取得独占处置权')
                        return
                    if not valid() or time.perf_counter() - stamp > 2:
                        report('final', '处置依据失效或核验超时')
                        return
                    logon = _checked_logon(handle, self.sid)
                    if logon[1] != session:
                        report('final', '登录会话发生变化')
                        return
                    # Confirm the audit sink before any reversible intervention.
                    report('hit', '已核验，准备暂停')
                    if valid():
                        run_lease(handle, pid, session, name, cancel, valid, report, kind=reason,
                                  logon=logon, describe=describe)
                    else:
                        report('final', '暂停前复核未通过')
        except TrustedImage:
            return
        except OriginUnverified:
            report('final', '仅记录：启动来源未通过核验')
        except psutil.NoSuchProcess:
            with self.lock:
                self._forget_instance(owner[:2])
            report('final', '核验时进程已退出')
        except (PauseUnavailable, psutil.Error, OSError, ValueError) as exc:
            report('final', f'仅记录：身份或权限核验未通过（{type(exc).__name__}）')
        except Exception as exc:
            report('error', f'处置异常：{type(exc).__name__}')
        finally:
            with self.lock:
                self.paused.pop(token, None)
                self.active.pop(token, None)
