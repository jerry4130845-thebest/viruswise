"""Bounded decisions for corroborated ETW batches and critical-file events."""
import ntpath
import queue
import threading
import time
from uuid import uuid4

import psutil

from core.delete_trial_identity import (IdentityChanged, OriginUnverified, PolicyExcluded, TrustedImage,
                                        claim, excluded_image, pin_business)
from core.delete_trial_lease import run_lease
from core.process_pause import PauseUnavailable
from core.security_history import file_record
from core.service_command_guard import _checked_logon


_VERB = {'delete': '删除', 'modify': '修改'}


def _file_lines(samples, trigger, critical, clean):
    """Group before display truncation; the threshold path owns the first slot."""
    groups = {}
    folders = set()
    for sample in (trigger, *samples):
        if not sample or not sample[1]:
            continue
        folder, filename = sample
        _, locations = groups.setdefault(filename.casefold(), (filename, set()))
        if folder is not None:
            locations.add(folder)
            folders.add(folder)
    result = [f'涉及目录：{len(folders)} 个'] if folders else []
    for index, (filename, locations) in enumerate(groups.values()):
        if index == 6:
            break
        prefix = '• '
        if not index and trigger and trigger[1]:
            prefix = '核心文件：' if critical else '触发文件：'
        suffix = f'（涉及 {len(locations)} 个目录）' if len(locations) > 1 else ''
        result.append(prefix + clean(filename, 56) + suffix)
    return result


class FileGuard:
    LIMIT = 8

    def __init__(self, policy, sid, whitelist, authorized, source_ready, log, *, policy_current=None):
        self.policy_current = policy_current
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
        self.audit_disabled = set()
        self.writer = threading.Thread(target=self._write_notes, name='VirusWise file audit', daemon=True)
        self.writer.start()
        if not self.snapshot:
            for kind in _VERB:
                if policy.get('enforce_' + kind):
                    self._note(uuid4().hex, kind, 0, 'health', 'no_list')

    def eligible(self, kind):
        return self._valid_policy(kind, holding=False)

    def _valid_policy(self, kind, *, holding):
        return self._policy_failure(kind, holding=holding) is None

    def _policy_failure(self, kind, *, holding=False, errors=None):
        # One decision for UI and worker; do not re-read state to diagnose a race.
        failure = 'check_policy'
        try:
            if self.closed:
                return 'stop'
            if kind in self.audit_disabled:
                return 'audit'
            if not self.policy['enforce_' + kind]:
                return 'channel_off'
            if not self.snapshot or self.whitelist is None:
                return 'no_list'
            if not self.sid:
                return 'no_sid'
            if self.sid != self.policy['enforce_sid']:
                return 'sid_mismatch'
            failure = 'check_list'
            if self.whitelist.snapshot_id != self.snapshot:
                return 'list_changed'
            failure = 'check_auth'
            if not self.authorized():
                return 'auth_missing'
            failure = 'check_policy'
            if self.policy_current is not None:
                if not self.policy_current():
                    return 'policy_changed'
                if holding:
                    return None  # only a confirmed lease may outlive telemetry
            failure = 'check_source'
            if kind in self.disabled or not self.source_ready(kind):
                return 'source'
            return None
        except Exception as exc:
            if errors is not None:
                errors.append(type(exc).__name__)
            return failure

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

    def _note(self, incident, kind, pid, stage, code, **fields):
        try:
            self.notices.put_nowait(file_record(incident, kind, pid, stage, code, **fields))
        except queue.Full:
            self.audit_gap = True

    def _forget_instance(self, instance, related=None):
        for channel in _VERB:
            prior = self.pending.pop((channel, instance), None)
            if prior:
                self._note(prior[2], channel, instance[0], 'skip', 'merged' if related else 'gone', related=related)

    def _expire(self, key, now):
        prior = self.pending.get(key)
        if prior and now - prior[1] >= self.policy['window_seconds']:
            del self.pending[key]
            self._note(prior[2], key[0], key[1][0], 'skip', 'expired')
            return True
        return False

    def _defer(self, key, token, stamp, now, reason):
        prior = self.pending.get(key)
        incident = prior[2] if prior else uuid4().hex
        if not prior:
            if len(self.pending) >= 64:
                for candidate in list(self.pending):
                    self._expire(candidate, now)
                if len(self.pending) >= 64:
                    oldest = min(self.pending, key=lambda k: self.pending[k][1])
                    old = self.pending.pop(oldest)
                    self._note(old[2], oldest[0], oldest[1][0], 'skip', 'evicted')
            self._note(incident, key[0], key[1][0], 'wait', reason)
        self.pending[key] = token, stamp, incident

    def _busy(self, instance):
        return next((cancel for owner, cancel, _ in self.active.values() if owner[:2] == instance), None)

    def activity(self, kind, owner, stamp, fresh, batch=None):
        """Only new attributed events can wake a deferred decision. Never act here."""
        with self.lock:
            if self.closed or kind in self.disabled or not self.policy['enforce_' + kind]:
                return False
            if not self.paused and not self.pending:
                return False
            if excluded_image(owner[2]):
                return False
            # The matcher owns this live, deduplicated window. Never retain paths.
            for token, (started, seen) in self.paused.items():
                target, cancel, _ = self.active[token]
                if cancel.is_set() or stamp <= started or not batch:
                    continue
                scope = kind, owner[:2]
                if scope not in seen and len(seen) >= 128:
                    self.audit_gap = True
                    continue
                prefix = '' if owner[:2] == target[:2] else 'other_'
                threshold = self.policy['threshold' if kind == 'delete' else 'modify_threshold']
                if scope not in seen:
                    seen[scope] = False
                    self._note(uuid4().hex, kind, owner[0], 'observe', prefix + 'activity',
                               elapsed=(stamp-started)*1000, related=cancel.pause_id)
                if not seen[scope] and len(batch) >= threshold:
                    count = sum(row.stamp > started for row in batch.values())
                    if count >= threshold:
                        seen[scope] = True
                        self._note(uuid4().hex, kind, owner[0], 'observe', prefix + 'threshold',
                                   count=count, elapsed=(stamp-started)*1000, related=cancel.pause_id)
            key = kind, owner[:2]
            now = time.perf_counter()
            if self._expire(key, now):
                return False
            prior = self.pending.get(key)
            if not prior or not fresh or not prior[1] < stamp <= now:
                return False
            if len(self.active) >= self.LIMIT or self._busy(owner[:2]) is not None:
                self.pending[key] = prior[0], stamp, prior[2]
                return False
            return True

    def _disable(self, kind, reason='loss'):
        with self.lock:
            if self.closed or kind in self.audit_disabled or (kind in self.disabled and reason == 'loss'):
                return
            self.disabled.add(kind)
            if reason == 'audit':
                self.audit_disabled.add(kind)
            if self.policy.get('enforce_' + kind):
                self._note(uuid4().hex, kind, 0, 'health', reason)
            for key in list(self.pending):
                if key[0] == kind:
                    prior = self.pending.pop(key)
                    self._note(prior[2], kind, key[1][0], 'skip', reason)
            for (channel, _), (_, cancel, _) in self.active.items():
                if channel == kind and not cancel.is_set():
                    if reason == 'loss' and cancel.did_pause and self.policy_current is not None:
                        continue
                    cancel.reason = reason
                    cancel.set()

    def close(self):
        with self.lock:
            self.closed = True
            for (channel, instance), prior in self.pending.items():
                self._note(prior[2], channel, instance[0], 'skip', 'stop')
            self.pending.clear()
            self.stop_notes.set()
            tasks = list(self.active.values())
            for _, cancel, _ in tasks:
                if not cancel.is_set():
                    cancel.reason = 'stop'
                cancel.set()
        end = time.monotonic() + 4
        for _, _, worker in tasks:
            worker.join(max(0, end - time.monotonic()))
        self.writer.join(max(0, end - time.monotonic()))

    def evidence(self, kind, action, key, owner, count, stamp, *, samples=(), trigger_sample=None):
        # No process queries, registry reads, logging or UI on the matcher thread.
        if kind not in ('delete', 'modify'):
            return
        if action in ('loss', 'conflict'):
            self._disable(kind, action)
            return
        token = kind, key
        with self.lock:
            if action == 'retract':
                pending = kind, owner[:2]
                if self.pending.get(pending, (None,))[0] == token:
                    prior = self.pending.pop(pending)
                    self._note(prior[2], kind, owner[0], 'skip', 'conflict')
                if token in self.active:
                    self.active[token][1].reason = 'conflict'
                    self.active[token][1].set()
                return
            if excluded_image(owner[2]):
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
            self._expire(pending, now)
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
                reason = 'busy' if busy is not None else 'capacity'
                if critical:
                    self._note(uuid4().hex, kind, instance[0], 'skip', 'critical_busy', critical=True)
                elif now - stamp < self.policy['window_seconds']:
                    self._defer(pending, token, stamp, now, reason)
                return
            cancel = threading.Event()
            cancel.did_pause = False
            cancel.grace = True
            cancel.rechecked = not critical and prior is not None
            cancel.incident = prior[2] if cancel.rechecked else uuid4().hex
            if cancel.rechecked:
                del self.pending[pending]
            worker = threading.Thread(target=self._handle,
                                      args=(token, owner, count, stamp, cancel, critical, samples, trigger_sample),
                                      name='VirusWise file decision', daemon=True)
            self.active[token] = owner, cancel, worker
            try:
                worker.start()
            except Exception:
                del self.active[token]
                raise

    def _handle(self, token, owner, count, stamp, cancel, critical=False, samples=(), trigger_sample=None):
        kind, key = token
        pid = owner[0]
        name = ''.join(c for c in ntpath.basename(owner[2]) if c.isprintable())[:100].replace(' · ', ' ・ ')
        reason = ('核心文件' if critical else '批量') + {'delete': '删除', 'modify': '修改'}[kind]
        unpinned = object()
        digest = unpinned
        deferred_final = None
        refusal = None
        errors = []

        def valid():
            nonlocal refusal
            errors.clear()
            if cancel.is_set():
                refusal = getattr(cancel, 'reason', 'cancelled')
            else:
                refusal = self._policy_failure(kind, holding=cancel.did_pause, errors=errors)
                if refusal is None and digest is not unpinned:
                    try:
                        if not digest or self.whitelist.allows_hash(digest) is not False:
                            refusal = 'list_changed'
                    except Exception as exc:
                        errors.append(type(exc).__name__)
                        refusal = 'check_target'
            return refusal is None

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
            lines.extend(_file_lines(samples, trigger_sample, critical, clean))
            return {'summary': summary, 'lines': lines}

        def report(stage, code, *, decision=None, cause=None):
            nonlocal deferred_final
            if stage == 'skip' and code in ('invalid', 'pause_failed') and refusal:
                code = refusal
            now = time.perf_counter()
            eid = uuid4().hex
            related = None
            if stage == 'paused' and code == 'paused':
                with self.lock:
                    cancel.did_pause = True
                    cancel.pause_id = eid
                    self._forget_instance(owner[:2], eid)
                    self.paused[token] = now, {}
                    prior = self.recent.pop(digest, None)
                    if prior and prior[1] != owner[:2] and now - prior[0] <= 300:
                        related = prior[2]
                        cause = 'repeat'
                    if len(self.recent) >= 128:
                        del self.recent[next(iter(self.recent))]
                    self.recent[digest] = now, owner[:2], eid
            elif stage in ('final', 'skip'):
                with self.lock:
                    self.paused.pop(token, None)
                if cause in (None, 'invalid', 'interrupt'):
                    cause = getattr(cancel, 'reason', cause)
                # Drop the post-release grace only after confirmed abnormal release.
                if (stage == 'final' and code in ('released', 'exit', 'unknown')
                        and cause in ('loss', 'audit', 'conflict', 'invalid', 'interrupt', 'stop')):
                    cancel.grace = False
                if cause == code:
                    cause = None
                if cause == 'invalid' and refusal:
                    cause = refusal
            try:
                record = file_record(cancel.incident, kind, pid, stage, code, event_id=eid,
                                     critical=critical, name=name, count=count, elapsed=(now-stamp)*1000,
                                     related=related, decision=decision, reason=cause,
                                     error_type=errors[0] if errors else None)
                if stage == 'final' and not cancel.grace:
                    # Do not hold the process claim while waiting for the event log.
                    deferred_final = record
                else:
                    self.log(record)
            except Exception:
                self._disable(kind, 'audit')

        try:
            if not valid():
                report('skip', 'invalid')
                return
            with pin_business(owner, self.sid, self.whitelist, cancel) as (handle, session, digest):
                # Recheck the pinned digest before using the claim.
                if cancel.rechecked:
                    report('verify', 'recheck')
                with claim(pid, psutil.Process(pid).create_time(),
                            retain=lambda: cancel.did_pause and cancel.grace) as owned:
                    if not owned:
                        report('skip', 'owned')
                        return
                    if not valid() or time.perf_counter() - stamp > 2:
                        report('skip', 'timeout' if time.perf_counter() - stamp > 2 else 'invalid')
                        return
                    logon = _checked_logon(handle, self.sid)
                    if logon[1] != session:
                        report('skip', 'session')
                        return
                    # Confirm the audit sink before any reversible intervention.
                    report('verify', 'verified')
                    if valid():
                        run_lease(handle, pid, session, name, cancel, valid, report, kind=reason,
                                  logon=logon, describe=describe)
                    else:
                        report('skip', 'invalid')
        except (TrustedImage, PolicyExcluded):
            return
        except OriginUnverified:
            report('skip', 'origin')
        except IdentityChanged:
            report('skip', 'identity')
        except psutil.NoSuchProcess:
            with self.lock:
                self._forget_instance(owner[:2])
            report('skip', 'gone')
        except (PermissionError, psutil.AccessDenied):
            report('skip', 'denied')
        except Exception as exc:
            if getattr(exc, 'winerror', None) == 5:
                report('skip', 'denied')
            else:
                report('skip', 'unverified' if isinstance(exc, (PauseUnavailable, psutil.Error, OSError, ValueError)) else 'error')
        finally:
            with self.lock:
                self.paused.pop(token, None)
                self.active.pop(token, None)
            if deferred_final is not None:
                try:
                    self.log(deferred_final)
                except Exception:
                    self._disable(kind, 'audit')
