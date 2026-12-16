"""Single-use, in-memory ETW deletion trial. Never accept an arbitrary PID."""
from dataclasses import dataclass
import ntpath
import re
import threading
import time

from core.service_file_monitor import _clean_paths


@dataclass(frozen=True)
class Grant:
    sid: str
    session: int
    root: str
    image: str
    digest: str
    after: float
    expires: float


class DeleteTrial:
    def __init__(self, policy, whitelist, authorized, healthy, log):
        self.policy, self.whitelist = policy, whitelist
        self.authorized, self.healthy, self.log = authorized, healthy, log
        self.lock = threading.Lock()
        self.scope = self.grant = self.worker = self.key = None
        self.cancel = threading.Event()
        self.monitor = self.source = None
        self.failure = ''
        self.result = '仅观察，尚未授权'

    def disable(self, why):
        with self.lock:
            self.scope = None
            self.failure = why
            self.grant = None
            self.cancel.set()

    def close(self):
        self.disable('试验已关闭')
        if self.worker:
            self.worker.join(4)
        if self.monitor:
            self.monitor.join(7)

    def control(self, data, sid, session):
        if data == 'cancel':
            with self.lock:
                self.grant = None
                self.cancel.set()
                self.scope = None
                self.result = '已撤销授权'
                return self.result
        if self.failure:
            return self.failure
        if not self.authorized(sid):
            return '仅观察：服务名单、部署或账户未通过核验'

        if not self.healthy():
            return '仅观察：策略变化或事件源未就绪'
        now = time.perf_counter()
        with self.lock:
            if self.failure:
                return self.failure
            if self.grant and now >= self.grant.expires:
                self.scope = self.grant = None
                self.result = '授权已过期，恢复仅观察'
            if data == 'status':
                if self.grant:
                    return f'已授权一次 · 剩余 {int(self.grant.expires-now)} 秒'
                return self.result
            if self.grant or (self.worker and self.worker.is_alive()) or (self.monitor and self.monitor.is_alive()):
                return '已有试验，不能重复授权'
            if not isinstance(data, dict) or set(data) != {'root', 'image', 'digest'}:
                return '无效试验请求'
            image, = _clean_paths([data['image']])
            root, = _clean_paths([data['root']])
            if (not image.endswith('.exe')
                    or not re.fullmatch('[0-9a-f]{64}', data['digest'])
                    or self.whitelist.allows_hash(data['digest']) is not False):
                return '仅观察：保护范围不符或已在白名单'
            self.scope = Grant(sid, session, root, image, data['digest'], now, now + 300)
            self.result = '正在准备临时目录监控'
            ready = threading.Event()
            self.monitor = threading.Thread(target=self._watch, args=(self.scope, ready),
                                            name='delete-trial-source', daemon=True)
            self.monitor.start()
        if not ready.wait(6):
            self.control('cancel', sid, session)
            return '授权失败：临时监控启动超时'
        return self.result

    def _watch(self, scope, ready):
        from core.service_file_monitor import FileObservation
        source = FileObservation(etw_log=self.log)

        def deliver(action, *args):
            if action == 'loss':
                with self.lock:
                    if self.scope is scope:
                        self.grant = self.scope = None
                        self.cancel.set()
                        self.result = '试验已停止：临时目录或 ETW 证据中断'
                return
            self.evidence(action, *args, scope=scope)

        try:
            # Separate stream: saved roots and earlier batches cannot contribute.
            temporary = dict(self.policy, roots=[scope.root], files=[], watch_delete=True, watch_modify=False)
            source.start(temporary=temporary, evidence=deliver)
            deadline = time.perf_counter() + 1.5
            while not source.source_ready() and time.perf_counter() < deadline and self.scope is scope:
                time.sleep(.025)
            with self.lock:
                if self.scope is not scope:
                    return
                if not source.source_ready() or not self.healthy():
                    self.result = '授权失败：请检查本地目录、权限及 ETW 状态'
                    return
                self.source = source
                self.grant = scope
                self.result = '已授权一次，可退出主界面并从资源管理器启动测试程序（5 分钟有效）'
            ready.set()
            while self.current_scope() is scope and source.source_ready():
                time.sleep(.1)
        except Exception:
            self.result = '授权失败：无法监控所选目录'
        finally:
            with self.lock:
                if self.scope is scope:
                    self.scope = self.grant = None
                    self.cancel.set()
                    if ready.is_set():
                        self.result = '授权已过期或监控停止'
                self.source = None
            ready.set()
            source.close()

    def current_scope(self):
        # Retain this scope during the lease for late conflict retractions.
        scope = self.scope
        if scope and (time.perf_counter() < scope.expires or (self.worker and self.worker.is_alive())):
            return scope
        return None

    def evidence(self, action, key, owner, count, stamp, *, scope=None):
        if action == 'loss':
            self.disable('ETW 证据中断，需重启服务后重试')
            return
        with self.lock:
            if action == 'retract' and key == self.key:
                self.cancel.set()
                return
            grant = self.grant
            now = time.perf_counter()
            if (not grant or grant is not scope or action != 'hit' or count < self.policy['threshold']
                    or not grant.after <= stamp <= now < grant.expires or now - stamp > 1
                    or ntpath.normcase(owner[2]) != grant.image):
                return
            self.grant = None
            self.key = key
            self.cancel = threading.Event()
            self.result = '试验命中，正在核验'
            self.worker = threading.Thread(target=self._handle, daemon=True, name='delete-trial',
                                           args=(key, owner, count, stamp, grant, self.cancel))
            self.worker.start()

    def _handle(self, key, owner, count, stamp, grant, cancel):
        pid = owner[0]
        name = ntpath.basename(grant.image)[:100]
        prefix = f'id={key} {name} PID={pid} 批量删除 {count} 个不同路径'
        disposition = '未暂停'

        def report(stage, message):
            nonlocal disposition
            self.result = message
            category = '安全事件'
            if stage in ('hit', 'paused'):
                category = 'ETW 试验'
                if stage == 'paused':
                    disposition = f'已暂停（阈值至回报 {(time.perf_counter()-stamp)*1000:.1f} ms）'
            try:
                self.log(f'VirusWise: [{category}] {prefix} · {stage} · {disposition} · {message}')
            except Exception:
                self.disable('日志不可用，已停止试验')

        def valid():
            source = self.source
            return (source is not None and source.source_ready() and not cancel.is_set()
                    and self.authorized(grant.sid) and self.healthy()
                    and self.whitelist.allows_hash(grant.digest) is False)

        try:
            import psutil
            from core.delete_trial_identity import pin, claim
            from core.delete_trial_lease import run_lease
            report('hit', '达到阈值，等待身份复核')
            if not valid():
                report('skip', '授权已撤回或事件源降级，未暂停')
                return
            with pin(owner, grant.sid, grant.session, grant.image, grant.digest, cancel,
                     whitelist=self.whitelist) as handle:
                with claim(pid, psutil.Process(pid).create_time()) as owned:
                    if not owned or not valid() or time.perf_counter() - stamp > 2:
                        report('skip', '处置冲突、证据过期或授权已撤回，未暂停')
                        return
                    run_lease(handle, pid, grant.session, name, cancel, valid, report)
        except Exception as exc:
            report('error', f'核验或处置异常：{type(exc).__name__}，请检查进程状态')
        finally:
            with self.lock:
                if self.scope is grant:
                    self.scope = None
