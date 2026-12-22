"""NiceGUI desktop page for the existing offline ClamAV scanner."""

import asyncio
import ntpath
import sys
import threading
import time
from dataclasses import dataclass, field
from functools import partial
from heapq import nlargest
from pathlib import Path
from uuid import uuid4

from nicegui import app, ui
from webview import FileDialog

from core.clamav_deploy import deploy_clamav, discover_clamav, probe_local_clamav, validate_clamav
from core.scanning import clamav_boost_enabled, clamav_multicore_enabled, quick_clamav, scan_path
from core.clamav_pool import read_limit
from utils.config import clamav_paths, load_config, save_clamav_paths
from utils.logging import main_log
from utils.quarantine import quarantine
from ui.nicegui_scan_results import (DISPOSITIONS, MAX_ISOLATION_BATCH, ScanResults,
                                     isolation_dialog, isolation_summary, run_manual_isolation)
from ui.nicegui_signatures import check_signatures
from utils.paths import DATA_DIR
from ui.clamav_progress import ScanPrediction, initial_rate, save_rate


_MODES = {'quick': '快速扫描', 'file': '单文件', 'folder': '文件夹', 'custom': '自定义', 'full': '全盘'}
_PROGRESS_MODES = {'quick': '快速模式', 'file': '单文件模式', 'folder': '文件夹模式',
                   'custom': '自定义模式', 'full': '全盘模式'}
_STAGES = {'preflight': '正在准备', 'inventory': '正在统计文件', 'quick': '正在查找目标',
           'loading': '正在准备', 'scanning': '正在扫描', 'scan': '正在扫描'}
_SCAN_MODES = {'serial': '串行', 'threaded': '共享引擎多线程'}
_SERIAL_REASONS = {
    'single_file': '只有一个文件', 'no_batches': '没有可扫描批次',
    'insufficient_resources': '可用资源不足', 'native_unavailable': '共享扫描引擎不可用',
}
_STATUSES = {'completed': '扫描完成', 'partial': '扫描不完整', 'failed': '扫描失败',
             'cancelled': '已取消', 'timeout': '扫描超时', 'unavailable': 'ClamAV 不可用'}
_REASONS = {
    'engine_oom': '扫描引擎内存不足，部分目标未完成，请释放内存后重试',
    'threat_limit': '命中明细已达 256 项显示上限',
    'not_fixed_volume': '不是本机固定盘', 'unsupported_volume_mount': '没有独立盘符',
    'volume_enumeration_error': '无法枚举卷', 'engine_unreadable': '引擎无法读取',
    'unfinished_batch': '批次未完成', 'not_accessible': '无法读取',
    'target_unreadable': '无法读取目标', 'unsafe_path': '路径不受支持',
    'unreadable_or_unsafe_entry': '无法读取或链接路径', 'encrypted': '加密内容',
    'archive_limit': '归档超限', 'broken_content': '文件损坏',
    'archive_declined': '未授权扫描压缩包', 'archive_setup_error': '无法创建解包临时目录',
    'archive_authorization_error': '压缩包确认失败', 'archive_cleanup_error': '未能清理解包临时目录',
    'file_size_limit': '超过 1 GiB，建议另行检查', 'quick_timeout': '快扫硬超时，未完成扫描',
    'too_small_to_scan': '文件太小', 'directory_limit': '目录层级超限',
    'target_changed': '扫描期间文件变化', 'incomplete_coverage': '该批扫描未完成',
}


@dataclass
class _Consent:
    deadline: float
    answered: threading.Event = field(default_factory=threading.Event)
    allowed: bool = False


@dataclass
class _ScanTask:
    mode: str
    target: str | tuple[str, ...] | None
    verify_signatures: bool = False
    id: str = field(default_factory=lambda: uuid4().hex)
    cancel: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    progress: dict | None = None
    installation: dict | None = None
    consent: _Consent | None = None
    verifying: bool = False
    prediction: ScanPrediction | None = None
    started_at: float = field(default_factory=time.monotonic, init=False)

    def take_updates(self):
        # Keep only the latest progress per task; UI polls in batches.
        with self.lock:
            updates = self.installation, self.progress, self.consent, self.verifying
            self.installation = self.progress = self.consent = None
            return updates


@dataclass
class _SetupTask:
    paths: tuple[str, str] | None = None
    cancel: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    progress: str = ''
    resume: tuple | None = None

    def report(self, message):
        with self.lock:
            self.progress = message


def _run_startup_probe(cancel):
    if cancel.is_set():
        return None
    try:
        saved = clamav_paths(load_config(strict=True))
        result = probe_local_clamav(saved, cancel_event=cancel)
        return dict(result, configured=bool(saved.get('engine_dir')))
    except Exception:
        return dict(status='failed', message='无法检查 ClamAV 本地文件；扫描时将重新检查。')


def _run_setup(task):
    """Apply only a validated ready result, against the configuration we started with."""
    cancel = task.cancel
    published = False
    try:
        if cancel.is_set():
            raise InterruptedError
        saved = clamav_paths(load_config(strict=True))
        if task.paths is None:
            cache = DATA_DIR if getattr(sys, 'frozen', False) else Path(__file__).resolve().parents[1] / 'data'
            result = deploy_clamav(cache_root=cache, existing=saved, cancel_event=cancel, progress=task.report)
            published = result['status'] == 'ready'  # core may already have committed the managed files
        else:
            result = dict(validate_clamav(*task.paths, cancel_event=cancel), custom=True)
        if cancel.is_set():
            raise InterruptedError
        if result['status'] != 'ready':
            return result
        if not save_clamav_paths(result['engine_dir'], result['database_dir'], custom=result.get('custom', False),
                                 expected=saved, cancel_event=cancel):
            message = '另一窗口修改了 ClamAV 位置，本次未保存，请重试。'
            if published:
                message = '部署检查已通过；另一窗口修改了 ClamAV 位置，本次未保存。扫描时会重新检查。'
            return dict(status='conflict', message=message)
        return result
    except InterruptedError:
        message = ('ClamAV 已就绪，但已取消保存位置；扫描时会重新检查。' if published else '已取消准备 ClamAV。')
        return dict(status='cancelled', message=message)
    except Exception as exc:
        message = 'ClamAV 已就绪，但未能保存位置' if published else '未能准备或保存 ClamAV 位置'
        return dict(status='failed', message=f'{message}：{exc}')


def _add_signatures(task, outcome):
    report = outcome.get('clamav') or {}
    stats = report.get('statistics') or {}
    single_file = task.mode == 'file' and outcome['status'] == 'completed' and stats.get('confirmed_files') == 1
    changed = {ntpath.normcase(item['path']) for item in report.get('skip_examples', ())
               if item['reason'] == 'target_changed'}
    rows = [row for row in outcome.get('results', ())
            if ntpath.normcase(row['path']) not in changed and (row['verdict'] == 'malicious' or
                (single_file and row['verdict'] == 'not_flagged'))]
    if not rows:
        return
    with task.lock:
        task.verifying = True
    results, note = check_signatures(((row['item_id'], row['path'], None) for row in rows), task.cancel)
    outcome['signatures'] = results
    if note:
        outcome['signature_note'] = note


def _run_scan(task):
    """Worker entry. Never touches NiceGUI or saves engine settings."""
    try:
        config = load_config(strict=True)
        parallel = clamav_multicore_enabled(config)
        boost = parallel and task.mode in ('quick', 'folder', 'custom', 'full') and clamav_boost_enabled(config)
        # Native mode authenticates and loads the CVDs in its only worker. Avoid
        # starting a second, temporary scanner just to load the same database.
        saved = clamav_paths(config)
        info = probe_local_clamav(saved, cancel_event=task.cancel) if parallel else None
        if info and info['status'] == 'files_found':
            info = dict(info, status='ready')  # paths only; backend verifies before use
        else:
            info = discover_clamav(saved, cancel_event=task.cancel)
        with task.lock:
            task.installation = info
        probed_at = time.monotonic()
        if task.cancel.is_set() or info['status'] == 'cancelled':
            return dict(status='cancelled', message='扫描已取消。')
        if info['status'] != 'ready':
            return dict(status='unavailable', initialization=info['status'],
                        message=info.get('message') or '未找到可用的 ClamAV。')

        scope = task.mode if task.mode in ('full', 'custom') else None
        timeout = 43200 if scope else 7200
        deadline = time.monotonic() + timeout

        with task.lock:
            task.prediction = ScanPrediction(initial_rate(config, task.mode), time.monotonic())

        def receive(event):
            if event.get('type') == 'progress' and not task.cancel.is_set():
                with task.lock:
                    task.prediction.observe(event['stage'], event['scanned'], event['total'], time.monotonic())
                    task.progress = event

        def authorize_archives():
            request = _Consent(deadline)
            with task.lock:
                task.consent = request
            while not task.cancel.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if request.answered.wait(min(0.1, remaining)):
                    return request.allowed and not task.cancel.is_set() and time.monotonic() < deadline
            return False

        options = dict(clamav_engine_dir=info['engine_dir'], clamav_database_dir=info['database_dir'],
                       timeout=timeout, cancel_event=task.cancel, on_event=receive,
                       authorize_archives=authorize_archives, collect_disposition=True,
                       clamav_boost=boost,
                       clamav_parallel=parallel, clamav_threads=read_limit(config) if parallel else 0)
        if task.mode == 'quick':
            def report_stage(_text):
                with task.lock:
                    task.progress = dict(stage='quick', scanned=0, hits=0, skipped=0)

            outcome = quick_clamav(progress=report_stage, **options)
        else:
            outcome = scan_path(task.target, 'clamav', clamav_scope=scope, **options)
        if task.cancel.is_set() and outcome['status'] != 'cancelled':
            return dict(outcome, status='cancelled', message='已取消 · 保留已扫描结果')
        with task.lock:
            task.prediction.scanning = False
            rate = task.prediction.sample_rate
        if task.mode != 'quick' and rate is not None and outcome['status'] in ('completed', 'partial') and not task.cancel.is_set():
            save_rate(task.mode, rate)
        verifying_at = time.monotonic()
        if task.verify_signatures and outcome['status'] in ('completed', 'partial') and not task.cancel.is_set():
            _add_signatures(task, outcome)
        if task.mode == 'quick':
            stats = (outcome.get('clamav') or {}).get('statistics')
            if stats is not None:
                profile = stats.setdefault('quick_profile', {})
                profile['probe_ms'] = int((probed_at - task.started_at) * 1000)
                profile['total_ms'] = int((time.monotonic() - task.started_at) * 1000)
                if task.verifying:
                    profile['signature_ms'] = int((time.monotonic() - verifying_at) * 1000)
        return outcome
    except Exception as exc:
        if task.cancel.is_set():
            return dict(status='cancelled', message='扫描已取消。')
        return dict(status='failed', message=f'扫描失败：{exc}')


def _elapsed_text(seconds):
    minutes, seconds = divmod(max(0, int(seconds)), 60)
    hours, minutes = divmod(minutes, 60)
    return f'用时：{hours:02d} 小时 {minutes:02d} 分钟 {seconds:02d} 秒'


def _progress_counts_text(scanned, hits, skipped, total=None, cached=0):
    return _counts(scanned, hits, skipped, total) + f' · 缓存 {cached or 0:,} 项'


def _counts(scanned, hits, skipped, total=None):
    count = f'{scanned:,}' if total is None else f'{scanned:,}/{total:,}'
    return f'已扫描 {count} 项 · 命中 {hits:,} 项 · 跳过 {skipped:,} 项'


_PRESSURE_LABEL = {'physical': '物理内存', 'commit': '提交余量', 'job': '扫描进程额度',
                   'reserve_ram': '物理内存预留不足', 'oom': '引擎内存不足'}


def _scan_mode_text(report):
    mode = report.get('scan_mode')
    if mode not in _SCAN_MODES:
        return ''
    reason = report.get('parallel_fallback_reason')
    if reason == 'no_batches':
        return '实际模式：未启动扫描批次（没有可扫描批次）'
    text = '实际模式：' + _SCAN_MODES[mode]
    boost = report.get('boost', (report.get('statistics') or {}).get('boost'))
    shared = mode == 'threaded' or (type(boost) is bool and not reason)
    if shared:
        if mode != 'threaded':
            text = '实际模式：共享引擎 · 暂未观测到并行'
        if type(boost) is bool:
            text += '（激进）' if boost else '（普通）'
    if shared and 'active_workers' in report:
        text += f" · 活跃工作线程 {report['active_workers']} · 上限 {report['thread_limit']}"
        pressure = report.get('pressure') or {}
        cause = pressure.get('reason')
        if cause in ('physical', 'commit', 'job', 'reserve_ram'):
            state = '暂停增派' if pressure.get('holding') else '限制并发'
            if not pressure.get('holding') and report.get('admission_limit') is not None:
                state = f"限流至 {report['admission_limit']} 线程"
            if cause == 'reserve_ram':
                text += f" · 可用物理内存 {pressure['physical'] >> 20:,} MiB（目标预留 4 GiB），{state}"
            else:
                text += f" · {_PRESSURE_LABEL[cause]} {pressure[cause] >> 20:,} MiB，{state}"
        elif cause == 'oom':
            text += ' · 引擎分配内存失败，暂时单线程运行'
        elif cause == 'recovering':
            text += f" · 恢复并发中，当前上限 {report['admission_limit']}"
    wait = {'large': '大文件并发受限', 'reserve': '为久候文件预留资源',
            'memory': '等待可用内存', 'tail': '剩余目标不足，等待在扫文件完成'}.get(report.get('quick_wait'))
    if wait:
        text += ' · ' + wait
    if reason:
        fallback = '后续批次改为串行' if mode == 'threaded' else '回退原因'
        text += f" · {fallback}：{_SERIAL_REASONS.get(reason, '无法并行')}"
    return text


_QUICK_PHASES = (('queue_ms', '排队'), ('hash_ms', '摘要'), ('cache_ms', '缓存等待'),
                 ('memory_ms', '内存等待'), ('native_ms', '首次原生调用'), ('retry_ms', '重试'),
                 ('verify_ms', '父端复核'))


def _metric(data, key, unit=''):
    value = data.get(key)
    return f'{value:,}{unit}' if type(value) is int and value >= 0 else '未知'


def _quick_metrics(data):
    return (f"原生调用中 {_metric(data, 'native_active')} · 缓存等待 {_metric(data, 'cache_waiters')} 项"
            f" · 清点 {_metric(data, 'prepare_ms', ' ms')} · 载库连接等待 {_metric(data, 'load_wait_ms', ' ms')}")


def _resource_text(stats):
    parts = []
    if stats.get('cache_hits') is not None:
        parts.append(f"缓存命中 {stats['cache_hits']:,} 项")
    if stats.get('oom_retries') is not None:
        parts.append(f"内存不足重试 {stats['oom_retries']:,} 次")
    if stats.get('job_limit'):
        parts.append(f"扫描进程内存上限 {stats['job_limit'] / (1024 ** 2):,.1f} MiB")
    if stats.get('budget_bytes') is not None:
        parts.append(f"可派发余额 {stats['budget_bytes'] / (1024 ** 2):,.1f} MiB")
    cost = (stats.get('pressure') or {}).get('cost')
    if cost is not None:
        parts.append(f'轻件单槽估算 {cost / (1024 ** 2):,.1f} MiB')
    return ' · '.join(parts)


def _summary_text(outcome):
    report = outcome.get('clamav') or {}
    stats = report.get('statistics') or {}
    status = outcome['status']
    if stats:
        lines = [f"{_STATUSES.get(status, '未完成扫描')} · " + _progress_counts_text(
            stats['confirmed_files'], stats['hit_files'], stats['skipped_files'],
            stats.get('total_files'), stats.get('cache_hits'))]
    else:
        lines = [outcome['message']]
    reasons = []
    for reason in report.get('reasons') or ():
        code, label, count = reason['code'], reason['label'], reason['count']
        if code == 'archive_declined':
            label = '未授权扫描归档'
        elif code in ('engine_oom', 'threat_limit'):
            label = _REASONS[code]
        reasons.append(f'{label}（{count:,}）' if count is not None else label)
    for code in ('engine_oom', 'threat_limit'):
        if (code in (report.get('issues') or ()) or code in (report.get('skip_counts') or {})) and not any(
                reason['code'] == code for reason in report.get('reasons') or ()):
            reasons.append(_REASONS[code])
    if reasons:
        lines.append('原因：' + '、'.join(reasons))
    if not stats:
        return '\n'.join(lines)
    daily = (report.get('database') or {}).get('daily.cvd') or {}
    version = daily.get('version')
    lines.append(f"每日病毒库版本：{version if version is not None else '未获取'}")
    return '\n'.join(lines)


def _quick_profile(stats):
    """Keep profiling off the live card; overlapping phases are not additive."""
    p = stats.get('quick_profile')
    if not p:
        return []
    lines = ['快扫诊断（阶段有重叠，勿相加）']
    def fields(label, pairs, unit="s"):
        parts = []
        for key, name in pairs:
            if key not in p:
                continue
            v = p[key]
            if unit == "s":
                parts.append(f"{name} {v / 1000:.2f} 秒")
            elif unit == "MiB":
                parts.append(f"{name} {v / 1048576:,.0f} MiB")
            else:
                parts.append(f"{name} {v}%")
        if parts:
            lines.append(label + '：' + ' · '.join(parts))
    fields("全程", [("total_ms", "总用时"), ("probe_ms", "引擎检查"), ("selection_ms", "选取含信任核查"),
                  ("consent_ms", "等用户确认"), ("run_ms", "执行含载库等待和收尾"), ("signature_ms", "签名复核")])
    fields("选取", [("startup_ms", "自启与计划任务"), ("running_ms", "系统目录与运行项"),
                  ("installed_ms", "安装线索"), ("folders_ms", "用户目录与程序目录")])
    fields("引擎", [("ready_ms", "启动至就绪"), ("verify_db_ms", "库验签"), ("load_ms", "载库"), ("compile_ms", "编译")])
    fields("扫描", [("window_ms", "滚动窗口"), ("first_ms", "首项返回"), ("last_ms", "最后返回"),
                  ("tail_ms", "90% 后"), ("parent_ms", "父端补位与复核"), ("exit_ms", "关闭")])
    fields("载库后工作进程", [("idle_rss", "工作集"), ("idle_private", "私有提交")], "MiB")
    fields("工作进程", [("worker_commit_peak", "峰值私有提交")], "MiB")
    fields("系统余量", [("free_ram", "起始物理"), ("min_free_ram", "最低物理"),
                     ("free_commit", "起始提交"), ("min_free_commit", "最低提交")], "MiB")
    fields("进程树采样峰值", [("tree_rss", "工作集之和"), ("tree_private", "私有提交")], "MiB")
    fields("引擎期间进程树 CPU 采样", [("cpu_avg", "均值"), ("cpu_p95", "P95"), ("cpu_peak", "峰值")], "%")
    if "cpu_s" in p:
        lines.append(f"累计 CPU {p['cpu_s']} 秒（含桌面进程）")
    if p.get("sample_error"):
        lines.append("部分进程采样不可用")
    reasons = {**_PRESSURE_LABEL, "reserve": "等重件", "large": "重件互斥", "memory": "派发预算"}
    for key, label in (("workers_ms", "工作线程活跃时长（按启停计时）"), ("blocked_ms", "有排队且限流（估计）")):
        spans = p.get(key, {})
        if spans:
            lines.append(label + "：" + " · ".join(f"{reasons.get(k, k)} {v / 1000:.1f} 秒" for k, v in spans.items()))
    rows = [x for x in stats.get("quick_timings", ()) if "size" in x]
    if rows:
        from core.clamav_pool import _family
        groups = {}
        for row in rows:
            groups.setdefault(_family(row["path"]), []).append(row)
        hashed = sum(x["hashed_bytes"] for x in rows)
        lines.append(f"额外预哈希 {hashed / 1048576:.1f} MiB · 同时完成待回收峰值 {p.get('backlog_peak', 0)} 项")
        for kind, items in groups.items():
            name = {"program": "程序", "library": "动态库", "container": "容器", "other": "其他"}[kind]
            times = sorted(x["phases"].get("native_ms", 0) for x in items)
            size = sum(x["size"] for x in items) / 1048576
            lines.append(f"{name} {len(items)} 项 / {size:.1f} MiB · 首次原生 P95 {times[(95*len(times)-1)//100]} ms")
    return lines


def _format_diagnostics(outcome):
    report = outcome.get('clamav') or {}
    stats = report.get('statistics') or {}
    lines = []
    actual_mode = _scan_mode_text(report)
    if actual_mode and (stats.get('batches') or report.get('parallel_fallback_reason') == 'no_batches'):
        lines.append(actual_mode)
    if resources := _resource_text(stats):
        lines.append(resources)
    if stats.get('peak_workers') is not None:
        lines.append(f"实测活跃工作线程峰值：{stats['peak_workers']}")
    if stats.get('peak_rss_bytes') is not None:
        lines.append(f"扫描工作进程峰值内存：{stats['peak_rss_bytes'] / (1024 ** 2):,.1f} MiB")
    sample = stats.get('last_pressure')
    if sample:
        lines.append(f"最近一次内存调节：{_PRESSURE_LABEL.get(sample['reason'], '资源受限')} · 当时并发上限 {sample['limit']}")
        lines.append(f"可用物理内存（含待机页）{sample['physical'] >> 20:,} MiB · 提交余量 {sample['commit'] >> 20:,} MiB"
                     f" · 扫描进程剩余额度 {sample['job'] >> 20:,} MiB")
        if sample.get('cost') is not None:
            lines.append(f"轻件单槽估算 {sample['cost'] >> 20} MiB")
    timings = stats.get('quick_timings') or []
    if 'quick_timings' in stats or 'quick_sources' in outcome or 'prepare_ms' in stats:
        lines.append('快扫末次记录 · ' + _quick_metrics(stats))
    lines.extend(_quick_profile(stats))
    if timings:
        over = sum(item['elapsed_ms'] > item['budget_ms'] for item in timings)
        lines.append(f'\n快扫耗时统计 · 超出软预算：{over:,} / {len(timings):,} 项')
        lines.append('软预算仅用于提示，不会强制中止扫描；完整返回的结果仍有效。')
        lines.append('耗时最长的文件（最多 10 项）。按首次开工到返回计时，不含初次排队和父端复核。各项不能直接相加。')
        for item in nlargest(10, timings, key=lambda row: row['elapsed_ms']):
            code = item['status']
            status = '发现威胁' if code == 'hit' else _STATUSES.get(code, _REASONS.get(code, code))
            lines.append(f"{item['elapsed_ms']:,.1f} ms（预算 {item['budget_ms']:,.1f} ms）"
                         f" · 工作线程 {_metric(item, 'workers')} · {status} · {item['path']}")
            phases = item.get('phases') or {}
            lines.append('  ' + ' · '.join(f"{name} {_metric(phases, key, ' ms')}" for key, name in _QUICK_PHASES))
    if report.get('exit_code') is not None:
        lines.append(f"引擎退出码：{report['exit_code']}")
    for name, data in (report.get('database') or {}).items():
        lines.append(f"{name} · 版本 {data.get('version', '—')} · {data.get('build_time', '—')}")
    return '\n'.join(lines)


def _format_details(outcome):
    report = outcome.get('clamav') or {}
    stats = report.get('statistics') or {}
    lines = [_summary_text(outcome)]
    if stats.get('unconfirmed_files'):
        lines.append(f"目标中尚未确认：{stats['unconfirmed_files']:,} 项")
    if report.get('engine_version'):
        lines.append(f"引擎版本：{report['engine_version']}")
    for name, data in (report.get('volumes') or {}).items():
        lines.append(f"{name}  {_counts(data.get('scanned', 0), data.get('hits', 0), data.get('skipped', 0))}")
    skips = report.get('skip_counts') or {}
    if skips:
        lines.append('\n跳过原因')
        for reason, count in skips.items():
            lines.append(f'{_REASONS.get(reason, reason)}：{count:,}')
    issues = [reason for reason in (report.get('issues') or ()) if reason not in skips]
    if issues:
        lines.append('\n其他说明：' + '、'.join(_REASONS.get(reason, reason) for reason in issues))
    if report.get('skip_examples'):
        lines.append('\n跳过示例')
        for item in report['skip_examples']:
            lines.append(f"{_REASONS.get(item['reason'], item['reason'])}：{item['path']}")
    return '\n'.join(lines)


class ScanPage:
    """Render into the caller's slot. Keep this instance while navigating."""

    def __init__(self, *, restricted_reason: str | None = None, workspace_available=lambda: True,
                 on_quarantine_changed=None, open_suite=None):
        self._restricted_reason = restricted_reason
        self._workspace_available = workspace_available
        self._developer_enabled = False
        self._report_text = self._diagnostic_text = ''
        self._task = None
        self._worker = None
        self._setup_worker = self._setup_task = None
        self._disposition_worker = None
        self._result_rows = {}
        self._result_task_id = None
        self._candidates = {}
        self._dispositions = {}
        self._stop_isolation = threading.Event()
        self._on_quarantine_changed = on_quarantine_changed
        self._disposition_dialog = None
        self._engine_status = None
        self._startup_cancel = threading.Event()
        self._startup_timer = None
        self._closing = self._picking = False
        self._archive_dialog = self._archive_request = None
        self._paths = []

        with ui.column().classes('w-full gap-4 min-w-0') as self._root:
            with ui.card().classes('vw-card w-full'):
                ui.label('ClamAV 扫描').classes('vw-title')
                ui.label('本机离线扫描，不上传文件。扫描不自动处置；可手动隔离符合条件的命中项。').classes('vw-muted')
                if self._restricted_reason is None:
                    engine_status = '开始扫描时检查现有 ClamAV 安装。'
                else:
                    engine_status = f'ClamAV 手动扫描已禁用：{self._restricted_reason} 请重启并授予管理员权限。'
                self._engine = ui.label(engine_status).classes('vw-muted break-all')
                with ui.row().classes('items-center'):
                    self._custom_paths = ui.button('设置引擎与病毒库位置', icon='settings',
                                                   on_click=self._configure_paths).props('outline')
                    self._offer_setup = False
                    self._resume_scan = None
                    self._deploy = ui.button('部署 ClamAV', icon='download', on_click=self._request_deploy)
                    self._setup_stop = ui.button('取消 ClamAV 准备', on_click=self._cancel_setup).props('flat')
                self._custom_paths.set_visibility(self._restricted_reason is None)
                self._mode = ui.select(_MODES, value='quick', label='扫描范围',
                                       on_change=self._mode_changed).classes('w-48')
                with ui.row().classes('items-center'):
                    self._pick_file = ui.button('选择文件', on_click=partial(self._pick, folder=False),
                                                icon='description').props('outline')
                    self._pick_folder = ui.button('选择文件夹', on_click=partial(self._pick, folder=True),
                                                  icon='folder_open').props('outline')
                    self._start = ui.button('开始扫描', on_click=self._start_clicked, icon='play_arrow')
                self._signature_option = ui.checkbox('验证数字签名（已扫描的单文件及命中的本机文件）')
                self._signature_option.set_visibility(self._restricted_reason is None)
                self._signature_option.tooltip('这里显示 Windows 签名验证结果。威胁判定请看扫描结果。')
                self._targets = ui.column().classes('w-full gap-1 max-h-44 overflow-y-auto')

            with ui.card().classes('vw-card w-full'):
                with ui.row().classes('w-full items-center justify-between'):
                    ui.label('扫描进度').classes('text-lg font-medium')
                    self._cancel_button = ui.button('取消扫描', on_click=self._cancel).props('flat')
                with ui.row().classes('items-center gap-x-4 gap-y-1'):
                    self._phase = ui.label('等待扫描')
                    self._elapsed = ui.label('').classes('vw-muted tabular-nums')
                self._bar = ui.linear_progress(value=0, show_value=False).classes('w-full')
                self._progress_counts = ui.label('').classes('vw-muted')
                self._scope = ui.label('').classes('vw-muted')
                self._current = ui.label('').classes('vw-muted break-all')

            with ui.card().classes('vw-card w-full'):
                with ui.row().classes('w-full items-center justify-between'):
                    ui.label('扫描结果').classes('text-lg font-medium')
                    self._details_button = ui.button('扫描详情', icon='info_outline').props('flat')
                self._summary = ui.label('尚无扫描结果。').classes('whitespace-pre-wrap break-words')
                self._quick_info = ui.column().classes('w-full gap-1')
                self._suite_link = ui.button('查看 2345 全家桶卸载工具', icon='apps', on_click=open_suite).props('outline')
                self._suite_link.set_visibility(False)
                self._result_view = ScanResults(self._ask_isolation, self._allow_isolation, with_signature=True)
                self._disposition_note = ui.label().classes('vw-muted text-sm')

            with ui.dialog().props('persistent') as self._full_dialog, ui.card().classes('vw-card'):
                ui.label('确认全盘扫描').classes('text-lg font-medium')
                ui.label('扫描本机固定盘可能耗时较长，无法访问的项目将被跳过。是否开始？')
                with ui.row().classes('w-full justify-end'):
                    ui.button('返回', on_click=self._full_dialog.close).props('flat')
                    ui.button('确认全盘扫描', on_click=self._confirm_full)
            with ui.dialog().props('persistent') as self._deploy_dialog, ui.card().classes('vw-card'):
                self._deploy_title = ui.label('确认部署 ClamAV').classes('text-lg font-medium')
                ui.label('优先验证现有安装和本机缓存；缺失时可能联网获取官方引擎和病毒库。'
                         '只发布通过检查的组件，不覆盖现有文件，也不上传扫描目标。')
                with ui.row().classes('w-full justify-end'):
                    ui.button('不安装', on_click=self._decline_deploy).props('flat')
                    ui.button('确认部署', on_click=self._confirm_deploy)
            with ui.dialog() as self._details_dialog, ui.card().classes('vw-card w-full max-w-2xl'):
                ui.label('ClamAV 扫描详情').classes('text-lg font-medium')
                self._details = ui.label('').classes('w-full whitespace-pre-wrap break-all max-h-96 overflow-y-auto')
                ui.button('关闭', on_click=self._details_dialog.close).props('flat')
            self._details_button.on_click(self._details_dialog.open)
            self._details_button.disable()
            self._timer = ui.timer(0.15, self._drain, active=False)
        self._render_targets()
        if self._restricted_reason is None:
            client = self._root.client
            self._startup_timer = ui.timer(0.01, partial(self._startup_probe, client), once=True)
            client.on_disconnect(self._disconnect_startup_probe)

    async def _startup_probe(self, client):
        # The per-client timer waits for the socket. A double animation-frame
        # acknowledgment puts this work after the desktop's first paint.
        cancel = self._startup_cancel
        if self._closing or cancel.is_set() or not client.has_socket_connection:
            return
        try:
            painted = await client.run_javascript(
                'return new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))',
                timeout=5)
        except TimeoutError:
            return  # Keep the initial "checked during scan" text.
        if painted is not True or self._closing or cancel.is_set() or not client.has_socket_connection:
            return
        self._engine_status = 'checking'
        self._engine.set_text('正在检查 ClamAV 本地文件…')
        result = await asyncio.to_thread(_run_startup_probe, cancel)
        if result and not self._closing and not cancel.is_set() and client.has_socket_connection:
            self._engine_status = result['status']
            self._offer_setup = result['status'] == 'missing' and not result.get('configured')
            self._engine.set_text(result['message'])
            self._controls()

    def _cancel_startup_probe(self):
        self._startup_cancel.set()
        if self._startup_timer is not None:
            self._startup_timer.cancel(with_current_invocation=True)

    def _disconnect_startup_probe(self):
        self._cancel_startup_probe()
        if not self._closing and self._engine_status == 'checking':
            self._engine_status = None
            self._engine.set_text('开始扫描时检查现有 ClamAV 安装。')

    def _controls(self):
        idle = not (self._closing or self._picking or self.busy)
        available = self._can_start()
        self._custom_paths.set_enabled(available)
        self._deploy.set_visibility(self._restricted_reason is None and self._offer_setup and not self.busy)
        self._deploy.set_text('准备病毒库' if self._engine_status == 'database_missing' else '部署 ClamAV')
        self._deploy.set_enabled(available)
        self._setup_stop.set_visibility(self._setup_task is not None)
        self._setup_stop.set_enabled(bool(self._setup_task and not self._setup_task.cancel.is_set()))
        self._signature_option.set_enabled(available)
        self._result_view.refresh()
        mode = self._mode.value
        self._mode.set_enabled(idle)
        self._pick_file.set_visibility(mode in ('file', 'custom'))
        self._pick_folder.set_visibility(mode in ('folder', 'custom'))
        self._pick_file.set_text('添加文件' if mode == 'custom' else '选择文件')
        self._pick_folder.set_text('添加文件夹 / 盘' if mode == 'custom' else '选择文件夹')
        self._pick_file.set_enabled(idle)
        self._pick_folder.set_enabled(idle)
        self._start.set_enabled(self._can_start() and (bool(self._paths) or mode in ('full', 'quick')))
        self._cancel_button.set_enabled(bool(self._task and not self._task.cancel.is_set()))

    def set_developer_mode(self, enabled: bool) -> None:
        self._developer_enabled = enabled
        self._refresh_details()

    def _refresh_details(self):
        text = self._report_text
        if self._developer_enabled and self._diagnostic_text:
            text += '\n\n扫描诊断\n' + self._diagnostic_text
        self._details.set_text(text)

    def _render_targets(self):
        self._targets.clear()
        with self._targets:
            if self._mode.value == 'quick':
                ui.label('优先检查重要目录近期变化、运行文件、自启动、新应用和近 7 天下载。'
                         '包含签名与 DLL 线索核查，不自动处置。').classes('vw-muted')
            elif self._mode.value == 'full':
                ui.label('范围：本机固定盘').classes('vw-muted')
            elif not self._paths:
                ui.label('尚未选择路径。').classes('vw-muted')
            editable = self._mode.value == 'custom' and not self._task
            checks = {}
            if editable and len(self._paths) > 1:
                def remove_checked():
                    if self._closing or self.busy or self._picking or self._mode.value != 'custom':
                        return
                    selected = {path for path, check in checks.items() if check.value}
                    if selected:
                        self._paths[:] = [path for path in self._paths if path not in selected]
                        self._render_targets()

                ui.button('移除勾选的路径', on_click=remove_checked).props('flat')
            for path in self._paths:
                with ui.row().classes('w-full items-center flex-nowrap'):
                    if editable and len(self._paths) > 1:
                        checks[path] = ui.checkbox().props('dense aria-label="勾选路径"')
                    ui.label(path).classes('flex-1 min-w-0 break-all')
                    if editable:
                        ui.button(icon='close', on_click=partial(self._remove, path)).props(
                            'flat round dense aria-label="移除路径"')
        self._controls()

    def _mode_changed(self):
        if self._closing or self.busy or self._picking:
            return
        self._paths.clear()
        self._render_targets()

    def _remove(self, path):
        if not (self._closing or self.busy or self._picking) and path in self._paths:
            self._paths.remove(path)
            self._render_targets()

    async def _pick(self, *, folder):
        if self._closing or self.busy or self._picking:
            return
        mode = self._mode.value
        if mode not in (('folder', 'custom') if folder else ('file', 'custom')):
            return
        window = app.native.main_window
        if window is None:
            ui.notify('请在 VirusWise 桌面窗口里选择本机路径。', type='warning')
            return
        self._picking = True
        self._controls()
        try:
            paths = await window.create_file_dialog(FileDialog.FOLDER if folder else FileDialog.OPEN,
                                                    allow_multiple=mode == 'custom' and not folder)
            if not paths or self._closing or self._mode.value != mode:
                return
            if mode == 'custom':
                seen = {ntpath.normcase(ntpath.normpath(path)) for path in self._paths}
                for path in paths:
                    key = ntpath.normcase(ntpath.normpath(path))
                    if key not in seen:
                        self._paths.append(path)
                        seen.add(key)
            else:
                self._paths[:] = paths[:1]
        except Exception:
            if not self._closing:
                ui.notify('无法打开系统路径选择器，请重试。', type='negative')
        finally:
            self._picking = False
            if not self._closing:
                self._render_targets()

    async def _configure_paths(self):
        if not self._can_start():
            return
        window = app.native.main_window
        if window is None:
            ui.notify('请在 VirusWise 桌面窗口里选择本机路径。', type='warning')
            return
        self._picking = True
        self._controls()
        try:
            ui.notify('请选择包含 clamscan.exe 的引擎文件夹。')
            engine = await window.create_file_dialog(FileDialog.FOLDER, allow_multiple=False)
            if not engine or self._closing or not self._workspace_available():
                return
            ui.notify('请选择包含 ClamAV 病毒库的文件夹。')
            database = await window.create_file_dialog(FileDialog.FOLDER, allow_multiple=False)
            if not database or self._closing or not self._workspace_available():
                return
        except Exception:
            if not self._closing:
                ui.notify('无法设置 ClamAV 位置，请重试。', type='negative')
            return
        finally:
            self._picking = False
            if not self._closing:
                self._controls()
        self._begin_setup((engine[0], database[0]))

    def _request_deploy(self):
        if self._can_start() and self._offer_setup:
            self._deploy_title.set_text('确认部署 ClamAV')
            self._deploy_dialog.open()

    def _decline_deploy(self):
        self._resume_scan = None
        self._deploy_dialog.close()
        self._offer_setup = True
        self._controls()

    def _confirm_deploy(self):
        if not self._deploy_dialog.value:
            return
        self._deploy_dialog.close()
        resume, self._resume_scan = self._resume_scan, None
        if self._engine_status != 'ready':
            self._begin_setup(resume=resume)

    def _begin_setup(self, paths=None, *, resume=None):
        if not self._can_start():
            return
        self._cancel_startup_probe()
        self._engine_status = None
        self._full_dialog.close()
        self._setup_task = task = _SetupTask(paths, resume=resume)
        self._engine.set_text('正在准备 ClamAV…' if paths is None else '正在离线验证引擎和病毒库…')
        self._setup_worker = asyncio.create_task(asyncio.to_thread(_run_setup, task))
        self._controls()
        self._timer.activate()

    def _cancel_setup(self):
        if not self._closing and self._setup_task is not None and not self._setup_worker.done():
            self._setup_task.cancel.set()
            self._engine.set_text('正在取消 ClamAV 准备，等待收尾…')
            self._controls()

    def _drain_setup(self):
        task, worker = self._setup_task, self._setup_worker
        if worker.done():
            self._timer.deactivate()
            self._setup_task = self._setup_worker = None
            result = worker.result()
            self._engine_status = result['status']
            if self._engine_status == 'ready':
                self._engine.set_text(f"{result['message']} · 引擎：{result['engine_dir']} · 病毒库：{result['database_dir']}")
            else:
                self._engine.set_text(result.get('message') or '未能准备 ClamAV。')
            if task.paths is None or self._engine_status == 'ready':
                self._offer_setup = self._engine_status != 'ready'
            self._controls()
            if task.resume and self._engine_status == 'ready' and not task.cancel.is_set():
                self._begin(*task.resume)
            return
        if not task.cancel.is_set():
            with task.lock:
                progress, task.progress = task.progress, ''
            if progress:
                self._engine.set_text(progress)

    @property
    def busy(self):
        return (self._task is not None or self._setup_worker is not None
                or self._disposition_worker is not None or self._disposition_dialog is not None)

    def refresh_controls(self):
        self._controls()

    def _can_start(self):
        return (self._restricted_reason is None and self._workspace_available()
                and not (self._closing or self.busy or self._picking))

    def _start_clicked(self):
        if not self._can_start():
            return
        mode = self._mode.value
        if mode == 'full':
            self._full_dialog.open()
        elif mode == 'quick':
            self._begin('quick', None)
        elif self._paths:
            self._begin(mode, tuple(self._paths) if mode == 'custom' else self._paths[0])

    def _confirm_full(self):
        if self._can_start() and self._full_dialog.value and self._mode.value == 'full':
            self._full_dialog.close()
            self._begin('full', None)

    def _begin(self, mode, target):
        if not self._can_start():
            return
        self._cancel_startup_probe()
        self._engine_status = None
        self._resume_scan = None
        self._deploy_dialog.close()
        self._task = task = _ScanTask(mode, target, verify_signatures=bool(self._signature_option.value))
        self._engine.set_text('正在验证 ClamAV 引擎和病毒库…')
        self._phase.set_text('正在准备')
        self._elapsed.set_text(_elapsed_text(0))
        self._bar.set_value(0)
        self._bar.props('indeterminate')
        self._progress_counts.set_text(_progress_counts_text(0, 0, 0))
        self._scope.set_text(f'当前模式：{_PROGRESS_MODES[mode]}')
        self._current.set_text('')
        self._quick_info.clear()
        self._suite_link.set_visibility(False)
        self._summary.set_text('扫描进行中…')
        self._details_dialog.close()
        self._details_button.disable()
        self._report_text = self._diagnostic_text = ''
        self._refresh_details()
        self._result_task_id = task.id
        self._result_rows = {}
        self._candidates = {}
        self._dispositions.clear()
        self._result_view.set_rows([])
        self._disposition_note.set_text('')
        self._render_targets()
        self._worker = asyncio.create_task(asyncio.to_thread(_run_scan, task))
        self._timer.activate()
        title = _MODES[mode] if mode == 'quick' else _MODES[mode] + '扫描'
        main_log(f'ClamAV：开始{title}。')

    def _cancel(self):
        if self._task and not self._worker.done():
            self._task.cancel.set()
            self._close_archive()
            self._phase.set_text('正在停止签名验证…' if self._task.verifying else '正在取消…')
            self._current.set_text('')
            self._controls()

    def _show_archive(self, task_id, request):
        def is_current():
            return (self._task and self._task.id == task_id and self._archive_dialog is dialog
                    and not self._closing and not self._task.cancel.is_set())

        def answer(allowed):
            if is_current():
                self._close_archive(allowed)
                self._phase.set_text('正在恢复扫描…')

        def cancel():
            if is_current():
                self._cancel()

        with self._root, ui.dialog().props('persistent') as dialog, ui.card().classes('vw-card'):
            ui.label('确认压缩包扫描').classes('text-lg font-medium')
            ui.label('发现压缩包。检查内容可能较慢；跳过压缩包仍会扫描其他文件。')
            with ui.row().classes('w-full justify-end'):
                ui.button('取消本次扫描', on_click=cancel).props('flat')
                ui.button('跳过压缩包', on_click=partial(answer, False)).props('outline')
                ui.button('扫描压缩包', on_click=partial(answer, True))
        self._archive_dialog = dialog
        self._archive_request = request
        self._phase.set_text('等待压缩包扫描确认')
        self._current.set_text('')
        dialog.open()

    def _close_archive(self, allowed=False):
        dialog, self._archive_dialog = self._archive_dialog, None
        if dialog is not None:
            request, self._archive_request = self._archive_request, None
            request.allowed = allowed and time.monotonic() < request.deadline
            request.answered.set()
            dialog.delete()

    def _drain(self):
        if self._closing:
            return
        if self._setup_task is not None:
            self._drain_setup()
            return
        task, worker = self._task, self._worker
        if task is None:
            return
        self._elapsed.set_text(_elapsed_text(time.monotonic() - task.started_at))
        info, progress, request, verifying = task.take_updates()
        if info:
            self._engine_status = info['status']
            if info['status'] == 'ready':
                self._engine.set_text(f"引擎：{info['engine_dir']} · 病毒库：{info['database_dir']}")
            else:
                self._engine.set_text(info.get('message') or '未能验证 ClamAV 安装。')
        if progress and not task.cancel.is_set() and self._archive_dialog is None:
            self._apply_progress(progress)
        if not worker.done() and not verifying and not task.cancel.is_set() and request is None and self._archive_dialog is None:
            with task.lock:
                model = task.prediction
                value = model.tick(time.monotonic()) if model is not None and model.total is not None else None
            if value is not None and abs(value - self._bar.value) > .0001:
                self._bar.set_value(value)
        if verifying and not task.cancel.is_set():
            self._phase.set_text('正在验证数字签名…')
            self._current.set_text('')
        if worker.done():
            self._timer.deactivate()
            self._task = self._worker = None
            self._close_archive()
            outcome = worker.result()
            missing = outcome.get('initialization')
            prompt = missing in ('missing', 'database_missing') and not task.cancel.is_set()
            if prompt or self._engine_status == 'ready':
                self._offer_setup = False
            self._finish(outcome, prediction=task.prediction, mode=task.mode)
            if not task.cancel.is_set():
                from core.notifier import scan_result
                scan_result('ClamAV', outcome.get('status'), outcome.get('verdict'))
            if prompt:
                self._engine_status = missing
                self._resume_scan = (task.mode, task.target)
                component = '病毒库' if missing == 'database_missing' else 'ClamAV 引擎'
                self._deploy_title.set_text(f'未找到{component}，是否安装并继续扫描？')
                self._deploy_dialog.open()
        elif request and not task.cancel.is_set() and time.monotonic() < request.deadline:
            self._show_archive(task.id, request)

    def _apply_progress(self, progress):
        stage, total = progress['stage'], progress.get('total')
        self._phase.set_text(_STAGES.get(stage, '正在扫描'))
        self._progress_counts.set_text(_progress_counts_text(
            progress['scanned'], progress['hits'], progress['skipped'], total, progress.get('cache_hits')))
        # Only slow_path is an in-flight file; current may already have finished.
        path = progress.get('slow_path') or progress.get('current')
        if stage in ('scan', 'scanning') and path:
            label = '正在扫描' if progress.get('slow_path') or progress.get('current_kind') == 'batch' else '最近扫描'
            self._current.set_text(f'{label}：{path}')
        else:
            self._current.set_text('')
        if total is None:
            self._bar.props('indeterminate')
        else:
            self._bar.props(remove='indeterminate')

    def _finish(self, outcome, *, prediction=None, mode='file'):
        status = outcome['status']
        self._phase.set_text(_STATUSES.get(status, '未完成扫描'))
        self._bar.props(remove='indeterminate')
        if status == 'completed':
            self._bar.set_value(1)
        self._current.set_text('')
        message = _summary_text(outcome)
        if outcome.get('verdict') == 'malicious':
            message += '\n检测到威胁，未处置文件。'
        elif status == 'completed' and outcome.get('verdict') == 'not_flagged':
            message += '\n在已扫描范围内未发现威胁。'
        elif status == 'unavailable':
            message += '\n请部署 ClamAV 或设置有效的引擎和病毒库位置后重试。'
        if status != 'completed':
            message += '\n未完成扫描的项目不能判定为安全。'
        signature_note = outcome.get('signature_note')
        if signature_note:
            message += f'\n{signature_note}'
        signatures = outcome.get('signatures', {})
        self._summary.set_text(message)
        if mode == 'quick':
            self._render_quick_info(outcome)
        self._report_text = _format_details(outcome)
        self._diagnostic_text = _format_diagnostics(outcome)
        self._refresh_details()
        self._details_button.enable()
        self._result_rows = {}
        self._candidates = {}
        self._dispositions.clear()
        for item in outcome.get('results', ()):
            if mode != 'file' and item.get('result_kind') == 'scan_summary':
                continue  # Already displayed in the task summary.
            item_id = f"{self._result_task_id}-{item['item_id']}"
            hit = item['verdict'] == 'malicious'
            identity, digest = item.get('disposition_identity'), item.get('sha256')
            # Discovery skips do not invalidate a completed ClamAV batch. Partial
            # engine rows, cancellations and protected files remain ineligible.
            completed_batch = status == 'completed' or (mode == 'quick' and status == 'partial')
            if (completed_batch and hit and item.get('status') == 'completed'
                    and isinstance(identity, tuple) and len(identity) == 5
                    and isinstance(digest, str) and len(digest) == 64):
                self._candidates[item_id] = (item['path'], digest, identity)
            self._result_rows[item_id] = dict(
                id=item_id, path=item['path'], detail=item.get('type') or item.get('error') or '',
                signature=signatures.get(item['item_id'], '—'), hit=hit,
                verdict=('发现威胁' if hit else '未完成，未判定' if item.get('status') != 'completed'
                         else '未发现威胁' if item['verdict'] == 'not_flagged' else '未判定'))
        self._render_results()
        self._render_targets()
        stats = (outcome.get('clamav') or {}).get('statistics') or {}
        if stats:
            total = stats.get('total_files')
            if status != 'completed' and prediction is not None:
                self._bar.set_value(prediction.finish(status, stats['confirmed_files'], total))
        self._progress_counts.set_text('')
        self._scope.set_text('')
        main_log(f"ClamAV：{_STATUSES.get(status, status)} · 命中 {stats.get('hit_files', 0):,} 项。")

    def _render_quick_info(self, outcome):
        sources = tuple(outcome.get('quick_sources', {}).items())
        products = outcome.get('suite_names', ())
        with self._quick_info:
            if products:
                ui.label('已安装软件（非病毒判定）：' + '、'.join(products)).classes('break-all')
                self._suite_link.set_visibility(True)
            notes = outcome.get('quick_notes') or ()
            if notes:
                ui.label('快速扫描 · 覆盖范围与待核查线索').classes('font-medium')
                ui.label('\n'.join(notes)).classes('vw-muted whitespace-pre-wrap break-all max-h-48 overflow-auto')
            if not sources:
                return
            with ui.expansion(f'目标来源 · {len(sources):,} 项（入选不代表已扫完）').classes('w-full'):
                text = ui.label().classes('text-sm whitespace-pre-wrap break-all max-h-72 overflow-auto')

                def show(page):
                    start = (page - 1) * 40
                    text.set_text('\n'.join(f'{source} · {path}' for path, source in sources[start:start + 40]))

                show(1)
                if len(sources) > 40:
                    ui.pagination(1, (len(sources) + 39) // 40, on_change=lambda e: show(int(e.value))).props('max-pages=7')

    def _render_results(self):
        self._result_view.set_rows([
            dict(row, hit=row['hit'] and item_id not in self._dispositions,
                 disposition=DISPOSITIONS.get(self._dispositions.get(item_id),
                                              '未隔离' if item_id in self._candidates else '—'))
            for item_id, row in self._result_rows.items()
        ])

    def _allow_isolation(self, item_id):
        return self._can_start() and item_id in self._candidates and item_id not in self._dispositions

    def _ask_isolation(self):
        if not self._can_start():
            return
        task_id, rows = self._result_task_id, self._result_rows
        selected = self._result_view.selected_ids()
        if not task_id or not 0 < len(selected) <= MAX_ISOLATION_BATCH:
            return
        candidates = {item_id: self._candidates.get(item_id) if self._allow_isolation(item_id) else None
                      for item_id in selected if item_id in rows and rows[item_id]['hit']}
        if not any(candidates.values()):
            return

        def close():
            if self._disposition_dialog is dialog:
                self._disposition_dialog = None
                dialog.close()
                dialog.delete()
                if not self._closing:
                    self._controls()

        def confirm():
            if self._disposition_dialog is not dialog or not dialog.value:
                return
            close()
            if not self._can_start() or self._result_task_id != task_id or self._result_rows is not rows:
                return
            batch = {item_id: candidate if self._allow_isolation(item_id)
                     and self._candidates.get(item_id) == candidate else None
                     for item_id, candidate in candidates.items()}
            self._disposition_worker = asyncio.create_task(self._isolate_batch(rows, batch))
            self._disposition_note.set_text('正在逐项复核文件并隔离…')
            self._controls()

        with self._root:
            dialog = isolation_dialog([(rows[item_id]['path'], candidate is not None)
                                       for item_id, candidate in candidates.items()],
                                      '将逐项复核扫描时的文件身份和 SHA-256。', confirm, close)
        self._disposition_dialog = dialog
        dialog.on_value_change(lambda e: close() if not e.value else None)
        dialog.open()
        self._controls()

    async def _isolate_batch(self, rows, batch):
        try:
            dispositions = await asyncio.to_thread(run_manual_isolation, batch, self._stop_isolation, quarantine)
            if not self._closing and self._result_rows is rows:
                for item_id, status in dispositions.items():
                    # Do not replace a recorded outcome with a later ineligible selection.
                    self._dispositions.setdefault(item_id, status)
                self._disposition_note.set_text(isolation_summary(dispositions))
                self._render_results()
                if self._on_quarantine_changed and {'isolated', 'copied_not_removed'}.intersection(dispositions.values()):
                    await self._on_quarantine_changed()
        finally:
            self._disposition_worker = None
            if not self._closing:
                self._controls()

    async def shutdown(self):
        """Stop accepting scans, signal cooperative cancellation, and join the worker."""
        self._closing = True
        self._cancel_startup_probe()
        self._timer.deactivate()
        self._stop_isolation.set()
        if self._disposition_dialog is not None:
            self._disposition_dialog.close()
        if self._disposition_worker is not None:
            await asyncio.shield(self._disposition_worker)
        task, worker = self._task, self._worker
        setup_worker, setup_task = self._setup_worker, self._setup_task
        if setup_task is not None:
            setup_task.cancel.set()
        if task is not None:
            task.cancel.set()
        self._close_archive()
        if worker is not None:
            # Cancelling a to_thread awaitable does not stop the actual scanner.
            await asyncio.shield(worker)
            self._task = self._worker = None
        if setup_worker is not None:
            await asyncio.shield(setup_worker)
            self._setup_task = self._setup_worker = None
