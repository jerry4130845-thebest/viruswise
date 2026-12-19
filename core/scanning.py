# 文件作用：scanning：属于核心功能模块，提供本文件相关的功能。
"""Shared, explicitly authorized scanners (stdlib-only at import time).

No configuration or environment API key is read here. Authorization precedes
path access, hashing, config inspection and optional dependency imports.
Timeouts are cooperative: file/directory I/O, DNS and requests cannot be forcibly
interrupted. Requests have bounded connect/read inactivity timeouts, not a hard
wall-clock limit. Cancelling a client does not cancel remote VT analysis.
No quarantine or remediation is performed by this module.
"""

import hashlib
import math
import os
import threading
import time
from uuid import uuid4

BASE_URL = "https://www.virustotal.com/api/v3"
MAX_UPLOAD_SIZE = 30 * 1024 * 1024
CLAMAV_MULTICORE_KEY = "nicegui_clamav_multicore"
CLAMAV_BOOST_KEY = "nicegui_clamav_boost"


# Shared by desktop workers, including reconnects. Never wait behind a destructive job.
maintenance_gate = threading.Lock()


def quick_clamav(*, progress, clamav_boost=False, **options):
    """Build an offline selection once, then use the existing batched inventory."""
    from core import quick_scan, quick_trust, suite_2345

    stop = options['cancel_event']
    if not maintenance_gate.acquire(blocking=False):
        return dict(status='failed', message='清理或快速扫描正在运行，请稍后重试。')
    try:
        targets, products, notes, incomplete = None, (), [], False

        def prepare_targets():
            nonlocal targets, products, incomplete
            targets = quick_scan.collect(stop, progress)
            if stop.is_set():
                return targets
            incomplete = targets.incomplete
            notes.extend(targets.notes)
            try:
                products = suite_2345.installed_names()
            except Exception:
                products = ()
                notes.append('无法核对 2345 软件登记，请在小工具中重试。')
            if not targets.paths:
                return targets
            try:
                notes.extend(quick_trust.inspect_targets(targets.paths, targets.sources, stop, progress))
            except Exception:
                incomplete = True
                notes.append('签名核查未完成，继续进行本地病毒扫描。')
            return targets

        outcome = scan_path(None, 'clamav', clamav_scope='custom',
                            _quick_prepare=prepare_targets, clamav_boost=clamav_boost, **options)
        if targets is None:
            return outcome
        outcome['path'] = targets.paths
        outcome.update(quick_notes=notes, quick_sources=targets.sources, suite_names=products)
        if incomplete and outcome['status'] == 'completed':
            outcome.update(status='partial', message='快速扫描选取范围不完整，请查看详情。')
            if outcome['verdict'] != 'malicious':
                outcome['verdict'] = 'unknown'
        for row in outcome.get('results', ()):
            if row['verdict'] == 'malicious' and quick_trust.protected_path(row['path']):
                row.pop('disposition_identity', None)
                row['type'] = row.get('type', '') + ' · 受保护路径，仅报告'
        return outcome
    finally:
        maintenance_gate.release()


def clamav_multicore_enabled(config):
    """Read explicit opt-in without treating other non-empty values as true."""
    value = config.get(CLAMAV_MULTICORE_KEY)
    return value is True or (type(value) is str and value == "1")


def clamav_boost_enabled(config):
    """Read the saved preference independently of the current multicore switch."""
    value = config.get(CLAMAV_BOOST_KEY)
    return value is True or (type(value) is str and value == "1")


# 说明：下面名为 ScanError 的类负责实现本模块中的一项具体功能。
class ScanError(ValueError):
    """Preflight error: code plus CLI exit_code (2 args, 4 auth, 3 capability)."""

    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, message, code="invalid_argument", exit_code=2):
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


# 说明：下面名为 Stopped 的类负责实现本模块中的一项具体功能。
class _Stopped(Exception):
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, status):
        self.status = status


# 说明：下面名为 authorize 的函数负责实现本模块中的一项具体功能。
def _authorize(engine, allow_network, allow_upload, allow_system_effects):
    if engine == 'vt' and allow_network is not True:
        raise ScanError("VirusTotal requires explicit network authorization",
                        'authorization_required', 4)
    if any(type(value) is not bool for value in
           (allow_network, allow_upload, allow_system_effects)):
        raise ScanError("Authorization flags must be booleans")
    if allow_system_effects:
        raise ScanError("Scan engines do not accept system-effects authorization")
    if engine == 'clamav' and (allow_network or allow_upload):
        raise ScanError("ClamAV scans offline without upload")


# 说明：下面名为 duration 的函数负责实现本模块中的一项具体功能。
def _duration(value):
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value) or value <= 0):
        raise ScanError("timeout must be a positive finite number")
    return float(value)


# 说明：下面名为 checkpoint 的函数负责实现本模块中的一项具体功能。
def _checkpoint(cancel, deadline):
    if cancel is not None and cancel.is_set():
        raise _Stopped('cancelled')
    if deadline is not None and time.monotonic() >= deadline:
        raise _Stopped('timeout')


# 说明：下面名为 remaining 的函数负责实现本模块中的一项具体功能。
def _remaining(deadline, maximum):
    if deadline is None:
        return maximum
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _Stopped('timeout')
    return min(maximum, remaining)


# 说明：下面名为 result 的函数负责实现本模块中的一项具体功能。
def _result(task, path, status='unknown', verdict='unknown', engine='VirusTotal'):
    return dict(scan_id=task['scan_id'], item_id=uuid4().hex, path=path,
                status=status, verdict=verdict, engine=engine, error='',
                remediation_state='not_attempted', can_quarantine=False)


# 说明：下面名为 hash file 的函数负责实现本模块中的一项具体功能。
def _hash_file(path, cancel, deadline):

    digest = hashlib.sha256()
    with open(path, 'rb') as file:
        while True:
            _checkpoint(cancel, deadline)
            chunk = file.read(1024 * 1024)
            _checkpoint(cancel, deadline)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


# 说明：下面名为 load requests 的函数负责实现本模块中的一项具体功能。
def _load_requests():
    try:
        import requests
    except ImportError as exc:
        raise ScanError("VirusTotal requires the optional requests dependency",
                        'capability_unavailable', 3) from exc
    return requests


# 说明：下面名为 request 的函数负责实现本模块中的一项具体功能。
def _request(requests, method, url, cancel, deadline, maximum=30, **kwargs):
    _checkpoint(cancel, deadline)
    response = None
    try:
        response = getattr(requests, method)(
            url, timeout=_remaining(deadline, maximum), allow_redirects=False, **kwargs)
        _checkpoint(cancel, deadline)
        status = response.status_code
        payload = response.json() if status == 200 else {}
        _checkpoint(cancel, deadline)
        return status, payload
    except requests.exceptions.Timeout as exc:
        _checkpoint(cancel, deadline)
        raise _Stopped('timeout') from exc
    finally:
        if response is not None:
            response.close()


# 说明：下面名为 scan vt file 的函数负责实现本模块中的一项具体功能。
def scan_vt_file(path, task, whitelist_hashes, poll_attempts, logger=None):
    """Use the existing GUI VT result/threshold/upload contract.

    task: scan_id, cancel (Event), config (already loaded mapping with apikey and
    sensitive), allow_network=True, allow_upload (bool). Optional timeout seconds
    and/or absolute monotonic deadline constrain this call. No task/config reads
    beyond consent occur before authorization. GUI retains its own whitelist and
    calls with 20 polls for one file or 6 for each directory file.

    Raises ScanError for authorization/arguments/missing optional dependencies.
    Operational errors are returned as status failed/timeout/cancelled; absent VT
    data stays unknown and exhausted analysis polls stay pending, never clean.
    """
    _authorize('vt', task.get('allow_network', False),
               task.get('allow_upload', False), False)
    if type(poll_attempts) is not int or poll_attempts < 0:
        raise ScanError("poll_attempts must be a nonnegative integer")
    cancel = task.get('cancel')
    deadline = task.get('deadline')
    if deadline is not None and (isinstance(deadline, bool)
                                or not isinstance(deadline, (int, float))
                                or not math.isfinite(deadline)):
        raise ScanError("deadline must be a finite monotonic timestamp")
    if task.get('timeout') is not None:
        local_deadline = time.monotonic() + _duration(task['timeout'])
        deadline = local_deadline if deadline is None else min(deadline, local_deadline)
    result = _result(task, path)
    try:
        _checkpoint(cancel, deadline)
        api_key = task['config'].get('apikey', '').strip()
        if not api_key:
            raise ValueError("API Key为空")
        if not os.path.isfile(path):
            raise ValueError("文件不存在或不是普通文件")
        _checkpoint(cancel, deadline)
        h = _hash_file(path, cancel, deadline)
        result['sha256'] = h
        _checkpoint(cancel, deadline)
        if h in whitelist_hashes:
            result.update(status='completed', verdict='whitelisted', type='白名单跳过（未经扫描）')
            return result
        _checkpoint(cancel, deadline)
        requests = _load_requests()
        headers = {'x-apikey': api_key}
        status, payload = _request(requests, 'get', f"{BASE_URL}/files/{h}",
                                   cancel, deadline, headers=headers)
        uploaded = False
        if status == 404:
            if not task.get('allow_upload', False):
                result['error'] = "VT未收录；未授权上传，仅查询哈希，未判定"
                return result
            if os.path.getsize(path) > MAX_UPLOAD_SIZE:
                result['error'] = "VT未收录且文件超过30MB；不上传，未判定"
                return result
            with open(path, 'rb') as file:
                if os.fstat(file.fileno()).st_size > MAX_UPLOAD_SIZE:
                    result['error'] = "文件已增大至超过30MB；不上传，未判定"
                    return result
                _checkpoint(cancel, deadline)
                status, payload = _request(
                    requests, 'post', f"{BASE_URL}/files", cancel, deadline,
                    maximum=60, headers=headers,
                    files={'file': (os.path.basename(path), file)})
            if status != 200:
                raise ValueError(f"VT上传失败 HTTP {status}")
            analysis_id = payload.get('data', {}).get('id')
            if not isinstance(analysis_id, str) or not analysis_id:
                raise ValueError("VT未返回有效分析ID")
            uploaded = True
            for _ in range(poll_attempts):
                _checkpoint(cancel, deadline)
                wait = _remaining(deadline, 5)
                if cancel is None:
                    time.sleep(wait)
                else:
                    cancel.wait(wait)
                _checkpoint(cancel, deadline)
                status, payload = _request(
                    requests, 'get', f"{BASE_URL}/analyses/{analysis_id}",
                    cancel, deadline, headers=headers)
                if status != 200:
                    raise ValueError(f"VT分析查询失败 HTTP {status}")
                attributes = payload.get('data', {}).get('attributes', {})
                if attributes.get('status') == 'completed':
                    stats = attributes.get('stats')
                    break
            else:
                result.update(status='pending', error='VT分析尚未完成，等待超时；未判定')
                return result
        elif status == 200:
            stats = payload.get('data', {}).get('attributes', {}).get('last_analysis_stats')
        else:
            raise ValueError(f"VT查询失败 HTTP {status}")
        _checkpoint(cancel, deadline)
        if (not isinstance(stats, dict) or 'malicious' not in stats or 'suspicious' not in stats
                or any(type(v) is not int or v < 0 for v in stats.values())):
            raise ValueError("VT统计数据缺失或格式无效，未判定")
        if sum(stats.get(k, 0) for k in ('malicious', 'suspicious', 'harmless', 'undetected')) == 0:
            result['error'] = "VirusTotal 未返回有效引擎结果；未判定。"
            return result
        malicious, suspicious = stats['malicious'], stats['suspicious']
        threshold = 1 if task['config'].get('sensitive') else 6
        flagged = malicious >= threshold
        result.update(status='completed', verdict='malicious' if flagged else 'not_flagged',
                      malicious=malicious, suspicious=suspicious, can_quarantine=flagged,
                      type=('恶意' if flagged else '未达到报警阈值') + ('(上传分析)' if uploaded else ''))
    except _Stopped as exc:
        result.update(status=exc.status, error=(
            '本机已停止等待；云端分析可能仍在进行。' if exc.status == 'cancelled'
            else '等待超时，未取得判定；云端分析可能仍在进行。'))
    except ScanError:
        raise
    except Exception:

        result.update(status='failed', error='VT操作失败：文件、请求或响应异常；未判定',
                      error_code='vt_operation_failed')
    if logger is not None:
        logger(f"VT: {path}: {result['status']} / {result['verdict']}")
    return result


# 说明：下面名为 files 的函数负责实现本模块中的一项具体功能。
def _files(path, cancel, deadline, errors):
    # 说明：下面名为 onerror 的函数负责实现本模块中的一项具体功能。
    def onerror(exc):
        errors.append(str(exc))


    for root, dirs, names in os.walk(path, onerror=onerror, followlinks=False):
        _checkpoint(cancel, deadline)
        for name in names:
            _checkpoint(cancel, deadline)
            yield os.path.join(root, name)
        _checkpoint(cancel, deadline)


# 说明：下面名为 scan path 的函数负责实现本模块中的一项具体功能。
def scan_path(path, engine, allow_network=False, allow_upload=False,
              allow_system_effects=False, api_key='', timeout=120,
              cancel_event=None, on_event=None, *, whitelist_hashes=(),
              sensitive=False, poll_attempts=None, logger=None,
              clamav_engine_dir=None, clamav_database_dir=None, clamav_scope=None,
              authorize_archives=None, collect_disposition=False, clamav_parallel=False,
              quick_priorities=None, clamav_threads=0, _quick_prepare=None, clamav_boost=False):
    """Scan a file/directory with the explicit engine; never fall back.

    ClamAV requires explicit engine and database directories and no network,
    upload, or system-effects authorization. It does not use the VT whitelist.
    With clamav_scope=None, path is one target; "full" requires path=None and
    "custom" requires a nonempty tuple of absolute Windows drive paths.
    The optional ClamAV authorize_archives callback is the only interactive
    preflight hook; it must return True to permit archive extraction.
    clamav_parallel opts in to bounded CPU parallelism for ClamAV only.
    clamav_boost requests extra headroom only for parallel non-file scans.
    collect_disposition opts in to evidence on eligible physical ClamAV hits;
    it does not authorize any action on those files.

    Returns {scan_id, engine, path, status, verdict, results, counts, message}.
    status describes execution, NOT cleanliness; verdict is malicious, not_flagged
    or unknown. Unscanned and empty results remain unknown.
    Per-item dictionaries preserve the GUI schema. ScanError is preflight only;
    other operational outcomes use completed/partial/failed/unknown/pending/
    timeout/cancelled/unavailable. No exit-code equivalence to clean is implied.

    on_event receives dictionaries with type=start/result/complete and scan_id;
    result events include result, complete events include status. ClamAV also
    emits progress with stage (preflight/inventory/loading/scan), scanned,
    optional native_active, cache_waiters, prepare_ms and load_wait_ms (absent when unknown),
    total (None until the inventory is sealed), skipped, hits, current and
    current_kind (file/batch/None). current is a confirmed file or batch directory,
    never inferred from volume statistics. The report exposes localized reasons.
    Callbacks run synchronously and should not block or raise. Deadline is shared by traversal,
    hashing, lookup, upload and polls; in-flight blocking I/O is cooperative only.
    """
    if not isinstance(engine, str) or engine.lower() not in ('vt', 'virustotal', 'clamav'):
        raise ScanError("engine must be vt (virustotal) or clamav")
    engine = 'vt' if engine.lower() in ('vt', 'virustotal') else engine.lower()
    _authorize(engine, allow_network, allow_upload, allow_system_effects)
    if _quick_prepare is not None and (engine != 'clamav' or clamav_scope != 'custom'
                                       or path is not None or not callable(_quick_prepare)):
        raise ScanError('Deferred targets require a local ClamAV selection')
    if quick_priorities is not None and (engine != 'clamav' or clamav_scope != 'custom'
                                         or not isinstance(quick_priorities, dict)):
        raise ScanError('Quick priorities require a ClamAV custom selection')
    if type(clamav_threads) is not int or not 0 <= clamav_threads <= 64:
        raise ScanError('clamav_threads must be an integer from 0 to 64')
    if type(clamav_parallel) is not bool:
        raise ScanError("clamav_parallel must be a boolean")
    if type(clamav_boost) is not bool:
        raise ScanError("clamav_boost must be a boolean")
    if (clamav_parallel or clamav_boost) and engine != 'clamav':
        raise ScanError("ClamAV parallelism requires the ClamAV engine")
    if engine == 'clamav':
        if not clamav_engine_dir or not clamav_database_dir:
            raise ScanError("ClamAV requires both engine and database directories")
        if clamav_scope not in (None, 'full', 'custom'):
            raise ScanError("clamav_scope must be None, full, or custom")
        if authorize_archives is not None and not callable(authorize_archives):
            raise ScanError("authorize_archives must be callable")
    elif any(value is not None for value in (clamav_engine_dir, clamav_database_dir,
                                             clamav_scope, authorize_archives)):
        raise ScanError("ClamAV options require the ClamAV engine")
    timeout = _duration(timeout)
    if engine == 'vt' and (not isinstance(api_key, str) or not api_key.strip()):
        raise ScanError("VirusTotal requires an explicitly supplied API key")
    if poll_attempts is not None and (type(poll_attempts) is not int or poll_attempts < 0):
        raise ScanError("poll_attempts must be a nonnegative integer")
    cancel = cancel_event if cancel_event is not None else threading.Event()
    deadline = time.monotonic() + timeout
    if clamav_scope == 'full':
        if path is not None:
            raise ScanError("ClamAV full scope requires path=None")
    elif clamav_scope == 'custom':
        if _quick_prepare is None and (not isinstance(path, tuple) or not path):
            raise ScanError("ClamAV custom scope requires a nonempty tuple of absolute paths")
        # Validate each entry in the backend under the shared deadline.
    else:
        try:
            path = os.fspath(path)
        except TypeError as exc:
            raise ScanError("path must be a file or directory path") from exc
        if not isinstance(path, str) or not path.strip() or '\x00' in path:
            raise ScanError("path must be a nonempty text path")
    task = dict(scan_id=uuid4().hex, cancel=cancel, deadline=deadline,
                allow_network=allow_network, allow_upload=allow_upload,
                config={'apikey': api_key, 'sensitive': sensitive})
    results, errors = [], []
    status, message = 'completed', ''
    clamav_details = None

    # 说明：下面名为 emit 的函数负责实现本模块中的一项具体功能。
    def emit(kind, **data):
        if on_event is not None:
            on_event(dict(type=kind, scan_id=task['scan_id'], **data))

    try:
        _checkpoint(cancel, deadline)
        is_file = False
        if clamav_scope == 'custom' and _quick_prepare is None:
            for target in path:
                _checkpoint(cancel, deadline)
                try:
                    name = os.fspath(target)
                except TypeError as exc:
                    raise ScanError("ClamAV custom targets must be absolute Windows drive paths") from exc
                if (not isinstance(name, str) or len(name) < 3 or name[0] not in
                        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz' or name[1] != ':'
                        or name[2] not in '/\\' or '\x00' in name):
                    raise ScanError("ClamAV custom targets must be absolute Windows drive paths")
        if engine != 'clamav':
            is_file = os.path.isfile(path)
            is_directory = False if is_file else os.path.isdir(path)
            _checkpoint(cancel, deadline)
            if not is_file and not is_directory:
                raise ScanError("path does not exist or is not a regular file/directory")
        emit('start', path=path, engine=engine)
        _checkpoint(cancel, deadline)
        if engine == 'clamav':
            from core.clamav import scan_clamav
            report = scan_clamav(path, engine_dir=clamav_engine_dir,
                                 database_dir=clamav_database_dir, deadline=deadline,
                                 cancel_event=cancel, logger=logger, scope=clamav_scope,
                                 on_progress=(lambda **data: emit('progress', **data)) if on_event else None,
                                 authorize_archives=authorize_archives,
                                 **({"collect_disposition": True} if collect_disposition is True else {}),
                                 **({"quick_prepare": _quick_prepare} if _quick_prepare is not None else {}),
                                 **({"quick_priorities": quick_priorities} if quick_priorities is not None else {}),
                                 **({"boost": True} if clamav_parallel and clamav_boost else {}),
                                 **({"parallel": True, "thread_limit": clamav_threads} if clamav_parallel else {}))
            status = report['status']
            message = report.get('message') or 'ClamAV 未返回可用说明'
            clamav_details = {key: report[key] for key in (
                'engine_version', 'database', 'statistics', 'issues', 'exit_code',
                'volumes', 'skip_counts', 'skip_examples', 'reasons', 'scan_mode',
                'parallel_fallback_reason') if key in report}
            daily = clamav_details.get('database', {}).get('daily.cvd')
            if daily:
                message += f" 日库版本：{daily['version']}（{daily['build_time'][:10]} UTC）。"
            for threat in report.get('threats', ()):
                if not threat.get('path') or not threat.get('name'):
                    continue
                item = _result(task, threat['path'], status, 'malicious', 'ClamAV')
                item['type'] = threat['name']
                if collect_disposition is True and 'disposition_identity' in threat and 'sha256' in threat:
                    item.update(disposition_identity=threat['disposition_identity'], sha256=threat['sha256'])
                results.append(item)
                emit('result', result=item)
            if not results or status != 'completed':
                # A match is still valid if other portions could not be scanned.
                verdict = 'not_flagged' if status == 'completed' and report['verdict'] == 'not_flagged' else 'unknown'
                display_path = ('全盘' if clamav_scope == 'full' else
                                '自定义范围' if clamav_scope == 'custom' else path)
                item = _result(task, display_path, status, verdict, 'ClamAV')
                item['result_kind'] = 'scan_summary'
                item['type'] = message
                results.append(item)
                emit('result', result=item)
        else:
            attempts = poll_attempts if poll_attempts is not None else (20 if is_file else 6)
            paths = (path,) if is_file else _files(path, cancel, deadline, errors)
            for file_path in paths:
                _checkpoint(cancel, deadline)
                item = scan_vt_file(file_path, task, whitelist_hashes, attempts, logger)
                results.append(item)
                emit('result', result=item)
                if item['status'] in ('cancelled', 'timeout'):
                    status = item['status']
                    break
            else:
                _checkpoint(cancel, deadline)
                if is_file:
                    status = results[0]['status']
                elif errors or any(item['status'] != 'completed' for item in results):
                    status = 'partial'
            if errors:
                message = '扫描不完整，部分目录无法读取：' + '; '.join(errors)
    except _Stopped as exc:
        status = exc.status
        message = '本机已停止等待；远端分析或系统扫描可能仍在进行。'
    except OSError as exc:
        status, message = 'failed', str(exc)
    counts = {key: sum(item['verdict'] == key for item in results)
              for key in ('malicious', 'not_flagged', 'whitelisted', 'unknown')}
    verdict = ('malicious' if counts['malicious'] else
               'not_flagged' if results and status == 'completed'
               and counts['not_flagged'] == len(results) else 'unknown')
    outcome = dict(scan_id=task['scan_id'], engine=engine, path=path, status=status,
                   verdict=verdict, results=results, counts=counts, message=message)
    if clamav_details is not None:
        outcome['clamav'] = clamav_details
    emit('complete', status=status)
    return outcome
