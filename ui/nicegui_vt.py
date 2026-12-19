"""NiceGUI desktop page for the existing VirusTotal scanner."""

import asyncio
import os
import re
import stat
import threading
from collections import Counter
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from uuid import uuid4

from nicegui import app, ui
from webview import FileDialog

from core.scanning import MAX_UPLOAD_SIZE, ScanError, scan_path
from utils.config import load_config
from ui.nicegui_settings import auto_quarantine_enabled
from ui.nicegui_signatures import check_signatures
from ui.nicegui_scan_results import (DISPOSITIONS, MAX_ISOLATION_BATCH, ScanResults,
                                     isolation_dialog, isolation_summary, run_manual_isolation)
from utils.quarantine import _identity, quarantine
from utils.whitelist import load_whitelist


_STATUSES = {
    'completed': '扫描结束', 'partial': '扫描不完整', 'failed': '扫描失败',
    'cancelled': '已取消', 'timeout': '扫描超时', 'unavailable': 'VirusTotal 扫描组件不可用',
    'unknown': '未取得判定', 'pending': '远端分析尚未完成',
    'rate_limited': 'VirusTotal 已限流，请稍后重试',
    'whitelist_error': '无法读取白名单，未启动扫描', 'target_changed': '路径不可用或类型已发生变化',
}
_VERDICTS = {'malicious': '达到报警阈值', 'not_flagged': '未达到报警阈值',
             'whitelisted': '白名单跳过（未经扫描）', 'unknown': '未判定'}
_FAILURE = '查询失败；请检查文件访问、网络、API 密钥或服务配额。'
_REMOTE_NOTICE = '云端分析可能仍在进行，已上传的文件无法撤回。'
_UNKNOWN_DETAILS = {
    'VT未收录；未授权上传，仅查询哈希，未判定': 'VirusTotal 未收录；本次未授权上传。',
    'VT未收录且文件超过30MB；不上传，未判定': 'VirusTotal 未收录；文件超过上传上限。',
    '文件已增大至超过30MB；不上传，未判定': '文件已增大至超过上传上限。',
    'VirusTotal 未返回有效引擎结果；未判定。': 'VirusTotal 未返回有效引擎结果。',
}
_DISPOSITIONS = {
    'isolated': '已隔离（原文件已移除）', 'copied_not_removed': '仅保存隔离副本（原文件未移除）',
    'changed': '隔离失败（文件与扫描时的 SHA-256 不符；未移除原文件）',
    'failed': '隔离失败（未报告原文件已移除）',
}
_SHA256 = re.compile(r'[0-9a-fA-F]{64}')


@dataclass
class _ScanTask:
    target: str
    folder: bool
    allow_upload: bool
    auto_identity: tuple | None = None
    id: str = field(default_factory=lambda: uuid4().hex)
    cancel: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    progress: tuple[int, int, int, str] | None = None
    verify_signatures: bool = False
    verifying: bool = False
    signature_cancel: threading.Event = field(default_factory=threading.Event)
    signature_note: str = ''


@dataclass(frozen=True)
class _Result:
    display_path: str
    verdict: str
    detail: str
    candidate: tuple[str, str] | None = field(default=None, repr=False)
    signature: str = '—'


def _key(config):
    value = config.get('apikey')
    return value.strip() if isinstance(value, str) else ''


def _project(item, key):
    # Never forward raw errors, service messages, or backend IDs to the UI.
    path = item['path']
    verdict = item.get('verdict')
    verdict = verdict if verdict in _VERDICTS else 'unknown'
    status = item.get('status')
    if status != 'completed':
        verdict = 'unknown'
    detail = ''
    candidate = None
    if verdict in ('malicious', 'not_flagged'):
        malicious, suspicious = item.get('malicious'), item.get('suspicious')
        if type(malicious) is int and type(suspicious) is int:
            detail = f'恶意 {malicious} · 可疑 {suspicious}'
        if item.get('type') in ('恶意(上传分析)', '未达到报警阈值(上传分析)'):
            detail = (detail + ' · ' if detail else '') + '上传分析'
        digest = item.get('sha256')
        if (verdict == 'malicious' and item.get('can_quarantine') is True
                and isinstance(digest, str) and _SHA256.fullmatch(digest)):
            candidate = (path, digest)
    elif verdict == 'unknown':
        detail = (_FAILURE if status == 'failed' else
                  _UNKNOWN_DETAILS.get(item.get('error'), 'VirusTotal 未返回可用判定。')
                  if status == 'unknown' else _STATUSES.get(status, '未取得判定'))
    return _Result(path.replace(key, '[已隐藏]'), verdict, detail, candidate)


def _signature_candidates(task, outcome, backend_id):
    if not backend_id or outcome.get('scan_id') != backend_id or outcome.get('engine') != 'vt':
        return
    target = task.target.replace('/', '\\').rstrip('\\')
    for index, item in enumerate(outcome.get('results', ())):
        if task.signature_cancel.is_set():
            break
        # Upload analysis may describe a different file: core reopens the path
        # and the completed analysis does not carry an attested upload digest.
        if (item.get('scan_id') != backend_id or item.get('engine') != 'VirusTotal'
                or item.get('status') != 'completed' or item.get('verdict') != 'malicious'
                or item.get('type') != '恶意'):
            continue
        path, digest = item.get('path'), item.get('sha256')
        if not isinstance(path, str) or not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            continue
        local = path.replace('/', '\\')
        # Exact component match, including case. The helper rejects traversal,
        # links, ambiguous names, non-local volumes and changed contents.
        if (task.folder and local.startswith(target + '\\')) or (not task.folder and local == target):
            yield index, path, digest


def _run_scan(task, key, sensitive):
    """Run in a worker. Only safe progress and result fields leave this adapter."""
    rows = []
    try:
        if task.cancel.is_set():
            return 'cancelled', rows
        if not (os.path.isdir if task.folder else os.path.isfile)(task.target):
            return 'target_changed', rows
        try:
            whitelist = load_whitelist(strict=True)
        except FileNotFoundError:
            whitelist = ()
        except Exception:
            return 'whitelist_error', rows
        hashes = {entry['hash'] for entry in whitelist if entry.get('hash')}
        counts = Counter()
        backend_id = None

        def receive(event):
            nonlocal backend_id
            if event.get('type') == 'start':
                backend_id = event.get('scan_id')
            elif event.get('type') == 'result' and event.get('scan_id') == backend_id:
                item = _project(event['result'], key)
                rows.append(item)
                verdict = item.verdict
                counts[verdict] += 1
                with task.lock:
                    task.progress = len(rows), counts['malicious'], counts['whitelisted'], item.display_path

        outcome = scan_path(task.target, 'vt', allow_network=True, allow_upload=task.allow_upload,
                            api_key=key, sensitive=sensitive, whitelist_hashes=hashes,
                            cancel_event=task.cancel, timeout=7200, on_event=receive)
        status = outcome.get('status')
        final_rows = [_project(item, key) for item in outcome.get('results', ())]
        if task.verify_signatures and status in ('completed', 'partial'):
            with task.lock:
                if not task.cancel.is_set():
                    task.verifying = True
            if task.verifying:
                labels, task.signature_note = check_signatures(
                    _signature_candidates(task, outcome, backend_id), task.signature_cancel)
                for index, label in labels.items():
                    final_rows[index] = replace(final_rows[index], signature=label)
        return ('cancelled' if task.cancel.is_set() else
                status if status in _STATUSES else 'failed'), final_rows
    except ScanError as exc:
        status = 'unavailable' if exc.code == 'capability_unavailable' else 'failed'
    except Exception:
        status = 'failed'
    return ('cancelled' if task.cancel.is_set() else status), rows


def _automatic_identity(target):
    """Only direct files in ordinary local user-document locations qualify."""
    try:
        path = Path(target)
        home = Path.home().resolve(strict=True)
        allowed = (home / 'Desktop', home / 'Downloads', home / 'Documents')
        if not path.is_absolute() or not any(base in path.parents for base in allowed):
            return None
        if path.resolve(strict=True) != path or path.suffix.lower() in ('.zip', '.7z', '.rar', '.tar', '.gz'):
            return None
        entry = path.lstat()
        if (not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1
                or any(getattr(node.lstat(), 'st_file_attributes', 0) & 0x400
                       for node in (path, *path.parents))):
            return None
        return _identity(entry)
    except (OSError, ValueError):
        return None


def _run_isolation(candidates, stop, *, identities=None):
    dispositions = {}
    for item_id, (path, digest) in candidates.items():
        if stop.is_set():
            break
        try:
            if identities is None:
                result = quarantine(path, expected_sha256=digest)
            elif _automatic_identity(path) == identities[item_id]:
                result = quarantine(path, expected_sha256=digest, expected_identity=identities[item_id])
            else:
                dispositions[item_id] = 'changed'
                continue
            status = result.get('status')
            if status == 'failed' and result.get('error', '').startswith('Source SHA-256 no longer matches'):
                status = 'changed'
            dispositions[item_id] = status if status in _DISPOSITIONS else 'failed'
        except Exception:
            dispositions[item_id] = 'failed'
    return dispositions


class VirusTotalPage:
    """Render into the caller's slot and retain this instance across navigation."""

    def __init__(self, *, restricted_reason=None, open_settings, workspace_available=lambda: True,
                 on_quarantine_changed=None):
        self._restricted_reason = restricted_reason
        self._workspace_available = workspace_available
        self._key_ready = self._picking = self._closing = False
        self._target = None
        self._dialog = self._task = self._worker = None
        self._stop_isolation = threading.Event()
        self._disposition_worker = None
        self._on_quarantine_changed = on_quarantine_changed
        self._results = {}
        self._result_task_id = None
        self._dispositions = {}

        with ui.column().classes('w-full gap-4 min-w-0') as self._root:
            with ui.card().classes('vw-card w-full'):
                ui.label('VirusTotal 扫描').classes('vw-title')
                ui.label('默认仅向 VirusTotal 发送文件 SHA-256 查询，不上传文件内容。').classes('vw-muted')
                if restricted_reason is not None:
                    ui.label(f'VirusTotal 扫描和隔离已禁用：{restricted_reason} 请重启并授予管理员权限。'
                             ).classes('vw-muted break-all')
                with ui.row().classes('items-center'):
                    self._key_status = ui.label('').classes('vw-muted')
                    self._settings = ui.button('前往设置', on_click=open_settings, icon='settings').props('flat')
                with ui.row().classes('items-center'):
                    self._pick_file = ui.button('选择文件', on_click=partial(self._pick, folder=False),
                                                icon='description').props('outline')
                    self._pick_folder = ui.button('选择文件夹', on_click=partial(self._pick, folder=True),
                                                  icon='folder_open').props('outline')
                self._target_label = ui.label('尚未选择路径。').classes('w-full break-all vw-muted')
                self._signature_option = ui.checkbox('验证本机文件数字签名（仅哈希查询命中）', value=False)
                self._signature_option.set_visibility(restricted_reason is None)
                self._signature_option.tooltip('仅在本机文件与查询哈希相符时显示 Windows 签名；不验证上传分析结果，不改变扫描判定或隔离。')
                with ui.row().classes('items-center'):
                    self._start = ui.button('开始扫描（仅哈希）', icon='play_arrow', on_click=self._hash_only)
                    self._upload = ui.button('扫描并询问上传授权…', on_click=self._ask_upload).props('outline')

            with ui.card().classes('vw-card w-full'):
                with ui.row().classes('w-full items-center justify-between'):
                    ui.label('扫描进度').classes('text-lg font-medium')
                    self._cancel_button = ui.button('取消扫描', on_click=self._cancel).props('flat')
                self._phase = ui.label('等待扫描')
                self._bar = ui.linear_progress(value=0, show_value=False).classes('w-full')
                self._counts = ui.label('').classes('vw-muted')
                self._current = ui.label('').classes('vw-muted break-all')

            with ui.card().classes('vw-card w-full'):
                ui.label('扫描结果').classes('text-lg font-medium')
                self._summary = ui.label('尚无扫描结果。').classes('break-all')
                self._result_view = ScanResults(self._ask_isolation,
                                                lambda item: self._privileged_idle() and self._eligible(item),
                                                with_signature=True)
                self._isolation_status = ui.label('').classes('vw-muted')
            self._timer = ui.timer(0.15, self._drain, active=False)
        self.refresh_key_status()

    def refresh_key_status(self):
        """Re-read configuration, exposing only whether a stored key exists."""
        if self._closing:
            return
        try:
            self._key_ready = bool(_key(load_config(strict=True)))
            self._key_status.set_text('API 密钥已配置' if self._key_ready else '尚未配置 API 密钥')
        except Exception:
            self._key_ready = False
            self._key_status.set_text('无法读取 API 密钥配置')
        self._settings.set_visibility(not self._key_ready)
        self._controls()

    def _idle(self):
        return not (self._closing or self._picking or self.busy or self._dialog)

    @property
    def busy(self):
        return self._worker is not None or self._disposition_worker is not None

    def refresh_controls(self):
        self._controls()

    def _privileged_idle(self):
        return self._restricted_reason is None and self._workspace_available() and self._idle()

    def _controls(self):
        idle = self._idle()
        can_scan = self._privileged_idle() and self._key_ready and self._target is not None
        self._pick_file.set_enabled(idle)
        self._pick_folder.set_enabled(idle)
        self._settings.set_enabled(not self._closing and self._dialog is None)
        self._start.set_enabled(can_scan)
        self._upload.set_enabled(can_scan)
        self._signature_option.set_enabled(can_scan)
        task = self._task
        if task is not None:
            with task.lock:
                verifying = task.verifying
                cancel = task.signature_cancel if verifying else task.cancel
            self._cancel_button.set_enabled(not cancel.is_set() and not self._worker.done())
        else:
            verifying = False
            self._cancel_button.set_enabled(False)
        self._cancel_button.set_text('取消签名验证' if verifying else '取消扫描')
        self._result_view.refresh()

    async def _pick(self, *, folder):
        if not self._idle():
            return
        window = app.native.main_window
        if window is None:
            ui.notify('请在 VirusWise 桌面窗口里选择本机路径。', type='warning')
            return
        self._picking = True
        self._controls()
        try:
            paths = await window.create_file_dialog(FileDialog.FOLDER if folder else FileDialog.OPEN,
                                                    allow_multiple=False)
            if paths and not self._closing:
                self._target = (paths[0], folder)
                scope = '文件夹（含子目录）' if folder else '单文件'
                self._target_label.set_text(f'{scope}：{paths[0]}')
        except Exception:
            if not self._closing:
                ui.notify('无法打开系统路径选择器，请重试。', type='negative')
        finally:
            self._picking = False
            if not self._closing:
                self._controls()

    def _show_dialog(self, dialog):
        self._dialog = dialog
        dialog.on_value_change(lambda e: self._close_dialog(dialog) if not e.value else None)
        dialog.open()
        self._controls()

    def _close_dialog(self, dialog):
        if dialog is self._dialog:
            self._dialog = None
            dialog.close()
            dialog.delete()
            self._controls()

    def _hash_only(self):
        self._begin_scan(self._target, allow_upload=False)

    def _ask_upload(self):
        if not (self._privileged_idle() and self._key_ready and self._target):
            return
        target = self._target
        path, folder = target

        def answer(allowed):
            if dialog is self._dialog and dialog.value:
                self._close_dialog(dialog)
                self._begin_scan(target, allow_upload=allowed)

        with self._root, ui.dialog() as dialog, ui.card().classes('vw-card w-full max-w-xl'):
            ui.label('是否允许本次任务上传文件？').classes('text-lg font-medium')
            ui.label(('文件夹（含子目录）：' if folder else '单文件：') + path).classes('break-all')
            ui.label(f'仅当 VirusTotal 未收录且文件不超过 {MAX_UPLOAD_SIZE // (1024 * 1024)} MiB 时，'
                     '才允许上传完整文件。文件内容可能与第三方安全研究人员共享，请勿上传敏感文件。')
            with ui.row().classes('w-full justify-end'):
                ui.button('取消（不扫描）', on_click=dialog.close).props('flat')
                ui.button('不上传，仅查询哈希', on_click=partial(answer, False))
                ui.button('允许本次上传', on_click=partial(answer, True)).props('outline')
        self._show_dialog(dialog)

    def _begin_scan(self, target, *, allow_upload):
        if not self._privileged_idle() or not target or target is not self._target:
            return
        try:
            config = load_config(strict=True)
            key, sensitive = _key(config), bool(config.get('sensitive'))
        except Exception:
            self.refresh_key_status()
            ui.notify('无法读取 VirusTotal 配置，未启动扫描。', type='negative')
            return
        if not key:
            self.refresh_key_status()
            ui.notify('请先在设置中配置 API 密钥。', type='warning')
            return
        identity = _automatic_identity(target[0]) if auto_quarantine_enabled(config) and not target[1] else None
        self._task = task = _ScanTask(*target, allow_upload=allow_upload, auto_identity=identity,
                                      verify_signatures=bool(self._signature_option.value))
        self._worker = asyncio.create_task(asyncio.to_thread(_run_scan, task, key, sensitive))
        self._results = {}
        self._result_task_id = None
        self._dispositions.clear()
        self._render_results()
        self._phase.set_text('正在扫描（本次允许上传）' if allow_upload else '正在扫描（仅哈希）')
        self._bar.set_value(0)
        self._bar.props('indeterminate')
        self._counts.set_text('')
        self._current.set_text('')
        self._summary.set_text('扫描进行中…')
        self._isolation_status.set_text('')
        self._controls()
        self._timer.activate()

    def _cancel(self):
        if self._task and not self._worker.done():
            with self._task.lock:
                verifying = self._task.verifying
                (self._task.signature_cancel if verifying else self._task.cancel).set()
            self._phase.set_text('正在取消签名验证…' if verifying else '正在取消，等待当前操作结束…')
            self._controls()

    def _drain(self):
        worker, task = self._worker, self._task
        if self._closing or worker is None:
            return
        if task and not task.cancel.is_set():
            with task.lock:
                progress, task.progress = task.progress, None
                verifying = task.verifying
            if verifying and not task.signature_cancel.is_set():
                self._phase.set_text('正在复核本机文件并验证数字签名…')
                self._cancel_button.set_text('取消签名验证')
            if progress:
                processed, hits, skipped, current = progress
                self._counts.set_text(f'已处理 {processed:,} 项 · 报警 {hits:,} · 白名单跳过 {skipped:,}')
                self._current.set_text('最近处理：' + current)
        if not worker.done():
            return
        self._timer.deactivate()
        self._worker = self._task = None
        if task is not None:
            status, rows = worker.result()
            self._finish_scan(task.id, status, rows, signature_note=task.signature_note)
            if not task.cancel.is_set():
                from core.notifier import scan_result
                verdicts = {row.verdict for row in rows}
                if 'malicious' in verdicts:
                    scan_result('VirusTotal', status, 'malicious')
                elif verdicts == {'not_flagged'}:
                    scan_result('VirusTotal', status, 'not_flagged')
            if status == 'completed' and not task.cancel.is_set() and task.auto_identity is not None:
                matches = {i: row.candidate for i, row in self._results.items()
                           if self._eligible(i) and row.candidate[0] == task.target}
                if matches and self._auto_still_enabled():
                    identities = dict.fromkeys(matches, task.auto_identity)
                    self._worker = asyncio.create_task(asyncio.to_thread(
                        _run_isolation, matches, self._stop_isolation, identities=identities))
                    self._isolation_status.set_text('正在复核扫描时的文件并自动隔离…')
                    self._timer.activate()
        else:
            dispositions = worker.result()
            self._dispositions.update(dispositions)
            self._isolation_status.set_text('隔离操作结束 · ' + ' · '.join(
                f'{_DISPOSITIONS[status]}：{count:,} 项'
                for status, count in Counter(dispositions.values()).items()))
            self._render_results()
        self._controls()

    @staticmethod
    def _auto_still_enabled():
        try:
            return auto_quarantine_enabled(load_config(strict=True))
        except Exception:
            return False

    def _finish_scan(self, task_id, status, rows, *, signature_note=''):
        self._result_task_id = task_id
        self._results = {f'{task_id}-{index}': row for index, row in enumerate(rows)}
        phase = _STATUSES[status]
        self._phase.set_text(phase)
        self._bar.props(remove='indeterminate')
        if status == 'completed':
            self._bar.set_value(1)
        self._current.set_text('')
        counts = Counter(row.verdict for row in rows)
        self._counts.set_text(f'共返回 {len(rows):,} 项 · 报警 {counts["malicious"]:,} · '
                              f'未达阈值 {counts["not_flagged"]:,} · 白名单跳过 {counts["whitelisted"]:,} · '
                              f'未判定 {counts["unknown"]:,}')
        note = _FAILURE if status == 'failed' else ''
        if status in ('cancelled', 'timeout', 'pending'):
            note += _REMOTE_NOTICE
        self._summary.set_text(f'{phase}。{note}{signature_note}')
        self._render_results()

    def _eligible(self, item_id):
        row = self._results.get(item_id)
        return row is not None and row.candidate is not None and item_id not in self._dispositions

    def _render_results(self):
        rows = []
        for item_id, row in self._results.items():
            state = self._dispositions.get(item_id)
            label = DISPOSITIONS.get(state, '未隔离' if row.candidate is not None else '—')
            rows.append(dict(id=item_id, path=row.display_path, verdict=_VERDICTS[row.verdict],
                             detail=row.detail, disposition=label, signature=row.signature,
                             hit=row.verdict == 'malicious' and state is None))
        self._result_view.set_rows(rows)

    def _ask_isolation(self):
        if not self._privileged_idle():
            return
        task_id, rows = self._result_task_id, self._results
        selected = self._result_view.selected_ids()
        if not task_id or not 0 < len(selected) <= MAX_ISOLATION_BATCH:
            return
        candidates = {item_id: rows[item_id].candidate if self._eligible(item_id) else None
                      for item_id in selected if item_id in rows and rows[item_id].verdict == 'malicious'}
        if not any(candidates.values()):
            return

        def confirm():
            if dialog is not self._dialog or not dialog.value:
                return
            self._close_dialog(dialog)
            if not self._privileged_idle() or self._result_task_id != task_id or self._results is not rows:
                return
            batch = {item_id: candidate if self._eligible(item_id)
                     and self._results[item_id].candidate == candidate else None
                     for item_id, candidate in candidates.items()}
            self._disposition_worker = asyncio.create_task(self._isolate_batch(rows, batch))
            self._isolation_status.set_text('正在逐项复核文件并隔离…')
            self._controls()

        with self._root:
            dialog = isolation_dialog([(rows[item_id].display_path, candidate is not None)
                                       for item_id, candidate in candidates.items()],
                                      '将逐项复核扫描时的 SHA-256。', confirm, lambda: self._close_dialog(dialog))
        self._show_dialog(dialog)

    async def _isolate_batch(self, rows, batch):
        try:
            dispositions = await asyncio.to_thread(run_manual_isolation, batch, self._stop_isolation, quarantine)
            if not self._closing and self._results is rows:
                for item_id, status in dispositions.items():
                    self._dispositions.setdefault(item_id, status)
                self._isolation_status.set_text(isolation_summary(dispositions))
                self._render_results()
                if self._on_quarantine_changed and {'isolated', 'copied_not_removed'}.intersection(dispositions.values()):
                    await self._on_quarantine_changed()
        finally:
            self._disposition_worker = None
            if not self._closing:
                self._controls()

    async def shutdown(self):
        """Stop taking actions and join any actual running worker."""
        self._closing = True
        self._timer.deactivate()
        if self._task is not None:
            self._task.cancel.set()
            self._task.signature_cancel.set()
        self._stop_isolation.set()
        if self._dialog is not None:
            self._close_dialog(self._dialog)
        if self._worker is not None:
            await asyncio.shield(self._worker)
        if self._disposition_worker is not None:
            await asyncio.shield(self._disposition_worker)
        self._worker = self._task = None
