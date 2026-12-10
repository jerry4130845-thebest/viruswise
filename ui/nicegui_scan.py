"""NiceGUI desktop page for the existing offline ClamAV scanner."""

import asyncio
import ntpath
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from uuid import uuid4

from nicegui import app, ui
from webview import FileDialog

from core import clamav
from core.clamav_deploy import deploy_clamav, discover_clamav, validate_clamav
from core.scanning import scan_path
from utils.config import clamav_paths, load_config, save_clamav_paths
from utils.logging import main_log
from utils.quarantine import quarantine
from ui.nicegui_scan_results import ScanResults
from utils.paths import DATA_DIR


_MODES = {'file': '单文件', 'folder': '文件夹', 'custom': '自定义', 'full': '全盘'}
_STAGES = {'preflight': '检查目标与压缩包', 'inventory': '整理扫描范围',
           'loading': '加载 ClamAV 引擎与病毒库', 'scanning': '正在扫描'}
_SIGNATURE_BUDGET = 30
_SIGNATURE_LABELS = {0: '有效', 11: '未签名', 12: '无效或不受信任'}
_STATUSES = {'completed': '扫描完成', 'partial': '扫描不完整', 'failed': '扫描失败',
             'cancelled': '已取消', 'timeout': '扫描超时', 'unavailable': 'ClamAV 不可用'}
_REASONS = {
    'not_fixed_volume': '不是本机固定盘', 'unsupported_volume_mount': '没有独立盘符',
    'volume_enumeration_error': '无法枚举卷', 'engine_unreadable': '引擎无法读取',
    'unfinished_batch': '批次未完成', 'not_accessible': '无法读取',
    'target_unreadable': '无法读取目标', 'unsafe_path': '路径不受支持',
    'unreadable_or_unsafe_entry': '无法读取或链接路径', 'encrypted': '加密内容',
    'archive_limit': '归档超限', 'broken_content': '文件损坏',
    'archive_declined': '未授权扫描压缩包', 'archive_setup_error': '无法创建解包临时目录',
    'archive_authorization_error': '压缩包确认失败', 'archive_cleanup_error': '未能清理解包临时目录',
    'file_size_limit': '超过 1 GiB', 'too_small_to_scan': '文件太小', 'directory_limit': '目录层级超限',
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

    def report(self, message):
        with self.lock:
            self.progress = message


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


def _signature_status(win, path, cancel, deadline):
    """Pin a physical fixed-volume file, then run a literal-path Authenticode check."""
    def check():
        if cancel.is_set() or time.monotonic() >= deadline:
            raise InterruptedError

    try:
        path = clamav._path(path)
        with ExitStack() as pinned:
            volume = clamav._dir_chain(win, ntpath.dirname(path), pinned, check)
            _, _, path = win.lock(path, volume, pinned, directory=False)
            check()
            windows = win.windows_dir()
            system = ntpath.join(windows, 'System32')
            home = ntpath.join(system, 'WindowsPowerShell', 'v1.0')
            powershell = ntpath.join(home, 'powershell.exe')
            # The legacy checker interpolates filenames into PowerShell source.
            # Use a fixed command and pass the untrusted path as environment data instead.
            command = r"""
$ErrorActionPreference = 'Stop'
$sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:VW_SIGNED_FILE
switch ($sig.Status.ToString()) {
    'Valid' { exit 0 }
    'NotSigned' { exit 11 }
    'HashMismatch' { exit 12 }
    'NotTrusted' { exit 12 }
    default { exit 13 }
}
"""
            result = subprocess.run([powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command],
                                    executable=powershell, cwd=system, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=min(5, max(0.01, deadline - time.monotonic())),
                                    creationflags=subprocess.CREATE_NO_WINDOW,
                                    env={'SystemRoot': windows, 'WINDIR': windows, 'PATH': system,
                                         'PSModulePath': ntpath.join(home, 'Modules'), 'VW_SIGNED_FILE': path})
            check()
            return _SIGNATURE_LABELS.get(result.returncode, '无法验证')
    except InterruptedError:
        raise
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        check()
        return '无法验证'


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
    results = outcome['signatures'] = {}
    deadline = time.monotonic() + _SIGNATURE_BUDGET
    checked = {}
    try:
        win = clamav._Windows()
        for row in rows:
            if task.cancel.is_set() or time.monotonic() >= deadline:
                raise InterruptedError
            path = row['path']
            key = ntpath.normcase(path)
            if key not in checked:
                checked[key] = _signature_status(win, path, task.cancel, deadline)
            results[row['item_id']] = checked[key]
    except InterruptedError:
        outcome['signature_note'] = '已取消签名验证。' if task.cancel.is_set() else '签名验证达到时间限制，部分项目未验证。'
    except Exception:
        # Optional metadata must not replace a completed ClamAV result.
        outcome['signature_note'] = '无法使用 Windows 数字签名验证。'


def _run_scan(task):
    """Worker entry. Never touches NiceGUI or saves engine settings."""
    try:
        info = discover_clamav(clamav_paths(load_config(strict=True)), cancel_event=task.cancel)
        with task.lock:
            task.installation = info
        if task.cancel.is_set() or info['status'] == 'cancelled':
            return dict(status='cancelled', message='扫描已取消。')
        if info['status'] != 'ready':
            return dict(status='unavailable', message=info.get('message') or '未找到可用的 ClamAV。')

        scope = task.mode if task.mode in ('full', 'custom') else None
        timeout = 43200 if scope else 7200
        deadline = time.monotonic() + timeout

        def receive(event):
            if event.get('type') == 'progress' and not task.cancel.is_set():
                with task.lock:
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

        outcome = scan_path(task.target, 'clamav', clamav_scope=scope,
                            clamav_engine_dir=info['engine_dir'], clamav_database_dir=info['database_dir'],
                            timeout=timeout, cancel_event=task.cancel, on_event=receive,
                            authorize_archives=authorize_archives, collect_disposition=True)
        if task.cancel.is_set() and outcome['status'] != 'cancelled':
            return dict(outcome, status='cancelled', message='已取消 · 保留已扫描结果')
        if task.verify_signatures and outcome['status'] in ('completed', 'partial') and not task.cancel.is_set():
            _add_signatures(task, outcome)
        return outcome
    except Exception as exc:
        if task.cancel.is_set():
            return dict(status='cancelled', message='扫描已取消。')
        return dict(status='failed', message=f'扫描失败：{exc}')


def _counts(scanned, hits, skipped):
    return f'已扫描 {scanned:,} 项 · 命中 {hits:,} · 跳过 {skipped:,}'


def _format_details(outcome):
    report = outcome.get('clamav') or {}
    stats = report.get('statistics') or {}
    lines = [outcome['message']]
    if stats:
        lines.append(_counts(stats.get('confirmed_files', 0), stats.get('hit_files', 0),
                             stats.get('skipped_files', 0)))
    if report.get('engine_version'):
        lines.append(f"引擎版本：{report['engine_version']}")
    if report.get('exit_code') is not None:
        lines.append(f"引擎退出码：{report['exit_code']}")
    for name, data in (report.get('database') or {}).items():
        lines.append(f"{name} · 版本 {data.get('version', '—')} · {data.get('build_time', '—')}")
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

    def __init__(self, *, restricted_reason: str | None = None, workspace_available=lambda: True):
        self._restricted_reason = restricted_reason
        self._workspace_available = workspace_available
        self._task = None
        self._worker = None
        self._setup_worker = self._setup_task = None
        self._disposition_worker = None
        self._candidates = {}
        self._disposition_dialog = None
        self._engine_status = None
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
                    self._deploy = ui.button('部署 ClamAV', icon='download', on_click=self._request_deploy)
                    self._setup_stop = ui.button('取消 ClamAV 准备', on_click=self._cancel_setup).props('flat')
                self._custom_paths.set_visibility(self._restricted_reason is None)
                self._mode = ui.select(_MODES, value='file', label='扫描范围',
                                       on_change=self._mode_changed).classes('w-48')
                with ui.row().classes('items-center'):
                    self._pick_file = ui.button('选择文件', on_click=partial(self._pick, folder=False),
                                                icon='description').props('outline')
                    self._pick_folder = ui.button('选择文件夹', on_click=partial(self._pick, folder=True),
                                                  icon='folder_open').props('outline')
                    self._start = ui.button('开始扫描', on_click=self._start_clicked, icon='play_arrow')
                self._signature_option = ui.checkbox('验证数字签名（已扫描的单文件及命中的本机文件）')
                self._signature_option.set_visibility(self._restricted_reason is None)
                self._signature_option.tooltip('验证的是当前文件的 Windows 签名；签名有效不代表文件安全。')
                self._targets = ui.column().classes('w-full gap-1 max-h-44 overflow-y-auto')

            with ui.card().classes('vw-card w-full'):
                with ui.row().classes('w-full items-center justify-between'):
                    ui.label('扫描进度').classes('text-lg font-medium')
                    self._cancel_button = ui.button('取消扫描', on_click=self._cancel).props('flat')
                self._phase = ui.label('等待扫描')
                self._bar = ui.linear_progress(value=0, show_value=False).classes('w-full')
                self._progress_counts = ui.label('').classes('vw-muted')
                self._current = ui.label('').classes('vw-muted break-all')

            with ui.card().classes('vw-card w-full'):
                with ui.row().classes('w-full items-center justify-between'):
                    ui.label('扫描结果').classes('text-lg font-medium')
                    self._details_button = ui.button('扫描详情', icon='info_outline').props('flat')
                self._summary = ui.label('尚无扫描结果。').classes('break-all')
                self._result_view = ScanResults(self._ask_isolation, self._allow_isolation, with_signature=True)
                self._disposition_note = ui.label().classes('vw-muted text-sm')

            with ui.dialog().props('persistent') as self._full_dialog, ui.card().classes('vw-card'):
                ui.label('确认全盘扫描').classes('text-lg font-medium')
                ui.label('扫描本机固定盘可能耗时较长，无法访问的项目将被跳过。是否开始？')
                with ui.row().classes('w-full justify-end'):
                    ui.button('返回', on_click=self._full_dialog.close).props('flat')
                    ui.button('确认全盘扫描', on_click=self._confirm_full)
            with ui.dialog().props('persistent') as self._deploy_dialog, ui.card().classes('vw-card'):
                ui.label('确认部署 ClamAV').classes('text-lg font-medium')
                ui.label('优先验证现有安装和本机缓存；缺失时可能联网获取官方引擎和病毒库。'
                         '只发布通过检查的组件，不覆盖现有文件，也不上传扫描目标。')
                with ui.row().classes('w-full justify-end'):
                    ui.button('返回', on_click=self._deploy_dialog.close).props('flat')
                    ui.button('确认部署', on_click=self._confirm_deploy)
            with ui.dialog() as self._details_dialog, ui.card().classes('vw-card w-full max-w-2xl'):
                ui.label('ClamAV 扫描详情').classes('text-lg font-medium')
                self._details = ui.label('').classes('w-full whitespace-pre-wrap break-all max-h-96 overflow-y-auto')
                ui.button('关闭', on_click=self._details_dialog.close).props('flat')
            self._details_button.on_click(self._details_dialog.open)
            self._details_button.disable()
            self._timer = ui.timer(0.15, self._drain, active=False)
        self._render_targets()

    def _controls(self):
        idle = not (self._closing or self._picking or self.busy)
        available = self._can_start()
        self._custom_paths.set_enabled(available)
        self._deploy.set_visibility(self._restricted_reason is None and self._engine_status != 'ready')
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
        self._start.set_enabled(self._can_start() and (bool(self._paths) or mode == 'full'))
        self._cancel_button.set_enabled(bool(self._task and not self._task.cancel.is_set()))

    def _render_targets(self):
        self._targets.clear()
        with self._targets:
            if self._mode.value == 'full':
                ui.label('范围：本机固定盘').classes('vw-muted')
            elif not self._paths:
                ui.label('尚未选择路径。').classes('vw-muted')
            for path in self._paths:
                with ui.row().classes('w-full items-center flex-nowrap'):
                    ui.label(path).classes('flex-1 min-w-0 break-all')
                    if self._mode.value == 'custom' and not self._task:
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
        if self._can_start() and self._engine_status != 'ready':
            self._deploy_dialog.open()

    def _confirm_deploy(self):
        if not self._deploy_dialog.value:
            return
        self._deploy_dialog.close()
        if self._engine_status != 'ready':
            self._begin_setup()

    def _begin_setup(self, paths=None):
        if not self._can_start():
            return
        self._full_dialog.close()
        self._setup_task = task = _SetupTask(paths)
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
            self._controls()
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
        elif self._paths:
            self._begin(mode, tuple(self._paths) if mode == 'custom' else self._paths[0])

    def _confirm_full(self):
        if self._can_start() and self._full_dialog.value and self._mode.value == 'full':
            self._full_dialog.close()
            self._begin('full', None)

    def _begin(self, mode, target):
        if not self._can_start():
            return
        self._deploy_dialog.close()
        self._task = task = _ScanTask(mode, target, verify_signatures=bool(self._signature_option.value))
        self._engine.set_text('正在检查现有 ClamAV 安装…')
        self._phase.set_text('正在准备扫描')
        self._bar.set_value(0)
        self._bar.props('indeterminate')
        self._progress_counts.set_text('')
        self._current.set_text('')
        self._summary.set_text('扫描进行中…')
        self._details_dialog.close()
        self._details_button.disable()
        self._candidates.clear()
        self._result_view.set_rows([])
        self._disposition_note.set_text('')
        self._render_targets()
        self._worker = asyncio.create_task(asyncio.to_thread(_run_scan, task))
        self._timer.activate()
        main_log(f'ClamAV：开始{_MODES[mode]}扫描。')

    def _cancel(self):
        if self._task and not self._worker.done():
            self._task.cancel.set()
            self._close_archive()
            self._phase.set_text('正在停止签名验证…' if self._task.verifying else '正在取消，等待引擎收尾…')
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
        info, progress, request, verifying = task.take_updates()
        if info:
            self._engine_status = info['status']
            if info['status'] == 'ready':
                self._engine.set_text(f"引擎：{info['engine_dir']} · 病毒库：{info['database_dir']}")
            else:
                self._engine.set_text(info.get('message') or '未能验证 ClamAV 安装。')
        if progress and not task.cancel.is_set() and self._archive_dialog is None:
            self._phase.set_text(_STAGES.get(progress['stage'], '正在扫描'))
            self._progress_counts.set_text(_counts(progress['scanned'], progress['hits'], progress['skipped']))
            self._current.set_text(progress.get('current') or '')
            if progress['total']:
                self._bar.props(remove='indeterminate')
                self._bar.set_value(min(1, progress['scanned'] / progress['total']))
        if verifying and not task.cancel.is_set():
            self._phase.set_text('正在验证数字签名…')
            self._current.set_text('')
        if worker.done():
            self._timer.deactivate()
            self._task = self._worker = None
            self._close_archive()
            self._finish(worker.result())
        elif request and not task.cancel.is_set() and time.monotonic() < request.deadline:
            self._show_archive(task.id, request)

    def _finish(self, outcome):
        status = outcome['status']
        self._phase.set_text(_STATUSES.get(status, '未完成扫描'))
        self._bar.props(remove='indeterminate')
        if status == 'completed':
            self._bar.set_value(1)
        self._current.set_text('')
        message = outcome['message']
        if outcome.get('verdict') == 'malicious':
            message += ' · 检测到威胁，未处置文件。'
        elif status == 'completed' and outcome.get('verdict') == 'not_flagged':
            message += ' · 在已扫描范围内未发现威胁。'
        elif status == 'unavailable':
            message += ' 请部署 ClamAV 或设置有效的引擎和病毒库位置后重试。'
        elif status != 'completed':
            message += ' · 未扫描或未完成的项目不能判定为安全。'
        signature_note = outcome.get('signature_note')
        if signature_note:
            message += f' · {signature_note}'
        signatures = outcome.get('signatures', {})
        if signatures:
            message += ' · 数字签名不代表文件安全。'
        self._summary.set_text(message)
        self._details.set_text(_format_details(outcome))
        self._details_button.enable()
        rows = [dict(id=item['item_id'], path=item['path'], detail=item.get('type') or item.get('error') or '',
                     signature=signatures.get(item['item_id'], '—'), disposition='—', hit=item['verdict'] == 'malicious',
                     verdict={'malicious': '发现威胁', 'not_flagged': '未发现威胁'}.get(
                         item['verdict'], '未判定')) for item in outcome.get('results', ())]
        self._candidates = {}
        for item in outcome.get('results', ()):
            identity, digest = item.get('disposition_identity'), item.get('sha256')
            if (status == 'completed' and item.get('verdict') == 'malicious' and item.get('status') == 'completed'
                    and isinstance(identity, tuple) and len(identity) == 5
                    and isinstance(digest, str) and len(digest) == 64):
                self._candidates[item['item_id']] = (item['path'], digest, identity)
        self._result_view.set_rows(rows)
        self._render_targets()
        stats = (outcome.get('clamav') or {}).get('statistics') or {}
        if stats:
            self._progress_counts.set_text(_counts(stats['confirmed_files'], stats['hit_files'], stats['skipped_files']))
        main_log(f"ClamAV：{_STATUSES.get(status, status)} · 命中 {stats.get('hit_files', 0):,} 项。")

    def _allow_isolation(self, item_id):
        return self._can_start() and item_id in self._candidates

    def _ask_isolation(self):
        item_id = self._result_view.selected_id()
        if not self._allow_isolation(item_id):
            return
        candidate = self._candidates[item_id]

        def close():
            if self._disposition_dialog is dialog:
                self._disposition_dialog = None
            dialog.close()
            dialog.delete()
            if not self._closing:
                self._controls()

        async def confirm():
            if self._disposition_dialog is not dialog or not dialog.value:
                return
            close()
            if not self._allow_isolation(item_id) or self._candidates.get(item_id) != candidate:
                return
            path, digest, identity = candidate
            self._disposition_worker = asyncio.create_task(asyncio.to_thread(
                quarantine, path, expected_sha256=digest, expected_identity=identity))
            self._controls()
            try:
                result = await asyncio.shield(self._disposition_worker)
                status = result.get('status')
            except Exception:
                status = 'failed'
            finally:
                self._disposition_worker = None
            if self._closing:
                return
            label = {'isolated': '已隔离', 'copied_not_removed': '已保存副本，原文件未移除'}.get(
                status, '隔离失败，未确认移除原文件')
            self._candidates.pop(item_id, None)
            self._disposition_note.set_text(label)
            rows = [dict(row, disposition=label) if row['id'] == item_id else row
                    for row in self._result_view.table.rows]
            self._result_view.set_rows(rows)
            self._controls()

        with self._root, ui.dialog().props('persistent') as dialog, ui.card().classes('vw-card'):
            ui.label('确认隔离选中的文件？').classes('text-lg font-medium')
            ui.label(candidate[0]).classes('break-all')
            ui.label('将复核扫描时的文件身份和内容；确认隔离成功后会移除原文件。')
            with ui.row().classes('w-full justify-end'):
                ui.button('取消', on_click=close).props('flat')
                ui.button('确认隔离', on_click=confirm).props('color=negative')
        self._disposition_dialog = dialog
        dialog.open()
        self._controls()

    async def shutdown(self):
        """Stop accepting scans, signal cooperative cancellation, and join the worker."""
        self._closing = True
        self._timer.deactivate()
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
