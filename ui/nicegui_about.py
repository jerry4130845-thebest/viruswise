"""NiceGUI release checks and user-initiated installer verification."""
import asyncio
import hashlib
import json
import webbrowser
from collections.abc import Callable
from threading import Event
from urllib.parse import urlsplit

import aiohttp
from nicegui import app, ui
from yarl import URL

from core.defense_control import status_for_ui
from utils import update_checker, update_launch, updater
from utils.storage_paths import installer_folder
from versions import CURRENT_CHANNEL, CURRENT_VERSION

_REPOSITORY_URL = f'https://github.com/{update_checker.REPOSITORY}'
_BILIBILI_URL = 'https://space.bilibili.com/435616692'
_ASSET_HOSTS = {'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}
_CHANNEL_NAMES = {'stable': '正式版', 'preview': '预览版（Preview）'}


async def _read_limited(response: aiohttp.ClientResponse, limit: int) -> bytes:
    if response.content_length is not None and response.content_length > limit:
        raise ValueError('Release response exceeds size limit')
    data = bytearray()
    async for chunk in response.content.iter_chunked(8192):
        if len(data) + len(chunk) > limit:
            raise ValueError('Release response exceeds size limit')
        data.extend(chunk)
    return bytes(data)


def _validated_asset_redirect(location: str) -> URL:
    if not location.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in location):
        raise ValueError('Invalid GitHub asset redirect')
    target = urlsplit(location)
    if (target.scheme != 'https' or target.netloc not in _ASSET_HOSTS
            or not target.path.startswith(('/github-production-release-asset/',
                                           '/github-production-release-asset-'))
            or target.fragment):
        raise ValueError('Unexpected GitHub asset redirect')
    return URL(location, encoded=True)


async def _read_text_asset(response: aiohttp.ClientResponse, asset: update_checker.ReleaseAsset) -> str:
    if response.status != 200 or response.content_type not in ('text/plain', 'application/octet-stream'):
        raise ValueError('Unexpected update.txt response')
    data = await _read_limited(response, asset.size)
    if len(data) != asset.size or (asset.sha256 and hashlib.sha256(data).hexdigest() != asset.sha256):
        raise ValueError('update.txt did not match its declared size or digest')
    text = data.decode('utf-8-sig')
    if not text.strip() or any(ord(c) < 32 and c not in '\r\n\t' for c in text):
        raise ValueError('update.txt is not readable UTF-8 text')
    return text


async def _confirm_release(session, candidate):
    async with session.get(f'{update_checker.RELEASE_API}/tags/{candidate.tag}',
                           headers=update_checker.GITHUB_API_HEADERS,
                           allow_redirects=False) as response:
        if response.status != 200:
            raise ValueError('Could not fetch tagged Release metadata')
        release = json.loads(await _read_limited(response, update_checker.MAX_METADATA_BYTES))
    if update_checker.release_candidate(release, candidate.channel) != candidate:
        raise ValueError('Selected Release or asset metadata changed')


def _service_preflight() -> str:
    unknown = '无法确认服务状态或所属部署'
    try:
        result = status_for_ui()
    except (ImportError, OSError, RuntimeError, ValueError):
        return unknown
    if not isinstance(result, dict):
        return unknown
    if result.get('code') == 'not_installed':
        return '未安装服务'
    if result.get('deployment_matches') is False:
        return '同名服务属于其他部署'
    if result.get('ok') is not True or result.get('deployment_matches') is not True:
        return unknown
    return {'running': '本部署服务正在运行', 'stopped': '本部署服务已停止',
            'paused': '本部署服务已暂停'}.get(result.get('service_state'), '本部署服务状态尚未稳定')


def _save_installer(candidate, cancel, progress):
    asset = candidate.installer
    if not asset or not asset.sha256 or cancel.is_set():
        raise updater.UpdateError('下载已取消或缺少 SHA-256。')
    folder = installer_folder()
    path = folder / asset.name
    url = f'{update_checker.RELEASES_URL}/download/{candidate.tag}/{asset.name}'
    try:
        updater.verify_package(path, asset.size, asset.sha256)
    except FileNotFoundError:
        updater.download_package(url, asset.size, asset.sha256, path, cancel=cancel, progress=progress)
    return path


async def _fetch_release_summary(candidate: update_checker.ReleaseCandidate) -> str | None:
    asset = candidate.summary
    if asset is None:
        return None
    async with asyncio.timeout(12):
        async with aiohttp.ClientSession(headers={'User-Agent': f'VirusWise/{CURRENT_VERSION}',
                                                   'Accept-Encoding': 'identity'},
                                         auto_decompress=False) as session:
            await _confirm_release(session, candidate)
            # A tag/name can be reused. Address the checked asset by its immutable ID.
            headers = {**update_checker.GITHUB_API_HEADERS, 'Accept': 'application/octet-stream'}
            async with session.get(asset.api_url, headers=headers, allow_redirects=False) as response:
                if response.status not in (301, 302, 303, 307, 308):
                    return await _read_text_asset(response, asset)
                redirect = _validated_asset_redirect(response.headers.get('Location', ''))
            async with session.get(redirect, allow_redirects=False) as response:
                return await _read_text_asset(response, asset)


class AboutPanel:
    """Build in the current NiceGUI slot; report confirmed badge state via on_update."""

    def __init__(self, *, on_update: Callable[[bool], None],
                 on_install_exit: Callable[[], None] | None = None) -> None:
        self._on_install_exit = on_install_exit
        self._handed_off = False
        self._on_update = on_update
        self._stopping = False
        self._timer = None
        self._task: asyncio.Task | None = None
        self._releases: dict[str, update_checker.ReleaseCandidate] = {}
        self._summary_cache: dict[update_checker.ReleaseCandidate, str] = {}
        self._channel_status = {}
        self._actions = {}
        self._installer_status = {}
        self._download_buttons = {}
        self._download_cancel = None
        with ui.card().classes('vw-card w-full gap-3'):
            ui.label('关于 VirusWise').classes('text-lg font-semibold')
            ui.label(f'当前版本：{CURRENT_VERSION} · {_CHANNEL_NAMES[CURRENT_CHANNEL]}').classes('vw-muted')
            with ui.row().classes('items-center gap-2 flex-wrap'):
                self._external_button('GitHub 项目主页', _REPOSITORY_URL)
                self._external_button('B 站空间', _BILIBILI_URL)
            ui.separator()
            ui.label('检查更新').classes('text-base font-semibold')
            ui.label('更新包会保存到「下载」文件夹。下载后会校验大小和 SHA-256，不验证发布者签名。安装版可在确认后启动安装向导。').classes('vw-muted text-sm')
            self._check_button = ui.button('检查更新', icon='update', on_click=self._manual_check).props('no-caps rounded')
            self._status = ui.label('尚未检查。').classes('vw-muted text-sm').props('role=status')
            for channel, label in _CHANNEL_NAMES.items():
                self._add_channel(channel, label)
            self._download_status = ui.label().classes('text-sm break-all').props('role=status')
            self._cancel_button = ui.button('取消下载', on_click=self._cancel_download).props('flat')
            self._cancel_button.set_visibility(False)
        with ui.card().classes('vw-card w-full items-center gap-2 text-center'):
            ui.label('贡献与致谢').classes('vw-muted text-sm')
            with ui.row().classes('items-center justify-center gap-2 text-lg font-semibold'):
                ui.label('Made with')
                ui.label('♥').style('color:#e05262;font-size:1.4em').props('aria-label=爱心')
                ui.label('by Jerry')
            ui.label('With help from ChatGPT · GitHub Copilot · DeepSeek · Qwen').classes('vw-muted')
            ui.label('第一版，是 Jerry 和网页版 ChatGPT 一起写的一个黑框框，只会用 VirusTotal 扫描文件。'
                     '在 PyQt6 那段日子里，GitHub Copilot 帮 Jerry 修好了主动防御。'
                     '一路上还有 DeepSeek 和千问的帮助。界面从 PyQt6 换到 CustomTkinter，'
                     '最后，Jerry 在 DSH 里和 ChatGPT 重逢，终于用上了心心念念的 NiceGUI。').classes(
                         'vw-muted text-sm max-w-xl leading-relaxed')
        with ui.dialog() as self._install_dialog, ui.card().classes('vw-card max-w-full'):
            self._install_prompt = ui.label().classes('break-all')
            with ui.row():
                ui.button('仅下载', on_click=lambda: self._install_dialog.submit(False)).props('flat autofocus')
                ui.button('退出并安装', on_click=lambda: self._install_dialog.submit(True))
        with ui.dialog() as self._dialog, ui.card().classes('vw-card w-[40rem] max-w-full gap-3'):
            self._summary_title = ui.label().classes('text-lg font-semibold')
            self._summary_text = ui.label().classes('w-full overflow-y-auto').style(
                'white-space: pre-wrap; overflow-wrap: anywhere; max-height: 55vh; user-select: text')
            ui.button('关闭', on_click=self._dialog.close).props('no-caps flat rounded')

    def _add_channel(self, channel: str, label: str) -> None:
        def show_summary() -> None:
            self._show_summary(channel)

        def download() -> None:
            self._start_download(channel)

        async def open_release() -> None:
            candidate = self._releases.get(channel)
            if not self._stopping and candidate is not None:
                await self._open_url(candidate.release_url)

        with ui.column().classes('w-full gap-1'):
            self._channel_status[channel] = ui.label(label).classes('font-medium').props('role=status')
            with ui.column().classes('gap-1') as actions:
                self._installer_status[channel] = ui.label().classes('vw-muted text-sm break-all')
                with ui.row().classes('items-center gap-2 flex-wrap'):
                    self._download_buttons[channel] = ui.button('下载并校验', icon='download', on_click=download)
                    ui.button('查看更新摘要', on_click=show_summary).props('no-caps flat rounded')
                    ui.button('打开 GitHub 发布页', icon='open_in_new', on_click=open_release).props('no-caps flat rounded')
            actions.set_visibility(False)
            self._actions[channel] = actions

    @staticmethod
    async def _open_url(url: str) -> None:
        try:
            if await asyncio.to_thread(webbrowser.open, url):
                return
        except (OSError, webbrowser.Error):
            pass
        ui.notify('无法打开默认浏览器。', type='warning')

    @staticmethod
    def _external_button(label: str, url: str) -> None:
        async def open_url() -> None:
            await AboutPanel._open_url(url)

        ui.button(label, icon='open_in_new', on_click=open_url).props('no-caps flat rounded')

    def start_background(self) -> None:
        """Opt into an immediate non-forced check followed by normal interval checks."""
        if not self._stopping and self._timer is None:
            self._timer = app.timer(update_checker.UPDATE_CHECK_INTERVAL, self._background_check)

    async def shutdown(self) -> None:
        """Stop scheduling checks and prevent in-flight work from updating the UI."""
        self._stopping = True
        self._install_dialog.submit(False)
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._task is not None:
            if self._download_cancel is not None:
                self._download_cancel.set()
            else:
                self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    def _manual_check(self) -> None:
        self._start_check(force=True)

    def _background_check(self) -> None:
        self._start_check(force=False)

    def _busy(self) -> bool:
        return self._stopping or self._handed_off or (self._task is not None and not self._task.done())

    def _start_check(self, *, force: bool) -> None:
        if self._busy():
            return
        self._check_button.disable()
        if force:
            self._status.set_text('正在检查更新…')
        self._task = asyncio.create_task(self._check(force=force))

    def _show_channel(self, channel: str, result: update_checker.UpdateCheckResult) -> None:
        candidate = result.release
        label = _CHANNEL_NAMES[channel]
        self._actions[channel].set_visibility(candidate is not None)
        if candidate is not None:
            self._releases[channel] = candidate
            message = f'发现更新 {candidate.tag}。'
            installer = candidate.installer
            self._download_buttons[channel].set_enabled(bool(installer and installer.sha256))
            if installer and not installer.sha256:
                message += ' 安装包缺少 SHA-256，已禁用下载。'
            self._installer_status[channel].set_text(
                f'发布页附件：{installer.name}' if installer else '未找到符合命名及元数据要求的安装包。')
        else:
            self._releases.pop(channel, None)
            message = result.message or ('没有更新。' if result.status == 'up_to_date' else '检查失败。')
        self._channel_status[channel].set_text(f'{label}：{message}')

    async def _check(self, *, force: bool) -> None:
        try:
            result = await asyncio.to_thread(update_checker.check_for_updates, force=force)
            if self._stopping or result.status == 'skipped':
                return
            if result.preview is None:
                self._status.set_text(result.message or '检查更新失败，请稍后重试。')
                return
            self._show_channel('stable', result)
            self._show_channel('preview', result.preview)
            self._status.set_text('检查完成。')
            self._summary_cache = {candidate: text for candidate, text in self._summary_cache.items()
                                   if candidate in self._releases.values()}
            self._on_update(bool(self._releases))
        finally:
            if not self._stopping:
                self._check_button.enable()

    def _cancel_download(self) -> None:
        if self._download_cancel is not None:
            self._download_cancel.set()
            self._download_status.set_text('正在取消下载…')

    def _start_download(self, channel: str) -> None:
        candidate = self._releases.get(channel)
        if self._busy() or not candidate or not candidate.installer or not candidate.installer.sha256:
            return
        self._download_cancel = Event()
        self._check_button.disable()
        self._cancel_button.set_visibility(True)
        self._task = asyncio.create_task(self._download(candidate, self._download_cancel))

    async def _download(self, candidate, cancel: Event) -> None:
        label = f'{_CHANNEL_NAMES[candidate.channel]} {candidate.tag}'
        loop = asyncio.get_running_loop()
        last = -1

        def show_progress(percent):
            if self._download_cancel is cancel and not cancel.is_set():
                self._download_status.set_text(f'{label} 下载中：{percent}%')

        def progress(received, size):
            nonlocal last
            percent = received * 100 // size
            if percent != last:
                last = percent
                loop.call_soon_threadsafe(show_progress, percent)

        try:
            if cancel.is_set():
                return
            self._download_status.set_text(f'正在核对 {label} 的发布信息…')
            async with asyncio.timeout(12):
                async with aiohttp.ClientSession(headers={'User-Agent': f'VirusWise/{CURRENT_VERSION}'}) as session:
                    await _confirm_release(session, candidate)
            if cancel.is_set():
                return
            self._download_status.set_text(f'{label} 正在检查本地安装包或开始下载…')
            path = await asyncio.to_thread(_save_installer, candidate, cancel, progress)
            if cancel.is_set():
                return
            self._cancel_button.set_visibility(False)
            service = await asyncio.to_thread(_service_preflight)
            scope = await asyncio.to_thread(update_launch.installed_scope) if self._on_install_exit else None
            if self._stopping or cancel.is_set():
                return
            self._download_status.set_text(f'{label} 大小和 SHA-256 校验通过：{path}。服务预检：{service}。未执行安装。')
            if not scope:
                return
            mode = '全机' if scope == 'machine' else '仅当前用户'
            notice = ('全机更新默认重装本部署服务并恢复原状态。重启时优先使用开机策略，未配置时尝试加载授权账户已保存的桌面白名单。'
                      if scope == 'machine' else '')
            self._install_prompt.set_text(f'确认更新到 {label}（{mode}）？{service}。将退出 VirusWise 并打开安装向导。'
                                          f'{notice}更新成功后自动重开。')
            if await self._install_dialog is not True or self._stopping or cancel.is_set():
                return
            self._download_status.set_text('正在锁定并复验安装包…')
            try:
                launched = await asyncio.to_thread(update_launch.launch, candidate, scope, cancel, expected_path=path)
            except OSError:
                self._download_status.set_text('安装包锁定或启动失败，请检查文件和运行权限。')
                return
            if launched:
                self._handed_off = True
                self._download_status.set_text('已启动安装向导，请按向导提示继续。')
                try:
                    self._on_install_exit()
                except Exception:
                    self._download_status.set_text('已启动安装向导，请手动退出 VirusWise 和托盘。')
        except updater.UpdateError as exc:
            if not self._stopping:
                self._download_status.set_text(f'{label}：{exc}')
        except (aiohttp.ClientError, OSError, ValueError, RecursionError):
            if not self._stopping:
                self._download_status.set_text('请重新检查发布信息、网络和更新安装包目录权限。')
        finally:
            cancel_requested = cancel.is_set()
            cancel.set()
            self._download_cancel = None
            if not self._stopping:
                if cancel_requested and not self._handed_off:
                    self._download_status.set_text('已取消。未执行安装。')
                self._cancel_button.set_visibility(False)
                self._check_button.enable()

    def _show_summary(self, channel: str) -> None:
        candidate = self._releases.get(channel)
        if self._busy() or candidate is None:
            return
        self._check_button.disable()
        self._task = asyncio.create_task(self._load_summary(candidate))

    async def _load_summary(self, candidate: update_checker.ReleaseCandidate) -> None:
        try:
            self._summary_title.set_text(f'{_CHANNEL_NAMES[candidate.channel]} {candidate.tag} 更新摘要')
            self._summary_text.set_text('正在读取更新摘要…')
            self._dialog.open()
            text = self._summary_cache.get(candidate)
            if text is None:
                try:
                    summary = await _fetch_release_summary(candidate)
                except (aiohttp.ClientError, OSError, ValueError, RecursionError):
                    text = '读取本版更新摘要失败，请重新检查更新或稍后重试。'
                else:
                    text = '本版未提供可用的更新摘要。' if summary is None else summary
                    if summary is not None:
                        self._summary_cache[candidate] = summary
            if not self._stopping:
                self._summary_text.set_text(text)
        finally:
            if not self._stopping:
                self._check_button.enable()
