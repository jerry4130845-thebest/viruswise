"""Read-only NiceGUI About and release summary panel."""
import asyncio
import json
import webbrowser
from collections.abc import Callable
from urllib.parse import urlsplit

import aiohttp
from nicegui import app, ui
from yarl import URL

from utils import update_checker
from versions import CURRENT_VERSION

_REPOSITORY_URL = f'https://github.com/{update_checker.REPOSITORY}'
_RELEASE_API = f'https://api.github.com/repos/{update_checker.REPOSITORY}/releases/tags'
_BILIBILI_URL = 'https://space.bilibili.com/435616692'
_ASSET_HOSTS = {'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}
_INFO_LIMIT = 64 * 1024
_METADATA_LIMIT = 2 * 1024 * 1024


async def _read_limited(response: aiohttp.ClientResponse, limit: int) -> bytes:
    if response.content_length is not None and response.content_length > limit:
        raise ValueError('Release response exceeds size limit')
    data = bytearray()
    async for chunk in response.content.iter_chunked(8192):
        if len(data) + len(chunk) > limit:
            raise ValueError('Release response exceeds size limit')
        data.extend(chunk)
    return bytes(data)


def _info_asset_size(release: object, tag: str, download_url: str) -> int | None:
    if (not isinstance(release, dict) or release.get('tag_name') != tag
            or release.get('draft') is not False or release.get('prerelease') is not False
            or not isinstance(release.get('assets'), list)):
        raise ValueError('Invalid tagged Release metadata')
    matches = [asset for asset in release['assets']
               if isinstance(asset, dict) and asset.get('name') == 'info.txt']
    if not matches:
        return None
    asset = matches[0]
    size = asset.get('size')
    if (len(matches) != 1 or asset.get('state') != 'uploaded'
            or asset.get('browser_download_url') != download_url
            or type(size) is not int or not 0 < size <= _INFO_LIMIT):
        raise ValueError('Invalid info.txt metadata')
    return size


def _validated_asset_redirect(location: str) -> URL:
    if not location.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in location):
        raise ValueError('Invalid GitHub asset redirect')
    target = urlsplit(location)
    if (target.scheme != 'https' or target.netloc not in _ASSET_HOSTS
            or not target.path.startswith('/github-production-release-asset-')
            or target.fragment):
        raise ValueError('Unexpected GitHub asset redirect')
    return URL(location, encoded=True)


async def _read_text_asset(response: aiohttp.ClientResponse, size: int) -> str:
    if response.status != 200 or response.content_type not in ('text/plain', 'application/octet-stream'):
        raise ValueError('Unexpected info.txt response')
    data = await _read_limited(response, size)
    if len(data) != size:
        raise ValueError('info.txt did not match its declared size')
    text = data.decode('utf-8-sig')
    if not text.strip() or any(ord(c) < 32 and c not in '\r\n\t' for c in text):
        raise ValueError('info.txt is not readable UTF-8 text')
    return text


async def _fetch_release_summary(version: str) -> str | None:
    # Resolve only the checked version, never the current /latest result again.
    update_checker.parse_version(version)
    tag = f'V{version}'
    download_url = f'{update_checker.RELEASES_URL}/download/{tag}/info.txt'
    api_headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}
    async with asyncio.timeout(12):
        async with aiohttp.ClientSession(headers={'User-Agent': f'VirusWise/{CURRENT_VERSION}',
                                                   'Accept-Encoding': 'identity'},
                                         auto_decompress=False) as session:
            async with session.get(f'{_RELEASE_API}/{tag}', headers=api_headers,
                                   allow_redirects=False) as response:
                if response.status != 200:
                    raise ValueError('Could not fetch tagged Release metadata')
                release = json.loads(await _read_limited(response, _METADATA_LIMIT))
            size = _info_asset_size(release, tag, download_url)
            if size is None:
                return None
            async with session.get(download_url, allow_redirects=False) as response:
                if response.status not in (301, 302, 303, 307, 308):
                    return await _read_text_asset(response, size)
                redirect = _validated_asset_redirect(response.headers.get('Location', ''))
            async with session.get(redirect, allow_redirects=False) as response:
                return await _read_text_asset(response, size)


class AboutPanel:
    """Build in the current NiceGUI slot; report confirmed badge state via on_update."""

    def __init__(self, *, on_update: Callable[[bool], None]) -> None:
        self._on_update = on_update
        self._stopping = False
        self._timer = None
        self._task: asyncio.Task | None = None
        self._version = ''
        self._summary_cache: tuple[str, str] | None = None
        with ui.card().classes('vw-card w-full gap-3'):
            ui.label('关于 VirusWise').classes('text-lg font-semibold')
            ui.label(f'当前版本：{CURRENT_VERSION}').classes('vw-muted')
            with ui.row().classes('items-center gap-2 flex-wrap'):
                self._external_button('GitHub 项目主页', _REPOSITORY_URL)
                self._external_button('B 站空间', _BILIBILI_URL)
            ui.separator()
            ui.label('检查更新').classes('text-base font-semibold')
            ui.label('通过 GitHub 检查正式版本，仅显示更新摘要，不下载或安装更新包。').classes('vw-muted text-sm')
            with ui.row().classes('items-center gap-2 flex-wrap'):
                self._check_button = ui.button('检查更新', icon='update', on_click=self._manual_check).props('no-caps rounded')
                self._summary_button = ui.button('查看更新摘要', on_click=self._show_summary).props('no-caps flat rounded')
                self._summary_button.set_visibility(False)
            self._status = ui.label('尚未检查。').classes('vw-muted text-sm').props('role=status')
        with ui.dialog() as self._dialog, ui.card().classes('vw-card w-[40rem] max-w-full gap-3'):
            self._summary_title = ui.label().classes('text-lg font-semibold')
            self._summary_text = ui.label().classes('w-full overflow-y-auto').style(
                'white-space: pre-wrap; overflow-wrap: anywhere; max-height: 55vh; user-select: text')
            ui.button('关闭', on_click=self._dialog.close).props('no-caps flat rounded')

    @staticmethod
    def _external_button(label: str, url: str) -> None:
        async def open_url() -> None:
            try:
                if await asyncio.to_thread(webbrowser.open, url):
                    return
            except (OSError, webbrowser.Error):
                pass
            ui.notify('无法打开默认浏览器。', type='warning')

        ui.button(label, icon='open_in_new', on_click=open_url).props('no-caps flat rounded')

    def start_background(self) -> None:
        """Opt into an immediate non-forced check followed by normal interval checks."""
        if not self._stopping and self._timer is None:
            self._timer = app.timer(update_checker.UPDATE_CHECK_INTERVAL, self._background_check)

    async def shutdown(self) -> None:
        """Stop scheduling checks and prevent in-flight work from updating the UI."""
        self._stopping = True
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    def _manual_check(self) -> None:
        self._start_check(force=True)

    def _background_check(self) -> None:
        self._start_check(force=False)

    def _start_check(self, *, force: bool) -> None:
        if self._stopping or (self._task is not None and not self._task.done()):
            return
        self._check_button.disable()
        self._summary_button.disable()
        if force:
            self._status.set_text('正在检查更新…')
        self._task = asyncio.create_task(self._check(force=force))

    async def _check(self, *, force: bool) -> None:
        try:
            # The existing synchronous checker owns version comparison and persisted throttling.
            result = await asyncio.to_thread(update_checker.check_for_updates, force=force)
            if self._stopping or result.status == 'skipped':
                return
            if result.status == 'available':
                self._version = result.latest_version
                self._summary_button.set_visibility(True)
                self._status.set_text(f'发现新版本 V{self._version}。')
                self._on_update(True)
                if force:
                    await self._load_summary(self._version)
            elif result.status in ('up_to_date', 'no_release'):
                self._version = ''
                self._summary_button.set_visibility(False)
                self._status.set_text(result.message or '当前已是最新版本。')
                self._on_update(False)
            else:
                self._status.set_text(result.message or '检查更新失败，请稍后重试。')
        finally:
            if not self._stopping:
                self._check_button.enable()
                self._summary_button.enable()

    def _show_summary(self) -> None:
        if self._stopping or not self._version or (self._task is not None and not self._task.done()):
            return
        # Let the user retry after a read failure; do not fetch again on reopen after success.
        self._check_button.disable()
        self._summary_button.disable()
        self._task = asyncio.create_task(self._load_from_button(self._version))

    async def _load_from_button(self, version: str) -> None:
        try:
            await self._load_summary(version)
        finally:
            if not self._stopping:
                self._check_button.enable()
                self._summary_button.enable()

    async def _load_summary(self, version: str) -> None:
        self._summary_title.set_text(f'V{version} 更新摘要')
        self._summary_text.set_text('正在读取更新摘要…')
        self._dialog.open()
        if self._summary_cache is not None and self._summary_cache[0] == version:
            self._summary_text.set_text(self._summary_cache[1])
            return
        try:
            summary = await _fetch_release_summary(version)
        except (aiohttp.ClientError, OSError, ValueError):
            text = '读取本版更新摘要失败，请稍后重试。'
        else:
            text = '本版未提供更新摘要' if summary is None else summary
            if summary is not None:
                self._summary_cache = (version, text)
        if not self._stopping:
            self._summary_text.set_text(text)
