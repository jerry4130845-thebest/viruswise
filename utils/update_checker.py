# 文件作用：update checker：属于工具模块，提供本文件相关的功能。
"""Discover stable and preview GitHub releases without downloading packages."""
from dataclasses import dataclass, replace
import json
import math
import re
import time

import requests

from utils.config import UPDATE_CHECK_INTERVAL, claim_update_check
from utils.updater import MAX_PACKAGE_BYTES
from versions import CURRENT_CHANNEL, CURRENT_VERSION

REPOSITORY = "jerry4130845-thebest/viruswise"
RELEASES_URL = f"https://github.com/{REPOSITORY}/releases"
RELEASE_API = f"https://api.github.com/repos/{REPOSITORY}/releases"
LATEST_RELEASE_API = f"{RELEASE_API}/latest"
PREVIEW_QUERY_LIMIT = 30
PREVIEW_RELEASES_API = f"{RELEASE_API}?per_page={PREVIEW_QUERY_LIMIT}&page=1"
MAX_METADATA_BYTES = 2 * 1024 * 1024
MAX_SUMMARY_BYTES = 64 * 1024
GITHUB_API_HEADERS = {"Accept": "application/vnd.github+json",
                      "X-GitHub-Api-Version": "2022-11-28"}
_VERSION_PATTERN = re.compile(r"([0-9]+)[.]([0-9]+)[.]([0-9]+)")


_TAG_PATTERN = re.compile(r"[vV]([0-9]{1,10}[.][0-9]{1,10}[.][0-9]{1,10})(-preview)?")
_DIGEST_PATTERN = re.compile(r"sha256:([0-9a-fA-F]{64})")


# 说明：下面名为 UpdateAsset 的类负责实现本模块中的一项具体功能。
@dataclass(frozen=True)
class UpdateAsset:
    url: str
    size: int
    sha256: str


@dataclass(frozen=True)
class ReleaseAsset:
    asset_id: int
    name: str
    size: int
    sha256: str = ""

    @property
    def api_url(self) -> str:
        return f"{RELEASE_API}/assets/{self.asset_id}"


@dataclass(frozen=True)
class ReleaseCandidate:
    release_id: int
    tag: str
    version: str
    channel: str
    installer: ReleaseAsset | None = None
    summary: ReleaseAsset | None = None

    @property
    def release_url(self) -> str:
        return f"{RELEASES_URL}/tag/{self.tag}"


# The top-level fields still describe the stable check for existing callers.
@dataclass(frozen=True)
class UpdateCheckResult:
    status: str
    message: str = ""
    latest_version: str = ""
    release_url: str = RELEASES_URL
    checked_at: float | None = None
    asset: UpdateAsset | None = None
    release: ReleaseCandidate | None = None
    preview: "UpdateCheckResult | None" = None


# 说明：下面名为 parse version 的函数负责实现本模块中的一项具体功能。
def parse_version(version):
    """Compare integer triples, not floats or lexicographic strings."""
    if not isinstance(version, str):
        raise ValueError("Version must be a three-component string")
    match = _VERSION_PATTERN.fullmatch(version)
    if match is None:
        raise ValueError("Version must have exactly three numeric components")
    return tuple(int(part) for part in match.groups())


# 说明：下面名为 seconds until update check 的函数负责实现本模块中的一项具体功能。
def seconds_until_update_check(last_checked_at, *, now=None):
    now = time.time() if now is None else now
    if (isinstance(last_checked_at, bool)
            or not isinstance(last_checked_at, (int, float))
            or not math.isfinite(last_checked_at)
            or last_checked_at <= 0 or last_checked_at > now):
        return 0
    return max(0, UPDATE_CHECK_INTERVAL - (now - last_checked_at))


# 说明：下面名为 auto update asset 的函数负责实现本模块中的一项具体功能。
def _auto_update_asset(release, tag):
    assets = release.get("assets")
    name = f"VirusWise-{tag}.zip"
    if not isinstance(assets, list):
        return None
    matches = [asset for asset in assets if isinstance(asset, dict) and asset.get("name") == name]
    if len(matches) != 1:
        return None
    asset = matches[0]
    url = f"{RELEASES_URL}/download/{tag}/{name}"
    size = asset.get("size")
    digest = asset.get("digest")
    if (asset.get("state") != "uploaded"
            or type(size) is not int or not 0 < size <= MAX_PACKAGE_BYTES
            or asset.get("browser_download_url") != url
            or not isinstance(digest, str)):
        return None
    match = _DIGEST_PATTERN.fullmatch(digest)
    return UpdateAsset(url, size, match[1].lower()) if match else None


def _release_asset(release: dict, tag: str, name: str, limit: int) -> ReleaseAsset | None:
    assets = release.get("assets")
    if not isinstance(assets, list):
        return None
    matches = [asset for asset in assets if isinstance(asset, dict) and asset.get("name") == name]
    if len(matches) != 1:
        return None
    asset = matches[0]
    asset_id, size = asset.get("id"), asset.get("size")
    if (type(asset_id) is not int or asset_id <= 0
            or asset.get("state") != "uploaded"
            or type(size) is not int or not 0 < size <= limit
            or asset.get("browser_download_url") != f"{RELEASES_URL}/download/{tag}/{name}"):
        return None
    digest = asset.get("digest")
    if digest is None:  # Legacy GitHub assets may not include a digest.
        return ReleaseAsset(asset_id, name, size)
    match = _DIGEST_PATTERN.fullmatch(digest) if isinstance(digest, str) else None
    return ReleaseAsset(asset_id, name, size, match[1].lower()) if match else None


def release_candidate(release: object, channel: str) -> ReleaseCandidate | None:
    """Parse one fixed-repository Release; never use URLs supplied for navigation."""
    if (not isinstance(release, dict) or release.get("draft") is not False
            or release.get("prerelease") is not (channel == "preview")):
        return None
    if channel == "preview":
        published = release.get("published_at")
        if not isinstance(published, str) or not published.strip():
            return None
    release_id = release.get("id")
    tag = release.get("tag_name")
    match = _TAG_PATTERN.fullmatch(tag) if isinstance(tag, str) else None
    if (type(release_id) is not int or release_id <= 0 or match is None
            or bool(match[2]) != (channel == "preview")):
        return None
    version = match[1]
    suffix = "_preview" if channel == "preview" else ""
    installer = _release_asset(release, tag, f"viruswise_installer_v{version}{suffix}.exe", MAX_PACKAGE_BYTES)
    summary = _release_asset(release, tag, "update.txt", MAX_SUMMARY_BYTES)
    if installer is not None and summary is not None and installer.asset_id == summary.asset_id:
        installer = summary = None
    return ReleaseCandidate(release_id, tag, version, channel, installer, summary)


def _version_key(version: str, channel: str) -> tuple:
    return (*parse_version(version), channel == "stable")


def _candidate_result(candidate: ReleaseCandidate, asset: UpdateAsset | None = None) -> UpdateCheckResult:
    available = _version_key(candidate.version, candidate.channel) > _version_key(CURRENT_VERSION, CURRENT_CHANNEL)
    return UpdateCheckResult("available" if available else "up_to_date", latest_version=candidate.version,
                             release_url=candidate.release_url, asset=asset if available else None,
                             release=candidate if available else None)


def _fetch_api(url: str):
    deadline = time.monotonic() + 15
    with requests.get(url, headers={**GITHUB_API_HEADERS, "User-Agent": f"VirusWise/{CURRENT_VERSION}",
                                   "Accept-Encoding": "identity"}, stream=True,
                      allow_redirects=False, timeout=(5, 10)) as response:
        if response.status_code in (403, 404, 429):
            return response.status_code, None
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("Unexpected GitHub API status")
        if int(response.headers.get("Content-Length", 0)) > MAX_METADATA_BYTES:
            raise ValueError("Release metadata exceeds size limit")
        data = bytearray()
        for chunk in response.iter_content(8192):
            if time.monotonic() > deadline:
                raise requests.Timeout()
            if len(data) + len(chunk) > MAX_METADATA_BYTES:
                raise ValueError("Release metadata exceeds size limit")
            data.extend(chunk)
        return response.status_code, json.loads(data)


def _api_status(status, missing_message):
    if status == 404:
        return UpdateCheckResult("no_release", missing_message)
    if status in (403, 429):
        return UpdateCheckResult("error", "GitHub 拒绝了请求或触发访问频率限制，请稍后手动重试。")
    return None


def _fetch_latest_release():
    status, release = _fetch_api(LATEST_RELEASE_API)
    error = _api_status(status, "仓库暂时没有可用的正式 Release，或当前无法访问。")
    if error is not None:
        return error
    if (not isinstance(release, dict) or release.get("draft") is not False
            or release.get("prerelease") is not False):
        raise ValueError("GitHub 返回的不是有效的正式 Release")
    tag = release.get("tag_name")
    match = _TAG_PATTERN.fullmatch(tag) if isinstance(tag, str) else None
    if match is None or match[2]:
        return UpdateCheckResult("unsupported_tag", "正式 Release 标签不符合 vx.y.z 格式。")
    candidate = release_candidate(release, "stable")
    if candidate is None:
        raise ValueError("正式 Release 缺少有效身份")
    return _candidate_result(candidate, _auto_update_asset(release, candidate.tag))


def _fetch_preview_release():
    # One bounded page; do not follow Link headers or accept draft releases.
    status, releases = _fetch_api(PREVIEW_RELEASES_API)
    error = _api_status(status, "仓库暂时没有可用的预览版 Release，或当前无法访问。")
    if error is not None:
        return error
    if not isinstance(releases, list) or len(releases) > PREVIEW_QUERY_LIMIT:
        raise ValueError("GitHub 返回的预览版 Release 列表无效")
    candidates = (release_candidate(release, "preview") for release in releases)
    candidate = max((candidate for candidate in candidates if candidate is not None),
                    key=lambda item: (parse_version(item.version), item.tag.startswith("v")), default=None)
    return _candidate_result(candidate) if candidate else UpdateCheckResult("no_release", "近期没有可用的预览版。")


def _check_channel(fetch):
    try:
        return fetch()
    except requests.Timeout:
        return UpdateCheckResult("error", "连接 GitHub 超时，请检查网络后手动重试。")
    except requests.RequestException:
        return UpdateCheckResult("error", "无法连接 GitHub，请稍后手动重试。")
    except (ValueError, RecursionError):
        return UpdateCheckResult("error", "GitHub 更新数据无效。")


def check_for_updates(*, force=False, path=None):
    try:
        claimed, checked_at = claim_update_check(force=force, path=path)
    except (OSError, UnicodeError, ValueError) as exc:
        return UpdateCheckResult("error", f"无法保存更新检查时间，未发送请求：{exc}")
    if not claimed:
        return UpdateCheckResult("skipped", checked_at=checked_at)
    stable = _check_channel(_fetch_latest_release)
    preview = _check_channel(_fetch_preview_release)
    return replace(stable, checked_at=checked_at, preview=preview)
