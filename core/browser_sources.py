"""Browser observations for the interactive user. Never run as a service account."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import stat
import winreg as reg
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Reading:
    title: str
    value: str
    fingerprint: str
    available: bool
    route: str
    backup: dict = field(default_factory=dict)


_IE = r'Software\Microsoft\Internet Explorer\SearchScopes'
_GUID = re.compile(r'\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}')
_BROWSERS = {'chrome': ('Chrome', r'Google\Chrome'), 'edge': ('Edge', r'Microsoft\Edge')}
_ERRORS = (OSError, ValueError, TypeError, AttributeError, RecursionError, sqlite3.Error, OverflowError)
_MISSING = '未设置'


def _digest(data):
    return hashlib.sha256(json.dumps(data, ensure_ascii=True, sort_keys=True, default=str).encode()).hexdigest()


def _read(title, route, raw=None, value=None, backup=None):
    return Reading(title, value or _MISSING, _digest(raw), True, route, backup or {})


def _unknown(title, route):
    return Reading(title, '暂不可读取或无法确认', '', False, route)


def _domain(url):
    # Never render URL arguments, local paths, account names or arbitrary labels.
    try:
        parsed = urlsplit(url or '')
        if parsed.scheme in ('http', 'https') and parsed.hostname:
            name = parsed.hostname.encode('idna').decode('ascii')
            if re.fullmatch(r'[a-zA-Z0-9.-]{1,253}', name):
                return name
    except (ValueError, UnicodeError, TypeError, AttributeError):
        pass
    return '自定义地址'


def _value(key, name):
    try:
        return reg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def _items(key, children=False):
    # Enum errors must not turn an inaccessible registry key into an empty one.
    count = reg.QueryInfoKey(key)[0 if children else 1]
    getter = reg.EnumKey if children else reg.EnumValue
    return [getter(key, i) for i in range(count)]


def _association(suffix):
    title = f'{suffix.upper()} 默认浏览器'
    root = (r'Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts' if suffix.startswith('.')
            else r'Software\Microsoft\Windows\Shell\Associations\UrlAssociations')
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, root + '\\' + suffix + r'\UserChoice') as key:
            prog = _value(key, 'ProgId')
            if not prog:
                return _unknown(title, 'apps')
            names = {'chromehtml': 'Google Chrome', 'msedgehtm': 'Microsoft Edge',
                     'firefoxurl': 'Firefox', 'firefoxhtml': 'Firefox', 'bravehtml': 'Brave'}
            return _read(title, 'apps', prog, names.get(prog.lower(), '其他应用'))
    except FileNotFoundError:
        return _read(title, 'apps')
    except _ERRORS:
        return _unknown(title, 'apps')


def _provider(key, guid):
    if not isinstance(guid, str) or not _GUID.fullmatch(guid):
        return None
    try:
        with reg.OpenKey(key, guid) as child:
            return (_value(child, 'DisplayName'), _value(child, 'URL'))
    except FileNotFoundError:
        return None


def _safe_template(url):
    return (isinstance(url, str) and url.lower().startswith('https://')
            and _domain(url) != '自定义地址' and not urlsplit(url).username
            and '{searchTerms}' in url and not re.search(r'[\x00-\x20\\]', url))


def _ie_read(key):
    guid = _value(key, 'DefaultScope')
    provider = _provider(key, guid)
    backup = {}
    value = '提供商无法识别' if guid else None
    if provider and isinstance(provider[1], str):
        url = provider[1]
        value = _domain(url)
        if re.search(r'[?&](?:tn|channel|affiliate|partner)=', url, re.I):
            value += '（含渠道参数）'
        if _safe_template(url):
            backup = {'guid': guid, 'provider': _digest(provider)}
    return _read('系统搜索提供商（IE）', 'ie', (guid, provider) if guid else None, value, backup)


def _ie(result):
    default, scopes = '系统搜索提供商（IE）', 'IE 搜索提供商列表'
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, _IE) as key:
            result['ie:default'] = _ie_read(key)
            providers = {g: _provider(key, g) for g in _items(key, True)}
            result['ie:scopes'] = _read(scopes, 'ie', providers or None,
                                        f'{len(providers)} 个提供商' if providers else None)
    except FileNotFoundError:
        result['ie:default'] = _read(default, 'ie')
        result['ie:scopes'] = _read(scopes, 'ie')
    except _ERRORS:
        result.setdefault('ie:default', _unknown(default, 'ie'))
        result['ie:scopes'] = _unknown(scopes, 'ie')


_POLICY = ('defaultsearchprovider', 'homepage', 'restoreonstartup', 'newtabpage',
           'showhomebutton', 'managedsearchengines', 'extensioninstallforcelist', 'extensionsettings')


def _policy(hive, path, title, route):
    try:
        with reg.OpenKey(hive, path, 0, reg.KEY_READ | reg.KEY_WOW64_64KEY) as key:
            data = {n: (v, t) for n, v, t in _items(key) if n.lower().startswith(_POLICY)}
            for child in _items(key, True):
                if child.lower().startswith(_POLICY):
                    with reg.OpenKey(key, child) as sub:
                        data[child + "/"] = sorted(_items(sub))
            value = f'{len(data)} 项相关策略' if data else None
            return _read(title, route, data or None, value)
    except FileNotFoundError:
        return _read(title, route)
    except _ERRORS:
        return _unknown(title, route)


def _exists(path, directory=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (getattr(info, 'st_file_attributes', 0) & (0x400 | 0x1000 | 0x40000 | 0x400000)
            or not (stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode)):
        raise ValueError('unsafe path')
    return True


def _load(path):
    if not _exists(path):
        return {}
    with path.open('rb') as stream:
        data = stream.read(32 * 1024 * 1024 + 1)
    if len(data) > 32 * 1024 * 1024:
        raise ValueError('preferences too large')
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise ValueError('bad preferences')
    return obj


def _keyword(path, selector):
    # Immutable mode avoids creating SQLite journal/shm files in a live profile.
    if not _exists(path):
        return None
    def stamp():
        if any(_exists(path.with_name(path.name + s)) and path.with_name(path.name + s).stat().st_size
               for s in ('-wal', '-journal')):
            raise ValueError('pending database transaction')
        s = path.stat()
        return s.st_ino, s.st_mtime_ns, s.st_size
    before = stamp()
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True, timeout=0)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        budget = iter(range(500))
        db.set_progress_handler(lambda: next(budget, None) is None, 1000)
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'keywords' not in tables:
            return None
        columns = {r[1] for r in db.execute('PRAGMA table_info(keywords)')}
        guid = selector.get('guid') or selector.get('synced_guid') or selector.get('sync_guid')
        ident = selector.get('id') or selector.get('ID')
        if not (guid or ident) and 'meta' in tables:
            row = db.execute("SELECT value FROM meta WHERE key='Default Search Provider ID'").fetchone()
            ident = row and row[0]
        if guid and 'sync_guid' in columns:
            where, param = 'sync_guid = ? COLLATE NOCASE', guid
        elif ident and 'id' in columns:
            where, param = 'id = ?', ident
        else:
            return None
        fields = [k for k in ('url', 'keyword', 'short_name', 'suggest_url', 'search_url_post_params')
                  if k in columns]
        if 'url' not in fields:
            raise ValueError('unknown keywords schema')
        row = db.execute('SELECT ' + ','.join(fields) + ' FROM keywords WHERE ' + where + ' LIMIT 1',
                         (param,)).fetchone()
    if stamp() != before:
        raise ValueError('database changed')
    return dict(zip(fields, row)) if row else None


def _search(folder, prefs, title, route, result, prefix):
    sources = []
    selector = {}
    template = {}
    for obj in prefs:
        provider = dict(obj.get('default_search_provider') or {})
        for name in ('default_search_provider_guid', 'synced_default_search_provider_guid'):
            if obj.get(name):
                provider['guid'] = obj[name]
        data = obj.get('default_search_provider_data') or {}
        current = data.get('template_url_data') or data
        for item in (provider, current):
            part = {k: item[k] for k in ('guid', 'synced_guid', 'sync_guid', 'id', 'ID', 'url',
                    'search_url', 'keyword', 'short_name', 'suggest_url', 'search_url_post_params',
                    'enabled', 'prepopulate_id') if k in item}
            if part:
                sources.append(part)
                selector.update(part)
                if part.get('url') or part.get('search_url'):
                    template = part
    url = template.get('url') or template.get('search_url')
    def summary(address):
        return 'Google' if address.startswith('{google:baseURL}') else _domain(address)

    # Preferences and the keyword database have independent availability and fingerprints.
    db_key, db_title = prefix + ':keyword', title + '（数据库）'
    try:
        keyword = _keyword(folder / 'Web Data', selector)
    except _ERRORS:
        keyword = None
        if url:
            result[db_key] = _unknown(db_title, route)
    if keyword and keyword.get('url'):
        if url:
            result[db_key] = _read(db_title, route, keyword, summary(keyword['url']))
        else:
            url = keyword['url']
            sources.append(keyword)
    return _read(title, route, sources, summary(url)) if url else _unknown(title, route)


def _profile(result, browser, folder, label):
    prefix = browser + ':' + _digest(folder.name.casefold())[:24]
    title = f'{_BROWSERS[browser][0]} · {label}'
    search, home = title + ' · 搜索引擎', title + ' · 主页和启动页'
    sr, hr = browser + ':search', browser + ':home'
    try:
        files = [folder / 'Preferences', folder / 'Secure Preferences']
        prefs = [_load(p) for p in files]
        if not prefs[0]:
            raise ValueError('missing preferences')
        settings = {}
        for obj in prefs:
            settings.update({k: obj[k] for k in ('homepage', 'homepage_is_newtabpage') if k in obj})
            session = obj.get('session', {})
            settings.update({k: session[k] for k in ('restore_on_startup', 'startup_urls') if k in session})
        urls = settings.get('startup_urls') or []
        value = ('新标签页' if settings.get('homepage_is_newtabpage', not settings.get('homepage'))
                 else _domain(settings.get('homepage')))
        if urls:
            value += f'，{len(urls)} 个启动地址'
        result[prefix + ':home'] = _read(home, hr, settings or None, value if settings else None)
        result[prefix + ':search'] = _search(folder, prefs, search, sr, result, prefix)
    except _ERRORS:
        result.setdefault(prefix + ':home', _unknown(home, hr))
        result[prefix + ':search'] = _unknown(search, sr)


def _profiles(result, browser, root):
    key, route = browser + ':profiles', browser + ':search'
    title = _BROWSERS[browser][0] + ' · 配置目录'
    try:
        if not _exists(root, True):
            result[key] = _read(title, route)
            return
        listed = _load(root / 'Local State').get('profile', {}).get('info_cache', {})
        folders = []
        for item in root.iterdir():
            known = re.fullmatch(r'Default|Profile [0-9]+|Guest Profile|System Profile', item.name)
            if (known or item.name in listed) and _exists(item, True):
                folders.append((item, bool(known)))
        names = sorted(p.name.casefold() for p, _ in folders)
        result[key] = _read(title, route, names or None, f'{len(names)} 个配置' if names else None)
        for folder, known in folders:
            label = folder.name if known else '配置 ' + _digest(folder.name.casefold())[:6]
            _profile(result, browser, folder, label)
    except _ERRORS:
        result[key] = _unknown(title, route)


_LINK = re.compile(r'chrome|edge|firefox|brave|vivaldi|opera|chromium|浏览器', re.I)
_TARGET = re.compile(rb'(?:chrome|msedge|firefox|brave|vivaldi|opera|chromium)\.exe', re.I)


def _shortcuts(folder, title):
    # Hash the link itself. Do not resolve a potentially remote target through COM.
    try:
        links = {}
        if _exists(folder, True):
            for path in folder.iterdir():
                if path.suffix.lower() != '.lnk' or not _exists(path):
                    continue
                with path.open('rb') as stream:
                    data = stream.read(1024 * 1024 + 1)
                if len(data) > 1024 * 1024:
                    raise ValueError('link too large')
                if _LINK.search(path.stem) or _TARGET.search(data.replace(b'\0', b'')):
                    links[path.name.casefold()] = hashlib.sha256(data).hexdigest()
        return _read(title, 'shortcuts', links or None, f'{len(links)} 个快捷方式' if links else None)
    except _ERRORS:
        return _unknown(title, 'shortcuts')


def scan() -> dict[str, Reading]:
    result = {'assoc:' + s: _association(s) for s in ('http', 'https', '.htm', '.html')}
    _ie(result)
    for browser, (name, vendor) in _BROWSERS.items():
        for scope, hive, label in [('user', reg.HKEY_CURRENT_USER, '用户'), ('machine', reg.HKEY_LOCAL_MACHINE, '计算机')]:
            for kind, suffix, text in [('required', '', '强制'), ('recommended', r'\Recommended', '推荐')]:
                path = 'Software\\Policies\\' + vendor + suffix
                key = f'{browser}:policy:{scope}:{kind}'
                result[key] = _policy(hive, path, f'{name} · {label}{text}策略', browser + ':policy')
    # Use known folders, including redirected desktops, rather than user-controlled paths.
    try:
        from win32com.shell import shell
    except ImportError:
        shell = None

    def known(csidl):
        if shell is None:
            raise OSError('known folders unavailable')
        value = shell.SHGetFolderPath(0, csidl, None, 0)
        if not value or value.startswith('\\\\') or not Path(value).is_absolute():
            raise ValueError('not a local folder')
        return Path(value)

    for browser, (name, vendor) in _BROWSERS.items():
        try:
            root = known(28) / vendor / 'User Data'
        except Exception:  # pywintypes.com_error
            result[browser + ':profiles'] = _unknown(name + ' · 配置目录', browser + ':search')
        else:
            _profiles(result, browser, root)
    for key, label, csidl, tail in [('desktop', '桌面', 16, ''), ('public', '公共桌面', 25, ''),
                                    ('programs', '开始菜单', 2, ''), ('common', '公共开始菜单', 23, ''),
                                    ('taskbar', '任务栏', 26, r'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar')]:
        title = label + ' · 浏览器快捷方式'
        try:
            folder = known(csidl) / tail
        except Exception:
            reading = _unknown(title, 'shortcuts')
        else:
            reading = _shortcuts(folder, title)
        result['links:' + key] = reading
    return result


_HELP = {'apps': '请打开 Windows 设置 → 应用 → 默认应用，选择浏览器，核对 HTTP、HTTPS、.htm 和 .html。',
         'ie': '请在 Internet 选项 → 程序 → 管理加载项 → 搜索提供程序中核对；新版 Windows 可能不提供此入口。',
         'shortcuts': '请右键浏览器快捷方式 → 属性，核对目标和附加网址；如有异常，请用可信安装目录重新创建。'}
for _name in ('chrome', 'edge'):
    _HELP[_name + ':search'] = f'请在对应配置的浏览器地址栏打开 {_name}://settings/search 核对搜索引擎。'
    _HELP[_name + ':policy'] = f'请在浏览器打开 {_name}://policy 核对策略及来源，受管理设备请联系管理员。'
_HELP['chrome:home'] = '请在 Chrome 的设置 → 外观、启动时，核对主页和启动页面。'
_HELP['edge:home'] = '请在 Edge 设置 → 开始、主页和新建标签页中核对。'


def repair(key: str, baseline: dict, current: dict) -> str:
    """Never launch executables or write protected browser preferences/UserChoice."""
    if key != 'ie:default':
        return _HELP.get(current.get('route'), '请在系统或浏览器设置中手动核对。')
    backup = baseline.get('backup') or {}
    guid = backup.get('guid') if isinstance(backup, dict) else None
    if not (baseline.get('available') and current.get('available') and isinstance(guid, str)
            and _GUID.fullmatch(guid)):
        return '没有可安全恢复的原提供商。' + _HELP['ie']
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, _IE, 0, reg.KEY_READ | reg.KEY_SET_VALUE) as root:
            provider = _provider(root, guid)
            if (not provider or _digest(provider) != backup.get('provider')
                    or _digest((guid, provider)) != baseline.get('fingerprint')):
                return '原搜索提供商已变化或不存在，未恢复。' + _HELP['ie']
            if not _safe_template(provider[1]):
                return '原搜索地址无法安全核实，未恢复。'
            live = _ie_read(root)
            if live.fingerprint != current.get('fingerprint'):
                return '当前设置已变化，请重新检测。'
            if live.fingerprint == baseline.get('fingerprint'):
                return '当前设置已与原设置一致。'
            reg.SetValueEx(root, 'DefaultScope', 0, reg.REG_SZ, guid)
            if _ie_read(root).fingerprint == baseline.get('fingerprint'):
                return '已恢复 IE 默认搜索提供商并复核。'
            return '写入后复核未通过，请重新检测。'
    except _ERRORS:
        return '无法访问或复核 IE 搜索设置，请重新检测。'
