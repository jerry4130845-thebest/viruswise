"""File allowlists for cleanup_rules. Patterns match one full path component at a time."""
import ntpath
import os
import re
from ntpath import join


_PROFILE = r'Default|Guest Profile|System Profile|Profile [0-9]{1,6}'
_VERSION = r'[0-9]{1,4}(?:[.][0-9]{1,6}){1,3}'
_GUID = r'[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}'
_DUMP = ('Crashpad', 'reports', _GUID + r'[.]dmp')
_HASH = r'[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}'
_SLUG = r'[a-z0-9_@][a-z0-9_.+@-]{0,159}'
_JAVA = ('java.exe', 'javaw.exe', 'gradle.exe', 'gradlew.exe', 'idea64.exe', 'studio64.exe',
         'neoformruntime.exe', 'neoform-runtime.exe', 'nfrt.exe')
_CRX_UPDATERS = {
    'chrome': ('googleupdate.exe', 'googleupdater.exe', 'googleupdatecore.exe', 'googleupdatesetup.exe'),
    'edge': ('microsoftedgeupdate.exe', 'microsoftedgeupdatecore.exe', 'msedgeupdate.exe', 'msedgewebview2.exe'),
}
_NODE = ('node.exe', 'npm.exe', 'pnpm.exe', 'yarn.exe', 'bun.exe')
_OFFLINE = '仅估算已识别的离线数据块，可能包含未同步数据。需要清理时请在浏览器的「网站设置 → 所有网站」逐站核对后清除。'
_RELOAD = '后续可能需要重新下载，离线使用可能受影响。'
_DEBUG = '删除后无法用这些记录诊断旧故障。'
_SHADER = '下次游戏或图形程序启动时可能需要重新编译着色器，短时间卡顿。'


def _prefix(prefix, patterns):
    return tuple(prefix + p for p in patterns)


def _render_cache(cache, data):
    return cache + (('DawnWebGPUCache|DawnGraphiteCache', data),)


def _browsers(R, local, roaming, cache, data):
    graphics = ('ShaderCache|GrShaderCache|DawnCache|GraphiteDawnCache', data)
    profiles = _render_cache(cache, data)
    offline = ('Service Worker', 'CacheStorage', _HASH, _GUID, data)
    ext = ('Storage', 'ext', '[a-p]{32}', r'default|[a-f0-9]{32,64}')
    for key, title, folder, processes in (
            ('chrome', 'Google Chrome', 'Google/Chrome', ('chrome.exe',)),
            ('edge', 'Microsoft Edge', 'Microsoft/Edge', ('msedge.exe',)),
            ('chromium', 'Chromium', 'Chromium', ('chromium.exe', 'chrome.exe')),
            ('brave', 'Brave', 'BraveSoftware/Brave-Browser', ('brave.exe',)),
            ('vivaldi', 'Vivaldi', 'Vivaldi', ('vivaldi.exe',)),
            ('ego', 'Ego Lite', 'Citro Labs/ego lite', ('ego lite.exe', 'ego-lite.exe', 'ego.exe', 'chrome.exe')),
            ('quark', '夸克网盘', 'QuarkCloudDrive', ('quarkclouddrive.exe', 'quark.exe', 'quarkapp.exe'))):
        root = join(local, *folder.split('/'), 'User Data')
        yield R(key, title, root, _prefix((_PROFILE,), profiles) + (graphics,), processes, days=0,
                note='匹配标准、编号、访客和系统配置；不跟随外部缓存重定向。')
        yield R(key + '_extra', title + ' · 内嵌分区缓存', root,
                _prefix((_PROFILE,) + ext, cache), processes, default=False)
        yield R(key + '_dumps', title + ' · 崩溃转储', root, (_DUMP,), processes,
                default=False, impact=_DEBUG)
        yield R(key + '_offline', title + ' · 网站离线缓存', root, ((_PROFILE,) + offline,),
                processes, default=False, estimate=True, special=True, impact=_OFFLINE)
        # Chromium CrxCacheImpl installs completed files by digest and reconciles
        # missing entries on startup. Never delete metadata or pending downloads.
        crx_dir = 'extensions_crx_cache|component_crx_cache'
        unknown = r'[a-f0-9]{64}(?:[.]crx)?'
        if key in _CRX_UPDATERS:
            unknown = r'[a-f0-9]{64}[.]crx'
            yield R(key + '_crx_completed', title + ' · 已完成的组件及扩展下载缓存', root,
                    ((crx_dir, '[a-f0-9]{64}'),),
                    processes + _CRX_UPDATERS[key] + ('setup.exe', 'updater.exe'),
                    default=False, impact='仅移除按摘要落盘的缓存包，不进入已安装扩展目录。' + _RELOAD)
        yield R(key + '_crx', title + ' · 未核实的组件及扩展下载包', root,
                ((crx_dir, unknown),), processes, default=False, estimate=True,
                impact='安装或修复可能需要，仅统计下载包。')
    for key, folder in (('opera', 'Opera Stable'), ('opera_gx', 'Opera GX Stable')):
        for base, suffix in ((roaming, ''), (local, '_local')):
            yield R(key + suffix, folder + (' · 本地缓存' if suffix else ' · 漫游缓存'),
                    join(base, 'Opera Software', folder), profiles + (graphics,) + _prefix((_PROFILE,), profiles),
                    ('opera.exe', 'opera_autoupdate.exe'), days=0)
    for key, title, folder, processes in (
            ('code', 'VS Code', 'Code', ('code.exe', 'code - insiders.exe')),
            ('insiders', 'VS Code Insiders', 'Code - Insiders', ('code.exe', 'code - insiders.exe')),
            ('discord', 'Discord', 'discord', ('discord.exe', 'discordptb.exe')),
            ('discord_canary', 'Discord Canary', 'discordcanary', ('discordcanary.exe',)),
            ('slack', 'Slack', 'Slack', ('slack.exe',)),
            ('obsidian', 'Obsidian', 'obsidian', ('obsidian.exe',)),
            ('notion', 'Notion', 'Notion', ('notion.exe',)),
            ('spotify', 'Spotify', 'Spotify', ('spotify.exe',))):
        root = join(roaming, folder)
        patterns = profiles + (graphics,)
        if key in ('code', 'insiders'):
            patterns += (('CachedData', '[a-f0-9]{40}', r'[a-z0-9_.-]{1,128}[.]code'),)
            session = r'[0-9]{8}T[0-9]{6}'
            window = r'window[0-9]{1,5}'
            yield R(key + '_logs', title + ' · 旧会话日志', join(root, 'logs'),
                    ((session, r'(?:main|sharedprocess|ptyhost|telemetry|terminal|network-shared|fileWatcher)[.]log'),
                     (session, window, r'(?:renderer|network|window|views|workbench|remoteagent)[.]log'),
                     (session, window, 'exthost', r'(?:exthost|exthostTelemetry)[.]log')),
                    processes, 30, impact=_DEBUG)
            yield R(key + '_vsix', title + ' · 扩展下载包', join(root, 'CachedExtensionVSIXs'),
                    ((r'[a-z0-9-]+[.][a-z0-9_.-]+-' + _VERSION + r'(?:-win32-(?:x64|arm64))?(?:[.]vsix)?',),),
                    processes, default=False, impact=_RELOAD)
            yield R(key + '_offline', title + ' · 离线缓存', root, (offline,), processes,
                    default=False, estimate=True, special=True, impact=_OFFLINE)
        yield R(key, title, root, patterns, processes)
        yield R(key + '_dumps', title + ' · 崩溃转储', root, (_DUMP,), processes,
                default=False, impact=_DEBUG)


def _gradle(R, profile):
    standard = join(profile, '.gradle') if profile else ''
    home = os.environ.get('GRADLE_USER_HOME') or standard
    # Never promote an arbitrary environment path to a trusted deletion root.
    if not re.fullmatch(r'[a-zA-Z]:\\[^:]+', home) or ntpath.normpath(home) != home:
        home = ''
    custom = ntpath.normcase(home) != ntpath.normcase(standard)
    note = '自定义 Gradle 根仅估算。' if custom else ''
    warning = '下次构建可能需下载依赖、重新生成映射和反编译 Minecraft，离线构建可能失败。'
    # NeoForm CacheManager.restoreOutputsFromCache treats a missing output as a
    # miss, even with its marker present. Do not generalize to NeoGradle's output:
    # there, a missing file may indicate a successful job with no output.
    result = (r'(?:recompile|mergeWithSources|remapSrgClassesToOfficial|merge|rename|decompile|'
              r'inject|patch|stripClient|stripServer)_[a-f0-9]{40}_output[.](?:jar|zip)')
    yield R('gradle_neoform_outputs', 'Gradle · NeoForm 可重建中间结果',
            join(home, 'caches') if home else '', (('neoformruntime', 'intermediate_results', result),),
            _JAVA, default=False, estimate=custom, special=True, note=note,
            impact='仅匹配指定步骤的哈希输出，保留依赖包、索引与映射。' + warning)
    # Partial deletion of a transformed artifact or versioned cache can leave stale indexes.
    artifact = r'[a-z0-9_][a-z0-9_.+@-]{0,199}[.](?:jar|zip|bin|class|lzma|mapping|mappings|tsrg|tiny|patch|json|txt|dat|gz|pom|module)'
    for key, label, folder in (
            ('neo', 'NeoGradle 执行缓存', 'ng_execute'),
            ('neoform', 'NeoForm Runtime', 'neoformruntime'),
            ('minecraft', 'Minecraft 构建缓存', 'minecraft'),
            ('loom', 'Fabric Loom', 'fabric-loom'),
            ('modules', '依赖缓存', 'modules-2'),
            ('versions', '版本缓存', _VERSION),
            ('jars', 'JAR 转换缓存', 'jars-[0-9]{1,4}')):
        patterns = tuple((folder,) + (_SLUG,) * depth + (artifact,) for depth in range(8))
        if key == 'neo':
            patterns += ((folder, '[a-f0-9]{64}', 'output'),)
        elif key == 'neoform':
            # Keep the inventory disjoint even during a single-group rescan.
            patterns = (patterns[0], (folder, '(?!intermediate_results$)' + _SLUG, artifact),
                        (folder, 'intermediate_results', '(?!' + result + '$)' + artifact), *patterns[2:])
        yield R('gradle_' + key, 'Gradle · ' + label, join(home, 'caches') if home else '',
                patterns, _JAVA, days=0, default=False, estimate=True, special=key != 'jars',
                note=note, impact='仅估算已识别构建产物，保留依赖索引。' + warning)
    dist = 'gradle-' + _VERSION
    yield R('gradle_wrapper', 'Gradle · Wrapper 发行包', join(home, 'wrapper', 'dists') if home else '',
            ((dist + '-(?:bin|all)', '[a-z0-9]{16,32}', dist, 'lib', artifact),
             (dist + '-(?:bin|all)', '[a-z0-9]{16,32}', dist, 'lib', 'plugins', artifact),
             (dist + '-(?:bin|all)', '[a-z0-9]{16,32}', dist + r'-(?:bin|all)[.]zip')),
            _JAVA, default=False, estimate=True, special=True, note=note, impact='仅估算发行包。' + warning)
    for key, title, folder, pattern, age in (
            ('build', '构建结果', 'caches', ('build-cache-[0-9]{1,4}', r'[a-f0-9]{32}(?:[.]failed)?'), 7),
            ('logs', '旧守护进程日志', 'daemon', (_VERSION, r'daemon-[0-9]{1,10}[.]out[.]log'), 30),
            ('tmp', '临时构建文件', '.tmp', (r'gradle[0-9]{6,20}[.](?:tmp|bin)',), 7)):
        yield R('gradle_' + key, 'Gradle · ' + title, join(home, folder) if home else '', (pattern,),
                _JAVA, days=age, default=False, estimate=custom, note=note, special=key != 'logs',
                impact=_DEBUG if key == 'logs' else warning)


def _packages(R, local, profile):
    metadata = (r'v?[0-9]{1,3}', 'metadata|metadata-full', r'[a-z0-9.-]{1,128}', r'[a-z0-9_.-]{1,180}[.]json')
    yield R('pnpm_metadata', 'pnpm · 包元数据', join(local, 'pnpm-cache'),
            (metadata, metadata[:-1] + ('@[a-z0-9_-]{1,80}', metadata[-1])), _NODE,
            default=False, impact=_RELOAD)
    yield R('pnpm_store', 'pnpm · 包存储', join(local, 'pnpm', 'store'),
            (('v[0-9]{1,3}', 'files', '[a-f0-9]{2}', '[a-f0-9]{126}(?:-exec)?'),), _NODE,
            default=False, estimate=True, special=True, impact='仅估算部分包文件；如需清理请自行运行 pnpm store prune。')
    yield R('npm_logs', 'npm · 历史调试日志', join(local, 'npm-cache', '_logs'),
            ((r'[0-9]{4}(?:-[0-9]{2}){2}T[0-9]{2}(?:_[0-9]{2}){2}_[0-9]{3}Z-debug-[0-9]+[.]log',),),
            _NODE, days=30, impact=_DEBUG)
    yield R('pip_wheels', 'pip · Wheel 构建缓存', join(local, 'pip', 'Cache', 'wheels'),
            (('[0-9a-f]{2}',) * 3 + ('[0-9a-f]{50}', r'[a-z0-9_.+-]{1,200}[.]whl'),),
            ('pip.exe', 'pip3.exe', 'python.exe', 'pythonw.exe'), default=False, impact=_RELOAD)
    yield R('go_build', 'Go · 构建缓存', join(local, 'go-build'),
            (('[0-9a-f]{2}', '[0-9a-f]{64}-[ad]'),), ('go.exe', 'gopls.exe', 'compile.exe', 'link.exe'),
            default=False, impact='下次编译需重建缓存。')
    yield R('cargo', 'Rust · Cargo 下载包', join(profile, '.cargo', 'registry', 'cache') if profile else '',
            ((r'(?:index[.]crates[.]io|github[.]com)-[0-9a-f]{16}', r'[a-z0-9_-]{1,100}-' + _VERSION + r'[.]crate'),),
            ('cargo.exe', 'rustc.exe', 'rust-analyzer.exe'), default=False, special=True, impact=_RELOAD)
    yield R('maven', 'Maven · 本地仓库', join(profile, '.m2', 'repository') if profile else '',
            tuple((_SLUG,) * n + (r'[a-z0-9_.+-]{1,180}[.](?:jar|pom|aar|war)',) for n in range(3, 10)),
            _JAVA, default=False, special=True, estimate=True, impact='可能含手工安装的私有依赖，仅估算。')
    yield R('playwright', 'Playwright · 浏览器运行库', join(local, 'ms-playwright'),
            (('(?:chromium|chromium_headless_shell|firefox|webkit)-[0-9]{1,6}',
              'chrome-win(?:64)?|chrome-headless-shell-win(?:64)?|firefox|Playwright',
              r'[a-z0-9_.-]{1,100}[.](?:exe|dll|pak|bin|dat)'),), _NODE,
            default=False, special=True, estimate=True, impact='自动化测试可能依赖这些运行库，仅估算。')
    yield R('uv', 'uv · 下载与构建缓存', join(local, 'uv', 'cache'),
            tuple(('(?:wheels|sdists|built-wheels|archive)-v[0-9]{1,3}',) + (_SLUG,) * n +
                  (r'[a-z0-9_.+-]{1,180}[.](?:whl|zip|tar[.]gz|pyd|dll)',) for n in range(1, 6)),
            ('uv.exe', 'uvx.exe'), default=False, special=True, estimate=True, impact='仅估算；请使用 uv cache prune。')
    yield R('yarn', 'Yarn · 下载包', join(local, 'Yarn', 'Cache'),
            (('v[0-9]{1,3}', 'npm-[a-z0-9_.@-]{1,180}', r'[.]yarn-tarball[.]tgz'),), _NODE,
            default=False, estimate=True, impact='保留安装目录，仅估算已识别的归档包。')


def wechat_versions(found):
    """Uninstall metadata is advisory only; never authorize deletion from it."""
    import winreg
    installed = set()
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            for app in ("Weixin", "WeChat"):
                path = ntpath.normpath("Software/Microsoft/Windows/CurrentVersion/Uninstall/" + app)
                try:
                    with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view) as key:
                        version = winreg.QueryValueEx(key, "DisplayVersion")[0]
                except OSError:
                    continue
                if isinstance(version, str) and re.fullmatch(_VERSION, version):
                    installed.add(version)
    if len(installed) != 1:
        return ["安装版本无法唯一核实，全部保留。"]
    current = installed.pop()

    def number(value):
        parts = tuple(int(n) for n in value.split("."))
        return parts + (0,) * (4 - len(parts))

    info = ["登记安装版本 " + current]
    for version in sorted(found, key=number, reverse=True)[:8]:
        value = number(version)
        status = ("疑似待安装" if value > number(current) else "疑似历史补丁" if value < number(current)
                  else "可能用于修复或回滚")
        info.append(version + " · " + status)
    return info


def _applications(R, local, roaming, user, cache, data):
    wx = join(roaming, 'Tencent', 'xwechat')
    processes = ('weixin.exe', 'wechat.exe', 'wechatappex.exe', 'weixinappex.exe', 'wechatupdate.exe',
                 'weixinupdate.exe', 'wechatbrowser.exe', 'weixinbrowser.exe', 'wxwork.exe',
                 'wechatapp.exe', 'weixinapp.exe', 'wechatutility.exe', 'weixinutility.exe', 'wxplayer.exe')
    profiles = join(wx, 'radium', 'web', 'profiles')
    account = r'[a-z0-9_-]{1,96}'
    web_cache = _render_cache(cache, data)
    yield R('wechat', '微信 · 内置网页缓存', profiles, _prefix((account,), web_cache), processes, days=0,
            note='仅匹配 radium 网页缓存，不进入聊天记录、附件及小程序用户目录。')
    yield R('wechat_partitions', '微信 · 内嵌分区渲染缓存', profiles,
            _prefix((account, 'WebStorage', r'[0-9]{1,12}|' + _GUID + '|' + _HASH), web_cache),
            processes, default=False, impact='仅处理网页、代码与图形缓存，不清理离线存储。')
    yield R('wechat_offline', '微信 · 网站离线缓存', profiles,
            ((account, 'WebStorage', _SLUG, 'CacheStorage', _GUID, data),
             (account, 'WebStorage', _SLUG, 'CacheStorage', _HASH, _GUID, data)),
            processes, default=False, estimate=True, special=True, impact='仅估算离线资源，可能含未同步内容。')
    updates = r'[a-z0-9_.+-]{1,180}[.](?:exe|dll|zip|7z|pak|bin|dat|patch|cab|pdb)'
    for folder, label in (('patch', '更新补丁'), ('download', '更新下载包')):
        yield R('wechat_' + folder, '微信 · ' + label, join(wx, 'update', folder),
                tuple((_VERSION,) + (_SLUG,) * n + (updates,) for n in range(5)), processes,
                default=False, special=True, estimate=True, impact='版本对比仅供参考，更新及回滚资源只统计。')
    bcut = ('bcut.exe', 'bcuteditor.exe', 'bcut_service.exe')
    yield R('bcut_images', '必剪 · 封面与缩略图', join(roaming, 'BCUT', 'Cache'),
            (('Cover|montageThumbail', r'[a-f0-9-]{16,64}[.](?:png|jpe?g|webp)'),), bcut,
            default=False, estimate=True, impact='未核实草稿引用，仅估算。')
    yield R('bcut_analysis', '必剪 · 音频与语音分析', join(roaming, 'BCUT', 'Cache'),
            (('AudioData|asrAudio', r'[a-f0-9-]{16,64}[.](?:bin|dat|json|wav|pcm)'),), bcut,
            default=False, estimate=True, special=True, impact='可能影响剪辑草稿，仅估算。')
    for key, title, root, busy in (
            ('bcut_logs', '必剪', join(local, 'BCUT', 'log'), bcut),
            ('zoom_logs', 'Zoom', join(roaming, 'Zoom', 'logs'), ('zoom.exe', 'cpthost.exe'))):
        yield R(key, title + ' · 历史日志', root,
                ((r'(?:bcut|zoom|meeting)?[-_]?20[0-9]{2}[-_]?[0-9]{2}[-_]?[0-9]{2}(?:[-_0-9]{1,16})?[.]log',),),
                busy, 30, impact=_DEBUG)
    yield R('code_update', 'VS Code · 更新安装包', join(user, 'vscode-stable-user-x64') if user else '',
            ((r'CodeSetup-stable-[a-f0-9]{40}[.]exe',),), ('code.exe',), default=False, special=True,
            estimate=True, impact='更新状态未知，保留安装包。')


def _windows(R, local, windows, program_data):
    yield R('crash_dumps', 'Windows · 应用崩溃转储', join(local, 'CrashDumps'),
            ((r'[a-z0-9_. -]{1,120}[.]exe[.][0-9]{1,10}[.]dmp',),), ('werfault.exe', 'wermgr.exe'),
            days=30, default=False, impact=_DEBUG)
    for folder, title in (('ReportArchive', '历史错误报告'), ('ReportQueue', '待发送错误报告')):
        yield R('wer_' + folder.lower(), 'Windows · ' + title,
                join(program_data, 'Microsoft', 'Windows', 'WER', folder) if program_data else '',
                ((r'(?:AppCrash|AppHang|Critical|NonCritical|Kernel|BlueScreen)_[a-z0-9_. -]{1,220}',
                  r'[a-z0-9_.-]{1,200}[.](?:wer|dmp|hdmp|mdmp|cab|xml)'),), ('werfault.exe', 'wermgr.exe'),
                default=False, estimate=True, system=True, impact='交由 Windows 存储清理功能处理，仅估算。')
    yield R('minidump', 'Windows · 蓝屏小型转储', join(windows, 'Minidump'),
            ((r'[0-9]{6}-[0-9]{1,10}-[0-9]{1,5}[.]dmp',),), (), default=False, estimate=True,
            system=True, special=True, impact='仅估算，建议保留以便分析蓝屏。')
    for vendor, folder, extensions in (('AMD', 'DxCache', 'parc|bin'), ('AMD', 'GLCache', 'bin|toc'),
                                       ('NVIDIA', 'DXCache', 'bin|toc'), ('NVIDIA', 'GLCache', 'bin|toc')):
        leaf = r'[a-f0-9_-]{8,96}[.](?:' + extensions + ')'
        yield R((vendor + '_' + folder).lower(), vendor + ' · ' + folder + ' 图形缓存',
                join(local, vendor, folder), tuple((_HASH,) * n + (leaf,) for n in range(3)), (),
                default=False, estimate=True, impact='仅估算；驱动缓存可能正在使用。' + _SHADER)


def redirected_caches():
    """Absolute local policy targets only. No shell expansion or command-line parsing."""
    import winreg
    for key, title, vendor in (("chrome", "Google Chrome", "Google/Chrome"),
                               ("edge", "Microsoft Edge", "Microsoft/Edge")):
        path = ntpath.normpath("Software/Policies/" + vendor)
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            try:
                with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as policy:
                    value, kind = winreg.QueryValueEx(policy, "DiskCacheDir")
            except FileNotFoundError:
                continue
            except OSError:
                break
            if kind == winreg.REG_SZ and isinstance(value, str) and not any(x in value for x in ("%", "$")):
                value = value.replace("/", os.sep).rstrip(os.sep)
                if (re.fullmatch("[a-zA-Z]:", ntpath.splitdrive(value)[0]) and value[2:].startswith(os.sep)
                        and ntpath.normpath(value) == value and ":" not in value[2:]):
                    yield key, title, value
            break


def rules(R, local, roaming, windows, user, profile, program_data, cache, data):
    """Use only known folders supplied by the engine; user is the verified Temp path."""
    yield from _browsers(R, local, roaming, cache, data)
    yield from _gradle(R, profile)
    yield from _packages(R, local, profile)
    yield from _applications(R, local, roaming, user, cache, data)
    yield from _windows(R, local, windows, program_data)
    for key, title, root in redirected_caches():
        yield R(key + '_redirect', title + ' · 独立缓存位置', root,
                cache + _prefix((_PROFILE,), cache) + (('Cache_Data', data),), (), days=0,
                default=False, estimate=True, impact='策略指定的缓存位置，仅统计，不跟随链接。')
