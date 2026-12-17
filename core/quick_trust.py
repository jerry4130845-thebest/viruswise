"""Read-only, cache-only Authenticode evidence. No trust result is a malware verdict."""
import ctypes as c
import ntpath
import time
from collections import Counter
from contextlib import ExitStack
from functools import lru_cache
from uuid import UUID

from core import clamav

_MAX_TARGETS = 96
_MAX_DETAILS = 32
_BUDGET = 20
_MAX_BYTES = 128 * 1024 ** 2
_D, _P, _W = c.c_uint32, c.c_void_p, c.c_wchar_p


class _File(c.Structure):
    _fields_ = [('size', _D), ('path', _W), ('handle', _P), ('subject', _P)]


class _Catalog(c.Structure):
    _fields_ = [('size', _D), ('version', _D), ('catalog', _W), ('tag', _W),
                ('path', _W), ('file', _P), ('hash', _P), ('length', _D),
                ('context', _P), ('admin', _P)]


class _CatalogInfo(c.Structure):
    _fields_ = [('size', _D), ('path', c.c_wchar * 260)]


class _Trust(c.Structure):
    _fields_ = [('size', _D), ('callback', _P), ('client', _P), ('ui', _D),
                ('revocation', _D), ('choice', _D), ('info', _P), ('action', _D),
                ('state', _P), ('url', _W), ('flags', _D), ('context', _D), ('settings', _P)]


class _ProviderCert(c.Structure):
    # Only the fixed prefix of CRYPT_PROVIDER_CERT is accessed while state is open.
    _fields_ = [('size', _D), ('cert', _P)]


def _bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = args, result
    return fn


@lru_cache(maxsize=1)
def _api():
    trust = c.WinDLL('wintrust.dll', use_last_error=True, winmode=0x800)
    crypt = c.WinDLL('crypt32.dll', winmode=0x800)
    return dict(
        verify=_bind(trust, 'WinVerifyTrust', _D, _P, _P, _P),
        provider=_bind(trust, 'WTHelperProvDataFromStateData', _P, _P),
        signer=_bind(trust, 'WTHelperGetProvSignerFromChain', _P, _P, _D, _D, _D),
        certificate=_bind(trust, 'WTHelperGetProvCertFromChain', c.POINTER(_ProviderCert), _P, _D),
        name=_bind(crypt, 'CertGetNameStringW', _D, _P, _D, _D, _P, _W, _D),
        acquire=_bind(trust, 'CryptCATAdminAcquireContext2', _D, _P, _P, _W, _P, _D),
        calc=_bind(trust, 'CryptCATAdminCalcHashFromFileHandle2', _D, _P, _P, _P, _P, _D),
        lookup=_bind(trust, 'CryptCATAdminEnumCatalogFromHash', _P, _P, _P, _D, _D, _P),
        info=_bind(trust, 'CryptCATCatalogInfoFromContext', _D, _P, _P, _D),
        free_catalog=_bind(trust, 'CryptCATAdminReleaseCatalogContext', _D, _P, _P, _D),
        release=_bind(trust, 'CryptCATAdminReleaseContext', _D, _P, _D),
    )


def _publisher(api, state):
    provider = api['provider'](state)
    signer = provider and api['signer'](provider, 0, 0, 0)
    leaf = signer and api['certificate'](signer, 0)
    if leaf and leaf.contents.size >= c.sizeof(_ProviderCert) and leaf.contents.cert:
        name = c.create_unicode_buffer(512)
        used = api['name'](leaf.contents.cert, 4, 0, None, name, len(name))
        if 1 < used < len(name) and name.value.isprintable():
            return name.value
    return ''


def _verify(api, item, choice):
    action = (c.c_byte * 16).from_buffer_copy(UUID('00aac56b-cd44-11d0-8cc2-00c04fc295ee').bytes_le)
    # No UI or URL retrieval. Check revocation excluding the root, using cached data only.
    data = _Trust(size=c.sizeof(_Trust), ui=2, choice=choice, info=c.addressof(item),
                  action=1, flags=0x1000 | 0x80 | 0x2000)
    try:
        c.set_last_error(0)
        code = api['verify'](-1, action, c.byref(data))
        if code == 0x800B0100 and c.get_last_error() not in (0, 0x800B0100, 0x800B0001, 0x800B0003):
            return 'unknown', ''  # A failed signature lookup is not proof of absence.
        if not code:
            return 'valid', _publisher(api, data.state) if data.state else ''
        return {0x800B0100: 'unsigned', 0x80096010: 'bad_digest',
                0x800B0111: 'distrusted', 0x800B010C: 'distrusted'}.get(code, 'unknown'), ''
    finally:
        if data.state:
            data.action = 2  # WTD_STATEACTION_CLOSE
            api['verify'](-1, action, c.byref(data))


def _catalog(api, path, handle, algorithm, check):
    admin = _P()
    if not api['acquire'](c.byref(admin), None, algorithm, None, 0):
        return 'unknown', ''
    try:
        buf = (c.c_ubyte * 64)()
        size = _D(len(buf))
        check()
        if not api['calc'](admin, handle, c.byref(size), buf, 0) or size.value not in (20, 32):
            return 'unknown', ''
        c.set_last_error(0)
        cat = api['lookup'](admin, buf, size, 0, None)
        if not cat:
            return ('unsigned' if c.get_last_error() in (1168, 0x80092004) else 'unknown'), ''
        try:
            info = _CatalogInfo(c.sizeof(_CatalogInfo))
            if not api['info'](cat, c.byref(info), 0):
                return 'unknown', ''
            check()
            item = _Catalog(c.sizeof(_Catalog), 0, info.path, bytes(buf[:size.value]).hex().upper(),
                            path, handle, c.addressof(buf), size, None, admin)
            return _verify(api, item, 2)
        finally:
            api['free_catalog'](admin, cat, 0)
    finally:
        api['release'](admin, 0)


def verify_pinned(path, handle, check):
    """Caller pins the canonical local file and parents, and checks identity afterwards."""
    check()
    api = _api()
    status, publisher = _verify(api, _File(c.sizeof(_File), path, int(handle), None), 1)
    check()
    if status != 'unsigned':
        return status, publisher, 'embedded'
    uncertain = False
    for algorithm in ('SHA256', 'SHA1'):
        status, publisher = _catalog(api, path, int(handle), algorithm, check)
        check()
        if status in ('valid', 'bad_digest', 'distrusted'):
            return status, publisher, 'catalog'
        uncertain |= status == 'unknown'
    return ('unknown' if uncertain else 'unsigned'), '', 'catalog'


def protected_path(path):
    """Fail closed for Windows, protected files, links and ambiguous aliases."""
    try:
        path = clamav._path(path)
        win = clamav._Windows()
        if _system_path(path, win.windows_dir()):
            return True
        with ExitStack() as stack:
            volume = clamav._dir_chain(win, ntpath.dirname(path), stack, lambda: None)
            _, info, path = win.lock(path, volume, stack, directory=False, data=False)
            if info.links != 1 or _system_path(path, win.windows_dir()):
                return True
            sfc = c.WinDLL('sfc.dll', winmode=0x800)
            return bool(_bind(sfc, 'SfcIsFileProtected', _D, _P, _W)(None, path))
    except Exception:
        return True


def _system_path(path, windows):
    name = ntpath.normcase(path)
    return (clamav._below(name, windows) or ntpath.dirname(name) == name[:3]
            or name[3:].startswith(('boot\\', 'efi\\', 'recovery\\', 'system volume information\\',
                                    'program files\\windowsapps\\', 'programdata\\microsoft\\windows\\')))


def _inspect(win, path, check):
    with ExitStack() as stack:
        path = clamav._path(path)
        volume = clamav._dir_chain(win, ntpath.dirname(path), stack, check)
        handle, info, path = win.lock(path, volume, stack, directory=False)
        identity = win.identity(handle, info)
        if not identity or identity[-1] > _MAX_BYTES:
            return 'skipped', '', '', False
        recent = (max(identity[1:4]) / 10**7 - 11644473600) >= time.time() - 7 * 86400
        status, publisher, kind = verify_pinned(path, handle, check)
        if win.identity(handle, win.info(handle)) != identity:
            return 'skipped', '', '', False
        return status, publisher, kind, recent


def _expected(path, windows):
    # Only a narrow OS reference set has a publisher expectation. This hint is
    # never substituted for chain validation or used to grant trust.
    relative = ntpath.normcase(path)[len(windows.rstrip('\\')) + 1:]
    return clamav._below(path, windows) and relative in {
        'explorer.exe', r'system32\services.exe', r'system32\svchost.exe',
        r'system32\kernel32.dll', r'system32\ntdll.dll', r'system32\cmd.exe'}


def inspect_targets(paths, sources, stop, progress):
    deadline = time.monotonic() + _BUDGET
    counts, details, peers = Counter(), [], {}
    reason = ''

    def check():
        if stop.is_set() or time.monotonic() >= deadline:
            raise InterruptedError

    try:
        check()
        win = clamav._Windows()
        windows = win.windows_dir()
        for path in paths[:2048]:
            check()
            if path.lower().endswith('.exe') and any(tag in sources.get(path, '') for tag in ('运行映像', '自启动')):
                peers.setdefault(ntpath.dirname(path), path)
        for i, path in enumerate(paths[:_MAX_TARGETS]):
            check()
            if not i % 8:
                progress(f'离线核验签名 {i + 1}/{min(len(paths), _MAX_TARGETS)}')
            try:
                status, signer, kind, recent = _inspect(win, path, check)
            except InterruptedError:
                raise
            except (OSError, TypeError, ValueError, AttributeError, c.ArgumentError):
                status, signer, kind, recent = 'skipped', '', '', False
            counts[status] += 1
            if status == 'valid':
                counts[kind] += 1
            label = {'bad_digest': '签名摘要不匹配', 'distrusted': '证书明确不受信任或已吊销'}.get(status)
            if status == 'valid' and _expected(path, windows) and signer not in (
                    'Microsoft Windows', 'Microsoft Corporation', 'Microsoft Windows Publisher'):
                label = '系统组件签名者与预期不符或不可读：' + (signer or '未知')
            peer = peers.get(ntpath.dirname(path))
            if peer and recent and path.lower().endswith('.dll') and status != 'valid' and status != 'skipped':
                label = (label or ('未找到签名' if status == 'unsigned' else '离线信任未知')) + (
                    f'；近期 DLL 与运行或自启动目标 {ntpath.basename(peer)} 同目录，未证实加载或启动受阻')
            if label:
                details.append(f'待核查：{path}（{sources.get(path, "来源未知")}）· {label}')
    except InterruptedError:
        reason = '已取消' if stop.is_set() else '已超时'
    except (OSError, AttributeError, ImportError):
        reason = '签名接口不可用'
    remaining = len(paths) - sum(counts[k] for k in ('valid', 'bad_digest', 'distrusted', 'unknown', 'unsigned', 'skipped'))
    if remaining and not reason:
        reason = '达到数量上限'
    summary = (f'签名核查：嵌入有效 {counts["embedded"]}，目录签名有效 {counts["catalog"]}，'
               f'未找到签名 {counts["unsigned"]}，离线或信任未知 {counts["unknown"]}，'
               f'权限、文件变化或超限等跳过 {counts["skipped"]}，待核查 {len(details)}；'
               f'{reason}未查 {remaining} 项。签名线索不单独判毒。')
    if len(details) > _MAX_DETAILS:
        summary += f'仅显示前 {_MAX_DETAILS} 条待核查。'
    return [summary, *details[:_MAX_DETAILS]]
