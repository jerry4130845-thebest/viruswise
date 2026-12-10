"""Explicit, machine-wide boot policy; never falls back to caller config or SCM arguments."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import uuid

from versions import CURRENT_VERSION


POLICY_REVISION = 'powershell_quiet_literal_download/v1'
_SCHEMA_VERSION = 1
_ANCHOR = 'SOFTWARE'
_LEAF = 'VirusWiseServiceBaseline'
_VALUE = 'BootBaselineV1'
_MAX_BYTES = 65536
_MAX_ENTRIES = 512
_MAX_SOURCES = 64
_OPEN_LINK = 0x00000008
_SYSTEM = 'S-1-5-18'
_ADMINISTRATORS = 'S-1-5-32-544'
_AUTHENTICATED_USERS = 'S-1-5-11'
_TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
_HEX = re.compile(r'[0-9a-f]{64}', re.ASCII)
_ACCOUNT_SID = re.compile(r'S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){4}', re.ASCII)
_RESERVED_NAME = re.compile(r'(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])', re.IGNORECASE)
_FIELDS = {'schema_version', 'app_version', 'policy_revision', 'publication_nonce',
           'snapshot_id', 'entries', 'user_sid', 'sources'}


class BootBaselineError(RuntimeError):
    """No trusted publication was produced or loaded. See code for the reason."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class BootBaseline:
    snapshot_id: str
    entries: list
    user_sid: str
    sources: tuple

    @property
    def revision_id(self):
        return self.snapshot_id


def _encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(',', ':'),
                      allow_nan=False).encode('ascii')


def _snapshot_id(payload):
    return hashlib.sha256(_encode({k: v for k, v in payload.items() if k != 'snapshot_id'})).hexdigest()


def _account_sid(user_sid):
    if not isinstance(user_sid, str) or not _ACCOUNT_SID.fullmatch(user_sid):
        raise BootBaselineError('invalid_user_sid', 'A canonical ordinary Windows account SID is required')
    *authority, rid = map(int, user_sid.split('-')[4:])
    if max(authority + [rid]) > 0xffffffff or rid < 1000:
        raise BootBaselineError('invalid_user_sid', 'Built-in or invalid accounts are not supported')
    return user_sid


def _normalize_entries(entries):
    if not isinstance(entries, (list, tuple)) or not 1 <= len(entries) <= _MAX_ENTRIES:
        raise BootBaselineError('invalid_entries', 'An explicit bounded whitelist is required')
    result = []
    for row in entries:
        if not isinstance(row, dict) or set(row) != {'name', 'hash'}:
            raise BootBaselineError('invalid_entries', 'Only reviewed basename and SHA-256 pairs are accepted')
        name, digest = row['name'], row['hash']
        if (not isinstance(name, str) or not 1 <= len(name) <= 255 or not name.isprintable()
                or name[0] in '. ' or name.endswith(('.', ' ')) or any(c in name for c in '<>:"/\\|?*')
                or _RESERVED_NAME.fullmatch(name.partition('.')[0].rstrip())):
            raise BootBaselineError('invalid_entries', 'Whitelist names must be plain executable basenames')
        if not isinstance(digest, str) or not _HEX.fullmatch(digest.lower()):
            raise BootBaselineError('invalid_entries', 'Every entry requires a SHA-256 digest')
        result.append({'name': name, 'hash': digest.lower()})
    return result


def _normalize_sources(sources):
    from core.command_protection import _origin

    if not isinstance(sources, (list, tuple)) or not 1 <= len(sources) <= _MAX_SOURCES:
        raise BootBaselineError('invalid_sources', 'Explicit HTTP(S) rule origins are required')
    result = set()
    for value in sources:
        parsed = _origin(value, policy_entry=True)
        if parsed is None:
            raise BootBaselineError('invalid_sources', 'Use literal HTTP(S) origins without credentials, paths or queries')
        scheme, host, port = parsed
        result.add(f'{scheme}://{host}:{port}')
    return sorted(result)


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def _decode(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_BYTES:
        raise BootBaselineError('invalid_baseline', 'Boot baseline has invalid type or length')
    try:
        payload = json.loads(raw.decode('ascii'), object_pairs_hook=_pairs)
    except (ValueError, RecursionError) as exc:
        raise BootBaselineError('invalid_baseline', 'Boot baseline is not valid JSON') from exc
    if not isinstance(payload, dict) or set(payload) != _FIELDS:
        raise BootBaselineError('invalid_baseline', 'Boot baseline schema is invalid')
    if (type(payload['schema_version']) is not int or payload['schema_version'] != _SCHEMA_VERSION
            or payload['app_version'] != CURRENT_VERSION or payload['policy_revision'] != POLICY_REVISION):
        raise BootBaselineError('incompatible_baseline', 'Republish the baseline for this app and rule version')
    nonce = payload['publication_nonce']
    if not isinstance(nonce, str) or not re.fullmatch(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}', nonce):
        raise BootBaselineError('invalid_baseline', 'Boot baseline publication nonce is invalid')
    entries = _normalize_entries(payload['entries'])
    sources = _normalize_sources(payload['sources'])
    user_sid = _account_sid(payload['user_sid'])
    supplied = payload['snapshot_id']
    if (entries != payload['entries'] or sources != payload['sources']
            or not isinstance(supplied, str) or not _HEX.fullmatch(supplied)
            or not hmac.compare_digest(supplied, _snapshot_id(payload))):
        raise BootBaselineError('invalid_baseline', 'Boot baseline identity does not match its contents')
    return BootBaseline(supplied, entries, user_sid, tuple(sources))


def _windows():
    if os.name != 'nt':
        raise BootBaselineError('unsupported_platform', 'Boot baseline requires Windows')
    try:
        import pywintypes
        import win32api
        import win32con
        import win32security
    except ImportError as exc:
        raise BootBaselineError('dependency_missing', 'Boot baseline requires pywin32') from exc
    return win32api, win32con, win32security, pywintypes


def _winerror(exc):
    return getattr(exc, 'winerror', exc.args[0] if exc.args else None)


@contextmanager
def _storage_errors(pytypes):
    try:
        yield
    except (OSError, pytypes.error) as exc:
        code = _winerror(exc)
        if code in (2, 3):
            raise BootBaselineError('baseline_missing', 'No boot baseline is published') from exc
        if code in (5, 1314):
            raise BootBaselineError('access_denied', 'Registry or token access was denied') from exc
        raise BootBaselineError('baseline_storage_error', 'Registry or token operation failed') from exc


def _require_admin(api, con, security, *, allow_system):
    admins = security.ConvertStringSidToSid(_ADMINISTRATORS)
    if not security.CheckTokenMembership(None, admins):
        raise BootBaselineError('access_denied', 'An effective administrator token is required')
    token = security.OpenProcessToken(api.GetCurrentProcess(), con.TOKEN_QUERY)
    try:
        sid, _ = security.GetTokenInformation(token, security.TokenUser)
        if security.ConvertSidToStringSid(sid) == _SYSTEM:
            if allow_system:
                return
        elif security.GetTokenInformation(token, security.TokenElevation):
            return
    finally:
        token.Close()
    raise BootBaselineError('access_denied', 'An elevated administrator process is required')


def _verify_key(api, con, security, pytypes, key, *, leaf, private=False):
    # OPEN_LINK plus a single path component at a time prevents hidden aliases.
    try:
        api.RegQueryValueEx(key, 'SymbolicLinkValue')
    except (OSError, pytypes.error) as exc:
        if _winerror(exc) != 2:
            raise
    else:
        raise BootBaselineError('unprotected_storage', 'Registry links are not accepted')

    flags = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION
    sd = api.RegGetKeySecurity(key, flags)
    owner = sd.GetSecurityDescriptorOwner()
    dacl = sd.GetSecurityDescriptorDacl()
    owners = {_SYSTEM, _ADMINISTRATORS} if leaf else {_SYSTEM, _ADMINISTRATORS, _TRUSTED_INSTALLER}
    if owner is None or security.ConvertSidToStringSid(owner) not in owners or dacl is None:
        raise BootBaselineError('unprotected_storage', 'Invalid registry owner or missing DACL')

    if leaf:
        if not sd.GetSecurityDescriptorControl()[0] & security.SE_DACL_PROTECTED:
            raise BootBaselineError('unprotected_storage', 'The baseline key DACL must not inherit')
        read = con.READ_CONTROL | con.KEY_QUERY_VALUE
        expected = {_SYSTEM: read | con.KEY_SET_VALUE, _ADMINISTRATORS: con.KEY_ALL_ACCESS}
        if not private:
            expected[_AUTHENTICATED_USERS] = read
        seen = {}
        for i in range(dacl.GetAceCount()):
            (kind, ace_flags), mask, *details = dacl.GetAce(i)
            if kind != 0 or ace_flags or len(details) != 1:
                raise BootBaselineError('unprotected_storage', 'Unexpected ACE in baseline key DACL')
            sid = security.ConvertSidToStringSid(details[0])
            if sid in seen:
                raise BootBaselineError('unprotected_storage', 'Duplicate ACE in baseline key DACL')
            seen[sid] = mask
        if seen != expected:
            raise BootBaselineError('unprotected_storage', 'Baseline key permissions do not match the required DACL')
    else:
        # Default SOFTWARE DACL may carry read-only AppContainer grants and
        # inherit-only entries. The dedicated child never inherits those ACEs.
        allowed_read = con.KEY_READ | 0xa0000000  # generic read + generic execute
        for i in range(dacl.GetAceCount()):
            (kind, ace_flags), mask, *details = dacl.GetAce(i)
            if ace_flags & 0x08:  # INHERIT_ONLY: the current key is unaffected.
                continue
            if kind not in (0, 1) or len(details) != 1:
                raise BootBaselineError('unprotected_storage', 'Unexpected ACE in registry anchor DACL')
            if kind != 0 or not mask & ~allowed_read:
                continue
            sid = security.ConvertSidToStringSid(details[0])
            # Windows ships a CREATOR OWNER (S-1-3-0) KA/CI ACE on SOFTWARE.
            # It is an inheritance placeholder, not a token principal. The
            # leaf is protected from inheritance and validated independently.
            if sid == 'S-1-3-0' and ace_flags == 0x02 and mask == con.KEY_ALL_ACCESS:
                continue
            if sid not in owners:
                raise BootBaselineError('unprotected_storage', 'Untrusted write permissions on registry anchor')


@contextmanager
def _open_key(api, con, security, pytypes, *, write=False, create=False, leaf_name=_LEAF, private=False):
    read = con.KEY_WOW64_64KEY | con.READ_CONTROL | con.KEY_QUERY_VALUE
    access = read | con.KEY_SET_VALUE if write else read
    with ExitStack() as stack:
        anchor = api.RegOpenKeyEx(con.HKEY_LOCAL_MACHINE, _ANCHOR, _OPEN_LINK, read)
        stack.callback(api.RegCloseKey, anchor)
        _verify_key(api, con, security, pytypes, anchor, leaf=False)
        try:
            leaf = api.RegOpenKeyEx(anchor, leaf_name, _OPEN_LINK, access)
        except (OSError, pytypes.error) as exc:
            if not create or _winerror(exc) != 2:
                raise
            # Re-open with creation rights only for a first publication.
            parent = api.RegOpenKeyEx(con.HKEY_LOCAL_MACHINE, _ANCHOR, _OPEN_LINK, read | con.KEY_CREATE_SUB_KEY)
            stack.callback(api.RegCloseKey, parent)
            _verify_key(api, con, security, pytypes, parent, leaf=False)
            attrs = pytypes.SECURITY_ATTRIBUTES()
            attrs.SECURITY_DESCRIPTOR = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                'O:BAD:P(A;;KA;;;BA)(A;;0x20003;;;SY)' + ('' if private else '(A;;0x20001;;;AU)'),
                security.SDDL_REVISION_1)
            created, _ = api.RegCreateKeyEx(parent, leaf_name, access, None, 0, attrs)
            stack.callback(api.RegCloseKey, created)
            # CreateKeyEx can return an existing key; always reopen without link resolution.
            leaf = api.RegOpenKeyEx(parent, leaf_name, _OPEN_LINK, access)
        stack.callback(api.RegCloseKey, leaf)
        _verify_key(api, con, security, pytypes, leaf, leaf=True, private=private)
        yield leaf


@contextmanager
def baseline_key(*, write=False):
    """Yield a verified existing native pywin32 HKEY; no creation or ACL repair."""
    api, con, security, pytypes = _windows()
    with _storage_errors(pytypes):
        if write:
            _require_admin(api, con, security, allow_system=True)
        with _open_key(api, con, security, pytypes, write=write) as key:
            yield key


def load_boot_baseline():
    """Read the machine policy or raise BootBaselineError; never learn or fall back."""
    api, con, _, _ = _windows()
    with baseline_key() as key:
        raw, value_type = api.RegQueryValueEx(key, _VALUE)
        if value_type != con.REG_BINARY:
            raise BootBaselineError('invalid_baseline', 'Boot baseline is not REG_BINARY')
        return _decode(raw)


def publish_boot_baseline(entries, sources, user_sid):
    """After explicit UI approval, publish a new complete baseline atomically."""
    api, con, security, pytypes = _windows()
    with _storage_errors(pytypes):
        _require_admin(api, con, security, allow_system=False)
        user_sid = _account_sid(user_sid)
        try:
            account, _, account_kind = security.LookupAccountSid(None, security.ConvertStringSidToSid(user_sid))
        except pytypes.error as exc:
            raise BootBaselineError('invalid_user_sid', 'Windows could not resolve the selected account') from exc
        if account_kind != 1 or not account or account.endswith('$'):  # SidTypeUser, not machine/gMSA.
            raise BootBaselineError('invalid_user_sid', 'The selected SID does not represent a supported user')
        payload = dict(schema_version=_SCHEMA_VERSION, app_version=CURRENT_VERSION, policy_revision=POLICY_REVISION,
                       publication_nonce=uuid.uuid4().hex, entries=_normalize_entries(entries), user_sid=user_sid,
                       sources=_normalize_sources(sources))
        payload['snapshot_id'] = _snapshot_id(payload)
        raw = _encode(payload)
        baseline = _decode(raw)  # Complete semantic and size validation before touching storage.
        with _open_key(api, con, security, pytypes, write=True, create=True) as key:
            api.RegSetValueEx(key, _VALUE, 0, con.REG_BINARY, raw)
        return baseline


def revoke_boot_baseline():
    """Delete only the baseline value; return False if already absent."""
    api, con, security, pytypes = _windows()
    try:
        with _storage_errors(pytypes):
            _require_admin(api, con, security, allow_system=False)
            with _open_key(api, con, security, pytypes, write=True) as key:
                api.RegDeleteValue(key, _VALUE)
        return True
    except BootBaselineError as exc:
        if exc.code == 'baseline_missing':
            return False
        raise
