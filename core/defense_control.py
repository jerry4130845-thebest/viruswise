# 文件作用：defense control：属于核心功能模块，提供本文件相关的功能。
"""Explicit control and provisioning of the VirusWiseActiveDefense service.

Installation/removal require explicit consent; no elevation, ACL changes, or
import-time platform dependencies.
All public results are JSON-compatible dicts with ok/ready/code/exit_code.
RUNNING is never a readiness acknowledgement. The lifecycle operations do not
claim readiness; use status() for a separate authenticated readiness check.

Explicit CLI and desktop starts hand a snapshot to SCM as an immutable JSON
argument. Argument-free starts use the independent protected boot policy.
"""
import json
import math
import os
import re
import subprocess
import sys
import time

SERVICE_NAME = 'VirusWiseActiveDefense'
BASELINE_ARGUMENT = '--viruswise-baseline-v1'
MAX_HANDOFF_BYTES = 65536
# MS-SCMR limits each RStartServiceW argument to 1024 characters.
_SCM_CHUNK = 960
_CHUNKED_BASELINE = '--viruswise-baseline-chunks-v1'


def _service_arguments(payload):
    if not payload.isascii() or not 0 < len(payload) <= MAX_HANDOFF_BYTES or '\x00' in payload:
        raise ValueError('Invalid service handoff')
    if len(payload) <= _SCM_CHUNK:
        return [BASELINE_ARGUMENT, payload]
    return [_CHUNKED_BASELINE, str(len(payload)),
            *(payload[i:i + _SCM_CHUNK] for i in range(0, len(payload), _SCM_CHUNK))]


def _service_payload(args):
    if len(args) == 3 and args[1] == BASELINE_ARGUMENT:
        if len(args[2].encode('utf-8')) > MAX_HANDOFF_BYTES:
            raise ValueError('Whitelist handoff exceeds size limit')
        return args[2]
    if len(args) < 5 or args[1] != _CHUNKED_BASELINE or not re.fullmatch(r'[1-9][0-9]{0,4}', args[2]):
        raise ValueError('Invalid service handoff header')
    size = int(args[2])
    if size > MAX_HANDOFF_BYTES or len(args) - 3 != (size + _SCM_CHUNK - 1) // _SCM_CHUNK:
        raise ValueError('Invalid service handoff size')
    for i, part in enumerate(args[3:]):
        if len(part) != min(_SCM_CHUNK, size - i * _SCM_CHUNK) or not part.isascii() or '\x00' in part:
            raise ValueError('Invalid service handoff chunk')
    return ''.join(args[3:])


_STATE_NAMES = {1: 'stopped', 2: 'start_pending', 3: 'stop_pending',
                4: 'running', 5: 'continue_pending', 6: 'pause_pending', 7: 'paused'}


# 说明：下面名为 DefenseControlError 的类负责实现本模块中的一项具体功能。
class DefenseControlError(RuntimeError):
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, code, message, exit_code=5, next_action=None):
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.next_action = next_action


# 说明：下面名为 result 的函数负责实现本模块中的一项具体功能。
def _result(ok, code, *, ready=False, **fields):
    exit_code = fields.pop("exit_code", 0 if ok else 5)
    return dict(ok=ok, ready=ready, code=code, exit_code=exit_code, **fields)


# 说明：下面名为 failure 的函数负责实现本模块中的一项具体功能。
def _failure(exc):
    if isinstance(exc, KeyboardInterrupt):
        return _result(False, 'cancelled', exit_code=130, error='Operation interrupted')
    if isinstance(exc, DefenseControlError):
        return _result(False, exc.code, exit_code=exc.exit_code, error=str(exc),
                       next_action=exc.next_action)
    code = getattr(exc, 'winerror', None)
    if code is None and exc.args:
        code = exc.args[0]
    name, exit_code = {5: ('access_denied', 4), 1060: ('not_installed', 3)}.get(
        code if isinstance(code, int) else None, ('service_error', 5))
    return _result(False, name, exit_code=exit_code, error='Service operation failed',
                   next_action='Check service availability and permissions; no elevation was attempted')


# 说明：下面名为 emit 的函数负责实现本模块中的一项具体功能。
def _emit(callback, event, **fields):
    if callback is not None:
        try:
            callback(dict(event=event, **fields))
        except Exception:
            pass


# 说明：下面名为 check 的函数负责实现本模块中的一项具体功能。
def _check(cancel_event, deadline):
    if cancel_event is not None and cancel_event.is_set():
        raise DefenseControlError('cancelled', 'Operation cancelled', 130)
    if time.monotonic() >= deadline:
        raise DefenseControlError('timeout', 'Service operation timed out', 124)


# 说明：下面名为 deadline 的函数负责实现本模块中的一项具体功能。
def _deadline(timeout):
    try:
        timeout = float(timeout)
    except (TypeError, ValueError, OverflowError) as exc:
        raise DefenseControlError('invalid_timeout', 'Timeout must be numeric', 2) from exc
    if not math.isfinite(timeout) or timeout <= 0:
        raise DefenseControlError('invalid_timeout', 'Timeout must be positive and finite', 2)
    return time.monotonic() + timeout


# 说明：下面名为 Service 的类负责实现本模块中的一项具体功能。
class _Service:
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, action='query'):
        self.action = action
        self.manager = None
        self.handle = None

    # 说明：下面名为 enter 的函数负责实现本模块中的一项具体功能。
    def __enter__(self):
        if os.name != 'nt':
            raise DefenseControlError('unsupported_platform', 'Service control requires Windows', 3)
        try:
            import win32service
        except ImportError as exc:
            raise DefenseControlError('dependency_missing', 'pywin32 is required for service control', 3) from exc
        self.api = win32service
        access = win32service.SERVICE_QUERY_STATUS
        if self.action in ('start', 'stop'):
            access |= win32service.SERVICE_QUERY_CONFIG
        if self.action == 'start':
            access |= win32service.SERVICE_START
        elif self.action == 'stop':
            access |= win32service.SERVICE_STOP
        try:
            self.manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
            self.handle = win32service.OpenService(self.manager, SERVICE_NAME, access)
            return self
        except Exception as exc:
            self.__exit__(None, None, None)
            code = getattr(exc, 'winerror', None)
            if code is None and exc.args:
                code = exc.args[0]
            if code == 1060:
                raise DefenseControlError('not_installed', 'VirusWiseActiveDefense is not installed', 3,
                                          'Ask an administrator to provision the service separately; this command never installs it') from exc
            if code == 5:
                raise DefenseControlError('access_denied', 'Service access denied; no elevation was attempted', 4) from exc
            raise

    # 说明：下面名为 exit 的函数负责实现本模块中的一项具体功能。
    def __exit__(self, *_):
        for handle in (self.handle, self.manager):
            if handle is not None:
                self.api.CloseServiceHandle(handle)
        self.handle = self.manager = None

    # 说明：下面名为 query 的函数负责实现本模块中的一项具体功能。
    def query(self):
        info = self.api.QueryServiceStatusEx(self.handle)
        return dict(service_state=_STATE_NAMES.get(info['CurrentState'], 'unknown'),
                    process_id=info.get('ProcessId'),
                    service_exit_code=info.get('Win32ExitCode', 0))

    # 说明：下面名为 start 的函数负责实现本模块中的一项具体功能。
    def start(self, payload):
        self.api.StartService(self.handle, _service_arguments(payload))

    # 说明：下面名为 stop 的函数负责实现本模块中的一项具体功能。
    def stop(self):
        self.api.ControlService(self.handle, self.api.SERVICE_CONTROL_STOP)


# 说明：下面名为 service command 的函数负责实现本模块中的一项具体功能。
def service_command():
    """Canonical SCM ImagePath for this deployment; never use bundle extraction paths."""
    if not sys.executable:
        raise DefenseControlError('invalid_deployment', 'Executable path is unavailable')
    args = [os.path.abspath(sys.executable)]
    if not getattr(sys, 'frozen', False):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        args.append(os.path.join(root, 'main.py'))
    args.append('--service')
    if any(c in args[0] for c in '"%\r\n'):
        raise DefenseControlError('invalid_deployment', 'Executable path is unsafe for SCM expansion')
    return '"' + args[0] + '" ' + subprocess.list2cmdline(args[1:])


def _validate_service_deployment():
    """Do not register a LocalSystem host from writable source or package paths."""
    from pathlib import Path
    import stat
    import win32file
    import win32security as security

    def reject():
        raise DefenseControlError('invalid_deployment',
                                  'Install the frozen onedir package on a fixed local disk in an administrator-owned protected directory')

    if not getattr(sys, 'frozen', False):
        reject()
    exe = Path(sys.executable).absolute()
    root = exe.parent
    if (len(exe.drive) != 2 or exe.drive[1] != ':'
            or win32file.GetDriveType(exe.anchor) != 3
            or not exe.is_file() or not (root / '_internal').is_dir()):
        reject()
    trusted = {'S-1-5-18', 'S-1-5-32-544',
               'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'}
    flags = security.OWNER_SECURITY_INFORMATION | security.DACL_SECURITY_INFORMATION
    # Owners can rewrite DACLs; mutation ACEs for other principals are rejected.
    # Ancestors may permit creating siblings, but must not permit rename/delete
    # of this path through DELETE_CHILD or changing ancestor ACLs/attributes.
    def check(path, package):
        info = path.lstat()
        if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            reject()
        sd = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, flags)
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None or security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) not in trusted:
            reject()
        # GENERIC_WRITE/ALL, DELETE/WRITE_DAC/WRITE_OWNER, DELETE_CHILD,
        # WRITE_EA/ATTRIBUTES. ADD_FILE/ADD_SUBDIRECTORY (WRITE/APPEND on
        # files) are also dangerous inside the package (DLL search paths).
        mutation = 0x500D0150 | (0x00000006 if package else 0)
        for index in range(dacl.GetAceCount()):
            (ace_type, ace_flags), mask, *details = dacl.GetAce(index)
            if ace_flags & 0x08:  # INHERIT_ONLY; descendants are checked directly.
                continue
            if ace_type not in (0, 1):
                reject()  # Do not guess about compound/callback/object ACEs.
            if ace_type == 0 and mask & mutation and security.ConvertSidToStringSid(details[0]) not in trusted:
                reject()

    def on_walk_error(exc):
        raise exc

    for parent in reversed(root.parents):
        check(parent, False)
    check(root, True)
    for directory, folders, files in os.walk(root, onerror=on_walk_error, followlinks=False):
        for name in folders + files:
            check(Path(directory, name), True)



# 说明：下面名为 deployment api 的函数负责实现本模块中的一项具体功能。
def _deployment_api():
    if os.name != 'nt':
        raise DefenseControlError('unsupported_platform', 'Service control requires Windows', 3)
    try:
        import win32service
    except ImportError as exc:
        raise DefenseControlError('dependency_missing', 'pywin32 is required for service control', 3) from exc
    return win32service


# 说明：下面名为 winerror 的函数负责实现本模块中的一项具体功能。
def _winerror(exc):
    code = getattr(exc, 'winerror', None)
    return code if code is not None else (exc.args[0] if exc.args else None)


# 说明：下面名为 DeploymentHandles 的类负责实现本模块中的一项具体功能。
class _DeploymentHandles:
    """Close every acquired handle, even if an earlier close fails or is interrupted."""
    # 说明：这是类的初始化函数，创建对象时会先准备初始数据。
    def __init__(self, api):
        self.api = api
        self.handles = []

    # 说明：下面名为 enter 的函数负责实现本模块中的一项具体功能。
    def __enter__(self):
        return self

    # 说明：下面名为 own 的函数负责实现本模块中的一项具体功能。
    def own(self, handle):
        self.handles.append(handle)
        return handle

    # 说明：下面名为 close 的函数负责实现本模块中的一项具体功能。
    def close(self, handle):
        self.api.CloseServiceHandle(handle)
        self.handles.remove(handle)

    # 说明：下面名为 exit 的函数负责实现本模块中的一项具体功能。
    def __exit__(self, exc_type, exc, traceback):
        failure = None
        while self.handles:
            handle = self.handles.pop()
            try:
                self.api.CloseServiceHandle(handle)
            except (Exception, KeyboardInterrupt) as close_error:
                if failure is None or isinstance(close_error, KeyboardInterrupt):
                    failure = close_error
        if failure is not None and (exc is None or isinstance(failure, KeyboardInterrupt)):
            raise failure


CLI_POLICY_PREFIX = 'VirusWise service policy v1; CLI='
_DELAY_POLICY_SUFFIX = '; ProtectionDelaySeconds='
DEFAULT_PROTECTION_DELAY_SECONDS = 60
MAX_PROTECTION_DELAY_SECONDS = 3600
DELETE_ACCESS = 0x00010000


def startup_delay_hint():
    """Count configured Run entries, not startup time or enabled apps."""
    if os.name != 'nt':
        return None
    import winreg

    count = 0
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, r'Software\Microsoft\Windows\CurrentVersion\Run',
                                0, winreg.KEY_QUERY_VALUE) as key:
                count += winreg.QueryInfoKey(key)[1]
        except FileNotFoundError:
            continue
        except OSError:
            return None
    return count


def service_install_options(mode='manual', cli_enabled=True, delay_seconds=None):
    if mode not in ('manual', 'automatic', 'delayed', 'protection_delay') or type(cli_enabled) is not bool:
        raise DefenseControlError('invalid_service_options', 'Invalid startup mode or CLI choice', 2)
    if mode == 'protection_delay':
        if delay_seconds is None:
            delay_seconds = DEFAULT_PROTECTION_DELAY_SECONDS
        if type(delay_seconds) is not int or not 1 <= delay_seconds <= MAX_PROTECTION_DELAY_SECONDS:
            raise DefenseControlError('invalid_delay', 'Protection delay must be a whole number from 1 to 3600', 2)
        return dict(mode=mode, cli_enabled=cli_enabled, delay_seconds=delay_seconds)
    if delay_seconds is not None:
        if mode != 'delayed' or type(delay_seconds) is not int or not 1 <= delay_seconds <= 3600:
            raise DefenseControlError('invalid_delay', 'Custom delay must be a whole number from 1 to 3600', 2)
        raise DefenseControlError('custom_delay_unavailable',
                                  'Windows cannot reliably distinguish an unmarked manual start from a boot start; use Windows-managed delay', 3)
    return dict(mode=mode, cli_enabled=cli_enabled)


def _deployment_config(api, handle, command):
    config = api.QueryServiceConfig(handle)
    # Accept the old list2cmdline form only for cleanup/control of this deployment.
    legacy = command
    if command.startswith('"'):
        exe, rest = command[1:].split('"', 1)
        if not any(c.isspace() for c in exe):
            legacy = exe + rest
    if (config[0] != api.SERVICE_WIN32_OWN_PROCESS or config[3] not in (command, legacy)
            or str(config[7]).casefold() != 'localsystem'):
        raise DefenseControlError('deployment_mismatch',
                                  'Existing service belongs to a different deployment or configuration',
                                  next_action='Review the existing service manually; its configuration was not changed')
    return config


def _startup_mode(api, handle, start_type):
    if start_type == api.SERVICE_AUTO_START:
        delayed = api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_DELAYED_AUTO_START_INFO)
        return 'delayed' if delayed else 'automatic'
    if start_type == api.SERVICE_DEMAND_START:
        return 'manual'
    return 'disabled' if start_type == api.SERVICE_DISABLED else 'unknown'


def _read_service_policy(api, handle):
    # SCM requires SERVICE_CHANGE_CONFIG to publish this non-executable metadata.
    # Match only the exact policy form and at most four ASCII digits.
    description = api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_DESCRIPTION)
    if description in (None, ''):
        return True, None
    if isinstance(description, str):
        match = re.fullmatch(re.escape(CLI_POLICY_PREFIX) + r'(on|off)(?:'
                             + re.escape(_DELAY_POLICY_SUFFIX) + r'([1-9][0-9]{0,3}))?', description)
        if match:
            seconds = int(match[2]) if match[2] else None
            if seconds is None or seconds <= MAX_PROTECTION_DELAY_SECONDS:
                return match[1] == 'on', seconds
    return False, None  # Unknown metadata does not authorize CLI or opt in to delay.


def _startup_policy(api, handle, start_type):
    mode = _startup_mode(api, handle, start_type)
    cli_enabled, seconds = _read_service_policy(api, handle)
    if mode == 'automatic' and seconds is not None:
        return dict(startup_mode='protection_delay', cli_enabled=cli_enabled, delay_seconds=seconds)
    return dict(startup_mode=mode, cli_enabled=cli_enabled)


def installed_protection_delay():
    """Read this deployment's opted-in delay, not a GUI/profile or start argument."""
    api = _deployment_api()
    with _DeploymentHandles(api) as handles:
        manager = handles.own(api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT))
        handle = handles.own(api.OpenService(manager, SERVICE_NAME, api.SERVICE_QUERY_CONFIG))
        start_type = _deployment_config(api, handle, service_command())[1]
        return _startup_policy(api, handle, start_type).get('delay_seconds')


def _cli_enabled(api, handle):
    return _read_service_policy(api, handle)[0]


def _require_cli(service):
    _deployment_config(service.api, service.handle, service_command())
    if not _cli_enabled(service.api, service.handle):
        raise DefenseControlError('cli_control_disabled', 'Service CLI start/stop is disabled by installation policy', 4)



# 说明：下面名为 pending delete 的函数负责实现本模块中的一项具体功能。
def _pending_delete():
    return _result(False, 'pending_delete', exit_code=6,
                   error='Service deletion is pending or could not be confirmed',
                   next_action='Wait for outstanding service handles to close, then query again; no stop was requested')


# 说明：下面名为 deployment failure 的函数负责实现本模块中的一项具体功能。
def _deployment_failure(exc):
    if not isinstance(exc, KeyboardInterrupt) and _winerror(exc) == 1072:
        return _pending_delete()
    return _failure(exc)


# Keep in sync with installer/service_migration.iss. SCM repeats the LAST action,
# so an explicit SC_ACTION_NONE is essential. Only crashes (not reported stops)
# qualify; reset the counter after one day without failures.
_RECOVERY_RESET = 86400
_RECOVERY_ACTIONS = ((1, 10000), (1, 60000), (0, 0))


def _read_recovery(api, handle):
    policy = api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_FAILURE_ACTIONS)
    non_crash = api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG)
    if not non_crash and not policy['RebootMsg'] and not policy['Command']:
        actions = tuple(policy['Actions'])
        if not actions and policy['ResetPeriod'] == 0:
            return False
        if actions == _RECOVERY_ACTIONS and policy['ResetPeriod'] == _RECOVERY_RESET:
            return True
    raise DefenseControlError('custom_recovery', 'Custom Windows service recovery policy; no overwrite allowed', 3)


def _write_recovery(api, handle):
    api.ChangeServiceConfig2(handle, api.SERVICE_CONFIG_FAILURE_ACTIONS, dict(
        ResetPeriod=_RECOVERY_RESET, RebootMsg=None, Command=None,
        Actions=_RECOVERY_ACTIONS))
    if not _read_recovery(api, handle):
        raise DefenseControlError('recovery_unverified', 'Could not verify crash recovery; refresh before retrying')


def _recovery_control(*, ensure=False):
    api = _deployment_api()
    command = service_command()
    with _DeploymentHandles(api) as handles:
        manager = handles.own(api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT))
        access = api.SERVICE_QUERY_CONFIG
        if ensure:
            access |= api.SERVICE_CHANGE_CONFIG | api.SERVICE_START
        handle = handles.own(api.OpenService(manager, SERVICE_NAME, access))
        _deployment_config(api, handle, command)
        actual = _read_recovery(api, handle)
        if ensure and not actual:
            _validate_service_deployment()
            _deployment_config(api, handle, command)
            if _read_recovery(api, handle) != actual:
                raise DefenseControlError('recovery_changed', 'Recovery policy changed; refresh before retrying')
            _write_recovery(api, handle)
            actual = True
    return _result(True, 'recovery_status' if not ensure else 'recovery_configured',
                   recovery_enabled=actual)


def recovery_status():
    """Read SCM policy without querying or changing service runtime state."""
    try:
        return _recovery_control()
    except (Exception, KeyboardInterrupt) as exc:
        return _deployment_failure(exc)


def ensure_recovery(*, allow_system_effects=False):
    """Restore the built-in crash policy only on a verified deployment."""
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Recovery change requires explicit consent', 4)
        return _recovery_control(ensure=True)
    except (Exception, KeyboardInterrupt) as exc:
        return _deployment_failure(exc)


def install(allow_system_effects=False, *, mode='manual', cli_enabled=True, delay_seconds=None):
    """Register this deployment, never start it or reconfigure an existing service."""
    requested = False
    rollback = None
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Install requires allow_system_effects=True', 4)
        options = service_install_options(mode, cli_enabled, delay_seconds)
        api = _deployment_api()
        command = service_command()
        with _DeploymentHandles(api) as handles:
            manager = handles.own(api.OpenSCManager(
                None, None, api.SC_MANAGER_CONNECT | api.SC_MANAGER_CREATE_SERVICE))
            try:
                handle = handles.own(api.OpenService(manager, SERVICE_NAME, api.SERVICE_QUERY_CONFIG))
            except Exception as exc:
                if _winerror(exc) != 1060:
                    raise
            else:
                _deployment_config(api, handle, command)
                return _result(True, 'already_installed', install_requested=False)

            _validate_service_deployment()
            requested = True
            try:
                handle = handles.own(api.CreateService(
                    manager, SERVICE_NAME, SERVICE_NAME, api.SERVICE_QUERY_CONFIG |
                    api.SERVICE_CHANGE_CONFIG | DELETE_ACCESS | api.SERVICE_START,
                    api.SERVICE_WIN32_OWN_PROCESS, api.SERVICE_DISABLED,
                    api.SERVICE_ERROR_NORMAL, command, None, 0, None, None, None))
            except Exception as exc:
                if _winerror(exc) != 1073:
                    raise
                handle = handles.own(api.OpenService(manager, SERVICE_NAME, api.SERVICE_QUERY_CONFIG))
                _deployment_config(api, handle, command)
                return _result(True, 'already_installed', install_requested=False)

            try:
                policy = CLI_POLICY_PREFIX + ('on' if cli_enabled else 'off')
                if 'delay_seconds' in options:
                    policy += _DELAY_POLICY_SUFFIX + str(options['delay_seconds'])
                api.ChangeServiceConfig2(handle, api.SERVICE_CONFIG_DESCRIPTION, policy)
                if api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_DESCRIPTION) != policy:
                    raise DefenseControlError('service_error', 'Could not verify service CLI policy')
                if not _read_recovery(api, handle):
                    _write_recovery(api, handle)
                start_type = api.SERVICE_DEMAND_START if mode == 'manual' else api.SERVICE_AUTO_START
                _change_start_type(api, handle, start_type)
                if mode == 'delayed':
                    api.ChangeServiceConfig2(handle, api.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, True)
                actual = _deployment_config(api, handle, command)[1]
                verified = _startup_policy(api, handle, actual)
                if verified != dict(startup_mode=mode, **{k: v for k, v in options.items() if k != 'mode'}):
                    raise DefenseControlError('service_error', 'Could not verify service startup mode')
            except (Exception, KeyboardInterrupt):
                # Only the handle returned by our successful CreateService is deletable here.
                try:
                    api.DeleteService(handle)
                    rollback = 'delete_requested'
                except (Exception, KeyboardInterrupt):
                    rollback = 'unconfirmed'
                raise
        return _result(True, 'installed', install_requested=True, recovery_enabled=True, **verified)
    except (Exception, KeyboardInterrupt) as exc:
        result = _deployment_failure(exc)
        result['install_requested'] = requested
        if rollback is not None:
            result['rollback'] = rollback
            result['next_action'] = 'Verify the service no longer exists before retrying installation'
        return result


def _change_start_type(api, handle, start_type):
    no_change = api.SERVICE_NO_CHANGE
    api.ChangeServiceConfig(handle, no_change, start_type, no_change,
                            None, None, 0, None, None, None, None)


def set_manual(allow_system_effects=False):
    """Administrator GUI operation; does not start or stop a service."""
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Startup change requires explicit consent', 4)
        api = _deployment_api()
        with _DeploymentHandles(api) as handles:
            manager = handles.own(api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT))
            handle = handles.own(api.OpenService(manager, SERVICE_NAME,
                                                 api.SERVICE_QUERY_CONFIG | api.SERVICE_CHANGE_CONFIG))
            config = _deployment_config(api, handle, service_command())
            if config[1] != api.SERVICE_DEMAND_START:
                _change_start_type(api, handle, api.SERVICE_DEMAND_START)
            if api.QueryServiceConfig(handle)[1] != api.SERVICE_DEMAND_START:
                raise DefenseControlError('service_error', 'Could not confirm manual startup mode')
            cli_enabled, seconds = _read_service_policy(api, handle)
            if seconds is not None:
                policy = CLI_POLICY_PREFIX + ('on' if cli_enabled else 'off')
                api.ChangeServiceConfig2(handle, api.SERVICE_CONFIG_DESCRIPTION, policy)
                if api.QueryServiceConfig2(handle, api.SERVICE_CONFIG_DESCRIPTION) != policy:
                    raise DefenseControlError('service_error', 'Could not clear installed protection delay')
        return _result(True, 'manual_configured', startup_mode='manual')
    except (Exception, KeyboardInterrupt) as exc:
        return _deployment_failure(exc)


def enable_for_ui(allow_system_effects=False):
    """Enable only this deployment's disabled, stopped service; never start it."""
    requested = False
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Enable requires explicit consent', 4)
        api = _deployment_api()
        command = service_command()
        with _DeploymentHandles(api) as handles:
            manager = handles.own(api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT))
            handle = handles.own(api.OpenService(manager, SERVICE_NAME, api.SERVICE_QUERY_CONFIG |
                                                 api.SERVICE_QUERY_STATUS | api.SERVICE_CHANGE_CONFIG))
            start_type = _deployment_config(api, handle, command)[1]
            if start_type == api.SERVICE_DEMAND_START:
                return _result(True, 'already_manual', startup_mode='manual', enable_requested=False)
            if start_type != api.SERVICE_DISABLED:
                raise DefenseControlError('service_not_disabled', 'Only a disabled service can be enabled here')
            if api.QueryServiceStatusEx(handle)['CurrentState'] != api.SERVICE_STOPPED:
                raise DefenseControlError('service_busy', 'Enable requires a stopped service')
            requested = True
            _change_start_type(api, handle, api.SERVICE_DEMAND_START)
            if _deployment_config(api, handle, command)[1] != api.SERVICE_DEMAND_START:
                raise DefenseControlError('service_error', 'Could not confirm manual startup mode')
        return _result(True, 'manual_configured', startup_mode='manual', enable_requested=True)
    except (Exception, KeyboardInterrupt) as exc:
        result = _deployment_failure(exc)
        result['enable_requested'] = requested
        if requested:
            result['next_action'] = 'Refresh service status to verify startup mode before retrying'
        return result


# 说明：下面名为 uninstall 的函数负责实现本模块中的一项具体功能。
def uninstall(allow_system_effects=False):
    """Delete only this deployment while stopped; never stop it implicitly.

    Absence is not_installed/3, not an idempotent success. DeleteService only marks
    deletion: success requires a subsequent OpenService reporting absence (1060).
    """
    requested = False
    deleted = False
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Uninstall requires allow_system_effects=True', 4)
        api = _deployment_api()
        command = service_command()
        with _DeploymentHandles(api) as handles:
            manager = handles.own(api.OpenSCManager(None, None, api.SC_MANAGER_CONNECT))

            access = api.SERVICE_QUERY_CONFIG | api.SERVICE_QUERY_STATUS | 0x00010000
            handle = handles.own(api.OpenService(manager, SERVICE_NAME, access))
            _deployment_config(api, handle, command)
            if api.QueryServiceStatusEx(handle)['CurrentState'] != api.SERVICE_STOPPED:
                raise DefenseControlError('service_busy', 'Uninstall requires a stopped service',
                                          next_action='Explicitly stop defense before uninstalling; no stop was requested')
            requested = True
            api.DeleteService(handle)
            deleted = True
            handles.close(handle)
            try:
                handles.own(api.OpenService(manager, SERVICE_NAME, api.SERVICE_QUERY_STATUS))
            except Exception as exc:
                if _winerror(exc) == 1060:
                    return _result(True, 'uninstalled', uninstall_requested=True)
                return dict(_pending_delete(), uninstall_requested=True)
            return dict(_pending_delete(), uninstall_requested=True)
    except (Exception, KeyboardInterrupt) as exc:
        result = (_pending_delete() if deleted and not isinstance(exc, KeyboardInterrupt)
                  else _deployment_failure(exc))
        result['uninstall_requested'] = requested
        return result


# 说明：下面名为 baseline 的函数负责实现本模块中的一项具体功能。
def _baseline():
    from utils.config import load_config
    from utils.whitelist import load_whitelist, snapshot_identity
    try:
        config = load_config(strict=True)
        stamp = config.get('last_whitelist_recorded_at')
        if isinstance(stamp, bool) or not isinstance(stamp, (int, float)) or not math.isfinite(stamp):
            return dict(valid=False, reason='missing_or_malformed_timestamp')
        age = time.time() - stamp
        if not 0 <= age <= 3600:
            return dict(valid=False, reason='future_timestamp' if age < 0 else 'expired', age=age)
        entries = load_whitelist(strict=True, require_hashes=True)
        identity = snapshot_identity(entries)
        recorded_identity = config.get('last_whitelist_snapshot_id')
        if recorded_identity != identity:
            return dict(valid=False, reason='snapshot_changed')
        return dict(valid=True, reason='fresh', entries=entries, snapshot_id=identity,
                    recorded_at=stamp, age=age)
    except (OSError, ValueError, TypeError) as exc:
        return dict(valid=False, reason='baseline_unreadable', error='Baseline/configuration could not be validated')


# 说明：下面名为 baseline summary 的函数负责实现本模块中的一项具体功能。
def _baseline_summary(baseline):
    return {key: value for key, value in baseline.items() if key != 'entries'}


# 说明：下面名为 require service stopped 的函数负责实现本模块中的一项具体功能。
def require_service_stopped(*, allow_not_installed=False):
    """Recording guard: unknown/access-denied states must never permit learning."""
    try:
        with _Service() as service:
            info = service.query()
    except DefenseControlError as exc:
        if allow_not_installed and exc.code == 'not_installed':
            return
        raise
    if info['service_state'] != 'stopped':
        raise DefenseControlError('baseline_refresh_requires_stop',
                                  'Cannot learn a baseline while the service is active',
                                  next_action='Explicitly stop defense, then retry start on a known-clean baseline')


# 说明：下面名为 unconfirmed 的函数负责实现本模块中的一项具体功能。
def _unconfirmed(info, baseline, *, start_requested=False):
    return _result(False, 'readiness_unconfirmed', exit_code=6, **info,
                   baseline=_baseline_summary(baseline), start_requested=start_requested,
                   error='SCM state does not acknowledge the loaded whitelist snapshot',
                   next_action='Do not run tests requiring protection; verify an authenticated service snapshot acknowledgement')


# 说明：下面名为 status 的函数负责实现本模块中的一项具体功能。
def status():
    """Read-only query; SCM RUNNING alone is not proof of protection."""
    return _status(for_ui=False)


def status_for_ui():
    """Report actual service state, not the unrelated legacy CLI profile."""
    return _status(for_ui=True)


def _ui_control_rights(service):
    api = service.api
    rights = {}
    base = api.SERVICE_QUERY_STATUS | api.SERVICE_QUERY_CONFIG
    for action, attr in (('start', 'SERVICE_START'), ('stop', 'SERVICE_STOP'),
                         ('enable', 'SERVICE_CHANGE_CONFIG')):
        try:
            with _DeploymentHandles(api) as handles:
                handles.own(api.OpenService(service.manager, SERVICE_NAME, base | getattr(api, attr)))
        except Exception as exc:
            rights[action] = False if _winerror(exc) == 5 else None
        else:
            rights[action] = True
    return rights


def _status(*, for_ui):
    try:
        with _Service() as service:
            info = service.query()
            try:
                handle = service.api.OpenService(service.manager, SERVICE_NAME, service.api.SERVICE_QUERY_CONFIG)
                with _DeploymentHandles(service.api) as handles:
                    handles.own(handle)
                    start_type = _deployment_config(service.api, handle, service_command())[1]
                    info.update(_startup_policy(service.api, handle, start_type))
            except DefenseControlError as exc:
                info.update(startup_mode='unknown', cli_enabled=None, deployment_matches=False
                            if exc.code == 'deployment_mismatch' else None)
            except Exception:
                info.update(startup_mode='unknown', cli_enabled=None, deployment_matches=None)
            else:
                info['deployment_matches'] = True
                if for_ui:
                    info['control_rights'] = _ui_control_rights(service)
            if info['service_state'] == 'running':
                from core.service_readiness import read_ready_snapshot
                snapshot = read_ready_snapshot(info['process_id'])
                if snapshot is not None:
                    latest = service.query()
                    if latest['service_state'] == 'running' and latest['process_id'] == info['process_id']:
                        return _result(True, 'defense_ready', ready=True, **info,
                                       baseline={'valid': True, 'snapshot_id': snapshot.snapshot_id},
                                       baseline_source='protected_boot', readiness='powershell')
                    info.update(latest)
                elif info.get('startup_mode') == 'protection_delay':
                    from core.service_readiness import boot_uptime_ms, read_delay_waiting_snapshot
                    seconds = info['delay_seconds']
                    waiting = read_delay_waiting_snapshot(info['process_id'], seconds)
                    if waiting is not None:
                        latest = service.query()
                        info_matches = (latest['service_state'] == 'running'
                                        and latest['process_id'] == info['process_id'])
                        info.update(latest)
                        try:
                            still_waiting = info_matches and boot_uptime_ms() < seconds * 1000
                        except Exception:
                            still_waiting = False
                        if still_waiting:
                            return _result(True, 'readiness_unconfirmed', **info, readiness='delay_waiting',
                                           baseline={'valid': True, 'snapshot_id': waiting.snapshot_id},
                                           baseline_source='protected_boot')
        if for_ui:
            return _result(True, 'readiness_unconfirmed' if info['service_state'] == 'running' else 'status',
                           **info, baseline_source=None, readiness='unconfirmed')
        baseline = _baseline_summary(_baseline())
        return _result(True, 'readiness_unconfirmed' if info['service_state'] == 'running' else 'status',
                       **info, baseline=baseline, baseline_source='caller_profile', readiness='unconfirmed')
    except Exception as exc:
        return _deployment_failure(exc) if for_ui else _failure(exc)


# 说明：下面名为 start 的函数负责实现本模块中的一项具体功能。
def start(timeout=120, cancel_event=None, on_event=None, allow_system_effects=False):
    """Record/reuse baseline, request start; never claim acknowledged readiness.

    No implicit stop/restart, install, elevation or learning under enforcement.
    After StartService has been sent, cancellation/timeout never silently stops
    the service: start_requested=True tells the caller it may still be running.
    """
    requested = False
    recording = None
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Start requires allow_system_effects=True', 4)
        deadline = _deadline(timeout)
        _check(cancel_event, deadline)
        with _Service('start') as service:
            _require_cli(service)
            info = service.query()
            baseline = _baseline()
            state = info['service_state']
            if state == 'running':
                if not baseline['valid']:
                    return _result(False, 'baseline_refresh_requires_stop', **info,
                                   baseline=_baseline_summary(baseline),
                                   error='Baseline is stale/unreadable; refusing to learn under active enforcement',
                                   next_action='Explicitly stop defense, then retry start on a known-clean baseline')
                return _unconfirmed(info, baseline)
            if state != 'stopped':
                raise DefenseControlError('service_busy', f'Service is {state}; no implicit stop/restart',
                                          next_action='Wait for a stable stopped state or explicitly stop defense')
            if not baseline['valid']:
                _emit(on_event, 'baseline_required', **_baseline_summary(baseline))
                from core.whitelist_recording import record_whitelist
                recording = record_whitelist(timeout=deadline - time.monotonic(),
                                             cancel_event=cancel_event, on_event=on_event,
                                             guard=require_service_stopped)
                if not recording['ok']:
                    return dict(recording, ready=False, start_requested=False,
                                next_action='Resolve recording failure before starting defense')
                baseline = _baseline()
                if not baseline['valid'] or baseline.get('snapshot_id') != recording.get('snapshot_id'):
                    raise DefenseControlError('baseline_changed', 'Saved baseline changed before service start')
            else:
                _emit(on_event, 'baseline_reused', **_baseline_summary(baseline))
            _check(cancel_event, deadline)

            if service.query()['service_state'] != 'stopped':
                raise DefenseControlError('service_state_changed', 'Service became active; refusing concurrent start')
            payload = json.dumps(dict(version=1, entries=baseline['entries'],
                                      snapshot_id=baseline['snapshot_id'],
                                      recorded_at=baseline['recorded_at']),
                                 sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
            if len(payload.encode('utf-8')) > MAX_HANDOFF_BYTES:
                raise DefenseControlError('baseline_too_large', 'Baseline exceeds bounded SCM handoff size',
                                          next_action='Provision a protected, acknowledged snapshot transport; no profile fallback is allowed')
            _check(cancel_event, deadline)
            requested = True
            service.start(payload)
            _emit(on_event, 'service_start_requested', snapshot_id=baseline['snapshot_id'])
            while True:
                _check(cancel_event, deadline)
                info = service.query()
                if info['service_state'] == 'running':
                    result = _unconfirmed(info, baseline, start_requested=True)
                    if recording is not None:
                        result['recording'] = {key: value for key, value in recording.items() if key != 'entries'}
                    return result
                if info['service_state'] == 'stopped':
                    raise DefenseControlError('service_start_failed',
                                              f"Service stopped during startup (exit {info['service_exit_code']})")
                if cancel_event is not None:
                    cancel_event.wait(min(0.25, max(0.0, deadline - time.monotonic())))
                else:
                    time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))
    except (Exception, KeyboardInterrupt) as exc:
        result = _failure(exc)
        result['start_requested'] = requested
        if requested:
            result['next_action'] = 'Query status; service may still start. Stop only through an explicit stop request'
        return result


def resume_after_upgrade():
    """Interactive all-users Setup only. 10 = use normal boot, 11 = unconfirmed, 12 = unavailable."""
    from core.service_baseline import BootBaselineError, load_boot_baseline
    from core.service_file_monitor import account_sid, read_file_policy
    from core.defense_pause_protocol import desktop_defense_history
    from utils.user_storage import deployment_mode

    try:
        if not getattr(sys, 'frozen', False) or deployment_mode() != 'machine':
            return 12
        _validate_service_deployment()
        try:
            load_boot_baseline()
        except BootBaselineError as exc:
            if exc.code != 'baseline_missing':
                return 12  # Never replace an invalid or unreadable machine policy.
        else:
            return 10
        policy = read_file_policy()
        required = {k[0] for k in ('delete', 'modify') if policy['enforce_' + k]}
        if not required:
            return 10
        if policy['enforce_sid'] != account_sid():
            return 12
        # The installer already obtained consent. Use the normal desktop validation
        # and SCM handoff, not a file, a command-line whitelist or a machine publication.
        result = start_for_ui(timeout=30, allow_system_effects=True)
        if not result.get('ok') or not result.get('start_requested'):
            return 11 if result.get('start_requested') else 12
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = desktop_defense_history() or {}
            state = status.get('file_state', '').split('_')
            if (len(state) >= 4 and state[:2] == ['observing', 'etw']
                    and state[2] in ('running', 'audit', 'degraded', 'blocked')
                    and state[3] in ('d', 'm', 'dm') and required.issubset(state[3])):
                return 0 if read_file_policy() == policy else 11
            time.sleep(.25)
        return 11
    except Exception:
        return 12


def _desktop_handoff():
    from dataclasses import asdict
    from core.desktop_whitelist import load_entries
    from utils.whitelist import snapshot_identity

    try:
        entries = [asdict(entry) for entry in load_entries()]
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise DefenseControlError('desktop_baseline_unreadable', 'Desktop whitelist could not be read') from exc
    if not entries:
        raise DefenseControlError('desktop_baseline_empty', 'Desktop whitelist contains no entries')
    identity = snapshot_identity(entries)
    # Freshness of this immutable SCM handoff, not a legacy recording timestamp.
    from core.service_file_monitor import account_sid
    payload = json.dumps(dict(version=1, entries=entries, snapshot_id=identity,
                              desktop_sid=account_sid(), recorded_at=time.time()),
                         sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
    if len(payload.encode('utf-8')) > MAX_HANDOFF_BYTES:
        raise DefenseControlError('baseline_too_large', 'Desktop whitelist exceeds the bounded SCM handoff size')
    return payload, identity


def start_for_ui(timeout=120, cancel_event=None, on_event=None, allow_system_effects=False):
    """Start with the current account's saved desktop snapshot; never learn or publish."""
    requested = False
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Start requires explicit consent', 4)
        deadline = _deadline(timeout)
        _check(cancel_event, deadline)
        with _Service('start') as service:
            api, handle = service.api, service.handle
            start_type = _deployment_config(api, handle, service_command())[1]
            if start_type == api.SERVICE_DISABLED:
                raise DefenseControlError('service_disabled', 'Enable the service separately before starting')
            if start_type not in (api.SERVICE_DEMAND_START, api.SERVICE_AUTO_START):
                raise DefenseControlError('unsupported_startup_mode', 'Unsupported service startup mode')
            info = service.query()
            state = info['service_state']
            if state == 'running':
                return _result(True, 'already_running', **info, start_requested=False)
            if state != 'stopped':
                raise DefenseControlError('service_busy', f'Service is {state}; no implicit stop/restart')
            payload, identity = _desktop_handoff()
            if service.query()['service_state'] != 'stopped':
                raise DefenseControlError('service_state_changed', 'Service became active; refusing concurrent start')
            _check(cancel_event, deadline)
            requested = True
            service.start(payload)
            _emit(on_event, 'service_start_requested', snapshot_id=identity)
            while True:
                _check(cancel_event, deadline)
                info = service.query()
                if info['service_state'] == 'running':
                    # The current manual consuming branch publishes no readiness or
                    # acknowledgement. This reports the request, not an active baseline.
                    return _result(True, 'service_running', **info, start_requested=True,
                                   submitted_snapshot_id=identity)
                if info['service_state'] == 'stopped':
                    raise DefenseControlError('service_start_failed',
                                              f"Service stopped during startup (exit {info['service_exit_code']})")
                wait = min(0.25, max(0.0, deadline - time.monotonic()))
                if cancel_event is not None:
                    cancel_event.wait(wait)
                else:
                    time.sleep(wait)
    except (Exception, KeyboardInterrupt) as exc:
        result = _failure(exc)
        result['start_requested'] = requested
        if result['code'] == 'service_error':
            number = _winerror(exc)
            if type(number) is int:
                result['winerror'] = number
        if requested:
            result['next_action'] = 'Query status; service may still start. Stop only through an explicit stop request'
        return result


# 说明：下面名为 stop 的函数负责实现本模块中的一项具体功能。
def stop(timeout=120, cancel_event=None, on_event=None, allow_system_effects=False):
    """Explicitly request stop of the installed service; never install/elevate."""
    return _stop(timeout, cancel_event, on_event, allow_system_effects, require_cli=True)


def stop_for_ui(timeout=120, cancel_event=None, on_event=None, allow_system_effects=False):
    """Use the same stop lifecycle without applying the CLI-only policy."""
    return _stop(timeout, cancel_event, on_event, allow_system_effects, require_cli=False)


def _stop(timeout, cancel_event, on_event, allow_system_effects, *, require_cli):
    requested = False
    try:
        if allow_system_effects is not True:
            raise DefenseControlError('authorization_required', 'Stop requires allow_system_effects=True', 4)
        deadline = _deadline(timeout)
        _check(cancel_event, deadline)
        with _Service('stop') as service:
            if require_cli:
                _require_cli(service)
            else:
                _deployment_config(service.api, service.handle, service_command())
            info = service.query()
            if info['service_state'] == 'stopped':
                return _result(True, 'already_stopped', **info, stop_requested=False)
            if info['service_state'] != 'stop_pending':
                _check(cancel_event, deadline)
                requested = True
                service.stop()
                _emit(on_event, 'service_stop_requested')
            while True:
                _check(cancel_event, deadline)
                info = service.query()
                if info['service_state'] == 'stopped':
                    return _result(True, 'stopped', **info, stop_requested=requested)
                wait = min(0.25, max(0.0, deadline - time.monotonic()))
                if cancel_event is not None:
                    cancel_event.wait(wait)
                else:
                    time.sleep(wait)
    except (Exception, KeyboardInterrupt) as exc:
        result = _failure(exc)
        result['stop_requested'] = requested
        return result
