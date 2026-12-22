"""Read-only Windows capture session and ConsentStore notices for the interactive account."""
from contextlib import closing, contextmanager
import hashlib
import ntpath
import re
import threading
import time

_DEVICES = {"microphone": "麦克风", "webcam": "摄像头"}
_STORE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
_SECOND = 10_000_000


def _preferences(values):
    result = []
    for device in _DEVICES:
        value = values.get("privacy_" + device, "1")
        if value not in ("1", "0"):
            raise ValueError("Invalid privacy preference")
        result.append(value == "1")
    return tuple(result)


def read_preferences() -> tuple[bool, bool]:
    from utils.config import load_config
    return _preferences(load_config(strict=True))


def save_preference(device: str, enabled: bool) -> bool:
    from utils.config import save_config
    if device not in _DEVICES or type(enabled) is not bool:
        raise ValueError("Invalid privacy setting")
    return save_config({"privacy_" + device: "1" if enabled else "0"}, strict=True)


def _user_preferences(token):
    from win32com.shell import shell, shellcon
    from .browser_extension_setup import _LocalFiles, _local_path

    local = shell.SHGetFolderPath(0, shellcon.CSIDL_LOCAL_APPDATA, token, 0)
    path = _local_path(ntpath.join(local, "VirusWise", "data", "config.txt"), ".txt")
    files = _LocalFiles()
    try:
        # Same fixed-volume, no-reparse, single-link and 64 KiB checks as manifests.
        with files.open(path, read_data=True, exact=True) as handle:
            raw = files._read_manifest_handle(handle)
    except FileNotFoundError:
        return _preferences({})
    values = {}
    for line in raw.decode("utf-8-sig").split("\n"):
        key, sep, value = line.strip().partition("=")
        if sep and key in ("privacy_microphone", "privacy_webcam"):
            values[key] = value
    return _preferences(values)


class _IdentityLost(RuntimeError):
    pass


@contextmanager
def _as_user(identity):
    import win32security as security
    import win32ts
    from .process_pause import _token_identity

    with closing(win32ts.WTSQueryUserToken(identity[1])) as token:
        if _token_identity(token, security) != identity:
            raise _IdentityLost
        security.ImpersonateLoggedOnUser(token)
        try:
            yield token
        finally:
            try:
                security.RevertToSelf()
            except Exception as exc:
                raise _IdentityLost from exc


def _identity(service):
    if service:
        from .software_changes import _active
        return _active()
    import win32api, win32security, win32ts
    from .process_pause import _token_identity

    with closing(win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                                 win32security.TOKEN_QUERY)) as token:
        identity = _token_identity(token, win32security)
    sid, session, _ = identity
    if (session and sid.startswith(("S-1-5-21-", "S-1-12-1-"))
            and win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, session,
                                                   win32ts.WTSConnectState) == win32ts.WTSActive):
        return identity
    return None


def _applications(reg, parent, desktop=False):
    count = reg.QueryInfoKey(parent)[0]
    if count > 4096:
        raise ValueError("ConsentStore too large")
    for index in range(count):
        name = reg.EnumKey(parent, index)
        with reg.OpenKey(parent, name) as key:
            if not desktop and name.lower() == "nonpackaged":
                yield from _applications(reg, key, True)
                continue
            if desktop:
                label = name.rsplit("#", 1)[-1]
                if not re.match(r"^[A-Za-z]:#", name) or not label.lower().endswith(".exe"):
                    continue
            else:
                # Show a package identity, never infer a web site or process.
                if not re.fullmatch(r"[A-Za-z0-9.-]+_[A-Za-z0-9]+", name):
                    continue
                label = name
            if not label.isprintable():
                continue
            try:
                start, kind = reg.QueryValueEx(key, "LastUsedTimeStart")
                stop, end_kind = reg.QueryValueEx(key, "LastUsedTimeStop")
            except FileNotFoundError:
                continue
            if kind == end_kind == reg.REG_QWORD and start > 0:
                app = ntpath.normcase(name.replace("#", "/")) if desktop else name
                yield app.casefold(), (start, stop, label)


def _sample(sid, device):
    import winreg as reg
    path = "\\".join((sid, _STORE, device))
    try:
        root = reg.OpenKey(reg.HKEY_USERS, path, 0, reg.KEY_READ | reg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return {}
    with root:
        return dict(_applications(reg, root))


class _CaptureSessions:
    """Read Core Audio session metadata only. Never activate an audio client."""

    def __init__(self):
        import ctypes as c
        from uuid import UUID

        self.c = c
        self.ptr = c.c_void_p
        self.out = c.POINTER(self.ptr)
        self.ole = c.WinDLL("ole32")
        self.ole.CoInitializeEx.argtypes = [self.ptr, c.c_ulong]
        self.ole.CoInitializeEx.restype = c.c_long
        self.ole.CoCreateInstance.argtypes = [self.ptr, self.ptr, c.c_ulong, self.ptr, self.out]
        self.ole.CoCreateInstance.restype = c.c_long
        self.ole.CoUninitialize.argtypes = []
        self.ole.CoUninitialize.restype = None
        self.enumerator = UUID("BCDE0395-E52F-467C-8E3D-C4579291692E").bytes_le
        self.devices = UUID("A95664D2-9614-4F35-A746-DE8DB63617E6").bytes_le
        self.manager = UUID("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F").bytes_le
        self.control = UUID("BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D").bytes_le
        self.kernel = c.WinDLL("kernel32", use_last_error=True)
        self.image = self.kernel.QueryFullProcessImageNameW
        self.image.argtypes = [self.ptr, c.c_ulong, c.c_wchar_p, c.POINTER(c.c_ulong)]
        self.image.restype = c.c_int
        self._check(self.ole.CoInitializeEx(None, 0))  # MTA on the monitor worker

    def close(self):
        self.ole.CoUninitialize()

    @staticmethod
    def _check(hr):
        if hr < 0:
            raise OSError(f"Audio session query failed: 0x{hr & 0xffffffff:08x}")

    def _call(self, obj, slot, types=(), args=()):
        c = self.c
        table = c.cast(obj, c.POINTER(self.out)).contents
        fn = c.WINFUNCTYPE(c.c_long, self.ptr, *types)(table[slot])
        return fn(obj, *args)

    @contextmanager
    def _object(self, obj=None, slot=0, types=(), args=()):
        item = self.ptr()
        if obj is None:
            hr = self.ole.CoCreateInstance(self.enumerator, None, 1, self.devices, self.c.byref(item))
        else:
            hr = self._call(obj, slot, (*types, self.out), (*args, self.c.byref(item)))
        self._check(hr)
        if not item:
            raise OSError("Missing Core Audio interface")
        try:
            yield item
        finally:
            self._call(item, 2)  # IUnknown::Release

    def _number(self, obj, slot):
        value = self.c.c_uint()
        hr = self._call(obj, slot, (self.c.POINTER(self.c.c_uint),), (self.c.byref(value),))
        self._check(hr)
        # GetProcessId can report success with no unique process. Do not guess.
        return value.value if hr == 0 else None

    def _owner(self, pid, identity):
        import win32api, win32security
        from .process_pause import _token_identity

        with closing(win32api.OpenProcess(0x1000, False, pid)) as process:
            with closing(win32security.OpenProcessToken(process, win32security.TOKEN_QUERY)) as token:
                if _token_identity(token, win32security)[:2] != identity[:2]:
                    return None
            length = self.c.c_ulong(32768)
            buf = self.c.create_unicode_buffer(length.value)
            family = self.kernel.GetPackageFamilyName
            family.argtypes = [self.ptr, self.c.POINTER(self.c.c_ulong), self.c.c_wchar_p]
            if family(int(process), self.c.byref(length), buf) == 0:
                return buf.value.casefold(), buf.value
            length.value = len(buf)
            if self.image(int(process), 0, buf, self.c.byref(length)):
                name = ntpath.basename(buf.value)
                if name and name.isprintable():
                    return ntpath.normcase(buf.value).casefold(), name
        return None

    def _endpoint(self, device, identity, apps):
        c = self.c
        # IMMDevice::Activate(IAudioSessionManager2), GetSessionEnumerator.
        with self._object(device, 3, (self.ptr, c.c_uint, self.ptr), (self.manager, 23, None)) as manager:
            with self._object(manager, 5) as sessions:
                for i in range(self._number(sessions, 3)):
                    with self._object(sessions, 4, (c.c_int,), (i,)) as item:
                        if self._number(item, 3) != 1:  # AudioSessionStateActive
                            continue
                        with self._object(item, 0, (self.ptr,), (self.control,)) as ctl:
                            pid = self._number(ctl, 14)  # IAudioSessionControl2::GetProcessId
                            if not pid or pid <= 4:
                                continue
                            try:
                                owner = self._owner(pid, identity)
                            except Exception:
                                continue  # Exited or inaccessible process.
                            if owner and self._number(ctl, 3) == 1 and self._number(ctl, 14) == pid:
                                apps[owner[0]] = owner[1]

    def sample(self, identity):
        apps = {}
        uint = self.c.c_uint
        with self._object() as enum:
            # EnumAudioEndpoints(eCapture, DEVICE_STATE_ACTIVE), including non-default mics.
            with self._object(enum, 3, (uint, uint), (1, 1)) as devices:
                count = self._number(devices, 3)
                errors = 0
                for i in range(count):
                    try:
                        with self._object(devices, 4, (uint,), (i,)) as device:
                            self._endpoint(device, identity, apps)
                    except OSError:
                        errors += 1
                if not count or errors == count:
                    raise OSError("No accessible capture endpoints")
        return apps


def _starts(previous, current, since, now):
    if previous is None:
        return
    for app, (start, stop, label) in current.items():
        # Only a fresh, advancing FILETIME with an explicit in-use sentinel.
        if (stop == 0 and max(since, now - 10 * _SECOND) < start <= now
                and start > previous.get(app, (0,))[0]):
            yield app, start, label


def _claim(identity, device, app, start):
    import win32event
    # Linked elevated and filtered tokens may have distinct authentication IDs.
    scope = identity[0] if start == "toast" else identity[:2]
    key = repr((scope, device, app, start)).encode("utf-8")
    name = "Global\\VirusWise.Privacy." + hashlib.sha256(key).hexdigest()
    # Only the first creation sets this auto-reset event. Exactly one observer
    # consumes it; do not rely on GetLastError surviving Python calls.
    handle = win32event.CreateEvent(None, False, True, name)
    if win32event.WaitForSingleObject(handle, 0) != win32event.WAIT_OBJECT_0:
        handle.Close()
        return None
    return handle


def _notify(service, identity, device, label):
    title = "VirusWise · 隐私保护"
    body = f"{label} 开始使用{_DEVICES[device]}。"
    if service:
        from .windows_toast import send_session
        return send_session(identity, title, body, False, page="security")
    from .windows_toast import show
    return show(title, body, False, "security")


def _filetime():
    return time.time_ns() // 100 + 116444736000000000


class _Activity:
    """Merge live and registry evidence into one active interval per application."""

    def __init__(self):
        self.live = self.registry = None
        self.since = _filetime()
        self.ended = {}
        self.claims = {}

    def close(self):
        for handle in self.claims.values():
            handle.Close()
        self.claims.clear()

    def starts(self, identity, device, active):
        now = _filetime()
        # Some camera drivers do not produce idle callbacks. Skip the first
        # poll, but allow the first confirmed stream after an unknown baseline.
        if active is None and self.live is None:
            self.live = {}
        self.ended = {k: t for k, t in self.ended.items() if now - t <= 10 * _SECOND}
        before = self.live or {}
        candidates = {}
        if active is not None:
            if self.live is not None:
                for app in before.keys() - active.keys():
                    self.ended[app] = now
                    self._release(app)
                candidates.update((k, v) for k, v in active.items() if k not in before)
            self.live = dict(active)
        try:
            current = _sample(identity[0], device)
        except (OSError, ValueError):
            self.registry = None
        else:
            if active is None and self.registry:
                # No callback alone is not a release. A matching Windows stop
                # can, however, close the last stream even without an idle report.
                for app in list(before):
                    old = self.registry.get(app)
                    row = current.get(app)
                    if old and not old[1] and row and row[0] == old[0] and row[1] >= old[0]:
                        self.live.pop(app, None)
                        self._release(app)
            # A missing/late stop cannot cancel direct evidence of active use.
            for app in list(self.claims):
                if app not in (self.live or {}) and (app not in current or current[app][1]):
                    self._release(app)
            for app, start, label in _starts(self.registry, current, self.since, _filetime()):
                if app in (self.live or {}) or app in before or start <= self.ended.get(app, 0):
                    continue
                # A newer start is sufficient even if polling missed the release.
                self._release(app)
                candidates[app] = label
            self.registry = current
        for app, label in candidates.items():
            if app in self.claims or len(self.claims) >= 128:
                continue
            try:
                handle = _claim(identity, device, app, "active")
            except Exception:
                continue  # An inaccessible shared gate must not create two records.
            if handle is not None:
                self.claims[app] = handle
                yield app, label

    def _release(self, app):
        handle = self.claims.pop(app, None)
        if handle is not None:
            handle.Close()


_COOLDOWN = 600


class _Monitor:
    def __init__(self, service):
        self.service = service
        self.stop = threading.Event()
        self._reported = set()
        self._last_check = None
        self._states = {key: "unknown" for key in _DEVICES}
        self._activity = {}
        self._cooldowns = {}
        self.thread = threading.Thread(target=self._run, name="privacy-monitor", daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)

    def _diagnose(self, stage, error=None):
        # No application names, device IDs, account data or paths in diagnostic logs.
        if stage in self._reported:
            return
        self._reported.add(stage)
        try:
            from .notifier import _diagnosis
            detail = _diagnosis(error) if error is not None else "未收到成功回执"
            message = f"VirusWise: [隐私提醒] {stage}：{detail}"
            if self.service:
                import servicemanager
                servicemanager.LogInfoMsg(message)
            else:
                from utils.logging import main_log
                main_log(message)
        except Exception:
            pass

    def health(self) -> dict[str, str]:
        # No hardware or registry calls from self-check/UI threads.
        states = self._states.copy()
        if not self.thread.is_alive() and not self.stop.is_set():
            return {k: "failed" if v != "disabled" else v for k, v in states.items()}
        if self._last_check is None or time.monotonic() - self._last_check > 30:
            return {k: "unknown" if v != "disabled" else v for k, v in states.items()}
        return states

    def _reset(self):
        for activity in self._activity.values():
            activity.close()
        self._activity.clear()
        self._states = {key: "unknown" for key in _DEVICES}

    def _run(self):
        from contextlib import nullcontext
        if self.service:
            from utils.user_storage import deployment_mode
            if deployment_mode() != "machine":
                return
        account = audio = None
        try:
            try:
                audio = _CaptureSessions()
            except Exception as exc:
                self._diagnose("音频会话初始化失败，使用 Windows 访问记录", exc)
            while not self.stop.is_set():
                try:
                    for key, (expiry, handle) in list(self._cooldowns.items()):
                        if time.monotonic() >= expiry:
                            handle.Close()
                            del self._cooldowns[key]
                    identity = _identity(self.service)
                    if identity != account:
                        self._reset()
                        account = identity
                    if identity:
                        with _as_user(identity) if self.service else nullcontext() as token:
                            enabled = _user_preferences(token) if self.service else read_preferences()
                        # Both metadata sources run on this MTA worker, never under impersonation.
                        live = self._sample_live(identity, enabled, audio)
                        if self.stop.is_set():
                            break
                        if _identity(self.service) != identity:
                            self._reset()
                            continue
                        with _as_user(identity) if self.service else nullcontext() as token:
                            notices = self._poll(identity, enabled, live, token)
                        for device, label in notices:
                            if self.stop.is_set() or _identity(self.service) != identity:
                                break
                            try:
                                if not _notify(self.service, identity, device, label):
                                    self._diagnose("通知投递失败")
                            except Exception as exc:
                                self._diagnose("通知投递失败", exc)
                except _IdentityLost:
                    return
                except Exception as exc:
                    self._diagnose("读取隐私提醒状态失败", exc)
                    self._reset()
                self.stop.wait(1)
        finally:
            self._reset()
            for _, handle in self._cooldowns.values():
                handle.Close()
            if audio is not None:
                audio.close()

    def _sample_live(self, identity, enabled, audio):
        live = {key: None for key in _DEVICES}
        if enabled[0] and audio is not None:
            try:
                live["microphone"] = audio.sample(identity)
            except Exception as exc:
                self._diagnose("麦克风会话查询失败，使用 Windows 访问记录", exc)
        if enabled[1]:
            try:
                from .camera_activity import sample
                live["webcam"] = sample(identity)
            except Exception as exc:
                self._diagnose("摄像头会话查询失败，使用 Windows 访问记录", exc)
        return live

    def _poll(self, identity, enabled, live, token):
        notices = []
        states = {}
        for index, device in enumerate(_DEVICES):
            if not enabled[index]:
                states[device] = "disabled"
                if device in self._activity:
                    self._activity.pop(device).close()
                continue
            states[device] = "active" if live[device] is not None else "unknown"
            if device not in self._activity:
                self._activity[device] = _Activity()
            for app, label in self._activity[device].starts(identity, device, live[device]):
                # Settings may have changed while waiting for a camera callback.
                latest = _user_preferences(token) if self.service else read_preferences()
                if not latest[index] or self.stop.is_set():
                    continue
                if self._record(identity, device, app, label):
                    notices.append((device, label))
        self._states = states
        self._last_check = time.monotonic()
        return notices

    def _record(self, identity, device, app, label):
        from .security_history import log_privacy, last_privacy_toast, _valid_label
        if not _valid_label(label):
            return False
        sid = identity[0]
        key = hashlib.sha256(repr((sid, device, app)).encode("utf-8")).hexdigest()
        toast = False
        if key not in self._cooldowns and len(self._cooldowns) < 1024:
            try:
                gate = _claim(identity, device, app, "toast")
            except Exception as exc:
                gate = None
                self._diagnose("提醒限频状态不可用", exc)
            if gate is not None:
                try:
                    last = last_privacy_toast(sid, key)
                except Exception as exc:
                    self._diagnose("无法读取历史限频状态", exc)
                    last = 0
                elapsed = time.time() - last / 1000
                toast = not last or not 0 <= elapsed < _COOLDOWN
                remaining = _COOLDOWN if toast else _COOLDOWN - elapsed
                self._cooldowns[key] = time.monotonic() + remaining, gate
        try:
            log_privacy(sid, device, label, key, toast)
        except Exception as exc:
            self._diagnose("隐私安全日志写入失败", exc)
        return toast


def start_privacy_monitor(*, service=False):
    return _Monitor(service)
