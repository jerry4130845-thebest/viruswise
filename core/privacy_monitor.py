"""Read-only Windows ConsentStore start notices for the interactive account."""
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
                yield name.casefold(), (start, stop, label)


def _sample(sid, device):
    import winreg as reg
    path = "\\".join((sid, _STORE, device))
    try:
        root = reg.OpenKey(reg.HKEY_USERS, path, 0, reg.KEY_READ | reg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return {}
    with root:
        return dict(_applications(reg, root))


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
    key = repr((identity[:2], device, app, start)).encode("utf-8")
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
        from .notifier import Level, service_notice
        service_notice(identity, title, body, Level.INFO, lambda: None, page="home")
    else:
        # The generic desktop queue collapses identical text within three seconds,
        # even when two distinct start times were observed.
        from .windows_toast import show
        show(title, body, False, "home")


def _filetime():
    return time.time_ns() // 100 + 116444736000000000


class _Monitor:
    def __init__(self, service):
        self.service = service
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="privacy-monitor", daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)

    def _run(self):
        from contextlib import nullcontext
        if self.service:
            from utils.user_storage import deployment_mode
            if deployment_mode() != "machine":
                return
        previous = {}
        account = None
        claims = []
        try:
            while not self.stop.is_set():
                while claims and claims[0][0] <= time.monotonic():
                    claims.pop(0)[1].Close()
                try:
                    identity = _identity(self.service)
                    if identity != account:
                        previous.clear()
                        account = identity
                    if identity:
                        with _as_user(identity) if self.service else nullcontext() as token:
                            notices = self._poll(identity, previous, token, claims)
                        for device, label in notices:
                            if self.stop.is_set() or _identity(self.service) != identity:
                                break
                            try:
                                _notify(self.service, identity, device, label)
                            except Exception:
                                continue  # Delivery failures must not reset evidence.
                except _IdentityLost:
                    return  # Never continue this thread with an uncertain token.
                except Exception:
                    previous.clear()  # Re-baseline after unavailable or ambiguous evidence.
                self.stop.wait(1)
        finally:
            for _, handle in claims:
                handle.Close()

    def _poll(self, identity, previous, token, claims):
        notices = []
        preferences = None
        for index, device in enumerate(_DEVICES):
            before = _filetime()
            try:
                current = _sample(identity[0], device)
            except (OSError, ValueError):
                previous.pop(device, None)
                continue
            # Store the baseline time, not the preceding poll: Windows can
            # publish a start several ticks late. _starts also caps its age.
            old, since = previous.get(device, (None, before))
            previous[device] = current, since
            for app, start, label in _starts(old, current, since, _filetime()):
                if preferences is None:
                    preferences = _user_preferences(token) if self.service else read_preferences()
                if not preferences[index] or len(claims) >= 64:
                    continue
                try:
                    handle = _claim(identity, device, app, start)
                except Exception:
                    continue  # Unavailable or inaccessible shared event: fail closed.
                if handle is not None:
                    claims.append((time.monotonic() + 15, handle))
                    notices.append((device, label))
        return notices


def start_privacy_monitor(*, service=False):
    return _Monitor(service)
