"""Windows 11 unpackaged Toast, always rendered under the interactive user."""
from contextlib import closing, contextmanager
import hashlib
import json
import os
import subprocess
import sys
import time
from xml.etree import ElementTree as ET


_PAYLOAD = "VIRUSWISE_TOAST_V1"
_ACCEPTED = 21  # distinct from normal application exit
_PAGES = {"security": "查看安全日志", "scan": "查看扫描", "vt": "查看扫描", "home": "打开主页"}


# The service can read the renderer exit code even with no GUI or console.
_STAGES = {30: "读取通知请求", 31: "用户身份校验", 32: "注册应用标识",
           33: "构建 WinRT 通知", 34: "读取 ToastNotifier.Setting",
           35: "绑定失败事件", 36: "发送期限已过", 37: "调用 Show",
           38: "收到 Failed 事件", 39: "释放事件令牌", 40: "检查部署",
           41: "查询用户令牌", 42: "用户环境块", 43: "创建渲染进程",
           44: "等待渲染进程", 45: "渲染超时 7500ms", 46: "用户会话不匹配",
           47: "不是全局安装版", 48: "通知设置未知", 49: "渲染入口"}
_SETTINGS = ("DisabledForApplication", "DisabledForUser", "DisabledByGroupPolicy", "DisabledByManifest")
_STAGES.update({50 + i: name for i, name in enumerate(_SETTINGS)})


def _reason(exc):
    # No exception strings: these may embed command lines, account or file names.
    for name in ("HResult", "hresult", "winerror", "errno"):
        value = getattr(exc, name, None)
        if isinstance(value, int):
            return value & 0xffffffff
    return None


class DeliveryError(Exception):
    def __init__(self, stage, code=None):
        self.stage, self.code = stage, code
        detail = "" if code is None else f" code=0x{code:08X}"
        super().__init__(_STAGES[stage] + detail)

    def exit_code(self):
        # Preserve common HRESULT and Win32 codes exactly, mark other low words.
        tags = {0: 1, 0x8007: 2, 0x8004: 3, 0x8000: 4, 0x8013: 5, 0x8001: 6}
        if self.code is None:
            return self.stage
        return (self.stage << 24) | (tags.get(self.code >> 16, 7) << 16) | (self.code & 0xffff)


def _child_result(code):
    if code == _ACCEPTED:
        return True
    if code in _STAGES:
        raise DeliveryError(code)
    stage, tag = code >> 24, (code >> 16) & 255
    if stage in _STAGES and 1 <= tag <= 7:
        if tag == 7:
            raise DeliveryError(stage) from None
        high = (0, 0, 0x8007, 0x8004, 0x8000, 0x8013, 0x8001)[tag]
        raise DeliveryError(stage, (high << 16) | (code & 0xffff))
    raise DeliveryError(49, code & 0xffffffff)


@contextmanager
def _stage(stage):
    try:
        yield
    except DeliveryError:
        raise
    except Exception as exc:
        raise DeliveryError(stage, _reason(exc)) from exc


def _suffix():
    return hashlib.sha256(os.path.normcase(sys.executable).encode()).hexdigest()[:16]


def _scheme():
    return "viruswise-notice-" + _suffix()


def _register():
    """Per-user shell metadata only; no global protocol or startup entry."""
    import winreg
    from utils.user_storage import is_installer_managed
    app_id = "VirusWise.Desktop." + _suffix()
    def register(path, values):
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, "Software\\Classes\\" + path,
                                0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
            for name, value in values.items():
                try:
                    if winreg.QueryValueEx(key, name) == (value, winreg.REG_SZ):
                        continue
                except FileNotFoundError:
                    pass
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
    register("AppUserModelId\\" + app_id, {"DisplayName": "VirusWise"})
    clickable = is_installer_managed()
    if clickable:
        register(_scheme(), {"": "URL:VirusWise notification", "URL Protocol": ""})
        register(_scheme() + r"\shell\open\command",
                 {"": f'"{sys.executable}" --notification-open "%1"'})
    return app_id, clickable


def _xml(title, body, warning, page, clickable):
    def clean(text, limit):
        return "".join(c for c in text if c.isprintable() or c == "\n")[:limit]
    root = ET.Element("toast")
    binding = ET.SubElement(ET.SubElement(root, "visual"), "binding", template="ToastGeneric")
    ET.SubElement(binding, "text").text = ("⚠ 警告 · " if warning else "信息 · ") + clean(title, 80)
    ET.SubElement(binding, "text").text = clean(body, 480)
    if clickable:
        target = _scheme() + ":" + page
        root.attrib.update(activationType="protocol", launch=target)
        ET.SubElement(ET.SubElement(root, "actions"), "action", activationType="protocol",
                      arguments=target, content=_PAGES[page])
    return ET.tostring(root, encoding="unicode")


def _prepare(app_id, xml):
    # Existing pythonnet / .NET Framework WinRT projection; no PowerShell process.
    import clr  # noqa: F401
    import System
    def rt(name):
        return System.Type.GetType(name + ", Windows, ContentType=WindowsRuntime", True)
    def args(value):
        return System.Array[System.Object]([value])
    doc = System.Activator.CreateInstance(rt("Windows.Data.Xml.Dom.XmlDocument"))
    doc.LoadXml(xml)
    ns = "Windows.UI.Notifications."
    toast = System.Activator.CreateInstance(rt(ns + "ToastNotification"), args(doc))
    factory = next(m for m in rt(ns + "ToastNotificationManager").GetMethods()
                   if m.Name == "CreateToastNotifier" and m.GetParameters().Length == 1)
    return factory.Invoke(None, args(app_id)), toast


def show(title, body, warning, page, deadline=None):
    import threading
    with _stage(32):
        app_id, clickable = _register()
    with _stage(33):
        sender, toast = _prepare(app_id, _xml(title, body, warning, page, clickable))
    with _stage(34):
        try:
            setting = str(sender.Setting)
        except Exception as exc:
            # Unpackaged AUMIDs can lack a notification-settings record before
            # their first Show. Let Windows arbitrate delivery in this case only.
            if _reason(exc) != 0x80070490:  # HRESULT_FROM_WIN32(ERROR_NOT_FOUND)
                raise
        else:
            if setting not in ("Enabled", "0"):
                raise DeliveryError(50 + _SETTINGS.index(setting) if setting in _SETTINGS else 48)
    failed = threading.Event()
    errors = []
    def on_failed(sender, args):
        errors.append(_reason(getattr(args, "ErrorCode", None)))
        failed.set()
    with _stage(35):
        # WinRT events remove by registration token, not a second delegate conversion.
        import System
        from Windows.Foundation import TypedEventHandler
        from Windows.UI.Notifications import ToastNotification, ToastFailedEventArgs
        callback = TypedEventHandler[ToastNotification, ToastFailedEventArgs](on_failed)
        event = toast.GetType().GetEvent("Failed")
        token = event.GetAddMethod().Invoke(toast, System.Array[System.Object]([callback]))
    try:
        if deadline is not None and time.monotonic() >= deadline:
            raise DeliveryError(36)
        with _stage(37):
            sender.Show(toast)
        if failed.wait(0.2):
            raise DeliveryError(38, errors[0])
        return True
    finally:
        with _stage(39):
            event.GetRemoveMethod().Invoke(toast, System.Array[System.Object]([token]))


def helper():
    """Noninteractive service child. No notification content in command lines."""
    try:
        import win32api, win32security
        from .process_pause import _token_identity
        with _stage(30):
            payload = json.loads(os.environ.pop(_PAYLOAD))
            if len(payload) == 5:  # Original service payloads always opened the security log.
                payload.append("security")
            identity, title, body, warning, deadline, page = payload
            if page not in ("security", "home"):
                raise ValueError("Unsupported service notification destination")
        with _stage(31):
            with closing(win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)) as token:
                current = _token_identity(token, win32security)
        if not current[1] or list(current) != identity or type(warning) is not bool:
            raise DeliveryError(46)
        return _ACCEPTED if show(title, body, warning, page, deadline) else 37
    except DeliveryError as exc:
        return exc.exit_code()
    except Exception as exc:
        return DeliveryError(49, _reason(exc)).exit_code()


def send_session(identity, title, body, warning, *, page="security"):
    """Service only. Never run the renderer with a SYSTEM token or inherited handles."""
    with _stage(40):
        from utils.user_storage import deployment_mode
        if deployment_mode() != "machine":
            raise DeliveryError(47)
        if not identity or not identity[1]:
            raise DeliveryError(46)
    with _stage(41):
        import win32event, win32process, win32profile, win32security, win32ts
        from .process_pause import _token_identity
        user = win32ts.WTSQueryUserToken(identity[1])
    with closing(user) as token, _stage(41):
        if _token_identity(token, win32security) != identity:
            raise DeliveryError(46)
        with _stage(42):
            env = win32profile.CreateEnvironmentBlock(token, False)
            env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
            env[_PAYLOAD] = json.dumps([identity, title, body, warning, time.monotonic() + 6, page])
        with _stage(43):
            startup = win32process.STARTUPINFO()
            startup.lpDesktop = r"winsta0\default"
            process, thread, _, _ = win32process.CreateProcessAsUser(
                token, sys.executable, subprocess.list2cmdline([sys.executable, "--notification-render"]),
                None, None, False, win32process.CREATE_UNICODE_ENVIRONMENT | subprocess.CREATE_NO_WINDOW,
                env, os.path.dirname(sys.executable), startup)
    with closing(process), closing(thread), _stage(44):
        if win32event.WaitForSingleObject(process, 7500) != win32event.WAIT_OBJECT_0:
            raise DeliveryError(45)
        return _child_result(win32process.GetExitCodeProcess(process))


def _event(page):
    import win32api, win32security
    from .process_pause import _token_identity
    with closing(win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)) as token:
        sid = _token_identity(token, win32security)[0]
    return f"Local\\VirusWise.Notice.{_suffix()}.{sid}.{page}"


def take_request():
    """A request can only select an existing page. No external paths or commands."""
    import win32event
    for page in _PAGES:
        try:
            name = _event(page)
            with closing(win32event.OpenEvent(0x100000, False, name)) as event:
                if win32event.WaitForSingleObject(event, 0) == win32event.WAIT_OBJECT_0:
                    with closing(win32event.OpenEvent(win32event.EVENT_MODIFY_STATE, False, name + ".ack")) as ack:
                        win32event.SetEvent(ack)
                    return page
        except (OSError, win32event.error):
            continue


def open_page(uri):
    import ctypes, win32event
    page = next((p for p in _PAGES if uri == _scheme() + ":" + p), None)
    if not page:
        return 2
    # Auto-reset request: an already-open UI consumes it without a second instance.
    name = _event(page)
    with (closing(win32event.CreateEvent(None, False, False, name + ".ack")) as ack,
          closing(win32event.CreateEvent(None, False, False, name)) as request):
        win32event.SetEvent(request)
        if win32event.WaitForSingleObject(ack, 1500) == win32event.WAIT_TIMEOUT:
            # Never let an arbitrary protocol invocation silently trigger elevation.
            if ctypes.windll.user32.MessageBoxW(None, "是否打开 VirusWise 主窗口？", "VirusWise", 0x24) != 6:
                return 0
            win32event.SetEvent(request)
            subprocess.Popen([sys.executable], creationflags=subprocess.CREATE_NO_WINDOW)
            win32event.WaitForSingleObject(ack, 25000)  # bounded UAC / startup handoff
    return 0
