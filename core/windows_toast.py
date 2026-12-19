"""Windows 11 unpackaged Toast, always rendered under the interactive user."""
from contextlib import closing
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
    app_id, clickable = _register()
    sender, toast = _prepare(app_id, _xml(title, body, warning, page, clickable))
    if str(sender.Setting) not in ("Enabled", "0"):
        return False
    failed = threading.Event()
    def on_failed(*_):
        failed.set()
    # WinRT events remove by registration token, not a second delegate conversion.
    import System
    from Windows.Foundation import TypedEventHandler
    from Windows.UI.Notifications import ToastNotification, ToastFailedEventArgs
    callback = TypedEventHandler[ToastNotification, ToastFailedEventArgs](on_failed)
    event = toast.GetType().GetEvent("Failed")
    token = event.GetAddMethod().Invoke(toast, System.Array[System.Object]([callback]))
    try:
        if deadline is not None and time.monotonic() >= deadline:
            return False
        sender.Show(toast)
        return not failed.wait(0.2)
    finally:
        event.GetRemoveMethod().Invoke(toast, System.Array[System.Object]([token]))


def helper():
    """Noninteractive service child. No notification content in command lines."""
    try:
        import win32api, win32security
        from .process_pause import _token_identity
        identity, title, body, warning, deadline = json.loads(os.environ.pop(_PAYLOAD))
        with closing(win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)) as token:
            current = _token_identity(token, win32security)
        if current[1] and list(current) == identity and type(warning) is bool:
            if show(title, body, warning, "security", deadline):
                return _ACCEPTED
    except Exception:
        pass
    return 1


def send_session(identity, title, body, warning):
    """Service only. Never run the renderer with a SYSTEM token or inherited handles."""
    from utils.user_storage import deployment_mode
    if deployment_mode() != "machine" or not identity or not identity[1]:
        return False
    import win32event, win32process, win32profile, win32security, win32ts
    from .process_pause import _token_identity
    with closing(win32ts.WTSQueryUserToken(identity[1])) as token:
        if _token_identity(token, win32security) != identity:
            return False
        env = win32profile.CreateEnvironmentBlock(token, False)
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        env[_PAYLOAD] = json.dumps([identity, title, body, warning, time.monotonic() + 6])
        startup = win32process.STARTUPINFO()
        startup.lpDesktop = r"winsta0\default"
        process, thread, _, _ = win32process.CreateProcessAsUser(
            token, sys.executable, subprocess.list2cmdline([sys.executable, "--notification-render"]),
            None, None, False, win32process.CREATE_UNICODE_ENVIRONMENT | subprocess.CREATE_NO_WINDOW,
            env, os.path.dirname(sys.executable), startup)
    with closing(process), closing(thread):
        return (win32event.WaitForSingleObject(process, 7500) == win32event.WAIT_OBJECT_0
                and win32process.GetExitCodeProcess(process) == _ACCEPTED)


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
