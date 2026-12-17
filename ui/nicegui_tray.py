"""Windows-only tray integration for the NiceGUI native window process."""

import logging
import sys


_LOG = logging.getLogger(__name__)
_UNAVAILABLE = '无法收进系统托盘，主窗口将保持打开。可在设置中选择「直接退出」。'
__all__ = ['install_tray', 'notify_changes']


def notify_changes(message, stop):
    """A transient Shell icon also works when the native form has no tray icon."""
    from threading import Thread

    def show():
        try:
            import win32con
            import win32gui as gui
            # Message-only window owned by this worker, independent of the native form.
            hwnd = gui.CreateWindow('STATIC', 'VirusWise', 0, 0, 0, 0, 0, -3, 0, 0, None)
            try:
                icon = gui.LoadIcon(0, win32con.IDI_INFORMATION)
                gui.Shell_NotifyIcon(gui.NIM_ADD, (hwnd, 1, gui.NIF_ICON | gui.NIF_TIP, 0, icon, 'VirusWise'))
                try:
                    gui.Shell_NotifyIcon(gui.NIM_MODIFY, (hwnd, 1, gui.NIF_INFO, 0, icon, 'VirusWise',
                                                         message[:125], 10000, 'VirusWise · 软件变更', 1))
                    stop.wait(12)
                finally:
                    gui.Shell_NotifyIcon(gui.NIM_DELETE, (hwnd, 1))
            finally:
                gui.DestroyWindow(hwnd)
        except Exception:
            _LOG.exception('Software change notification unavailable')

    Thread(target=show, daemon=True, name='software-notification').start()


_hidden = None
_popup_sender = None


def popup_command(nonce, until):
    if _popup_sender is None:
        raise RuntimeError('No native popup host')
    _popup_sender.send((nonce, until))


def tray_hidden():
    return _hidden is not None and _hidden.is_set()


class TrayStartup:
    """Keep the Event out of NiceGUI's pre-spawn pickle probe."""

    def __init__(self, exit_requested, hidden=None, popup=None):
        global _hidden, _popup_sender
        from multiprocessing import Event, Pipe
        if exit_requested is not None and popup is None:
            popup, _popup_sender = Pipe(duplex=False)
        self.popup = popup
        self.exit_requested = exit_requested
        _hidden = Event() if hidden is None and exit_requested is not None else hidden
        self.hidden = _hidden

    def __reduce__(self):
        from multiprocessing.context import get_spawning_popen
        return TrayStartup, ((self.exit_requested, self.hidden, self.popup)
                             if get_spawning_popen() is not None else (None, None, None))

    def __call__(self):
        install_tray(self.exit_requested)
        if self.popup is not None:
            from threading import Thread
            Thread(target=_popup_host, args=(self.popup, self.exit_requested),
                   daemon=True, name='VirusWise alert host').start()


def _popup_host(pipe, exiting):
    """Native child: open only a same-origin view, never receive a service token."""
    import re
    import webview
    from time import monotonic
    from urllib.parse import urlsplit
    from ui.nicegui_download_alert import _WindowsDesktop, _bounds

    main = webview.windows[0]
    native = _WindowsDesktop()
    current = window = None
    expires = 0
    try:
        while not exiting.is_set() and not main.events.closed.is_set():
            if window is not None and monotonic() >= expires:
                window.destroy()
                current = window = None
            if not pipe.poll(.15):
                continue
            nonce, until = pipe.recv()
            if not re.fullmatch('[0-9a-f]{32}', nonce):
                continue
            if not until:
                if nonce == current:
                    expires = 0
                continue
            if until <= monotonic():
                continue
            if window is not None:
                window.destroy()
                current = window = None
            origin = urlsplit(main.get_current_url())
            if origin.scheme != 'http' or origin.hostname != '127.0.0.1' or not origin.port:
                continue
            x, y, width, height = _bounds(native.work_area(), 96)
            url = f'http://127.0.0.1:{origin.port}/defense-notice/{nonce}'
            window = webview.create_window('VirusWise · 主动防御', url=url, x=x, y=y,
                width=width, height=height, frameless=True, easy_drag=False, resizable=False,
                focus=False, on_top=True, background_color='#fbfdff')
            current, expires = nonce, until
    except (EOFError, OSError):
        pass
    except Exception:
        _LOG.exception('Desktop alert host unavailable')
    finally:
        if window is not None and not window.events.closed.is_set():
            window.destroy()
        pipe.close()


def install_tray(exit_requested=None) -> None:
    """Pass as app.native.start_args['func']; requires the main WinForms window."""
    if sys.platform != 'win32':
        return

    import webview

    window = webview.windows[0]

    def report_install_failure():
        _LOG.exception('Could not install the VirusWise tray handler')
        if not window.events.closed.is_set():
            import ctypes
            from threading import Thread

            # A warning must not keep the native process alive after close.
            Thread(target=ctypes.windll.user32.MessageBoxW, daemon=True,
                   args=(None, '无法启用系统托盘；关闭窗口将直接退出。', 'VirusWise', 0x30)).start()

    def bind():
        if form.IsDisposed:
            return
        try:
            _bind(form, exit_requested)
        except Exception:
            report_install_failure()

    try:
        # pywebview starts this callback on a worker before creating its form.
        if not window.events.shown.wait(10):
            raise RuntimeError('Timed out waiting for the main native window')
        from System import Action
        from System.Windows.Forms import Form

        form = window.native
        if not isinstance(form, Form):
            raise RuntimeError('The main native window is not a WinForms form')
        form.BeginInvoke(Action(bind))
    except Exception:
        report_install_failure()


def _registration_field(notify_icon_type):
    import clr
    from System.Reflection import BindingFlags

    # NotifyIcon.Visible is just the requested state. WinForms does not expose
    # the Shell_NotifyIcon(NIM_ADD) result publicly; if we cannot verify that
    # result, don't hide the main window. Field names differ across runtimes.
    clr_type = clr.GetClrType(notify_icon_type)
    for name in ('added', '_added'):
        field = clr_type.GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)
        if field is not None and field.FieldType.FullName == 'System.Boolean':
            return field
    raise RuntimeError('This WinForms runtime does not expose NotifyIcon registration status')


def _bind(form, exit_requested=None) -> None:
    from System.Drawing import SystemIcons
    from System.Windows.Forms import (
        CloseReason, ContextMenuStrip, FormWindowState, MessageBox,
        MessageBoxButtons, MessageBoxIcon, NotifyIcon,
    )
    from ui.nicegui_preferences import desktop_close_action
    from utils.config import load_config

    icon = None
    menu = None
    exiting = False
    warning_open = False

    def warn(message):
        nonlocal warning_open
        if warning_open or form.IsDisposed:
            return
        warning_open = True
        try:
            MessageBox.Show(form, message, 'VirusWise', MessageBoxButtons.OK, MessageBoxIcon.Warning)
        finally:
            warning_open = False

    def remove_icon(*_):
        nonlocal icon, menu
        current_icon, current_menu = icon, menu
        icon = menu = None
        if current_icon is not None:
            try:
                current_icon.Dispose()
            except Exception:
                _LOG.exception('Could not dispose the VirusWise notification icon')
        if current_menu is not None:
            try:
                current_menu.Dispose()
            except Exception:
                _LOG.exception('Could not dispose the VirusWise tray menu')

    def open_window(*_):
        try:
            if form.WindowState == FormWindowState.Minimized:
                form.WindowState = FormWindowState.Normal
            form.Show()
            form.Activate()
        except Exception:
            _LOG.exception('Could not restore the VirusWise main window')
            warn('无法打开主窗口。仍可从系统托盘菜单退出程序。')
        else:
            remove_icon()

    def exit_program(*_):
        nonlocal exiting
        if exiting:
            return
        exiting = True
        try:
            # Follow the ordinary WinForms / pywebview close path so NiceGUI
            # runs its existing shutdown handlers in the parent process.
            form.Close()
        finally:
            exiting = False

    def on_closing(_, args):
        nonlocal icon, menu
        # Never veto logoff, system shutdown or Application.Exit. Honor any
        # earlier veto from pywebview (e.g. a declined close confirmation).
        if args.CloseReason != CloseReason.UserClosing or exiting or args.Cancel:
            return
        if exit_requested is not None and exit_requested.is_set():
            return
        if warning_open:
            args.Cancel = True
            return
        try:
            if desktop_close_action(load_config(strict=True)) == 'exit':
                return
            if icon is None:
                registered = _registration_field(NotifyIcon)
                menu = ContextMenuStrip()
                menu.Items.Add('打开主窗口').Click += open_window
                menu.Items.Add('退出程序').Click += exit_program
                icon = NotifyIcon()
                icon.Text = 'VirusWise'
                icon.Icon = form.Icon or SystemIcons.Application
                icon.ContextMenuStrip = menu
                icon.DoubleClick += open_window
                icon.Visible = True
                if not registered.GetValue(icon):
                    raise RuntimeError('Windows Shell rejected the notification icon')
            form.Hide()
            if _hidden is not None:
                _hidden.set()
            args.Cancel = True
        except Exception:
            args.Cancel = True
            _LOG.exception('Could not hide the VirusWise main window to the tray')
            remove_icon()
            if not form.Visible:
                form.Show()
            warn(_UNAVAILABLE)

    # A vetoed close (including a cancelled Windows session end) must leave
    # the icon intact. Dispose only once the form actually closes or is disposed.
    def visibility(*_):
        if form.Visible and _hidden is not None and _hidden.is_set():
            _hidden.clear()
            remove_icon()

    form.VisibleChanged += visibility
    form.FormClosed += remove_icon
    form.Disposed += remove_icon
    form.FormClosing += on_closing
