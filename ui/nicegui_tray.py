"""Windows-only tray integration for the NiceGUI native window process."""

import logging
import sys


_LOG = logging.getLogger(__name__)
_UNAVAILABLE = '无法收进系统托盘，主窗口将保持打开。可在设置中选择「直接退出」。'
__all__ = ['install_tray', 'notify_changes']


def notify_changes(message, stop, *, title='VirusWise · 软件变更', warning=False):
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
                                                         message[:125], 10000, title[:63], 2 if warning else 1))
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
_popup_ready = None


def popup_available():
    return _popup_sender is not None and _popup_ready is not None and _popup_ready.is_set()


def popup_command(nonce, until, *, expanded=None):
    from queue import Full
    if not popup_available():
        raise RuntimeError('No native popup host')
    try:
        _popup_sender.put_nowait((nonce, until, expanded))
    except Full as exc:
        raise RuntimeError('Popup host busy') from exc


def tray_hidden():
    return _hidden is not None and _hidden.is_set()


class TrayStartup:
    """Keep shared objects out of NiceGUI's pre-spawn pickle probe."""

    def __init__(self, exit_requested, hidden=None, popup=None, ready=None):
        global _hidden, _popup_sender, _popup_ready
        from multiprocessing import Event, Queue
        if exit_requested is not None and popup is None:
            popup = _popup_sender = Queue(maxsize=8)
            popup.cancel_join_thread()
            ready = _popup_ready = Event()
        self.popup = popup
        self.ready = ready
        self.exit_requested = exit_requested
        _hidden = Event() if hidden is None and exit_requested is not None else hidden
        self.hidden = _hidden

    def __reduce__(self):
        from multiprocessing.context import get_spawning_popen
        return TrayStartup, ((self.exit_requested, self.hidden, self.popup, self.ready)
                             if get_spawning_popen() is not None else (None, None, None, None))

    def __call__(self):
        install_tray(self.exit_requested)
        if self.popup is not None:
            import webview
            from System import Action
            form = webview.windows[0].native
            form.BeginInvoke(Action(lambda: _popup_host(form, self.popup, self.ready, self.exit_requested)))


def _popup_host(main, commands, ready, exiting):
    """Run on the existing WinForms dispatcher. Never receive a service token."""
    import re
    from queue import Empty
    from time import monotonic
    from System.Windows.Forms import Timer

    timer = Timer()
    timer.Interval = 60
    window = current = None
    expanded_view = False
    expires = 0

    def shutdown(*_):
        ready.clear()
        timer.Dispose()
        if window is not None:
            window.Dispose()

    def tick(*_):
        nonlocal window, current, expires, expanded_view
        if exiting.is_set():
            timer.Stop()
            ready.clear()
            return
        try:
            if window is not None and (window.IsDisposed or monotonic() >= expires):
                window.Dispose()
                window = current = None
            if window is not None:
                try:
                    _fit_popup(window, expanded_view)
                except Exception:
                    window.Dispose()
                    window = current = None
                    raise
            nonce, until, expanded = commands.get_nowait()
            if not re.fullmatch('[0-9a-f]{32}', nonce):
                return
            if expanded is not None:
                if window is not None and nonce == current and until == expires:
                    expanded_view = expanded is True
                    _fit_popup(window, expanded_view)
                return
            if not until:
                if nonce == current:
                    expires = 0
                return
            if until <= monotonic():
                return
            if window is not None:
                window.Dispose()
                window = current = None
            window = _create_popup(main, nonce)
            expanded_view = False
            current, expires = nonce, until
        except Empty:
            pass
        except Exception as exc:
            _LOG.warning('Defense popup host failed (%s)', type(exc).__name__)

    timer.Tick += tick
    main.FormClosed += shutdown
    timer.Start()
    ready.set()


def _popup_bounds(work, dpi, expanded=False):
    """WinForms work area and bounds share native units; scale CSS targets once."""
    left, top, right, bottom = work
    scale = max(1, dpi / 96)
    w, h = right - left, bottom - top
    margin = min(round(16 * scale), w // 10, h // 10)
    width = min(w - 2 * margin, round(460 * scale))
    height = min(h - 2 * margin, round((550 if expanded else 290) * scale))
    return right - margin - width, bottom - margin - height, width, height


def _fit_popup(window, expanded):
    from System.Windows.Forms import Screen
    work = Screen.FromControl(window).WorkingArea
    dpi = getattr(window, 'DeviceDpi', 96)
    bounds = _popup_bounds((work.Left, work.Top, work.Right, work.Bottom), dpi, expanded)
    if bounds != (window.Left, window.Top, window.Width, window.Height):
        window.SetBounds(*bounds)


def _create_popup(main, nonce):
    # pywebview clears all cookies when initializing each private Edge window.
    # Reuse the authenticated profile without running that initializer again.
    from urllib.parse import urlsplit
    import win32con
    import win32gui
    from System.Windows.Forms import DockStyle, Form, FormBorderStyle, FormStartPosition, Screen
    from Microsoft.Web.WebView2.WinForms import WebView2

    origin = urlsplit(str(main.webview.Source))
    if origin.scheme != 'http' or origin.hostname != '127.0.0.1' or not origin.port:
        raise RuntimeError('Desktop origin unavailable')
    url = f'http://127.0.0.1:{origin.port}/defense-notice/{nonce}'
    work = Screen.FromControl(main).WorkingArea
    form = Form()
    try:
        form.Text = 'VirusWise · 主动防御'
        form.FormBorderStyle = getattr(FormBorderStyle, 'None')
        form.ShowInTaskbar = False
        form.TopMost = True
        form.StartPosition = FormStartPosition.Manual
        form.SetBounds(*_popup_bounds((work.Left, work.Top, work.Right, work.Bottom), getattr(main, 'DeviceDpi', 96)))
        view = WebView2()
        view.CreationProperties = main.webview.CreationProperties
        view.Dock = DockStyle.Fill
        form.Controls.Add(view)

        def initialized(sender, args):
            if form.IsDisposed:
                return
            try:
                if not args.IsSuccess:
                    raise RuntimeError('WebView2 initialization failed')
                core = sender.CoreWebView2
                core.Settings.AreDevToolsEnabled = False
                core.Settings.AreDefaultContextMenusEnabled = False
                core.Settings.AreBrowserAcceleratorKeysEnabled = False
                core.NewWindowRequested += lambda _, event: setattr(event, 'Handled', True)
                core.DownloadStarting += lambda _, event: setattr(event, 'Cancel', True)
                core.NavigationStarting += lambda _, event: setattr(event, 'Cancel', event.Uri != url)
                core.Navigate(url)
            except Exception as exc:
                _LOG.warning('Defense WebView2 initialization failed (%s)', type(exc).__name__)
                form.Close()

        view.CoreWebView2InitializationCompleted += initialized
        hwnd = form.Handle.ToInt64()
        style = win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE)
        win32gui.SetWindowLong(hwnd, win32con.GWL_EXSTYLE, style | win32con.WS_EX_NOACTIVATE)
        form.Show()
        _fit_popup(form, False)
        view.EnsureCoreWebView2Async(None)
        return form
    except Exception:
        form.Dispose()
        raise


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
