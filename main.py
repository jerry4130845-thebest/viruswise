# 文件作用：程序入口：负责启动界面、处理命令行参数，并协调其他模块。
import os
import sys
import subprocess

ENTRY_SCRIPT = os.path.abspath(__file__)
PROJECT_ROOT = os.path.dirname(ENTRY_SCRIPT)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

DESKTOP_ELEVATED = '--desktop-elevated'
DESKTOP_STANDARD = '--desktop-standard'


def is_admin():
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# 说明：下面名为 write result 的函数负责实现本模块中的一项具体功能。
def _write_result(result):
    """Management uses the controller result dict, not the CLI envelope."""
    import json
    try:
        print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
        sys.stdout.flush()
    except (OSError, ValueError, AttributeError):

        sys.stdout = None
        return 5
    return result["exit_code"]


# 说明：下面名为 error 的函数负责实现本模块中的一项具体功能。
def _error(code, exit_code, message):
    return _write_result(dict(ok=False, ready=False, code=code,
                              exit_code=exit_code, error=message))


# 说明：下面名为 install elevated 的函数负责实现本模块中的一项具体功能。
def _install_elevated():
    """Wait for one UAC child; only its exit status crosses the privilege boundary."""
    process = None
    launched = False
    try:
        import win32api
        import win32event
        import win32process
        from win32com.shell import shell, shellcon

        args = ["--install", "--elevated-install"]
        if not getattr(sys, "frozen", False):
            args.insert(0, ENTRY_SCRIPT)
        info = shell.ShellExecuteEx(
            fMask=shellcon.SEE_MASK_NOCLOSEPROCESS,
            lpVerb="runas", lpFile=sys.executable,
            lpParameters=subprocess.list2cmdline(args),
            lpDirectory=PROJECT_ROOT, nShow=1)
        launched = True
        process = info.get("hProcess")
        if not process:
            return _error("elevation_wait_failed", 5,
                          "UAC launch returned no process handle; installation outcome is unknown. "
                          "Inspect service state before retrying; no service start was requested.")

        while True:
            status = win32event.WaitForSingleObject(process, 200)
            if status == win32event.WAIT_OBJECT_0:
                break
            if status != win32event.WAIT_TIMEOUT:
                raise RuntimeError("Unexpected process wait result: %s" % status)
        exit_code = win32process.GetExitCodeProcess(process)
        return _write_result(dict(
            ok=exit_code == 0, ready=False,
            code="elevated_child_exited", exit_code=exit_code,
            child_exit_code=exit_code, evidence="child_exit_code_only",
            message="Elevated installer exited with code %s. "
                    "Its controller JSON was not captured: this does not independently verify "
                    "installation or service readiness. No service start was requested." % exit_code))
    except ImportError:
        return _error("dependency_missing", 3,
                      "pywin32 ShellExecuteEx and process waiting are required for install elevation.")
    except KeyboardInterrupt:
        return _error("cancelled", 130,
                      "Waiting for UAC/installation was interrupted; an elevated child may still run. "
                      "Inspect service state before retrying; no service start was requested.")
    except Exception as exc:
        winerror = getattr(exc, "winerror", None)
        if winerror is None and exc.args and isinstance(exc.args[0], int):
            winerror = exc.args[0]
        if not launched and winerror == 1223:
            return _error("elevation_cancelled", 1223,
                          "Windows UAC was cancelled; the elevated installer was not started.")
        return _error("elevation_wait_failed" if launched else "elevation_failed", 5,
                      ("Unable to confirm elevated installer completion; installation outcome is unknown. "
                       "Inspect service state before retrying. " if launched else
                       "Unable to launch the elevated installer. ") +
                      "Windows error: %s. No service start was requested." % winerror)
    finally:
        if process:
            try:
                win32api.CloseHandle(process)
            except Exception:

                pass


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args == [DESKTOP_STANDARD] or (args[0] == DESKTOP_ELEVATED and len(args) <= 2):
        if os.name != 'nt':
            return _error('unsupported_platform', 3, 'The VirusWise desktop requires Windows.')
        from nicegui_main import launch_desktop

        return launch_desktop(elevated=is_admin(), relaunched=bool(args and args[0] == DESKTOP_ELEVATED),
                              standard=args == [DESKTOP_STANDARD], handoff=args[1] if len(args) == 2 else None)
    if args[0] in ('--download-inbox', '--inbox-ui', '--viruswise-uac-relaunch'):
        from core.download_inbox_launch import DISABLED_REASON

        return _error('browser_intake_disabled', 3, DISABLED_REASON)
    if args[0] == '--post-update':
        return _error('manual_migration_required', 3, 'VirusWise 2.7.3 requires manual migration.')
    if os.name != 'nt' or not getattr(sys, 'frozen', False):
        return _dispatch(args)
    # These help paths never read/write installation state. An ordinary install
    # request only waits for the elevated child, which takes the lease itself.
    if args in (['--help'], ['-h'], ['--cli', '--help'], ['--cli', '-h']):
        return _dispatch(args)
    if args in (['--install'], ['--install', '--elevated-install']):
        from utils.user_storage import deployment_mode

        mode = deployment_mode()
        if mode in ('user', 'portable', 'unknown'):
            return _error('invalid_deployment', 4,
                          'Install the service from the protected all-users VirusWise deployment.')
        if args == ['--install'] and not is_admin():
            if mode == 'machine':
                # The marker identifies intent only. Validate the package before
                # allowing Windows to launch it with an administrator token.
                try:
                    from core.defense_control import _validate_service_deployment

                    _validate_service_deployment()
                except Exception:
                    return _error('invalid_deployment', 4,
                                  'The all-users VirusWise deployment could not be verified.')
            return _install_elevated()
    from contextlib import ExitStack
    from updater import application_gate, UpdateError
    with ExitStack() as stack:
        try:
            stack.enter_context(application_gate())
        except (OSError, ValueError, UpdateError) as exc:
            return _error('update_gate', 5, str(exc))
        return _dispatch(args)


def _dispatch(args):
    if args == ['--resume-upgrade-defense']:
        if os.name != 'nt' or not getattr(sys, 'frozen', False) or not is_admin():
            return 12
        from core.defense_control import resume_after_upgrade
        return resume_after_upgrade()
    if getattr(sys, "frozen", False) and args[0] in ("--notification-render", "--notification-open"):
        from core import windows_toast
        if args == ["--notification-render"]:
            return windows_toast.helper()
        if args[0] == "--notification-open" and len(args) == 2:
            return windows_toast.open_page(args[1])
        return 2
    if args[0] == "--cli":
        from cli import main as cli_main
        return cli_main(args[1:])
    if args in (["--help"], ["-h"]):
        print("VirusWise [--install | --uninstall | --cli <arguments> | --help]\n"
              "No arguments: Windows NiceGUI desktop. --install/--uninstall: explicit administrator operations,\n"
              "JSON results; --install requests Windows UAC when needed and waits for completion.\n"
              "--uninstall never elevates automatically. Neither operation starts the service.\n"
              "--cli: existing automation CLI (try --cli --help).\n"
              "--service: internal Windows SCM host, not a manual defense start command.")
        return 0
    elevated_install = args == ["--install", "--elevated-install"]
    if elevated_install:
        args = ["--install"]
    if len(args) != 1 or args[0] not in ("--install", "--uninstall", "--service"):
        return _error("invalid_arguments", 2,
                      "Choose one mode; --install, --uninstall and --service accept no extra arguments.")
    if os.name != "nt":
        return _error("unsupported_platform", 3, "Windows service operations require Windows.")
    try:
        if args[0] == "--service":
            from core.active_defense import run_service_host
            run_service_host()
            return 0
        if args[0] == "--install" and not is_admin():
            if elevated_install:
                return _error("elevation_failed", 4,
                              "Elevated installer still lacks administrator rights; refusing another UAC request.")
            return _install_elevated()
        from core import defense_control
        action = defense_control.install if args[0] == "--install" else defense_control.uninstall
        return _write_result(action(allow_system_effects=True))
    except ImportError:
        return _error("dependency_missing", 3, "Required service runtime dependencies are unavailable.")
    except KeyboardInterrupt:
        return _error("cancelled", 130, "Operation interrupted; inspect service state before retrying.")
    except Exception:
        return _error("service_error", 5,
                      "Service operation failed; --service must be launched by Windows SCM.")


if __name__ == '__main__':
    import multiprocessing

    sys.dont_write_bytecode = True
    multiprocessing.freeze_support()
    sys.exit(main())
