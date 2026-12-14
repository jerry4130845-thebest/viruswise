"""Windows-only heartbeat self-test. No ETW, external targets or application hooks."""

import ctypes
import json
import subprocess
import sys
import threading
import time


def run():
    """Report a heartbeat stall and recovery for just this invocation's child."""
    result = dict(confirmed=False, paused=False, resumed=False, watchdog=False)
    try:
        if sys.platform != 'win32' or getattr(sys, 'frozen', False):
            raise RuntimeError('requires Windows Python')
        import msvcrt
        import win32job
        import win32pipe

        native = ctypes.WinDLL('ntdll')
        for fn in (native.NtSuspendProcess, native.NtResumeProcess):
            fn.argtypes = (ctypes.c_void_p,)
            fn.restype = ctypes.c_long

        # The sole job handle is non-inheritable. If this parent disappears,
        # Windows reaps the worker even while its threads are suspended.
        job = win32job.CreateJobObject(None, '')
        try:
            level = win32job.JobObjectExtendedLimitInformation
            limits = win32job.QueryInformationJobObject(job, level)
            limits['BasicLimitInformation']['LimitFlags'] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            win32job.SetInformationJobObject(job, level, limits)
            worker = 'import os,time\nfor _ in range(80): os.write(1,b"."); time.sleep(.01)'
            child = subprocess.Popen([sys.executable, '-I', '-B', '-S', '-c', worker],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, close_fds=True, bufsize=0,
                                     creationflags=subprocess.CREATE_NO_WINDOW)
            try:
                handle = int(child._handle)
                win32job.AssignProcessToJobObject(job, handle)
                pipe = msvcrt.get_osfhandle(child.stdout.fileno())
                # Only 80 bytes are ever written; never drain the pipe during sampling.
                def expire():
                    result['watchdog'] = True
                    child.kill()

                guard = threading.Timer(3.0, expire)
                guard.daemon = True
                guard.start()
                try:
                    if any(child.stdout.read(1) != b'.' for _ in range(4)):
                        raise RuntimeError('heartbeat unavailable')
                    if native.NtSuspendProcess(handle) != 0:
                        raise RuntimeError('suspend failed')
                    try:
                        before = win32pipe.PeekNamedPipe(pipe, 0)[1]
                        start = time.perf_counter()
                        time.sleep(.25)
                        after = win32pipe.PeekNamedPipe(pipe, 0)[1]
                        result.update(paused=before == after and child.poll() is None,
                                      pause_ms=round((time.perf_counter()-start)*1000, 3))
                    finally:
                        if native.NtResumeProcess(handle) != 0:
                            raise RuntimeError('resume failed')
                    time.sleep(.1)
                    later = win32pipe.PeekNamedPipe(pipe, 0)[1]
                    result.update(beats=[before, after, later], resumed=later > after)
                    result['confirmed'] = result['paused'] and result['resumed'] and child.wait(2) == 0
                finally:
                    guard.cancel()
                    guard.join()
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait(2)
                child.stdout.close()
        finally:
            job.Close()
    except Exception as exc:
        result.update(confirmed=False, error=str(exc))
    print(json.dumps(result, separators=(',', ':')))
    return result


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit('no arguments accepted')
    raise SystemExit(0 if run()['confirmed'] else 1)
