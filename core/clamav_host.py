"""One Windows spawn per scan, contained before loading the scanning engine."""
import json
import math
import multiprocessing
import os
import queue
import threading
from contextlib import contextmanager, suppress

from core.clamav import _check

_FRAME = 1 << 20
_MEMORY = 3 << 30
_START = b'{"op":"start"}'
_CLOSE = b'{"op":"close"}'


def _child(connection):
    with connection:
        # No engine imports or application requests before Job assignment.
        if connection.recv_bytes(len(_START)) != _START:
            return
        from core.clamav_pool import serve
        serve(connection)


def _job():
    import win32job as api
    import uuid
    job = api.CreateJobObject(None, 'VirusWiseScan-' + uuid.uuid4().hex)
    try:
        level = api.JobObjectExtendedLimitInformation
        limits = api.QueryInformationJobObject(job, level)
        flags = (api.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | api.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                 api.JOB_OBJECT_LIMIT_PROCESS_MEMORY)
        limits['BasicLimitInformation'].update(LimitFlags=flags, ActiveProcessLimit=1)
        limits['ProcessMemoryLimit'] = _MEMORY
        api.SetInformationJobObject(job, level, limits)
        actual = api.QueryInformationJobObject(job, level)
        basic = actual['BasicLimitInformation']
        if (basic['LimitFlags'] & flags != flags or basic['ActiveProcessLimit'] != 1
                or actual['ProcessMemoryLimit'] != _MEMORY):
            raise OSError('ClamAV worker limits could not be verified')
        return job
    except BaseException:
        job.Close()
        raise


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('Duplicate worker key')
    return obj


def _number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError('Invalid worker number')
    return number


def _decode(frame):
    if not 0 < len(frame) <= _FRAME:
        raise ValueError('Invalid worker frame length')
    reply = json.loads(frame.decode('utf-8'), object_pairs_hook=_object,
                       parse_constant=_number, parse_float=_number)
    if type(reply) is not dict:
        raise ValueError('Expected a worker object')
    return reply


def _io(connection, commands, replies):
    # Even a send can block if the child stalls. Only this daemon owns pipe I/O.
    try:
        connection.send_bytes(_START)
        while True:
            frame = commands.get()
            if frame is not None:
                connection.send_bytes(frame)
            if frame is _CLOSE:
                return
            replies.put_nowait(_decode(connection.recv_bytes(_FRAME)))
    except Exception as exc:
        with suppress(queue.Full):
            replies.put_nowait(exc)


@contextmanager
def worker(deadline, cancel_event):
    """Yield a serial exchange callable; None receives one additional JSON frame."""
    _check(deadline, cancel_event)
    if os.name != 'nt':
        raise OSError('ClamAV worker requires Windows')
    parent = child = process = job = io = None
    commands, replies = queue.Queue(2), queue.Queue(1)
    failed = False

    def exchange(request):
        nonlocal failed
        if failed:
            raise OSError('ClamAV worker is no longer available')
        failed = True
        _check(deadline, cancel_event)
        try:
            frame = None
            if request is not None:
                if type(request) is not dict:
                    raise ValueError('Expected a request object')
                frame = json.dumps(request, ensure_ascii=False, allow_nan=False,
                                   separators=(',', ':')).encode('utf-8')
                if len(frame) > _FRAME:
                    raise ValueError('Worker request too large')
            commands.put_nowait(frame)
        except Exception as exc:
            raise OSError('Invalid ClamAV worker request') from exc
        while True:
            _check(deadline, cancel_event)
            try:
                result = replies.get(timeout=.05)
            except queue.Empty:
                if not io.is_alive() and replies.empty():
                    raise OSError('ClamAV worker disconnected')
                continue
            _check(deadline, cancel_event)
            if isinstance(result, Exception):
                raise OSError('ClamAV worker communication failed') from result
            failed = False
            return result

    try:
        try:
            import win32job
            context = multiprocessing.get_context('spawn')
            job = _job()
            parent, child = context.Pipe(duplex=True)
            process = context.Process(target=_child, args=(child,), daemon=True, name='ClamAV worker')
            process.start()
            child.close()
            # On Windows the sentinel is the original process HANDLE, not a PID.
            win32job.AssignProcessToJobObject(job, process.sentinel)
        except Exception as exc:
            raise OSError('Unable to contain ClamAV worker') from exc
        _check(deadline, cancel_event)
        try:
            io = threading.Thread(target=_io, args=(parent, commands, replies),
                                  daemon=True, name='ClamAV worker pipe')
            io.start()
        except Exception as exc:
            raise OSError('Unable to start ClamAV worker transport') from exc
        yield exchange
    finally:
        failed = True
        if io is not None and io.is_alive():
            with suppress(queue.Full):
                commands.put_nowait(_CLOSE)
            io.join(.25)
        if process is not None and process.pid is not None:
            process.join(.25)
        if job is not None:
            with suppress(OSError):
                job.Close()
        if process is not None and process.pid is not None:
            # Also covers failure to assign to the Job, before the start frame.
            if process.is_alive():
                with suppress(OSError):
                    process.terminate()
                process.join(.5)
            if not process.is_alive():
                process.close()
        for endpoint in (parent, child):
            if endpoint is not None:
                with suppress(OSError):
                    endpoint.close()
