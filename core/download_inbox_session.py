"""Ordinary-token browser download receiver, without a desktop UI."""

import json
import ntpath
import os
import queue
import threading
import time
from contextlib import suppress
from itertools import count

from core import clamav
from core.browser_download_ipc import Server
from core.browser_extension_setup import inspect_registration
from download_scan_host import (
    _Host,
    _MAX_PENDING,
    _SCAN_DEADLINE,
    _TOKEN_TTL,
    _has_scan_privilege,
    _invalid_constant,
    _pairs,
)


_POLL_SECONDS = 0.1
_REGISTRATION_SECONDS = 2.0
_MAX_COMMAND = 1024
_QUEUE_SIZE = 6
_FINAL_STATUSES = ('threat', 'not_flagged', 'unavailable')


def _command(connection):
    payload = connection.recv_bytes(_MAX_COMMAND)
    try:
        value = json.loads(payload.decode('utf-8'), object_pairs_hook=_pairs,
                           parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        return None
    if value == {'kind': 'stop'}:
        return value
    if (isinstance(value, dict) and value.keys() == {'kind', 'id'}
            and value['kind'] == 'confirm' and type(value['id']) is int and value['id'] > 0):
        return value
    return None


def _display_name(path):
    name = ntpath.basename(path)
    return ''.join(c if c.isprintable() and c not in '/\\:' else '�' for c in name[:255]) or '�'


class _Scan:
    def __init__(self, host, job):
        self.job = job  # (row ID, path, archive token or None), never sent to the UI
        self.cancel = threading.Event()
        self.result = {}
        self.thread = threading.Thread(target=self._run, args=(host,), daemon=True,
                                       name='VirusWise-download-scan')
        self.thread.start()

    def _run(self, host):
        _, path, token = self.job
        req = {'op': 'scan', 'path': path}
        if token is not None:
            req['token'] = token
        try:
            self.result = host.handle(json.dumps(req).encode('ascii'),
                                      time.monotonic() + _SCAN_DEADLINE, self.cancel)
        except Exception:
            self.result = {}


def run_worker(connection, stop, *, loopback=None):
    """Run on the ordinary token using a launcher-owned, connected byte channel.

    Receive UTF-8 JSON stop/confirm commands and send only display rows and
    state changes. Row IDs are positive and stable across archive confirmation.
    The caller owns the connection and should close it when this returns.
    """
    def send(**event):
        connection.send_bytes(json.dumps(event, separators=(',', ':')).encode('ascii'))

    def row(row_id, path, status):
        send(kind='row', id=row_id, name=_display_name(path), status=status)

    jobs = queue.Queue(maxsize=_QUEUE_SIZE)
    ids = count(1)
    pending = {}  # row ID -> (path, token, expiry); _Host enforces file binding and one-shot use
    receiver = host = active = state = None
    # Loopback jobs carry their pairing generation, including archive retries.
    generation = None

    def next_job():
        job = jobs.get_nowait()
        if loopback is not None:
            owner, job = job
            if owner != generation or owner != loopback.generation:
                if isinstance(job, tuple):
                    row(job[0], job[1], 'unavailable')
                raise queue.Empty
        return job

    next_check = 0.0
    try:
        if stop.is_set():
            return
        if os.name != 'nt':
            send(kind='state', state='unsupported')
            return
        try:
            elevated = _has_scan_privilege(clamav._Windows())
        except Exception:
            send(kind='state', state='unavailable')
            return
        if elevated:
            send(kind='state', state='elevated')
            return

        while not stop.is_set():
            cmd = _command(connection) if connection.poll(_POLL_SECONDS) else None
            if stop.is_set() or (cmd and cmd['kind'] == 'stop'):
                break

            now = time.monotonic()
            if now >= next_check:
                try:
                    registration = ('registered' if loopback is not None and loopback.attach(jobs) else
                                    'unavailable' if loopback is not None else inspect_registration())
                    new_state = ('listening' if registration == 'registered' else
                                 'unavailable' if registration == 'unavailable' else 'not_registered')
                    if new_state == 'listening' and not stop.is_set():
                        if loopback is None:
                            if host is None:
                                host = _Host()
                            if receiver is None:
                                receiver = Server(jobs)
                            receiver.start()  # checks the ordinary interactive token
                        elif host is None:
                            try:
                                host = _Host()
                            except Exception:
                                # The paired listener is already bound. Do not report
                                # it as offline when the scanner alone cannot initialize.
                                new_state = 'scanner_unavailable'
                except Exception:
                    new_state = 'unavailable'
                if stop.is_set():
                    break
                if new_state != 'listening' and receiver is not None:
                    cancelled_job = None
                    if active is not None and not active.cancel.is_set():
                        active.cancel.set()
                        cancelled_job = active.job
                    receiver.close()
                    receiver = host = None
                    if cancelled_job is not None:
                        row(cancelled_job[0], cancelled_job[1], 'unavailable')
                    for row_id, (path, _, _) in pending.items():
                        row(row_id, path, 'unavailable')
                    pending.clear()
                    while not jobs.empty():  # Server.close() has joined the only other producer
                        job = jobs.get_nowait()
                        if isinstance(job, tuple):
                            row(job[0], job[1], 'unavailable')
                if state != new_state:
                    send(kind='state', state=new_state)
                    state = new_state
                next_check = time.monotonic() + _REGISTRATION_SECONDS

            if loopback is not None and generation != loopback.generation:
                generation = loopback.generation
                if active is not None and not active.cancel.is_set():
                    active.cancel.set()
                    row(active.job[0], active.job[1], 'unavailable')
                for row_id, (path, _, _) in pending.items():
                    row(row_id, path, 'unavailable')
                pending.clear()

            for row_id, (path, _, expiry) in tuple(pending.items()):
                if time.monotonic() >= expiry:
                    del pending[row_id]
                    row(row_id, path, 'unavailable')

            if cmd and state == 'listening':
                row_id = cmd['id']
                if row_id in pending:
                    path, token, _ = pending[row_id]
                    try:
                        retry = (row_id, path, token)
                        jobs.put_nowait((generation, retry) if loopback is not None else retry)
                    except queue.Full:
                        row(row_id, path, 'confirm')  # No token was consumed; allow retry.
                    else:
                        del pending[row_id]
                        row(row_id, path, 'queued')

            if active is not None and not active.thread.is_alive():
                if not active.cancel.is_set():
                    row_id, path, token = active.job
                    status = active.result.get('status')
                    capability = active.result.get('token')
                    if status == 'confirm' and token is None and isinstance(capability, str) and capability:
                        if len(pending) >= _MAX_PENDING:
                            oldest = next(iter(pending))
                            stale_path, _, _ = pending.pop(oldest)
                            row(oldest, stale_path, 'unavailable')
                        pending[row_id] = path, capability, time.monotonic() + _TOKEN_TTL
                    elif status not in _FINAL_STATUSES:
                        status = 'unavailable'
                    row(row_id, path, status)
                active = None

            if state == 'scanner_unavailable' and not stop.is_set():
                try:
                    job = next_job()
                except queue.Empty:
                    continue
                if isinstance(job, tuple):
                    row(job[0], job[1], 'unavailable')
                else:
                    row(next(ids), job, 'unavailable')

            if state == 'listening' and active is None and not stop.is_set():
                try:
                    job = next_job()
                except queue.Empty:
                    continue
                if not isinstance(job, tuple):
                    job = next(ids), job, None
                active = _Scan(host, job)
                row(job[0], job[1], 'scanning')
    except (EOFError, OSError):
        # Includes an oversized frame, after which recv_bytes cannot resynchronize.
        pass
    finally:
        if active is not None:
            active.cancel.set()
        if receiver is not None:
            with suppress(OSError):
                receiver.close()
        if active is not None:
            # Let the normal ClamAV cancellation unwind, but don't let a stuck
            # native call keep the ordinary receiver process alive indefinitely.
            active.thread.join(timeout=1.0)
