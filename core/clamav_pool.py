"""One task-local engine, one bounded pool. Only the coordinator writes the pipe."""
import json
import os
import re
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait


def capacity(available, files):
    # Keep 1.5 GiB for the shared database and OS before adding scan contexts.
    memory_slots = max(0, (available - (1536 << 20)) // (384 << 20))
    return min(files, 4, max(1, (os.cpu_count() or 1) - 1), memory_slots)


def _schedule(engine, pool, paths, width, available):
    def scan(path):
        start = time.monotonic_ns()
        result = engine.scan_evidence(path)
        return start, time.monotonic_ns(), result

    pending = {}
    index = 0
    last_end = 0
    overlap = False
    while pending or index < len(paths):
        # Reduce pressure without dropping queued targets or killing active scans.
        limit = min(width, max(1, (available() - (512 << 20)) // (384 << 20)))
        while index < len(paths) and len(pending) < limit:
            pending[pool.submit(scan, paths[index])] = index
            index += 1
        done, _ = wait(pending, return_when=FIRST_COMPLETED)
        for job in done:
            start, end, (status, name, digest, kind) = job.result()
            overlap |= start < last_end
            last_end = max(last_end, end)
            yield dict(i=pending.pop(job), status=status, name=name or '', overlap=overlap, digest=digest, kind=kind)


def serve(connection):
    from core.clamav import _Windows
    from core.clamav_native import Engine

    def receive():
        return json.loads(connection.recv_bytes(1 << 20))

    def reply(**data):
        connection.send_bytes(json.dumps(data, ensure_ascii=True).encode('ascii'))

    request = receive()
    if request.get('op') != 'init':
        return
    win = _Windows()
    work = request['work']
    system = win.windows_dir()
    os.chdir(work)
    os.environ.clear()
    os.environ.update(SystemRoot=system, WINDIR=system, TEMP=work, TMP=work,
                      OPENSSL_CONF=os.path.join(work, 'openssl.cnf'))
    width = request['width']
    if not 2 <= width <= 4:
        return
    with Engine(request['engine'], request['databases'], request['extract'] or work,
                bool(request['extract'])) as engine, ThreadPoolExecutor(max_workers=width) as pool:
        reply(signatures=engine.signatures)
        while True:
            request = receive()
            if request.get('op') != 'scan':
                return
            paths = request['paths']
            if not 1 <= len(paths) <= 64:
                return
            for result in _schedule(engine, pool, paths, width, win.available_memory):
                reply(**result)


def results(exchange, files):
    """Associate replies only with parent-owned paths. Reject duplicates and bad frames."""
    for offset in range(0, len(files), 64):
        paths = files[offset:offset + 64]
        request = dict(op='scan', paths=paths)
        pending = set(range(len(paths)))
        while pending:
            row = exchange(request)
            request = None
            index, status, name = row.get('i'), row.get('status'), row.get('name')
            if (type(index) is not int or index not in pending or type(row.get('overlap')) is not bool
                    or status not in ('clean', 'hit', 'error') or not isinstance(name, str)
                    or (status == 'hit' and not re.fullmatch(r'[a-zA-Z0-9_.+@-]{1,256}', name))
                    or (status == 'clean' and name)):
                raise OSError('Invalid native scanner response')
            digest, kind = row.get('digest'), row.get('kind')
            if not isinstance(digest, str) or not isinstance(kind, str):
                raise OSError('Invalid native scan evidence')
            pending.remove(index)
            yield paths[index], status, name, row['overlap'], digest, kind
