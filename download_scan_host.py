"""Windows Native Messaging host for local, read-only VirusWise download scans.

The browser's native-host manifest must allowlist the exact extension origin.
This module never registers a host, installs ClamAV, or consumes file paths from CLI arguments. A browser must
send one request at a time on a persistent port.
"""

import io
import json
import ntpath
import os
import re
import secrets
import struct
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from core import clamav
from core import clamav_deploy
from core.prescan_cache import ScanCache, content_hash, key_for, macro_hint


_LENGTH = struct.Struct("<I")
_MAX_MESSAGE = 8192
_SCAN_DEADLINE = 85.0  # leave time to cancel the child and unwind before the host deadline
_HOST_DEADLINE = 90.0
_PING_DEADLINE = 4.0
_TOKEN_TTL = 120.0
_MAX_PENDING = 32
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_TEMP_SUFFIXES = (".crdownload", ".part", ".download", ".partial")
_SCAN_REASONS = (
    "timeout", "cancelled", "archive_setup_error", "archive_cleanup_error", "archive_limit", "encrypted",
    "file_size_limit", "too_small_to_scan", "broken_content", "invalid_database", "missing_database",
    "untrusted_installation", "incompatible_engine", "setup_error", "target_changed", "target_unreadable",
    "engine_unreadable", "stale_database", "output_limit", "engine_error",
)


class _BadFrame(Exception):
    """A truncated or oversized frame cannot be safely resynchronized."""


class _Unavailable(Exception):
    pass


def _unavailable(reason):
    return {"status": "unavailable", "reason": reason}


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("non-JSON number")


def _read_exact(stream, count):
    data = bytearray()
    while len(data) < count:
        part = stream.read(count - len(data))
        if not part:
            break
        data.extend(part)
    return bytes(data)


def _read_frame(stream):
    header = _read_exact(stream, _LENGTH.size)
    if not header:
        return None
    if len(header) != _LENGTH.size:
        raise _BadFrame
    (length,) = _LENGTH.unpack(header)
    if not 0 < length <= _MAX_MESSAGE:
        raise _BadFrame
    payload = _read_exact(stream, length)
    if len(payload) != length:
        raise _BadFrame
    return payload


def _write_frame(stream, response):
    payload = json.dumps(response, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    stream.write(_LENGTH.pack(len(payload)) + payload)
    stream.flush()


def _binding(win, handle, volume):
    info = win.info(handle)
    identity = win.identity(handle, info)
    if identity is None:
        raise _Unavailable("target_identity_unavailable")
    return volume, identity, clamav._snapshot(info)


def _has_scan_privilege(win):
    # Do not accept browser requests in an elevated token.
    is_admin = win.shell.IsUserAnAdmin
    is_admin.argtypes = ()
    is_admin.restype = win.w.BOOL
    return bool(is_admin())


def _installation(win, check, locks):
    """Find only known protected deployments; no config, URLs or caller-supplied paths."""
    root = win.program_files()
    _, engine, database = clamav_deploy._defaults(root)
    official = ntpath.join(root, "ClamAV")
    for engine, folders in ((engine, (database,)),
                            (official, (ntpath.join(official, "database"), official, database))):
        check()
        with ExitStack() as candidate:
            try:
                clamav_deploy._trusted_engine(win, root, engine, candidate, check)
            except clamav._Stop as exc:
                if exc.issue != "incompatible_engine":
                    raise
                continue
            except (clamav_deploy._Problem, OSError, ValueError):
                continue
            for folder in folders:
                check()
                with ExitStack() as database_locks:
                    try:
                        databases, metadata = clamav._trusted_databases(win, root, folder, database_locks, check)
                    except clamav._Stop as exc:
                        if exc.issue not in ("missing_database", "invalid_database"):
                            raise
                        continue
                    except (OSError, ValueError):
                        continue
                    locks.enter_context(candidate.pop_all())
                    locks.enter_context(database_locks.pop_all())
                    sources = [ntpath.join(engine, "clamscan.exe"), *databases]
                    identity = [(ntpath.normcase(name), info.st_ino, info.st_mtime_ns, info.st_size)
                                for name in sources for info in [os.stat(clamav._windows_path(name))]]
                    return root, engine, folder, [clamav._ENGINE_VERSION, metadata, identity]
    raise _Unavailable("clamav_unavailable")


class _Host:
    def __init__(self, *, cache_path=None):
        self.pending = {}
        self.observations = ScanCache(cache_path)
        self.recent = {}

    def _expire(self):
        now = time.monotonic()
        for token, (_, _, expires) in tuple(self.pending.items()):
            if now >= expires:
                self.pending.pop(token)

    def _confirm(self, requested_path, binding):
        if len(self.pending) >= _MAX_PENDING:
            self.pending.pop(next(iter(self.pending)))
        token = secrets.token_urlsafe(32)
        self.pending[token] = requested_path, binding, time.monotonic() + _TOKEN_TTL
        return {"status": "confirm", "reason": "archive_confirmation_required", "token": token}

    def handle(self, payload, deadline, cancel_event):
        self._expire()
        try:
            req = json.loads(payload.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_invalid_constant)
        except (ValueError, RecursionError):
            return _unavailable("invalid_request")
        if not isinstance(req, dict):
            return _unavailable("invalid_request")
        ping = req == {"op": "ping"}
        token = req.get("token")
        if not ping:
            if (req.get("op") != "scan" or req.keys() not in ({"op", "path"}, {"op", "path", "token"})
                    or not isinstance(req["path"], str)
                    or ("token" in req and (not isinstance(token, str) or not _TOKEN.fullmatch(token)))):
                return _unavailable("invalid_request")
            # A presented capability is one-shot even if the scan later fails.
            pending = self.pending.pop(token, None)
            requested = req["path"]
            if token is not None and (pending is None or pending[0] != requested):
                return _unavailable("confirmation_required")
            try:
                path = clamav._path(requested)
                if len(path) == 3 or requested.endswith(("/", "\\")):
                    return _unavailable("invalid_path")
            except (TypeError, ValueError):
                return _unavailable("invalid_path")
            if path.lower().endswith(_TEMP_SUFFIXES):
                return _unavailable("download_incomplete")
        if os.name != "nt":
            return _unavailable("unsupported_platform")
        if ping:
            deadline = min(deadline, time.monotonic() + _PING_DEADLINE)

        def check():
            clamav._check(deadline, cancel_event)

        try:
            check()
            win = clamav._Windows()
            if not win.x64():
                return _unavailable("unsupported_platform")
            if _has_scan_privilege(win):
                return _unavailable("elevated_host")
            with ExitStack() as locks:
                if ping:
                    self._ready(win, check, locks)
                    if not self._scratch_ready(win, check):
                        return _unavailable("protected_scratch_unavailable")
                    check()
                    return {"status": "ready", "scope": "preflight"}
                try:
                    drive = path[:3]
                    volume = clamav._dir_chain(win, ntpath.dirname(path), locks, check)
                    h, info, canonical = win.lock(path, volume, locks, directory=False)
                    reason = clamav._eligible(info)
                    if reason:
                        return _unavailable(reason)
                    initial = _binding(win, h, volume)
                    archive = clamav._archive_candidate(canonical, win.read_prefix(h))
                except (OSError, ValueError):
                    return _unavailable("invalid_target" if token is None else "confirmation_required")
                check()
                if token is not None and (initial != pending[1] or not archive or time.monotonic() >= pending[2]):
                    return _unavailable("confirmation_required")
                installed = self._ready(win, check, locks)
                check()
                if _binding(win, h, volume) != initial or win.volume(drive) != volume:
                    return _unavailable("target_changed")
                macro = macro_hint(clamav._windows_path(canonical), check)
                if archive and token is None:
                    answer = self._confirm(requested, initial)
                    return dict(answer, macro=macro) if macro else answer
                if token is not None and time.monotonic() >= pending[2]:
                    return _unavailable("confirmation_required")
                key = key_for(content_hash(clamav._windows_path(canonical), check), installed[3], token is not None)
                saved = self.recent.get(key)
                if saved is not None and time.monotonic() - saved < 300:
                    response = {"status": "not_flagged", "cached": True}
                else:
                    result = self._scan(canonical, installed, deadline, cancel_event, confirmed=token is not None)
                    response = _scan_response(result)
                check()
                if _binding(win, h, volume) != initial or win.volume(drive) != volume:
                    return _unavailable("target_changed")
                if macro:
                    response["macro"] = macro
                if response["status"] == "not_flagged" and not response.get("cached"):
                    if len(self.recent) >= 128:
                        self.recent.pop(next(iter(self.recent)))
                    self.recent[key] = time.monotonic()
            # The record is keyed by the scanned bytes, not the live path. Release
            # the scan directory pins before writing the independent cache file.
            self.observations.record(key, response)
            return response
        except _Unavailable as exc:
            return _unavailable(str(exc))
        except clamav._Stop as exc:
            return _unavailable(exc.issue if exc.issue in _SCAN_REASONS else "clamav_unavailable")
        except (OSError, ValueError, ImportError):
            return _unavailable("clamav_unavailable")

    @staticmethod
    def _ready(win, check, locks):
        return _installation(win, check, locks)

    @staticmethod
    def _scratch_ready(win, check):
        # Probe the same least-privilege workspace used by real requests.
        issues = set()
        try:
            with win.extraction_scratch(check, issues, interactive=True) as scratch:
                with open(ntpath.join(scratch, "openssl.cnf"), "xb"):
                    pass
                check()
        except (OSError, ValueError):
            return False
        return not issues

    @staticmethod
    def _scan(path, installation, deadline, cancel_event, *, confirmed):
        _, engine, database, _ = installation
        return clamav.scan_clamav(path, engine_dir=engine, database_dir=database, deadline=deadline,
                                  cancel_event=cancel_event, authorize_archives=(lambda: True) if confirmed else None,
                                  interactive=True)


def _scan_response(result):
    stats = result["statistics"]
    if result["verdict"] == "malicious" and stats["hit_files"] == 1 and result["threats"]:
        return {"status": "threat"}
    if (result["status"] == "completed" and result["verdict"] == "not_flagged" and not result["issues"]
            and not result["threats"] and result["exit_code"] == 0
            and stats["expected_files"] == stats["confirmed_files"] == stats["scanned_files"] == 1
            and stats["skipped_files"] == stats["hit_files"] == stats["errors"] == 0):
        return {"status": "not_flagged"}
    reason = next((r for r in _SCAN_REASONS if r in result["issues"]), "incomplete_coverage")
    return _unavailable(reason)


def serve(in_stream, out_stream, *, cache_path=None):
    host = _Host(cache_path=cache_path)
    try:
        while (payload := _read_frame(in_stream)) is not None:
            started = time.monotonic()
            cancel = threading.Event()
            done = threading.Event()
            responses = []

            def run():
                try:
                    responses.append(host.handle(payload, started + _SCAN_DEADLINE, cancel))
                except Exception:
                    responses.append(_unavailable("internal_error"))
                finally:
                    done.set()

            threading.Thread(target=run, daemon=True).start()
            if not done.wait(max(0.0, started + _SCAN_DEADLINE - time.monotonic())):
                cancel.set()
                still_running = not done.wait(max(0.0, started + _HOST_DEADLINE - time.monotonic()))
                _write_frame(out_stream, _unavailable("timeout"))
                if still_running:
                    # Do not admit another job while a Windows API is hung. The
                    # Native Messaging process exits; ClamAV's job dies with it.
                    return 1
            else:
                _write_frame(out_stream, responses[0])
    except (_BadFrame, OSError):
        return 1
    return 0


def _self_test():
    # No browser registration, caller-selected paths, or writes to the installed cache.
    with tempfile.TemporaryDirectory(prefix='VirusWiseBridgeCheck-') as temporary:
        directory = Path(temporary)
        fixture = directory / 'benign.txt'
        sample = b'VirusWise native messaging benign self-test fixture.\n'
        fixture.write_bytes(sample)
        request, response = io.BytesIO(), io.BytesIO()
        _write_frame(request, {'op': 'ping'})
        for _ in range(2):
            _write_frame(request, {'op': 'scan', 'path': str(fixture)})
        request.seek(0)
        code = serve(request, response, cache_path=directory / 'cache')
        response.seek(0)
        replies = []
        while (frame := _read_frame(response)) is not None:
            replies.append(json.loads(frame))
        intact = fixture.is_file() and fixture.read_bytes() == sample
        passed = (code == 0 and len(replies) == 3 and intact
                  and replies[0].get('status') == 'ready'
                  and replies[1].get('status') == replies[2].get('status') == 'not_flagged'
                  and not replies[1].get('cached') and replies[2].get('cached') is True
                  and (directory / 'cache').is_file())
        print(json.dumps({'ok': passed, 'host_exit': code, 'fixture_intact': intact, 'replies': replies}))
        return 0 if passed else 1


def main():
    if sys.argv[1:] == ['--self-test']:
        return _self_test()
    if os.name == "nt":
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    return serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
