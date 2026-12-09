"""Packaged browser Native Messaging entry point for desktop scan routing."""

import json
import os
import sys
import threading
import time
from contextlib import ExitStack

import download_scan_host as protocol
from core import clamav


_CLEANUP_GRACE = 1.0


def _request_op(payload):
    try:
        request = json.loads(payload.decode("utf-8"), object_pairs_hook=protocol._pairs,
                             parse_constant=protocol._invalid_constant)
    except (ValueError, RecursionError):
        return None, None
    if request == {"op": "ping"}:
        return "ping", None
    if (isinstance(request, dict) and request.keys() == {"op", "path"}
            and request.get("op") == "submit_download" and isinstance(request["path"], str)):
        return "submit_download", request["path"]
    return None, None


def _preflight(deadline, cancel):
    if os.name != "nt":
        return protocol._unavailable("unsupported_platform")

    def check():
        clamav._check(deadline, cancel)

    try:
        check()
        win = clamav._Windows()
        if not win.x64():
            return protocol._unavailable("unsupported_platform")
        if protocol._has_scan_privilege(win):
            return protocol._unavailable("elevated_host")
        # Only the existing protected installation and scratch checks. Do not
        # instantiate the source host or dispatch any browser request to it.
        with ExitStack() as locks:
            protocol._Host._ready(win, check, locks)
            if not protocol._Host._scratch_ready(win, check):
                return protocol._unavailable("protected_scratch_unavailable")
            check()
        return {"status": "ready", "scope": "preflight"}
    except (protocol._Unavailable, OSError, ValueError, ImportError):
        return protocol._unavailable("clamav_unavailable")
    except clamav._Stop as exc:
        reason = exc.issue if exc.issue in protocol._SCAN_REASONS else "clamav_unavailable"
        return protocol._unavailable(reason)


def _ping(out_stream):
    deadline = time.monotonic() + protocol._PING_DEADLINE
    cancel = threading.Event()
    done = threading.Event()
    response = protocol._unavailable("internal_error")

    def run():
        nonlocal response
        try:
            response = _preflight(deadline, cancel)
        except Exception:
            # Never write exception details or anything unframed to stdout.
            pass
        finally:
            done.set()

    threading.Thread(target=run, daemon=True).start()
    if done.wait(max(0.0, deadline - time.monotonic())):
        protocol._write_frame(out_stream, response)
        return True
    cancel.set()
    protocol._write_frame(out_stream, protocol._unavailable("timeout"))
    # Give the scratch probe time to unwind; stop serving if an OS call hangs.
    return done.wait(_CLEANUP_GRACE)


def serve(in_stream, out_stream):
    try:
        while (payload := protocol._read_frame(in_stream)) is not None:
            op, path = _request_op(payload)
            if op == "ping":
                if not _ping(out_stream):
                    return 1
            elif op == "submit_download":
                try:
                    from core.browser_download_ipc import submit
                    status = submit(path)
                except Exception:
                    status = "desktop_offline"
                if status == "accepted":
                    reply = {"status": "accepted"}
                else:
                    allowed = {"busy", "desktop_offline", "invalid_request"}
                    reply = protocol._unavailable(status if status in allowed else "desktop_offline")
                protocol._write_frame(out_stream, reply)
            else:
                protocol._write_frame(out_stream, protocol._unavailable("invalid_request"))
    except (protocol._BadFrame, OSError):
        return 1
    return 0


def main():
    if os.name == "nt":
        import msvcrt
        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    return serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
