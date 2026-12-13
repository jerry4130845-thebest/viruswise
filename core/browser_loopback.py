"""Bounded, authenticated browser-event intake for the ordinary Windows desktop.

The Windows token check applies to the receiver process. TCP does not identify
its peer's Windows user or binary: Origin constrains browser callers, while the
out-of-band code authenticates both sides and derives a GCM key. Nothing is persisted.
"""

import base64
import hmac
import json
import re
import secrets
import socket
import socketserver
import threading
import time
from collections import deque
from http import HTTPStatus
from urllib.parse import urlsplit

from . import browser_download_ipc as _ipc
from .browser_crypto import decrypt_event

__all__ = ["Receiver"]

_ADDRESS = ("127.0.0.1", 37653)
_HOST = "127.0.0.1:37653"
_ORIGIN = "chrome-extension://jhngpmceggokjfkcjogeehimdphehpio"
_PAIR = "/v2/pair"
_EVENT = "/v2/event"
_HEADER_MAX = 8192
_BODY_MAX = 11264  # 8192 plaintext bytes plus tag, base64url and envelope
_SESSION_EVENTS = 65536  # never evict an IV while its key is valid
_URL_MAX = 4096
_IO_SECONDS = 1.5
_QUEUE_LIMIT = 32  # per kind, excluding the one callback already in flight
_PAIR_SECONDS = 300
_PAIR_GUESSES = 5
_HEADER = re.compile(r"[!#$%&'*+.^_\x60|~0-9A-Za-z-]+")
_JSON_TYPE = re.compile(r'application/json(?: *; *charset *= *(?:utf-8|"utf-8"))?', re.I)


class _Reject(Exception):
    def __init__(self, status, error):
        self.status = status
        self.error = error


def _ordinary_identity():
    """Reuse the named-pipe receiver's ordinary interactive token policy."""
    _ipc._windows()
    try:
        return _ipc._process_identity(_ipc.win32api.GetCurrentProcess())
    except _ipc.pywintypes.error as exc:
        raise OSError("Could not verify the desktop process identity") from exc


def _encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def _decode(value, size=None):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise _Reject(400, 'invalid_encoding')
    try:
        raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    except ValueError:
        raise _Reject(400, 'invalid_encoding') from None
    if (size is not None and len(raw) != size) or _encode(raw) != value:
        raise _Reject(400, 'invalid_encoding')
    return raw


def _mac(key, text):
    return hmac.digest(key, text.encode('ascii'), 'sha256')


class _Rate:
    def __init__(self, burst, per_second):
        self.burst = self.credit = burst
        self.per_second = per_second
        self.updated = time.monotonic()

    def take(self):
        now = time.monotonic()
        self.credit = min(self.burst, self.credit + (now - self.updated) * self.per_second)
        self.updated = now
        if self.credit < 1:
            raise _Reject(429, "rate_limited")
        self.credit -= 1


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON name")
    return result


def _visit_url(value):
    if (not value or len(value.encode("utf-8")) > _URL_MAX or "\\" in value
            or any(c.isspace() or ord(c) < 32 or 127 <= ord(c) <= 159 for c in value)):
        raise ValueError("Invalid visit URL")
    parts = urlsplit(value)
    if (parts.scheme not in ("https", "http") or not parts.hostname or "@" in parts.netloc
            or not re.fullmatch(r"(?:\[[0-9A-Fa-f:.]+\]|[^\s\[\]:%<>\"{}|^\x60]+)(?::[0-9]+)?", parts.netloc)
            or parts.port == 0):
        raise ValueError("Invalid visit URL")
    # The URL is data only; the receiver never opens it or makes a network request.
    return value


class _Server(socketserver.TCPServer):
    request_queue_size = 8

    def server_bind(self):
        # Windows SO_REUSEADDR would allow another socket to share the port.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def verify_request(self, request, client_address):
        return client_address[0] == _ADDRESS[0]

    def handle_error(self, request, client_address):
        # Never log requests, including credentials and browsing data.
        pass


class _HTTP(socketserver.BaseRequestHandler):
    """One HTTP/1.x frame per socket, with a total rather than idle timeout."""

    def _recv(self, size):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.request.settimeout(remaining)
        data = self.request.recv(size)
        if not data:
            raise _Reject(400, "invalid_frame")
        return data

    def _headers(self):
        buf = bytearray()
        while (end := buf.find(b"\r\n\r\n")) < 0:
            if len(buf) == _HEADER_MAX:
                raise _Reject(431, "headers_too_large")
            buf.extend(self._recv(min(2048, _HEADER_MAX - len(buf))))
        try:
            request_line, *lines = buf[:end].decode("ascii").split("\r\n")
            method, target, version = request_line.split(" ")
            if not _HEADER.fullmatch(method) or version not in ("HTTP/1.0", "HTTP/1.1"):
                raise ValueError
            headers = {}
            for line in lines:
                name, value = line.split(":", 1)
                name = name.lower()
                if (not _HEADER.fullmatch(name) or name in headers
                        or any(c != "\t" and not " " <= c <= "~" for c in value)):
                    raise ValueError
                headers[name] = value.strip(" \t")
        except ValueError:
            raise _Reject(400, "invalid_frame") from None
        return method, target, headers, buf[end + 4:]

    def _dispatch(self):
        method, target, headers, body = self._headers()
        if headers.get("host") != _HOST or headers.get("origin") != _ORIGIN:
            raise _Reject(403, "forbidden")
        self.cors = True
        if target not in (_PAIR, _EVENT):
            raise _Reject(404, "not_found")
        if method not in ("POST", "OPTIONS"):
            raise _Reject(405, "method_not_allowed")
        if {"transfer-encoding", "content-encoding", "expect", "upgrade", "trailer"} & headers.keys():
            raise _Reject(400, "invalid_frame")
        receiver = self.server.receiver
        length = headers.get("content-length")
        if method == "OPTIONS":
            with receiver._state:
                receiver._rates["preflight"].take()
            requested = {v.strip().lower() for v in headers.get("access-control-request-headers", "").split(",")} - {""}
            allowed = {"content-type"}
            private = headers.get("access-control-request-private-network")
            if (body or length not in (None, "0") or headers.get("access-control-request-method") != "POST"
                    or requested - allowed or private not in (None, "true")):
                raise _Reject(400, "invalid_preflight")
            extra = ["Access-Control-Allow-Methods: POST",
                     f"Access-Control-Allow-Headers: {', '.join(sorted(allowed))}"]
            if private == "true":
                extra.append("Access-Control-Allow-Private-Network: true")
            return 204, None, extra

        with receiver._state:
            receiver._require_running()
            receiver._rates[target].take()
            generation = receiver._generation
            if "authorization" in headers:
                raise _Reject(400, "invalid_request")
        if length is None:
            raise _Reject(411, "length_required")
        if not re.fullmatch(r"0|[1-9][0-9]*", length):
            raise _Reject(400, "invalid_frame")
        if len(length) > len(str(_BODY_MAX)) or int(length) > (_BODY_MAX if target == _EVENT else 128):
            raise _Reject(413, "body_too_large")
        if not _JSON_TYPE.fullmatch(headers.get("content-type", "")):
            raise _Reject(415, "unsupported_media_type")
        size = int(length)
        if len(body) > size:
            raise _Reject(400, "invalid_frame")
        while len(body) < size:
            body.extend(self._recv(size - len(body)))
        if time.monotonic() >= self.deadline:
            raise TimeoutError
        try:
            data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            raise _Reject(400, "invalid_json") from None
        if not isinstance(data, dict):
            raise _Reject(400, "invalid_request")
        if target == _PAIR:
            return 200, {"proof": receiver._pair(data, generation)}, []
        return 202, {"proof": receiver._enqueue(data, generation)}, []

    def handle(self):
        self.deadline = time.monotonic() + _IO_SECONDS
        self.cors = False
        try:
            status, result, extra = self._dispatch()
        except _Reject as exc:
            status, result, extra = exc.status, {"error": exc.error}, []
            if status == 429:
                extra.append("Retry-After: 1")
            elif status == 405:
                extra.append("Allow: POST, OPTIONS")
        except OSError:
            return
        payload = b"" if result is None else json.dumps(result, separators=(",", ":")).encode("ascii")
        headers = [f"HTTP/1.1 {status} {HTTPStatus(status).phrase}", "Connection: close", "Cache-Control: no-store",
                   "X-Content-Type-Options: nosniff", "Vary: Origin"]
        if result is not None:
            headers.extend(("Content-Type: application/json", f"Content-Length: {len(payload)}"))
        if self.cors:
            headers.append(f"Access-Control-Allow-Origin: {_ORIGIN}")
        remaining = self.deadline - time.monotonic()
        if remaining > 0:
            try:
                self.request.settimeout(remaining)
                self.request.sendall("\r\n".join(headers + extra + ["", ""]).encode("ascii") + payload)
            except OSError:
                pass


class Receiver:
    """Dispatch validated strings to callbacks on separate background threads.

    on_download receives a normalized Windows path; on_visit receives an HTTP(S)
    URL. Callbacks must be thread-safe. HTTP 202 acknowledges only internal queue
    admission, not callback completion or a scan result.
    """

    def __init__(self, on_download, on_visit, *, tagged=False):
        if not callable(on_download) or not callable(on_visit):
            raise TypeError("Both browser event callbacks must be callable")
        self._tagged = tagged
        self._callbacks = {"download": on_download, "visit": on_visit}
        self._queues = {kind: deque() for kind in self._callbacks}
        self._lifecycle = threading.Lock()
        self._state = threading.Condition()
        self._server = None
        self._workers = []
        self._generation = 0
        self._code = self._key = None
        self._seen = set()
        self._expires = self._guesses = 0

    def start(self):
        """Bind synchronously, raising OSError on unsupported identity or bind failure."""
        with self._lifecycle, self._state:
            if self._server is not None:
                return
            if any(worker.is_alive() for worker in self._workers):
                raise OSError("Browser event callbacks are still stopping")
            if not _ordinary_identity():
                raise OSError("Ordinary interactive Windows logon required")
            server = _Server(_ADDRESS, _HTTP)
            self._server = server
            server.receiver = self
            self._rates = {_PAIR: _Rate(6, 1), _EVENT: _Rate(48, 16), "preflight": _Rate(24, 12)}
            self._workers = []
            try:
                for kind in self._callbacks:
                    worker = threading.Thread(target=self._deliver, args=(server, kind),
                                              name=f"VirusWise-browser-{kind}", daemon=True)
                    worker.start()
                    self._workers.append(worker)
                self._thread = threading.Thread(target=server.serve_forever, args=(0.1,),
                                                name="VirusWise-browser-http", daemon=True)
                self._thread.start()
            except BaseException:
                self._server = None
                server.server_close()
                self._state.notify_all()
                raise

    def close(self):
        """Close the listener and discard credentials/queued events; in-flight callbacks may finish."""
        with self._lifecycle:
            with self._state:
                server = self._server
                if server is None:
                    return
                self._server = None
                self._invalidate()
                self._state.notify_all()
            server.shutdown()
            server.server_close()
            self._thread.join()

    def new_pairing(self) -> str:
        """Replace all credentials with a fresh, single-use 256-bit code (five minutes)."""
        with self._state:
            if self._server is None:
                raise OSError("Browser event receiver is not started")
            self._invalidate()
            self._code = secrets.token_bytes(32)
            self._expires = time.monotonic() + _PAIR_SECONDS
            self._guesses = _PAIR_GUESSES
            return _encode(self._code)

    @property
    def generation(self):
        with self._state:
            return self._generation

    def revoke(self):
        """Invalidate the current code/session and discard pending events."""
        with self._state:
            self._invalidate()

    def _invalidate(self):
        self._generation += 1
        self._key = self._code = None
        self._seen.clear()
        self._expires = self._guesses = 0
        for pending in self._queues.values():
            pending.clear()

    def _require_running(self):
        if self._server is None:
            raise _Reject(503, "receiver_offline")

    def _pair(self, data, generation):
        if data.keys() != {'nonce', 'proof'}:
            raise _Reject(400, 'invalid_request')
        nonce = data['nonce']
        _decode(nonce, 16)
        proof = _decode(data['proof'], 32)
        with self._state:
            self._require_running()
            if generation != self._generation or self._code is None:
                raise _Reject(401, 'invalid_code')
            if time.monotonic() >= self._expires:
                self._invalidate()
                raise _Reject(401, 'invalid_code')
            if not hmac.compare_digest(proof, _mac(self._code, 'client:' + nonce)):
                self._guesses -= 1
                if not self._guesses:
                    self._invalidate()
                raise _Reject(401, 'invalid_code')
            reply = _encode(_mac(self._code, 'server:' + nonce))
            key = _mac(self._code, 'session:' + nonce)
            self._invalidate()
            self._key = key
            return reply

    def _enqueue(self, envelope, generation):
        if envelope.keys() != {'iv', 'box'}:
            raise _Reject(400, 'invalid_request')
        iv = _decode(envelope['iv'], 12)
        box = _decode(envelope['box'])
        with self._state:
            self._require_running()
            key = self._key
            if generation != self._generation or key is None:
                raise _Reject(401, 'invalid_session')
            if iv in self._seen:
                raise _Reject(409, 'replay')
        try:
            plaintext = decrypt_event(key, iv, box)
        except ValueError:
            raise _Reject(401, 'invalid_event') from None
        except OSError:
            raise _Reject(503, 'crypto_unavailable') from None
        try:
            data = json.loads(plaintext.decode('utf-8'), object_pairs_hook=_unique_object)
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, RecursionError):
            raise _Reject(400, 'invalid_request') from None
        kind = data.get("kind")
        try:
            if kind == "visit" and data.keys() == {"kind", "url"} and isinstance(data["url"], str):
                value = _visit_url(data["url"])
            elif kind == "download" and data.keys() == {"kind", "path"}:
                value = _ipc._checked_path(data["path"])
            else:
                raise ValueError
        except ValueError:
            raise _Reject(400, "invalid_request") from None
        with self._state:
            self._require_running()
            if generation != self._generation or key is not self._key:
                raise _Reject(401, 'invalid_session')
            if iv in self._seen:
                raise _Reject(409, 'replay')
            if len(self._seen) >= _SESSION_EVENTS:
                raise _Reject(401, 'session_exhausted')
            self._seen.add(iv)
            pending = self._queues[kind]
            if len(pending) >= _QUEUE_LIMIT:
                raise _Reject(503, "busy")
            pending.append(value)
            self._state.notify_all()
            return _encode(_mac(key, "accepted:" + envelope["iv"] + ":" + envelope["box"]))

    def _deliver(self, server, kind):
        pending = self._queues[kind]
        callback = self._callbacks[kind]
        while True:
            with self._state:
                self._state.wait_for(lambda: self._server is not server or pending)
                if self._server is not server:
                    return
                value = pending.popleft()
                generation = self._generation
            try:
                if self._tagged:
                    callback(value, generation)
                else:
                    callback(value)
            except Exception:
                # A consumer failure must not stop delivery of later events.
                pass
