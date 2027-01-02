"""Calls to the upstream model server: urllib with a total deadline, no proxies, no redirects."""

from __future__ import annotations

import http.client
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Generator
from concurrent.futures import Future
from typing import Any

from agentsec.gateway.app.common import UpstreamError, UpstreamRateLimited, _retry_after
from agentsec.gateway.config import (
    Upstream,
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would replay the upstream API key to whatever host answers."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


# The deadline of the upstream call running on this thread: the connection classes below hand
# it their socket, so it can cut a call that is still waiting at the deadline.
_DEADLINE = threading.local()


def _shut(sock: socket.socket) -> None:
    try:
        # The plain socket's shutdown, also for TLS: a read blocked in another thread returns.
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass  # already closed


class _Deadline:
    """A total deadline for one upstream call, headers and connect included.

    The socket timeout bounds each read, not the call: an upstream that sends its status line
    and headers a byte at a time, or a chunked body's size lines, would hold a worker thread
    for as long as it liked. At the deadline the call's socket is shut down, so the blocked
    read returns and the caller sees ``expired``.
    """

    def __init__(self, timeout: float) -> None:
        self.at = time.monotonic() + timeout
        self.expired = False
        self._socks: list[socket.socket] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(timeout, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def watch(self, sock: socket.socket) -> None:
        with self._lock:
            self._socks.append(sock)
            expired = self.expired
        if expired:
            _shut(sock)

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            socks = list(self._socks)
        for sock in socks:
            _shut(sock)

    def cancel(self) -> None:
        self._timer.cancel()

    def check(self) -> None:
        if self.expired or time.monotonic() > self.at:
            raise TimeoutError


def _watch(sock: socket.socket | None) -> None:
    deadline = getattr(_DEADLINE, "current", None)
    if deadline is not None and sock is not None:
        deadline.watch(sock)


def _connect_within_deadline(
    address: tuple[str, int], timeout: Any = None, source_address: Any = None, **kw: Any
) -> socket.socket:
    host, port = address
    deadline = getattr(_DEADLINE, "current", None)
    if deadline is None:
        return socket.create_connection(address, timeout, source_address, **kw)
    # getaddrinfo cannot be interrupted, and the system resolver may wait far longer than the
    # call may. One thread per lookup, not a shared pool: a name that hangs must not queue
    # other upstreams' lookups behind it. Calls are already bounded by the upstream pool.
    lookup: Future[Any] = Future()

    def resolve() -> None:
        try:
            lookup.set_result(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
        except BaseException as e:  # noqa: BLE001 - handed to the waiting call
            lookup.set_exception(e)

    threading.Thread(target=resolve, name="agentsec-dns", daemon=True).start()
    try:
        infos = lookup.result(timeout=max(deadline.at - time.monotonic(), 0.0))
    except TimeoutError:
        raise TimeoutError("upstream name resolution timed out") from None
    error: OSError = OSError("name resolved to no address")
    for *_, sockaddr in infos:
        try:  # a numeric address: create_connection does no lookup of its own
            return socket.create_connection((str(sockaddr[0]), port), timeout, source_address, **kw)
        except OSError as e:
            error = e
    raise error


class _WatchedHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self._create_connection = _connect_within_deadline
        super().connect()
        _watch(self.sock)


class _WatchedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        self._create_connection = _connect_within_deadline
        super().connect()  # self.sock is the TLS socket from here on; SNI uses self.host
        _watch(self.sock)


class _HTTPHandler(urllib.request.HTTPHandler):
    def do_open(self, http_class: Any, req: Any, **kw: Any) -> Any:
        return super().do_open(_WatchedHTTPConnection, req, **kw)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def do_open(self, http_class: Any, req: Any, **kw: Any) -> Any:
        return super().do_open(_WatchedHTTPSConnection, req, **kw)


# No proxies: HTTP(S)_PROXY from the environment would send prompts and the upstream key through
# the corporate proxy, even for a 127.0.0.1 upstream.
_OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.ProxyHandler({}), _HTTPHandler, _HTTPSHandler
)
# What an API key may hold to be sent as a header: visible ASCII. http.client refuses anything
# else with an error that quotes the header, key included, into the gateway's own log.
_KEY_CHARS = re.compile(r"[\x21-\x7e]+")
KEY_CHARS = _KEY_CHARS


def _upstream_request(upstream: Upstream, body: bytes, accept: str) -> urllib.request.Request:
    headers = {"Content-Type": "application/json", "Accept": accept}
    try:
        key = upstream.api_key()
    except (OSError, ValueError) as e:  # ConfigError is a ValueError; neither names the key
        raise UpstreamError(f"upstream api key unavailable: {type(e).__name__}") from None
    if key:
        if not _KEY_CHARS.fullmatch(key):
            raise UpstreamError("upstream api key is not a valid header value")
        headers["Authorization"] = f"Bearer {key}"
    return urllib.request.Request(  # noqa: S310 - URL is from config and checked as http(s)
        upstream.url + "/chat/completions", data=body, headers=headers, method="POST"
    )


def _open(req: urllib.request.Request, timeout: float, deadline: _Deadline) -> Any:
    _DEADLINE.current = deadline
    try:
        return _OPENER.open(req, timeout=timeout)
    finally:
        _DEADLINE.current = None


def _upstream_failure(e: Exception, deadline: _Deadline, answered: bool) -> Exception:
    """The error to raise for a failed upstream call: never the upstream's own text.

    Messages from urllib and http.client can quote what the upstream sent or the request
    headers (the API key), so only the exception type is kept. ``answered``: the upstream had
    sent its 200, so the model was at work.
    """
    if deadline.expired:
        return TimeoutError()  # the watchdog cut the call; whatever broke next is its doing
    if isinstance(e, TimeoutError | UpstreamError):
        return e
    if isinstance(e, urllib.error.HTTPError):
        e.close()  # the error body is never read; release the connection
        if e.code == 429:
            return UpstreamRateLimited(
                _retry_after(e.headers.get("Retry-After") if e.headers else None)
            )
        # 504, 408 and 524 (Cloudflare): a proxy in front of the model gave up waiting for it.
        return UpstreamError(f"upstream returned HTTP {e.code}", ran=e.code in (408, 504, 524))
    if isinstance(e, urllib.error.URLError):
        reason = e.reason
        if isinstance(reason, TimeoutError):
            return TimeoutError()  # a connect timeout is a timeout, not an unreachable host
        kind = type(reason).__name__ if isinstance(reason, BaseException) else type(e).__name__
        return UpstreamError(f"upstream unreachable: {kind}")
    if isinstance(e, http.client.HTTPException):
        # A bad status line, a cut chunked body (IncompleteRead), an oversized header line.
        return UpstreamError(f"upstream protocol error: {type(e).__name__}", ran=answered)
    if isinstance(e, OSError):
        return UpstreamError(f"upstream unreachable: {type(e).__name__}", ran=answered)
    if isinstance(e, ValueError):
        return UpstreamError(f"upstream request failed: {type(e).__name__}", ran=answered)
    return e


def http_transport(upstream: Upstream, body: bytes, timeout: float, max_bytes: int) -> Any:
    # shortcut: blocking urllib in a worker thread; a client disconnect does not cancel the
    # upstream call. Move to an async client when streaming passthrough modes arrive.
    req = _upstream_request(upstream, body, "application/json")
    # Each read is bounded by the socket timeout and the whole call by the deadline, which
    # shuts the socket when it passes (worst case about ``timeout`` plus one read).
    deadline = _Deadline(timeout)
    answered = False
    try:
        with _open(req, timeout, deadline) as resp:
            if resp.status != 200:
                raise UpstreamError(f"upstream returned HTTP {resp.status}")
            answered = True
            buf = bytearray()
            while len(buf) <= max_bytes:
                deadline.check()
                chunk = resp.read1(65536)
                if not chunk:
                    break
                buf.extend(chunk)
            if deadline.expired:  # an EOF caused by the watchdog is not the end of the answer
                raise TimeoutError
            data = bytes(buf)
    except Exception as e:
        failure = _upstream_failure(e, deadline, answered)
        if failure is e:
            raise
        raise failure from None
    finally:
        deadline.cancel()
    if len(data) > max_bytes:
        raise UpstreamError("upstream response too large", ran=True)
    try:
        return json.loads(data)
    except (ValueError, RecursionError):  # RecursionError: nesting deeper than the parser goes
        raise UpstreamError("upstream response is not JSON", ran=True) from None


def http_stream_transport(
    upstream: Upstream, body: bytes, timeout: float, max_bytes: int
) -> Generator[dict[str, Any], None, None]:
    """Yield the upstream's SSE ``data:`` events as JSON. The same deadline and size cap."""
    req = _upstream_request(upstream, body, "text/event-stream")
    deadline = _Deadline(timeout)
    answered = False
    try:
        # Closing this generator (client gone) closes the connection: the upstream stops.
        with _open(req, timeout, deadline) as resp:
            if resp.status != 200:
                raise UpstreamError(f"upstream returned HTTP {resp.status}")
            answered = True
            total, data = 0, []
            unfinished, cr = bytearray(), False  # the line so far, and whether a CR follows it
            while True:
                deadline.check()
                chunk = resp.read1(65536)
                total += len(chunk)
                if total > max_bytes:
                    raise UpstreamError("upstream response too large", ran=True)
                if not chunk:
                    if deadline.expired:  # the watchdog's EOF, not the upstream's
                        raise TimeoutError
                    if not cr:
                        # A cut connection must not pass for a finished answer.
                        raise UpstreamError("upstream stream ended without [DONE]", ran=True)
                    chunk = b"\n"  # the CR kept below ended the last line (not counted)
                if cr:
                    chunk = b"\r" + chunk
                # SSE lines end in CRLF, CR or LF. A final CR may be half a CRLF: keep it.
                cr = chunk.endswith(b"\r")
                head = chunk[:-1] if cr else chunk
                # Only the new chunk is scanned: the upstream picks its size, and a long line in
                # small chunks must not cost a scan of the whole line for each.
                first, *more = head.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
                unfinished += first
                if not more:
                    continue
                lines = [bytes(unfinished), *more[:-1]]
                unfinished = bytearray(more[-1])
                for line in lines:
                    if line.startswith(b"data:"):
                        value = line[5:]
                        data.append(value[1:] if value.startswith(b" ") else value)
                        continue
                    if line or not data:
                        continue  # comments, other fields, or a blank line with no event
                    event, data = b"\n".join(data), []  # a blank line ends the event
                    if event.strip() == b"[DONE]":
                        return
                    try:
                        parsed = json.loads(event)
                    except (ValueError, RecursionError):
                        raise UpstreamError("upstream stream event is not JSON", ran=True) from None
                    yield parsed
    except Exception as e:
        failure = _upstream_failure(e, deadline, answered)
        if failure is e:
            raise
        raise failure from None
    finally:
        deadline.cancel()
