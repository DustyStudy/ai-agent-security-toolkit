"""Shared pieces of the stdlib HTTP servers (PDP, classifier, approver): a cap on concurrent
connections, a whole-request deadline, and draining the unread body of a request answered early.
"""

from __future__ import annotations

import socket
import ssl
import sys
import threading
import time
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

# The time limit is the real bound, as in nginx's lingering_close: on loopback or a LAN one
# second reads far more than this. The byte cap only stops a fast client from making a
# rejected request cost a full second of reads; 16 MiB is well past every max_body we ship.
DRAIN_BYTES = 16 << 20
DRAIN_S = 1.0


def content_length(value: str | None) -> int | None:
    """Content-Length as an int, or None when absent or not 1-19 ASCII digits (int() of a
    4300-digit string raises)."""
    if value and len(value) <= 19 and value.isascii() and value.isdigit():
        return int(value)
    return None


def conflicting_framing(headers: Message) -> bool:
    """Transfer-Encoding and Content-Length both present: refused with 400 (RFC 9112 6.1), as
    two parsers may frame the body differently (request smuggling)."""
    return headers.get("Transfer-Encoding") is not None and (
        headers.get("Content-Length") is not None
    )


def has_body(headers: Message) -> bool:
    """Whether the request says it carries a body (chunked, or any Content-Length)."""
    return "chunked" in (headers.get("Transfer-Encoding") or "").lower() or (
        headers.get("Content-Length") is not None
    )


def drain_unread(
    sock: socket.socket,
    headers: Message,
    *,
    max_bytes: int = DRAIN_BYTES,
    max_s: float = DRAIN_S,
) -> None:
    """Stop writing on ``sock``, then read and discard the request body, at most ``max_bytes``
    for at most ``max_s`` seconds. Call it after the answer is written and flushed.

    Closing a socket that still holds unread data makes the OS send a reset, and the client
    may lose the answer already sent (Windows does). The drained bytes are never parsed, and a
    stalled client is dropped at the deadline. Never raises."""
    if not has_body(headers):
        return
    chunked = "chunked" in (headers.get("Transfer-Encoding") or "").lower()
    n = None if chunked else content_length(headers.get("Content-Length"))  # CL is moot if chunked
    left = max_bytes if n is None else min(n, max_bytes)
    end = time.monotonic() + max_s
    try:
        socket.socket.shutdown(sock, socket.SHUT_WR)  # the raw socket, TLS or not
        while left > 0 and (wait := end - time.monotonic()) > 0:
            sock.settimeout(wait)
            chunk = sock.recv(min(left, 65536))
            if not chunk:
                break
            left -= len(chunk)
    except OSError:  # a timeout, a reset or a TLS error: the answer is sent, stop here
        pass


BUSY = (
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
    b'Content-Length: 18\r\nConnection: close\r\n\r\n{"error": "busy"}\n'
)


class CappedServer(ThreadingHTTPServer):
    """A thread per connection, at most ``max_concurrent`` at once: past that a connection is
    refused and closed (with :data:`BUSY` first when ``busy``), so a flood of idle or slow
    clients gets no thread each."""

    def __init__(
        self, address: Any, handler: Any, *, max_concurrent: int, busy: bool = False
    ) -> None:
        self.slots = threading.BoundedSemaphore(max_concurrent)
        self.busy = busy
        super().__init__(address, handler)

    def refuse(self, request: Any) -> None:
        """Called on a connection past the cap, just before it is closed. The 503 is best effort:
        this runs in the accept thread, which must not wait to drain the request, so on Windows
        the close may reset the answer away."""
        if self.busy:
            try:
                request.settimeout(1)
                request.sendall(BUSY)
            except OSError:
                pass

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A client reset, aborted, gone, cut at a deadline or failing TLS is routine: no traceback
        # for each. Any other error (a missing file, a bug) prints as before.
        if not isinstance(sys.exception(), (ConnectionError, TimeoutError, ssl.SSLError)):
            super().handle_error(request, client_address)

    def process_request(self, request: Any, client_address: Any) -> None:
        # The slot is taken here, before a thread starts, so a client stalling in the TLS
        # handshake or the headers holds a slot too: never more than max_concurrent threads.
        if not self.slots.acquire(blocking=False):
            self.refuse(request)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class DeadlineHandler(BaseHTTPRequestHandler):
    """A handler whose whole request (TLS handshake, headers, body) gets :meth:`deadline_s`
    seconds. The socket timeout is per read: a client sending a byte just inside it would hold
    its thread for ever. Cancel ``self._deadline`` once the request is in."""

    def deadline_s(self) -> float:
        return float(self.timeout or 10.0)

    def setup(self) -> None:
        super().setup()
        self._deadline = threading.Timer(self.deadline_s(), self._expire)
        self._deadline.daemon = True
        self._deadline.start()

    def _expire(self) -> None:
        try:
            socket.socket.shutdown(self.request, socket.SHUT_RDWR)  # the raw socket, TLS or not
        except OSError:
            pass

    def finish(self) -> None:
        self._deadline.cancel()
        super().finish()
