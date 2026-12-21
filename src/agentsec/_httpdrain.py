"""Drain the unread body of a request a server answered early (4xx, 500) before closing."""

from __future__ import annotations

import socket
import time
from email.message import Message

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
