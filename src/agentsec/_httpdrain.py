"""Drain the unread body of a request a server answered early (411, 413, 400) before closing."""

from __future__ import annotations

import socket
import time

DRAIN_BYTES = 1 << 20
DRAIN_S = 1.0


def drain_unread(
    sock: socket.socket,
    content_length: str | None,
    *,
    max_bytes: int = DRAIN_BYTES,
    max_s: float = DRAIN_S,
) -> None:
    """Stop writing on ``sock``, then read and discard at most ``max_bytes`` of the request body
    for at most ``max_s`` seconds. Call it after the answer is written and flushed.

    Closing a socket that still holds unread data makes the OS send a reset, and the client
    may lose the answer already sent (Windows does). The drained bytes are never parsed, and a
    stalled client is dropped at the deadline. 64 KiB was not enough: a 256 KiB body still
    lost 1-4 answers in 20; the time limit is what bounds the cost."""
    n = content_length or ""
    left = min(int(n) if n.isascii() and n.isdigit() else max_bytes, max_bytes)
    end = time.monotonic() + max_s
    try:
        socket.socket.shutdown(sock, socket.SHUT_WR)  # the raw socket, TLS or not
        while left > 0 and (wait := end - time.monotonic()) > 0:
            sock.settimeout(wait)
            chunk = sock.recv(min(left, 16384))
            if not chunk:
                break
            left -= len(chunk)
    except OSError:  # a timeout, a reset or a TLS error: the answer is sent, stop here
        pass
