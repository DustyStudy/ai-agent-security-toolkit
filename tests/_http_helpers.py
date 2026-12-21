"""Shared helpers for the live loopback server tests (PDP, classifier, approver)."""

from __future__ import annotations

import re
import socket


def status_lines(data: bytes) -> list[bytes]:
    """Every status code in ``data``: a second answer may follow a body with no line break."""
    return re.findall(rb"HTTP/1\.[01] (\d{3})", data)


def connect(address: tuple[str, int], timeout: float) -> socket.socket:
    """``socket.create_connection``, once more if the connect itself timed out: under CPU load
    the accept can starve (WinError 10060), which is the test machine, not the server under
    test. Only the connect is retried: a read timeout, a reset or EOF counts as a lost answer."""
    try:
        return socket.create_connection(address, timeout=timeout)
    except TimeoutError:
        return socket.create_connection(address, timeout=timeout)
