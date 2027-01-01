"""Shared helpers for the live loopback server tests (PDP, classifier, approver)."""

from __future__ import annotations

import re
import socket
import threading
import time
from typing import Any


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


def wait_started(server: Any, thread: threading.Thread, timeout: float = 30.0) -> None:
    """Wait until the uvicorn ``server`` run by ``thread`` is up. Fail at once if the thread
    died; pytest then reports the thread's own exception as a warning on the test."""
    deadline = time.monotonic() + timeout
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        thread.join(0.05)
    if not server.started:
        died = not thread.is_alive()
        server.should_exit = True
        raise AssertionError(
            "the server thread died at start" if died else f"no server after {timeout:g} s"
        )
