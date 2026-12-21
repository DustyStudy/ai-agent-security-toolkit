"""Shared helpers for the live loopback server tests (PDP, classifier, approver)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TypeVar

T = TypeVar("T")


def status_lines(data: bytes) -> list[bytes]:
    """Every status code in ``data``: a second answer may follow a body with no line break."""
    return re.findall(rb"HTTP/1\.[01] (\d{3})", data)


def retried(send: Callable[[], T]) -> T:
    """``send()``, once more if it timed out: under CPU load the accept can starve (WinError
    10060), which is the test machine, not the server under test. A reset or EOF is not
    retried: that is what the tests count as a lost answer."""
    try:
        return send()
    except TimeoutError:
        return send()
