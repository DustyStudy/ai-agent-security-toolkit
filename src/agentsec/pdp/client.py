"""A fail-closed Python client for the PDP.

Every failure (refused connection, timeout, redirect, non-200, oversized or malformed answer,
unknown action) comes back as ``action: block`` with ``reason_code: pdp.unavailable``, never as
an exception and never as allow.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from agentsec.sandbox.policy_hook import (
    _check_headers,
    _is_loopback,
    _NoRedirect,
    _opener,
    _unique_keys,
)

MAX_ANSWER_BYTES = 1 << 20
CHECKS = ("input", "tool-call", "tool-result", "output")
_ACTIONS = frozenset({"allow", "log", "ask", "block"})


def unavailable(why: str) -> dict[str, Any]:
    return {
        "action": "block",
        "reason_code": "pdp.unavailable",
        "remediation": "Check that the PDP is running and reachable; calls are blocked until it is.",
        "risk": 1.0,
        "reasons": [why],
    }


class PdpClient:
    def __init__(self, url: str, token: str, *, timeout_s: float = 5.0) -> None:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.scheme != "https" and not (parts.scheme == "http" and _is_loopback(host)):
            raise ValueError("PDP URL must be https (http only to a loopback host)")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("PDP URL must be a plain base URL")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        _check_headers(headers, "PDP")
        self.base = url.rstrip("/")
        self.timeout_s = timeout_s
        self._headers = headers
        self._opener = _opener(host, _NoRedirect)

    def check(self, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        if kind not in CHECKS:
            raise ValueError(f"check must be one of {', '.join(CHECKS)}")
        # urllib's timeout is per socket read: a PDP, or anyone delaying its packets, could
        # trickle the answer for ever (and a Claude Code hook that times out lets the call
        # through). So the whole exchange runs in a thread that is abandoned when late.
        found: list[dict[str, Any]] = []
        thread = threading.Thread(target=lambda: found.append(self._ask(kind, body)), daemon=True)
        thread.start()
        thread.join(self.timeout_s)
        return found[0] if found else unavailable(f"no answer within {self.timeout_s:g}s")

    def _ask(self, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        try:
            data = json.dumps(body).encode()
            request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
                f"{self.base}/v1/check/{kind}", data=data, headers=self._headers, method="POST"
            )
            with self._opener.open(request, timeout=self.timeout_s) as response:
                raw = response.read(MAX_ANSWER_BYTES + 1)
            if len(raw) > MAX_ANSWER_BYTES:
                return unavailable("answer too large")
            answer = json.loads(raw, object_pairs_hook=_unique_keys)
        except Exception as exc:  # noqa: BLE001 - every failure blocks
            return unavailable(f"{type(exc).__name__}: {exc}")
        if not isinstance(answer, dict) or answer.get("action") not in _ACTIONS:
            return unavailable("malformed answer")
        return answer


def allowed(answer: dict[str, Any]) -> bool:
    """Whether to proceed with no approver: ``ask`` counts as ``block``."""
    return answer.get("action") in ("allow", "log")
