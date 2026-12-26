"""A fail-closed Python client for the PDP.

Every failure (refused connection, timeout, redirect, non-200, oversized or malformed answer,
unknown action) comes back as ``action: block`` with ``reason_code: pdp.unavailable``, never as
an exception and never as allow.
"""

from __future__ import annotations

import http.client
import json
import socket
import threading
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from agentsec.sandbox.policy_hook import (
    NoRedirect as _NoRedirect,
)
from agentsec.sandbox.policy_hook import (
    check_headers as _check_headers,
)
from agentsec.sandbox.policy_hook import (
    is_loopback as _is_loopback,
)
from agentsec.sandbox.policy_hook import (
    opener as _opener,
)
from agentsec.sandbox.policy_hook import (
    unique_keys as _unique_keys,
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


class _Exchange:
    """Duplicates of one exchange's sockets, so a late exchange can be cut from the caller.

    A duplicate shares the connection, and stays valid after TLS takes the original over: its
    shutdown ends a read blocked in the worker, in the TLS handshake, the headers or the body.
    """

    def __init__(self) -> None:
        self._socks: list[socket.socket] = []
        self._lock = threading.Lock()
        self._cut = False

    def add(self, sock: socket.socket) -> None:
        with self._lock:
            self._socks.append(sock.dup())
            if self._cut:
                self._close(shutdown=True)

    def cut(self) -> None:
        with self._lock:
            self._cut = True
            self._close(shutdown=True)

    def done(self) -> None:
        with self._lock:
            self._close(shutdown=False)

    def _close(self, *, shutdown: bool) -> None:
        for sock in self._socks:
            try:
                if shutdown:
                    sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            finally:
                sock.close()
        self._socks.clear()


def _tracked(base: type[http.client.HTTPConnection]) -> Any:
    """``base`` with every socket it opens handed to an :class:`_Exchange`."""

    class Connection(base):  # type: ignore[valid-type,misc]
        def __init__(self, *args: Any, exchange: _Exchange, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            make = getattr(self, "_create_connection")  # noqa: B009 - private in typeshed

            def create(*args: Any, **kwargs: Any) -> socket.socket:
                sock = make(*args, **kwargs)
                exchange.add(sock)
                return sock

            setattr(self, "_create_connection", create)  # noqa: B010

    return Connection


_HTTP = _tracked(http.client.HTTPConnection)
_HTTPS = _tracked(http.client.HTTPSConnection)


class _HttpHandler(urllib.request.HTTPHandler):
    def __init__(self, exchange: _Exchange) -> None:
        super().__init__()
        self.exchange = exchange

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(_HTTP, req, exchange=self.exchange)


class _HttpsHandler(urllib.request.HTTPSHandler):
    def __init__(self, exchange: _Exchange) -> None:
        super().__init__()
        self.exchange = exchange

    def https_open(self, req: urllib.request.Request) -> Any:
        context = getattr(self, "_context")  # noqa: B009 - private in typeshed
        return self.do_open(_HTTPS, req, context=context, exchange=self.exchange)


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
        self._host = host

    def check(self, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        if kind not in CHECKS:
            raise ValueError(f"check must be one of {', '.join(CHECKS)}")
        # urllib's timeout is per socket read: a PDP, or anyone delaying its packets, could
        # trickle the answer for ever (and a Claude Code hook that times out lets the call
        # through). So the whole exchange runs in a thread, and when it is late its sockets
        # are shut down: the thread ends rather than read on.
        found: list[dict[str, Any]] = []
        exchange = _Exchange()
        thread = threading.Thread(
            target=lambda: found.append(self._ask(kind, body, exchange)),
            name="agentsec-pdp-check",
            daemon=True,
        )
        thread.start()
        thread.join(self.timeout_s)
        if found:
            return found[0]
        exchange.cut()
        return unavailable(f"no answer within {self.timeout_s:g}s")

    def _ask(self, kind: str, body: dict[str, Any], exchange: _Exchange) -> dict[str, Any]:
        opener = _opener(self._host, _NoRedirect, _HttpHandler(exchange), _HttpsHandler(exchange))
        try:
            data = json.dumps(body).encode()
            request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
                f"{self.base}/v1/check/{kind}", data=data, headers=self._headers, method="POST"
            )
            with opener.open(request, timeout=self.timeout_s) as response:
                if response.status != 200:  # urllib raises only outside 2xx
                    return unavailable(f"HTTP status {response.status}")
                raw = response.read(MAX_ANSWER_BYTES + 1)
            if len(raw) > MAX_ANSWER_BYTES:
                return unavailable("answer too large")
            # Decoded here: json.loads would guess an encoding for bytes, or skip a BOM.
            answer = json.loads(raw.decode(), object_pairs_hook=_unique_keys)
        except Exception as exc:  # noqa: BLE001 - every failure blocks
            return unavailable(f"{type(exc).__name__}: {exc}")
        finally:
            exchange.done()
        if not isinstance(answer, dict) or answer.get("action") not in _ACTIONS:
            return unavailable("malformed answer")
        return answer


def allowed(answer: dict[str, Any]) -> bool:
    """Whether to proceed with no approver: ``ask`` counts as ``block``."""
    return answer.get("action") in ("allow", "log")
