"""Ask an external DLP or policy service about each tool call before it runs.

``ToolGuard(policy_hook=HttpPolicyHook(url))`` posts every call the local policy does not deny
and runs it only on an explicit allow. Errors, timeouts, redirects, oversized or malformed
answers all deny (the guard fails closed).

Request body (JSON)::

    {"tool": "send_email", "arguments": {...}, "verdict": "allow", "reasons": [], "actor": "a@x"}

The arguments are sent as the model wrote them, unredacted, because a DLP service has to see
them: send them only to a service you trust with that data, over HTTPS.

Answer: ``{"allow": true}`` runs the call; anything else (``{"allow": false}``, a missing key,
``"true"`` as a string) refuses it.
"""

from __future__ import annotations

import ipaddress
import json
import re
import urllib.request
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from agentsec.types import ToolCall

MAX_ANSWER_BYTES = 65536


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect would replay the arguments (and the auth header) to another host.
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise OSError("policy service answered with a redirect; refused")


NoRedirect = _NoRedirect


# What RFC 9110 allows in a field value and http.client sends (latin-1): visible characters,
# spaces, tabs and obs-text. http.client refuses a CR, LF or other control character with an
# error that quotes the whole header, secret included, so such a value is refused up front
# without naming it.
_HEADER_VALUE = re.compile(r"[\t\x20-\x7e\x80-\xff]*")
_HEADER_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


def _check_headers(headers: Mapping[str, str], what: str) -> None:
    for name, value in headers.items():
        if not _HEADER_NAME.fullmatch(name) or not _HEADER_VALUE.fullmatch(value):
            raise ValueError(f"{what} header {name!r} is not a valid header value")


check_headers = _check_headers


def _opener(host: str, *handlers: Any) -> urllib.request.OpenerDirector:
    """An opener from *handlers* that never uses a proxy for a loopback host.

    urllib otherwise sends a plain http request for 127.0.0.1 through HTTP_PROXY from the
    environment: the body and the auth header in clear text to the proxy, whose answer counts.
    """
    if _is_loopback(host):
        handlers = (*handlers, urllib.request.ProxyHandler({}))
    return urllib.request.build_opener(*handlers)


opener = _opener


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        # Parsers disagree on which duplicate wins: an ambiguous answer is malformed.
        raise ValueError("duplicate key in policy service answer")
    return dict(pairs)


unique_keys = _unique_keys


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


is_loopback = _is_loopback


class HttpPolicyHook:
    """A ``policy_hook`` that asks an HTTP service. Plain ``http`` only to a loopback host."""

    def __init__(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        actor: str | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.scheme != "https" and not (parts.scheme == "http" and _is_loopback(host)):
            raise ValueError("policy hook URL must be https (http only to a loopback host)")
        if parts.username or parts.password:
            raise ValueError("put credentials in headers, not in the policy hook URL")
        self.url = url
        self.actor = actor
        self.timeout_s = timeout_s
        _check_headers(headers or {}, "policy hook")
        self._headers = {"Content-Type": "application/json", **(headers or {})}
        self._opener = _opener(host, _NoRedirect)

    def __call__(self, call: ToolCall, decision: Any) -> bool:
        body = {
            "tool": call.name,
            "arguments": call.arguments,
            "verdict": getattr(getattr(decision, "verdict", None), "value", None),
            "reasons": list(getattr(decision, "reasons", ())),
            "actor": self.actor,
        }
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self.url, data=json.dumps(body, default=str).encode(), headers=self._headers
        )
        with self._opener.open(request, timeout=self.timeout_s) as response:
            if response.status != 200:
                return False
            raw = response.read(MAX_ANSWER_BYTES + 1)
        if len(raw) > MAX_ANSWER_BYTES:
            return False
        try:
            answer = json.loads(raw, object_pairs_hook=_unique_keys)
        except ValueError:
            return False
        return isinstance(answer, dict) and answer.get("allow") is True
