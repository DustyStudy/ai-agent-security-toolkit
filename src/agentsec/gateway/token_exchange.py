"""One short-lived upstream credential per MCP request: OAuth 2.0 Token Exchange (RFC 8693).

With ``mcp_upstreams.<name>.token_exchange`` the gateway holds no credential for that upstream.
It trades the caller's verified assertion at the operator's own token service for a token made
out to that user, this upstream and the scope of the tool being called, so the upstream can
enforce what the user may touch. Nothing is cached and there is no fallback: no token, no call.

Requires the ``mcp`` extra (``httpx2``).
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import re
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING
from urllib.parse import quote_plus

from agentsec.gateway.config import TokenExchangeSettings, resolve_secret

if TYPE_CHECKING:
    import httpx2

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
TOKEN_TYPE = "urn:ietf:params:oauth:token-type:"  # noqa: S105 - a URN prefix
TIMEOUT_S = 10.0
MAX_ANSWER_BYTES = 64 * 1024
_TOKEN = re.compile(r"[A-Za-z0-9\-._~+/]{1,16384}=*")  # RFC 6750 b64token: nothing to inject
_ERROR = re.compile(r"[a-z_]{1,64}")

# The credential of the request being sent. The MCP SDK sends each message in the context of the
# code that asked for it, so requests that share a connection still carry their own.
BEARER: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agentsec_upstream_bearer", default=None
)


class CredentialRefused(Exception):
    """No credential for this request. The message is fixed text, never the service's own."""


# (settings, the caller's assertion, scope) -> an access token
Exchange = Callable[[TokenExchangeSettings, str | None, str], Awaitable[tuple[str, str]]]


async def exchange(
    settings: TokenExchangeSettings,
    assertion: str | None,
    scope: str,
    *,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> tuple[str, str]:
    """An access token for the user ``assertion`` names, limited to ``scope``, and the scope
    that was granted."""
    import httpx2

    if not assertion:
        raise CredentialRefused("the caller has no assertion to exchange")
    form = {
        "grant_type": GRANT,
        "subject_token": assertion,
        "subject_token_type": TOKEN_TYPE + settings.subject_token_type,
        "requested_token_type": TOKEN_TYPE + "access_token",
        "scope": scope,
    }
    if settings.audience:
        form["audience"] = settings.audience
    if settings.resource:
        form["resource"] = settings.resource
    try:
        # RFC 6749, 2.3.1: both halves are form-encoded before they go into Basic.
        auth = (
            quote_plus(settings.client_id),
            quote_plus(resolve_secret(settings.client_secret_ref)),
        )
        # An explicit transport: HTTP(S)_PROXY must not route assertions through a proxy. The
        # client follows no redirect, which would carry the assertion to another host.
        async with (
            asyncio.timeout(TIMEOUT_S),
            httpx2.AsyncClient(
                transport=transport or httpx2.AsyncHTTPTransport(), timeout=TIMEOUT_S
            ) as http,
            http.stream(
                "POST",
                settings.url,
                data=form,
                auth=auth,
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            ) as response,
        ):
            if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
                raise CredentialRefused("the token service sent a compressed answer")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_ANSWER_BYTES:
                    raise CredentialRefused("the token service's answer is too large")
            status = response.status_code
        answer = json.loads(body)
        if not isinstance(answer, dict):
            raise ValueError
    except CredentialRefused:
        raise
    except Exception as e:  # noqa: BLE001 - any failure: no credential, so no call
        raise CredentialRefused(f"the token service failed ({type(e).__name__})") from None
    if status != 200:
        code = answer.get("error")
        known = isinstance(code, str) and _ERROR.fullmatch(code)
        raise CredentialRefused(f"the token service refused ({code if known else status})")
    return _checked(answer, assertion, scope)


def _checked(answer: dict[str, object], assertion: str, scope: str) -> tuple[str, str]:
    token, kind = answer.get("access_token"), answer.get("token_type")
    if not isinstance(kind, str) or kind.lower() != "bearer":
        raise CredentialRefused("the token service sent no bearer token")
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise CredentialRefused("the token service sent no usable token")
    issued = answer.get("issued_token_type", TOKEN_TYPE + "access_token")
    if issued not in (TOKEN_TYPE + "access_token", TOKEN_TYPE + "jwt"):
        raise CredentialRefused("the token service sent another type of token")
    if token == assertion:
        # Passing the user's own assertion on would let the upstream act as them anywhere.
        raise CredentialRefused("the token service returned the assertion itself")
    granted = answer.get("scope", scope)  # RFC 8693: left out when it is what was asked for
    if not isinstance(granted, str) or not set(granted.split()) <= set(scope.split()):
        raise CredentialRefused("the token service granted more than was asked for")
    return token, granted
