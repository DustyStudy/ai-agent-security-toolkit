"""Types, limits and errors shared by the gateway app's modules."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Generator
from typing import Any, TypeVar

from agentsec.gateway.config import (
    Upstream,
)

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]
# (upstream, JSON body, timeout seconds, max response bytes) -> parsed JSON response
Transport = Callable[[Upstream, bytes, float, int], Any]
StreamTransport = Callable[[Upstream, bytes, float, int], Generator[dict[str, Any], None, None]]

_REQUEST_FIELDS = {
    "model", "messages", "tools", "tool_choice", "parallel_tool_calls", "temperature",
    "top_p", "max_tokens", "stop", "seed", "response_format", "presence_penalty",
    "frequency_penalty",
}  # fmt: skip
_MESSAGE_FIELDS = {"role", "content", "name", "tool_calls", "tool_call_id"}
_AMBIGUOUS = object()  # a call id given to calls of two tools in one turn
_ROLES = {"system", "developer", "user", "assistant", "tool"}
_FINISH = {"stop", "length", "tool_calls", "content_filter"}
WITHHELD_NOTICE = "A tool call was withheld by policy."
MAX_CONCURRENT_AUTH = 8  # proxy assertion checks in flight, across all clients
# The same for addresses past auth_failures_per_min: slots of their own, so a flood from one
# address cannot use up those of every other client.
MAX_CONCURRENT_AUTH_LIMITED = 2
ANCHOR_AT_EXIT_S = 10.0  # the longest shutdown waits to anchor the audit chain head
# Each extra content part in a message (or message after one of the same role) costs
# ~2,000-char boundary scans (audit, outbound, injection join) however short it is; this many
# keeps that under a full-size body's own scan cost.
MAX_EXTRA_PARTS = 1024
# Model calls in flight, across all users (limits.concurrent_requests is per user). Each holds a
# thread for up to twice upstream_timeout_s, so they get their own pool and a 503 when it is full.
MAX_CONCURRENT_UPSTREAM = 32
# Audit records one peer can cause before it is authenticated: a burst, then a slow refill.
PREAUTH_AUDIT_BURST = 10
PREAUTH_AUDIT_PER_MIN = 6
# The same across all peers, since a routed prefix (a /48 is 65,536 /64s) gives one attacker many.
PREAUTH_AUDIT_TOTAL_BURST = 100
PREAUTH_AUDIT_TOTAL_PER_MIN = 60
PREAUTH_AUDIT_MAX_PEERS = 10_000  # peers tracked; past this, new peers share one bucket
MAX_STREAM_TOOL_CALLS = 64  # tool-call indexes accepted in one streamed answer
_LOG = logging.getLogger("agentsec.gateway")
LOG = _LOG
# Decision metadata stays readable with log_content off; prompts and answers are still hashed.
# These hold policy reasons, names and error kinds, never message text.
AUDIT_KEEP_FIELDS = frozenset(
    {
        "reasons",
        "reason",
        "error",
        "tools",
        "validators",
        "signals",
        "policy_rev",
        "groups",
        "replica_id",
    }  # fmt: skip
)


T = TypeVar("T")


class HttpError(Exception):
    def __init__(
        self,
        status: int,
        message: str,
        code: str,
        *,
        audited: bool = False,
        retry_after: int | None = None,
        refused: bool = True,
        close: bool = False,
    ) -> None:
        super().__init__(message)
        self.status, self.message, self.code = status, message, code
        self.audited = audited  # already has its own audit record; do not log it twice
        self.retry_after = retry_after  # seconds, sent as Retry-After
        self.refused = refused  # False: agentsec decided nothing (the client hung up)
        self.close = close  # end the connection after the answer


class UpstreamError(Exception):
    """A failed upstream call. ``ran``: the model may have done the work, so it is charged."""

    def __init__(self, *args: object, ran: bool = False) -> None:
        super().__init__(*args)
        self.ran = ran


class UpstreamRateLimited(UpstreamError):
    """The provider answered 429 (rate limit or quota). Clients get 429, not 502."""

    def __init__(self, retry_after: int) -> None:
        super().__init__("upstream returned HTTP 429")
        self.retry_after = retry_after


MAX_RETRY_AFTER_S = 300


def _retry_after(value: str | None) -> int:
    """The provider's Retry-After in whole seconds, clamped to 1..300; 1 if absent or a date.

    Only digits are read, so nothing the provider wrote reaches the client but a small number.
    """
    value = (value or "").strip()
    if not value.isascii() or not value.isdigit():
        return 1
    return min(max(int(value[:6]), 1), MAX_RETRY_AFTER_S)


def _upstream_http_error(err: UpstreamError, audited: bool = False) -> HttpError:
    """The client-facing error for a failed upstream call."""
    if isinstance(err, UpstreamRateLimited):
        return HttpError(
            429,
            "upstream rate limited",
            "upstream_rate_limited",
            audited=audited,
            retry_after=err.retry_after,
        )
    return HttpError(502, "upstream error", "upstream_error", audited=audited)
