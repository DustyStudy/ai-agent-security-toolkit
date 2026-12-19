"""The gateway's ASGI app: an OpenAI-compatible chat-completions proxy that enforces policy.

It controls what reaches and leaves the model, not what the client runs (docs/design/GATEWAY.md).
Requests are rebuilt from an allowlist of fields, never forwarded as bytes. Streaming is served
in ``buffer`` mode: the upstream is always called without streaming, the whole answer is checked,
and only then sent to the client as SSE chunks.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import dataclasses
import hashlib
import hmac
import http.client
import ipaddress
import itertools
import json
import logging
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable, Generator, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from agentsec import plugins
from agentsec.gateway.bundle import (
    MANIFEST,
    MAX_FILE_BYTES,
    SIGNATURE,
    BundleError,
    load_bundle,
    write_state,
)
from agentsec.gateway.config import (
    ConfigError,
    GatewayConfig,
    Upstream,
    loopback_hosts,
    resolve_secret,
    siem_headers,
    siem_sink,
    startup_secret,
    unpinned,
)
from agentsec.gateway.feeds import FeedSet
from agentsec.gateway.holdback import Holdback
from agentsec.gateway.metrics import CountingSink, Metrics
from agentsec.gateway.names import owner_key
from agentsec.gateway.outbound import (
    _turn,
    attachments,
    join_budget,
    joined,
    keyed,
    labelled,
    screen,
    upstream_policy,
)
from agentsec.gateway.policyset import GroupPolicy, PolicySet
from agentsec.gateway.proxy_jwt import ProxyJwtVerifier, TokenRejected, fetch_jwks
from agentsec.gateway.shared import Limited, SharedState, SharedStateError
from agentsec.integrations.litellm_policy import (
    _MAX_LISTED,
    MAX_CHECK_S,
    _join_signals,
    _live,
    _Stop,
    audit_parts,
)
from agentsec.integrations.mcp import _poison_signals, _strings, scan_tool_definitions
from agentsec.middleware import audit as _ev
from agentsec.middleware import redact as redact_rules
from agentsec.middleware.audit import AuditLogger, AuditSink, FileSink, RetrySink, TeeSink
from agentsec.middleware.cancel import CANCEL, Cancelled, checkpoint
from agentsec.middleware.cef import CefSink
from agentsec.middleware.dlp import MAX_MATCH_RECORDS, DlpMatch
from agentsec.middleware.injection import InjectionScanner, spotlight
from agentsec.middleware.pipeline import AgentMiddleware
from agentsec.middleware.risk import RiskWindow
from agentsec.middleware.siem import BackgroundSink
from agentsec.middleware.validators import BlocklistLinkValidator, OutputGuard, argument_text
from agentsec.sandbox.adapters import parse_openai_tool_call
from agentsec.sandbox.blocklist import Blocklist
from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.sandbox.policy import Policy
from agentsec.sandbox.policy_hook import HttpPolicyHook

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
# header mode with identity.header_secret: the sidecar sends the secret in this header, so a
# loopback peer without it (kubectl port-forward, another container) cannot name users.
PROXY_SECRET_HEADER = "x-agentsec-proxy-secret"  # noqa: S105 - a header name
MIN_HEADER_SECRET_CHARS = 32
MIN_HEADER_SECRET_DISTINCT = 8  # openssl rand -hex 32 has 16 of 16 almost always, 12+ always
MIN_HEADER_SECRET_BITS = 128
_LOG = logging.getLogger("agentsec.gateway")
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
    ) -> None:
        super().__init__(message)
        self.status, self.message, self.code = status, message, code
        self.audited = audited  # already has its own audit record; do not log it twice
        self.retry_after = retry_after  # seconds, sent as Retry-After


class UpstreamError(Exception):
    pass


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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would replay the upstream API key to whatever host answers."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


# The deadline of the upstream call running on this thread: the connection classes below hand
# it their socket, so it can cut a call that is still waiting at the deadline.
_DEADLINE = threading.local()


def _shut(sock: socket.socket) -> None:
    try:
        # The plain socket's shutdown, also for TLS: a read blocked in another thread returns.
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass  # already closed


class _Deadline:
    """A total deadline for one upstream call, headers and connect included.

    The socket timeout bounds each read, not the call: an upstream that sends its status line
    and headers a byte at a time, or a chunked body's size lines, would hold a worker thread
    for as long as it liked. At the deadline the call's socket is shut down, so the blocked
    read returns and the caller sees ``expired``.
    """

    def __init__(self, timeout: float) -> None:
        self.at = time.monotonic() + timeout
        self.expired = False
        self._socks: list[socket.socket] = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(timeout, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def watch(self, sock: socket.socket) -> None:
        with self._lock:
            self._socks.append(sock)
            expired = self.expired
        if expired:
            _shut(sock)

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            socks = list(self._socks)
        for sock in socks:
            _shut(sock)

    def cancel(self) -> None:
        self._timer.cancel()

    def check(self) -> None:
        if self.expired or time.monotonic() > self.at:
            raise TimeoutError


# A held-back stream checks each character in several overlapping windows (window / step,
# ~12x); measured, that is ~150 us of CPU per character, under the 200 us default rate, so the
# stream's text grows the deadline this much more for headroom on slower machines.
HOLDBACK_CHECK_FACTOR = 4
# CPU is the budget; wall time inside checks (waiting for the GIL, a lock, a write) is capped
# loosely too, so one check cannot keep a worker thread without end under heavy load.
WALL_FACTOR = 4


class _CheckBudget(threading.Event):
    """A check deadline read by checkpoint() (no timer thread): the CPU time the checking thread
    spends inside checks (between resume and pause) against LiteLLM's formula for ``chars``.
    CPU, not wall time: checks are pure Python under the GIL, so other requests checking at the
    same moment must not use up this one's budget. Wall time inside checks is capped at
    WALL_FACTOR times that. A stream's checks share one, grown as text arrives, so it never
    resets and waiting on the upstream does not count."""

    def __init__(self, base: float, per_char: float, chars: int = 0) -> None:
        super().__init__()
        self.base, self.per_char, self.chars = base, per_char, chars
        self.spent = self.waited = 0.0
        self.since: float | None = None
        self.since_wall = 0.0
        self.thread = 0
        self.timed_out = False  # its output timeout is audited once

    def resume(self) -> None:
        self.since, self.thread = time.thread_time(), threading.get_ident()
        self.since_wall = time.monotonic()

    def _running(self) -> tuple[float, float]:
        if self.since is None:
            return 0.0, 0.0
        wall = time.monotonic() - self.since_wall
        # thread_time() is per thread: another thread cannot read the checking thread's clock,
        # so it counts wall time instead (never less than the CPU used).
        if threading.get_ident() != self.thread:
            return wall, wall
        return max(time.thread_time() - self.since, 0.0), wall

    def pause(self) -> None:
        if self.since is not None:
            cpu, wall = self._running()
            self.spent, self.waited, self.since = self.spent + cpu, self.waited + wall, None

    def is_set(self) -> bool:
        limit = max(self.base, min(self.base + self.chars * self.per_char, MAX_CHECK_S))
        cpu, wall = self._running()
        return (
            self.spent + cpu >= limit
            or self.waited + wall >= WALL_FACTOR * limit
            or super().is_set()
        )


def _watch(sock: socket.socket | None) -> None:
    deadline = getattr(_DEADLINE, "current", None)
    if deadline is not None and sock is not None:
        deadline.watch(sock)


def _connect_within_deadline(
    address: tuple[str, int], timeout: Any = None, source_address: Any = None, **kw: Any
) -> socket.socket:
    host, port = address
    deadline = getattr(_DEADLINE, "current", None)
    if deadline is None:
        return socket.create_connection(address, timeout, source_address, **kw)
    # getaddrinfo cannot be interrupted, and the system resolver may wait far longer than the
    # call may. One thread per lookup, not a shared pool: a name that hangs must not queue
    # other upstreams' lookups behind it. Calls are already bounded by the upstream pool.
    lookup: Future[Any] = Future()

    def resolve() -> None:
        try:
            lookup.set_result(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
        except BaseException as e:  # noqa: BLE001 - handed to the waiting call
            lookup.set_exception(e)

    threading.Thread(target=resolve, name="agentsec-dns", daemon=True).start()
    try:
        infos = lookup.result(timeout=max(deadline.at - time.monotonic(), 0.0))
    except TimeoutError:
        raise TimeoutError("upstream name resolution timed out") from None
    error: OSError = OSError("name resolved to no address")
    for *_, sockaddr in infos:
        try:  # a numeric address: create_connection does no lookup of its own
            return socket.create_connection((str(sockaddr[0]), port), timeout, source_address, **kw)
        except OSError as e:
            error = e
    raise error


class _WatchedHTTPConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self._create_connection = _connect_within_deadline
        super().connect()
        _watch(self.sock)


class _WatchedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        self._create_connection = _connect_within_deadline
        super().connect()  # self.sock is the TLS socket from here on; SNI uses self.host
        _watch(self.sock)


class _HTTPHandler(urllib.request.HTTPHandler):
    def do_open(self, http_class: Any, req: Any, **kw: Any) -> Any:
        return super().do_open(_WatchedHTTPConnection, req, **kw)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def do_open(self, http_class: Any, req: Any, **kw: Any) -> Any:
        return super().do_open(_WatchedHTTPSConnection, req, **kw)


# No proxies: HTTP(S)_PROXY from the environment would send prompts and the upstream key through
# the corporate proxy, even for a 127.0.0.1 upstream.
_OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.ProxyHandler({}), _HTTPHandler, _HTTPSHandler
)
# What an API key may hold to be sent as a header: visible ASCII. http.client refuses anything
# else with an error that quotes the header, key included, into the gateway's own log.
_KEY_CHARS = re.compile(r"[\x21-\x7e]+")


def _upstream_request(upstream: Upstream, body: bytes, accept: str) -> urllib.request.Request:
    headers = {"Content-Type": "application/json", "Accept": accept}
    try:
        key = upstream.api_key()
    except (OSError, ValueError) as e:  # ConfigError is a ValueError; neither names the key
        raise UpstreamError(f"upstream api key unavailable: {type(e).__name__}") from None
    if key:
        if not _KEY_CHARS.fullmatch(key):
            raise UpstreamError("upstream api key is not a valid header value")
        headers["Authorization"] = f"Bearer {key}"
    return urllib.request.Request(  # noqa: S310 - URL is from config and checked as http(s)
        upstream.url + "/chat/completions", data=body, headers=headers, method="POST"
    )


def _open(req: urllib.request.Request, timeout: float, deadline: _Deadline) -> Any:
    _DEADLINE.current = deadline
    try:
        return _OPENER.open(req, timeout=timeout)
    finally:
        _DEADLINE.current = None


def _upstream_failure(e: Exception, deadline: _Deadline) -> Exception:
    """The error to raise for a failed upstream call: never the upstream's own text.

    Messages from urllib and http.client can quote what the upstream sent or the request
    headers (the API key), so only the exception type is kept.
    """
    if deadline.expired:
        return TimeoutError()  # the watchdog cut the call; whatever broke next is its doing
    if isinstance(e, TimeoutError | UpstreamError):
        return e
    if isinstance(e, urllib.error.HTTPError):
        e.close()  # the error body is never read; release the connection
        if e.code == 429:
            return UpstreamRateLimited(
                _retry_after(e.headers.get("Retry-After") if e.headers else None)
            )
        return UpstreamError(f"upstream returned HTTP {e.code}")
    if isinstance(e, urllib.error.URLError):
        reason = e.reason
        if isinstance(reason, TimeoutError):
            return TimeoutError()  # a connect timeout is a timeout, not an unreachable host
        kind = type(reason).__name__ if isinstance(reason, BaseException) else type(e).__name__
        return UpstreamError(f"upstream unreachable: {kind}")
    if isinstance(e, http.client.HTTPException):
        # A bad status line, a cut chunked body (IncompleteRead), an oversized header line.
        return UpstreamError(f"upstream protocol error: {type(e).__name__}")
    if isinstance(e, OSError):
        return UpstreamError(f"upstream unreachable: {type(e).__name__}")
    if isinstance(e, ValueError):
        return UpstreamError(f"upstream request failed: {type(e).__name__}")
    return e


def http_transport(upstream: Upstream, body: bytes, timeout: float, max_bytes: int) -> Any:
    # shortcut: blocking urllib in a worker thread; a client disconnect does not cancel the
    # upstream call. Move to an async client when streaming passthrough modes arrive.
    req = _upstream_request(upstream, body, "application/json")
    # Each read is bounded by the socket timeout and the whole call by the deadline, which
    # shuts the socket when it passes (worst case about ``timeout`` plus one read).
    deadline = _Deadline(timeout)
    try:
        with _open(req, timeout, deadline) as resp:
            if resp.status != 200:
                raise UpstreamError(f"upstream returned HTTP {resp.status}")
            buf = bytearray()
            while len(buf) <= max_bytes:
                deadline.check()
                chunk = resp.read1(65536)
                if not chunk:
                    break
                buf.extend(chunk)
            if deadline.expired:  # an EOF caused by the watchdog is not the end of the answer
                raise TimeoutError
            data = bytes(buf)
    except Exception as e:
        failure = _upstream_failure(e, deadline)
        if failure is e:
            raise
        raise failure from None
    finally:
        deadline.cancel()
    if len(data) > max_bytes:
        raise UpstreamError("upstream response too large")
    try:
        return json.loads(data)
    except (ValueError, RecursionError):  # RecursionError: nesting deeper than the parser goes
        raise UpstreamError("upstream response is not JSON") from None


def http_stream_transport(
    upstream: Upstream, body: bytes, timeout: float, max_bytes: int
) -> Generator[dict[str, Any], None, None]:
    """Yield the upstream's SSE ``data:`` events as JSON. The same deadline and size cap."""
    req = _upstream_request(upstream, body, "text/event-stream")
    deadline = _Deadline(timeout)
    try:
        # Closing this generator (client gone) closes the connection: the upstream stops.
        with _open(req, timeout, deadline) as resp:
            if resp.status != 200:
                raise UpstreamError(f"upstream returned HTTP {resp.status}")
            total, buf, data = 0, b"", []
            while True:
                deadline.check()
                chunk = resp.read1(65536)
                total += len(chunk)
                if total > max_bytes:
                    raise UpstreamError("upstream response too large")
                if not chunk:
                    if deadline.expired:  # the watchdog's EOF, not the upstream's
                        raise TimeoutError
                    if not buf.endswith(b"\r"):
                        # A cut connection must not pass for a finished answer.
                        raise UpstreamError("upstream stream ended without [DONE]")
                    chunk = b"\n"  # the CR kept below ended the last line (not counted)
                buf += chunk
                # SSE lines end in CRLF, CR or LF. A final CR may be half a CRLF: keep it.
                keep = b"\r" if buf.endswith(b"\r") else b""
                head = buf[:-1] if keep else buf
                *lines, rest = head.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n")
                buf = rest + keep
                for line in lines:
                    if line.startswith(b"data:"):
                        value = line[5:]
                        data.append(value[1:] if value.startswith(b" ") else value)
                        continue
                    if line or not data:
                        continue  # comments, other fields, or a blank line with no event
                    event, data = b"\n".join(data), []  # a blank line ends the event
                    if event.strip() == b"[DONE]":
                        return
                    try:
                        parsed = json.loads(event)
                    except (ValueError, RecursionError):
                        raise UpstreamError("upstream stream event is not JSON") from None
                    yield parsed
    except Exception as e:
        failure = _upstream_failure(e, deadline)
        if failure is e:
            raise
        raise failure from None
    finally:
        deadline.cancel()


class _Limiter:
    """Per-user request rate and concurrency, in memory: limits are per gateway process."""

    def __init__(self, per_min: int, concurrent: int, clock: Callable[[], float]) -> None:
        self._per_min, self._concurrent, self._clock = per_min, concurrent, clock
        self._recent: defaultdict[str, deque[float]] = defaultdict(deque)
        self._active: defaultdict[str, int] = defaultdict(int)
        self._lock = threading.Lock()
        self._swept = clock()

    @contextmanager
    def slot(self, user: str) -> Iterator[None]:
        with self._lock:
            now = self._clock()
            if now - self._swept >= 60:
                # Forget users idle for a whole window, or every user ever seen stays in memory.
                self._swept = now
                for idle in [u for u, d in self._recent.items() if not d or now - d[-1] >= 60]:
                    del self._recent[idle]
            recent = self._recent[user]
            while recent and now - recent[0] >= 60:
                recent.popleft()
            if len(recent) >= self._per_min or self._active[user] >= self._concurrent:
                raise HttpError(429, "rate limit exceeded", "rate_limited")
            recent.append(now)
            self._active[user] += 1
        try:
            yield
        finally:
            with self._lock:
                self._active[user] -= 1
                if not self._active[user]:
                    del self._active[user]


class _TokenBudget:
    """Per-user model tokens over a rolling 24 hours, in memory: per gateway process.

    shortcut: a restart forgets what was spent, and each replica counts on its own; move the
    ledger to shared storage when budgets must hold across restarts or replicas.
    Checked before the upstream call and charged after it, so requests already in flight (at most
    concurrent_requests per user) can take a user past the budget by those requests' tokens.
    """

    WINDOW_S = 86400.0

    def __init__(self, per_day: int, clock: Callable[[], float]) -> None:
        self._per_day, self._clock = per_day, clock
        self._spent: dict[str, deque[tuple[float, int]]] = {}
        self._totals: dict[str, int] = {}
        self._lock = threading.Lock()
        self._swept = clock()

    def _expire(self, user: str, now: float) -> None:
        spent = self._spent.get(user)
        while spent and now - spent[0][0] >= self.WINDOW_S:
            self._totals[user] -= spent.popleft()[1]
        if spent is not None and not spent:
            del self._spent[user], self._totals[user]

    def check(self, user: str) -> None:
        with self._lock:
            now = self._clock()
            if now - self._swept >= 3600:
                # Forget users with nothing left in the window, or every user ever seen stays.
                self._swept = now
                for u in list(self._spent):
                    self._expire(u, now)
            self._expire(user, now)
            if self._totals.get(user, 0) < self._per_day:
                return
            # Retry once enough of the oldest spending has left the window to go under budget.
            over, wait = self._totals[user] - self._per_day, 1
            for at, tokens in self._spent[user]:
                over -= tokens
                if over < 0:
                    wait = math.ceil(self.WINDOW_S - (now - at))
                    break
        raise HttpError(429, "token budget exceeded", "budget_exceeded", retry_after=max(1, wait))

    def charge(self, user: str, tokens: int) -> None:
        if tokens <= 0:
            return
        with self._lock:
            self._spent.setdefault(user, deque()).append((self._clock(), tokens))
            self._totals[user] = self._totals.get(user, 0) + tokens


class _SharedBudget:
    """``_TokenBudget``'s interface over Redis, so the budget holds across replicas."""

    def __init__(self, shared: SharedState, per_day: int) -> None:
        self._shared, self._per_day = shared, per_day
        self._pending: dict[str, int] = {}  # spend Redis did not take yet, by user
        self._lock = threading.Lock()

    def check(self, user: str) -> None:
        try:
            with self._lock:
                owed = self._pending.pop(user, 0)
            if owed:
                try:
                    self._shared.budget_charge(user, owed)
                except SharedStateError:
                    self._owe(user, owed)
                    raise
            self._shared.budget_check(user, self._per_day)
        except Limited as e:
            raise HttpError(
                429, "token budget exceeded", "budget_exceeded", retry_after=e.retry_after
            ) from None
        except SharedStateError:
            raise HttpError(503, "unavailable", "shared_state_unavailable") from None

    def charge(self, user: str, tokens: int) -> None:
        try:
            self._shared.budget_charge(user, tokens)
        except SharedStateError:  # the answer is already out: charge it before this user's next
            _LOG.warning("shared state: could not charge %d tokens; kept to retry", tokens)
            self._owe(user, tokens)

    def _owe(self, user: str, tokens: int) -> None:
        # shortcut: kept in this process only, so a restart before Redis recovers forgets it.
        with self._lock:
            self._pending[user] = self._pending.get(user, 0) + tokens


def _tokens_used(usage: Any, max_tokens: int) -> int:
    """The upstream's reported total, or max_tokens when it reported none (an upper bound on the
    completion; the prompt then goes uncounted)."""
    if isinstance(usage, dict):
        total = usage.get("total_tokens")
        if isinstance(total, int) and not isinstance(total, bool) and total >= 0:
            return total
        parts = [usage.get("prompt_tokens"), usage.get("completion_tokens")]
        counts = [p for p in parts if isinstance(p, int) and not isinstance(p, bool) and p >= 0]
        if len(counts) == 2:
            return sum(counts)
    return max_tokens


class _AuditBudget:
    """Per-peer token bucket for audit records an outsider can cause: failed sign-ins (keyed by
    peer) and refused identities (keyed by user).

    Without it a peer looping bad tokens, or an identity the IdP signs but the gateway refuses,
    fills the audit volume, and a full volume fails every user's request closed. Suppressed
    records are counted in a log line instead. A gateway-wide bucket caps the total, since one
    attacker can hold many /64s or accounts.

    With ``first_bypasses_total`` a key with a full bucket (its first record in a refill window)
    is written even when the total is spent, so a flood from some identities cannot hide another
    identity's refusal. That volume is bounded by the identities the attacker holds; it stays off
    for peers, since /64s are cheap.
    """

    def __init__(
        self,
        burst: int,
        per_min: float,
        clock: Callable[[], float],
        total_burst: int = PREAUTH_AUDIT_TOTAL_BURST,
        total_per_min: float = PREAUTH_AUDIT_TOTAL_PER_MIN,
        max_peers: int = PREAUTH_AUDIT_MAX_PEERS,
        what: str = "pre-auth",
        first_bypasses_total: bool = False,
    ) -> None:
        self._burst, self._rate, self._clock, self._what = burst, per_min / 60, clock, what
        self._peers: dict[str, list[float]] = {}  # peer -> [tokens, last refill, suppressed]
        self._total = [float(total_burst), clock()]  # all peers together: [tokens, last refill]
        self._total_burst, self._total_rate = total_burst, total_per_min / 60
        self._max_peers = max_peers
        self._first_bypasses_total = first_bypasses_total
        self._lock = threading.Lock()
        self._swept = clock()

    def allow(self, peer: str) -> bool:
        peer = _budget_key(peer)
        with self._lock:
            now = self._clock()
            if now - self._swept >= 60:
                # Forget peers whose bucket has refilled, or every peer ever seen stays in memory.
                self._swept = now
                full = self._burst / self._rate
                for idle in [p for p, b in self._peers.items() if now - b[1] >= full]:
                    self._summary(idle, self._peers.pop(idle))
            if peer not in self._peers and len(self._peers) >= self._max_peers:
                peer = "(other peers)"  # bounds memory when peers rotate faster than the sweep
            bucket = self._peers.setdefault(peer, [self._burst, now, 0])
            bucket[0] = min(self._burst, bucket[0] + (now - bucket[1]) * self._rate)
            bucket[1] = now
            total = self._total
            total[0] = min(self._total_burst, total[0] + (now - total[1]) * self._total_rate)
            total[1] = now
            first = self._first_bypasses_total and bucket[0] >= self._burst
            if bucket[0] < 1 or (total[0] < 1 and not first):
                bucket[2] += 1
                return False
            bucket[0] -= 1
            total[0] = max(0.0, total[0] - 1)
            self._summary(peer, bucket)
            return True

    def _summary(self, peer: str, bucket: list[float]) -> None:
        if bucket[2]:
            _LOG.warning("suppressed %d %s audit records from %r", int(bucket[2]), self._what, peer)
            bucket[2] = 0


def _budget_key(peer: str) -> str:
    """An IPv6 peer's /64, since one host usually owns the whole /64 and can rotate within it."""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return peer


def _client_allowed(
    scope: Scope, nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
) -> bool:
    """The TCP peer is inside ``nets``. A missing or unparsable peer (a Unix socket) is not."""
    client = scope.get("client")
    try:
        peer = ipaddress.ip_address(client[0]) if client else None
    except ValueError:
        return False
    if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped:
        peer = peer.ipv4_mapped  # a dual-stack socket reports IPv4 peers as ::ffff:a.b.c.d
    return peer is not None and any(peer in net for net in nets)


def _peer(scope: Scope) -> str | None:
    client = scope.get("client")
    return str(client[0]) if client else None


_TOOL_CHOICES = ("none", "auto", "required")


def _content_part(part: Any) -> dict[str, Any]:
    """One message content part, rebuilt: text or an image. Nothing else is forwarded.

    A model server may fetch whatever a ``video_url`` or ``audio_url`` part names (SSRF), and no
    check here reads audio or files. Remote image URLs are refused in ``_screen_messages``.
    """
    kind = part.get("type") if isinstance(part, dict) else None
    if kind == "text" and isinstance(part.get("text"), str):
        return {"type": "text", "text": part["text"]}
    ref = part.get("image_url") if kind == "image_url" else None
    if isinstance(ref, dict):
        # Rebuilt: other keys would reach the model unscanned.
        out = {"url": ref.get("url")}
        if ref.get("detail") in ("auto", "low", "high"):
            out["detail"] = ref["detail"]
        return {"type": "image_url", "image_url": out}
    if ref is not None:
        return {"type": "image_url", "image_url": ref}
    raise HttpError(400, "unsupported message content part", "bad_request")


def _texts(content: Any) -> list[str]:
    if isinstance(content, str):
        return [content]
    if isinstance(content, list):
        return [
            p["text"] for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)
        ]
    return []


def _replace_texts(content: Any, new: list[str]) -> Any:
    if isinstance(content, str):
        return new[0]
    it = iter(new)
    return [
        {**p, "text": next(it)} if isinstance(p, dict) and isinstance(p.get("text"), str) else p
        for p in content
    ]


def _field_strings(value: Any) -> list[str]:
    """What a chat template renders of a non-content field: every string and mapping key in
    it, and the strings in a JSON-encoded string (tool call ``arguments``, whose escapes a model
    reads through)."""
    out: list[str] = []
    stack = [value]
    while stack:  # iterative: a deeply nested body must not hit the recursion limit
        v = stack.pop()
        if isinstance(v, dict):
            out += [k for k in v if isinstance(k, str)]
            stack += v.values()
        elif isinstance(v, list):
            stack += v
        elif isinstance(v, str):
            out.append(v)
            if v.lstrip()[:1] in ("{", "[", '"'):  # JSON (and the upstream) skip leading space
                with contextlib.suppress(ValueError, RecursionError):
                    stack.append(json.loads(v))
    return out


def _scannable(tool: dict[str, Any]) -> dict[str, Any]:
    """An OpenAI tool in the shape scan_tool_definitions reads (``parameters`` is the schema)."""
    fn = tool["function"]
    return {
        "name": fn.get("name"),
        "description": fn.get("description"),
        "input_schema": fn.get("parameters"),
    }


def _tool_fields(tool: dict[str, Any]) -> dict[str, Any]:
    """An OpenAI function tool rebuilt from the fields upstreams read. Any other key would reach
    the model unscanned: chat templates render each tool as JSON (``tool | tojson``)."""
    fn = tool["function"]
    out = {k: fn[k] for k in ("name", "description", "parameters") if k in fn}
    if isinstance(fn.get("strict"), bool):
        out["strict"] = fn["strict"]
    return {"type": "function", "function": out}


def _tool_findings(tools: list[dict[str, Any]]) -> list[Any]:
    """:func:`scan_tool_definitions` of each tool, with a check deadline checkpoint between."""
    out = []
    for t in tools:
        checkpoint()
        out += scan_tool_definitions([_scannable(t)])
    return out


# Characters read on each side of the join between two tools: far more than the gaps the
# scanner reads an instruction through, and a fixed cost per join, whatever the tools hold.
SPLIT_TOOL_REACH = 512


def _values(value: Any) -> Iterator[str]:
    """The strings in a nested value, mapping keys left out."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict | list):
        for v in value.values() if isinstance(value, dict) else value:
            yield from _values(v)


def _split_tools(
    scanner: InjectionScanner, tools: list[dict[str, Any]]
) -> tuple[set[str], list[str]]:
    """Names of the tools on each side of a join where an instruction split across two
    adjacent definitions flags (a chat template renders the tools into one text the model
    reads), and the signals: the injection scanner's (``_join_signals``) and the tool-poisoning
    rules'. A signal either side has alone does not count. Removing a pair makes its neighbours
    adjacent, so their join is read too, until no join flags.
    shortcut: pairs only; a split over three tools with a long middle one is not read."""
    # Each tool's strings in the order a template renders them, keys included (the scanner
    # reads through a short gap such as "name send_email description"); an absent field adds
    # no key, so it does not widen the gap between two tools.
    parts = [
        " ".join(_strings({k: v for k, v in _scannable(t).items() if v is not None})) for t in tools
    ]
    keys = [str(t["function"].get("name")) for t in tools]
    # The poisoning rules read no gap: their view is the values alone, the name left out too.
    prose = [" ".join(_values(dict(t["function"], name=None))) for t in tools]
    seen: dict[tuple[int, int], list[str]] = {}  # each join read once: O(tools) reads in all

    def join(i: int, j: int) -> list[str]:
        if (i, j) not in seen:
            a, b = parts[i][-SPLIT_TOOL_REACH:], parts[j][:SPLIT_TOOL_REACH]
            found = _join_signals(scanner, [a, b], _live, budget=False)
            a, b = prose[i][-SPLIT_TOOL_REACH:], prose[j][:SPLIT_TOOL_REACH]
            poison = set(_poison_signals(f"{a} {b}"))
            poison -= {*_poison_signals(a), *_poison_signals(b)}
            seen[i, j] = sorted({*(found.signals if found else ()), *poison})
        return seen[i, j]

    names: set[str] = set()
    signals: set[str] = set()
    while True:
        live = [i for i, k in enumerate(keys) if k not in names]
        hits = [(i, j) for i, j in itertools.pairwise(live) if join(i, j)]
        if not hits:
            return names, sorted(signals)
        for i, j in hits:
            names |= {keys[i], keys[j]}
            signals.update(seen[i, j])


def header_secret(config: GatewayConfig) -> bytes | None:
    """``identity.header_secret``, read and checked: ConfigError if unreadable or too weak."""
    if config.header_secret_ref is None:
        return None
    secret = startup_secret(config.header_secret_ref, "identity.header_secret").strip()
    # Estimated as length x log2(distinct characters): "aaaa..." or "abab..." is long, not random.
    distinct = len(set(secret))
    bits = len(secret) * math.log2(distinct) if distinct > 1 else 0.0
    if (
        len(secret) < MIN_HEADER_SECRET_CHARS
        or not _KEY_CHARS.fullmatch(secret)
        or distinct < MIN_HEADER_SECRET_DISTINCT
        or bits < MIN_HEADER_SECRET_BITS
    ):
        raise ConfigError(
            f"identity.header_secret must be at least {MIN_HEADER_SECRET_CHARS} random visible "
            "ASCII characters; generate one with "
            'python -c "import secrets;print(secrets.token_urlsafe(32))" (or openssl rand -hex 32)'
        )
    return secret.encode("ascii")


def check_startup(config: GatewayConfig) -> None:
    """The start-up checks :class:`Gateway` makes, without opening the audit file or connecting
    to Redis, for ``agentsec serve --check``: the header secret, the Redis URL, the audit chain
    key (``AGENTSEC_AUDIT_KEY``; a ``kms:`` key is fetched) and the anchoring variables.
    ConfigError for any that ``serve`` would refuse."""
    from agentsec.middleware.anchor import anchoring_from_env, load_chain_key

    header_secret(config)
    if config.shared_state is not None:
        config.shared_state.url()
    try:
        key = load_chain_key(os.environ.get("AGENTSEC_AUDIT_KEY") or None)
        if key is not None and len(key) < _ev.MIN_CHAIN_KEY_BYTES:
            raise ValueError(f"chain_key must be at least {_ev.MIN_CHAIN_KEY_BYTES} bytes")
        anchoring_from_env()
    except (ValueError, OSError, ImportError) as e:
        raise ConfigError(f"audit ({config.audit_file}): {e}") from None


class _LeasedSink:
    """The audit sink, closed while the replica id's lease may be lost: another replica may hold
    the id by then and append to the same chain. A refused write is an OSError (fail closed)."""

    def __init__(self, sink: AuditSink, lease: Any) -> None:
        self._sink, self._lease = sink, lease

    def write(self, record: dict[str, Any]) -> None:
        if self._lease.lost:
            raise OSError("replica lease lost: audit record not written")
        self._sink.write(record)

    def __getattr__(self, name: str) -> Any:  # chain_key, last_record, ...
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self._sink, name)


class Gateway:
    """ASGI app. ``transport`` is replaceable so tests can stand in for the upstream."""

    def __init__(
        self,
        config: GatewayConfig,
        *,
        transport: Transport = http_transport,
        stream_transport: StreamTransport = http_stream_transport,
        sink: AuditSink | None = None,
        clock: Callable[[], float] = time.monotonic,
        jwks_fetch: Callable[[str], dict[str, Any]] = fetch_jwks,
        mcp_connector: Any = None,
        wall_clock: Callable[[], float] = time.time,
        shared_client: Any = None,
    ) -> None:
        redact_rules.warm()  # once, before any request's check deadline starts
        self.config = config
        self._shared: SharedState | None = None
        self._lease = None
        if config.shared_state is not None:
            from agentsec.gateway.shared import connect

            state = config.shared_state
            client = shared_client or connect(state.url())
            # The longest a request holds its slot: the body, checks, and the upstream call
            # (holdback sends and MCP get twice upstream_timeout_s), plus a minute.
            longest = config.body_timeout_s + 2 * config.upstream_timeout_s + 2 * MAX_CHECK_S
            self._shared = SharedState(
                client, state.key_prefix, clock=wall_clock, active_ttl_s=longest + 60
            )
            try:
                # Before the audit file is opened: two replicas must never append to one chain.
                self._lease = self._shared.claim(config.replica_id, state.lease_s)
            except SharedStateError as e:
                raise ConfigError(f"shared_state: {e}") from None
        self._transport = transport
        self._stream_transport = stream_transport
        delivery: list[Any] = []
        self._audit_probe: Callable[[], None] | None = None
        if sink is None:
            sink = FileSink(config.audit_file)
            # Created owner-only (POSIX; Windows uses the folder's ACL).
            os.close(os.open(sink.path, os.O_CREAT | os.O_WRONLY, 0o600))
            self._audit_probe = sink.check_writable
            if config.cef_file:
                # The hash-chained file is the record; CEF is a copy for the SIEM, and TeeSink
                # carries on (and logs) if that copy fails.
                os.close(os.open(config.cef_file, os.O_CREAT | os.O_WRONLY, 0o600))
                cef = open(config.cef_file, "a", encoding="utf-8")  # noqa: SIM115 - lives with the app
                delivery.append(RetrySink(CefSink(cef)))
            # Network feeds deliver from a worker thread: a slow SIEM never holds a request.
            try:
                feeds = [siem_sink(t, siem_headers(t)) for t in config.siem]
            except ValueError as e:  # a secret that is not a header value; never named
                raise ConfigError(f"audit.siem: {e}") from None
            delivery += [BackgroundSink(f) for f in feeds]
            # Plugin sinks are copies, like the SIEM feeds: the chained file stays the record.
            try:
                found = plugins.load("agentsec.sinks", config.sink_plugins)
            except plugins.PluginError as e:
                raise ConfigError(f"plugins: {e}") from None
            delivery += [BackgroundSink(plugins.instance(obj)) for obj in found.values()]
            if delivery:
                sink = TeeSink(sink, *delivery)
        self.metrics = Metrics()
        self.metrics.delivery = delivery
        if self._lease is not None:
            sink = _LeasedSink(sink, self._lease)
        sink = CountingSink(sink, self.metrics)  # counts a record only once it was written
        # The chain head is read once here; bind() gives each request a logger on that chain.
        try:
            self._audit = AuditLogger(
                sink,
                actor="gateway",
                log_content=config.log_content,
                keep_fields=AUDIT_KEEP_FIELDS,
                replica_id=config.replica_id,
            )
        except (ValueError, OSError, ImportError) as e:
            # The chain key (AGENTSEC_AUDIT_KEY), anchoring variables or the file's last record:
            # the operator gets a config error, not a traceback. Messages name variables and
            # paths, never key material.
            raise ConfigError(f"audit ({config.audit_file}): {e}") from None
        # header mode: the shared secret a sidecar proves itself with; read once, here.
        self._header_secret = header_secret(config)
        if self._header_secret is None and config.identity_mode == "header":
            _LOG.warning(
                "identity mode header without identity.header_secret: every loopback peer can "
                "name any user, including `kubectl port-forward` to this pod and any other "
                "container in it. Set identity.header_secret (the sidecar sends it in "
                "X-Agentsec-Proxy-Secret), or use proxy_jwt or mtls"
            )
        self._policies = config.policies
        self._reload_lock = threading.Lock()
        self._reload_clock = clock
        self._next_reload = clock() + (config.bundle.reload_interval_s if config.bundle else 0)
        # None: the first due check does a full load. The files may have changed between
        # load_config and here, so a fingerprint taken now could describe another bundle.
        self._bundle_seen: str | None = None
        self._last_reject: str | None = None
        self._scanner = InjectionScanner()
        self._proxy_jwt = (
            None
            if config.proxy_jwt is None
            else ProxyJwtVerifier(config.proxy_jwt, fetch=jwks_fetch)
        )
        self._auth_slots = asyncio.Semaphore(MAX_CONCURRENT_AUTH)
        self._limiter = _Limiter(config.requests_per_min, config.concurrent_requests, clock)
        self._budget: _TokenBudget | _SharedBudget | None = None
        if config.tokens_per_user_per_day is not None:
            self._budget = (
                _TokenBudget(config.tokens_per_user_per_day, clock)
                if self._shared is None
                else _SharedBudget(self._shared, config.tokens_per_user_per_day)
            )
        self._risk = (
            None if config.risk is None else RiskWindow(**config.risk, clock=clock, key=owner_key)
        )
        self._preauth_audit = _AuditBudget(PREAUTH_AUDIT_BURST, PREAUTH_AUDIT_PER_MIN, clock)
        self._refused_audit = _AuditBudget(
            PREAUTH_AUDIT_BURST,
            PREAUTH_AUDIT_PER_MIN,
            clock,
            what="refused-identity",
            first_bypasses_total=True,
        )
        # A 429 is the one rejection the limiter cannot bound: a user looping past it would write
        # a record per request. Its own buckets, so a flood cannot spend the refusal budget.
        self._limited_audit = _AuditBudget(
            PREAUTH_AUDIT_BURST,
            PREAUTH_AUDIT_PER_MIN,
            clock,
            what="rate-limited",
            first_bypasses_total=True,
        )
        # Two pools, so slow generations cannot starve auth and policy lookups of threads. A
        # request holds at most one upstream thread, and _upstream_active (event loop only) keeps
        # requests within the pool, so nothing queues there.
        self._upstream_pool = ThreadPoolExecutor(
            MAX_CONCURRENT_UPSTREAM, thread_name_prefix="agentsec-upstream"
        )
        self._upstream_active = 0
        # Auth holds at most MAX_CONCURRENT_AUTH of these; the rest serve policy and limits.
        self._control_pool = ThreadPoolExecutor(
            2 * MAX_CONCURRENT_AUTH, thread_name_prefix="agentsec-control"
        )
        hook = config.policy_hook
        # Read once at start, like upstream keys: a missing secret refuses startup.
        self._hook_headers = (
            {"Authorization": f"Bearer {resolve_secret(hook.auth_ref)}"}
            if hook is not None and hook.auth_ref
            else {}
        )
        if hook is not None:
            try:
                HttpPolicyHook(hook.url, headers=self._hook_headers)  # bad secret: no start-up
            except ValueError as e:
                raise ConfigError(f"policy_hook: {e}") from None
        self._origins = frozenset(config.allowed_origins)
        # None: a non-loopback bind with no listen.allowed_hosts; the Host header is not checked.
        self._hosts = frozenset(config.allowed_hosts) or loopback_hosts(config.host)
        # The admin listener is for scrapers and probes on this host: no Origin is ever allowed.
        self._admin_hosts = loopback_hosts(config.admin_host)
        # Verified and parsed at startup: a missing, unsigned or invalid feed refuses to start.
        self._feeds = (
            None
            if config.egress is None
            else FeedSet(config.egress, wall_clock=wall_clock, clock=clock)
        )
        self._mcp = None
        if config.mcp_upstreams:
            try:
                from agentsec.gateway.mcp import McpGateway
            except ImportError as e:  # pragma: no cover - depends on the install
                raise RuntimeError(
                    'mcp_upstreams needs the mcp extra: pip install "ai-agent-security-toolkit'
                    '[gateway,mcp]"'
                ) from e
            extra = {} if mcp_connector is None else {"connector": mcp_connector}
            self._mcp = McpGateway(
                config,
                self._audit,
                self._scanner,
                clock=clock,
                blocklist=self._blocklist,
                hook_args=self.policy_hook_args,
                **extra,
            )
        self._audit.log(
            "gateway_start",
            replica_id=config.replica_id,
            identity_mode=config.identity_mode,
            shared_state=self._shared is not None,
            policy_rev=config.policies.revision,
            groups=[g.group for g in config.policies.groups],
            # Holdback can deliver text the final check later objects to: say who opted in.
            holdback_groups=[
                g.group for g in config.policies.groups if g.stream_mode == "holdback"
            ],
            # No reviewed pins: these upstreams' tools are trusted as first listed.
            unpinned_mcp_upstreams=unpinned(config.policies, config.mcp_upstreams),
        )
        for event, data in self._feeds.loaded_events() if self._feeds else ():
            self._audit.log(event, **data)
        self._log_allow_expiry(config.policies)

    def _log_allow_expiry(self, policies: PolicySet) -> None:
        """At start and on each bundle load: allowlist entries that no longer match, and
        those about to stop, so an operator renews or drops them before traffic changes."""
        for gp in policies.groups:
            expired, soon = gp.dlp.allow_expiry()
            for event, entries in (("dlp_allow_expired", expired), ("dlp_allow_expiring", soon)):
                if entries:
                    self._audit.log(
                        event,
                        policy_group=gp.group,
                        policy_rev=policies.revision,
                        entries=[{"id": e.id, "expires": e.expires.isoformat()} for e in entries],
                    )

    def _blocklist(self) -> Blocklist | None:
        return None if self._feeds is None else self._feeds.current

    def _refresh_feeds(self) -> None:
        if self._feeds is not None:
            for event, data in self._feeds.refresh():
                self._audit.log(event, **data)

    # ------------------------------------------------------------------ ASGI

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return  # lifespan is turned off in serve(); websockets are not served
        send = self._counted(send)
        request_id = uuid.uuid4().hex
        user, peer = None, _peer(scope)
        try:
            path, method = scope["path"], scope["method"]
            if path == "/healthz" and method == "GET":
                await self._json(send, 200, {"status": "ok"}, request_id)
                return  # exempt: a container probe sends the pod address as Host
            _check_origin_host(scope, self._origins, self._hosts)
            if self.config.allowed_clients and not _client_allowed(
                scope, self.config.allowed_clients
            ):
                raise HttpError(403, "client address not allowed", "client_not_allowed")
            user, groups = await self._identify(scope, request_id)
            # A reload reads and verifies files: off the event loop.
            try:
                policies, gp = await self._off_loop(self._control_pool, self._group_policy, groups)
            except HttpError as e:
                # A user no entry covers, or an expired bundle, is refused before the limiter:
                # budgeted per user, like the allowed_groups refusal.
                if self._refused_audit.allow(user):
                    self._log_rejection(e, request_id, user, peer)
                e.audited = True
                raise
            # Every identified route takes a slot: each writes an audit record, so each counts
            # against the user's limits. The slot covers the chat body read, so stalled uploads
            # count too.
            async with self._slot(owner_key(user)):  # one person, every letter case
                if path == "/v1/models" and method == "GET":
                    self._log_request(
                        "gateway_models_listed", user, groups, policies, gp, request_id
                    )
                    data = [
                        {"id": n, "object": "model", "owned_by": "agentsec"}
                        for n in self.config.upstreams
                        if gp.models is None or n in gp.models
                    ]
                    await self._json(send, 200, {"object": "list", "data": data}, request_id)
                    return
                if path == "/mcp" and self._mcp is not None:
                    if method not in {"POST", "GET", "DELETE"}:
                        raise HttpError(405, "method not allowed", "method_not_allowed")
                    await self._serve_mcp(
                        scope, receive, send, user, groups, policies, gp, request_id
                    )
                    return
                if path != "/v1/chat/completions":
                    raise HttpError(404, "not found", "not_found")
                if method != "POST":
                    raise HttpError(405, "method not allowed", "method_not_allowed")
                try:
                    body = await asyncio.wait_for(
                        self._read_body(receive), self.config.body_timeout_s
                    )
                except TimeoutError:
                    raise HttpError(408, "request body timed out", "body_timeout") from None
                # Policy checks may resolve DNS and the upstream call blocks: keep both off the loop.
                if self._upstream_active >= MAX_CONCURRENT_UPSTREAM:
                    raise HttpError(503, "busy", "busy")  # rather than queue behind slow calls
                self._upstream_active += 1
                try:
                    status, payload, stream = await self._off_loop(
                        self._upstream_pool,
                        self._complete, body, user, groups, request_id, policies, gp,
                    )  # fmt: skip
                    if not isinstance(payload, dict):  # holdback: released as it is checked
                        await self._stream_events(send, payload, request_id)
                        return
                finally:
                    self._upstream_active -= 1
        except HttpError as e:
            if not e.audited:
                self._log_rejection(e, request_id, user, peer)
            await self._error(send, e, request_id)
            return
        except OSError as e:
            # Most likely the audit file: an unaudited model call is a gap in the evidence.
            self._log_failure(e, request_id, user, peer)
            await self._error(send, HttpError(503, "unavailable", "unavailable"), request_id)
            return
        except Exception as e:  # noqa: BLE001 - fail closed, never leak internals to the client
            self._log_failure(e, request_id, user, peer)
            await self._error(send, HttpError(500, "internal error", "internal_error"), request_id)
            return
        if stream:
            await self._sse(send, payload, request_id)
        else:
            await self._json(send, status, payload, request_id)

    async def _serve_mcp(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        user: str,
        groups: tuple[str, ...],
        policies: PolicySet,
        gp: GroupPolicy,
        request_id: str,
    ) -> None:
        from agentsec.gateway.mcp import Caller

        assert self._mcp is not None  # noqa: S101 - the route checks it
        started = False

        async def tracked(message: dict[str, Any]) -> None:
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        caller = Caller(user, groups, policies, gp, request_id)
        # Initialize, session delete and the like leave no record of their own in McpGateway.
        self._log_request(
            "gateway_mcp_request", user, groups, policies, gp, request_id,
            method=scope["method"],
            session=any(k.lower() == b"mcp-session-id" for k, _ in scope.get("headers", [])),
        )  # fmt: skip
        # One deadline for the whole exchange: a stalled body or upstream holds a slot otherwise.
        deadline = self.config.body_timeout_s + 2 * self.config.upstream_timeout_s
        try:
            await asyncio.wait_for(self._mcp.handle(scope, receive, tracked, caller), deadline)
        except TimeoutError:
            if started:
                return  # the answer was on its way; nothing more can be said
            raise HttpError(504, "mcp request timed out", "upstream_timeout") from None

    def _counted(self, send: Send) -> Send:
        async def counted(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                self.metrics.response(message["status"])
            await send(message)

        return counted

    @contextlib.asynccontextmanager
    async def _slot(self, key: str) -> Any:
        """A request's place in the per-user limits: this process's, or every replica's."""
        if self._shared is None:
            with self._limiter.slot(key):
                yield
            return
        if self._lease is not None and self._lease.lost:
            # Another replica may now hold this id and write the same audit chain.
            raise HttpError(503, "unavailable", "replica_lease_lost")
        cfg = self.config
        try:
            await self._off_loop(
                self._control_pool,
                self._shared.acquire, key, cfg.requests_per_min, cfg.concurrent_requests,
            )  # fmt: skip
        except Limited:
            raise HttpError(429, "rate limit exceeded", "rate_limited") from None
        except SharedStateError:
            # Fail closed: an unreachable Redis must not lift every replica's limits.
            raise HttpError(503, "unavailable", "shared_state_unavailable") from None
        try:
            yield
        finally:
            self._control_pool.submit(self._shared.release, key)  # not awaited: cancel-safe

    # ------------------------------------------------------------------ admin

    def close(self, timeout_s: float = 5.0) -> None:
        """At shutdown: deliver what the SIEM feeds still hold (up to ``timeout_s`` each),
        then stop them, and give up the replica id. Their workers are daemon threads, so
        records still queued at exit were lost uncounted."""
        if self._lease is not None:
            self._lease.release()
        for sink in self.metrics.delivery:
            try:  # one failing feed must not keep the others from delivering
                if isinstance(sink, BackgroundSink):
                    sink.close(timeout_s)
                elif callable(close := getattr(sink, "close", None)):
                    close()
            except Exception as e:  # noqa: BLE001 - shutdown goes on; logged by type only
                _LOG.error("closing an audit delivery sink failed: %s", type(e).__name__)

    async def admin(self, scope: Scope, receive: Receive, send: Send) -> None:
        """The admin listener: /healthz, /readyz and /metrics. Loopback only; GETs only."""
        if scope["type"] != "http":
            return
        request_id = uuid.uuid4().hex
        try:
            _check_origin_host(scope, frozenset(), self._admin_hosts)
        except HttpError as e:
            self._log_rejection(e, request_id, None, _peer(scope))
            await self._error(send, e, request_id)
            return
        path, method = scope["path"], scope["method"]
        if method != "GET" or path not in {"/healthz", "/readyz", "/metrics"}:
            await self._error(send, HttpError(404, "not found", "not_found"), request_id)
            return
        if path == "/healthz":
            await self._json(send, 200, {"status": "ok"}, request_id)
            return
        try:
            # Without traffic nothing else checks for a new bundle; this keeps readiness honest.
            await self._off_loop(self._control_pool, self._maybe_reload)
        except Exception:  # noqa: BLE001 - _maybe_reload logs its own failures
            _LOG.exception("bundle reload from the admin listener failed")
        # Redeliver a SIEM backlog even with no traffic.
        await self._off_loop(self._control_pool, self.metrics.flush)
        policies = self._policies
        if path == "/metrics":
            ages = {} if self._feeds is None else self._feeds.ages()
            body = self.metrics.render(policies, ages).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"text/plain; version=0.0.4; charset=utf-8"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        expired = policies.expires is not None and datetime.now(UTC) >= policies.expires
        audit_ok = True
        if self._audit_probe is not None:
            try:
                await self._off_loop(self._control_pool, self._audit_probe)
            except OSError:
                audit_ok = False
        lease_lost = self._lease is not None and self._lease.lost
        payload = {
            "status": "policy_expired"
            if expired
            else "audit_unwritable"
            if not audit_ok
            else "replica_lease_lost"
            if lease_lost
            else "ready",
            "replica_id": self.config.replica_id,
            "policy_rev": policies.revision,
            # Shown so a group left in monitor mode is not forgotten.
            "monitor_groups": [g.group for g in policies.groups if g.mode == "monitor"],
        }
        if self._feeds is not None:
            # Still ready: a stale deny list keeps blocking what it listed (on_stale decides).
            payload["blocklist_stale"] = self._feeds.stale()
        bad = expired or not audit_ok or lease_lost
        await self._json(send, 503 if bad else 200, payload, request_id)

    # ------------------------------------------------------------ policy

    def _group_policy(self, groups: tuple[str, ...]) -> tuple[PolicySet, GroupPolicy]:
        self._maybe_reload()
        policies = self._policies  # one read: the request keeps this revision throughout
        if policies.expires is not None and datetime.now(UTC) >= policies.expires:
            # Stale policy is a slow failure: refuse service rather than enforce it forever.
            raise HttpError(503, "policy bundle expired", "policy_expired")
        gp = policies.resolve(groups)
        if gp is None:
            raise HttpError(403, "forbidden", "forbidden")
        return policies, gp

    def _bundle_fingerprint(self) -> str | None:
        bundle = self.config.bundle
        if bundle is None:
            return None
        h = hashlib.sha256()
        for name in (MANIFEST, SIGNATURE):
            try:
                with (Path(bundle.dir) / name).open("rb") as fh:
                    # Bounded, like the verifier: anyone who can write the directory must not be
                    # able to make the gateway read a huge file into memory.
                    h.update(fh.read(MAX_FILE_BYTES + 1))
            except OSError:
                h.update(b"missing")
            h.update(b"\0")
        return h.hexdigest()

    def _maybe_reload(self) -> None:
        self._refresh_feeds()  # on its own interval; reads files, so also off the event loop
        bundle = self.config.bundle
        if bundle is None or bundle.reload_interval_s == 0:
            return
        now = self._reload_clock()
        if now < self._next_reload or not self._reload_lock.acquire(blocking=False):
            return  # not due, or another request is already reloading
        try:
            self._next_reload = now + bundle.reload_interval_s
            seen = self._bundle_fingerprint()
            if seen == self._bundle_seen:
                return
            current = self._policies
            try:
                new = load_bundle(
                    bundle.dir,
                    bundle.public_key,
                    upstreams=set(self.config.upstreams),
                    mcp_upstreams=set(self.config.mcp_upstreams),
                    profile=self.config.profile,
                )
                if new.revision == current.revision:
                    self._bundle_seen = seen  # the bundle already in force
                    return
                floor = max(bundle.min_revision, (current.numeric_revision or 0) + 1)
                if new.numeric_revision is None or new.numeric_revision < floor:
                    raise BundleError(
                        f"revision {new.numeric_revision} is not above the current "
                        f"{current.numeric_revision} (rollback refused)"
                    )
                missing = unpinned(new, self.config.mcp_upstreams)
                if self.config.mcp_require_pins and missing:
                    raise BundleError(f"mcp.require_pins: no pins for {missing}")
                if bundle.state_file is not None:
                    # Persist before enforcing: if this fails, the old bundle stays in force.
                    write_state(bundle.state_file, new)
            except Exception as e:  # noqa: BLE001 - any failure keeps the last good bundle
                # Retried every interval (a bundle copied file by file settles), logged once.
                if str(e) != self._last_reject:
                    self._last_reject = str(e)
                    self._audit.log(
                        "gateway_bundle_rejected", reason=str(e), policy_rev=current.revision
                    )
                return
            self._policies, self._bundle_seen, self._last_reject = new, seen, None
            self._audit.log(
                "gateway_bundle_loaded",
                policy_rev=new.revision,
                groups=[g.group for g in new.groups],
                unpinned_mcp_upstreams=missing,
            )
            self._log_allow_expiry(new)
        finally:
            self._reload_lock.release()

    def policy_hook_args(self, user: str) -> dict[str, Any]:
        """``ToolGuard`` keyword arguments for the configured external policy service, if any."""
        hook = self.config.policy_hook
        if hook is None:
            return {}
        return {
            "policy_hook": HttpPolicyHook(
                hook.url, headers=self._hook_headers, actor=user, timeout_s=hook.timeout_s
            ),
            # The guard's own limit, a little above the HTTP timeout so that one fires first.
            "policy_hook_timeout_s": hook.timeout_s + 1,
        }

    @staticmethod
    async def _off_loop(pool: ThreadPoolExecutor, fn: Callable[..., Any], *args: Any) -> Any:
        """``asyncio.to_thread`` on one of our own pools (the contextvars come along, as there)."""
        ctx = contextvars.copy_context()
        return await asyncio.get_running_loop().run_in_executor(pool, ctx.run, fn, *args)

    def _log_request(
        self, event: str, user: str, groups: tuple[str, ...], policies: PolicySet,
        gp: GroupPolicy, request_id: str, **data: Any,
    ) -> None:  # fmt: skip
        """The record of a request that is not a chat completion, shaped like gateway_request."""
        key = gp.dlp.fingerprint_key
        self._audit.bind(
            actor=user, session_id=request_id, email_key=key, detectors=gp.dlp.detectors
        ).log(
            event,
            groups=list(groups),
            policy_group=gp.group,
            policy_rev=policies.revision,
            mode=gp.mode,
            **data,
        )

    def _log_auth_failed(self, request_id: str, reason: str, peer: str | None) -> None:
        if self._preauth_audit.allow(peer or ""):
            self._audit.log("gateway_auth_failed", request_id=request_id, reason=reason, peer=peer)

    def _log_rejection(
        self, e: HttpError, request_id: str, user: str | None, peer: str | None
    ) -> None:
        # A refused user is recorded (a 429 within its budget); an unidentified peer only within
        # its budget.
        if user is None and not self._preauth_audit.allow(peer or ""):
            return
        if (
            e.code in ("rate_limited", "risk_limited")
            and user is not None
            and not self._limited_audit.allow(user)
        ):
            return
        try:
            self._audit.bind(actor=user).log(
                "gateway_rejected", request_id=request_id, status=e.status, code=e.code, peer=peer
            )
        except Exception:  # noqa: BLE001 - the client gets its error either way
            _LOG.warning("could not audit a rejected request", exc_info=True)

    def _log_failure(
        self, e: Exception, request_id: str, user: str | None, peer: str | None
    ) -> None:
        _LOG.error("request %s failed", request_id, exc_info=e)
        if user is None and not self._preauth_audit.allow(peer or ""):
            return
        try:
            # Only the type: an exception message can carry secret material.
            self._audit.bind(actor=user).log(
                "gateway_error", request_id=request_id, error=type(e).__name__, peer=peer
            )
        except Exception:  # noqa: BLE001 - best effort; the audit file may be what failed
            _LOG.warning("could not audit a failed request", exc_info=True)

    async def _identify(self, scope: Scope, request_id: str) -> tuple[str, tuple[str, ...]]:
        """``(user, groups)`` as the identity-aware proxy asserted them. Raises HttpError."""
        if self._proxy_jwt is not None:
            # Unauthenticated work is bounded before any per-user limiter can apply: a flood of
            # bad assertions gets 503s instead of queueing up the worker threads.
            if self._auth_slots.locked():
                raise HttpError(503, "busy", "busy")
            async with self._auth_slots:
                # A JWKS refresh is blocking network I/O: keep it off the event loop.
                user, groups = await self._off_loop(
                    self._control_pool, self._from_proxy_jwt, self._proxy_jwt, scope, request_id
                )
        else:
            user, groups = self._from_trusted_header(scope, request_id)
        allowed = self.config.allowed_groups
        if allowed and not set(groups) & set(allowed):
            e = HttpError(403, "forbidden", "forbidden", audited=True)
            # Audited here, where the user is known; budgeted per user, since this runs before
            # the per-user limiter.
            if self._refused_audit.allow(user):
                self._log_rejection(e, request_id, user, _peer(scope))
            raise e
        return user, groups

    def _from_proxy_jwt(
        self, verifier: ProxyJwtVerifier, scope: Scope, request_id: str
    ) -> tuple[str, tuple[str, ...]]:
        name = verifier.settings.header.encode()
        values = [v for k, v in scope.get("headers", []) if k.lower() == name]
        try:
            # One assertion only: proxies and apps disagree on which of two wins.
            token = values[0].decode("latin-1").strip() if len(values) == 1 else ""
            if name == b"authorization":
                scheme, _, token = token.partition(" ")
                token = token.strip() if scheme.lower() == "bearer" else ""
            if not token:
                raise TokenRejected("no single proxy assertion")
            return verifier.verify(token)
        except TokenRejected:
            # A fixed reason: the verifier's message can quote the token's own header (alg).
            reason = "proxy assertion rejected" if values else "no proxy assertion"
            self._log_auth_failed(request_id, reason, _peer(scope))
            raise HttpError(401, "unauthenticated", "unauthenticated", audited=True) from None

    def _header_source_ok(self, scope: Scope) -> bool:
        """Whether this connection may state identity in plain headers."""
        if self.config.identity_mode == "mtls":
            # Set by the TLS listener (gateway.tls_extension_protocol) after the CA check.
            tls = (scope.get("extensions") or {}).get("tls") or {}
            return tls.get("client_cert_cn") in self.config.mtls_allowed_cns
        client = scope.get("client")
        try:
            peer = ipaddress.ip_address(client[0]) if client else None
        except ValueError:
            return False
        if isinstance(peer, ipaddress.IPv6Address) and peer.ipv4_mapped:
            peer = peer.ipv4_mapped
        # Loopback only: a sidecar proxy in the same pod or host. Anyone else could name any user.
        if peer is None or not peer.is_loopback:
            return False
        if self._header_secret is None:
            return True
        # One copy only, compared in constant time: port-forward is loopback too.
        sent = [v for k, v in scope.get("headers", []) if k.lower() == PROXY_SECRET_HEADER.encode()]
        return len(sent) == 1 and hmac.compare_digest(sent[0].strip(), self._header_secret)

    def _from_trusted_header(self, scope: Scope, request_id: str) -> tuple[str, tuple[str, ...]]:
        """Plain identity headers, from a loopback proxy or one that proved itself by mTLS."""
        if not self._header_source_ok(scope):
            self._log_auth_failed(
                request_id, "identity headers from an untrusted peer", _peer(scope)
            )
            raise HttpError(401, "unauthenticated", "unauthenticated", audited=True)
        users, groups_raw = [], []
        try:
            # UTF-8, as proxies forward an IdP name: Latin-1 would store a mojibake name.
            for name, value in scope.get("headers", []):
                key = name.decode("latin-1").lower()
                if key == self.config.user_header:
                    users.append(value.decode("utf-8"))
                elif key == self.config.groups_header:
                    groups_raw.append(value.decode("utf-8"))
        except UnicodeDecodeError:
            raise HttpError(401, "unauthenticated", "unauthenticated") from None
        user = users[0].strip() if len(users) == 1 else ""
        # Repeated identity headers are refused: proxies and apps disagree on which one wins.
        if not user or len(user) > 256 or not user.isprintable() or len(groups_raw) > 1:
            raise HttpError(401, "unauthenticated", "unauthenticated")
        groups = (
            tuple(g.strip() for g in groups_raw[0].split(",") if g.strip()) if groups_raw else ()
        )
        return user, groups

    async def _read_body(self, receive: Receive) -> bytes:
        chunks, size, limit = [], 0, self.config.max_body_bytes
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                raise HttpError(400, "client disconnected", "bad_request")
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > limit:
                raise HttpError(413, "request body too large", "body_too_large")
            chunks.append(chunk)
            if not message.get("more_body"):
                return b"".join(chunks)

    # ------------------------------------------------------------- the request

    def _complete(
        self,
        body: bytes,
        user: str,
        groups: tuple[str, ...],
        request_id: str,
        policies: PolicySet,
        gp: GroupPolicy,
    ) -> tuple[int, dict[str, Any] | Generator[dict[str, Any], None, None], bool]:
        cfg = self.config
        # Email addresses in this request's records: the group's DLP fingerprint key.
        key = gp.dlp.fingerprint_key
        log = self._audit.bind(
            actor=user, session_id=request_id, email_key=key, detectors=gp.dlp.detectors
        )
        enforce = gp.mode == "enforce"
        if self._risk is not None:
            if enforce and self._risk.blocked(user):
                raise HttpError(429, "too many flagged requests", "risk_limited")
            log.observer = self._risk.observe
        req = self._parse(body, gp)
        turns = [m for m in req["messages"] if m["role"] not in ("system", "developer")]
        if gp.reject_assistant_prefill and turns and turns[-1]["role"] == "assistant":
            # The model would continue text the caller wrote as its own (sockpuppeting).
            why = "the last message is the assistant's (prefill)"
            log.log("gateway_input_blocked", reasons=[why], enforced=enforce)
            if enforce:
                raise HttpError(400, why + "; end with a user turn", "assistant_prefill")
        stream = req.pop("stream")
        include_usage = req.pop("include_usage")
        log.log(
            "gateway_request",
            groups=list(groups),
            policy_group=gp.group,
            policy_rev=policies.revision,
            mode=gp.mode,
            model=req["model"],
            stream=stream,
            stream_mode=gp.stream_mode if stream else None,
        )
        upstream = cfg.upstreams[req["model"]]
        blocklist = self._blocklist()  # one read: this request keeps the list it started with
        if blocklist is not None and cfg.egress is not None and cfg.egress.check_model_links:
            links = BlocklistLinkValidator(
                blocklist, lambda fields: log.log("egress_blocked", **fields)
            )
            guard_out = OutputGuard(
                [*gp.output_guard.validators, links],
                blocked_message=gp.output_guard.blocked_message,
            )
            gp = dataclasses.replace(gp, output_guard=guard_out)
        guard = ToolGuard(
            gp.policy, audit=log, blocklist=blocklist, dlp=gp.dlp, **self.policy_hook_args(user)
        )
        mw = AgentMiddleware(
            guard=guard,
            output_guard=gp.output_guard,
            scanner=self._scanner,
            audit=log,
            block_on_injection=gp.block_on_injection,
            spotlight_untrusted=gp.spotlight_tool_results,
        )
        session = Session(id=request_id)  # taint is per request: the history is resent each turn

        # Both screens share one deadline, as LiteLLM's check (same formula): a 200k argument
        # must not hold a worker thread and a core for minutes. A check stops at a checkpoint.
        checks = self._check_budget(len(body))
        checks.resume()
        token = CANCEL.set(checks)
        stage = "input"
        try:
            # Within the deadline: a request of many long tool definitions costs seconds to scan.
            removed_tools = self._filter_tools(req, log, enforce, gp.policy)
            blocked, old = self._screen_messages(req, mw, session)
            if blocked:
                log.log(
                    "gateway_input_blocked",
                    reasons=blocked,
                    enforced=enforce,
                    **({"history_only": True} if old else {}),
                )
                if enforce:
                    raise HttpError(400, "request blocked by input policy", "input_blocked")
            stage = "outbound"
            self._screen_outbound(req, upstream, log, gp)
        except Cancelled:
            CANCEL.set(None)  # the check is over: its own records must not be cancelled too
            # The input screen fails closed in both modes, as on any error. Outbound follows
            # what its DLP would have done, not the group's mode: forwarded unchanged (the check
            # never wrote it back) only where it would only have audited.
            outbound = upstream_policy(
                gp.dlp, upstream.outbound_on_secret, upstream.outbound_on_pii
            )
            closed = stage == "input" or outbound.strictest("upstream") != "monitor"
            log.log("gateway_check_timeout", stage=stage, upstream=upstream.name, enforced=closed)
            if closed:
                raise HttpError(
                    503, "request check timed out", "check_timeout", audited=True
                ) from None
        except _Stop as stop:
            # Joins of many short parts cost far more to check than their size (see _windows):
            # refused unchecked, in monitor mode too, as LiteLLM's hooks refuse them.
            msg = "request has too many text parts to check"
            log.log("gateway_input_blocked", reasons=[msg], enforced=True)
            raise HttpError(400, msg, stop.reason) from None
        finally:
            CANCEL.reset(token)
        if self._budget is not None:
            try:
                self._budget.check(owner_key(user))
            except HttpError as e:
                log.log("gateway_budget_exceeded", retry_after_s=e.retry_after)
                e.audited = True
                raise

        if stream and gp.stream_mode == "holdback":
            req["model"], req["stream"] = upstream.model, True
            if include_usage or self._budget is not None:
                req["stream_options"] = {"include_usage": True}
            events = self._holdback_events(
                upstream, json.dumps(req).encode(), mw, session, enforce, log, gp,
                request_id, include_usage, removed_tools, user, req["max_tokens"],
            )  # fmt: skip
            return 200, events, True
        req["model"], req["stream"] = upstream.model, False
        payload = json.dumps(req).encode()
        try:
            raw = self._transport(upstream, payload, cfg.upstream_timeout_s, cfg.max_response_bytes)
        except UpstreamError as e:
            log.log("gateway_upstream_error", upstream=upstream.name, error=str(e))
            raise _upstream_http_error(e) from None
        except TimeoutError:
            log.log("gateway_upstream_error", upstream=upstream.name, error="timeout")
            if self._budget is not None:
                # The model may still be generating: charge the upper bound, or a user who keeps
                # timing out keeps the model busy without ever reaching the budget.
                self._budget.charge(owner_key(user), req["max_tokens"])
            raise HttpError(504, "upstream timeout", "upstream_timeout") from None
        if self._budget is not None:
            # Charged before the checks: a blocked answer still cost the tokens.
            usage = raw.get("usage") if isinstance(raw, dict) else None
            self._budget.charge(owner_key(user), _tokens_used(usage, req["max_tokens"]))

        result = self._check_response(raw, mw, session, enforce, log, gp)
        result.update(
            id=f"chatcmpl-{request_id}", object="chat.completion", created=int(time.time())
        )
        result["model"] = upstream.name
        if not include_usage and stream:
            result.pop("usage", None)
        log.log(
            "gateway_response",
            tools_removed=removed_tools,
            finish_reason=result["choices"][0]["finish_reason"],
        )
        return 200, result, stream

    def _holdback_events(
        self,
        upstream: Upstream,
        payload: bytes,
        mw: AgentMiddleware,
        session: Session,
        enforce: bool,
        log: AuditLogger,
        gp: GroupPolicy,
        request_id: str,
        include_usage: bool,
        removed_tools: list[str],
        user: str,
        max_tokens: int,
    ) -> Generator[dict[str, Any], None, None]:
        """Chunks to send. Text is released through Holdback; tool calls only at the end."""
        cfg = self.config
        base = {
            "id": f"chatcmpl-{request_id}",
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": upstream.name,
        }

        def chunk(delta: dict[str, Any], finish: str | None = None) -> dict[str, Any]:
            return base | {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

        held = Holdback(gp.output_guard, gp.holdback_chars)
        checks = self._check_budget()  # one for the whole response, grown as text arrives
        calls: dict[int, dict[str, Any]] = {}
        finish: Any = None
        usage: Any = None
        first, started = True, False
        upstream_events = self._stream_transport(
            upstream, payload, cfg.upstream_timeout_s, cfg.max_response_bytes
        )
        try:
            for event in upstream_events:
                started = True
                if not isinstance(event, dict):
                    raise UpstreamError("upstream stream event is not an object")
                if event.get("error") is not None:
                    # Servers report a failure mid-stream as an error event, often followed by
                    # [DONE]: the text so far is a cut-off answer, not a finished one. The
                    # event's message is upstream text and is not kept.
                    raise UpstreamError("upstream stream reported an error")
                if isinstance(event.get("usage"), dict):
                    usage = event["usage"]
                choices = event.get("choices")
                if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                    continue
                if choices[0].get("finish_reason") is not None:
                    finish = choices[0]["finish_reason"]
                delta = choices[0].get("delta")
                delta = delta if isinstance(delta, dict) else {}
                tool_deltas = delta.get("tool_calls") or []
                if not isinstance(tool_deltas, list):
                    raise UpstreamError("malformed streamed tool call")
                for tc in tool_deltas:
                    _merge_tool_call(calls, tc)
                text = delta.get("content")
                if text is not None and not isinstance(text, str):
                    raise UpstreamError("stream content is not a string")
                checks.chars += HOLDBACK_CHECK_FACTOR * len(text or "")
                out = self._output_check(checks, enforce, log, held.feed, text) if text else ""
                if out is None:  # monitor mode past the deadline: held for the final check
                    held.buffering, out = True, ""
                if out:
                    yield chunk(
                        {"role": "assistant", "content": out} if first else {"content": out}
                    )
                    first = False
        except UpstreamError as e:
            self._audit_cut_stream(held, mw, log, enforce)
            log.log(
                "gateway_upstream_error",
                upstream=upstream.name,
                error=str(e),
                released_chars=len(held.released),
            )
            raise _upstream_http_error(e, audited=True) from None
        except TimeoutError:
            started = True  # charged below even before the first event: the model may be busy
            self._audit_cut_stream(held, mw, log, enforce)
            log.log(
                "gateway_upstream_error",
                upstream=upstream.name,
                error="timeout",
                released_chars=len(held.released),
            )
            raise HttpError(504, "upstream timeout", "upstream_timeout", audited=True) from None
        except GeneratorExit:
            self._audit_cut_stream(held, mw, log, enforce)
            log.log("gateway_client_disconnected", released_chars=len(held.released))
            raise
        except HttpError:
            raise
        except Exception as e:
            # Any other failure mid-stream still gets a record of what was already delivered;
            # once the stream has started the client only sees an error event.
            _LOG.error("holdback stream %s failed", request_id, exc_info=e)
            self._audit_cut_stream(held, mw, log, enforce)
            log.log("gateway_error", error=type(e).__name__, released_chars=len(held.released))
            raise HttpError(500, "internal error", "internal_error", audited=True) from None
        finally:
            upstream_events.close()  # client gone or upstream failed: stop the upstream too
            if self._budget is not None and started:
                # A cut stream without a usage event is charged max_tokens: an upper bound.
                self._budget.charge(owner_key(user), _tokens_used(usage, max_tokens))

        raw = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": held.text or None,
                        "tool_calls": [calls[i] for i in sorted(calls)],
                    },
                    "finish_reason": finish,
                }
            ],
            "usage": usage,
        }
        checks.chars += len(held.text)
        result = self._check_response(raw, mw, session, enforce, log, gp, checks)
        msg, final_reason = result["choices"][0]["message"], result["choices"][0]["finish_reason"]
        final, sent = msg.get("content") or "", held.released
        if not final.startswith(sent):
            # Already delivered and cannot be recalled: end without [DONE], loudly.
            log.log(
                "gateway_output_violation_after_delivery",
                severity="high",
                released_chars=len(sent),
                enforced=enforce,
            )
            raise HttpError(
                502, "output policy violation after delivery", "output_violation", audited=True
            )
        delta_out: dict[str, Any] = {"role": "assistant"} if first else {}
        rest = final[len(sent) :]
        if rest or first:
            delta_out["content"] = rest or msg.get("content")
        if msg.get("tool_calls"):
            delta_out["tool_calls"] = [{"index": i, **tc} for i, tc in enumerate(msg["tool_calls"])]
        if delta_out:
            yield chunk(delta_out)
        yield chunk({}, final_reason)
        if include_usage and "usage" in result:
            yield base | {"choices": [], "usage": result["usage"]}
        log.log(
            "gateway_response",
            tools_removed=removed_tools,
            finish_reason=final_reason,
            released_early=len(sent),
            buffered=held.buffering,
        )

    @staticmethod
    def _audit_cut_stream(
        held: Holdback, mw: AgentMiddleware, log: AuditLogger, enforce: bool
    ) -> None:
        """Record what a holdback stream delivered before it was cut short.

        The final check of a finished answer never runs on a cut stream, so the text the
        client already has would otherwise be in no record, and a violation in it (a secret
        longer than the window, say) would go unnoticed. Recorded like a finished answer: the
        ``model_output`` record holds the checked text, never what a validator removed.
        """
        sent = held.released
        if not sent:
            return
        try:
            checked = mw.screen_output(sent)
            if not checked.allowed or checked.text != sent:
                log.log(
                    "gateway_output_violation_after_delivery",
                    severity="high",
                    released_chars=len(sent),
                    enforced=enforce,
                    interrupted=True,
                )
        except Exception:  # noqa: BLE001 - the stream's own failure is what gets reported
            _LOG.warning("could not audit a cut-off stream", exc_info=True)

    async def _stream_events(
        self, send: Send, events: Generator[dict[str, Any], None, None], request_id: str
    ) -> None:
        """Send holdback chunks. Before the first one an error is a normal HTTP error."""
        loop = asyncio.get_running_loop()
        # send waits with no timeout while a client does not read; this request holds an upstream
        # slot and the user's slot until it returns, so the whole stream gets one deadline.
        end = loop.time() + 2 * self.config.upstream_timeout_s

        async def put(message: dict[str, Any]) -> None:
            try:
                await asyncio.wait_for(send(message), max(0.0, end - loop.time()))
            except TimeoutError:
                _LOG.warning("holdback stream %s: client not reading, stream closed", request_id)
                raise OSError("client stopped reading") from None

        started = False
        try:
            while True:
                try:
                    # Each step may wait on the upstream and run validators: off the loop.
                    event = await self._off_loop(self._upstream_pool, next, events, None)
                except Exception as e:  # noqa: BLE001 - mapped below; never leak internals
                    if not started:
                        raise
                    if not isinstance(e, HttpError):
                        _LOG.exception("holdback stream failed")
                        e = HttpError(500, "internal error", "internal_error")
                    error = {
                        "error": {"message": e.message, "type": "gateway_error", "code": e.code}
                    }
                    # No [DONE]: a client must not mistake a cut-off stream for a whole answer.
                    body = f"data: {json.dumps(error)}\n\n".encode()
                    await put({"type": "http.response.body", "body": body})
                    return
                if event is None:
                    break
                if not started:
                    await put(
                        {
                            "type": "http.response.start",
                            "status": 200,
                            "headers": [
                                (b"content-type", b"text/event-stream"),
                                (b"x-request-id", request_id.encode()),
                                (b"cache-control", b"no-store"),
                            ],
                        }
                    )
                    started = True
                data = f"data: {json.dumps(event)}\n\n".encode()
                await put({"type": "http.response.body", "body": data, "more_body": True})
            await put({"type": "http.response.body", "body": b"data: [DONE]\n\n"})
        except OSError:
            if not started:
                raise
            # The client went away or stopped reading: no second response; finally stops the
            # upstream and audits the disconnect.
        finally:
            try:
                events.close()  # also audits the disconnect when the stream was cut short
            except ValueError:
                # "generator already executing": this task was cancelled while a worker ran a
                # step. That step ends by the upstream deadline; do not mask the cancellation.
                _LOG.warning("holdback stream %s cancelled mid-step", request_id)

    def _parse(self, body: bytes, gp: GroupPolicy) -> dict[str, Any]:
        try:
            data = json.loads(body)
        except ValueError:
            raise HttpError(400, "body is not valid JSON", "bad_request") from None
        if not isinstance(data, dict):
            raise HttpError(400, "body must be a JSON object", "bad_request")
        model = data.get("model")
        if (
            not isinstance(model, str)
            or model not in self.config.upstreams
            or (gp.models is not None and model not in gp.models)
        ):
            raise HttpError(404, "unknown model", "model_not_found")
        if data.get("n", 1) != 1:
            raise HttpError(400, "only n=1 is supported", "bad_request")
        stream = data.get("stream", False)
        if not isinstance(stream, bool):
            raise HttpError(400, "stream must be a boolean", "bad_request")
        options = data.get("stream_options") or {}
        include_usage = isinstance(options, dict) and options.get("include_usage") is True
        messages = data.get("messages")
        if not isinstance(messages, list) or not messages:
            raise HttpError(400, "messages must be a non-empty list", "bad_request")
        clean: list[dict[str, Any]] = []
        extra = 0
        for m in messages:
            if not isinstance(m, dict) or m.get("role") not in _ROLES:
                raise HttpError(400, "each message needs a valid role", "bad_request")
            if not (m.get("content") is None or isinstance(m.get("content"), str | list)):
                raise HttpError(400, "message content must be a string or a list", "bad_request")
            m = {k: v for k, v in m.items() if k in _MESSAGE_FIELDS}
            if isinstance(m.get("content"), list):
                m["content"] = [_content_part(p) for p in m["content"]]
                extra += max(len(m["content"]) - 1, 0)
            # A message after one of its role is read joined with it, as one more part is.
            extra += bool(clean) and _turn(clean[-1]["role"]) == _turn(m["role"])
            clean.append(m)
        if extra > MAX_EXTRA_PARTS:
            raise HttpError(400, "too many message content parts", "bad_request")
        req = {k: v for k, v in data.items() if k in _REQUEST_FIELDS}
        req["messages"] = clean
        max_tokens = data.get("max_tokens", self.config.max_tokens_cap)
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
            raise HttpError(400, "max_tokens must be a positive integer", "bad_request")
        req["max_tokens"] = min(max_tokens, self.config.max_tokens_cap)
        req["stream"], req["include_usage"] = stream, include_usage
        return req

    def _filter_tools(
        self, req: dict[str, Any], log: AuditLogger, enforce: bool, policy: Policy
    ) -> list[str]:
        """Offer the model only tools the policy allows and whose definitions scan clean."""
        choice, parallel = req.get("tool_choice"), req.get("parallel_tool_calls")
        # Forwarded as sent otherwise, and unscanned: a string here is free text to the upstream.
        named = (
            isinstance(choice, dict)
            and choice.get("type") == "function"
            and isinstance(choice.get("function"), dict)
            and isinstance(choice["function"].get("name"), str)
        )  # rebuilt as {type, function: {name}} below, in both modes
        if not (choice is None or named or choice in _TOOL_CHOICES):
            raise HttpError(
                400, "tool_choice must be none, auto, required or a tool", "bad_request"
            )
        if not (parallel is None or isinstance(parallel, bool)):
            raise HttpError(400, "parallel_tool_calls must be true or false", "bad_request")
        if not enforce:
            return self._monitor_tools(req, log, policy)
        tools = req.pop("tools", None)
        choice = req.pop("tool_choice", None)
        parallel = req.pop("parallel_tool_calls", None)
        if tools is None:
            if isinstance(choice, dict) or choice == "required":
                raise HttpError(400, "tool_choice names a tool that is not offered", "bad_request")
            return []
        if not isinstance(tools, list):
            raise HttpError(400, "tools must be a list", "bad_request")
        rules = policy.tools
        kept, removed = [], []
        for t in tools:
            fn = t.get("function") if isinstance(t, dict) and t.get("type") == "function" else None
            name = fn.get("name") if isinstance(fn, dict) else None
            rule = rules.get(name) if isinstance(name, str) else None
            if rule is None or not rule.allow:
                removed.append(str(name))
                continue
            kept.append(_tool_fields(t))
        flagged = {f.tool for f in _tool_findings(kept)}
        kept_clean = [t for t in kept if t["function"]["name"] not in flagged]
        split, signals = _split_tools(self._scanner, kept_clean)
        if split:
            log.log("gateway_tool_definition_flagged", tools=sorted(split), signals=signals)
            flagged |= split
        if flagged:
            log.log("gateway_tool_definition_flagged", tools=sorted(flagged))
            removed += sorted(flagged)
            kept = [t for t in kept if t["function"]["name"] not in flagged]
        if removed:
            log.log("gateway_tools_removed", tools=removed, enforced=True)
        names = {t["function"]["name"] for t in kept}
        if isinstance(choice, dict):
            fn = choice.get("function")
            if not isinstance(fn, dict) or fn.get("name") not in names:
                raise HttpError(400, "tool_choice names a tool that is not offered", "bad_request")
            choice = {"type": "function", "function": {"name": fn["name"]}}  # nothing else
        elif choice == "required" and not kept:
            raise HttpError(400, "tool_choice names a tool that is not offered", "bad_request")
        if kept:
            req["tools"] = kept
            for key, value in (("tool_choice", choice), ("parallel_tool_calls", parallel)):
                if value is not None:
                    req[key] = value
        return removed

    def _monitor_tools(self, req: dict[str, Any], log: AuditLogger, policy: Policy) -> list[str]:
        """Monitor mode: record what enforce mode would remove, and remove nothing."""
        choice = req.get("tool_choice")
        if isinstance(choice, dict) and isinstance(choice.get("function"), dict):
            req["tool_choice"] = {
                "type": "function",
                "function": {"name": choice["function"].get("name")},
            }
        tools = req.get("tools")
        if not isinstance(tools, list):
            return []
        rules = policy.tools
        # Rebuilt as in enforce mode (unknown keys dropped): monitor mode removes no tool.
        tools = req["tools"] = [
            _tool_fields(t)
            if isinstance(t, dict)
            and t.get("type") == "function"
            and isinstance(t.get("function"), dict)
            else t
            for t in tools
        ]
        named = [t for t in tools if isinstance(t, dict) and isinstance(t.get("function"), dict)]
        would = []
        for t in named:
            name = t["function"].get("name")
            rule = rules.get(name) if isinstance(name, str) else None
            if rule is None or not rule.allow:
                would.append(str(name))
        would += [f.tool for f in _tool_findings(named)]
        would += sorted(_split_tools(self._scanner, named)[0])
        if would:
            log.log("gateway_tools_removed", tools=sorted(set(would)), enforced=False)
        return []

    def _screen_messages(
        self, req: dict[str, Any], mw: AgentMiddleware, session: Session
    ) -> tuple[list[str], bool]:
        """Injection screen of every string the model reads: content parts, each run of a
        role's text the model reads as one (a message's parts, consecutive same-role messages)
        also joined, and the other fields a chat template renders (``name``, history
        ``tool_calls``, ``response_format``). Audited as one ``prompt`` (and one
        ``untrusted_input``) record per request, not per string: a request of many short
        messages wrote many times its size to the log."""
        # shortcut: the whole history is rescanned on every turn; add a scan cache keyed by
        # message hash when long conversations make this measurable.
        scanner = mw.scanner or InjectionScanner()
        reasons: list[str] = []
        flagged: list[dict[str, Any]] = []
        records: dict[str, list[str]] = {_ev.PROMPT: [], _ev.UNTRUSTED_INPUT: []}
        runs: list[tuple[str, list[str]]] = []
        fresh: list[str] = []  # the caller's text new in this request
        run_new: list[bool] = []  # per run: holds a new message
        # Messages up to the last assistant turn are history the client re-sends every turn,
        # whose findings the risk window counted when they were new; unless this actor never
        # sent them (a made-up history), which the window remembers.
        last = max(
            (i for i, m in enumerate(req["messages"]) if m["role"] == "assistant"), default=-1
        )
        new = [i > last for i in range(len(req["messages"]))]
        if self._risk is not None and mw.audit is not None:
            unseen = self._risk.novel(mw.audit.actor, req["messages"])
            new = [a or b for a, b in zip(new, unseen, strict=True)]
        new_hit = [False]

        def check(where: str, text: str) -> bool:
            checkpoint()  # the check deadline (see _complete)
            scan = scanner.scan(text)
            if scan.signals or scan.truncated:
                at = re.match(r"\w+\[(\d+)\]", where)
                new_hit[0] = new_hit[0] or at is None or new[int(at[1])]
                flagged.append(
                    {"source": where, "score": round(scan.score, 2), "signals": scan.signals}
                )
            if not mw.block_on_injection:
                return scan.truncated
            if scan.flagged:
                reasons.append(f"{where}: injection signals: {', '.join(scan.signals)}")
            if scan.truncated:
                # Only a prefix was screened: padding would hide a payload past it.
                reasons.append(f"{where}: too large to scan")
            return scan.truncated

        cut: set[int] = set()  # runs with a part only a prefix of was screened
        role = None
        called: dict[str, Any] = {}  # tool_call_id -> tool name, for the data-flow record
        for i, m in enumerate(req["messages"]):
            where = f"{m['role']}[{i}]"
            turn: dict[str, Any] = {}
            for tc in m.get("tool_calls") or () if m["role"] == "assistant" else ():
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict) and isinstance(tc.get("id"), str):
                    # One id on calls of two tools in one turn: which one a result is from is
                    # unknown, so it is recorded as unknown (_AMBIGUOUS never names a rule).
                    seen = turn.setdefault(tc["id"], fn.get("name"))
                    turn[tc["id"]] = seen if seen == fn.get("name") else _AMBIGUOUS
            called.update(turn)  # a later turn may number its calls the same way again
            untrusted = m["role"] == "tool"
            if untrusted:
                # Taint whatever the content: an image or an empty list is still a tool result.
                session.mark_untrusted(f"tool[{i}]")
                call_id = m.get("tool_call_id")
                # The message's own name only when its id matches no call: a call whose name is
                # empty must not let the result claim another tool's name.
                mapped = isinstance(call_id, str) and call_id in called
                name = called[call_id] if mapped else m.get("name")
                if mw.guard is not None:
                    # No matching call: recorded under a name no rule has (fail closed).
                    who = name if isinstance(name, str) else f"tool[{i}]"
                    mw.guard.record_result(who, m.get("content"), session)
            for part in m["content"] if isinstance(m.get("content"), list) else []:
                ref = part.get("image_url") if isinstance(part, dict) else None
                url = ref.get("url") if isinstance(ref, dict) else ref
                inline = isinstance(url, str) and url[:11].lower() == "data:image/"
                if ref is not None and not inline:
                    # The model server would fetch it from its own network position (SSRF), or
                    # read data:text/... (or a PDF) as text no check here has read.
                    # shortcut: inline data: images only; add a host allowlist if remote ones are needed.
                    data = isinstance(url, str) and url[:5].lower() == "data:"
                    what = "inline data that is not an image" if data else "remote image URL"
                    reasons.append(f"{where}: {what}")
                    new_hit[0] = new_hit[0] or new[i]
            for text in _field_strings(
                {k: v for k, v in m.items() if k not in ("role", "content")}
            ):
                check(f"{where}.fields", text)
            texts = _texts(m.get("content"))
            if not untrusted and new[i]:
                fresh += texts  # what the caller wrote: composition templates read these
            if _turn(m["role"]) != role:
                runs.append((where, []))
                run_new.append(False)
                role = _turn(m["role"])
            runs[-1][1].extend(texts)
            run_new[-1] = run_new[-1] or new[i]
            if not texts:
                continue
            join_budget(texts)  # before any join of them is scanned (DLP, audit)
            if any([check(where, text) for text in texts]):
                cut.add(len(runs) - 1)
            # Model servers join the parts with no separator: logged with what the join shows cut.
            logged = audit_parts(texts, getattr(mw.audit, "detectors", ()), budget=True)
            records[_ev.UNTRUSTED_INPUT if untrusted else _ev.PROMPT] += [t for t in logged if t]
            if untrusted and mw.spotlight_untrusted:
                texts = [spotlight(t, source=f"tool[{i}]") for t in texts]
            m["content"] = _replace_texts(m["content"], texts)
        if "response_format" in req:
            for text in _field_strings(req["response_format"]):
                check("response_format", text)
        for k, (where, group) in enumerate(runs):
            # An instruction split across parts or messages the model reads as one text.
            join_budget(group)
            joined_scan = None if k in cut else _join_signals(scanner, group, _live, budget=False)
            if joined_scan is not None:
                new_hit[0] = new_hit[0] or run_new[k]
                at = f"{where}(joined)"
                flagged.append(
                    {
                        "source": at,
                        "score": round(joined_scan.score, 2),
                        "signals": joined_scan.signals,
                    }
                )
                if mw.block_on_injection:
                    reasons.append(f"{at}: injection signals: {', '.join(joined_scan.signals)}")
        if self._risk is not None and mw.audit is not None:
            self._risk.observe_texts(mw.audit, fresh)
        for event, texts in records.items():
            if texts and mw.audit is not None:
                mw.audit.log(event, source="request", strings=len(texts), text="\n".join(texts))
        if flagged and mw.audit is not None:
            mw.audit.log(
                _ev.INJECTION_SIGNAL,
                flagged=len(flagged),
                sources=flagged[:_MAX_LISTED],
                blocked=bool(reasons),
                **({} if new_hit[0] else {"history_only": True}),
            )
        if len(reasons) > _MAX_LISTED:
            reasons = [*reasons[:_MAX_LISTED], f"(+{len(reasons) - _MAX_LISTED} more)"]
        return reasons, bool(reasons) and not new_hit[0]

    def _screen_outbound(
        self, req: dict[str, Any], upstream: Upstream, log: AuditLogger, gp: GroupPolicy
    ) -> None:
        """DLP on the whole request (the ``upstream`` surface), with the upstream's
        ``outbound`` overrides. Independent of monitor/enforce: it is a data-handling setting."""
        policy = upstream_policy(gp.dlp, upstream.outbound_on_secret, upstream.outbound_on_pii)
        hits: list[DlpMatch] = []
        seen: set[tuple[str, str, str]] = set()
        clean = screen(req, "request", policy, hits, seen)
        hits += joined(req["messages"], policy) + labelled(req, policy) + keyed(clean, policy, seen)
        for m in hits[:MAX_MATCH_RECORDS]:
            log.log("dlp_match", upstream=upstream.name, **m.audit())
        acted = [m for m in hits if m.action in ("redact", "block")]
        # Attachments cannot be scanned, so they are refused whenever anything would be acted on.
        stuck = attachments(req["messages"]) if policy.strictest("upstream") != "monitor" else []
        if not acted and not stuck:
            return
        kinds = sorted({m.kind for m in acted} | ({"attachment"} if stuck else set()))
        where = ([m.location for m in acted] + stuck)[:20]
        if stuck or any(m.action == "block" for m in acted):
            log.log(
                "gateway_outbound_blocked", upstream=upstream.name, kinds=kinds, locations=where
            )
            raise HttpError(400, "request blocked by outbound policy", "outbound_blocked")
        log.log("gateway_outbound_redacted", upstream=upstream.name, kinds=kinds, locations=where)
        req.update(clean)

    def _check_budget(self, chars: int = 0) -> _CheckBudget:
        return _CheckBudget(
            self.config.dlp_check_timeout_s, self.config.dlp_check_s_per_char, chars
        )

    @staticmethod
    def _output_check(
        checks: _CheckBudget, enforce: bool, log: AuditLogger, fn: Callable[..., T], *args: Any
    ) -> T | None:
        """``fn(*args)``, a check of model output, under ``checks``. Past it: a 503 where the
        output check acts (enforce mode), else None: passed on unchecked. Audited once."""
        token = CANCEL.set(checks)
        checks.resume()
        try:
            return fn(*args)
        except Cancelled:
            CANCEL.set(None)  # the check is over: its own records must not be cancelled too
            if not checks.timed_out:
                checks.timed_out = True
                log.log("gateway_check_timeout", stage="output", enforced=enforce)
            if enforce:
                raise HttpError(
                    503, "response check timed out", "check_timeout", audited=True
                ) from None
            return None
        finally:
            checks.pause()
            CANCEL.reset(token)

    def _check_response(
        self,
        raw: Any,
        mw: AgentMiddleware,
        session: Session,
        enforce: bool,
        log: AuditLogger,
        gp: GroupPolicy,
        checks: _CheckBudget | None = None,
    ) -> dict[str, Any]:
        choices = raw.get("choices") if isinstance(raw, dict) else None
        if not isinstance(choices, list):
            choices = None  # a dict or string here is a malformed answer (502), not a crash
        message = choices[0].get("message") if choices and isinstance(choices[0], dict) else None
        if not isinstance(message, dict):
            log.log("gateway_upstream_error", error="response has no message")
            raise HttpError(502, "upstream error", "upstream_error")
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            log.log("gateway_upstream_error", error="message content is not a string")
            raise HttpError(502, "upstream error", "upstream_error")
        tool_calls = message.get("tool_calls") or []
        if not isinstance(tool_calls, list):
            tool_calls = [tool_calls]
        if checks is None:
            checks = self._check_budget(len(content or "") + len(str(tool_calls)))

        kept, withheld = [], 0
        for tc in tool_calls:
            call, refusal = parse_openai_tool_call(tc if isinstance(tc, dict) else {})
            if enforce:
                # Re-serialized from what was checked, so the client cannot parse something else.
                arguments = json.dumps(call.arguments)
                # A fresh id: the upstream's is model-chosen text that no check has seen.
                call_id = f"call_{uuid.uuid4().hex}"
            else:
                fn = tc.get("function") if isinstance(tc, dict) else None
                raw_args = fn.get("arguments") if isinstance(fn, dict) else None
                arguments = raw_args if isinstance(raw_args, str) else json.dumps(call.arguments)
                call_id = str(tc.get("id") or "") if isinstance(tc, dict) else ""
                call_id = call_id or f"call_{uuid.uuid4().hex}"
            # Arguments are model output too: a secret or protected string must not ride out in
            # one. Withheld rather than rewritten, since a rewritten argument changes the action.
            # Checked before the guard, whose URL rule may resolve the host: a lookup of
            # <secret>.attacker.example would deliver the secret to that name server.
            arg_check = self._output_check(
                checks, enforce, log, gp.argument_guard.process,
                argument_text(arguments, call.arguments),
            )  # fmt: skip
            refuse = None
            if arg_check is not None and arg_check.violations:
                validators = sorted({v.validator for v in arg_check.violations})
                log.log(
                    "gateway_tool_call_output_violation",
                    tool=call.name,
                    validators=validators,
                    enforced=enforce,
                )
                refuse = f"argument check: {', '.join(validators)}"
            if refusal is None:
                allowed = mw.authorize_tool(call, session, refuse).allowed
            else:
                log.log("gateway_tool_call_malformed", tool=call.name, reason=refusal)
                allowed = False
            if not allowed:
                withheld += 1
                if enforce:
                    continue
            kept.append(
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": call.name, "arguments": arguments},
                }
            )

        text = content
        if content:
            checked = self._output_check(checks, enforce, log, mw.screen_output, content)
            if checked is not None and (not checked.allowed or checked.redacted):
                log.log("gateway_output_changed", blocked=not checked.allowed, enforced=enforce)
            if enforce and checked is not None:
                text = checked.text
        if withheld:
            log.log("gateway_tool_calls_withheld", count=withheld, enforced=enforce)

        finish = choices[0].get("finish_reason") if choices else None
        finish = finish if finish in _FINISH else "stop"
        if kept:
            finish = "tool_calls"
        elif finish == "tool_calls" or withheld:
            finish = "stop"
            text = text or WITHHELD_NOTICE
        out_msg: dict[str, Any] = {"role": "assistant", "content": text}
        if kept:
            out_msg["tool_calls"] = kept
        result: dict[str, Any] = {
            "choices": [{"index": 0, "message": out_msg, "finish_reason": finish}],
        }
        usage = raw.get("usage")
        if isinstance(usage, dict):
            result["usage"] = {
                k: v for k, v in usage.items()
                if k in {"prompt_tokens", "completion_tokens", "total_tokens"}
                and isinstance(v, int) and not isinstance(v, bool)
            }  # fmt: skip
        return result

    # ------------------------------------------------------------- responses
    @staticmethod
    async def _json(
        send: Send,
        status: int,
        payload: dict[str, Any],
        request_id: str,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        body = json.dumps(payload).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"x-request-id", request_id.encode()),
                    (b"cache-control", b"no-store"),
                    *(extra_headers or []),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _error(self, send: Send, e: HttpError, request_id: str) -> None:
        payload = {"error": {"message": e.message, "type": "gateway_error", "code": e.code}}
        extra = [] if e.retry_after is None else [(b"retry-after", str(e.retry_after).encode())]
        await self._json(send, e.status, payload, request_id, extra)

    @staticmethod
    async def _sse(send: Send, result: dict[str, Any], request_id: str) -> None:
        """Replay an already-checked completion as chat.completion.chunk events."""
        msg, choice = result["choices"][0]["message"], result["choices"][0]
        base = {k: result[k] for k in ("id", "created", "model")} | {
            "object": "chat.completion.chunk"
        }
        delta: dict[str, Any] = {"role": "assistant", "content": msg.get("content")}
        if msg.get("tool_calls"):
            delta["tool_calls"] = [{"index": i, **tc} for i, tc in enumerate(msg["tool_calls"])]
        events = [
            base | {"choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
            base
            | {"choices": [{"index": 0, "delta": {}, "finish_reason": choice["finish_reason"]}]},
        ]
        if "usage" in result:
            events.append(base | {"choices": [], "usage": result["usage"]})
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"text/event-stream"),
                    (b"x-request-id", request_id.encode()),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        for event in events:
            data = f"data: {json.dumps(event)}\n\n".encode()
            await send({"type": "http.response.body", "body": data, "more_body": True})
        await send({"type": "http.response.body", "body": b"data: [DONE]\n\n"})


def _merge_tool_call(calls: dict[int, dict[str, Any]], tc: Any) -> None:
    """Assemble streamed tool-call fragments by index; nothing is released until the end."""
    index = tc.get("index", 0) if isinstance(tc, dict) else None
    if not isinstance(index, int) or isinstance(index, bool):
        raise UpstreamError("malformed streamed tool call")
    if not 0 <= index < MAX_STREAM_TOOL_CALLS:
        raise UpstreamError("too many streamed tool calls")
    call = calls.setdefault(
        index, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
    )
    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
    if isinstance(tc.get("id"), str) and not call["id"]:
        call["id"] = tc["id"]
    if isinstance(fn.get("name"), str) and not call["function"]["name"]:
        call["function"]["name"] = fn["name"]  # sent once; a repeat must not grow the name
    if isinstance(fn.get("arguments"), str):
        call["function"]["arguments"] += fn["arguments"]


_HOST = re.compile(r"(\[[^\]]*\]|[^:]*)(:[0-9]*)?")  # a name or [IPv6], then an optional port


def _check_origin_host(scope: Scope, origins: frozenset[str], hosts: frozenset[str] | None) -> None:
    """Refuse cross-site browser requests and DNS rebinding (a page whose name points here).

    A browser sends ``Origin`` on cross-site requests and always sends ``Host``, which under
    rebinding is the attacker's name. Clients that are not browsers send no ``Origin``.
    """
    headers = scope.get("headers", [])
    origin = [v for k, v in headers if k.lower() == b"origin"]
    if origin and (len(origin) > 1 or origin[0].decode("latin-1").lower() not in origins):
        raise HttpError(403, "origin not allowed", "origin_not_allowed")
    host = [v for k, v in headers if k.lower() == b"host"]
    # No Host header is HTTP/1.0, which no browser speaks, so it cannot be a rebinding page.
    if hosts is None or not host:
        return
    # The port is not compared: under rebinding the name is the attacker's, and a forwarded
    # port (ssh -L, docker -p) differs from the one in the config.
    name = _HOST.fullmatch(host[0].decode("latin-1").lower())
    if len(host) > 1 or name is None or name.group(1) not in hosts:
        raise HttpError(403, "host not allowed", "host_not_allowed")
