"""The gateway's MCP endpoint: one sanctioned ``/mcp`` in front of approved upstream servers.

The MCP SDK speaks the protocol (both the 2025 handshake and the 2026 stateless revision);
this module decides what each request may do. Every ``tools/list`` and ``tools/call`` is
checked under the identity and group policy of the HTTP request that carried it:

- an upstream is reachable only if the caller's group lists it (``mcp``);
- its tools appear as ``<upstream>__<tool>``, and policy keys use that name;
- :class:`GuardedMCPClient` scans definitions, applies pins, the tool policy and taint, and
  refuses any tool that did not pass a listing first (a call lists its upstream by itself when
  the client that did so is gone: an upstream error, new rules, idling);
- taint and listing state live per user, shared by all their sessions and upstreams, so
  they cannot be dropped by opening a new session; a session id is bound to its opener;
  with a shared state store (``state.url`` or ``AGENTSEC_STATE_URL``) taint and the data-flow
  records are also read and written there on every request, so another replica or a restart
  keeps them;
- a tool result is scanned for injection, has secrets redacted, and is withheld if it is
  flagged, too large or impossible to scan, before the client sees it.

Requires the ``mcp`` extra (``pip install "ai-agent-security-toolkit[gateway,mcp]"``).
"""

from __future__ import annotations

import asyncio
import bisect
import collections
import contextlib
import contextvars
import dataclasses
import functools
import itertools
import json
import logging
import time
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, MutableMapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from agentsec import profiles
from agentsec.flow.labels import TRUSTED
from agentsec.gateway.config import NAMESPACE, GatewayConfig, McpUpstream
from agentsec.gateway.mcp_flow import FlowSession, user_hash
from agentsec.gateway.names import name_key, owner_key
from agentsec.gateway.outbound import join_budget
from agentsec.gateway.policyset import GroupPolicy, PolicySet
from agentsec.gateway.token_exchange import (
    BEARER,
    TIMEOUT_S,
    CredentialRefused,
    Exchange,
    exchange,
)
from agentsec.integrations.litellm_policy import Stop as _Stop
from agentsec.integrations.litellm_policy import cross_matches as _cross_matches
from agentsec.integrations.mcp import (
    MAX_RESULT_BLOCKS,
    GuardedMCPClient,
    ToolPins,
    is_media,
    record_view,
    split_tool_names,
)
from agentsec.integrations.mcp import (
    strings as _strings,
)
from agentsec.middleware.audit import AuditLogger
from agentsec.middleware.injection import InjectionScanner, ScanResult, spotlight
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS
from agentsec.middleware.validators import (
    Action,
    DlpValidator,
    OutputGuard,
    Violation,
    argument_text,
)
from agentsec.sandbox.argchecks import Unreadable
from agentsec.sandbox.blocklist import Blocklist
from agentsec.sandbox.guard import _CALL_ID, Decision, Session, ToolDenied, ToolGuard, Verdict
from agentsec.types import ToolCall, decided, redaction

if TYPE_CHECKING:
    from agentsec.sandbox.approvers import WebhookApprover
    from agentsec.state import StateStore

_LOG = logging.getLogger("agentsec.gateway.mcp")

SCOPE_KEY = "agentsec.mcp"  # where the gateway puts the caller's identity in the ASGI scope
# Approvals one user may wait for: each holds a request slot, and a person asked about one
# call after another stops reading them.
MAX_USER_APPROVALS = 2
MAX_APPROVALS = 100  # across all users
MAX_STATES = 1000  # users whose MCP state may be evicted; the least recently used go first
SWEEP_EVERY_S = 1.0  # a sweep walks every active user's state on the event loop
MAX_SESSIONS = 10000  # open MCP sessions, across all users
MAX_USER_SESSIONS = 32  # open MCP sessions one user may hold, so no one fills MAX_SESSIONS
MAX_TOOLS = 1000  # tools one upstream may list, across pages
MAX_PAGES = 20  # tools/list pages fetched from one upstream
LISTING_S = 30.0  # to wait for an upstream, to connect and list: it delays the others' tools
LISTING_TRIES = 3  # listings a call makes when other requests' failures close its connection
MAX_BLOCKS = MAX_RESULT_BLOCKS  # content blocks in one tool result, as MAX_EXTRA_PARTS
# What a withheld result's first reason starts with -> its reason code.
_RESULT_CODES = (
    ("binary resource", "output.unscannable"),
    ("the data-flow checks", "output.unscannable"),
    ("result too large", "output.too_large"),
    ("injection signals", "injection.pattern"),
    ("secret split", "dlp.secret"),
)

Wire = Callable[[Awaitable[Any]], Awaitable[Any]]  # waits for an answer of the upstream
Connector = Callable[[McpUpstream, float, int], contextlib.AbstractAsyncContextManager[Any]]


@dataclass(frozen=True)
class Caller:
    user: str
    groups: tuple[str, ...]
    policies: PolicySet
    gp: GroupPolicy
    request_id: str
    # The proxy's verified JWT (identity.mode: proxy_jwt): what token_exchange trades in.
    assertion: str | None = field(default=None, repr=False)
    # Set once nobody waits for the answer: the client left, or the request is over.
    gone: asyncio.Event = field(default_factory=asyncio.Event)


@dataclass
class _Call:
    """One tool call being served, for the code the guard calls back."""

    caller: Caller
    state: _State
    rev: Rev
    guard: ToolGuard
    audit: AuditLogger
    upstream: str
    client: GuardedMCPClient
    approved_by: str | None = None
    call_id: str | None = None  # the guard's, on its records and the approver's answer
    sent: bool = False  # the request went out: the upstream may have run it
    scope: str | None = None  # of the credential it went out with (token_exchange)
    # An approved call's token and scope, got before the last check (see _approve).
    credential: tuple[str | None, str] | None = field(default=None, repr=False)


_CALL: contextvars.ContextVar[_Call] = contextvars.ContextVar("agentsec_gateway_call")


class ApprovalVoid(Exception):
    """A person approved the call, but it may no longer run."""


class TooManyApprovals(Exception):
    pass


@contextlib.asynccontextmanager
async def connect_upstream(
    upstream: McpUpstream, timeout: float, max_bytes: int
) -> AsyncIterator[Any]:
    """An MCP client session to one upstream over streamable HTTP."""
    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    token = upstream.auth()
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    headers["Accept-Encoding"] = "identity"  # the cap counts bytes as parsed, not compressed
    # Every response is capped as it streams in: the SDK reads a JSON answer whole.
    capped = _capped_transport(
        httpx2, httpx2.AsyncHTTPTransport(), max_bytes, upstream.token_exchange is not None
    )
    # The SDK follows redirects only within the endpoint's origin, so the token stays there.
    async with httpx2.AsyncClient(
        headers=headers, timeout=httpx2.Timeout(timeout), transport=capped
    ) as http:
        transport = streamable_http_client(upstream.url, http_client=http)
        async with Client(transport, read_timeout_seconds=timeout) as client:
            capped.opened = True
            yield client


def _capped_transport(httpx2: Any, inner: Any, max_bytes: int, exchanged: bool = False) -> Any:
    """``inner`` with every response capped, and with ``exchanged`` every request carrying the
    credential of the code that sent it. What goes wrong with one response reaches the SDK
    as an error it answers that request with: any other ends the session, and with it every
    other call that runs on it."""

    class TooLarge(UpstreamTooLarge, httpx2.StreamError):
        pass

    class CappedStream(httpx2.AsyncByteStream):
        def __init__(self, stream: Any) -> None:
            self._stream = stream

        async def __aiter__(self) -> AsyncIterator[bytes]:
            total = 0
            try:
                async for chunk in self._stream:
                    total += len(chunk)
                    if total > max_bytes:
                        raise TooLarge(f"upstream response over {max_bytes} bytes")
                    yield chunk
            except httpx2.TransportError as e:
                raise httpx2.StreamError(_reason(e)) from e

        async def aclose(self) -> None:
            await self._stream.aclose()

    class CappedTransport(httpx2.AsyncBaseTransport):
        opened = False  # until the session is, a failure is the connection's

        async def handle_async_request(self, request: Any) -> Any:
            if exchanged:
                if request.method == "GET" and "last-event-id" not in request.headers:
                    # The standing stream for server-initiated messages, which the gateway does not
                    # offer: it would reconnect with the first listing's token for as long as the
                    # connection lasts. 405 is how a server says it has none.
                    return httpx2.Response(405, request=request)
                if (token := BEARER.get()) is None:  # opened without a credential: nothing goes out
                    return httpx2.Response(401, request=request)
                request.headers["Authorization"] = f"Bearer {token}"
            try:
                response = await inner.handle_async_request(request)
                encoding = response.headers.get("content-encoding", "identity").strip().lower()
                if encoding not in {"", "identity"}:
                    # A small gzip body can expand far past the cap after the check has run.
                    await response.aclose()
                    raise UpstreamTooLarge("compressed upstream responses are refused")
            except (httpx2.TransportError, UpstreamTooLarge):
                if not self.opened:
                    raise
                return httpx2.Response(502, request=request)
            response.stream = CappedStream(response.stream)
            return response

        async def aclose(self) -> None:
            await inner.aclose()

    return CappedTransport()


class UpstreamTooLarge(Exception):
    pass


async def _unvalidated(name: str, result: Any) -> None:
    """Stands in for ``ClientSession.validate_tool_result`` (see ``McpGateway._connect``)."""


# Called with True to send once: without what mcp.Client does by itself (see _send).
Attempt = Callable[[bool], Awaitable[Any]]
Send = Callable[[str, Attempt], Awaitable[Any]]  # with the upstream's name for the tool


class _Namespaced:
    """One upstream seen through ``<upstream>__<tool>`` names, so policy keys are unambiguous."""

    def __init__(self, client: Any, prefix: str, send: Send | None = None) -> None:
        self._client = client
        self._send = send or (lambda tool, call: call(False))
        self._prefix = prefix + NAMESPACE
        self._listed = 0  # tools received in the current listing, across its pages

    async def list_tools(self, *, wire: Wire | None = None, **kwargs: Any) -> Any:
        answer = self._client.list_tools(**kwargs)
        listing = await (wire(answer) if wire else answer)
        self._listed = (self._listed if kwargs.get("cursor") else 0) + len(listing.tools)
        if self._listed > MAX_TOOLS:  # counted before the guard filters anything out
            raise UpstreamTooLarge(f"upstream lists more than {MAX_TOOLS} tools")
        tools = [t.model_copy(update={"name": self._prefix + t.name}) for t in listing.tools]
        return listing.model_copy(update={"tools": tools})

    async def call_tool(self, name: str, arguments: dict[str, Any], **kwargs: Any) -> Any:
        if not name.startswith(self._prefix):
            raise ValueError("tool is not on this upstream")
        tool = name[len(self._prefix) :]

        def wire(once: bool) -> Awaitable[Any]:
            client = self._client.session if once else self._client
            result: Awaitable[Any] = client.call_tool(tool, arguments, **kwargs)
            return result

        return await self._send(tool, wire)


class _Connection:
    """A long-lived upstream session, opened and closed in its own task (anyio's rule)."""

    def __init__(self, cm: contextlib.AbstractAsyncContextManager[Any]) -> None:
        self._cm = cm
        self._ready = asyncio.Event()
        self._stop = asyncio.Event()
        self._error: BaseException | None = None
        self.client: Any = None
        self._task: asyncio.Task[None] | None = None
        self._entered = False
        self._calls = 0  # tool calls and listings being served on it
        self._closed = False

    @contextlib.contextmanager
    def calling(self) -> Iterator[None]:
        """Keep the session open for a call or a listing, whatever else closes it meanwhile."""
        self._calls += 1
        try:
            yield
        finally:
            self._calls -= 1
            if self._closed:
                self.close()

    async def open(self, timeout: float) -> Any:
        self._task = asyncio.create_task(self._run())
        try:
            await asyncio.wait_for(self._ready.wait(), timeout)
        except BaseException:
            self.close()  # timed out or cancelled: never leave the task holding a connection
            raise
        if self._error is not None:
            raise self._error
        return self.client

    async def _run(self) -> None:
        try:
            async with self._cm as client:
                self.client = client
                self._entered = True
                self._ready.set()
                await self._stop.wait()
        except BaseException as e:  # noqa: BLE001 - reported through open(), never swallowed there
            self._error = e
            self._ready.set()

    def close(self) -> None:
        """Close once no call runs on it: the upstream would finish a call that is cut off, and
        the client, told it failed, would make it again."""
        self._closed = True
        if self._calls:
            return
        self._stop.set()
        if self._task is not None and not self._entered:
            self._task.cancel()  # still connecting: the stop event is never reached


Rev = tuple[str, str]  # (policy revision, group): the rules a guard was built from


@dataclass
class _State:
    """What one user has seen over MCP: taint, and the tools that passed a listing.

    Per user, not per MCP session: the client is what the policy guards against, and it
    can always open a new session, so a session must not be a way to drop taint.
    """

    user: str
    session: Session
    audit: AuditLogger
    last_used: float
    clients: dict[tuple[Rev, str], GuardedMCPClient] = field(default_factory=dict)
    connections: dict[tuple[Rev, str], _Connection] = field(default_factory=dict)
    # Weak: a lock goes once no request holds it or waits for it, and never before.
    locks: weakref.WeakValueDictionary[tuple[Rev, str], asyncio.Lock] = field(
        default_factory=weakref.WeakValueDictionary
    )
    # The clients whose upstream was listed whole: a call lists one that is not here first.
    listed: set[tuple[Rev, str]] = field(default_factory=set)
    # Tools the last listing of every upstream under these rules withheld for an instruction
    # split across them: not callable.
    split: dict[Rev, set[str]] = field(default_factory=dict)
    # Taint sources the shared store already holds (written only when this grows).
    stored: frozenset[str] = frozenset()
    busy: int = 0  # requests being served: what they return is still to be recorded here
    # Idle, closed and kept: nothing for a sweep to do until the user's next request.
    parked: bool = False

    @contextlib.contextmanager
    def serving(self, clock: Callable[[], float]) -> Iterator[None]:
        self.busy += 1
        try:
            yield
        finally:
            self.busy -= 1
            self.last_used = clock()  # a call longer than the idle time is not idling

    def has_data_flow(self) -> bool:
        """Whether the session holds data-flow records."""
        s = self.session
        return bool(
            s.sensitive
            or s.dlp_sensitive
            or s.sensitive_overflow
            or (s.flow is not None and s.flow.state != (0, TRUSTED))
        )

    def drop(self, key: tuple[Rev, str]) -> None:
        self.clients.pop(key, None)
        self.listed.discard(key)
        conn = self.connections.pop(key, None)
        if conn is not None:
            conn.close()

    def failed(self, key: tuple[Rev, str], client: GuardedMCPClient | None) -> None:
        """Reconnect and list again before the next call, unless another request already has."""
        if client is not None and self.clients.get(key) is client:
            self.drop(key)

    def prune(self, rev: Rev) -> None:
        """Close guards built from other rules, but for one in use: two requests under different
        rules would each close the other's for ever."""
        for key in [k for k, c in self.connections.items() if k[0] != rev and not c._calls]:
            self.drop(key)

    def close(self) -> None:
        for key in list(self.connections):
            self.drop(key)


class McpGateway:
    def __init__(
        self,
        config: GatewayConfig,
        audit: AuditLogger,
        scanner: InjectionScanner,
        *,
        connector: Connector = connect_upstream,
        exchange: Exchange = exchange,
        clock: Callable[[], float] = time.monotonic,
        blocklist: Callable[[], Blocklist | None] = lambda: None,
        hook_args: Callable[[str], dict[str, Any]] = lambda user: {},
        store: StateStore | None = None,
        approver: WebhookApprover | None = None,
        current: Callable[[tuple[str, ...]], tuple[PolicySet, GroupPolicy]] | None = None,
    ) -> None:
        require_sdk()
        if approver is not None and current is None:
            raise ValueError("an approver needs current: the policy is checked again")
        self._approver = approver  # None: a call that needs approval is refused
        self._current = current  # the policy in force now, for a user's groups
        self._asking: dict[str, int] = {}  # owner_key(user) -> approvals being waited for
        self._store = store  # None: taint and data-flow records live in this process only
        from mcp import types
        from mcp.server.lowlevel import Server
        from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
        from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS

        self._types = types
        self._config = config
        self._audit = audit
        self._scanner = scanner
        self._connector = connector
        self._exchange = exchange
        self._clock = clock
        self._blocklist = blocklist  # the gateway's current feeds, read on every call
        self._hook_args = hook_args  # ToolGuard arguments for the external policy service
        self._states: dict[str, _State] = {}  # by owner_key(user)
        self._next_sweep = float("-inf")
        self._hung: dict[str, float] = {}  # upstream -> when to connect to it again
        self._calling: collections.Counter[str] = collections.Counter()  # upstream -> its calls
        self._first_seen: dict[str, ToolPins] = {}  # per upstream without reviewed pins
        # MCP session id -> (the user who opened it, last seen). Kept until the SDK would have
        # expired the session too, so an id never becomes usable by someone else while alive.
        self._owners: dict[str, tuple[str, float]] = {}
        self._inflight: dict[str, int] = {}  # session id -> requests being served
        self._ended: dict[str, float] = {}  # session id -> when an admin revoked it
        # owner_key(user) -> requests that may open a session: one person signing in under
        # several letter cases holds the per-user cap once, as the token cap counts.
        self._opening: dict[str, int] = {}
        # The SDK opens a session only for these versions (or none); others are sessionless.
        self._handshake = frozenset(HANDSHAKE_PROTOCOL_VERSIONS)
        server = Server(
            "agentsec-gateway",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )
        self._manager = StreamableHTTPSessionManager(
            app=server,
            json_response=True,  # one JSON answer per request: no server-initiated streams
            stateless=False,
            max_request_body_size=config.max_body_bytes,
            session_idle_timeout=config.mcp_session_idle_s,
            max_sessions=MAX_SESSIONS,
        )
        self._running: asyncio.Future[None] | None = None
        self._run_task: asyncio.Task[None] | None = None

    # ---------------------------------------------------------------------- HTTP
    async def handle(self, scope: Any, receive: Any, send: Any, caller: Caller) -> None:
        """Serve one /mcp request for an authenticated caller."""
        await self._ensure_running()
        if (now := self._clock()) >= self._next_sweep:
            self._next_sweep = now + SWEEP_EVERY_S
            self._sweep()
        session_id = _header(scope, b"mcp-session-id")
        if session_id is not None and session_id in self._ended:
            await _plain(send, 404, b"Session not found")  # the client must sign in again
            return
        if session_id is not None:
            owner = self._owners.get(session_id)
            if owner is not None and owner_key(owner[0]) != owner_key(caller.user):
                # Another user's session id: answer exactly as for an unknown one.
                await _plain(send, 404, b"Session not found")
                return
            if owner is not None:
                self._owners[session_id] = (caller.user, self._clock())
        if scope["method"] == "GET":
            await _plain(send, 405, b"server-initiated streams are not offered")
            return
        version = _header(scope, b"mcp-protocol-version")
        # The SDK reads Mcp-Session-Id only on this path; others are sessionless and answer 404
        # for an unknown method, which says nothing about the session.
        legacy = version is None or version in self._handshake
        opening = session_id is None and legacy
        if opening and self._open_sessions(caller.user) >= MAX_USER_SESSIONS:
            await _plain(send, 429, b"too many open MCP sessions: end one with DELETE")
            return
        method = scope["method"]
        scope = dict(scope)
        scope[SCOPE_KEY] = caller

        async def recording_send(message: MutableMapping[str, Any]) -> None:
            nonlocal opening
            if message["type"] == "http.response.start":
                status = message.get("status", 0)
                if method == "DELETE" and session_id is not None and 200 <= status < 300:
                    self._owners.pop(session_id, None)  # only once the SDK ended it
                if session_id is not None and status == 404 and legacy:
                    # The SDK no longer has it: free the user's slot. Its ids are uuid4, so
                    # a forgotten id is never handed to a live session of someone else.
                    self._owners.pop(session_id, None)
                opened = _header({"headers": message.get("headers", [])}, b"mcp-session-id")
                if opened is not None and session_id is None and 200 <= status < 300:
                    self._owners.setdefault(opened, (caller.user, self._clock()))
                    if opening:  # counted as owned from here on, not as opening
                        _decrement(self._opening, owner_key(caller.user))
                        opening = False
            await send(message)

        if session_id is not None:
            self._inflight[session_id] = self._inflight.get(session_id, 0) + 1
        if opening:
            who = owner_key(caller.user)
            self._opening[who] = self._opening.get(who, 0) + 1
        watched = _Watched(receive, caller.gone) if self._approver is not None else None
        try:
            await self._manager.handle_request(scope, watched or receive, recording_send)
        finally:
            caller.gone.set()
            if watched is not None:
                watched.close()
            if opening:
                _decrement(self._opening, owner_key(caller.user))
            if session_id is not None:
                _decrement(self._inflight, session_id)
                if session_id in self._owners:
                    self._owners[session_id] = (caller.user, self._clock())

    def _open_sessions(self, user: str) -> int:
        """Sessions ``user`` holds or is opening. Revoked ones are left out: an admin ended them."""
        who = owner_key(user)
        held = sum(
            1
            for sid, (o, _) in self._owners.items()
            if owner_key(o) == who and sid not in self._ended
        )
        return held + self._opening.get(who, 0)

    def end_sessions(self, user: str) -> int:
        """Refuse every MCP session ``user`` holds from now on. Returns how many."""
        now = self._clock()
        # Unicode caseless, as disables and revokes match: matching more only fails closed.
        key = name_key(user)
        ended = [sid for sid, (owner, _) in self._owners.items() if name_key(owner) == key]
        for sid in ended:
            self._ended[sid] = now
        return len(ended)

    async def _ensure_running(self) -> None:
        if self._running is not None:
            await asyncio.shield(self._running)
            return
        loop = asyncio.get_running_loop()
        self._running = loop.create_future()

        async def run() -> None:
            async with self._manager.run():
                assert self._running is not None  # noqa: S101 - set just above
                self._running.set_result(None)
                await asyncio.Event().wait()  # the manager lives as long as the process

        self._run_task = asyncio.create_task(run())
        await asyncio.shield(self._running)

    def _sweep(self) -> None:
        now = self._clock()
        idle = self._config.mcp_session_idle_s

        # Without a store only untainted state goes, idle or over capacity: evicting a tainted
        # user would reset their taint (wait out the idle time, come back clean). An idle
        # tainted user's upstream connections still close. Users are authenticated, so tainted
        # state is bounded by the users. With a store the taint is kept there, so any may go
        # once all its taint is stored (a failed _save_taint leaves this copy the only one),
        # unless it holds data-flow records: reading a long log again is slow.
        def keep(st: _State) -> bool:
            return st.session.tainted and (
                self._store is None
                or not st.stored.issuperset(st.session.taint_sources)
                or st.has_data_flow()
            )

        stale: list[str] = []
        clean: list[str] = []
        for user, st in self._states.items():
            if st.busy or st.parked:
                continue
            is_idle = now - st.last_used > idle
            if not keep(st):
                (stale if is_idle else clean).append(user)
            elif is_idle:
                st.close()
                st.parked = True
        clean.sort(key=lambda u: self._states[u].last_used)
        # Kept states do not count: MAX_STATES of them would leave the other users no room, so
        # each would lose their listing before the call that needs it.
        stale += clean[: max(len(clean) - MAX_STATES, 0)]
        for user in stale:
            self._states.pop(user).close()
        # The SDK ends a session after ``idle`` without traffic; keep its owner a while longer.
        for sid, (_, seen) in list(self._owners.items()):
            # The SDK does not expire a session while it serves a request; neither do we.
            if now - seen > idle + 60 and sid not in self._inflight:
                del self._owners[sid]
        for sid, when in list(self._ended.items()):
            # By then the SDK has expired the session itself.
            if now - when > idle + 60:
                del self._ended[sid]

    # ------------------------------------------------------------------ handlers
    def _caller(self, ctx: Any) -> tuple[Caller, _State, Rev]:
        scope = getattr(getattr(ctx, "request", None), "scope", None) or {}
        caller = scope.get(SCOPE_KEY)
        if not isinstance(caller, Caller):
            # Only the gateway's handle() reaches the manager, so this is a bug: fail closed.
            raise PermissionError("MCP request without a gateway identity")
        # One person in every letter case: a new spelling must not start a clean state
        # (shed taint), as the session cap and the token cap count them.
        key = owner_key(caller.user)
        state = self._states.get(key)
        if state is None:
            label = f"mcp:{caller.request_id}"
            state = _State(
                user=caller.user,
                session=Session(id=label) if self._store is None else FlowSession(id=label),
                audit=self._audit.bind(actor=caller.user, session_id=label),
                last_used=self._clock(),
            )
            self._states[key] = state
        now = self._clock()
        if not state.busy and now - state.last_used > self._config.mcp_session_idle_s:
            # The call budget starts again, as it does for a state that was evicted. Kept for
            # ever with the taint, it would lock the user out until a restart.
            state.session.calls.clear()
            state.session.total_calls = 0
        state.last_used = now
        state.parked = False
        return caller, state, (caller.policies.revision, caller.gp.group)

    def _reachable(self, caller: Caller) -> list[str]:
        allowed = caller.gp.mcp
        return [n for n in self._config.mcp_upstreams if allowed is None or n in allowed]

    async def _listing(
        self, caller: Caller, state: _State, rev: Rev, name: str, *, again: bool = True
    ) -> tuple[GuardedMCPClient, list[Any]]:
        """This user's client for one upstream, and the tools it lists, every page checked.
        ``again=False``: list only if this client has not yet (then without the tools)."""
        key = (rev, name)
        if not again and key in state.listed:
            return state.clients[key], []
        await self._credential(caller, name)
        client: GuardedMCPClient | None = None
        longest = self._config.upstream_timeout_s
        limit = min(longest, LISTING_S)
        waited = idle = 0.0  # in all, and while no call to this upstream was being served

        async def wire(answer: Awaitable[Any]) -> Any:
            """Wait for the upstream, ``limit`` seconds in all. Its answers are checked outside
            this, and the time is counted in steps of the event loop, not by the clock: a
            gateway that is busy itself must not take an upstream for one that hangs. Nor is
            one that runs a tool: many servers answer nothing else meanwhile, so that time
            counts only toward ``upstream_timeout_s``."""
            nonlocal waited, idle
            task, step = asyncio.ensure_future(answer), limit / 100
            try:
                while not (await asyncio.wait({task}, timeout=step))[0]:
                    waited += step
                    idle += 0 if self._calling[name] else step
                    if idle >= limit or waited >= longest:
                        raise TimeoutError
                return task.result()
            except Exception:
                if idle >= limit / 2:
                    # Hanging, not merely down: no user waits for it again for as long as it took.
                    self._hung[name] = self._clock() + idle
                raise
            finally:
                task.cancel()

        async def pages(client: GuardedMCPClient) -> list[Any]:
            tools: list[Any] = []
            cursor = None
            with state.connections[key].calling():
                for _ in range(MAX_PAGES):
                    page = await client.list_tools(
                        wire=wire, **({"cursor": cursor} if cursor else {})
                    )
                    tools.extend(page.tools)
                    cursor = page.next_cursor
                    if not cursor:
                        break
            if state.clients.get(key) is client:
                state.listed.add(key)
            return tools

        try:
            # One connect at a time per guard: concurrent first requests share one connection,
            # and concurrent calls one listing.
            async with state.locks.setdefault(key, asyncio.Lock()):
                client = state.clients.get(key)
                if client is None:
                    client = await self._connect(caller, state, rev, name, wire)
                if not again:
                    for _ in range(LISTING_TRIES):
                        if key in state.listed:
                            break
                        await pages(client)
                        idle = 0.0  # it answered, so it does not hang
                        # Another request's failure may have dropped it meanwhile: list the next.
                        client = state.clients.get(key) or await self._connect(
                            caller, state, rev, name, wire
                        )
                    if key not in state.listed:
                        raise ConnectionError("the connection was lost during every listing")
                    return client, []
            return client, await pages(client)
        except Exception:
            state.failed(key, client)
            raise

    async def _credential(self, caller: Caller, upstream: str, tool: str | None = None) -> str:
        """Get the caller a credential for what this task sends next. Returns the scope it was
        granted, empty for an upstream that has one shared token or none."""
        settings = self._config.mcp_upstreams[upstream].token_exchange
        if settings is None:
            return ""
        scope = settings.scope if tool is None else settings.tool_scopes.get(tool, settings.scope)
        token, granted = await self._exchange(settings, caller.assertion, scope)
        BEARER.set(token)
        return granted

    async def _connect(
        self, caller: Caller, state: _State, rev: Rev, name: str, wire: Wire
    ) -> GuardedMCPClient:
        if self._clock() < self._hung.get(name, 0.0):
            raise TimeoutError("the upstream did not answer a moment ago")
        key = (rev, name)
        upstream = self._config.mcp_upstreams[name]
        timeout = self._config.upstream_timeout_s
        conn = _Connection(self._connector(upstream, timeout, self._config.max_response_bytes))
        try:
            raw = await wire(conn.open(timeout))
        except BaseException:
            conn.close()  # cancelled just as it opened: nobody else knows of it
            raise
        # The SDK checks each result against the upstream's own outputSchema, on the event loop and
        # with no time limit. The client has the schema and can check; _screen reads the result.
        session: Any = getattr(raw, "session", raw)
        session.validate_tool_result = _unvalidated
        state.prune(rev)
        pins = caller.policies.mcp_pins.get(name)
        # No reviewed pins: trust on first use, shared by every user until the process ends,
        # so a definition that changes after its first clean listing is blocked like a pin
        # mismatch. shortcut: these pins only grow (an upstream that keeps renaming tools
        # leaks memory); cap them if such an upstream turns up.
        first_seen = self._first_seen.setdefault(name, ToolPins())
        # Enforced under the monitor profile too: the gateway would run the refused call.
        policy = caller.gp.mcp_policy or caller.gp.policy
        if policy.monitor:  # a GroupPolicy built in code, without its enforcing copy
            policy = dataclasses.replace(policy, profile=profiles.DEFAULT)
        client = GuardedMCPClient(
            _Namespaced(raw, name, functools.partial(self._send, name)),
            # this request's rules only
            ToolGuard(
                policy,
                audit=state.audit.bind(
                    email_key=caller.gp.dlp.fingerprint_key,
                    detectors=caller.gp.dlp.detectors,
                ),
                blocklist=self._blocklist(),
                dlp=caller.gp.dlp,
                **self._hook_args(caller.user),
                **self._approval_args(),
            ),
            state.session,  # one session across upstreams: what one returns taints the rest
            pins=first_seen if pins is None else ToolPins(pins),
            pin_new=pins is None,  # with pins, an unpinned tool is a finding, never trusted
            scanner=self._scanner,
        )
        state.connections[key] = conn
        state.clients[key] = client
        return client

    async def _send(self, upstream: str, tool: str, call: Attempt) -> Any:
        """Send one tool call to its upstream; an approved one goes out once. ``mcp.Client`` sends
        a call again when the upstream asks for input or refuses its headers: one approval is
        not for that, so an approved call bypasses it and such an answer is an error."""
        current = _CALL.get()

        async def once() -> Any:
            if current.approved_by is not None and current.caller.gone.is_set():
                raise ApprovalVoid("the client is gone")
            current.sent = True
            return await call(current.approved_by is not None)

        # After the policy and a person's answer: a call they refuse never gets a credential. It has its own time limit:
        # a slow token service says nothing about the upstream.
        if current.credential is None:
            current.scope = await self._credential(current.caller, upstream, tool) or None
        else:
            BEARER.set(current.credential[0])
            current.scope = current.credential[1] or None
        self._calling[upstream] += 1
        try:
            return await asyncio.wait_for(once(), self._config.upstream_timeout_s)
        finally:
            self._calling[upstream] -= 1

    def _approval_args(self) -> dict[str, Any]:
        settings = self._config.approvals
        if self._approver is None or settings is None:
            return {}
        own = any(u.token_exchange for u in self._config.mcp_upstreams.values())
        limit = self._config.approval_wait_s + (TIMEOUT_S if own else 0)
        return {"approver": self._approve, "approval_timeout_s": limit}

    async def _approve(self, call: ToolCall, decision: Decision) -> bool:
        """The guard's approver: ask a person, then check again that the call may still run."""
        assert self._approver is not None  # noqa: S101 - _approval_args checks it
        current = _CALL.get()
        caller, audit = current.caller, current.audit
        who = owner_key(caller.user)
        if (
            self._asking.get(who, 0) >= MAX_USER_APPROVALS
            or sum(self._asking.values()) >= MAX_APPROVALS
        ):
            raise TooManyApprovals
        self._asking[who] = self._asking.get(who, 0) + 1
        try:
            by = await self._approver.ask(
                call, decision, requester=caller.user, audit=audit, gone=caller.gone
            )
        finally:
            _decrement(self._asking, who)
        if by is None:
            return False
        why: str | None = "cancelled before it was sent"  # also when this task is cancelled
        try:
            # Before the check: the token service may take seconds, in which the policy can change.
            tool = call.name.removeprefix(current.upstream + NAMESPACE)
            granted = await self._credential(caller, current.upstream, tool)
            current.credential = (BEARER.get(), granted)  # the guard may run this in its own task
            why = await self._void(current, call)
        except CredentialRefused as e:
            why = f"no credential for the upstream: {e}"
        except Exception as e:  # noqa: BLE001 - a store that is down: refused, and on record
            why = f"it could not be checked again ({_reason(e)})"
        finally:
            if why is not None:
                audit.log(
                    "gateway_approval_void",
                    decided("approval.failed", True),
                    tool=call.name,
                    approved_by=by,
                    call_id=_CALL_ID.get(),
                    reason=why,
                )
        if why is not None:
            raise ApprovalVoid(why)
        current.approved_by, current.call_id = by, _CALL_ID.get()
        return True

    async def _void(self, current: _Call, call: ToolCall) -> str | None:
        """Why a call approved just now may no longer run; None when it may."""
        assert self._current is not None  # noqa: S101 - __init__ checks it
        try:
            policies, gp = await asyncio.to_thread(self._current, current.caller.groups)
        except Exception as e:  # noqa: BLE001 - an expired bundle, a group removed from it
            return f"no policy serves the user now ({_reason(e)})"
        if (policies.revision, gp.group) != current.rev:
            return "the policy changed"
        # Another request may have listed the tools again: the definition may have changed.
        latest = current.state.clients.get((current.rev, current.upstream))
        if any(
            c is not None and c.refusal(call.name) for c in (current.client, latest)
        ) or call.name in current.state.split.get(current.rev, {call.name}):
            return "the tool definition failed a check"
        # What other replicas, and newer feeds, learned while the person was thinking.
        await asyncio.to_thread(self._load, current.state)
        current.guard.blocklist = self._blocklist()
        again = await asyncio.to_thread(current.guard.evaluate, call, current.state.session)
        if again.verdict == Verdict.DENY:
            return f"the call is refused now ({again.reason_code})"
        return "the client is gone" if current.caller.gone.is_set() else None

    def _taint_key(self, state: _State) -> str:
        return f"mcp.taint:{user_hash(state.user)}"

    def _load(self, state: _State) -> None:
        self._load_taint(state)
        if self._store is not None and isinstance(state.session, FlowSession):
            state.session.load(self._store, state.user)

    def _save(self, state: _State) -> None:
        """Before the answer goes out: a client must not hold a value no other replica knows."""
        self._save_taint(state)
        if self._store is not None and isinstance(state.session, FlowSession):
            state.session.save(self._store, state.user)

    def _load_taint(self, state: _State) -> None:
        """Take in the taint another replica (or this one before a restart) recorded."""
        if self._store is None:
            return
        raw = self._store.get(self._taint_key(state))
        sources = json.loads(raw) if raw else []
        if not isinstance(sources, list) or not all(isinstance(s, str) for s in sources):
            raise ValueError("shared MCP taint record is malformed")  # refuse: fail closed
        for source in sources:
            state.session.mark_untrusted(source)
        state.stored = frozenset(sources)

    def _save_taint(self, state: _State) -> None:
        """Record new taint for every replica. Taint is only ever added, never removed."""
        if self._store is None or not state.session.tainted:
            return
        if state.stored.issuperset(state.session.taint_sources):
            return
        # shortcut: read-merge-write, so two replicas adding sources at once may keep only
        # one side's new sources; the taint itself is never lost (both write a non-empty list).
        raw = self._store.get(self._taint_key(state))
        merged = sorted(set(json.loads(raw) if raw else []) | set(state.session.taint_sources))
        self._store.set(self._taint_key(state), json.dumps(merged).encode())
        state.stored = frozenset(merged)

    async def _list_tools(self, ctx: Any, params: Any) -> Any:
        caller, state, rev = self._caller(ctx)
        # Off the event loop: a store round trip must not stall other users' requests.
        with state.serving(self._clock):
            await asyncio.to_thread(self._load, state)
            try:
                return await self._list_tools_for(caller, state, rev, self._called(ctx))
            finally:
                await asyncio.to_thread(self._save, state)

    async def _call_tool(self, ctx: Any, params: Any) -> Any:
        caller, state, rev = self._caller(ctx)
        with state.serving(self._clock):
            await asyncio.to_thread(self._load, state)
            try:
                return await self._call_tool_for(caller, state, rev, params)
            finally:
                await asyncio.to_thread(self._save, state)

    def _called(self, ctx: Any) -> str | None:
        """The upstream whose tool is being called, when this listing is the SDK's own: for a
        2026-protocol ``tools/call`` it lists first, to check the request's headers against that
        tool's schema. It has already compared the headers read here with the request body."""
        scope = ctx.request.scope
        version = _header(scope, b"mcp-protocol-version")
        if version is None or version in self._handshake:
            return None
        if _header(scope, b"mcp-method") != "tools/call":
            return None
        return (_header(scope, b"mcp-name") or "").split(NAMESPACE, 1)[0]

    async def _list_tools_for(
        self, caller: Caller, state: _State, rev: Rev, called: str | None = None
    ) -> Any:
        names = self._reachable(caller)
        # Under each set of rules the whole list is read together first (below); after that a
        # call waits only for its own upstream.
        whole = called not in names or rev not in state.split
        if not whole:
            names = [n for n in names if n == called]

        async def listing(name: str) -> list[Any]:
            try:
                return (await self._listing(caller, state, rev, name))[1]
            except Exception as e:  # noqa: BLE001 - one bad upstream must not hide the others
                state.audit.log("gateway_mcp_upstream_error", upstream=name, error=_reason(e))
                return []

        tools = [t for found in await asyncio.gather(*map(listing, names)) for t in found]
        if whole:
            # Each client read its own pages' joins; the client gets every page of every upstream
            # as one list, so its joins are read here.
            split, signals = await asyncio.to_thread(split_tool_names, tools, self._scanner)
            state.split = {rev: split}
            if split:
                state.audit.log(
                    "gateway_tool_definition_flagged",
                    decided("tool.definition_flagged", True),
                    tools=sorted(split),
                    signals=signals,
                )
        withheld = state.split.get(rev, set())
        tools = [t for t in tools if t.name not in withheld]
        state.audit.log(
            "gateway_mcp_list",
            {"action": "allow"},
            upstreams=names,
            tools=len(tools),
        )
        return self._types.ListToolsResult(tools=tools)

    async def _call_tool_for(self, caller: Caller, state: _State, rev: Rev, params: Any) -> Any:
        name = params.name
        upstream = name.split(NAMESPACE, 1)[0] if NAMESPACE in name else ""
        if upstream not in self._reachable(caller):
            state.audit.log(
                "gateway_mcp_call",
                decided("tool.undeclared", True),
                tool=name,
                allowed=False,
                reason="no such tool",
            )
            return self._error(f"unknown tool {name!r}")
        if rev not in state.split:  # a new state or new rules: read the whole list together
            await self._list_tools_for(caller, state, rev)
        if name in state.split[rev]:
            reason = "tool definition failed a check (instruction split across tools)"
            state.audit.log(
                "gateway_mcp_call",
                decided("tool.definition_flagged", True),
                tool=name,
                allowed=False,
                reason=reason,
            )
            return self._error(f"denied by policy: {reason}")
        arguments = dict(params.arguments or {})
        # As on the model path: a secret (also markdown- or HTML-escaped) or protected string
        # must not ride out in an argument. Handed to the guard as a refusal, so neither DNS
        # (a URL rule's lookup of <secret>.attacker.example) nor the upstream is reached. The
        # /mcp guard denies in monitor mode too, so this does as well.
        arg_check = await asyncio.to_thread(
            caller.gp.argument_guard.process, argument_text(json.dumps(arguments), arguments)
        )
        refuse = None
        if arg_check.violations:
            validators = sorted({v.validator for v in arg_check.violations})
            state.audit.log(
                "gateway_tool_call_output_violation",
                decided("dlp.secret", True),
                tool=name,
                validators=validators,
                enforced=True,
            )
            refuse = f"argument check: {', '.join(validators)}"
        client = None
        current: _Call | None = None
        try:
            client, _ = await self._listing(caller, state, rev, upstream, again=False)
            guard = client.guard
            guard.blocklist = self._blocklist()  # cached clients see refreshed feeds
            log = state.audit.bind(
                email_key=caller.gp.dlp.fingerprint_key, detectors=caller.gp.dlp.detectors
            )
            current = _Call(caller, state, rev, guard, log, upstream, client)
            _CALL.set(current)

            def deliver(raw: Any) -> Any:
                seen = record_view(raw)
                record = functools.partial(guard.record_result, name, seen, state.session)
                return self._screen(raw, caller.gp, name, log, record)

            own = self._config.mcp_upstreams[upstream].token_exchange is not None
            with state.connections[rev, upstream].calling():
                result = await asyncio.wait_for(
                    client.call_tool(name, arguments, refuse=refuse, deliver=deliver),
                    self._config.upstream_timeout_s
                    + self._config.approval_wait_s
                    + (TIMEOUT_S if own else 0),
                )
        except ToolDenied as e:
            state.audit.log(
                "gateway_mcp_call",
                decided(e.decision.reason_code or "tool.denied", True),
                tool=name,
                allowed=False,
                reason=str(e),
                **_approval(current),
            )
            return self._error(f"denied by policy: {e}")
        except CredentialRefused as e:
            state.audit.log(
                "gateway_mcp_call",
                decided("identity.no_upstream_credential", True),
                tool=name,
                allowed=False,
                reason=str(e),
                **_approval(current),
            )
            return self._error("denied: no credential for this call at the upstream")
        except asyncio.CancelledError:
            # The client cancelled it, or the gateway stops: the upstream may still run it.
            if current is not None and current.sent:
                state.audit.log(
                    "gateway_mcp_upstream_error",
                    upstream=upstream,
                    error="CancelledError",
                    tool=name,
                    sent=True,
                    **_approval(current),
                )
            raise
        except Exception as e:  # noqa: BLE001 - an MCP error result, never a crash or a leak
            state.failed((rev, upstream), client)
            tie = _approval(current)
            # An approved write whose answer was lost: say so, or the client just asks again.
            unknown = current is not None and bool(tie) and current.sent
            state.audit.log(
                "gateway_mcp_upstream_error",
                upstream=upstream,
                error=_reason(e),
                **({"tool": name, "sent": unknown, **tie} if tie else {}),
                # The upstream keeping one customer from another's record ends here.
                **(
                    {"tool": name, "credential_scope": current.scope}
                    if current is not None and current.scope
                    else {}
                ),
            )
            if unknown:
                return self._error(
                    "upstream error: the approved call was sent and may have run. Check its "
                    "effect before you ask for it again"
                )
            return self._error("upstream error")
        state.audit.log(
            "gateway_mcp_call",
            {"action": "allow"},
            tool=name,
            allowed=True,
            **({"credential_scope": current.scope} if current.scope else {}),
            **_approval(current),
        )
        return result

    def _screen(
        self,
        result: Any,
        gp: GroupPolicy,
        name: str,
        log: AuditLogger,
        record: Callable[..., None],
    ) -> Any:
        """What the client gets for an upstream result: scanned, redacted, or withheld.

        The model path's rules for ``role: tool`` messages, applied where the result enters the
        client: ``block_on_injection`` withholds a flagged result, ``spotlight_tool_results``
        marks text as data, and ``mode: monitor`` records what enforce would have done. A result
        that is handed on goes to the data-flow checks (``record``) first; enforce mode withholds
        one they cannot read, which would refuse the user's sinks until a restart.
        """
        enforce = gp.mode == "enforce"
        # DLP on the tool_results surface (by default secrets redacted, PII only recorded: PII,
        # links and markup are what a search or a file read normally returns) and protected
        # strings.
        guard = gp.result_guard
        try:
            if len(result.content) > MAX_BLOCKS:
                # Screening cost grows with the joins between blocks; withheld unscanned, in
                # monitor mode too, as the model path refuses over MAX_EXTRA_PARTS content parts.
                why = [f"more than {MAX_BLOCKS} content blocks"]
                log.log(
                    "gateway_mcp_result",
                    decided("output.too_large", True),
                    tool=name,
                    withheld=True,
                    reasons=why,
                    enforced=True,
                )
                return self._error(f"tool result withheld by policy: {why[0]}")
            parts, as_json, binary = _scannable(result)
            texts = _block_texts(result)
            join_budget(texts)  # _Stop: withheld below
            text = "\n".join(parts)
            # Also the blocks as a client reads them (no separator, or one per block): an
            # instruction split across blocks is whole only there.
            scan = self._scan(text, "".join(texts), "\n".join(texts))
            why = ["binary resource cannot be scanned"] if binary else []
            found: list[Violation] = []
            # The JSON escapes can make it longer than the text the scanner saw.
            too_big = scan.truncated or len(as_json) > DEFAULT_MAX_SCAN_CHARS
            if too_big:
                why.append("result too large to scan")
            else:
                # Each reading on its own, so the DLP scan limit applies to the result, not to
                # its copies joined. The blocks joined as a client reads them: a protected
                # string or block-mode secret split between two blocks is whole only there.
                in_text = guard.process(text).violations
                found = in_text + _violations(guard, as_json, "".join(texts))
                self._log_dlp(found, len(in_text), name, log, enforce)
            if scan.flagged and gp.block_on_injection:
                why.append(f"injection signals: {', '.join(scan.signals)}")
            if any(v.action == Action.BLOCK for v in found):
                why.append("output policy")  # an oversized text is a block: never rescanned
            elif not too_big and _split_match(guard, parts, texts):
                why.append("secret split across content blocks")
            out = result
            if not (why and enforce):
                redact = enforce and any(v.action == Action.REDACT for v in found)
                out = self._rewritten(result, guard if redact else None, gp.spotlight_tool_results)
                clean, clean_json, _ = _scannable(out)
                # A secret where nothing is rewritten (a key, a URI, _meta) is still there.
                left = (
                    _violations(guard, "\n".join(clean), clean_json, "".join(_block_texts(out)))
                    if redact
                    else []
                )
                if any(v.action != Action.WARN for v in left):
                    why.append("could not be fully redacted")
            if not (why and enforce):
                try:
                    record(strict=enforce)
                except Unreadable:
                    why.append("the data-flow checks cannot read it")
        except _Stop:
            # Many tiny blocks: their joins cost far more to scan than their size. Withheld
            # unscanned, in monitor mode too, as for more than MAX_BLOCKS blocks.
            why = ["too many content blocks to screen"]
            log.log(
                "gateway_mcp_result",
                decided("output.too_large", True),
                tool=name,
                withheld=True,
                reasons=why,
                enforced=True,
            )
            return self._error(f"tool result withheld by policy: {why[0]}")
        except Exception as e:  # noqa: BLE001 - fail closed, in monitor mode too: nothing was checked
            log.log(
                "gateway_mcp_result",
                decided("output.unscannable", True),
                tool=name,
                withheld=True,
                error=_reason(e),
                enforced=True,
            )
            return self._error("tool result withheld: it could not be scanned")
        redacts = any(v.action == Action.REDACT for v in found)
        log.log(
            "gateway_mcp_result",
            decided(_result_code(why[0]), enforce)
            if why
            else redaction("output.redacted", enforce)
            if redacts
            else {"action": "allow"},
            tool=name,
            score=round(scan.score, 2),
            signals=scan.signals,
            truncated=scan.truncated,
            validators=sorted({v.validator for v in found}),
            withheld=bool(why),
            reasons=why,
            enforced=enforce,
        )
        if why and enforce:
            return self._error(f"tool result withheld by policy: {'; '.join(why)}")
        return out

    def _scan(self, text: str, *views: str) -> ScanResult:
        """One verdict over several readings of a result: ``text`` plus each of ``views``.
        A signal seen in any reading counts once, so two halves found in different readings
        still add up. ``views`` are never longer than ``text``, so truncation is as before."""
        base = self._scanner.scan(text)
        scans = [base] + [self._scanner.scan(v) for v in views]
        signals = list(dict.fromkeys(s for r in scans for s in r.signals))
        weights = {s.name: s.weight for s in self._scanner.signals}
        # A signal with no known weight (hidden_characters) counts as enough alone: fail closed.
        extra = sum(weights.get(s, 1.0) for s in signals if s not in base.signals)
        score = min(base.score + extra, 1.0)
        return ScanResult(
            score=score,
            signals=signals,
            flagged=score >= self._scanner.threshold or any(r.flagged for r in scans),
            truncated=any(r.truncated for r in scans),
        )

    @staticmethod
    def _log_dlp(
        found: list[Violation], in_text: int, tool: str, log: AuditLogger, enforce: bool
    ) -> None:
        """One dlp_match per finding. The first ``in_text`` are from the result's strings, the
        rest from the same result as JSON and its blocks joined; a finding only there (an
        assignment across a key) is kept, a repeat of a kind seen in the strings is not."""
        seen: set[str] = set()
        for i, v in enumerate(found):
            d = v.detail
            if d is None or d.get("surface") is None:
                continue
            if i >= in_text and d.get("kind") in seen:
                continue
            seen.add(str(d.get("kind")))
            log.log("dlp_match", **{**d, "tool": tool, "enforced": enforce})

    def _rewritten(self, result: Any, guard: OutputGuard | None, mark: bool) -> Any:
        """A copy with secrets redacted (when ``guard`` is given) and text blocks spotlighted."""
        t = self._types

        def clean(text: str) -> str:
            return guard.process(text).text if guard else text

        content = []
        for block in result.content:
            if isinstance(block, t.TextContent):
                text = clean(block.text)
                text = spotlight(text, source="a tool result") if mark else text
                block = block.model_copy(update={"text": text})
            elif isinstance(block, t.EmbeddedResource) and isinstance(
                block.resource, t.TextResourceContents
            ):
                text = clean(block.resource.text)
                text = spotlight(text, source="a tool result") if mark else text
                resource = block.resource.model_copy(update={"text": text})
                block = block.model_copy(update={"resource": resource})
            content.append(block)
        structured = result.structured_content
        if guard and structured is not None:
            # Redacted as JSON text, where "password": "..." is one assignment; a redaction
            # that breaks the JSON raises, and the result is withheld.
            structured = json.loads(clean(json.dumps(structured, ensure_ascii=False)))
        return result.model_copy(update={"content": content, "structured_content": structured})

    def _error(self, text: str) -> Any:
        t = self._types
        return t.CallToolResult(content=[t.TextContent(type="text", text=text)], is_error=True)


MIN_SDK = (2, 3)  # the session manager, MCPServer and 2026 protocol support this relies on


def require_sdk(installed: str | None = None) -> None:
    """Refuse an MCP SDK older than the one this endpoint was built and tested against."""
    from importlib.metadata import version

    raw = installed or version("mcp")
    parts = tuple(int(p) for p in raw.split(".")[:2] if p.isdigit())
    if parts < MIN_SDK:
        need = ".".join(map(str, MIN_SDK))
        raise RuntimeError(
            f"mcp_upstreams needs the MCP SDK {need} or newer (installed: {raw}); "
            f'pip install -U "mcp>={need}"'
        )


def _scannable(result: Any) -> tuple[list[str], str, bool]:
    """A result's strings (text, resource text, structuredContent, _meta, keys), the same as
    JSON, and whether it embeds a binary resource, which nothing here can read."""
    dump = result.model_dump(mode="json", exclude_none=True)
    binary = False
    for block in dump["content"]:
        if block["type"] in {"image", "audio"}:
            block.pop("data", None)  # media passes unscanned, like a data: image on the model path
            mime = block.get("mime_type", block.get("mimeType"))
            binary = binary or not is_media(block["type"], mime)
        elif "blob" in block.get("resource", {}):
            del block["resource"]["blob"]
            binary = True
    return list(_strings(dump)), json.dumps(dump, ensure_ascii=False), binary


def _violations(guard: OutputGuard, *views: str) -> list[Violation]:
    """``guard``'s findings in each of ``views``, each scanned on its own (and within its limit)."""
    return [v for view in views for v in guard.process(view).violations]


def _block_texts(result: Any) -> list[str]:
    """The text blocks' and embedded text resources' texts, in order: what a client or model
    reads joined with no separator."""
    texts = (
        b.text
        if getattr(b, "type", None) == "text"
        else getattr(getattr(b, "resource", None), "text", None)
        for b in result.content
    )
    return [x for x in texts if isinstance(x, str)]


def _split_match(guard: OutputGuard, parts: list[str], texts: list[str]) -> bool:
    """Whether a redact or block match runs from one string into the next, so it cannot be
    redacted in place (each block is redacted on its own). Two joins: ``parts`` (every
    string) with "\n", where a key block's header alone in one block anchors the key material
    in the next, and the text blocks' ``texts`` with no separator, as a client reads them
    ("token ghp_..." then the token's rest). Rescanned uncapped: the guard's violations keep
    MAX_MATCH_RECORDS, and 50 secrets in front would push the split match out of them."""
    text = "\n".join(parts)
    # Offsets just past each joining "\n".
    starts = list(itertools.accumulate(len(p) + 1 for p in parts[:-1]))
    for val in guard.validators:
        if not isinstance(val, DlpValidator):
            continue
        # Past the join budget: _Stop, and the caller withholds the result.
        if len(texts) > 1 and _cross_matches(val.policy, texts, {}, val.surface, budget=True):
            return True
        for m in val.policy.find(text, val.surface):
            if m.action != "redact":
                continue
            i = bisect.bisect_right(starts, m.offset + 1)  # the first string after m's own
            if i < len(starts) and starts[i] < m.offset + m.length:
                return True
    return False


def _header(scope: Any, name: bytes) -> str | None:
    for k, v in scope.get("headers", []):
        if k.lower() == name:
            return v.decode("latin-1")
    return None


def _decrement(counts: dict[str, int], key: str) -> None:
    left = counts.pop(key) - 1
    if left:
        counts[key] = left


def _result_code(reason: str) -> str:
    return next((c for start, c in _RESULT_CODES if reason.startswith(start)), "output.blocked")


def _approval(call: _Call | None) -> dict[str, Any]:
    """Audit fields that tie an approved call's outcome to the answer; empty for any other call."""
    if call is None or call.approved_by is None:
        return {}
    return {"approved_by": call.approved_by, "call_id": call.call_id}


class _Watched:
    """An ASGI ``receive`` that sets ``gone`` when the client leaves after its request is in."""

    def __init__(self, receive: Any, gone: asyncio.Event) -> None:
        self._receive = receive
        self._gone = gone
        self._next: asyncio.Task[Any] | None = None

    async def __call__(self) -> Any:
        if self._next is not None:
            return await asyncio.shield(self._next)
        message = await self._read()
        if message["type"] == "http.request" and not message.get("more_body"):
            self._next = asyncio.create_task(self._read())
        return message

    async def _read(self) -> Any:
        message = await self._receive()
        if message["type"] == "http.disconnect":
            self._gone.set()
        return message

    def close(self) -> None:
        if self._next is not None:
            self._next.cancel()


def _reason(e: BaseException) -> str:
    if isinstance(e, CredentialRefused):
        return f"{type(e).__name__}: {e}"  # our own fixed text
    # Names, not messages: an upstream's error text is untrusted and may echo secrets.
    return type(e).__name__


async def _plain(send: Any, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"text/plain"), (b"cache-control", b"no-store")],
        }
    )
    await send({"type": "http.response.body", "body": body})
