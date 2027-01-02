"""The gateway's construction, policy reloads, audit records and HTTP responses."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import json
import re
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentsec import plugins, profiles
from agentsec.gateway.app import common  # MAX_CONCURRENT_UPSTREAM: one patch point
from agentsec.gateway.app.common import (
    _LOG,
    AUDIT_KEEP_FIELDS,
    MAX_CONCURRENT_AUTH,
    MAX_CONCURRENT_AUTH_LIMITED,
    PREAUTH_AUDIT_BURST,
    PREAUTH_AUDIT_PER_MIN,
    HttpError,
    Receive,
    Scope,
    Send,
    StreamTransport,
    Transport,
)
from agentsec.gateway.app.limits import _AuditBudget, _Limiter, _SharedBudget, _TokenBudget
from agentsec.gateway.app.startup import monitor_modes
from agentsec.gateway.app.upstream import http_stream_transport, http_transport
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
    loopback_hosts,
    resolve_secret,
    siem_headers,
    siem_sink,
    unpinned,
)
from agentsec.gateway.feeds import FeedSet
from agentsec.gateway.identity import check_identity, load_header_secret, proxy_jwt_verifier
from agentsec.gateway.metrics import CountingSink, Metrics
from agentsec.gateway.names import owner_key
from agentsec.gateway.policyset import GroupPolicy, PolicySet
from agentsec.gateway.proxy_jwt import fetch_jwks
from agentsec.gateway.shared import Limited, SharedState, SharedStateError
from agentsec.integrations.litellm_policy import (
    MAX_CHECK_S,
)
from agentsec.middleware import redact as redact_rules
from agentsec.middleware.anchor import Anchoring
from agentsec.middleware.audit import (
    AuditLogger,
    AuditSink,
    FileSink,
    TeeSink,
    log_unkeyed_start,
)
from agentsec.middleware.classifier import build_scanner
from agentsec.middleware.risk import RiskWindow
from agentsec.middleware.siem import BackgroundSink, CefFileSink
from agentsec.sandbox.approvers import WebhookApprover
from agentsec.sandbox.blocklist import Blocklist
from agentsec.sandbox.policy_hook import HttpPolicyHook
from agentsec.state import StateStore, open_store
from agentsec.types import decided

# gateway_rejected codes that carry no decision: capacity and upstream failures, and refusals
# whose own record (gateway_input_blocked, gateway_outbound_blocked) already says block.
_UNDECIDED = frozenset(
    {
        "busy",
        "upstream_error",
        "upstream_rate_limited",
        "upstream_timeout",
        "assistant_prefill",
        "input_blocked",
        "outbound_blocked",
        "too_many_parts",
    }
)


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


class _GatewayCore:
    """The gateway's state and the helpers every request stage uses."""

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
        allow_unprotected_header_identity: bool = False,
    ) -> None:
        # 1.0: header mode without identity.header_secret lets any loopback peer name any user.
        # Refused here as in `agentsec serve`, before anything is opened; the keyword is for
        # embedders that listen on a Unix socket or check the peer themselves.
        if not allow_unprotected_header_identity:
            check_identity(config)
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
            longest += config.approval_wait_s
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
        storage_probe: Callable[[], bool] | None = None
        if sink is None:
            # Created owner-only (POSIX; Windows uses the folder's ACL).
            try:
                sink = FileSink(
                    config.audit_file,
                    fsync=config.audit_fsync or None,
                    mode=0o600,
                    max_bytes=config.audit_max_bytes,
                    max_total_bytes=config.audit_max_total_bytes,
                )
            except ValueError as e:
                raise ConfigError(f"audit: {e}") from None
            self._audit_probe = sink.check_writable
            storage_probe = sink.storage_low
            log = sink.path
            named: Counter[tuple[str, ...]] = Counter()

            def feed(target: Any, *name: str) -> BackgroundSink:
                """A worker thread's feed: a slow SIEM never holds a request. Its cursor, beside
                the audit file, is named by a hash: a SIEM URL may hold a token."""
                named[name] += 1  # the same feed twice: a cursor each
                feed_id = hashlib.sha256(repr((*name, named[name])).encode()).hexdigest()[:16]
                return BackgroundSink(
                    target, journal=log, cursor=log.with_name(f"{log.name}.{feed_id}.cursor")
                )

            if config.cef_file:
                # The hash-chained file is the record; CEF is a copy for the SIEM. Opened here,
                # so a path that cannot be written stops the start.
                delivery.append(feed(CefFileSink(config.cef_file), "cef_file", config.cef_file))
            try:
                targets = [(siem_sink(t, siem_headers(t)), t) for t in config.siem]
            except ValueError as e:  # a secret that is not a header value; never named
                raise ConfigError(f"audit.siem: {e}") from None
            delivery += [feed(target, "siem", t.url, t.format) for target, t in targets]
            # Plugin sinks are copies, like the SIEM feeds: the chained file stays the record.
            try:
                found = plugins.load("agentsec.sinks", config.sink_plugins)
            except plugins.PluginError as e:
                raise ConfigError(f"plugins: {e}") from None
            delivery += [feed(plugins.instance(o), "plugin", name) for name, o in found.items()]
            if delivery:
                sink = TeeSink(sink, *delivery)
        self.metrics = Metrics()
        self.metrics.delivery = delivery
        self.metrics.storage_probe = storage_probe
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
        if isinstance(self._audit.anchoring, Anchoring):
            self._audit.anchoring.background = True  # no request waits for S3; close() anchors
        head = self._audit._head
        for sent in delivery:  # nothing is written, so nothing is read back, before this
            sent.hmac_key = lambda: head.secret
            try:
                sent.open_cursor(head.seq - 1, head.prev_hash)
            except OSError as e:
                raise ConfigError(
                    f"audit ({config.audit_file}): cannot write a SIEM feed's cursor beside it "
                    f"({type(e).__name__}); without one a restart would skip records that wait"
                ) from None
        if self._audit_probe is not None:  # the audit file (not a sink passed in code)
            log_unkeyed_start(self._audit, component="gateway")
        try:
            profiles.require_allowed(
                config.profile,
                modes=monitor_modes(config.policies),
                audit=self._audit,
                component="gateway",
            )
        except profiles.MonitorNotAllowed as e:
            raise ConfigError(str(e)) from None
        # header mode: the shared secret a sidecar proves itself with; read once, here.
        self._header_secret = load_header_secret(config)
        self._policies = config.policies
        self._reload_lock = threading.Lock()
        self._reload_clock = clock
        self._next_reload = clock() + (config.bundle.reload_interval_s if config.bundle else 0)
        # None: the first due check does a full load. The files may have changed between
        # load_config and here, so a fingerprint taken now could describe another bundle.
        self._bundle_seen: str | None = None
        self._last_reject: str | None = None
        self._scanner = build_scanner(profile=config.profile)
        self._proxy_jwt = proxy_jwt_verifier(config, jwks_fetch)
        self._auth_slots = asyncio.Semaphore(MAX_CONCURRENT_AUTH)
        self._limited_auth_slots = asyncio.Semaphore(MAX_CONCURRENT_AUTH_LIMITED)
        self._limiter = _Limiter(config.requests_per_min, config.concurrent_requests, clock)
        self._budget: _TokenBudget | _SharedBudget | None = None
        if config.tokens_per_user_per_day is not None:
            self._budget = (
                _TokenBudget(config.tokens_per_user_per_day, clock)
                if self._shared is None
                else _SharedBudget(self._shared, config.tokens_per_user_per_day)
            )
        # state.url, else AGENTSEC_STATE_URL (sqlite:/// or redis://): MCP taint and the risk
        # window are shared by every replica and survive a restart. memory://: per process.
        state_url = config.state_url
        self._state: StateStore | None = (
            None if state_url.startswith("memory:") else open_store(state_url, "gateway")
        )
        if self._state is None and (config.risk is not None or config.mcp_upstreams):
            _LOG.warning(
                "state: memory:// keeps MCP taint and the risk window per process; a restart "
                "or another replica starts clean. Set state.url (or AGENTSEC_STATE_URL) to "
                "share them."
            )
        self._risk = (
            None
            if config.risk is None
            else RiskWindow(
                **config.risk,
                clock=clock if self._state is None else wall_clock,
                key=owner_key,
                store=self._state,
            )
        )
        self._preauth_audit = _AuditBudget(PREAUTH_AUDIT_BURST, PREAUTH_AUDIT_PER_MIN, clock)
        self._refused_audit = _AuditBudget(
            PREAUTH_AUDIT_BURST,
            PREAUTH_AUDIT_PER_MIN,
            clock,
            what="refused-identity",
            first_bypasses_total=True,
        )
        # The rejections the limiter cannot bound: a 429, and a 503 from before any limit counted.
        # A user looping on one would write a record per request. Their own buckets, so a flood
        # cannot spend the refusal budget.
        self._limited_audit = _AuditBudget(
            PREAUTH_AUDIT_BURST,
            PREAUTH_AUDIT_PER_MIN,
            clock,
            what="rejected-request",
            first_bypasses_total=True,
        )
        # Two pools, so slow generations cannot starve auth and policy lookups of threads. A
        # request holds at most one upstream thread, and _upstream_active (event loop only) keeps
        # requests within the pool, so nothing queues there.
        self._upstream_pool = ThreadPoolExecutor(
            common.MAX_CONCURRENT_UPSTREAM, thread_name_prefix="agentsec-upstream"
        )
        self._upstream_active = 0
        # Auth holds at most MAX_CONCURRENT_AUTH + MAX_CONCURRENT_AUTH_LIMITED of these; the rest
        # serve policy and limits.
        self._control_pool = ThreadPoolExecutor(
            2 * MAX_CONCURRENT_AUTH + MAX_CONCURRENT_AUTH_LIMITED,
            thread_name_prefix="agentsec-control",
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
        self._approver = self._build_approver()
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
                store=self._state,
                approver=self._approver,
                current=self._group_policy,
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
            approvals=config.approvals is not None,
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
                try:
                    # The start-up gate again: a bundle must not turn off blocking unconsented.
                    profiles.require_allowed(
                        self.config.profile, modes=monitor_modes(new), component="gateway"
                    )
                except profiles.MonitorNotAllowed as e:
                    raise BundleError(str(e)) from None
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
            # Consent was checked above; this writes profile_downgrade when it was needed.
            profiles.require_allowed(
                self.config.profile,
                modes=monitor_modes(new),
                audit=self._audit,
                component="gateway",
            )
            self._audit.log(
                "gateway_bundle_loaded",
                policy_rev=new.revision,
                groups=[g.group for g in new.groups],
                modes={g.group: g.mode for g in new.groups},
                tool_profiles={g.group: g.policy.profile for g in new.groups},
                unpinned_mcp_upstreams=missing,
            )
            self._log_allow_expiry(new)
        finally:
            self._reload_lock.release()

    def _build_approver(self) -> WebhookApprover | None:
        """The listener that answers approval links; anything wrong with it refuses startup."""
        a = self.config.approvals
        if a is None:
            return None
        try:
            return WebhookApprover(
                resolve_secret(a.webhook_ref),
                public_url=a.public_url,
                kind=a.kind,
                listen=(a.host, a.port),
                timeout_s=a.timeout_s,
                identity=a.identity,
                approvers=a.approvers,
                per_call=True,
            )
        except (ValueError, OSError) as e:
            raise ConfigError(f"approvals: {e}") from None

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
        gp: GroupPolicy, request_id: str, top: dict[str, Any] | None = None, /, **data: Any,
    ) -> None:  # fmt: skip
        """The record of a request that is not a chat completion, shaped like gateway_request."""
        key = gp.dlp.fingerprint_key
        self._audit.bind(
            actor=user, session_id=request_id, email_key=key, detectors=gp.dlp.detectors
        ).log(
            event,
            top,
            groups=list(groups),
            policy_group=gp.group,
            policy_rev=policies.revision,
            mode=gp.mode,
            **data,
        )

    def _log_rejection(
        self, e: HttpError, request_id: str, user: str | None, peer: str | None
    ) -> None:
        # A refused user is recorded (within a budget where the limiter bounds nothing); an
        # unidentified peer only within its budget.
        if user is None and not self._preauth_audit.allow(peer or ""):
            return
        if (
            e.code
            in ("rate_limited", "risk_limited", "shared_state_unavailable", "replica_lease_lost")
            and user is not None
            and not self._limited_audit.allow(user)
        ):
            return
        undecided = e.code in _UNDECIDED or not e.refused
        top = None if undecided else decided(f"gateway.{e.code}", True)
        try:
            self._audit.bind(actor=user).log(
                "gateway_rejected",
                top,
                request_id=request_id,
                status=e.status,
                code=e.code,
                peer=peer,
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
                "gateway_error",
                decided("gateway.internal_error", True),
                request_id=request_id,
                error=type(e).__name__,
                peer=peer,
            )
        except Exception:  # noqa: BLE001 - best effort; the audit file may be what failed
            _LOG.warning("could not audit a failed request", exc_info=True)

    async def _read_body(self, receive: Receive) -> bytes:
        chunks, size, limit = [], 0, self.config.max_body_bytes
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                raise HttpError(400, "client disconnected", "bad_request", refused=False)
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > limit:
                raise HttpError(413, "request body too large", "body_too_large")
            chunks.append(chunk)
            if not message.get("more_body"):
                return b"".join(chunks)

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
        if e.close:
            extra.append((b"connection", b"close"))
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


_HOST = re.compile(r"(\[[^\]]*\]|[^:]*)(:[0-9]*)?")  # a name or [IPv6], then an optional port


def _check_framing(scope: Scope) -> None:
    """Refuse Transfer-Encoding with Content-Length: a proxy in front may have framed the body by
    the other one, so what follows on the connection may be a smuggled request (RFC 9112 6.1).
    h11 lets Transfer-Encoding win and keeps the connection open."""
    names = {k.lower() for k, _ in scope.get("headers", [])}
    if names >= {b"transfer-encoding", b"content-length"}:
        raise HttpError(400, "ambiguous body framing", "ambiguous_framing", close=True)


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
