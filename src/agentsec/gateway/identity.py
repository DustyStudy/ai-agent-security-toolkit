"""Who a gateway request is from: the proxy assertion (``proxy_jwt``), trusted identity headers
(``header``, ``mtls``), the header secret, and the client address checks.

Imports only leaf modules of :mod:`agentsec.gateway.app` (never the package itself), which
imports this module.
"""

from __future__ import annotations

import asyncio
import functools
import hmac
import ipaddress
import math
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from agentsec.gateway.app.common import LOG as _LOG
from agentsec.gateway.app.common import HttpError, Scope
from agentsec.gateway.app.limits import _budget_key
from agentsec.gateway.app.upstream import KEY_CHARS as _KEY_CHARS
from agentsec.gateway.config import ConfigError, GatewayConfig, startup_secret
from agentsec.gateway.proxy_jwt import ProxyJwtVerifier, TokenRejected
from agentsec.middleware.audit import AuditLogger
from agentsec.types import decided

if TYPE_CHECKING:
    from agentsec.gateway.app.limits import AuditBudget as _AuditBudget
    from agentsec.state import StateStore

# header mode with identity.header_secret: the sidecar sends the secret in this header, so a
# loopback peer without it (kubectl port-forward, another container) cannot name users.
PROXY_SECRET_HEADER = "x-agentsec-proxy-secret"  # noqa: S105 - a header name
MIN_HEADER_SECRET_CHARS = 32
MIN_HEADER_SECRET_DISTINCT = 8  # openssl rand -hex 32 has 16 of 16 almost always, 12+ always
MIN_HEADER_SECRET_BITS = 128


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


client_allowed = _client_allowed


def _peer(scope: Scope) -> str | None:
    client = scope.get("client")
    return str(client[0]) if client else None


peer = _peer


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


def check_identity(config: GatewayConfig) -> None:
    """The identity part of the start-up checks: ConfigError for any ``serve`` would refuse."""
    if header_secret(config) is None and config.identity_mode == "header":
        # 1.0: no silent fallback to plain headers that any loopback peer can forge.
        raise ConfigError(
            "identity.mode is header (the default before 1.0) without identity.header_secret: "
            "any loopback peer (kubectl port-forward, another container) could name any user. "
            "Use identity.mode: proxy_jwt or mtls, or set identity.header_secret: env:NAME "
            "(the sidecar sends it in X-Agentsec-Proxy-Secret); see changelog 1.0 upgrade notes"
        )


def load_header_secret(config: GatewayConfig) -> bytes | None:
    """:func:`header_secret` at gateway start, with a warning when header mode has none."""
    secret = header_secret(config)
    if secret is None and config.identity_mode == "header":
        _LOG.warning(
            "identity mode header without identity.header_secret: every loopback peer can "
            "name any user, including `kubectl port-forward` to this pod and any other "
            "container in it. Starting only because Gateway(config, "
            "allow_unprotected_header_identity=True) was passed. Set "
            "identity.header_secret (the sidecar sends it in X-Agentsec-Proxy-Secret), or use "
            "proxy_jwt or mtls"
        )
    return secret


def proxy_jwt_verifier(
    config: GatewayConfig, jwks_fetch: Callable[[str], dict[str, Any]]
) -> ProxyJwtVerifier | None:
    """The proxy assertion verifier for ``identity.mode: proxy_jwt``, else None."""
    if config.proxy_jwt is None:
        return None
    verifier = ProxyJwtVerifier(config.proxy_jwt, fetch=jwks_fetch)
    if config.proxy_jwt.replay_cache:
        from agentsec.state import open_store

        if config.state_url.startswith("memory:"):
            _LOG.warning(
                "identity.proxy_jwt.replay_cache with state.url memory:// remembers tokens in "
                "this process only: a second replica accepts a token the first already used. "
                "Set state.url (or AGENTSEC_STATE_URL) to a shared sqlite:// or redis:// store"
            )
        verifier.use_store(open_store(config.state_url, "gateway"))
    return verifier


class IdentityMixin:
    """The request identity steps of :class:`~agentsec.gateway.app.Gateway`."""

    # Set up by the gateway's constructor.
    config: GatewayConfig
    _audit: AuditLogger
    _proxy_jwt: ProxyJwtVerifier | None
    _header_secret: bytes | None
    _auth_slots: asyncio.Semaphore
    _limited_auth_slots: asyncio.Semaphore
    _control_pool: ThreadPoolExecutor
    _preauth_audit: _AuditBudget
    _refused_audit: _AuditBudget

    if TYPE_CHECKING:  # defined by the gateway core

        @staticmethod
        async def _off_loop(
            pool: ThreadPoolExecutor, fn: Callable[..., Any], *args: Any
        ) -> Any: ...

        def _log_rejection(
            self, e: HttpError, request_id: str, user: str | None, peer: str | None
        ) -> None: ...

    def _log_auth_failed(self, request_id: str, reason: str, peer: str | None) -> None:
        if self._preauth_audit.allow(peer or ""):
            self._audit.log(
                "gateway_auth_failed",
                decided("identity.unauthenticated", True),
                request_id=request_id,
                reason=reason,
                peer=peer,
            )

    def use_auth_failure_store(self, store: StateStore) -> None:
        """Where failed authentications are counted per client address (``state.url``)."""
        self._auth_failures = store

    def _auth_failure_store(self) -> StateStore | None:
        if self.config.auth_failures_per_min <= 0:
            return None
        store: StateStore | None = getattr(self, "_auth_failures", None)
        if store is None:
            from agentsec.state import open_store

            store = self._auth_failures = open_store(self.config.state_url, "gateway")
        return store

    async def _identify(self, scope: Scope, request_id: str) -> tuple[str, tuple[str, ...]]:
        """``(user, groups)``, after the per-address limit on failed authentication."""
        # A peer that already proved it is the identity source (header mode: loopback with the
        # header secret; mtls: an allowed client certificate) is not limited: a port-forward
        # client shares the sidecar's loopback address and must not 429 it. Unproven peers are.
        proven = self._proxy_jwt is None and self._header_source_ok(scope)
        store = None if proven else self._auth_failure_store()
        # Fixed one-minute windows: a key per address (IPv6: per /64, since one host can take any
        # address in it) and minute, gone a minute later.
        key = f"authfail:{_budget_key(_peer(scope) or '-')}:{int(time.time() // 60)}"
        limited = HttpError(
            429, "too many failed authentications", "auth_rate_limited", retry_after=60
        )
        over = False
        # Off the event loop: a slow Redis or a locked sqlite file must not stall every request.
        if store is not None:
            failures = await self._off_loop(self._control_pool, store.get, key)
            over = int(failures or 0) >= self.config.auth_failures_per_min
        # In proxy_jwt mode the peer is normally the proxy every user shares, and only the
        # assertion tells them apart: over the limit it is still verified, in a few slots of its
        # own so that a flood cannot take those of other addresses. A request whose assertion
        # fails, or that finds no such slot free, gets the 429.
        slots = self._limited_auth_slots if over else self._auth_slots
        if over and (self._proxy_jwt is None or slots.locked()):
            raise limited
        try:
            return await self._identify_unlimited(scope, request_id, slots)
        except HttpError as e:
            if store is not None and e.status == 401:
                if over:
                    raise limited from None
                await self._off_loop(self._control_pool, functools.partial(store.incr, key, ttl=60))
            raise

    async def _identify_unlimited(
        self, scope: Scope, request_id: str, slots: asyncio.Semaphore
    ) -> tuple[str, tuple[str, ...]]:
        """``(user, groups)`` as the identity-aware proxy asserted them. Raises HttpError."""
        if self._proxy_jwt is not None:
            # Unauthenticated work is bounded before any per-user limiter can apply: a flood of
            # bad assertions gets 503s instead of queueing up the worker threads.
            if slots.locked():
                raise HttpError(503, "busy", "busy")
            async with slots:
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

    @staticmethod
    def _assertion(verifier: ProxyJwtVerifier, scope: Scope) -> tuple[bool, str]:
        """Whether the proxy's header is there, and the one token in it ("" if not just one)."""
        name = verifier.settings.header.encode()
        values = [v for k, v in scope.get("headers", []) if k.lower() == name]
        # One assertion only: proxies and apps disagree on which of two wins.
        token = values[0].decode("latin-1").strip() if len(values) == 1 else ""
        if name == b"authorization":
            scheme, _, token = token.partition(" ")
            token = token.strip() if scheme.lower() == "bearer" else ""
        return bool(values), token

    def _from_proxy_jwt(
        self, verifier: ProxyJwtVerifier, scope: Scope, request_id: str
    ) -> tuple[str, tuple[str, ...]]:
        present, token = self._assertion(verifier, scope)
        try:
            if not token:
                raise TokenRejected("no single proxy assertion")
            return verifier.verify(token)
        except TokenRejected:
            # A fixed reason: the verifier's message can quote the token's own header (alg).
            reason = "proxy assertion rejected" if present else "no proxy assertion"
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
