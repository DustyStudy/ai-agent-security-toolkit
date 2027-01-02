"""Strict loader for the gateway's YAML config. Unknown keys and unsafe settings are errors."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import os
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agentsec import plugins, profiles
from agentsec.gateway.feeds import EgressSettings, FeedConfig
from agentsec.gateway.policyset import (
    ANY_GROUP,
    PolicySet,
    default_mode,
    enforced_profile,
    group_policy,
    mcp_tool_policy,
    stream_settings,
    tool_policy,
)
from agentsec.gateway.proxy_jwt import REFRESH_COOLDOWN_S, SUPPORTED_ALGORITHMS, ProxyJwtSettings
from agentsec.middleware.dlp import DlpConfigError, DlpPolicy
from agentsec.middleware.risk import RiskWindow
from agentsec.sandbox.policy import load_yaml_strict
from agentsec.state import StateError
from agentsec.state import default_url as default_state_url
from agentsec.state import redis_url as _state_redis_url
from agentsec.state.sqlite import path_of


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Upstream:
    name: str  # what clients put in "model"
    url: str  # base URL ending before /chat/completions, e.g. https://models.internal/v1
    model: str  # the model name the upstream expects
    api_key_ref: str | None = None  # "env:NAME" or "file:/path"; never a literal
    outbound_on_secret: str = "off"  # noqa: S105  # off | block | redact: secrets in the request sent here
    outbound_on_pii: str = (
        "off"  # off | block | redact: PII in the request sent here; off: group dlp
    )

    def api_key(self) -> str | None:
        """Resolved on every call, so a rotated secret file is picked up without a restart."""
        return resolve_secret(self.api_key_ref) if self.api_key_ref else None


@dataclass(frozen=True)
class TokenExchangeSettings:
    """Trade the caller's assertion for a token per request (agentsec.gateway.token_exchange)."""

    url: str  # the token endpoint
    client_id: str
    client_secret_ref: str  # "env:NAME" or "file:/path"
    scope: str  # for listing the tools, and for a tool with no entry in tool_scopes
    audience: str | None = None
    resource: str | None = None
    subject_token_type: str = "jwt"  # noqa: S105  # jwt | access_token | id_token
    tool_scopes: dict[str, str] = field(default_factory=dict)  # the upstream's tool name -> scope


@dataclass(frozen=True)
class McpUpstream:
    name: str  # tools appear to clients as "<name>__<tool>"
    url: str  # the upstream's streamable HTTP endpoint, e.g. https://mcp-jira.internal/mcp
    auth_ref: str | None = None  # "env:NAME" or "file:/path": sent as a bearer token
    token_exchange: TokenExchangeSettings | None = None  # set: a token per caller, not auth_ref

    def auth(self) -> str | None:
        return resolve_secret(self.auth_ref) if self.auth_ref else None


@dataclass(frozen=True)
class BundleSettings:
    dir: str
    public_key: Any  # Ed25519PublicKey
    min_revision: int = 0  # refuse older bundles, also across restarts
    reload_interval_s: float = 10.0  # 0: never reload
    state_file: str | None = None  # highest accepted revision, so a restart cannot roll back


@dataclass(frozen=True)
class GatewayConfig:
    policies: PolicySet  # what is enforced at startup; a bundle may replace it on reload
    upstreams: dict[str, Upstream]
    audit_file: str
    # header: plain identity headers, from a loopback peer only (a sidecar auth proxy).
    # proxy_jwt: the proxy's signed assertion, checked against its JWKS, from any peer.
    # mtls: identity headers on a connection whose client certificate (the proxy's) verified.
    identity_mode: str = "header"
    user_header: str = "x-auth-request-user"
    groups_header: str = "x-auth-request-groups"
    allowed_groups: tuple[str, ...] = ()  # empty: any authenticated user
    proxy_jwt: ProxyJwtSettings | None = None
    mtls_ca_file: str | None = None  # CA that signs the proxy's client certificate
    mtls_allowed_cns: tuple[str, ...] = ()  # client certificate common names accepted
    # header mode: env:/file: reference to a secret the sidecar sends in PROXY_SECRET_HEADER.
    # Without it any loopback peer names users, `kubectl port-forward` included.
    header_secret_ref: str | None = None
    host: str = "127.0.0.1"
    port: int = 8443
    tls_cert_file: str | None = None
    tls_key_file: str | None = None
    tls_terminated_by_proxy: bool = False
    # Host header names (no port) the main listener accepts. Empty: the loopback names when host is
    # loopback, otherwise the configuration must supply explicit names.
    allowed_hosts: tuple[str, ...] = ()
    allowed_origins: tuple[str, ...] = ()  # an Origin header outside this list is refused
    # Peer addresses the main listener serves. Empty: any address (identity still applies).
    allowed_clients: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    admin_port: int | None = None  # set: /metrics and /readyz on admin_host:admin_port
    admin_host: str = "127.0.0.1"
    bundle: BundleSettings | None = None  # set: policies come from a signed bundle
    log_content: bool = False
    cef_file: str | None = None
    siem: tuple[SiemTarget, ...] = ()  # live audit feeds, delivered in the background
    max_body_bytes: int = 1024 * 1024
    max_response_bytes: int = 5 * 1024 * 1024
    max_tokens_cap: int = 4096
    tokens_per_user_per_day: int | None = None  # set: model tokens a user may use per 24 hours
    upstream_timeout_s: float = 120.0
    requests_per_min: int = 60
    concurrent_requests: int = 4
    body_timeout_s: float = 30.0
    # Outbound DLP check of a request: this plus dlp_check_s_per_char per body byte, at most
    # 240 s (LiteLLM's agentsec_check_timeout_s formula); past it, a 503.
    dlp_check_timeout_s: float = 10.0
    dlp_check_s_per_char: float = 200e-6
    max_connections: int = 1000  # open connections and requests in flight; above it, 503
    header_timeout_s: float = 10.0  # a connection must send a whole request head within this
    shutdown_timeout_s: float = 30.0  # on SIGTERM, how long requests in flight may finish
    mcp_upstreams: dict[str, McpUpstream] = field(default_factory=dict)
    mcp_session_idle_s: float = 3600.0
    mcp_require_pins: bool = False  # set: every mcp_upstream needs reviewed pins, or no start
    egress: EgressSettings | None = None  # set: URL arguments are checked against signed feeds
    policy_hook: PolicyHookSettings | None = None  # set: an external service vets each tool call
    approvals: ApprovalSettings | None = None  # set: a person answers /mcp calls that ask
    # set: RiskWindow arguments (flagged requests per user over a rolling window)
    risk: dict[str, Any] | None = None
    # This process's name among replicas: its audit chain id and the {replica_id} in audit.file.
    replica_id: str = "local"
    shared_state: SharedStateSettings | None = None  # set: limits are shared through Redis
    # state.url, else AGENTSEC_STATE_URL: jti replay cache, auth failure limit, MCP taint, risk
    state_url: str = field(default="memory://", repr=False)  # may hold a Redis password
    auth_failures_per_min: int = 60  # failed authentications per client address a minute; 0: off
    audit_fsync: bool = False
    # None: AGENTSEC_AUDIT_MAX_BYTES and _MAX_TOTAL_BYTES, else no limit
    audit_max_bytes: int | None = None
    audit_max_total_bytes: int | None = None
    # agentsec.profiles: fills policy-group mode and tool policy profile where config leaves them
    profile: str = profiles.DEFAULT
    # plugins.allow entries (agentsec.sinks:<name>): audit copies behind the hash-chained file
    sink_plugins: tuple[str, ...] = ()

    @property
    def approval_wait_s(self) -> float:
        """The longest an ``/mcp`` call waits for a person; 0 without ``approvals``."""
        return 0.0 if self.approvals is None else self.approvals.timeout_s + APPROVAL_GRACE_S


@dataclass(frozen=True)
class SharedStateSettings:
    redis_ref: str  # "env:NAME" or "file:/path" holding a redis:// or rediss:// URL
    key_prefix: str = "agentsec:"
    lease_s: float = 30.0  # the replica id's claim; renewed every lease_s / 3
    allow_plaintext_redis: bool = False  # redis:// to a non-loopback host

    def url(self) -> str:
        """The Redis URL; ConfigError for plain redis:// off the host unless allowed."""
        return redis_url(
            startup_secret(self.redis_ref, "shared_state.redis"), self.allow_plaintext_redis
        )


@dataclass(frozen=True)
class PolicyHookSettings:
    url: str
    timeout_s: float = 5.0
    auth_ref: str | None = None  # env:/file: reference; sent as "Authorization: Bearer <it>"


@dataclass(frozen=True)
class ApprovalSettings:
    """Ask a person about ``/mcp`` calls the policy sends for approval."""

    kind: str  # slack | teams
    webhook_ref: str  # env:/file: reference: an incoming webhook URL is a credential
    public_url: str  # where approvers' browsers reach ``host:port``, through the SSO proxy
    identity: dict[str, Any]  # as WebhookApprover's: who answers
    approvers: tuple[str, ...]  # the only users who may see or answer a request
    host: str = "127.0.0.1"
    port: int = 8787
    timeout_s: float = 120.0


@dataclass(frozen=True)
class SiemTarget:
    url: str  # udp://, tcp://, tls://host:port (syslog) or https:// (HTTP event endpoint)
    format: str = "cef"  # cef or json
    timeout_s: float = 5.0
    auth_ref: str | None = None  # HTTP only: env:/file: reference sent in auth_header
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"  # prefix before the secret; "" sends the secret alone
    ca_file: str | None = None
    cert_file: str | None = None  # client certificate (mTLS)
    key_file: str | None = None


MAX_SECRET_FILE_BYTES = 65536  # keys and tokens; a bigger file is a wrong path


def resolve_secret(ref: str) -> str:
    kind, _, value = ref.partition(":")
    if kind == "env":
        secret = os.environ.get(value)
        if not secret:
            raise ConfigError(f"environment variable {value!r} is not set")
        return secret
    if kind == "file":
        with open(value, "rb") as fh:
            data = fh.read(MAX_SECRET_FILE_BYTES + 1)
        if len(data) > MAX_SECRET_FILE_BYTES:
            raise ConfigError(f"secret file {value!r} is over {MAX_SECRET_FILE_BYTES} bytes")
        return data.decode("utf-8").strip()
    raise ConfigError("secrets must be references: 'env:NAME' or 'file:/path'")


def startup_secret(ref: str, where: str) -> str:
    """``resolve_secret`` for start-up: an unreadable file is a ConfigError, not a traceback
    (``resolve_secret`` keeps OSError: placeholder_key_resolver relies on it)."""
    try:
        return resolve_secret(ref)
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"{where}: secret file cannot be read ({type(e).__name__})") from None


def placeholder_key_resolver(unavailable: list[str]) -> Callable[[str], str]:
    """Resolve ``dlp.fingerprint_key`` normally, but when the key is only readable on the
    gateway host (unset variable, missing or unreadable file), record the reference in
    ``unavailable`` and stand in a placeholder. For commands that only parse a config or a
    bundle (``bundle verify``, ``probe-isolation``) and never fingerprint anything. A malformed
    reference, or a key that is present but too short, still fails."""

    from agentsec.middleware.dlp import resolve as _resolve

    def resolve(ref: str) -> str:
        kind, _, value = ref.partition(":")
        try:
            return _resolve(ref)
        except (FileNotFoundError, PermissionError):
            if kind != "file":
                raise
        except DlpConfigError:
            if kind != "env" or os.environ.get(value):
                raise
        unavailable.append(ref)
        return "x" * 32  # never used to fingerprint anything: the caller only parses

    return resolve


def unread_key(ref: str) -> str:
    """A ``dlp.fingerprint_key`` resolver that never reads the key: for ``probe-isolation``,
    which runs on client workstations, where the key must not be, and never fingerprints."""
    if ref.partition(":")[0] not in {"env", "file"}:
        raise DlpConfigError("dlp.fingerprint_key must be 'env:NAME' or 'file:/path'")
    return "x" * 32


MAX_APPROVAL_S = 900  # a waiting call holds one of its user's request slots
APPROVAL_GRACE_S = 30.0  # posting the message and checking the call again

_TOP = {
    "listen",
    "admin",
    "identity",
    "policy",
    "bundle",
    "mode",
    "output",
    "input",
    "limits",
    "upstreams",
    "mcp_upstreams",
    "mcp",
    "audit",
    "dlp",
    "egress",
    "policy_hook",
    "approvals",
    "risk",
    "shared_state",
    "state",
    "profile",
    "plugins",
}
_SECTIONS: dict[str, set[str]] = {
    "listen": {
        "host",
        "port",
        "tls",
        "tls_terminated_by_proxy",
        "allowed_hosts",
        "allowed_origins",
        "allowed_clients",
        "auth_failures_per_min",
    },
    "admin": {"host", "port"},
    "tls": {"cert_file", "key_file"},
    "identity": {
        "mode",
        "user_header",
        "groups_header",
        "allowed_groups",
        "proxy_jwt",
        "mtls",
        "header_secret",
    },
    "proxy_jwt": {
        "header",
        "issuer",
        "audience",
        "jwks_url",
        "algorithms",
        "user_claim",
        "groups_claim",
        "jwks_cache_s",
        "leeway_s",
        "replay_cache",
        "email_verified_by_issuer",
    },
    "mtls": {"ca_file", "allowed_cns"},
    "shared_state": {"redis", "key_prefix", "replica_id", "lease_s", "allow_plaintext_redis"},
    "output": {
        "allowed_hosts",
        "protected",
        "stream_mode",
        "holdback_chars",
        "active_content",
        "markdown_renderer",
    },
    "input": {"block_on_injection", "spotlight_tool_results", "reject_assistant_prefill"},
    "dlp": {"categories", "detectors", "allow", "fingerprint_key"},
    "limits": {
        "max_body_bytes",
        "max_response_bytes",
        "max_tokens_cap",
        "tokens_per_user_per_day",
        "upstream_timeout_s",
        "requests_per_min",
        "concurrent_requests",
        "body_timeout_s",
        "dlp_check_timeout_s",
        "dlp_check_s_per_char",
        "mcp_session_idle_s",
        "max_connections",
        "header_timeout_s",
        "shutdown_timeout_s",
    },
    "audit": {"file", "log_content", "cef_file", "siem", "fsync", "max_bytes", "max_total_bytes"},
    "state": {"url", "allow_plaintext_redis"},
    "risk": {"threshold", "window_s", "action", "max_actors"},
    "siem": {
        "url",
        "format",
        "timeout_s",
        "auth",
        "auth_header",
        "auth_scheme",
        "ca_file",
        "cert_file",
        "key_file",
    },
    "upstream": {"url", "model", "api_key", "outbound"},
    "outbound": {"on_secret", "on_pii"},
    "mcp_upstream": {"url", "auth", "pins", "token_exchange"},
    "token_exchange": {
        "url",
        "client_id",
        "client_secret",
        "audience",
        "resource",
        "subject_token_type",
        "scope",
        "tool_scopes",
    },
    "mcp": {"require_pins"},
    "bundle": {"dir", "public_key_file", "min_revision", "reload_interval_s", "state_file"},
    "egress": {
        "blocklists",
        "except_hosts",
        "on_stale",
        "public_key_file",
        "check_model_links",
        "state_file",
        "reload_interval_s",
    },
    "blocklist": {"name", "kind", "file", "max_age_h"},
    "policy_hook": {"url", "timeout_s", "auth"},
    "approvals": {
        "type",
        "webhook",
        "public_url",
        "host",
        "port",
        "identity",
        "approvers",
        "timeout_s",
        "tls_terminated_by_proxy",
    },
}


def _section(data: dict[str, Any], key: str, kind: str | None = None) -> dict[str, Any]:
    value = data.get(key) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"{key!r} must be a mapping")
    unknown = set(value) - _SECTIONS[kind or key]
    if unknown:
        raise ConfigError(f"unknown keys in {key!r}: {sorted(unknown)}")
    return value


def _typed(value: Any, kind: type, where: str) -> Any:
    ok = isinstance(value, kind) and not (kind is not bool and isinstance(value, bool))
    if kind is float:
        ok = isinstance(value, int | float) and not isinstance(value, bool)
    if not ok:
        raise ConfigError(f"{where} must be {kind.__name__}")
    return value


def _strs(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    return tuple(value)


def _auth_failures(listen: dict[str, Any]) -> int:
    value = _typed(listen.get("auth_failures_per_min", 60), int, "listen.auth_failures_per_min")
    if value < 0:
        raise ConfigError("listen.auth_failures_per_min must be 0 (off) or more")
    return int(value)


def _positive(section: dict[str, Any], key: str, default: Any, kind: type = int) -> Any:
    value = _typed(section.get(key, default), kind, key)
    # YAML has .nan and .inf: NaN passes "<= 0", and infinity disables a limit or an expiry.
    if not math.isfinite(value) or value <= 0:
        raise ConfigError(f"{key} must be a positive finite number")
    return value


def _risk(data: dict[str, Any]) -> dict[str, Any] | None:
    """The ``risk`` section as RiskWindow arguments; absent: no cross-request count."""
    if "risk" not in data:
        return None
    risk = _section(data, "risk")
    args = {
        "threshold": _positive(risk, "threshold", 10),
        "window_s": _positive(risk, "window_s", 3600.0, float),
        "action": _typed(risk.get("action", "alert"), str, "risk.action"),
        "max_actors": _positive(risk, "max_actors", 10_000),
    }
    try:
        RiskWindow(**args)
    except ValueError as e:
        raise ConfigError(str(e)) from None
    return args


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


is_loopback = _is_loopback


def loopback_hosts(host: str) -> frozenset[str] | None:
    """Host header names for a loopback listener, or None when ``host`` is not loopback."""
    if not _is_loopback(host):
        return None
    return frozenset(
        {"localhost", "127.0.0.1", "[::1]", f"[{host}]" if ":" in host else host.lower()}
    )


def _require_secure_upstream(where: str, url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme == "http" and not _is_loopback(parts.hostname or ""):
        raise ConfigError(f"{where}.url requires https for a non-loopback upstream")


# The headers each proxy signs its assertion into; any other lower-case name is accepted too.
PROXY_JWT_HEADER = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
REPLICA_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")


def _proxy_jwt(section: dict[str, Any]) -> ProxyJwtSettings:
    where = "identity.proxy_jwt"
    header = _typed(section.get("header"), str, f"{where}.header").lower()
    if not PROXY_JWT_HEADER.fullmatch(header):
        raise ConfigError(f"{where}.header must be a header name such as cf-access-jwt-assertion")
    issuer = _typed(section.get("issuer"), str, f"{where}.issuer")
    audience = _typed(section.get("audience"), str, f"{where}.audience")
    jwks_url = _typed(section.get("jwks_url"), str, f"{where}.jwks_url")
    parts = urlsplit(jwks_url)
    loopback = parts.hostname is not None and _is_loopback(parts.hostname)
    if not (parts.scheme == "https" or (parts.scheme == "http" and loopback)):
        # The keys decide who is anyone: fetching them over plain HTTP lets the network forge users.
        raise ConfigError(f"{where}.jwks_url must be https (http only for a loopback host)")
    algorithms = _strs(section.get("algorithms", ["RS256", "ES256"]), f"{where}.algorithms")
    bad = set(algorithms) - SUPPORTED_ALGORITHMS
    if bad or not algorithms:
        raise ConfigError(
            f"{where}.algorithms must be asymmetric algorithms from "
            f"{sorted(SUPPORTED_ALGORITHMS)}; refused: {sorted(bad)}"
        )
    cache = _positive(section, "jwks_cache_s", 600.0, float)
    if cache < 3 * REFRESH_COOLDOWN_S:
        # Refreshed at half its life: under two cooldowns, valid tokens are refused part of each
        # minute; three leave room to retry one failed fetch (under 30 s late) before expiry.
        # shortcut: refreshes ride on requests, so a fetch failing in a quiet spell can still
        # leave a gap; a background refresh closes it if that matters.
        raise ConfigError(f"{where}.jwks_cache_s must be at least {3 * REFRESH_COOLDOWN_S:.0f}")
    leeway = _typed(section.get("leeway_s", 10.0), float, f"{where}.leeway_s")
    if not 0 <= leeway <= 60:
        raise ConfigError(f"{where}.leeway_s must be between 0 and 60 seconds (default 10)")
    return ProxyJwtSettings(
        header=header,
        issuer=issuer,
        audience=audience,
        jwks_url=jwks_url,
        algorithms=algorithms,
        user_claim=_typed(section.get("user_claim", "email"), str, f"{where}.user_claim"),
        groups_claim=_typed(section.get("groups_claim", "groups"), str, f"{where}.groups_claim"),
        jwks_cache_s=cache,
        leeway_s=float(leeway),
        replay_cache=_typed(section.get("replay_cache", False), bool, f"{where}.replay_cache"),
        email_verified_by_issuer=_typed(
            section.get("email_verified_by_issuer", False),
            bool,
            f"{where}.email_verified_by_issuer",
        ),
    )


def _host_replica_id(host: str) -> str:
    """A host name as a replica id: as is when it fits, else cleaned and cut, with a hash of the
    whole name so two long names that share a prefix stay apart (a macOS host name can run
    past 63 characters)."""
    if REPLICA_ID.fullmatch(host):
        return host
    head = re.sub(r"[^A-Za-z0-9._-]", "-", host).lstrip("._-")[:54] or "host"
    return f"{head}-{hashlib.sha256(host.encode()).hexdigest()[:8]}"


def _replica_id(data: dict[str, Any]) -> str:
    """Config, else AGENTSEC_REPLICA_ID, else the host name (a pod's name in Kubernetes)."""
    raw = _section(data, "shared_state").get("replica_id")
    if raw is None:
        raw = os.environ.get("AGENTSEC_REPLICA_ID") or _host_replica_id(socket.gethostname())
    rid = _typed(raw, str, "shared_state.replica_id")
    if not REPLICA_ID.fullmatch(rid):
        raise ConfigError(
            f"replica id {rid!r} must match {REPLICA_ID.pattern} (letters, digits, ._-)"
        )
    return rid


def redis_url(url: str, allow_plaintext: bool, field: str = "shared_state.redis") -> str:
    """:func:`agentsec.state.redis_url` (the checks live there, shared with the PDP), raising
    ConfigError."""
    try:
        return _state_redis_url(url, allow_plaintext, field)
    except StateError as exc:
        raise ConfigError(str(exc)) from None


def _has_password(url: str) -> bool:
    try:
        return urlsplit(url).password is not None
    except ValueError:
        return False  # not a URL: the scheme check refuses it


def _state_url(data: dict[str, Any]) -> str:
    """``state.url``, else AGENTSEC_STATE_URL, else memory://; checked here so a bad one stops
    startup. The messages never quote the URL: a redis:// one can hold the password.

    In gateway.yaml a URL with a password must be a reference (``env:NAME``, ``file:/path``),
    as for ``shared_state.redis``; the environment variable may hold one directly."""
    section = _section(data, "state")
    if "url" not in section:
        url = default_state_url().strip()
    else:
        url = _typed(section["url"], str, "state.url").strip()
        if url.startswith(("env:", "file:")):
            try:
                url = startup_secret(url, "state.url").strip()
            except ConfigError as exc:
                why = str(exc)
                raise ConfigError(
                    why if why.startswith("state.url") else f"state.url: {why}"
                ) from None
        elif _has_password(url):
            raise ConfigError(
                "state.url: a URL with a password does not belong in gateway.yaml; put it in "
                "an environment variable or a file and write 'env:NAME' or 'file:/path'"
            )
    plain = _typed(section.get("allow_plaintext_redis", False), bool, "state.allow_plaintext_redis")
    scheme, sep, _ = url.partition("://")
    if not sep or scheme not in ("memory", "sqlite", "redis", "rediss"):
        raise ConfigError(
            "state.url (or AGENTSEC_STATE_URL) must start with memory://, sqlite:///, redis:// "
            "or rediss://, in lower case"
        )
    if scheme == "sqlite":
        try:
            path_of(url)
        except StateError as exc:
            raise ConfigError(f"state.url: {exc}") from None
    elif scheme != "memory":
        redis_url(url, plain, "state.url")
    return url


def _shared_state(data: dict[str, Any]) -> SharedStateSettings | None:
    section = _section(data, "shared_state")
    if "redis" not in section:
        return None
    ref = _typed(section["redis"], str, "shared_state.redis")
    if not ref.startswith(("env:", "file:")):
        # The URL can hold the Redis password: never in the config file itself.
        raise ConfigError("shared_state.redis must be a reference: 'env:NAME' or 'file:/path'")
    lease = _positive(section, "lease_s", 30.0, float)
    if not 3 <= lease <= 600:
        raise ConfigError("shared_state.lease_s must be between 3 and 600 seconds")
    prefix = _typed(section.get("key_prefix", "agentsec:"), str, "shared_state.key_prefix")
    plain = _typed(
        section.get("allow_plaintext_redis", False), bool, "shared_state.allow_plaintext_redis"
    )
    return SharedStateSettings(
        redis_ref=ref, key_prefix=prefix, lease_s=lease, allow_plaintext_redis=plain
    )


MCP_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")  # no "_": "__" separates upstream and tool
NAMESPACE = "__"


# RFC 6749 scope tokens, one space apart.
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+( [\x21\x23-\x5b\x5d-\x7e]+)*")


def _token_exchange(upstream: dict[str, Any], where: str) -> TokenExchangeSettings | None:
    if "token_exchange" not in upstream:
        return None
    if "auth" in upstream:
        raise ConfigError(f"{where}: set auth (one shared token) or token_exchange, not both")
    s, where = _section(upstream, "token_exchange"), f"{where}.token_exchange"
    url = _typed(s.get("url"), str, f"{where}.url")
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ConfigError(f"{where}.url must be an http(s) URL")
    if parts.username or parts.password or parts.fragment:
        raise ConfigError(f"{where}.url must not hold credentials or a fragment")
    _require_secure_upstream(where, url)
    secret = _typed(s.get("client_secret"), str, f"{where}.client_secret")
    if not secret.startswith(("env:", "file:")):
        raise ConfigError(f"{where}.client_secret must be 'env:NAME' or 'file:/path'")
    client_id = _typed(s.get("client_id"), str, f"{where}.client_id")
    audience, resource = (
        None if s.get(k) is None else _typed(s[k], str, f"{where}.{k}")
        for k in ("audience", "resource")
    )
    if not client_id or not (audience or resource):
        # Without a target the token could be good at every upstream.
        raise ConfigError(f"{where} needs client_id, and audience or resource")
    kind = s.get("subject_token_type", "jwt")
    if kind not in ("jwt", "access_token", "id_token"):
        raise ConfigError(f"{where}.subject_token_type must be jwt, access_token or id_token")
    tools, prefix = s.get("tool_scopes", {}), where.split(".")[1] + NAMESPACE
    if not isinstance(tools, dict):
        raise ConfigError(f"{where}.tool_scopes must map tool names to scopes")
    for key, scope in [("scope", s.get("scope")), *tools.items()]:
        if not isinstance(key, str) or not isinstance(scope, str) or not _SCOPE.fullmatch(scope):
            raise ConfigError(f"{where}: the scope for {key!r} must be space-separated scopes")
        if key.startswith(prefix):
            raise ConfigError(f"{where}.tool_scopes takes the upstream's tool names, not {key!r}")
    return TokenExchangeSettings(
        url=url,
        client_id=client_id,
        client_secret_ref=secret,
        scope=s["scope"],
        audience=audience,
        resource=resource,
        subject_token_type=kind,
        tool_scopes=dict(tools),
    )


def _mcp_upstreams(data: dict[str, Any], base: Path) -> tuple[dict[str, McpUpstream], dict]:
    """``mcp_upstreams`` and, for single-policy configs, each upstream's pin file."""
    raw = data.get("mcp_upstreams") or {}
    if not isinstance(raw, dict):
        raise ConfigError("mcp_upstreams must be a mapping")
    upstreams, pins = {}, {}
    for name in raw:
        if not isinstance(name, str) or not MCP_NAME.fullmatch(name):
            raise ConfigError(f"mcp_upstreams name {name!r} must be lowercase letters, digits, '-'")
        u = _section(raw, name, "mcp_upstream")
        url = _typed(u.get("url"), str, f"mcp_upstreams.{name}.url")
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ConfigError(f"mcp_upstreams.{name}.url must be an http(s) URL")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ConfigError(
                f"mcp_upstreams.{name}.url must not hold credentials, query or fragment"
            )
        auth = u.get("auth")
        if auth is not None and (
            not isinstance(auth, str) or not auth.startswith(("env:", "file:"))
        ):
            raise ConfigError(f"mcp_upstreams.{name}.auth must be 'env:NAME' or 'file:/path'")
        if "pins" in u:
            if "bundle" in data:
                raise ConfigError(f"with bundle, mcp_upstreams.{name}.pins goes in the bundle")
            pins[name] = _pin_file(base / _typed(u["pins"], str, f"mcp_upstreams.{name}.pins"))
        _require_secure_upstream(f"mcp_upstreams.{name}", url)
        upstreams[name] = McpUpstream(
            name=name,
            url=url,
            auth_ref=auth,
            token_exchange=_token_exchange(u, f"mcp_upstreams.{name}"),
        )
    return upstreams, pins


def unpinned(policies: PolicySet, mcp_upstreams: Iterable[str]) -> list[str]:
    """MCP upstreams with no reviewed pins: their tools are only pinned on first use."""
    return sorted(n for n in mcp_upstreams if n not in policies.mcp_pins)


def _siem(audit: dict[str, Any], base: Path) -> tuple[SiemTarget, ...]:
    entries = audit.get("siem", [])
    if not isinstance(entries, list):
        raise ConfigError("audit.siem must be a list")
    out = []
    for i, raw in enumerate(entries):
        where = f"audit.siem[{i}]"
        e = _section({where: raw}, where, "siem")
        url = _typed(e.get("url"), str, f"{where}.url")
        files = {
            k: None if e.get(k) is None else str(base / _typed(e[k], str, f"{where}.{k}"))
            for k in ("ca_file", "cert_file", "key_file")
        }
        auth = e.get("auth")
        if auth is not None and not _typed(auth, str, f"{where}.auth").startswith(
            ("env:", "file:")
        ):
            raise ConfigError(f"{where}.auth must be a reference: 'env:NAME' or 'file:/path'")
        target = SiemTarget(
            url=url,
            format=_typed(e.get("format", "cef"), str, f"{where}.format"),
            timeout_s=_positive(e, "timeout_s", 5.0, float),
            auth_ref=auth,
            auth_header=_typed(e.get("auth_header", "Authorization"), str, f"{where}.auth_header"),
            auth_scheme=_typed(e.get("auth_scheme", "Bearer"), str, f"{where}.auth_scheme"),
            **files,
        )
        if auth is not None and not url.startswith(("https:", "http:")):
            raise ConfigError(f"{where}.auth is for HTTP targets; syslog uses cert_file (mTLS)")
        try:
            siem_sink(target, headers={})  # same URL and TLS checks as at start-up; no I/O
        except (ValueError, OSError) as e2:
            raise ConfigError(f"{where}: {e2}") from e2
        out.append(target)
    return tuple(out)


def siem_sink(target: SiemTarget, headers: dict[str, str]) -> Any:
    """The (unbuffered) sink for one ``audit.siem`` entry."""
    from agentsec.middleware.siem import HttpSink, SyslogSink, tls_context

    ctx = None
    if target.ca_file or target.cert_file:
        ctx = tls_context(target.ca_file, target.cert_file, target.key_file)
    if target.url.startswith(("https:", "http:")):
        return HttpSink(
            target.url,
            format=target.format,
            headers=headers,
            timeout_s=target.timeout_s,
            ssl_context=ctx,
        )
    return SyslogSink(target.url, format=target.format, timeout_s=target.timeout_s, ssl_context=ctx)


def siem_headers(target: SiemTarget) -> dict[str, str]:
    if target.auth_ref is None:
        return {}
    secret = resolve_secret(target.auth_ref)
    return {target.auth_header: f"{target.auth_scheme} {secret}".strip()}


def _policy_hook(data: dict[str, Any]) -> PolicyHookSettings | None:
    if "policy_hook" not in data:
        return None
    section = _section(data, "policy_hook")
    url = _typed(section.get("url"), str, "policy_hook.url")
    auth = section.get("auth")
    if auth is not None:
        auth = _typed(auth, str, "policy_hook.auth")
        if not auth.startswith(("env:", "file:")):
            raise ConfigError("policy_hook.auth must be a reference: 'env:NAME' or 'file:/path'")
    settings = PolicyHookSettings(
        url=url, timeout_s=_positive(section, "timeout_s", 5.0, float), auth_ref=auth
    )
    try:
        from agentsec.sandbox.policy_hook import HttpPolicyHook

        HttpPolicyHook(url)  # same URL rules as at run time
    except ValueError as e:
        raise ConfigError(f"policy_hook.url: {e}") from e
    return settings


def _approvals(data: dict[str, Any], replica_id: str, mcp: bool) -> ApprovalSettings | None:
    if "approvals" not in data:
        return None
    if not mcp:
        raise ConfigError("approvals covers /mcp calls only: it needs mcp_upstreams")
    section = _section(data, "approvals")
    kind = section.get("type")
    if kind not in ("slack", "teams"):
        raise ConfigError("approvals.type must be 'slack' or 'teams'")
    webhook = _typed(section.get("webhook"), str, "approvals.webhook")
    if not webhook.startswith(("env:", "file:")):
        raise ConfigError("approvals.webhook must be a reference: 'env:NAME' or 'file:/path'")
    url = _typed(section.get("public_url"), str, "approvals.public_url")
    url = url.replace("{replica_id}", replica_id)
    parts = urlsplit(url)
    if not parts.hostname or not (
        parts.scheme == "https"
        or (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1", "localhost"))
    ):
        raise ConfigError("approvals.public_url must be https (http only for a loopback host)")
    identity = _typed(section.get("identity"), dict, "approvals.identity")
    if set(identity) not in ({"header", "secret"}, {"proxy_jwt"}):
        raise ConfigError("approvals.identity must be {header, secret} or {proxy_jwt: {...}}")
    approvers = _strs(section.get("approvers", []), "approvals.approvers")
    if not approvers or not all(a.strip() for a in approvers):
        raise ConfigError("approvals.approvers must name at least one user")
    host = _typed(section.get("host", "127.0.0.1"), str, "approvals.host")
    behind = _typed(
        section.get("tls_terminated_by_proxy", False), bool, "approvals.tls_terminated_by_proxy"
    )
    if not _is_loopback(host) and not behind:
        raise ConfigError(
            "a non-loopback approvals.host serves plain HTTP (arguments, the proxy's secret): keep "
            "it on a network only your SSO proxy reaches and set tls_terminated_by_proxy: true"
        )
    port = _positive(section, "port", 8787)
    timeout_s = _positive(section, "timeout_s", 120.0, float)
    if timeout_s > MAX_APPROVAL_S:
        raise ConfigError(f"approvals.timeout_s must be at most {MAX_APPROVAL_S}")
    return ApprovalSettings(
        kind=kind,
        webhook_ref=webhook,
        public_url=url,
        identity=identity,
        approvers=approvers,
        host=host,
        port=port,
        timeout_s=timeout_s,
    )


def _pin_file(path: Path) -> dict[str, str]:
    from agentsec.integrations.mcp import ToolPins  # no mcp SDK needed for pins

    try:
        return ToolPins.load(path).pins
    except (OSError, ValueError) as e:
        raise ConfigError(f"{path.name}: {e}") from None


def _single_policy(
    data: dict[str, Any],
    base: Path,
    mcp_pins: dict[str, dict[str, str]] | None = None,
    resolve_key: Callable[[str], str] = resolve_secret,
    profile: str = profiles.DEFAULT,
) -> PolicySet:
    """One policy for every authenticated user, from ``policy``, ``mode``, ``output``, ``input``
    and ``dlp``."""
    policy_section = data.get("policy")
    if not isinstance(policy_section, str):
        raise ConfigError("policy must be the path of a tool policy YAML file (or use bundle)")
    raw_policy = (base / policy_section).read_bytes()  # one read: the hash covers what is parsed
    mode = data.get("mode", default_mode(profile))
    if mode not in ("enforce", "monitor"):
        raise ConfigError("mode must be 'enforce' or 'monitor'")
    policy = tool_policy(raw_policy, enforced_profile(profile, mode))
    output, inp = _section(data, "output"), _section(data, "input")
    try:
        stream_mode, holdback_chars = stream_settings(output, "output")
    except ValueError as e:
        raise ConfigError(str(e)) from None
    try:
        dlp = DlpPolicy.from_dict(_section(data, "dlp"), resolve_secret=resolve_key)
    except DlpConfigError as e:
        raise ConfigError(str(e)) from None
    flags = {
        "block_on_injection": _typed(
            inp.get("block_on_injection", True), bool, "block_on_injection"
        ),
        "spotlight_tool_results": _typed(
            inp.get("spotlight_tool_results", False), bool, "spotlight_tool_results"
        ),
        "reject_assistant_prefill": _typed(
            inp.get("reject_assistant_prefill", True), bool, "reject_assistant_prefill"
        ),
    }
    try:
        entry = group_policy(
            ANY_GROUP,
            policy,
            mode=mode,
            allowed_hosts=_strs(output.get("allowed_hosts", []), "output.allowed_hosts"),
            protected=_strs(output.get("protected", []), "output.protected"),
            stream_mode=stream_mode,
            holdback_chars=holdback_chars,
            active_content=output.get("active_content", "block"),
            markdown_renderer=output.get("markdown_renderer", "commonmark"),
            mcp=None,  # one policy for everyone: every configured MCP upstream, gated by its keys
            dlp=dlp,
            profile=profile,
            mcp_policy=mcp_tool_policy(raw_policy, policy, profile),
            **flags,
        )
    except ValueError as e:  # settings that are fine alone but not together
        raise ConfigError(str(e)) from None
    # First 128 bits of the file's sha256: under the 64 characters log_content=False hashes.
    return PolicySet(
        revision="sha256:" + hashlib.sha256(raw_policy).hexdigest()[:32],
        groups=(entry,),
        mcp_pins=mcp_pins or {},
    )


def _egress(data: dict[str, Any], base: Path) -> EgressSettings | None:
    from agentsec.gateway.bundle import BundleError, load_public_key

    if "egress" not in data:
        return None
    section = _section(data, "egress")
    raw = section.get("blocklists")
    if not isinstance(raw, list) or not raw:
        raise ConfigError("egress.blocklists must be a non-empty list")
    feeds: list[FeedConfig] = []
    for i, entry in enumerate(raw):
        where = f"egress.blocklists[{i}]"
        if not isinstance(entry, dict):
            raise ConfigError(f"{where} must be a mapping")
        unknown = set(entry) - _SECTIONS["blocklist"]
        if unknown:
            raise ConfigError(f"unknown keys in {where}: {sorted(unknown)}")
        name = _typed(entry.get("name"), str, f"{where}.name")
        if not MCP_NAME.fullmatch(name) or name in {f.name for f in feeds}:
            raise ConfigError(f"{where}.name must be unique, lowercase letters, digits and '-'")
        kind = _typed(entry.get("kind"), str, f"{where}.kind")
        if kind not in ("ip", "domain"):
            raise ConfigError(f"{where}.kind must be 'ip' or 'domain'")
        file = _typed(entry.get("file"), str, f"{where}.file")
        max_age_h = _positive(entry, "max_age_h", 48.0, float)
        feeds.append(FeedConfig(name, kind, str(base / file), float(max_age_h) * 3600))
    on_stale = section.get("on_stale", "warn")
    if on_stale not in ("warn", "deny"):
        raise ConfigError("egress.on_stale must be 'warn' or 'deny'")
    key_file = _typed(section.get("public_key_file"), str, "egress.public_key_file")
    try:
        key = load_public_key((base / key_file).read_bytes())
    except (BundleError, OSError, ValueError) as e:
        raise ConfigError(f"egress.public_key_file: {e}") from e
    state = section.get("state_file")
    return EgressSettings(
        feeds=tuple(feeds),
        public_key=key,
        except_hosts=_strs(section.get("except_hosts", []), "egress.except_hosts"),
        on_stale=on_stale,
        check_model_links=_typed(
            section.get("check_model_links", True), bool, "egress.check_model_links"
        ),
        state_file=None if state is None else str(base / _typed(state, str, "egress.state_file")),
        reload_interval_s=float(_positive(section, "reload_interval_s", 10.0, float)),
    )


def _bundle(
    section: dict[str, Any],
    base: Path,
    upstreams: set[str],
    mcp_upstreams: set[str],
    resolve_key: Callable[[str], str] | None = None,
    profile: str = profiles.DEFAULT,
) -> tuple[BundleSettings, PolicySet]:
    from agentsec.gateway.bundle import (
        BundleError,
        check_state,
        load_bundle,
        load_public_key,
        read_state,
    )

    root = _typed(section.get("dir"), str, "bundle.dir")
    key_file = _typed(section.get("public_key_file"), str, "bundle.public_key_file")
    min_revision = _typed(section.get("min_revision", 0), int, "bundle.min_revision")
    interval = _typed(section.get("reload_interval_s", 10.0), float, "bundle.reload_interval_s")
    if min_revision < 0 or not math.isfinite(interval) or interval < 0:
        raise ConfigError("bundle.min_revision and bundle.reload_interval_s must be >= 0")
    state = section.get("state_file")
    state_file = None if state is None else str(base / _typed(state, str, "bundle.state_file"))
    try:
        key = load_public_key((base / key_file).read_bytes())
        settings = BundleSettings(str(base / root), key, min_revision, float(interval), state_file)
        # No valid bundle, no gateway: never start without a verified policy.
        policies = load_bundle(
            settings.dir,
            key,
            upstreams=upstreams,
            mcp_upstreams=mcp_upstreams,
            resolve_secret=resolve_key,
            profile=profile,
        )
        if policies.numeric_revision is not None and policies.numeric_revision < min_revision:
            raise BundleError(f"bundle revision is below bundle.min_revision ({min_revision})")
        if state_file is not None:
            # Checked here, recorded only by `serve`: a token command, `serve --check` or
            # `probe-isolation` reading the config must not advance the accepted revision.
            check_state(policies, read_state(state_file))
    except (BundleError, OSError, ValueError) as e:
        raise ConfigError(f"bundle: {e}") from e
    return settings, policies


def load_config(
    path: str | Path, *, dlp_key_resolver: Callable[[str], str] | None = None
) -> GatewayConfig:
    """Load and check a gateway config.

    ``dlp_key_resolver`` resolves ``dlp.fingerprint_key`` references, top level or per bundle
    group (default: the environment variable or file contents). ``probe-isolation`` passes
    :func:`unread_key`, so it runs on a client workstation without the key.
    """
    path = Path(path)
    data = load_yaml_strict(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ConfigError("config must be a mapping")
    unknown = set(data) - _TOP
    if unknown:
        raise ConfigError(f"unknown top-level keys: {sorted(unknown)}")
    base = path.parent
    try:
        raw_profile = data.get("profile")
        if raw_profile is not None and not isinstance(raw_profile, str):
            raise ConfigError("profile must be str")
        profile = profiles.resolve(raw_profile)
        allow = plugins.allow_list(data)
    except (ValueError, plugins.PluginError) as e:
        raise ConfigError(str(e)) from None
    # Only sinks are loaded here; any other group would be a control that silently never runs.
    other = [a for a in allow if not a.startswith("agentsec.sinks:")]
    if other:
        raise ConfigError(
            f"plugins.allow: the gateway loads only agentsec.sinks:<name>, not {other}"
        )

    listen = _section(data, "listen")
    tls = _section(listen, "tls")
    host = _typed(listen.get("host", "127.0.0.1"), str, "listen.host")
    port = _typed(listen.get("port", 8443), int, "listen.port")
    cert, key = tls.get("cert_file"), tls.get("key_file")
    if (cert is None) != (key is None):
        raise ConfigError("listen.tls needs both cert_file and key_file")
    behind_proxy = _typed(listen.get("tls_terminated_by_proxy", False), bool, "listen.tls_...")
    if not _is_loopback(host) and cert is None and not behind_proxy:
        raise ConfigError(
            "a non-loopback listen.host needs listen.tls, or tls_terminated_by_proxy: true"
        )
    allowed_hosts = tuple(
        h.lower() for h in _strs(listen.get("allowed_hosts", []), "listen.allowed_hosts")
    )
    for h in allowed_hosts:
        # The name in a Host header: a DNS name, an IPv4 address or [IPv6]. No port, no wildcards.
        if not re.fullmatch(r"\[[0-9a-f:.]+\]|[a-z0-9.-]+", h):
            raise ConfigError(f"listen.allowed_hosts: {h!r} is not a host name (without a port)")
    if not allowed_hosts and not _is_loopback(host):
        raise ConfigError("listen.allowed_hosts is required for a non-loopback listener")
    allowed_origins = tuple(
        o.lower() for o in _strs(listen.get("allowed_origins", []), "listen.allowed_origins")
    )
    for o in allowed_origins:
        parts = urlsplit(o)
        if parts.scheme not in {"http", "https"} or o != f"{parts.scheme}://{parts.netloc}":
            raise ConfigError(
                f"listen.allowed_origins: {o!r} is not an origin such as https://chat.corp.example"
            )

    admin = _section(data, "admin")
    admin_host = _typed(admin.get("host", "127.0.0.1"), str, "admin.host")
    admin_port = None if not admin else _typed(admin.get("port"), int, "admin.port")
    try:
        # An IP literal, not "localhost": a resolver could map that name to another interface.
        admin_loopback = ipaddress.ip_address(admin_host).is_loopback
    except ValueError:
        admin_loopback = False
    if admin and not admin_loopback:
        # The admin listener has no authentication: reachable from this host only.
        raise ConfigError("admin.host must be a loopback IP address such as 127.0.0.1")
    if admin_port is not None and admin_port == port:
        # Whatever the hosts: 0.0.0.0 and 127.0.0.1 on one port overlap.
        raise ConfigError("admin.port must differ from listen.port")

    try:
        allowed_clients = tuple(
            ipaddress.ip_network(c, strict=True)
            for c in _strs(listen.get("allowed_clients", []), "listen.allowed_clients")
        )
    except ValueError as e:
        raise ConfigError(f"listen.allowed_clients: {e}") from e
    if any(c.prefixlen == 0 for c in allowed_clients):
        raise ConfigError("listen.allowed_clients must not allow every address (/0); omit it")

    identity = _section(data, "identity")
    identity_mode = identity.get("mode", "header")
    proxy_jwt: ProxyJwtSettings | None = None
    mtls_ca: str | None = None
    mtls_cns: tuple[str, ...] = ()
    if identity_mode == "header":
        pass  # headers count only from a loopback peer (a sidecar proxy): checked per request
    elif identity_mode == "proxy_jwt":
        if "user_header" in identity or "groups_header" in identity:
            # One identity source: a plain header next to the signed one is a bypass.
            raise ConfigError("identity mode proxy_jwt takes no user_header or groups_header")
        proxy_jwt = _proxy_jwt(_section(identity, "proxy_jwt"))
    elif identity_mode == "mtls":
        if cert is None:
            raise ConfigError("identity mode mtls needs listen.tls: the gateway checks the client")
        mtls = _section(identity, "mtls")
        mtls_ca = str(base / _typed(mtls.get("ca_file"), str, "identity.mtls.ca_file"))
        mtls_cns = _strs(mtls.get("allowed_cns", []), "identity.mtls.allowed_cns")
        if not mtls_cns:
            # Any certificate that CA ever signed would otherwise speak for every user.
            raise ConfigError("identity.mtls.allowed_cns must name the proxy's certificate(s)")
    else:
        raise ConfigError("identity.mode must be 'header', 'proxy_jwt' or 'mtls'")
    if identity_mode != "proxy_jwt" and any(
        isinstance(u, dict) and "token_exchange" in u
        for u in (_typed(data.get("mcp_upstreams") or {}, dict, "mcp_upstreams")).values()
    ):
        # Plain headers hold no proof of the user that a token service could check.
        raise ConfigError("mcp_upstreams.<name>.token_exchange needs identity.mode: proxy_jwt")
    if identity_mode != "proxy_jwt" and "proxy_jwt" in identity:
        raise ConfigError("identity.proxy_jwt is only read with mode: proxy_jwt")
    if identity_mode != "mtls" and "mtls" in identity:
        raise ConfigError("identity.mtls is only read with mode: mtls")
    header_secret = identity.get("header_secret")
    if header_secret is not None:
        if identity_mode != "header":
            raise ConfigError("identity.header_secret is only read with mode: header")
        header_secret = _typed(header_secret, str, "identity.header_secret")
        if not header_secret.startswith(("env:", "file:")):
            raise ConfigError("identity.header_secret must be 'env:NAME' or 'file:/path'")

    upstreams_raw = data.get("upstreams")
    if not isinstance(upstreams_raw, dict) or not upstreams_raw:
        raise ConfigError("upstreams must map at least one model name to an upstream")
    upstreams = {}
    for name in upstreams_raw:
        u = _section(upstreams_raw, name, "upstream")
        url = _typed(u.get("url"), str, f"upstreams.{name}.url")
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ConfigError(f"upstreams.{name}.url must be an http(s) URL")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ConfigError(f"upstreams.{name}.url must not hold credentials, query or fragment")
        api_key = u.get("api_key")
        if api_key is not None and (
            not isinstance(api_key, str) or not api_key.startswith(("env:", "file:"))
        ):
            raise ConfigError(f"upstreams.{name}.api_key must be 'env:NAME' or 'file:/path'")
        _require_secure_upstream(f"upstreams.{name}", url)
        outbound = _section(u, "outbound")
        on_secret, on_pii = outbound.get("on_secret", "off"), outbound.get("on_pii", "off")
        for option, value in (("on_secret", on_secret), ("on_pii", on_pii)):
            if value not in ("off", "block", "redact"):
                raise ConfigError(
                    f"upstreams.{name}.outbound.{option} must be off, block or redact"
                )
        upstreams[str(name)] = Upstream(
            outbound_on_secret=on_secret,
            outbound_on_pii=on_pii,
            name=str(name),
            url=url.rstrip("/"),
            model=_typed(u.get("model", name), str, f"upstreams.{name}.model"),
            api_key_ref=api_key,
        )

    mcp_upstreams, mcp_pins = _mcp_upstreams(data, base)
    limits = _section(data, "limits")
    bundle = None
    if "bundle" in data:
        if any(k in data for k in ("policy", "mode", "output", "input", "dlp")):
            # With a bundle every group carries its own; a second source would be ambiguous.
            raise ConfigError("with bundle, put policy, mode, output, input and dlp in the bundle")
        bundle, policies = _bundle(
            _section(data, "bundle"),
            base,
            set(upstreams),
            set(mcp_upstreams),
            dlp_key_resolver,
            profile,
        )
    else:
        policies = _single_policy(data, base, mcp_pins, dlp_key_resolver or resolve_secret, profile)
    require_pins = _typed(
        _section(data, "mcp").get("require_pins", False), bool, "mcp.require_pins"
    )
    if require_pins and (missing := unpinned(policies, mcp_upstreams)):
        where = "the bundle's mcp_pins" if bundle else "mcp_upstreams.<name>.pins"
        raise ConfigError(f"mcp.require_pins: no pins for {missing} (set {where})")
    audit = _section(data, "audit")
    replica_id = _replica_id(data)
    # One chain per replica: {replica_id} in the name gives each its own file.
    audit_file = _typed(audit.get("file"), str, "audit.file").replace("{replica_id}", replica_id)
    shared_state = _shared_state(data)
    cef_file = audit.get("cef_file")

    return GatewayConfig(
        policies=policies,
        bundle=bundle,
        upstreams=upstreams,
        audit_file=str(base / audit_file),
        identity_mode=identity_mode,
        proxy_jwt=proxy_jwt,
        mtls_ca_file=mtls_ca,
        mtls_allowed_cns=mtls_cns,
        header_secret_ref=header_secret,
        user_header=_typed(
            identity.get("user_header", "X-Auth-Request-User"), str, "user_header"
        ).lower(),
        groups_header=_typed(
            identity.get("groups_header", "X-Auth-Request-Groups"), str, "groups_header"
        ).lower(),
        allowed_groups=_strs(identity.get("allowed_groups", []), "identity.allowed_groups"),
        host=host,
        port=port,
        tls_cert_file=None if cert is None else str(base / cert),
        tls_key_file=None if key is None else str(base / key),
        tls_terminated_by_proxy=behind_proxy,
        allowed_hosts=allowed_hosts,
        allowed_clients=allowed_clients,
        allowed_origins=allowed_origins,
        admin_host=admin_host,
        admin_port=admin_port,
        log_content=_typed(audit.get("log_content", False), bool, "audit.log_content"),
        cef_file=None if cef_file is None else str(base / _typed(cef_file, str, "cef_file")),
        siem=_siem(audit, base),
        max_body_bytes=_positive(limits, "max_body_bytes", 1024 * 1024),
        max_response_bytes=_positive(limits, "max_response_bytes", 5 * 1024 * 1024),
        max_tokens_cap=_positive(limits, "max_tokens_cap", 4096),
        tokens_per_user_per_day=None
        if limits.get("tokens_per_user_per_day") is None
        else _positive(limits, "tokens_per_user_per_day", None),
        upstream_timeout_s=_positive(limits, "upstream_timeout_s", 120.0, float),
        requests_per_min=_positive(limits, "requests_per_min", 60),
        concurrent_requests=_positive(limits, "concurrent_requests", 4),
        body_timeout_s=_positive(limits, "body_timeout_s", 30.0, float),
        dlp_check_timeout_s=_positive(limits, "dlp_check_timeout_s", 10.0, float),
        dlp_check_s_per_char=_positive(limits, "dlp_check_s_per_char", 200e-6, float),
        max_connections=_positive(limits, "max_connections", 1000),
        header_timeout_s=_positive(limits, "header_timeout_s", 10.0, float),
        shutdown_timeout_s=_positive(limits, "shutdown_timeout_s", 30.0, float),
        mcp_upstreams=mcp_upstreams,
        mcp_session_idle_s=_positive(limits, "mcp_session_idle_s", 3600.0, float),
        mcp_require_pins=require_pins,
        egress=_egress(data, base),
        policy_hook=_policy_hook(data),
        approvals=_approvals(data, replica_id, bool(mcp_upstreams)),
        risk=_risk(data),
        replica_id=replica_id,
        shared_state=shared_state,
        state_url=_state_url(data),
        auth_failures_per_min=_auth_failures(listen),
        audit_fsync=_typed(audit.get("fsync", False), bool, "audit.fsync"),
        audit_max_bytes=None
        if audit.get("max_bytes") is None
        else _positive(audit, "max_bytes", None),
        audit_max_total_bytes=None
        if audit.get("max_total_bytes") is None
        else _positive(audit, "max_total_bytes", None),
        profile=profile,
        sink_plugins=tuple(allow),
    )
