"""Shared state for anything that must survive a restart or be seen by every replica.

:func:`open_store` takes a URL: ``memory://`` (this process only, the default),
``sqlite:///path/to/file.db`` or ``redis://host:port/db``. Config key ``state: {url: ...}``,
environment ``AGENTSEC_STATE_URL``. Keys are namespaced ``agentsec:<namespace>:<key>``;
values are bytes (callers JSON-encode). A TTL is in seconds, measured on a monotonic clock
where the backend allows; ``None`` means no expiry.

A backend is a module ``agentsec.state.<scheme>`` with ``open(url, namespace) -> StateStore``.
"""

from __future__ import annotations

import importlib
import ipaddress
import os
import re
from typing import Protocol, runtime_checkable
from urllib.parse import parse_qs, urlsplit

__all__ = ["ENV", "StateError", "StateStore", "default_url", "open_store", "redis_url"]

ENV = "AGENTSEC_STATE_URL"
DEFAULT_URL = "memory://"
_SCHEMES = {"memory": "memory", "sqlite": "sqlite", "redis": "redis", "rediss": "redis"}
_NAMESPACE = re.compile(r"^[A-Za-z0-9_.-]+$")


class StateError(RuntimeError):
    """A state URL that cannot be opened, or a backend that failed."""


@runtime_checkable
class StateStore(Protocol):
    def get(self, key: str) -> bytes | None: ...

    def set(self, key: str, value: bytes, ttl: float | None = None) -> None: ...

    def set_if_absent(self, key: str, value: bytes, ttl: float | None = None) -> bool:
        """Store ``value`` only if ``key`` is absent (or expired); True if stored. Atomic:
        of two concurrent callers, exactly one gets True (replay caches rely on it)."""
        ...

    def incr(self, key: str, amount: int = 1, ttl: float | None = None) -> int:
        """Add ``amount`` to the integer at ``key`` (absent counts as 0) and return the new
        value, atomically. ``ttl`` applies when the call creates the key; an existing key keeps
        its expiry (a fixed window for quotas and rate limits)."""
        ...

    def delete(self, key: str) -> None: ...

    def compare_and_delete(self, key: str, expected: bytes) -> bool:
        """Delete ``key`` only if it holds ``expected`` (and has not expired); True if deleted.
        Atomic: a lease released late never deletes the lease another holder took since."""
        ...

    def set_fenced(
        self, key: str, value: bytes, fence_key: str, fence_value: bytes, ttl: float | None = None
    ) -> bool:
        """Store ``value`` at ``key`` only if ``fence_key`` holds ``fence_value`` (and has not
        expired); True if stored. Atomic: a holder whose lease expired and was taken over
        cannot overwrite what the new holder wrote. Both keys are in this store's namespace
        (on Redis Cluster they would need one hash slot)."""
        ...

    def close(self) -> None: ...


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def redis_url(
    url: str,
    allow_plaintext: bool,
    field: str = "shared_state.redis",
    allow: str | None = None,
) -> str:
    """``url`` if it is TLS, a Unix socket or loopback; plain redis:// elsewhere, or a query
    that can turn certificate checks off, needs ``allow_plaintext``. Raises StateError naming
    ``field`` and the opt-in ``allow`` (default ``<section>.allow_plaintext_redis``). The
    message never quotes the URL: it can hold the password."""
    allow = allow or f"{field.split('.')[0]}.allow_plaintext_redis"
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
    except ValueError:
        raise StateError(f"{field} must be a redis:// or rediss:// URL") from None
    if not url.strip().startswith(f"{parts.scheme}:"):
        raise StateError(f"{field}: write the URL scheme in lower case (rediss://)")
    query = {k.lower() for k in parse_qs(parts.query, keep_blank_values=True)}
    if query & {"ssl_cert_reqs", "ssl_check_hostname"} and not allow_plaintext:
        # rediss://...?ssl_cert_reqs=none is TLS anyone on the path can read.
        raise StateError(
            f"{field}: ssl_cert_reqs and ssl_check_hostname in the URL can turn off "
            f"certificate checks; remove them, or set {allow}: true"
        )
    if parts.scheme in ("rediss", "unix"):
        return url
    if parts.scheme != "redis":
        raise StateError(f"{field} must be a redis://, rediss:// or unix:// URL")
    if not (host and _is_loopback(host)) and not allow_plaintext:
        raise StateError(
            f"{field}: plain redis:// to a non-loopback host sends the Redis "
            "password and every limit in clear text; use rediss:// (TLS), or set "
            f"{allow}: true for a network you trust"
        )
    return url


def default_url() -> str:
    """``AGENTSEC_STATE_URL``, or ``memory://`` when it is unset or empty."""
    return os.environ.get(ENV) or DEFAULT_URL


def open_store(url: str, namespace: str) -> StateStore:
    """A store for ``url`` whose keys all live under ``agentsec:<namespace>:``."""
    if not _NAMESPACE.match(namespace):
        raise StateError(f"state namespace {namespace!r} must match {_NAMESPACE.pattern}")
    scheme, sep, _ = url.partition("://")
    module = _SCHEMES.get(scheme.lower()) if sep else None
    if module is None:
        # Name only a plain scheme: the rest of the URL (or all of it, with no "://") can hold
        # the password.
        shown = f"{scheme}://" if sep and re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", scheme) else "?"
        raise StateError(
            f"state url must start with memory://, sqlite:/// or redis://, got {shown!r}"
        )
    try:
        backend = importlib.import_module(f"agentsec.state.{module}")
    except ImportError as exc:
        raise StateError(f"state backend {scheme!r} is not available: {exc}") from exc
    store: StateStore = backend.open(url, namespace)
    return store


def prefix(namespace: str) -> str:
    """The key prefix every backend uses for ``namespace``."""
    return f"agentsec:{namespace}:"
