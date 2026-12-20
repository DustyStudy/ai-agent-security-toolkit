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
import os
import re
from typing import Protocol, runtime_checkable

__all__ = ["ENV", "StateError", "StateStore", "default_url", "open_store"]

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

    def close(self) -> None: ...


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
        raise StateError(
            f"state url must start with memory://, sqlite:/// or redis://, got {scheme or url!r}"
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
