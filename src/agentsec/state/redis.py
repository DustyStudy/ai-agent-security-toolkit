"""``redis://host:port/db`` (or ``rediss://`` for TLS): a store every replica on every host shares.

Needs the redis extra: ``pip install "ai-agent-security-toolkit[redis]"``. TTLs are kept by
the Redis server in milliseconds. Every Redis error, timeout or refused connection raises
:class:`~agentsec.state.StateError`, so callers fail closed. A password goes in the URL
(``redis://:password@host``), set through ``AGENTSEC_STATE_URL`` from a secret, never in a
committed file; error messages never echo the URL.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from agentsec.state import StateError, prefix

__all__ = ["RedisStore", "open"]

TIMEOUT_S = 2.0  # a call must not hold a worker thread long when Redis is unreachable

# INCRBY, and an expiry only when this call created the key: one script, so atomic.
_INCR = """
local existed = redis.call('EXISTS', KEYS[1])
local value = redis.call('INCRBY', KEYS[1], ARGV[1])
if existed == 0 and ARGV[2] ~= '' then
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return value
"""


# DEL only if the key still holds ARGV[1] (a lease released late keeps the new holder's).
_CAD = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""

# SET KEYS[1] only while the fence KEYS[2] holds ARGV[2]; ARGV[3]: PX in ms, or ''.
_FENCED = """
if redis.call('GET', KEYS[2]) ~= ARGV[2] then
  return 0
end
if ARGV[3] ~= '' then
  redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[3])
else
  redis.call('SET', KEYS[1], ARGV[1])
end
return 1
"""


def _ms(ttl: float | None) -> int | None:
    if ttl is None:
        return None
    if ttl <= 0:
        raise ValueError("ttl must be positive seconds, or None for no expiry")
    return max(1, math.ceil(ttl * 1000))


class RedisStore:
    def __init__(self, client: Any, namespace: str) -> None:
        self._r = client
        self._prefix = prefix(namespace)
        self._incr = client.register_script(_INCR)
        self._closed = False

    def _key(self, key: str) -> str:
        return self._prefix + key

    def _call(self, fn: Callable[[], Any]) -> Any:
        if self._closed:
            raise StateError("state store is closed")
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - redis errors, timeouts, refused connections
            # The type only: a message may carry the host or other connection details.
            raise StateError(f"redis state store: {type(exc).__name__}") from None

    def get(self, key: str) -> bytes | None:
        value = self._call(lambda: self._r.get(self._key(key)))
        return None if value is None else bytes(value)

    def set(self, key: str, value: bytes, ttl: float | None = None) -> None:
        px = _ms(ttl)
        self._call(lambda: self._r.set(self._key(key), bytes(value), px=px))

    def set_if_absent(self, key: str, value: bytes, ttl: float | None = None) -> bool:
        px = _ms(ttl)
        return bool(self._call(lambda: self._r.set(self._key(key), bytes(value), px=px, nx=True)))

    def incr(self, key: str, amount: int = 1, ttl: float | None = None) -> int:
        px = _ms(ttl)
        args = [int(amount), "" if px is None else str(px)]
        try:
            return int(self._call(lambda: self._incr(keys=[self._key(key)], args=args)))
        except StateError as exc:
            if "ResponseError" in str(exc):  # INCRBY on a value that is not an integer
                raise StateError(f"state key {key!r} does not hold an integer") from None
            raise

    def delete(self, key: str) -> None:
        self._call(lambda: self._r.delete(self._key(key)))

    def compare_and_delete(self, key: str, expected: bytes) -> bool:
        keys = [self._key(key)]
        return bool(self._call(lambda: self._r.eval(_CAD, 1, *keys, bytes(expected))))

    def set_fenced(
        self, key: str, value: bytes, fence_key: str, fence_value: bytes, ttl: float | None = None
    ) -> bool:
        px = _ms(ttl)
        keys = [self._key(key), self._key(fence_key)]
        args = [bytes(value), bytes(fence_value), "" if px is None else str(px)]
        return bool(self._call(lambda: self._r.eval(_FENCED, 2, *keys, *args)))

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self._r.close()
            except Exception:  # noqa: BLE001, S110 - closing a dead connection is not an error
                pass


def tls_kwargs(url: str) -> dict[str, Any]:
    """Extra ``Redis.from_url`` arguments that make ``rediss://`` check the host name."""
    parts = urlsplit(url)
    if parts.scheme.lower() == "rediss" and "ssl_cert_reqs" not in parts.query.lower():
        # redis-py 5 does not check the host name by default (6 does); the URL's own
        # ssl_check_hostname (allowed only past --allow-plaintext-redis) still wins.
        return {"ssl_check_hostname": True}
    return {}


def open(url: str, namespace: str) -> RedisStore:  # noqa: A001 - the backend entry point
    try:
        import redis
    except ImportError:
        raise StateError(
            'the redis state backend needs the redis extra: pip install "ai-agent-security-toolkit'
            '[redis]"'
        ) from None
    extra = tls_kwargs(url)
    try:
        client = redis.Redis.from_url(
            url, socket_timeout=TIMEOUT_S, socket_connect_timeout=TIMEOUT_S, **extra
        )
    except ValueError:
        raise StateError("redis state url is not valid (redis://host:port/db)") from None
    return RedisStore(client, namespace)
