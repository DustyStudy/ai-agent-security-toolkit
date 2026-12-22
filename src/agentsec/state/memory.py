"""``memory://``: a store in this process only, for development and single-process use.

Nothing survives a restart and no other process or replica sees it. Every operation takes
one lock, so ``set_if_absent`` and ``incr`` are atomic across threads.
"""

from __future__ import annotations

import threading
import time

from agentsec.state import StateError, prefix

__all__ = ["MemoryStore", "open"]

SWEEP_EVERY = 1024  # at least this many writes between sweeps of expired keys


class MemoryStore:
    def __init__(self, namespace: str, *, clock: object = None) -> None:
        self._prefix = prefix(namespace)
        self._data: dict[str, tuple[bytes, float | None]] = {}  # key -> (value, deadline)
        self._lock = threading.Lock()
        self._now = clock if callable(clock) else time.monotonic
        self._closed = False
        self._writes = 0
        self._sweep_at = SWEEP_EVERY

    def _key(self, key: str) -> str:
        if self._closed:
            raise StateError("state store is closed")
        return self._prefix + key

    def _deadline(self, ttl: float | None) -> float | None:
        if ttl is None:
            return None
        if ttl <= 0:
            raise ValueError("ttl must be positive seconds, or None for no expiry")
        now: float = self._now()
        return now + ttl

    def _live(self, k: str) -> tuple[bytes, float | None] | None:
        """The entry at ``k`` unless it expired (expired entries are dropped). Lock held."""
        entry = self._data.get(k)
        if entry is not None and entry[1] is not None and entry[1] <= self._now():
            del self._data[k]
            return None
        return entry

    def _wrote(self) -> None:
        """Drop expired keys now and then, so keys never read again do not pile up. Lock held.
        The next sweep waits for as many writes as keys were left: amortised O(1) per write."""
        self._writes += 1
        if self._writes >= self._sweep_at:
            now = self._now()
            for k in [k for k, (_, d) in self._data.items() if d is not None and d <= now]:
                del self._data[k]
            self._writes, self._sweep_at = 0, max(SWEEP_EVERY, len(self._data))

    def get(self, key: str) -> bytes | None:
        with self._lock:
            entry = self._live(self._key(key))
            return None if entry is None else entry[0]

    def set(self, key: str, value: bytes, ttl: float | None = None) -> None:
        with self._lock:
            self._data[self._key(key)] = (bytes(value), self._deadline(ttl))
            self._wrote()

    def set_if_absent(self, key: str, value: bytes, ttl: float | None = None) -> bool:
        with self._lock:
            k = self._key(key)
            if self._live(k) is not None:
                return False
            self._data[k] = (bytes(value), self._deadline(ttl))
            self._wrote()
            return True

    def incr(self, key: str, amount: int = 1, ttl: float | None = None) -> int:
        with self._lock:
            k = self._key(key)
            entry = self._live(k)
            if entry is None:
                value, deadline = 0, self._deadline(ttl)
            else:
                try:
                    value = int(entry[0])
                except ValueError:
                    raise StateError(f"state key {key!r} does not hold an integer") from None
                deadline = entry[1]
            value += amount
            self._data[k] = (str(value).encode(), deadline)
            self._wrote()
            return value

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(self._key(key), None)

    def compare_and_delete(self, key: str, expected: bytes) -> bool:
        with self._lock:
            k = self._key(key)
            entry = self._live(k)
            if entry is None or entry[0] != bytes(expected):
                return False
            del self._data[k]
            return True

    def set_fenced(
        self, key: str, value: bytes, fence_key: str, fence_value: bytes, ttl: float | None = None
    ) -> bool:
        with self._lock:
            fence = self._live(self._key(fence_key))
            if fence is None or fence[0] != bytes(fence_value):
                return False
            self._data[self._key(key)] = (bytes(value), self._deadline(ttl))
            return True

    def close(self) -> None:
        with self._lock:
            self._data.clear()
            self._closed = True


def open(url: str, namespace: str) -> MemoryStore:  # noqa: A001 - the backend entry point
    if url.rstrip("/") != "memory:":
        raise StateError(f"memory state url takes no host or path: {url!r}")
    return MemoryStore(namespace)
