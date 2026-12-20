"""State replicas share through Redis: request limits, token budgets and replica id leases.

Optional (``pip install "ai-agent-security-toolkit[gateway,redis]"``). Without it each process
keeps its own limits in memory, which is right for one replica. Every call fails closed: when
Redis cannot answer, the request gets a 503 rather than skipping a limit.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import math
import secrets
import threading
import time
from collections.abc import Callable
from typing import Any

_LOG = logging.getLogger("agentsec.gateway")
TIMEOUT_S = 1.0  # a Redis call runs on a worker thread; a slow one must not hold it long
ACTIVE_TTL_S = 900  # a crashed replica's in-flight count is forgotten after this
DAY_S = 86400
HOUR_S = 3600


class SharedStateError(Exception):
    """Redis did not answer: the caller fails closed."""


class Limited(Exception):
    def __init__(self, code: str, retry_after: int | None = None) -> None:
        super().__init__(code)
        self.code, self.retry_after = code, retry_after


def connect(url: str) -> Any:
    try:
        import redis
    except ImportError as e:  # pragma: no cover - depends on the install
        raise RuntimeError(
            'shared_state needs the redis extra: pip install "ai-agent-security-toolkit'
            '[gateway,redis]"'
        ) from e
    from agentsec.state.redis import tls_kwargs

    return redis.Redis.from_url(
        url,
        socket_timeout=TIMEOUT_S,
        socket_connect_timeout=TIMEOUT_S,
        decode_responses=True,
        **tls_kwargs(url),
    )


class SharedState:
    """Limits and leases over a Redis client (``redis.Redis`` or a test double)."""

    def __init__(
        self,
        client: Any,
        prefix: str = "agentsec:",
        clock: Callable[[], float] = time.time,
        active_ttl_s: float = ACTIVE_TTL_S,
    ) -> None:
        self._r, self._prefix, self._clock = client, prefix, clock
        # Longer than any request may run: a count expiring under a live request undercounts.
        self._active_ttl = max(ACTIVE_TTL_S, math.ceil(active_ttl_s))

    def _key(self, kind: str, user: str, *rest: object) -> str:
        # Hashed: names stay out of Redis, and no character in one can reach another key.
        digest = hashlib.sha256(user.encode("utf-8")).hexdigest()[:32]
        return ":".join([f"{self._prefix}{kind}", digest, *map(str, rest)])

    def _call(self, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Limited:
            raise
        except Exception as e:  # noqa: BLE001 - redis errors, timeouts, refused connections
            raise SharedStateError(type(e).__name__) from None

    def _counter(self, key: str, ttl: int, by: int = 1) -> int:
        # SET NX EX first: the key always has an expiry, even if this process dies after it.
        self._r.set(key, 0, ex=ttl, nx=True)
        return int(self._r.incrby(key, by))

    # -------------------------------------------------------------- requests
    def acquire(self, user: str, per_min: int, concurrent: int) -> None:
        """Count a request against ``user``'s per-minute rate and in-flight limit, or raise
        :class:`Limited`. A successful call must be paired with :meth:`release`."""

        def run() -> None:
            minute = int(self._clock() // 60)
            # Fixed one-minute windows, shared by every replica.
            if self._counter(self._key("rate", user, minute), 120) > per_min:
                raise Limited("rate_limited")
            active = self._key("active", user)
            self._r.set(active, 0, ex=self._active_ttl, nx=True)
            n = int(self._r.incr(active))
            try:
                if n > concurrent:
                    raise Limited("rate_limited")
                self._r.expire(active, self._active_ttl)
            except BaseException:
                # Not admitted, so give the slot back; a failed DECR leaves it to the TTL.
                with contextlib.suppress(Exception):
                    self._r.decr(active)
                raise

        self._call(run)

    def release(self, user: str) -> None:
        key = self._key("active", user)
        try:
            if int(self._r.decr(key)) < 0:
                # The count expired under a long request, so this one was not in it: undo only
                # this DECR (each release its own, so concurrent ones add up) and keep a TTL.
                self._r.incr(key)
                self._r.expire(key, self._active_ttl)
        except Exception:  # noqa: BLE001 - the key expires; the next acquire still counts
            _LOG.warning("shared state: could not release a request slot", exc_info=True)

    # ------------------------------------------------------------- budgets
    def budget_check(self, user: str, per_day: int) -> None:
        """Raise :class:`Limited` when ``user`` spent ``per_day`` tokens in the last 24 hours."""

        def run() -> None:
            hour = int(self._clock() // HOUR_S)
            hours = range(hour - 23, hour + 1)
            spent = self._r.mget([self._key("budget", user, h) for h in hours])
            counts = [int(v or 0) for v in spent]
            if sum(counts) < per_day:
                return
            # Retry when enough of the oldest hours have left the window to go under budget.
            over, wait = sum(counts) - per_day, HOUR_S
            for i, n in enumerate(counts):
                over -= n
                if over < 0:
                    wait = (i + 1) * HOUR_S - int(self._clock() % HOUR_S)
                    break
            raise Limited("budget_exceeded", max(1, wait))

        self._call(run)

    def budget_charge(self, user: str, tokens: int) -> None:
        # shortcut: hourly buckets, so the 24-hour window moves in steps of up to an hour;
        # use a sorted set of (time, tokens) if budgets need second precision.
        if tokens > 0:
            hour = int(self._clock() // HOUR_S)
            self._call(
                lambda: self._counter(self._key("budget", user, hour), DAY_S + HOUR_S, tokens)
            )

    # -------------------------------------------------------------- leases
    def claim(self, replica_id: str, lease_s: float) -> Lease:
        """Claim ``replica_id`` so no other live replica writes the same audit chain."""
        return Lease(self, f"{self._prefix}replica:{replica_id}", replica_id, lease_s)


class Lease:
    """A replica id held in Redis, renewed in the background until :meth:`release`."""

    def __init__(self, state: SharedState, key: str, replica_id: str, lease_s: float) -> None:
        self._r, self._key, self.replica_id = state._r, key, replica_id
        self._ttl = max(1, math.ceil(lease_s))
        self._nonce = secrets.token_hex(16)
        self._lost = False
        self._confirmed = time.monotonic()  # set before the claim, so never later than it
        if not state._call(lambda: self._r.set(key, self._nonce, ex=self._ttl, nx=True)):
            raise SharedStateError(
                f"replica id {replica_id!r} is held by another live replica; give each its own"
            )
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._renew, name="agentsec-lease", daemon=True)
        self._thread.start()

    @property
    def lost(self) -> bool:
        """True once the lease may have expired: taken by another, or not confirmed for a TTL."""
        return self._lost or time.monotonic() - self._confirmed >= self._ttl

    def renew_once(self) -> bool:
        """Extend the lease if it is still ours. False: lost (taken, deleted, or unconfirmed)."""
        started = time.monotonic()
        try:
            if self._r.get(self._key) != self._nonce:
                return False
            # shortcut: GET then EXPIRE is not atomic; a lease taken in between is extended
            # once more. A Lua compare-and-expire closes it if that ever matters.
            self._r.expire(self._key, self._ttl)
            self._confirmed = started
            return True
        except Exception:  # noqa: BLE001 - a Redis blip: retry, until the TTL may have run out
            _LOG.warning("shared state: replica lease renewal failed", exc_info=True)
            return not self.lost

    def _renew(self) -> None:
        while not self._stop.wait(self._ttl / 3):
            if not self.renew_once():
                self._lost = True
                _LOG.error(
                    "replica id %s: lease lost; another replica may share its chain",
                    self.replica_id,
                )
                return

    def release(self) -> None:
        self._stop.set()
        self._lost = True  # given up: requests still running must not write the chain any more
        try:
            if self._r.get(self._key) == self._nonce:
                self._r.delete(self._key)
        except Exception:  # noqa: BLE001 - it expires on its own
            _LOG.warning("shared state: could not release the replica lease", exc_info=True)
