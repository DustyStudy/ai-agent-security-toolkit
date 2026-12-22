"""Check deadlines, per-user rate and token budgets, and the pre-auth audit budget."""

from __future__ import annotations

import ipaddress
import math
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from agentsec.gateway.app.common import (
    _LOG,
    PREAUTH_AUDIT_MAX_PEERS,
    PREAUTH_AUDIT_TOTAL_BURST,
    PREAUTH_AUDIT_TOTAL_PER_MIN,
    HttpError,
)
from agentsec.gateway.shared import Limited, SharedState, SharedStateError
from agentsec.integrations.litellm_policy import (
    MAX_CHECK_S,
)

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


AuditBudget = _AuditBudget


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
