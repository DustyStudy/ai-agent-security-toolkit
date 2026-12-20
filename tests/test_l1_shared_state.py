"""Shared state through Redis: limits and budgets hold across replicas, and each replica id
(its audit chain) is held by one live replica only. Redis is faked; no server needed."""

from __future__ import annotations

import pytest

from agentsec.gateway import ConfigError, Gateway
from agentsec.gateway.shared import Limited, SharedState, SharedStateError
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import FakeUpstream, call, chat, write_config


class FakeRedis:
    """The few commands SharedState uses, with a manual clock for expiry."""

    def __init__(self) -> None:
        self.data: dict[str, object] = {}
        self.ttl: dict[str, float] = {}
        self.now = 0.0
        self.down = False

    def _live(self, key):
        if self.down:
            raise ConnectionError("redis down")
        if key in self.ttl and self.now >= self.ttl[key]:
            self.data.pop(key, None)
            self.ttl.pop(key, None)
        return key in self.data

    def set(self, key, value, ex=None, nx=False):
        if nx and self._live(key):
            return None
        self._live(key)
        self.data[key] = value
        if ex is not None:
            self.ttl[key] = self.now + ex
        return True

    def get(self, key):
        return self.data.get(key) if self._live(key) else None

    def incrby(self, key, by):
        self._live(key)
        self.data[key] = int(self.data.get(key, 0)) + by
        return self.data[key]

    def incr(self, key):
        return self.incrby(key, 1)

    def decr(self, key):
        return self.incrby(key, -1)

    def expire(self, key, seconds):
        if self._live(key):
            self.ttl[key] = self.now + seconds
        return True

    def mget(self, keys):
        return [self.get(k) for k in keys]

    def delete(self, key):
        self.data.pop(key, None)


SHARED = "shared_state:\n  redis: env:AGENTSEC_TEST_REDIS\n  replica_id: {rid}\n"


def replica(tmp_path, redis, rid="r1", extra=""):
    cfg = write_config(tmp_path, extra=SHARED.format(rid=rid) + extra)
    return Gateway(
        cfg,
        transport=FakeUpstream(),
        sink=MemorySink(),
        shared_client=redis,
        allow_unprotected_header_identity=True,
    )


def test_rate_limits_hold_across_replicas(tmp_path):
    redis = FakeRedis()
    limits = "limits:\n  requests_per_min: 3\n"
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = replica(tmp_path / "a", redis, "a", limits)
    b = replica(tmp_path / "b", redis, "b", limits)
    for app in (a, b):  # one fixed minute: calls straddling a real minute boundary reset the count
        app._shared._clock = lambda: 600.0
    statuses = [call(app, body=chat())[0] for app in (a, b, a, b)]
    assert statuses == [200, 200, 200, 429]


def test_concurrency_counts_across_replicas_and_is_released():
    state = SharedState(FakeRedis(), clock=lambda: 0.0)
    state.acquire("alice", per_min=100, concurrent=1)
    with pytest.raises(Limited):
        state.acquire("alice", per_min=100, concurrent=1)
    state.acquire("bob", per_min=100, concurrent=1)  # per user
    state.release("alice")
    state.acquire("alice", per_min=100, concurrent=1)


def test_token_budget_is_shared_and_rolls_off_after_a_day():
    now = [0.0]
    state = SharedState(FakeRedis(), clock=lambda: now[0])
    state.budget_charge("alice", 600)
    now[0] = 5 * 3600
    state.budget_charge("alice", 500)
    with pytest.raises(Limited) as e:
        state.budget_check("alice", 1000)
    # Under budget once the first hour's 600 leaves the 24-hour window.
    assert e.value.code == "budget_exceeded" and e.value.retry_after == 19 * 3600
    now[0] = 24 * 3600 + 1
    state.budget_check("alice", 1000)


def test_redis_down_fails_closed(tmp_path):
    redis = FakeRedis()
    app = replica(tmp_path, redis)
    redis.down = True
    status, body = call(app, body=chat())
    assert status == 503 and body["error"]["code"] == "shared_state_unavailable"


def test_users_are_hashed_in_redis_keys():
    redis = FakeRedis()
    SharedState(redis, clock=lambda: 0.0).acquire("alice:rate:x", per_min=5, concurrent=5)
    assert redis.data and not any("alice" in k for k in redis.data)


def test_a_replica_id_is_held_by_one_live_replica(tmp_path):
    redis = FakeRedis()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = replica(tmp_path / "a", redis, "r1")
    with pytest.raises(ConfigError, match="held by another live replica"):
        replica(tmp_path / "b", redis, "r1")
    first.close()
    replica(tmp_path / "b", redis, "r1").close()  # free once released


def test_a_lost_lease_makes_the_replica_unready(tmp_path):
    redis = FakeRedis()
    app = replica(tmp_path, redis, "r1", extra="admin:\n  port: 9100\n")
    redis.data[next(k for k in redis.data if k.endswith("replica:r1"))] = "someone-else"
    assert app._lease.renew_once() is False
    app._lease._lost = True
    status, body = call(app.admin, path="/readyz", method="GET", headers=[(b"host", b"127.0.0.1")])
    assert status == 503 and body["status"] == "replica_lease_lost"
    app.close()


def test_replica_id_names_the_audit_file(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_REPLICA_ID", "pod-7")
    cfg = write_config(tmp_path, extra="audit:\n  file: audit-{replica_id}.jsonl\n")
    assert cfg.replica_id == "pod-7" and cfg.audit_file.endswith("audit-pod-7.jsonl")


@pytest.mark.parametrize(
    ("extra", "match"),
    [
        ("shared_state:\n  redis: redis://:pw@cache:6379\n", "reference"),
        ("shared_state:\n  redis: env:R\n  lease_s: 1\n", "lease_s"),
        ("shared_state:\n  replica_id: ../evil\n", "replica id"),
    ],
)
def test_unsafe_shared_state_config_is_refused(tmp_path, extra, match):
    with pytest.raises(ConfigError, match=match):
        write_config(tmp_path, extra=extra)


def test_shared_state_errors_are_typed_not_raw():
    redis = FakeRedis()
    redis.down = True
    with pytest.raises(SharedStateError, match="ConnectionError"):
        SharedState(redis).acquire("a", 1, 1)


def test_a_lease_not_confirmed_for_its_ttl_is_lost_and_stops_requests(tmp_path, monkeypatch):
    """Redis down longer than the lease: another replica could take the id, so stop serving."""
    from agentsec.gateway import shared

    now = [1000.0]
    monkeypatch.setattr(shared.time, "monotonic", lambda: now[0])
    redis = FakeRedis()
    app = replica(tmp_path, redis, "r1")  # lease_s defaults to 30
    redis.down = True
    now[0] += 10
    assert app._lease.renew_once() is True and not app._lease.lost  # a blip within the TTL
    now[0] += 25
    assert app._lease.renew_once() is False and app._lease.lost
    redis.down = False
    status, body = call(app, body=chat())
    assert status == 503 and body["error"]["code"] == "replica_lease_lost"
    app.close()


def test_a_failed_expire_gives_the_concurrency_slot_back():
    redis = FakeRedis()
    state = SharedState(redis, clock=lambda: 0.0)
    real = redis.expire

    def broken(*_):
        raise ConnectionError("blip")

    redis.expire = broken
    with pytest.raises(SharedStateError):
        state.acquire("alice", per_min=100, concurrent=1)
    redis.expire = real
    state.acquire("alice", per_min=100, concurrent=1)  # the failed attempt holds no slot


def test_a_charge_redis_missed_is_added_before_the_next_check():
    from agentsec.gateway.app import HttpError, _SharedBudget

    redis = FakeRedis()
    budget = _SharedBudget(SharedState(redis, clock=lambda: 0.0), per_day=50)
    redis.down = True
    budget.charge("alice", 60)  # the answer went out while Redis was down
    with pytest.raises(HttpError) as e:
        budget.check("alice")
    assert e.value.code == "shared_state_unavailable"  # still down: refused, debt kept
    redis.down = False
    budget.check("bob")  # other users are not charged
    with pytest.raises(HttpError) as e:
        budget.check("alice")
    assert e.value.code == "budget_exceeded"


def test_a_release_after_the_count_expired_frees_no_extra_slot():
    # A request held past ACTIVE_TTL_S: its release must not DECR a missing key to -1.
    from agentsec.gateway.shared import ACTIVE_TTL_S

    r = FakeRedis()
    s = SharedState(r, clock=lambda: r.now)
    for _ in range(2):
        s.acquire("mallory", 1000, 2)
    r.now += ACTIVE_TTL_S + 1
    for _ in range(2):
        s.release("mallory")
    s.acquire("mallory", 1000, 2)
    s.acquire("mallory", 1000, 2)
    with pytest.raises(Limited):
        s.acquire("mallory", 1000, 2)
    key = next(k for k in r.data if ":active:" in k)
    assert key in r.ttl  # never left without an expiry


def test_concurrent_late_releases_neither_free_nor_lock_slots():
    # Two requests held past ACTIVE_TTL_S, released one after the other (as two replicas would):
    # each undoes only its own DECR, so the count ends at 0, not -2 (free slots) or 1 (lockout).
    from agentsec.gateway.shared import ACTIVE_TTL_S

    r = FakeRedis()
    s = SharedState(r, clock=lambda: r.now)
    s.acquire("mallory", 1000, 2)
    s.acquire("mallory", 1000, 2)
    r.now += ACTIVE_TTL_S + 1
    key = s._key("active", "mallory")
    r.decr(key), r.decr(key)  # both DECRs land before either correction
    r.data[key] = 0  # what the two corrections (+1 each) bring it back to
    s.release("mallory")  # and a third, ordinary late release, on its own
    assert int(r.get(key)) == 0
    s.acquire("mallory", 1000, 1)  # an idle user is never locked out


def test_a_request_cannot_outlive_its_count(tmp_path):
    # With slow upstreams a request may run past 15 minutes: the in-flight count must outlast
    # it, or a new request reuses the expired count and the old one's release frees its slot.
    from agentsec.gateway.app import MAX_CHECK_S
    from agentsec.gateway.shared import ACTIVE_TTL_S

    assert replica(tmp_path, FakeRedis())._shared._active_ttl == ACTIVE_TTL_S  # defaults
    (tmp_path / "s").mkdir()
    slow = replica(tmp_path / "s", FakeRedis(), extra="limits: {upstream_timeout_s: 600}\n")
    assert slow._shared._active_ttl >= 30 + 2 * 600 + 2 * MAX_CHECK_S
