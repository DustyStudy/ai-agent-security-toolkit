"""Stage 3 fixes N3, N6, A6: PDP rate limits and write-back data flow persist across checks,
rediss:// verifies the host name, and the header-mode auth limiter spares the sidecar."""

from __future__ import annotations

import os
import uuid
import warnings
from pathlib import Path
from typing import Any

import pytest

from agentsec.pdp.engine import Engine
from agentsec.sandbox import Policy
from agentsec.state import StateStore, open_store
from tests.test_state_store import redis_url

RATE = {
    "tools": {"ping": {"allow_extra_args": True}},
    "rate_limit": {"max_calls": 5, "window_s": 60},
}
FLOW = {
    "tools": {
        "get_ticket": {"returns_sensitive": True, "allow_extra_args": True},
        "post_comment": {"public_sink": True, "allow_extra_args": True},
    }
}
SECRET = (
    "internal customer record: account 4417 balance 99812 owner Jane Q Example, notes: "
    "escalate to tier3"
)


@pytest.fixture(params=["sqlite", "redis"])
def store(request: pytest.FixtureRequest, tmp_path: Path) -> Any:
    if request.param == "sqlite":
        s: StateStore = open_store(f"sqlite:///{(tmp_path / 's.db').as_posix()}", "pdp")
    else:
        url = redis_url()
        if url is None:
            pytest.skip("no redis server (set AGENTSEC_TEST_REDIS_URL)")
        s = open_store(url, f"pdp-{uuid.uuid4().hex[:12]}")
    yield s
    s.close()


def _engines(policy: dict[str, Any], store: StateStore, tmp_path: Path) -> list[Engine]:
    """Two replicas on one store: each check goes to the other, as behind a load balancer."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        pol = Policy.from_dict(policy)
        return [Engine(pol, tmp_path, profile="strict", store=store) for _ in range(2)]


def test_n3_rate_limit_trips_at_the_pdp(store: StateStore, tmp_path: Path) -> None:
    engines = _engines(RATE, store, tmp_path)
    outs = [
        engines[i % 2].check_tool_call("ci", {"tool": "ping", "session_id": "s"}) for i in range(7)
    ]
    assert [o["action"] for o in outs] == ["allow"] * 5 + ["block"] * 2
    assert outs[5]["reason_code"] == "budget.rate_limited"
    # Another caller's session has its own window.
    assert engines[0].check_tool_call("other", {"tool": "ping", "session_id": "s"})["action"] == (
        "allow"
    )


def test_no_rate_limit_stores_no_call_times(store: StateStore, tmp_path: Path) -> None:
    """Without a rate_limit the record keeps no call times: an hour of them made every check
    parse and rewrite a record that grew with the session (the 1.0 PDP latency regression)."""
    import json

    from agentsec.pdp.sessions import session_key

    a, b = _engines({"tools": RATE["tools"], "rate_limit": None}, store, tmp_path)
    for i in range(4):
        assert (a, b)[i % 2].check_tool_call("ci", {"tool": "ping", "session_id": "s"})[
            "action"
        ] == "allow"
    record = json.loads(store.get(f"session:{session_key('ci')}") or b"{}")
    assert record["times"] == [] and record["total"] == 4
    # With a rate_limit the times are kept, so replicas share the window (N3).
    a, b = _engines(RATE, store, tmp_path)
    a.check_tool_call("rl", {"tool": "ping", "session_id": "s"})
    record = json.loads(store.get(f"session:{session_key('rl')}") or b"{}")
    assert len(record["times"]) == 1


def test_call_times_are_pruned_to_the_rate_window(store: StateStore) -> None:
    """Only the rate_limit window is kept: an hour of times at 120/60s is up to 7200 entries,
    parsed on every check. The rate check counts only times inside the window."""
    import json
    import time

    from agentsec.pdp.sessions import StoreSessions

    sessions, sid = StoreSessions(store), "s"
    now = time.time()
    old = {"calls": {}, "total": 3, "taint": [], "times": [now - 3000, now - 61, now - 30]}
    store.set(f"session:{sid}", json.dumps(old).encode())
    with sessions.locked(sid):
        sessions.record(sid, "ping", False, window_s=60)
    times = json.loads(store.get(f"session:{sid}") or b"{}")["times"]
    assert len(times) == 2 and times[0] == now - 30 and times[1] >= now
    with sessions.locked(sid):
        sessions.record(sid, "ping", False, window_s=None)  # no rate_limit: none appended
    assert json.loads(store.get(f"session:{sid}") or b"{}")["times"] == []


def test_n3_sensitive_result_to_public_sink_is_blocked(store: StateStore, tmp_path: Path) -> None:
    a, b = _engines(FLOW, store, tmp_path)
    assert a.check_tool_call("ci", {"tool": "get_ticket", "session_id": "s"})["action"] == "allow"
    assert (
        b.check_tool_result("ci", {"tool": "get_ticket", "session_id": "s", "result": SECRET})[
            "action"
        ]
        == "allow"
    )
    out = a.check_tool_call(
        "ci", {"tool": "post_comment", "session_id": "s", "arguments": {"body": SECRET}}
    )
    assert out["action"] == "block"
    assert out["reason_code"] == "flow.sensitive_to_sink"
    # Unrelated text still goes out, and another caller never saw the record.
    ok = {"tool": "post_comment", "session_id": "s", "arguments": {"body": "build is green"}}
    assert b.check_tool_call("ci", ok)["action"] == "allow"
    leak = {"tool": "post_comment", "session_id": "s", "arguments": {"body": SECRET}}
    assert b.check_tool_call("other", leak)["action"] == "allow"


def test_n3_corrupt_flow_state_fails_closed(tmp_path: Path) -> None:
    store = open_store("memory://", "pdp")
    (engine,) = _engines(FLOW, store, tmp_path)[:1]
    from agentsec.pdp.sessions import session_key

    store.set(
        f"session:{session_key('ci')}",
        b'{"calls": {}, "total": 0, "taint": [], "flow": {"sensitive": [1]}}',
    )
    with pytest.raises(ValueError):
        engine.sessions.load(session_key("ci"))


# --- N6: rediss:// checks the host name -------------------------------------------------


def _from_url_kwargs(monkeypatch: pytest.MonkeyPatch, url: str) -> dict[str, Any]:
    redis = pytest.importorskip("redis")
    from agentsec.state import redis as backend

    seen: dict[str, Any] = {}
    real = redis.Redis.from_url

    def fake(u: str, **kw: Any) -> Any:
        seen.update(kw)
        return real("redis://127.0.0.1:1/0")  # never connected

    monkeypatch.setattr(redis.Redis, "from_url", staticmethod(fake))
    backend.open(url, "t").close()
    return seen


def test_n6_rediss_sets_check_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    kw = _from_url_kwargs(monkeypatch, "rediss://cache.internal:6380/0")
    assert kw.get("ssl_check_hostname") is True


def test_n6_plain_redis_and_explicit_cert_reqs_are_left_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "ssl_check_hostname" not in _from_url_kwargs(monkeypatch, "redis://127.0.0.1:6379/0")
    # An explicit ssl_cert_reqs (only past --allow-plaintext-redis) is the operator's choice:
    # forcing a host check onto CERT_NONE makes redis-py 5 raise on connect.
    url = "rediss://cache.internal:6380/0?ssl_cert_reqs=required"
    assert "ssl_check_hostname" not in _from_url_kwargs(monkeypatch, url)


def test_n6_gateway_shared_state_rediss_sets_check_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redis = pytest.importorskip("redis")
    from agentsec.gateway import shared

    seen: dict[str, Any] = {}
    monkeypatch.setattr(redis.Redis, "from_url", staticmethod(lambda u, **kw: seen.update(kw)))
    shared.connect("rediss://cache.internal:6380/0")
    assert seen.get("ssl_check_hostname") is True
    seen.clear()
    shared.connect("redis://127.0.0.1:6379/0")
    assert "ssl_check_hostname" not in seen


# --- A6: a sidecar with the header secret is never 429'd by secretless peers -------------


def test_a6_sidecar_with_secret_not_locked_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types

    import agentsec.gateway.identity as identity
    from agentsec.gateway import Gateway
    from agentsec.middleware.audit import MemorySink
    from tests.test_gateway import USER, FakeUpstream, call, chat, write_config

    # The limiter keys failures by wall-clock minute: pin it mid-minute so 61 calls never
    # straddle :00 and land in two windows.
    monkeypatch.setattr(identity, "time", types.SimpleNamespace(time=lambda: 6_000_030.0))
    secret = "Zq3x9Lr0Vt7Mb2Ns5Kc8Hw1Pj4Gd6Fy-Ab_Cd"
    os.environ["AGENTSEC_TEST_A6_SECRET"] = secret
    try:
        cfg = write_config(
            tmp_path,
            extra="identity:\n  mode: header\n  header_secret: env:AGENTSEC_TEST_A6_SECRET\n",
        )
        app = Gateway(cfg, transport=FakeUpstream(), sink=MemorySink())
        sidecar = [*USER, (b"x-agentsec-proxy-secret", secret.encode())]
        assert call(app, body=chat(), headers=sidecar)[0] == 200
        codes = [call(app, body=chat(), headers=USER)[0] for _ in range(61)]
        # Secretless loopback requests are counted and then limited...
        assert codes[:60] == [401] * 60 and codes[60] == 429
        # ...but the sidecar presenting the secret is never answered 429.
        assert call(app, body=chat(), headers=sidecar)[0] == 200
        # A wrong secret is a failure like a missing one.
        wrong = [*USER, (b"x-agentsec-proxy-secret", b"x" * len(secret))]
        assert call(app, body=chat(), headers=wrong)[0] == 429
    finally:
        del os.environ["AGENTSEC_TEST_A6_SECRET"]
