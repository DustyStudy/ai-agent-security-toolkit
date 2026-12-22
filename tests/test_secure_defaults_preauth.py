"""1.0 secure defaults: per-client-address limit on failed authentication (lane A)."""

from __future__ import annotations

import types

import pytest

from agentsec.gateway import Gateway, identity
from agentsec.middleware.audit import MemorySink
from agentsec.state import open_store
from tests.test_gateway import USER, FakeUpstream, call, chat, write_config

LISTEN = "listen: {auth_failures_per_min: 3}\n"


@pytest.fixture(autouse=True)
def _one_minute(monkeypatch):
    # The limiter keys failures by wall-clock minute: pin it mid-minute so a test's calls never
    # straddle :00 and land in two windows.
    monkeypatch.setattr(identity, "time", types.SimpleNamespace(time=lambda: 6_000_030.0))


def _gw(tmp_path, store=None):
    tmp_path.mkdir(exist_ok=True)
    gw = Gateway(
        write_config(tmp_path, extra=LISTEN),
        transport=FakeUpstream(),
        sink=MemorySink(),
        allow_unprotected_header_identity=True,
    )
    if store is not None:
        gw.use_auth_failure_store(store)
    return gw


def _try(app, peer):
    return call(app, body=chat(), headers=USER, peer=peer)[0]


def test_default_limit_is_on(tmp_path):
    assert write_config(tmp_path).auth_failures_per_min == 60


def test_failures_from_one_address_get_429_before_identity(tmp_path):
    app = _gw(tmp_path)
    # Header mode: identity headers from a non-loopback peer are refused (401).
    assert [_try(app, "10.0.0.5") for _ in range(3)] == [401, 401, 401]
    assert _try(app, "10.0.0.5") == 429
    assert _try(app, "10.0.0.6") == 401  # another address keeps its own count
    assert _try(app, "127.0.0.1") == 200  # successes are never limited


def test_count_is_shared_across_replicas(tmp_path):
    store = open_store("memory://", "gateway-preauth-test")
    a, b = _gw(tmp_path / "a", store), _gw(tmp_path / "b", store)
    for _ in range(2):
        assert _try(a, "10.0.0.9") == 401
    assert _try(b, "10.0.0.9") == 401  # third failure, on the other replica
    assert _try(a, "10.0.0.9") == 429


def test_zero_turns_it_off(tmp_path):
    app = Gateway(
        write_config(tmp_path, extra="listen: {auth_failures_per_min: 0}\n"),
        transport=FakeUpstream(),
        sink=MemorySink(),
        allow_unprotected_header_identity=True,
    )
    assert {_try(app, "10.0.0.5") for _ in range(5)} == {401}
