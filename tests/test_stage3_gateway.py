"""Stage 3 security review fixes: gateway group (X1, X2, A1, A3, A6, B3, B4)."""

from __future__ import annotations

import pytest

from agentsec.gateway import ConfigError, Gateway
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import FakeUpstream, write_config


def test_gateway_built_in_code_refuses_header_mode_without_secret(tmp_path):
    """X1: Gateway(config) enforces check_identity like `agentsec serve`."""
    sink = MemorySink()
    with pytest.raises(ConfigError, match="header_secret"):
        Gateway(write_config(tmp_path), transport=FakeUpstream(), sink=sink)
    assert sink.records == []  # refused before anything is written


def test_gateway_opt_out_keyword_still_builds(tmp_path):
    """X1: the explicit opt-out for embedders that check the peer themselves."""
    Gateway(
        write_config(tmp_path),
        transport=FakeUpstream(),
        sink=MemorySink(),
        allow_unprotected_header_identity=True,
    )


def test_missing_email_verified_is_refused_when_email_is_the_identity():
    """X2: no email_verified claim is not a verified address."""
    from agentsec.gateway.proxy_jwt import TokenRejected
    from tests.test_l1_proxy_jwt import token, verifier

    v = verifier(user_claim="email")
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email="alice@corp.example"))  # Google IAP: email, no email_verified
    with pytest.raises(TokenRejected, match="email_verified"):
        verifier().verify(token(sub="alice@corp.example"))  # an address in another claim
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email="alice@corp.example", email_verified=1))  # 1 == True in Python
    assert v.verify(token(email="alice@corp.example", email_verified=True))[0] == (
        "alice@corp.example"
    )


def test_issuer_verified_email_setting_accepts_a_missing_claim_only():
    """X2: email_verified_by_issuer for proxies that only pass verified addresses (IAP,
    Cloudflare Access); an explicit false is still refused."""
    from agentsec.gateway.proxy_jwt import TokenRejected
    from tests.test_l1_proxy_jwt import token, verifier

    v = verifier(user_claim="email", email_verified_by_issuer=True)
    assert v.verify(token(email="alice@corp.example"))[0] == "alice@corp.example"
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email="alice@corp.example", email_verified=False))
    # sub as the identity (IAP's accounts.google.com:123) never needed the claim
    assert verifier().verify(token(sub="accounts.google.com:123"))[0] == "accounts.google.com:123"


class _LoopCheckingStore:
    """A state store that records whether each call ran on an event loop thread."""

    def __init__(self):
        from agentsec.state import open_store

        self._inner = open_store("memory://", "stage3-a1")
        self.on_loop: list[bool] = []

    def _mark(self):
        import asyncio

        try:
            asyncio.get_running_loop()
            self.on_loop.append(True)
        except RuntimeError:
            self.on_loop.append(False)

    def get(self, key):
        self._mark()
        return self._inner.get(key)

    def incr(self, key, ttl=None):
        self._mark()
        return self._inner.incr(key, ttl=ttl)


def test_failed_auth_limiter_store_calls_run_off_the_event_loop(tmp_path):
    """A1: store.get/incr of the failed-auth limiter must not block the event loop."""
    from tests.test_gateway import USER, call, chat

    app = Gateway(
        write_config(tmp_path, extra="listen: {auth_failures_per_min: 3}\n"),
        transport=FakeUpstream(),
        sink=MemorySink(),
        allow_unprotected_header_identity=True,
    )
    store = _LoopCheckingStore()
    app.use_auth_failure_store(store)
    assert call(app, body=chat(), headers=USER, peer="10.0.0.5")[0] == 401
    assert store.on_loop and not any(store.on_loop)


def _monitor_bundle(root, revision, how):
    from agentsec.gateway.bundle import sign_bundle
    from tests.test_gateway_bundle import KEY, make_bundle, pem

    make_bundle(root, revision=revision)
    if how == "group-mode":
        text = (
            (root / "manifest.yaml")
            .read_text()
            .replace("group: eng", "group: eng\n    mode: monitor")
        )
        (root / "manifest.yaml").write_text(text)
    elif how == "tool-profile":
        eng = root / "policies" / "eng.yaml"
        eng.write_text(eng.read_text() + "profile: monitor\n")
    sign_bundle(root, pem(KEY))
    return root


@pytest.fixture
def no_monitor_consent(monkeypatch):
    from agentsec import profiles

    monkeypatch.delenv(profiles.ALLOW_ENV, raising=False)
    monkeypatch.setattr(profiles, "_flag_given", False)


@pytest.mark.parametrize("how", ["group-mode", "tool-profile"])
def test_reload_to_monitor_without_consent_is_rejected(tmp_path, how, no_monitor_consent):
    """A3: a hot-reloaded bundle cannot turn off blocking without --allow-monitor."""
    pytest.importorskip("cryptography")
    from tests.test_gateway import call, chat
    from tests.test_gateway_bundle import gateway, rev_of_last_request, who

    root = _monitor_bundle(tmp_path / "b", 1, None)
    app, sink, clock = gateway(tmp_path, root)
    _monitor_bundle(root, 2, how)
    clock.t = 11
    assert call(app, body=chat(), headers=who("eng"))[0] == 200
    assert rev_of_last_request(sink).startswith("bundle:1:")
    rejected = [r for r in sink.records if r["event"] == "gateway_bundle_rejected"]
    assert rejected and "monitor" in rejected[-1]["data"]["reason"]
    assert not [r for r in sink.records if r["event"] == "profile_downgrade"]


@pytest.mark.parametrize("how", ["group-mode", "tool-profile"])
def test_reload_to_monitor_with_consent_is_recorded(tmp_path, how, no_monitor_consent, monkeypatch):
    """A3: with consent the downgrade is audited and the loaded record names the modes."""
    pytest.importorskip("cryptography")
    from agentsec import profiles
    from tests.test_gateway import call, chat
    from tests.test_gateway_bundle import gateway, rev_of_last_request, who

    root = _monitor_bundle(tmp_path / "b", 1, None)
    app, sink, clock = gateway(tmp_path, root)
    _monitor_bundle(root, 2, how)
    monkeypatch.setenv(profiles.ALLOW_ENV, "1")
    clock.t = 11
    call(app, body=chat(), headers=who("eng"))
    assert rev_of_last_request(sink).startswith("bundle:2:")
    assert [r for r in sink.records if r["event"] == "profile_downgrade"]
    loaded = [r for r in sink.records if r["event"] == "gateway_bundle_loaded"][-1]["data"]
    eng = "monitor" if how == "group-mode" else "enforce"
    assert loaded["modes"]["eng"] == eng
    assert loaded["tool_profiles"]["eng"] == ("monitor" if how == "tool-profile" else "balanced")


def test_start_with_a_monitor_tool_profile_needs_consent(tmp_path, no_monitor_consent, monkeypatch):
    """A3: the start-up gate also reads each group's tool-policy profile."""
    pytest.importorskip("cryptography")
    from agentsec.gateway.app import check_startup, startup
    from tests.test_gateway_bundle import write_config as bundle_config

    root = _monitor_bundle(tmp_path / "b", 1, "tool-profile")
    config = bundle_config(tmp_path, root)
    with pytest.raises(ConfigError, match="monitor"):
        Gateway(config, sink=MemorySink(), allow_unprotected_header_identity=True)
    monkeypatch.setattr(startup, "check_identity", lambda config: None)  # the next check
    with pytest.raises(ConfigError, match="monitor"):
        check_startup(config)


def test_tainted_mcp_state_whose_taint_is_not_stored_is_not_swept(tmp_path, monkeypatch):
    """B3: after a failed _save_taint the in-memory state is the only copy of the taint."""
    pytest.importorskip("mcp")
    from agentsec.gateway.mcp import _State
    from agentsec.sandbox.guard import Session
    from tests.test_gateway_mcp_state import _gateway

    monkeypatch.setenv("AGENTSEC_STATE_URL", f"sqlite:///{(tmp_path / 's.db').as_posix()}")
    mcp = _gateway(tmp_path)._mcp
    unsaved, saved = Session(id="a"), Session(id="b")
    unsaved.mark_untrusted("docs")
    saved.mark_untrusted("docs")
    audit = MemorySink()
    mcp._states["alice"] = _State(user="alice", session=unsaved, audit=audit, last_used=-1e9)
    mcp._states["bob"] = _State(
        user="bob", session=saved, audit=audit, last_used=-1e9, stored=frozenset({"docs"})
    )
    mcp._sweep()
    assert "alice" in mcp._states  # taint not yet in the store: kept
    assert "bob" not in mcp._states  # taint stored: may go


def test_port_forward_failures_cannot_rate_limit_the_sidecar(tmp_path, monkeypatch):
    """A6: the sidecar (loopback, with the header secret) is never 429'd by failures that a
    port-forward client (loopback, no secret) runs up; that client is still limited."""
    import types

    from agentsec.gateway import identity
    from tests.test_gateway import USER, call, chat
    from tests.test_secure_defaults_identity import SECRET

    # The limiter keys failures by wall-clock minute: pin it mid-minute so the calls never
    # straddle :00 and land in two windows.
    monkeypatch.setattr(identity, "time", types.SimpleNamespace(time=lambda: 6_000_030.0))
    monkeypatch.setenv("AGENTSEC_TEST_HDR", SECRET)
    app = Gateway(
        write_config(
            tmp_path,
            extra="identity: {mode: header, header_secret: env:AGENTSEC_TEST_HDR}\n"
            "listen: {auth_failures_per_min: 3}\n",
        ),
        transport=FakeUpstream(),
        sink=MemorySink(),
    )
    sidecar = [*USER, (b"x-agentsec-proxy-secret", SECRET.encode())]
    assert [call(app, body=chat(), headers=USER)[0] for _ in range(4)] == [401, 401, 401, 429]
    assert call(app, body=chat(), headers=sidecar)[0] == 200
    assert call(app, body=chat(), headers=USER)[0] == 429


def test_shared_risk_window_checks_a_bounded_number_of_messages():
    """B4: novel() with a shared store makes at most MAX_SHARED_NOVEL_CHECKS store calls a
    request; older messages count as new (the safe direction)."""
    from agentsec.middleware import risk
    from agentsec.state import open_store

    class Counting:
        def __init__(self):
            self.inner, self.calls = open_store("memory://", "stage3-b4"), 0

        def set_if_absent(self, key, value, ttl=None):
            self.calls += 1
            return self.inner.set_if_absent(key, value, ttl=ttl)

    store = Counting()
    window = risk.RiskWindow(3, 60, store=store)
    messages = [{"role": "user", "content": f"m{i}"} for i in range(1000)]
    assert window.novel("alice", messages) == [True] * 1000
    assert store.calls == risk.MAX_SHARED_NOVEL_CHECKS
    again = window.novel("alice", messages)
    cut = 1000 - risk.MAX_SHARED_NOVEL_CHECKS
    assert again[:cut] == [True] * cut and again[cut:] == [False] * risk.MAX_SHARED_NOVEL_CHECKS

    # Runs flagged as joined: one check each, and that many of their trimmed forms in all.
    store.calls, run = 0, [f"t{i}" for i in range(200)]
    assert window.novel("alice", [["a", "b", "c"], run], runs=True) == [True, True]
    assert store.calls == 2 + risk.MAX_SHARED_NOVEL_CHECKS
    noted = risk.MAX_SHARED_NOVEL_CHECKS - 1  # one went to the first run
    ends = [["b", "c"], run[noted:], run[noted + 1 :]]
    assert window.novel("alice", ends, runs=True) == [False, False, True]
