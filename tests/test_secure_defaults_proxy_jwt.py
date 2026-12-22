"""1.0 secure defaults: proxy JWT leeway and jti replay cache (lane A)."""

from __future__ import annotations

import time

import pytest

jwt = pytest.importorskip("jwt")

from agentsec.gateway import ConfigError, load_config  # noqa: E402
from agentsec.gateway.proxy_jwt import ProxyJwtSettings, TokenRejected  # noqa: E402
from agentsec.state import open_store  # noqa: E402
from tests.test_l1_proxy_jwt import ISS, token, verifier  # noqa: E402


def test_default_leeway_is_ten_seconds():
    assert ProxyJwtSettings(header="h", issuer="i", audience="a", jwks_url="u").leeway_s == 10.0


def _config(tmp_path, proxy: str):
    (tmp_path / "policy.yaml").write_text("tools: {}\n")
    (tmp_path / "gateway.yaml").write_text(
        "identity:\n  mode: proxy_jwt\n  proxy_jwt: {header: h, issuer: '" + ISS + "', "
        "audience: a, jwks_url: 'https://i/j'" + proxy + "}\n"
        "policy: policy.yaml\nupstreams: {m: {url: 'http://127.0.0.1:1/v1', model: m}}\n"
        "audit: {file: audit.jsonl}\n"
    )
    return load_config(tmp_path / "gateway.yaml")


def test_config_leeway_default_and_cap(tmp_path):
    assert _config(tmp_path, "").proxy_jwt.leeway_s == 10.0
    assert _config(tmp_path, ", leeway_s: 60").proxy_jwt.leeway_s == 60.0
    with pytest.raises(ConfigError, match="leeway"):
        _config(tmp_path, ", leeway_s: 61")


def test_config_replay_cache_and_state_url(tmp_path):
    c = _config(tmp_path, ", replay_cache: true")
    assert c.proxy_jwt.replay_cache is True
    assert _config(tmp_path, "").proxy_jwt.replay_cache is False


def test_replayed_token_is_refused():
    v = verifier(replay_cache=True)
    tok = token(jti="abc")
    assert v.verify(tok) == ("alice", ("eng",))
    with pytest.raises(TokenRejected, match="replayed"):
        v.verify(tok)
    assert v.verify(token(jti="def"))[0] == "alice"


def test_token_without_jti_refused_when_replay_cache_on():
    with pytest.raises(TokenRejected, match="jti"):
        verifier(replay_cache=True).verify(token())
    assert verifier().verify(token())[0] == "alice"  # off: reusable assertions still work


def test_replay_caught_across_replicas_sharing_a_store():
    store = open_store("memory://", "gateway-test")
    a, b = verifier(replay_cache=True), verifier(replay_cache=True)
    a.use_store(store)
    b.use_store(store)
    tok = token(jti="shared")
    a.verify(tok)
    with pytest.raises(TokenRejected, match="replayed"):
        b.verify(tok)


def test_replay_entry_expires_with_the_token():
    store = open_store("memory://", "gateway-test-ttl")
    seen = {}
    real = store.set_if_absent

    def spy(key, value, ttl=None):
        seen["ttl"] = ttl
        return real(key, value, ttl)

    store.set_if_absent = spy  # type: ignore[method-assign]
    v = verifier(replay_cache=True)
    v.use_store(store)
    v.verify(token(jti="x", exp=int(time.time()) + 100))
    assert 100 <= seen["ttl"] <= 111  # exp - now + leeway (10)


def test_replay_cache_on_memory_store_warns_at_start(tmp_path, caplog):
    import logging

    from agentsec.gateway.identity import proxy_jwt_verifier

    config = _config(tmp_path, ", replay_cache: true")
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        v = proxy_jwt_verifier(config, lambda url: {"keys": []})
    assert v is not None and any("memory://" in r.getMessage() for r in caplog.records)


def test_config_email_verified_by_issuer(tmp_path):
    assert _config(tmp_path, "").proxy_jwt.email_verified_by_issuer is False
    assert _config(tmp_path, ", email_verified_by_issuer: true").proxy_jwt.email_verified_by_issuer
    with pytest.raises(ConfigError, match="email_verified_by_issuer"):
        _config(tmp_path, ", email_verified_by_issuer: 'yes'")
