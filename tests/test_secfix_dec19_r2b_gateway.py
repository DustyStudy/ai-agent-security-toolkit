"""Dec 19 review round 2, gateway lane: plain redis:// off the host, audit key errors at
start-up, and header mode's loopback trust (kubectl port-forward is a loopback peer)."""

from __future__ import annotations

import logging
import os

import pytest

from agentsec import cli
from agentsec.gateway import ConfigError, Gateway, shared
from agentsec.gateway import app as gateway_app
from agentsec.gateway.config import redis_url
from agentsec.middleware.audit import AuditLogger, FileSink, MemorySink
from tests.test_gateway import USER, FakeUpstream, call, chat, write_config

# Built at run time: a literal that looks like a key trips the secret scanners.
SECRET = os.urandom(24).hex()
SECRET_HEADER = b"x-agentsec-proxy-secret"


# -- shared_state.redis: TLS off the host --------------------------------------------------
@pytest.mark.parametrize(
    "url",
    [
        "redis://:pw@cache.internal:6379/0",
        "redis://cache:6379",
        "redis://10.0.0.5",
        "redis://[fd00::5]:6379",
        "redis://",  # no host: redis-py would default to localhost, but say so explicitly
    ],
)
def test_plain_redis_to_another_host_is_refused(url):
    with pytest.raises(ConfigError, match="rediss://") as e:
        redis_url(url, allow_plaintext=False)
    assert "pw" not in str(e.value)  # the URL (and its password) is never quoted
    assert redis_url(url, allow_plaintext=True) == url  # the explicit opt-in


@pytest.mark.parametrize(
    "url",
    [
        "rediss://:pw@cache.internal:6380/0",
        "redis://127.0.0.1:6379",
        "redis://localhost",
        "redis://LOCALHOST:6379",
        "redis://[::1]:6379",
        "unix:///var/run/redis.sock",
    ],
)
def test_tls_loopback_and_unix_redis_are_accepted(url):
    assert redis_url(url, allow_plaintext=False) == url


@pytest.mark.parametrize("url", ["http://cache:6379", "cache:6379", "redis://[::1"])
def test_a_redis_url_of_another_kind_is_refused(url):
    with pytest.raises(ConfigError, match="shared_state.redis"):
        redis_url(url, allow_plaintext=True)


def test_the_gateway_refuses_plain_redis_before_connecting(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_TEST_REDIS", "redis://:pw@cache.internal:6379")
    called = []
    monkeypatch.setattr(shared, "connect", lambda url: called.append(url))
    cfg = write_config(tmp_path, extra="shared_state:\n  redis: env:AGENTSEC_TEST_REDIS\n")
    with pytest.raises(ConfigError, match="allow_plaintext_redis"):
        Gateway(
            cfg, transport=FakeUpstream(), sink=MemorySink(), allow_unprotected_header_identity=True
        )
    assert not called
    opted = write_config(
        tmp_path,
        extra="shared_state:\n  redis: env:AGENTSEC_TEST_REDIS\n  allow_plaintext_redis: true\n",
    )
    assert opted.shared_state is not None and opted.shared_state.allow_plaintext_redis
    with pytest.raises(Exception):  # noqa: B017,PT011 - past the check: the fake connect's None
        Gateway(
            opted,
            transport=FakeUpstream(),
            sink=MemorySink(),
            allow_unprotected_header_identity=True,
        )
    assert called == ["redis://:pw@cache.internal:6379"]


def test_allow_plaintext_redis_must_be_a_bool(tmp_path):
    with pytest.raises(ConfigError, match="allow_plaintext_redis"):
        write_config(
            tmp_path, extra="shared_state:\n  redis: env:R\n  allow_plaintext_redis: 'yes'\n"
        )


# -- audit key errors are config errors ------------------------------------------------------
def test_a_keyed_audit_log_without_its_key_is_a_config_error(tmp_path):
    cfg = write_config(tmp_path)
    AuditLogger(FileSink(cfg.audit_file), chain_key=os.urandom(32)).log("earlier", n=1)
    with pytest.raises(ConfigError, match=r"^audit \(.*audit\.jsonl\): audit log is HMAC-keyed"):
        Gateway(cfg, transport=FakeUpstream(), allow_unprotected_header_identity=True)


@pytest.mark.parametrize(
    "error",
    [
        ValueError("chain key in $AGENTSEC_TEST_KEY must be hex (agentsec audit-keygen)"),
        FileNotFoundError(2, "No such file or directory"),
    ],
)
def test_any_audit_key_failure_at_start_up_is_a_config_error(tmp_path, monkeypatch, error):
    # The env-key loading (AGENTSEC_AUDIT_KEY, the anchor variables) runs in AuditLogger.
    def broken(*a, **kw):
        raise error

    monkeypatch.setattr(gateway_app.core, "AuditLogger", broken)
    with pytest.raises(ConfigError, match="^audit "):
        Gateway(
            write_config(tmp_path), transport=FakeUpstream(), allow_unprotected_header_identity=True
        )


def test_serve_reports_a_bad_audit_key_as_invalid_config(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("AGENTSEC_TEST_PROXY_SECRET", SECRET)
    cfg = write_config(tmp_path, HEADER_SECRET)
    AuditLogger(FileSink(cfg.audit_file), chain_key=os.urandom(32)).log("earlier", n=1)
    assert cli.main(["serve", "--config", str(tmp_path / "gateway.yaml")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("invalid gateway config: audit (") and "Traceback" not in err


# -- header mode: the sidecar's shared secret ------------------------------------------------
HEADER_SECRET = "identity:\n  mode: header\n  header_secret: env:AGENTSEC_TEST_PROXY_SECRET\n"


@pytest.fixture
def secret_app(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_TEST_PROXY_SECRET", SECRET)
    sink = MemorySink()
    app = Gateway(
        write_config(tmp_path, HEADER_SECRET),
        transport=FakeUpstream(),
        sink=sink,
        allow_unprotected_header_identity=True,
    )
    return app, sink


def test_with_a_header_secret_a_loopback_peer_without_it_cannot_name_a_user(secret_app):
    # kubectl port-forward arrives from 127.0.0.1 inside the pod, like the sidecar.
    app, sink = secret_app
    assert call(app, body=chat())[0] == 401
    assert any(r["event"] == "gateway_auth_failed" for r in sink.records)
    wrong = (SECRET_HEADER, SECRET[:-1].encode() + b"x")
    assert call(app, body=chat(), headers=[*USER, wrong])[0] == 401
    right = (SECRET_HEADER, SECRET.encode())
    assert call(app, body=chat(), headers=[*USER, right])[0] == 200
    assert call(app, body=chat(), headers=[*USER, right, right])[0] == 401  # one copy only
    # The secret does not stand in for loopback.
    assert call(app, body=chat(), headers=[*USER, right], peer="10.0.0.5")[0] == 401


@pytest.mark.parametrize(
    ("extra", "match"),
    [
        ("identity:\n  mode: header\n  header_secret: hunter2\n", "env:NAME"),
        (
            "identity:\n  mode: proxy_jwt\n  header_secret: env:X\n"
            "  proxy_jwt: {header: cf-access-jwt-assertion, issuer: i, audience: a, jwks_url: 'https://j/k'}\n",
            "only read with mode: header",
        ),
    ],
)
def test_a_bad_header_secret_setting_is_refused(tmp_path, extra, match):
    with pytest.raises(ConfigError, match=match):
        write_config(tmp_path, extra)


@pytest.mark.parametrize("value", ["short", "x" * 31, "é" * 40, "a b" * 20])
def test_a_weak_header_secret_is_refused_at_start_up(tmp_path, monkeypatch, value):
    monkeypatch.setenv("AGENTSEC_TEST_PROXY_SECRET", value)
    with pytest.raises(ConfigError, match="header_secret"):
        Gateway(
            write_config(tmp_path, HEADER_SECRET),
            transport=FakeUpstream(),
            sink=MemorySink(),
            allow_unprotected_header_identity=True,
        )


def test_header_mode_without_a_secret_warns_at_start_up(tmp_path, monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, "agentsec.gateway"):
        Gateway(
            write_config(tmp_path),
            transport=FakeUpstream(),
            sink=MemorySink(),
            allow_unprotected_header_identity=True,
        )
    assert any("port-forward" in r.getMessage() for r in caplog.records)
    caplog.clear()
    monkeypatch.setenv("AGENTSEC_TEST_PROXY_SECRET", SECRET)
    with caplog.at_level(logging.WARNING, "agentsec.gateway"):
        Gateway(
            write_config(tmp_path, HEADER_SECRET),
            transport=FakeUpstream(),
            sink=MemorySink(),
            allow_unprotected_header_identity=True,
        )
    assert not any("port-forward" in r.getMessage() for r in caplog.records)


# -- round-2 bypass review follow-ups ----------------------------------------------------------
@pytest.mark.parametrize(
    "url",
    [
        "rediss://cache:6380?ssl_cert_reqs=none",
        "rediss://cache:6380/0?SSL_CHECK_HOSTNAME=false",
        "REDISS://cache:6380",  # urlsplit lowercases; redis-py does not: refuse, not crash
        "Redis://127.0.0.1",
    ],
)
def test_tls_weakening_and_odd_case_redis_urls_are_refused(url):
    with pytest.raises(ConfigError, match="shared_state.redis"):
        redis_url(url, allow_plaintext=False)


def test_an_unreadable_secret_file_is_a_config_error_not_a_traceback(tmp_path):
    missing = tmp_path / "nope"
    cfg = write_config(tmp_path, f"identity:\n  mode: header\n  header_secret: file:{missing}\n")
    with pytest.raises(ConfigError, match="identity.header_secret: secret file cannot be read"):
        Gateway(
            cfg, transport=FakeUpstream(), sink=MemorySink(), allow_unprotected_header_identity=True
        )
    cfg = write_config(tmp_path, f"shared_state:\n  redis: file:{missing}\n")
    with pytest.raises(ConfigError, match="shared_state.redis: secret file cannot be read"):
        Gateway(
            cfg, transport=FakeUpstream(), sink=MemorySink(), allow_unprotected_header_identity=True
        )
