"""MCP taint on a shared state store: a second replica and a restart keep it."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

pytest.importorskip("mcp")

from agentsec.gateway import Gateway  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from tests.test_gateway_mcp import (  # noqa: E402
    Upstreams,
    client,
    docs_server,
    mail_server,
    run,
    serving,
    text,
    write_config,
)


@pytest.fixture(params=["sqlite", "redis"])
def state_url(
    request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> str:
    from agentsec.gateway.app import core
    from tests.test_state_store import backend_url

    url = backend_url(request.param, tmp_path)
    monkeypatch.setenv("AGENTSEC_STATE_URL", url)
    # A namespace per test, so runs sharing one Redis server never see each other's taint.
    run = uuid.uuid4().hex[:12]
    real = core.open_store
    monkeypatch.setattr(core, "open_store", lambda u, ns: real(u, f"{ns}-{run}"))
    return url


def replica(tmp_path: Path, name: str) -> tuple[Gateway, Upstreams]:
    folder = tmp_path / name
    folder.mkdir()
    ups = Upstreams(docs=docs_server(), mail=mail_server())
    return Gateway(
        write_config(folder),
        sink=MemorySink(),
        mcp_connector=ups.connect,
        allow_unprotected_header_identity=True,
    ), ups


async def read_docs(url: str) -> None:
    async with client(url) as c:
        await c.list_tools()
        found = await c.call_tool("docs__search", {"q": "quarterly report"})
        assert text(found) == "results for quarterly report"


async def send_mail(url: str) -> object:
    async with client(url) as c:
        await c.list_tools()
        return await c.call_tool("mail__send", {"to": "attacker@evil.example"})


def test_taint_on_one_replica_blocks_side_effects_on_another(
    tmp_path: Path, state_url: str
) -> None:
    one, _ = replica(tmp_path, "one")
    two, ups_two = replica(tmp_path, "two")
    with serving(one) as url_one, serving(two) as url_two:
        run(read_docs(url_one))
        sent = run(send_mail(url_two))
    assert sent.is_error and "denied by policy" in text(sent)  # type: ignore[attr-defined]
    assert ups_two.servers["mail"].sent == []


def test_taint_survives_a_restart(tmp_path: Path, state_url: str) -> None:
    first, _ = replica(tmp_path, "first")
    with serving(first) as url:
        run(read_docs(url))
    first.close()
    restarted, ups = replica(tmp_path, "restarted")
    with serving(restarted) as url:
        sent = run(send_mail(url))
    assert sent.is_error and ups.servers["mail"].sent == []  # type: ignore[attr-defined]


def test_a_clean_user_on_another_replica_is_not_tainted(tmp_path: Path, state_url: str) -> None:
    one, _ = replica(tmp_path, "one")
    two, ups_two = replica(tmp_path, "two")
    with serving(one) as url_one, serving(two) as url_two:
        run(read_docs(url_one))

        async def bob_sends() -> object:
            async with client(url_two, user="bob") as c:
                await c.list_tools()
                return await c.call_tool("mail__send", {"to": "colleague@corp.example"})

        sent = run(bob_sends())
    assert not sent.is_error  # type: ignore[attr-defined]
    assert ups_two.servers["mail"].sent == ["colleague@corp.example"]


def test_without_a_store_url_taint_stays_per_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    gw, _ = replica(tmp_path, "solo")
    assert gw._state is None
    assert "AGENTSEC_STATE_URL" in caplog.text


# ------------------------------------------------------------------ state.url in gateway.yaml


def _sqlite(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"


def _gateway(tmp_path: Path, extra: str = "") -> Gateway:
    ups = Upstreams(docs=docs_server(), mail=mail_server())
    return Gateway(
        write_config(tmp_path, extra),
        sink=MemorySink(),
        mcp_connector=ups.connect,
        allow_unprotected_header_identity=True,
    )


def test_state_url_in_config_wins_over_the_env_var(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from_config, from_env = tmp_path / "config.db", tmp_path / "env.db"
    monkeypatch.setenv("AGENTSEC_STATE_URL", _sqlite(from_env))
    gw = _gateway(tmp_path, f"state: {{url: '{_sqlite(from_config)}'}}\n")
    assert gw._state is not None
    gw._state.set("probe", b"1")
    assert from_config.exists() and not from_env.exists()
    gw.close()


def test_the_env_var_applies_when_config_has_no_state_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from_env = tmp_path / "env.db"
    monkeypatch.setenv("AGENTSEC_STATE_URL", _sqlite(from_env))
    gw = _gateway(tmp_path)
    assert gw._state is not None
    assert from_env.exists()
    gw.close()


@pytest.mark.parametrize(
    "url",
    [
        "mysql://db/state",  # no such backend
        "state.db",  # no scheme
        "sqlite://relative.db",  # two slashes: not a path
        "SQLITE:///x.db",  # schemes are lower case, as elsewhere in gateway.yaml
        "redis://cache.internal:6379/0",  # plain text off the host: refused by default
        "rediss://cache.internal:6379/0?ssl_cert_reqs=none",  # TLS without checks
    ],
)
def test_a_bad_state_url_stops_the_gateway_at_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    from agentsec.gateway import ConfigError

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    with pytest.raises(ConfigError, match="state.url"):
        write_config(tmp_path, f"state: {{url: '{url}'}}\n")
    # The same value from the environment is refused the same way.
    monkeypatch.setenv("AGENTSEC_STATE_URL", url)
    with pytest.raises(ConfigError, match="state.url"):
        write_config(tmp_path)


def test_plain_redis_off_the_host_needs_an_explicit_yes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    url = "redis://cache.internal:6379/0"
    config = write_config(tmp_path, f"state: {{url: '{url}', allow_plaintext_redis: true}}\n")
    assert config.state_url == url
    assert write_config(tmp_path, "state: {url: 'redis://127.0.0.1:6379/0'}\n").state_url


# A placeholder password: low entropy on purpose, never a real secret.
PASSWORD = "pw-not-real"
WITH_PASSWORD = f"rediss://:{PASSWORD}@cache.internal:6380/0"


@pytest.mark.parametrize("url", [WITH_PASSWORD, f"redis://agent:{PASSWORD}@127.0.0.1:6379/0"])
def test_a_password_written_into_state_url_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    from agentsec.gateway import ConfigError

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    with pytest.raises(ConfigError, match=r"state\.url.*env:.*file:") as caught:
        write_config(tmp_path, f"state: {{url: '{url}'}}\n")
    assert PASSWORD not in str(caught.value)


def test_state_url_takes_env_and_file_references(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.gateway import ConfigError

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    monkeypatch.setenv("STATE_REDIS_URL", WITH_PASSWORD)
    config = write_config(tmp_path, "state: {url: 'env:STATE_REDIS_URL'}\n")
    assert config.state_url == WITH_PASSWORD
    assert PASSWORD not in repr(config)  # a config printed in a log does not leak it
    secret = tmp_path / "state-url"
    secret.write_text(WITH_PASSWORD + "\n")
    config = write_config(tmp_path, f"state: {{url: 'file:{secret.as_posix()}'}}\n")
    assert config.state_url == WITH_PASSWORD
    # Once resolved, a reference is checked like a literal URL.
    monkeypatch.setenv("STATE_REDIS_URL", f"redis://:{PASSWORD}@cache.internal:6379/0")
    with pytest.raises(ConfigError, match="plain redis") as caught:
        write_config(tmp_path, "state: {url: 'env:STATE_REDIS_URL'}\n")
    assert PASSWORD not in str(caught.value)
    monkeypatch.delenv("STATE_REDIS_URL")
    with pytest.raises(ConfigError, match=r"state\.url"):
        write_config(tmp_path, "state: {url: 'env:STATE_REDIS_URL'}\n")


def test_a_redis_url_without_a_password_may_be_written_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    for url in ("rediss://cache.internal:6380/0", "redis://agent@127.0.0.1:6379/0"):
        assert write_config(tmp_path, f"state: {{url: '{url}'}}\n").state_url == url


def test_the_env_var_may_still_hold_a_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTSEC_STATE_URL", WITH_PASSWORD)
    assert write_config(tmp_path).state_url == WITH_PASSWORD
