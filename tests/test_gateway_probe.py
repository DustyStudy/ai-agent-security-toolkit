"""``agentsec probe-isolation``: a TCP connect to each upstream, and nothing more."""

from __future__ import annotations

import json
import socket

import pytest

from agentsec.cli import main as cli
from agentsec.gateway import config as gateway_config
from tests.test_gateway import write_config

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0


@pytest.fixture
def no_secrets(monkeypatch):
    """Fail the test if anything resolves a secret reference."""

    def refuse(ref):
        raise AssertionError(f"secret reference {ref!r} was resolved")

    monkeypatch.setattr(gateway_config, "resolve_secret", refuse)


def listening():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    return sock


_held: list[socket.socket] = []


def closed_port() -> int:
    """A port that refuses connections: bound, never listening, and held so no server can get it."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    _held.append(sock)
    return int(sock.getsockname()[1])


def test_a_closed_port_cannot_be_given_to_a_later_server():
    port = closed_port()
    with socket.socket() as sock, pytest.raises(OSError):
        sock.bind(("127.0.0.1", port))


def config(tmp_path, model_port: int, mcp_port: int):
    # The secret references point at nothing: resolving either one would also raise.
    write_config(
        tmp_path,
        f"""
        mcp_upstreams:
          jira:
            url: http://localhost:{mcp_port}/mcp
            auth: env:AGENTSEC_TEST_UNSET_MCP_TOKEN
        """,
    )
    path = tmp_path / "gateway.yaml"
    path.write_text(
        path.read_text().replace(
            "url: http://127.0.0.1:11434/v1",
            f"url: http://127.0.0.1:{model_port}/v1\n    api_key: file:{tmp_path}/no-such-key",
        )
    )
    return str(path)


def probe(path, *extra):
    return cli(["probe-isolation", "--config", path, "--timeout", str(LIVE_S), *extra])


def test_a_reachable_upstream_is_a_finding(tmp_path, capsys, no_secrets):
    with listening() as sock:
        path = config(tmp_path, sock.getsockname()[1], closed_port())
        assert probe(path, "--gateway-host", "127.0.0.1", "--json") == 1
        rows = {r["name"]: r for r in json.loads(capsys.readouterr().out)["upstreams"]}
        assert rows["local"]["status"] == "reachable" and rows["local"]["kind"] == "model"
        assert rows["jira"]["status"] == "isolated" and rows["jira"]["kind"] == "mcp"
        sock.settimeout(LIVE_S)
        conn, _ = sock.accept()
        with conn:
            conn.settimeout(LIVE_S)
            assert conn.recv(1) == b""  # connected and closed: not one byte was sent


def test_closed_ports_are_isolated(tmp_path, capsys, no_secrets):
    path = config(tmp_path, closed_port(), closed_port())
    assert probe(path, "--gateway-host", "127.0.0.1") == 0
    out = capsys.readouterr().out
    assert out.count("ISOLATED") == 2 and "0 reachable, 2 isolated, 0 unchecked" in out


def test_a_loopback_url_is_not_a_pass_without_the_gateway_host(tmp_path, capsys, no_secrets):
    with listening() as sock:  # reachable here, but "here" is not the gateway host
        path = config(tmp_path, sock.getsockname()[1], closed_port())
        assert probe(path) == 2
    assert capsys.readouterr().out.count("UNCHECKED") == 2


def test_the_unspecified_address_is_this_machine_too(tmp_path, capsys, no_secrets):
    path = config(tmp_path, closed_port(), closed_port())
    with open(path, encoding="utf-8") as fh:
        text = fh.read().replace("http://127.0.0.1:", "https://0.0.0.0:")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    assert probe(path) == 2
    assert capsys.readouterr().out.count("UNCHECKED") == 2


def test_an_invalid_config_exits_2(tmp_path, capsys):
    (tmp_path / "gateway.yaml").write_text("upstreams: {}\n")
    assert probe(str(tmp_path / "gateway.yaml")) == 2
    assert "invalid gateway config" in capsys.readouterr().err


# ------------------------------------- the DLP fingerprint key is not needed on a workstation


def _dlp_config(tmp_path, ref, model_port):
    (tmp_path / "policy.yaml").write_text("version: 1\ntools: {}\n")
    (tmp_path / "gateway.yaml").write_text(
        "identity: {mode: header}\n"
        "policy: policy.yaml\n"
        f"dlp: {{fingerprint_key: '{ref}'}}\n"
        f"upstreams: {{local: {{url: 'http://127.0.0.1:{model_port}/v1', model: m}}}}\n"
        "audit: {file: audit.jsonl}\n"
    )
    return str(tmp_path / "gateway.yaml")


def test_probe_runs_without_the_dlp_fingerprint_key(tmp_path, capsys, monkeypatch, no_secrets):
    # Staging run of 0.15.0: probe-isolation refused to start on a client network because
    # the config's dlp.fingerprint_key was not set there, so the rollout gate needed the secret.
    monkeypatch.delenv("AGENTSEC_TEST_UNSET_DLP_KEY", raising=False)
    for ref in ("env:AGENTSEC_TEST_UNSET_DLP_KEY", f"file:{tmp_path / 'missing-key'}"):
        path = _dlp_config(tmp_path, ref, closed_port())
        assert probe(path, "--gateway-host", "127.0.0.1") == 0
        assert "0 reachable, 1 isolated" in capsys.readouterr().out


def test_probe_never_reads_a_present_dlp_key(tmp_path, capsys, monkeypatch, no_secrets):
    monkeypatch.setenv("AGENTSEC_TEST_SHORT_DLP_KEY", "short")  # would fail the length check
    path = _dlp_config(tmp_path, "env:AGENTSEC_TEST_SHORT_DLP_KEY", closed_port())
    assert probe(path, "--gateway-host", "127.0.0.1") == 0


def test_probe_still_refuses_a_malformed_dlp_key_reference(tmp_path, capsys):
    path = _dlp_config(tmp_path, "vault:dlp", closed_port())
    assert probe(path) == 2
    assert "fingerprint_key" in capsys.readouterr().err


def test_serve_check_still_needs_the_dlp_key(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("AGENTSEC_TEST_UNSET_DLP_KEY", raising=False)
    path = _dlp_config(tmp_path, "env:AGENTSEC_TEST_UNSET_DLP_KEY", closed_port())
    assert cli(["serve", "--config", path, "--check"]) == 2
    assert "AGENTSEC_TEST_UNSET_DLP_KEY" in capsys.readouterr().err


def test_probe_runs_without_a_bundle_groups_dlp_key(tmp_path, capsys, monkeypatch, no_secrets):
    from tests.test_gateway_bundle import _keyed_group, make_bundle, pub

    monkeypatch.delenv("AGENTSEC_TEST_UNSET_DLP_KEY", raising=False)
    root = make_bundle(
        tmp_path / "b", extra_entries=_keyed_group("env:AGENTSEC_TEST_UNSET_DLP_KEY")
    )
    pub(tmp_path)
    (tmp_path / "gateway.yaml").write_text(
        "identity: {mode: header}\n"
        f"bundle: {{dir: '{root.as_posix()}', public_key_file: bundle.pub}}\n"
        f"upstreams:\n  local: {{url: 'http://127.0.0.1:{closed_port()}/v1', model: m}}\n"
        f"  big: {{url: 'http://127.0.0.1:{closed_port()}/v1', model: m2}}\n"
        "audit: {file: audit.jsonl}\n"
    )
    assert probe(str(tmp_path / "gateway.yaml"), "--gateway-host", "127.0.0.1") == 0
    assert "0 reachable, 2 isolated" in capsys.readouterr().out
