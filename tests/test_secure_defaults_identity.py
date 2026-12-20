"""1.0 secure defaults: gateway identity (lane A)."""

from __future__ import annotations

import pytest

from agentsec.gateway.config import ConfigError
from agentsec.gateway.identity import check_identity
from tests.test_gateway import write_config

SECRET = "Zq3v" + "X9pL2mN8" + "rT5wY1bC" + "7dF4gH6jK0sA"  # built at runtime: no literal secret


def test_header_mode_without_secret_refuses_to_start(tmp_path):
    config = write_config(tmp_path)  # identity: {mode: header}, no header_secret
    with pytest.raises(ConfigError, match="header_secret") as e:
        check_identity(config)
    assert "proxy_jwt" in str(e.value) and "mtls" in str(e.value)  # the migration hint


def test_no_identity_section_refuses_to_start(tmp_path):
    config = write_config(tmp_path, extra="identity: {}\n")
    with pytest.raises(ConfigError, match="identity.mode"):
        check_identity(config)


def test_header_mode_with_secret_starts(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_TEST_HDR", SECRET)
    config = write_config(
        tmp_path, extra="identity: {mode: header, header_secret: env:AGENTSEC_TEST_HDR}\n"
    )
    check_identity(config)


def test_serve_check_refuses_header_mode_without_secret(tmp_path, capsys):
    from agentsec.cli import main

    write_config(tmp_path)
    assert main(["serve", "--config", str(tmp_path / "gateway.yaml"), "--check"]) == 2
    err = capsys.readouterr().err
    assert any("header_secret" in x for x in err.splitlines() if x.startswith("invalid gateway"))


def test_serve_itself_refuses_header_mode_without_secret(tmp_path, monkeypatch):
    pytest.importorskip("uvicorn")
    import agentsec.gateway as gw

    built = []
    monkeypatch.setattr(gw, "Gateway", lambda *a, **k: built.append(1))
    with pytest.raises(ConfigError, match="header_secret"):
        gw.serve(write_config(tmp_path))
    assert built == []  # refused before anything listens
