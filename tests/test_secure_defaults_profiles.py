"""1.0 secure defaults: monitor profile and other downgrades need --allow-monitor (lane A)."""

from __future__ import annotations

import os

import pytest

from agentsec import profiles
from agentsec.gateway import ConfigError, Gateway
from agentsec.middleware.audit import AuditLogger, MemorySink
from tests.test_gateway import FakeUpstream, write_config


@pytest.fixture(autouse=True)
def _no_allow(monkeypatch):
    monkeypatch.delenv(profiles.ALLOW_ENV, raising=False)  # conftest allows it suite-wide
    monkeypatch.delenv(profiles.ENV, raising=False)
    monkeypatch.setattr(profiles, "_flag_given", False)  # restored: the flag is per process


def test_monitor_without_allow_is_refused():
    with pytest.raises(profiles.MonitorNotAllowed) as e:
        profiles.require_allowed("monitor", component="pdp")
    assert "--allow-monitor" in str(e.value) and "AGENTSEC_ALLOW_MONITOR=1" in str(e.value)


def test_env_profile_monitor_is_refused(monkeypatch):
    monkeypatch.setenv("AGENTSEC_PROFILE", "monitor")
    with pytest.raises(profiles.MonitorNotAllowed):
        profiles.require_allowed(None)


@pytest.mark.parametrize("profile", ["strict", "balanced"])
def test_enforcing_profiles_need_nothing(profile):
    sink = MemorySink()
    profiles.require_allowed(profile, audit=AuditLogger(sink))
    assert sink.records == []


def test_allowed_downgrade_is_audited():
    sink = MemorySink()
    profiles.require_allowed("monitor", allow=True, audit=AuditLogger(sink), component="pdp")
    (rec,) = sink.records
    assert rec["event"] == "profile_downgrade"
    assert rec["data"]["profile"] == "monitor" and rec["data"]["allowed_by"] == "flag"
    assert rec["data"]["component"] == "pdp"


def test_env_allows_for_containers(monkeypatch):
    monkeypatch.setenv("AGENTSEC_ALLOW_MONITOR", "1")
    sink = MemorySink()
    profiles.require_allowed("monitor", audit=AuditLogger(sink))
    assert sink.records[0]["data"]["allowed_by"] == "env"


def test_monitor_mode_is_a_downgrade_too():
    with pytest.raises(profiles.MonitorNotAllowed):
        profiles.require_allowed("balanced", modes=["enforce", "monitor"])


def test_gateway_in_monitor_mode_refuses_then_audits(tmp_path, monkeypatch):
    config = write_config(tmp_path, mode="monitor")
    with pytest.raises(ConfigError, match="allow-monitor"):
        Gateway(
            config,
            transport=FakeUpstream(),
            sink=MemorySink(),
            allow_unprotected_header_identity=True,
        )
    monkeypatch.setenv("AGENTSEC_ALLOW_MONITOR", "1")
    sink = MemorySink()
    Gateway(config, transport=FakeUpstream(), sink=sink, allow_unprotected_header_identity=True)
    assert any(r["event"] == "profile_downgrade" for r in sink.records)


def test_allow_monitor_is_an_option_of_the_server_commands_only():
    from agentsec.cli import build_parser

    p = build_parser()
    args = p.parse_args(["pdp", "serve", "--policy", "p", "--state-dir", "s", "--tokens-file",
                         "t", "--allow-monitor"])  # fmt: skip
    assert args.allow_monitor is True
    assert p.parse_args(["serve", "--config", "c", "--allow-monitor"]).allow_monitor is True
    with pytest.raises(SystemExit):
        p.parse_args(["profile", "monitor", "--allow-monitor"])


def test_serve_check_allow_monitor_flag(tmp_path, monkeypatch, capsys):
    from agentsec.cli import main
    from tests.test_gateway import HDR_OK, IDENTITY_OK

    monkeypatch.setenv("AGENTSEC_TEST_HDR_OK", HDR_OK)
    write_config(tmp_path, extra=IDENTITY_OK, mode="monitor")
    cfg = str(tmp_path / "gateway.yaml")
    assert main(["serve", "--config", cfg, "--check", "--allow-monitor"]) == 0


def test_pdp_serve_refuses_monitor(tmp_path, capsys):
    from agentsec.cli import main

    (tmp_path / "policy.yaml").write_text("tools: {}\n")
    (tmp_path / "tokens").write_text("ci " + os.urandom(24).hex() + "\n")  # built at runtime
    rc = main(["pdp", "serve", "--policy", str(tmp_path / "policy.yaml"), "--state-dir",
               str(tmp_path / "s"), "--tokens-file", str(tmp_path / "tokens"),
               "--profile", "monitor"])  # fmt: skip
    assert rc == 2 and "--allow-monitor" in capsys.readouterr().err


def test_serve_check_refuses_monitor(tmp_path, capsys, monkeypatch):
    from agentsec.cli import main
    from tests.test_gateway import HDR_OK, IDENTITY_OK

    monkeypatch.setenv("AGENTSEC_TEST_HDR_OK", HDR_OK)
    write_config(tmp_path, extra=IDENTITY_OK, mode="monitor")
    assert main(["serve", "--config", str(tmp_path / "gateway.yaml"), "--check"]) == 2
    assert "allow-monitor" in capsys.readouterr().err
