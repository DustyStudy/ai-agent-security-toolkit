"""Gateway wiring of other lanes' pieces: the replica id on every audit record (L3), plugin
audit sinks as copies behind the chained file (L6), and security profiles (L4a)."""

from __future__ import annotations

import json
import time
from importlib.metadata import EntryPoint

import pytest

from agentsec import plugins
from agentsec.gateway import ConfigError, Gateway, load_config
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import POLICY, FakeUpstream, call, chat, tool, tool_call, write_config


class Collector:
    """A plugin audit sink: keeps what it is given."""

    records: list[dict] = []

    def write(self, record):
        Collector.records.append(record)


def _plugin(monkeypatch, name="mem", value="tests.test_l1_followups:Collector"):
    ep = EntryPoint(name=name, value=value, group="agentsec.sinks")
    monkeypatch.setattr(plugins, "entry_points", lambda group: [ep] if group == ep.group else [])


# ------------------------------------------------------------------ replica id (L3)
def test_every_audit_record_carries_the_replica_id(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_REPLICA_ID", "pod-3")
    sink = MemorySink()
    app = Gateway(
        write_config(tmp_path),
        transport=FakeUpstream(),
        sink=sink,
        allow_unprotected_header_identity=True,
    )
    assert call(app, body=chat())[0] == 200
    assert sink.records and {r["replica_id"] for r in sink.records} == {"pod-3"}


# --------------------------------------------------------------- sink plugins (L6)
def test_an_allowed_sink_plugin_gets_a_copy_and_the_file_stays_the_record(tmp_path, monkeypatch):
    _plugin(monkeypatch)
    Collector.records = []
    cfg = write_config(tmp_path, extra="plugins:\n  allow: [agentsec.sinks:mem]\n")
    app = Gateway(cfg, transport=FakeUpstream(), allow_unprotected_header_identity=True)
    assert call(app, body=chat())[0] == 200
    deadline = time.monotonic() + 5
    while not Collector.records and time.monotonic() < deadline:
        time.sleep(0.02)
    app.close()
    chained = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert Collector.records and chained
    assert {r["event"] for r in Collector.records} <= {r["event"] for r in chained}


def test_an_installed_but_unlisted_sink_is_not_loaded(tmp_path, monkeypatch):
    _plugin(monkeypatch)
    Collector.records = []
    app = Gateway(
        write_config(tmp_path), transport=FakeUpstream(), allow_unprotected_header_identity=True
    )
    call(app, body=chat())
    app.close()
    assert Collector.records == []
    assert app.metrics.delivery == []


def test_an_allowed_sink_that_is_not_installed_stops_the_gateway(tmp_path, monkeypatch):
    monkeypatch.setattr(plugins, "entry_points", lambda group: [])
    cfg = write_config(tmp_path, extra="plugins:\n  allow: [agentsec.sinks:missing]\n")
    with pytest.raises(ConfigError, match="not installed"):
        Gateway(cfg, transport=FakeUpstream(), allow_unprotected_header_identity=True)


@pytest.mark.parametrize("entry", ["agentsec.scanners:acme", "agentsec.approvers:x", "sinks:x"])
def test_plugin_groups_the_gateway_never_runs_are_refused(tmp_path, entry):
    with pytest.raises(ConfigError, match="plugins"):
        write_config(tmp_path, extra=f"plugins:\n  allow: [{entry}]\n")


# ------------------------------------------------------------------- profiles (L4a)
def _config(tmp_path, top: str = ""):
    """A config with no ``mode``, so the profile decides it."""
    (tmp_path / "policy.yaml").write_text(POLICY)
    (tmp_path / "gateway.yaml").write_text(
        "identity:\n  mode: header\npolicy: policy.yaml\n"
        "upstreams:\n  local:\n    url: http://127.0.0.1:11434/v1\n    model: llama3.1:8b\n"
        "audit:\n  file: audit.jsonl\n" + top
    )
    return load_config(tmp_path / "gateway.yaml")


def _run(cfg):
    message = {"role": "assistant", "content": "ok", "tool_calls": [tool_call("delete_repo", "{}")]}
    sink = MemorySink()
    app = Gateway(
        cfg, transport=FakeUpstream(message), sink=sink, allow_unprotected_header_identity=True
    )
    status, out = call(app, body=chat(tools=[tool("delete_repo")]))
    return status, out, {r["event"]: r["data"] for r in sink.records}


def _withheld(cfg):
    status, out, records = _run(cfg)
    return status, out, {"data": records["gateway_tool_calls_withheld"]}


def test_no_profile_and_no_env_is_balanced_and_enforces(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTSEC_PROFILE", raising=False)
    cfg = _config(tmp_path)
    assert cfg.profile == "balanced"
    assert cfg.policies.groups[0].mode == "enforce"
    assert cfg.policies.groups[0].policy.profile == "balanced"
    _, out, record = _withheld(cfg)
    assert record["data"]["enforced"] is True
    assert "tool_calls" not in out["choices"][0]["message"]


def test_monitor_profile_records_what_it_would_block_and_delivers(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTSEC_PROFILE", raising=False)
    cfg = _config(tmp_path, "profile: monitor\n")
    status, out, records = _run(cfg)
    assert status == 200
    assert out["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "delete_repo"
    assert records["gateway_request"]["mode"] == "monitor"
    assert records["gateway_tools_removed"]["enforced"] is False
    decision = records["tool_decision"]
    assert decision["would_block"] is True and decision["reason_code"] == "tool.undeclared"


def test_the_profile_comes_from_the_environment_when_config_names_none(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_PROFILE", "monitor")
    assert _config(tmp_path).policies.groups[0].mode == "monitor"


def test_explicit_settings_win_over_the_profile(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTSEC_PROFILE", raising=False)
    (tmp_path / "strict.yaml").write_text(POLICY + "profile: balanced\n")
    cfg = _config(tmp_path, "profile: monitor\nmode: enforce\n")
    assert cfg.policies.groups[0].mode == "enforce"
    cfg = write_config(tmp_path, extra="profile: strict\npolicy: strict.yaml\n")
    assert cfg.policies.groups[0].policy.profile == "balanced"


def test_strict_profile_reaches_the_tool_policy(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTSEC_PROFILE", raising=False)
    assert _config(tmp_path, "profile: strict\n").policies.groups[0].policy.profile == "strict"


@pytest.mark.parametrize("profile", ["bogus", "[strict]"])
def test_an_unknown_profile_stops_the_gateway(tmp_path, profile):
    with pytest.raises(ConfigError, match="profile"):
        _config(tmp_path, f"profile: {profile}\n")
