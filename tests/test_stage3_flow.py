"""Stage 3 security-review fixes, group "flow" (findings E1-E9, F1, F3, A5, G1, G2, H1, H2)."""

from __future__ import annotations

import hashlib
import types
from typing import Any

import pytest

from agentsec.flow import handoff
from agentsec.integrations import crewai
from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.rag import Chunk, label_chunks
from agentsec.sandbox import Policy, Session, ToolDenied, ToolGuard
from agentsec.state.memory import MemoryStore
from agentsec.types import ToolCall

TEXT = "Refunds are paid to https://pay.example/acct-7731 within five business days."


def _chunk(source: str = "kb") -> Chunk:
    meta = {
        "source": source,
        "ingested_at": "2026-12-01T00:00:00Z",
        "sha256": hashlib.sha256(TEXT.encode()).hexdigest(),
    }
    return Chunk(TEXT, "d1", meta)


def _guard(doc: dict[str, Any] | None = None) -> ToolGuard:
    doc = doc or {
        "tools": {
            "fetch": {"returns_untrusted": True, "args": {"url": {"type": "string"}}},
            "post": {"public_sink": True, "args": {"body": {"type": "string"}}},
        },
        "flow": {"value_labels": True},
        "taint": {"enabled": False},  # only the per-value label can refuse
    }
    return ToolGuard(Policy.from_dict(doc), audit=AuditLogger(MemorySink()))


# ---------------------------------------------------------------- rag


def test_e2_label_chunks_creates_value_labels_on_a_fresh_session():
    """E2: label_chunks records the chunk text even before the guard created session.flow."""
    guard, s = _guard(), Session()
    assert s.flow is None
    label_chunks([_chunk(source="web")], s)
    assert s.flow is not None
    with pytest.raises(ToolDenied, match="flow.untrusted_to_sink"):
        guard.execute(ToolCall("post", {"body": TEXT}), lambda **a: "x", s)


def test_e4_trusted_sources_as_str_is_refused():
    """E4: a str for trusted_sources would be a substring test ("kb" in "kbase")."""
    with pytest.raises(TypeError):
        label_chunks([_chunk()], Session(), trusted_sources="kb-trusted")


def test_e4_trusted_sources_collection_still_works():
    """E4: a set keeps working."""
    s = Session()
    label_chunks([_chunk()], s, trusted_sources={"kb"})
    assert not s.tainted


# ---------------------------------------------------------------- handoff


def test_e3_shared_taint_ttl_is_refreshed_while_the_session_is_used(monkeypatch):
    """E3: taint on a shared session must not expire while the conversation keeps using it."""
    now = [0.0]
    clock = lambda: now[0]  # noqa: E731
    monkeypatch.setattr(handoff.time, "monotonic", clock)
    store = MemoryStore("t", clock=clock)
    s = handoff.shared_session(store, "conv", ttl=10)
    s.mark_untrusted("web")
    for t in (6.0, 12.0, 18.0, 24.0):  # every read is inside the TTL of the previous one
        now[0] = t
        assert s.tainted, t
    now[0] = 40.0  # idle for longer than the TTL: the record may expire
    assert not handoff.shared_session(store, "conv", ttl=10).tainted


# ---------------------------------------------------------------- crewai


def _ctx(name: str, **args: Any) -> Any:
    return types.SimpleNamespace(tool_name=name, tool_input=dict(args), tool_result="ok")


def test_e6_crewai_before_blocks_on_any_guard_error(monkeypatch):
    """E6: a store outage (any exception) must block the call, not let CrewAI run it."""
    guard = _guard()
    g = crewai.CrewAIGuard(guard, Session())

    def boom(*a: Any, **k: Any) -> Any:
        raise RuntimeError("state store down")

    monkeypatch.setattr(crewai, "authorize_call", boom)
    assert g.before(_ctx("fetch", url="u")) is False
    rows = [r for r in guard.audit.sink.records if r.get("event") == "tool_decision"]
    assert rows and rows[-1]["data"]["verdict"] == "deny"


def test_e5_crewai_calls_outside_scope_are_blocked_once_scopes_are_used():
    """E5: after a scope was used, a call with no active scope does not borrow a session."""
    g = crewai.CrewAIGuard(_guard(), Session())
    assert g.before(_ctx("fetch", url="u")) is None  # no scope used yet: shared session
    with g.scope():
        assert g.before(_ctx("fetch", url="u")) is None
    assert g.before(_ctx("fetch", url="u")) is False
    g.after(_ctx("fetch", url="u"))  # nothing to record into: no error


# ---------------------------------------------------------------- plugins


def test_f1_plugin_verdict_that_is_not_a_verdict_member_denies():
    """F1: a plugin Decision with verdict "DENY" (a str) is a plugin error: deny, not ask."""
    from agentsec.sandbox.guard import Decision, Verdict

    class Stringy:
        def check(self, call: Any, ctx: Any) -> Any:
            d = Decision(Verdict.ALLOW, call.name)
            object.__setattr__(d, "verdict", "DENY")
            return d

    guard = ToolGuard(
        Policy.from_dict({"tools": {"echo": {"args": {"x": {"type": "string"}}}}}),
        policy_checks={"s": Stringy()},
    )
    assert guard.evaluate(ToolCall("echo", {"x": "1"})).verdict == Verdict.DENY


def test_f3_middleware_refuses_policy_checks_it_cannot_load():
    """F3: AgentMiddleware(plugins=) with a policy_checks entry the guard did not load raises."""
    from agentsec import plugins
    from agentsec.middleware.pipeline import AgentMiddleware

    with pytest.raises(plugins.PluginError, match="ToolGuard.from_config"):
        AgentMiddleware(plugins=["agentsec.policy_checks:acme"])


# ---------------------------------------------------------------- monitor consent (A5)


def _litellm_params(tmp_path: Any, **extra: Any) -> dict[str, Any]:
    (tmp_path / "policy.yaml").write_text("version: 2\ntools: {}\n", encoding="utf-8")
    return {
        "agentsec_policy": str(tmp_path / "policy.yaml"),
        "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
        "agentsec_single_worker": True,
        **extra,
    }


def test_a5_litellm_monitor_needs_consent(tmp_path, monkeypatch):
    """A5: the LiteLLM guardrail refuses to load in monitor without AGENTSEC_ALLOW_MONITOR."""
    from agentsec.integrations.litellm_policy.config import AgentsecConfigError, PluginConfig

    monkeypatch.delenv("AGENTSEC_ALLOW_MONITOR", raising=False)
    with pytest.raises(AgentsecConfigError, match="monitor"):
        PluginConfig.from_params(_litellm_params(tmp_path, agentsec_mode="monitor"))
    monkeypatch.setenv("AGENTSEC_PROFILE", "monitor")
    with pytest.raises(AgentsecConfigError, match="monitor"):
        PluginConfig.from_params(_litellm_params(tmp_path))


def test_a5_litellm_monitor_with_consent_records_downgrade_once(tmp_path, monkeypatch):
    """A5: with consent it loads and writes one profile_downgrade record."""
    import json

    from agentsec.integrations.litellm_policy.config import PluginConfig

    monkeypatch.setenv("AGENTSEC_ALLOW_MONITOR", "1")
    PluginConfig.from_params(_litellm_params(tmp_path, agentsec_mode="monitor"))
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    events = [json.loads(x)["event"] for x in lines]
    assert events.count("profile_downgrade") == 1


def _run_hook(tmp_path: Any, monkeypatch: Any, allow: bool) -> tuple[int, bool]:
    import argparse
    import io
    import json

    from agentsec.commands.hook import cmd_hook

    (tmp_path / "p.yaml").write_text("version: 2\nprofile: monitor\ntools: {}\n", "utf-8")
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "s1",
        "tool_name": "Bash",
        "tool_input": {"command": "echo hi"},
    }
    stdin = io.TextIOWrapper(io.BytesIO(json.dumps(event).encode()))
    monkeypatch.setattr("sys.stdin", stdin)
    args = argparse.Namespace(
        policy=str(tmp_path / "p.yaml"),
        state_dir=str(tmp_path / "state"),
        audit=None,
        block_approvals=False,
        allow_own_remote_push=False,
        allow_monitor=allow,
    )
    from agentsec.integrations import claude_code

    seen: list[bool] = []
    real = claude_code.handle

    def spy(event: Any, policy: Any, *rest: Any, **kw: Any) -> Any:
        seen.append(policy.monitor)
        return real(event, policy, *rest, **kw)

    monkeypatch.setattr(claude_code, "handle", spy)
    return cmd_hook(args), seen[0]


def test_a5_hook_monitor_without_consent_enforces_balanced(tmp_path, monkeypatch, capsys):
    """A5: no consent -> the hook enforces (balanced) and warns once; it does not crash."""
    monkeypatch.delenv("AGENTSEC_ALLOW_MONITOR", raising=False)
    code, monitor = _run_hook(tmp_path, monkeypatch, allow=False)
    assert code == 2 and monitor is False  # tool not in policy: denied, under balanced
    err = capsys.readouterr().err
    assert err.count("enforcing with the balanced profile") == 1


def test_a5_hook_monitor_with_consent_runs_monitor(tmp_path, monkeypatch, capsys):
    """A5: --allow-monitor keeps the monitor profile."""
    monkeypatch.delenv("AGENTSEC_ALLOW_MONITOR", raising=False)
    assert _run_hook(tmp_path, monkeypatch, allow=True)[1] is True
    assert "balanced" not in capsys.readouterr().err


# ---------------------------------------------------------------- scan-config (G1, G2)


def _mcp_tree(tmp_path: Any) -> Any:
    import json

    root = tmp_path / "repo"
    root.mkdir()
    servers = {"mcpServers": {"files": {"command": "npx", "args": ["-y", "server-files"]}}}
    (root / ".mcp.json").write_text(json.dumps(servers), encoding="utf-8")
    return root


def test_g1_scan_config_without_infra_exits_2_unless_opted_out(tmp_path, monkeypatch, capsys):
    """G1: core-only scan-config must not silently skip the model-server checks."""
    import agentsec.configscan as configscan
    from agentsec.cli import main

    root = _mcp_tree(tmp_path)
    monkeypatch.setattr(configscan, "INFRA", False)
    assert main(["scan-config", str(root)]) == 2
    assert "ai-agent-security-toolkit[scan]" in capsys.readouterr().err
    assert main(["scan-config", "--no-model-servers", str(root)]) == 0


def test_g2_core_only_update_pins_keeps_modelserver_acceptances(tmp_path, monkeypatch):
    """G2: --update-pins without agentsec-scan keeps acceptances of modelserver findings."""
    import agentsec.configscan as configscan
    from agentsec.cli import main
    from agentsec.configscan import acceptance, load_accepted, save_pins, scan_config

    root = _mcp_tree(tmp_path)
    scan = scan_config(str(root))
    (item_id, item), *_ = scan.items.items()
    pins = tmp_path / "pins.json"
    record = acceptance(item.fingerprint, "reviewed: loopback only", ("modelserver",))
    save_pins(str(pins), scan.fingerprints, {item_id: record})
    monkeypatch.setattr(configscan, "INFRA", False)
    argv = ["scan-config", "--no-model-servers", "--pins", str(pins), "--update-pins", str(root)]
    assert main(argv) == 0
    assert load_accepted(pins)[item_id]["kinds"] == "modelserver"


# ---------------------------------------------------------------- CLI (H1, H2)


def test_h2_policy_migrate_output_is_replaced_atomically(tmp_path, monkeypatch):
    """H2: a failed write leaves -o FILE as it was, and no temp file behind."""
    import os

    from agentsec.cli import main

    src = tmp_path / "p.yaml"
    src.write_text("tools: {}\n", encoding="utf-8")
    before = src.read_bytes()

    def fail(*a: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    assert main(["policy", "migrate", str(src), "-o", str(src)]) == 2
    assert src.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["p.yaml"]
    monkeypatch.undo()
    assert main(["policy", "migrate", str(src), "-o", str(src)]) == 0
    assert "version: 2" in src.read_text(encoding="utf-8")


def test_h1_cli_registers_only_the_named_modules(tmp_path, monkeypatch):
    """H1: a stray module in agentsec/commands is not imported by the CLI."""
    import pkgutil
    import sys

    import agentsec.commands
    from agentsec import cli

    present = {m.name for m in pkgutil.iter_modules(agentsec.commands.__path__)}
    assert set(cli.COMMAND_MODULES) == {n for n in present if not n.startswith("_")}
    stray = tmp_path / "stray.py"
    stray.write_text("raise SystemExit('stray module ran')\n", encoding="utf-8")
    monkeypatch.setattr(agentsec.commands, "__path__", [*agentsec.commands.__path__, str(tmp_path)])
    cli.build_parser()
    assert "agentsec.commands.stray" not in sys.modules
