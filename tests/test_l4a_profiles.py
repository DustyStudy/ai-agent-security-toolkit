"""Profiles (strict/balanced/monitor), per-session rate limits, reason codes."""

from __future__ import annotations

import pytest

from agentsec import profiles
from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.sandbox import Policy, PolicyError, Session, ToolDenied, ToolGuard, Verdict
from agentsec.sandbox.guard import reason_code
from agentsec.types import ToolCall

TOOLS = {
    "read": {"returns_untrusted": True, "args": {"q": {"type": "string", "max_length": 100}}},
    "send": {"side_effects": True, "args": {"to": {"type": "string", "max_length": 100}}},
}


def _call(name: str, **args: object) -> ToolCall:
    return ToolCall(name=name, arguments=args)


def test_default_profile_is_balanced_and_turns_on_0_25_checks(monkeypatch):
    monkeypatch.delenv(profiles.ENV, raising=False)
    p = Policy.from_dict({"tools": TOOLS})
    assert p.profile == "balanced"
    assert set(p.arg_checks) == {"traversal", "ssrf", "sql", "shell"}
    assert p.dataflow.dlp_results is True
    assert p.rate_limit is not None and p.max_total_calls == 1000
    d = ToolGuard(p).evaluate(_call("read", q="../../etc/passwd"))
    assert d.verdict == Verdict.APPROVE and d.reason_code == "arg.traversal"


def test_strict_denies_and_explicit_settings_win(monkeypatch):
    monkeypatch.setenv(profiles.ENV, "strict")
    p = Policy.from_dict({"tools": TOOLS})
    assert p.profile == "strict"
    d = ToolGuard(p).evaluate(_call("read", q="x' OR 1=1--"))
    assert d.verdict == Verdict.DENY and d.reason_code == "arg.sql" and d.action == "block"
    off = Policy.from_dict(
        {"tools": TOOLS, "arg_checks": {}, "max_total_calls": None, "rate_limit": None}
    )
    assert off.arg_checks == {} and off.max_total_calls is None and off.rate_limit is None
    assert ToolGuard(off).evaluate(_call("read", q="x' OR 1=1--")).allowed


def test_unknown_profile_is_a_policy_error():
    with pytest.raises(PolicyError, match="unknown profile"):
        Policy.from_dict({"profile": "lenient"})
    with pytest.raises(PolicyError):
        Policy.from_dict({"profile": 1})
    with pytest.raises(PolicyError, match="rate_limit"):
        Policy.from_dict({"rate_limit": {"max_calls": 0, "window_s": 5}})


def test_profile_value_is_a_copy():
    profiles.value("tools.arg_checks", "strict")["sql"] = "off"
    assert profiles.value("tools.arg_checks", "strict")["sql"] == "deny"
    assert profiles.value("tools.arg_checks", "monitor") == profiles.value(
        "tools.arg_checks", "strict"
    )
    assert not profiles.enforcing("monitor") and profiles.enforcing("balanced")


def test_monitor_never_blocks_but_records_would_block():
    sink = MemorySink()
    guard = ToolGuard(
        Policy.from_dict({"profile": "monitor", "tools": TOOLS}), audit=AuditLogger(sink)
    )
    s = Session()
    asked = []
    guard.approver = lambda call, d: asked.append(call) or False
    # Undeclared tool, a strict-denied argument, and a tainted side effect all run.
    assert guard.execute(_call("unknown", x=1), lambda x: "ran", s) == "ran"
    d = guard.authorize(_call("read", q="$(whoami)"), s)
    assert d.allowed and d.would_block and d.action == "log" and d.reason_code == "arg.shell"
    d = guard.authorize(_call("send", to="bob"), s)  # session tainted by read
    assert d.allowed and d.would_block and d.reason_code == "taint.side_effects"
    assert not asked  # monitor never prompts a human
    decisions = [r["data"] for r in sink.records if r["event"] == "tool_decision"]
    assert decisions[0]["would_block"] is True and decisions[0]["reason_code"] == "tool.undeclared"
    assert all(r["action"] == "log" for r in decisions)
    assert s.total_calls == 3
    assert "unknown" in s.taint_sources  # an unknown tool's output is untrusted


def test_rate_limit_is_per_session_and_slides(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("agentsec.sandbox.guard.time.monotonic", lambda: now[0])
    guard = ToolGuard(
        Policy.from_dict({"tools": TOOLS, "rate_limit": {"max_calls": 2, "window_s": 10}})
    )
    a, b = Session(), Session()
    assert guard.authorize(_call("read", q="x"), a).allowed
    assert guard.authorize(_call("read", q="x"), a).allowed
    d = guard.authorize(_call("read", q="x"), a)
    assert not d.allowed and d.reason_code == "budget.rate_limited" and d.remediation
    assert guard.authorize(_call("read", q="x"), b).allowed  # another session's budget
    now[0] += 10.5
    assert guard.authorize(_call("read", q="x"), a).allowed


def test_total_budget_reason_code():
    guard = ToolGuard(Policy.from_dict({"tools": TOOLS, "max_total_calls": 1}))
    guard.authorize(_call("read", q="x"))
    with pytest.raises(ToolDenied) as exc:
        guard.execute(_call("read", q="x"), lambda q: q)
    assert exc.value.decision.reason_code == "budget.exceeded"


def test_profile_sets_an_approval_timeout_that_denies():
    guard = ToolGuard(Policy.from_dict({"tools": TOOLS}))
    assert guard.approval_timeout_s == 300
    assert ToolGuard(Policy()).approval_timeout_s is None  # built in code: unchanged


@pytest.mark.parametrize(
    ("reason", "code"),
    [
        ("tool not in policy (default deny)", "tool.undeclared"),
        ("argument 'q': path traversal pattern", "arg.traversal"),
        ("argument 'p' changed after authorization: outside roots", "arg.changed"),
        ("argument 'n': above maximum 5", "arg.invalid"),
        ("session has ingested untrusted content (x) and this tool has side effects",
         "taint.side_effects"),
        ("approver failed (TimeoutError); refused", "approval.failed"),
        ("denied by external policy", "policy.external_deny"),
        ("something new", "tool.denied"),
    ],
)  # fmt: skip
def test_reason_codes(reason, code):
    assert reason_code(reason) == code


def test_approval_outcome_decides_the_code():
    guard = ToolGuard(
        Policy.from_dict({"tools": {"send": {**TOOLS["send"], "require_approval": True}}}),
        approver=lambda c, d: False,
    )
    d = guard.authorize(_call("send", to="x"))
    assert d.reason_code == "approval.refused" and d.action == "block"
    assert ToolGuard(guard.policy).authorize(_call("send", to="x")).reason_code == (
        "approval.unavailable"
    )


CODE = 'client = OpenAI(base_url="http://localhost:8000/v1", api_key="EMPTY")\n'
META = "http://169.254.169.254/latest/meta-data/"


def test_balanced_ssrf_checks_fetch_targets_not_written_text():
    tools = {
        "edit_file": {"allow_extra_args": True, "side_effects": True},
        "fetch": {"args": {"url": {"type": "string"}}},
        "call_api": {"args": {"endpoint": {"type": "string"}, "body": {"type": "string"}}},
        "http_get": {"args": {"target": {"type": "string"}}},
        "save": {"args": {"text": {"type": "url", "block_private": False, "schemes": ["http"]}}},
    }
    guard = ToolGuard(Policy.from_dict({"tools": tools}))
    assert guard.evaluate(_call("edit_file", path="c.py", new=CODE)).allowed
    assert guard.evaluate(_call("call_api", endpoint="https://api.example", body=META)).allowed
    for call in (
        _call("fetch", url=META),
        _call("call_api", endpoint=META, body="x"),
        _call("http_get", target=META),  # a fetch-like tool: every argument is a target
        _call("save", text=META),  # declared url
    ):
        d = guard.evaluate(call)
        assert d.verdict == Verdict.APPROVE and d.reason_code == "arg.ssrf", call


def test_balanced_skips_shell_and_sql_checks_on_shell_and_sql_tools():
    tools = {
        "Bash": {"args": {"command": {"type": "string"}}},
        "run_sql": {"args": {"query": {"type": "string"}}},
        "send_note": {"args": {"text": {"type": "string"}}},
    }
    guard = ToolGuard(Policy.from_dict({"tools": tools}))
    assert guard.evaluate(_call("Bash", command="ls | wc -l && echo $(date)")).allowed
    assert guard.evaluate(_call("run_sql", query="SELECT 1 UNION SELECT 2 --")).allowed
    d = guard.evaluate(_call("Bash", command="cat ../../etc/shadow"))  # other checks still run
    assert d.verdict == Verdict.APPROVE and d.reason_code == "arg.traversal"
    for text in ("$(whoami)@x", "x' OR 1=1--"):
        d = guard.evaluate(_call("send_note", text=text))
        assert d.verdict == Verdict.APPROVE and d.reason_code in ("arg.shell", "arg.sql")
    strict = ToolGuard(Policy.from_dict({"profile": "strict", "tools": tools}))
    assert strict.evaluate(_call("Bash", command="echo $(date)")).reason_code == "arg.shell"
    assert strict.evaluate(_call("run_sql", query="x' OR 1=1--")).reason_code == "arg.sql"


def test_strict_and_explicit_ssrf_check_everything():
    tools = {"edit_file": {"allow_extra_args": True}}
    strict = ToolGuard(Policy.from_dict({"profile": "strict", "tools": tools}))
    assert strict.evaluate(_call("edit_file", new=CODE)).reason_code == "arg.ssrf"
    explicit = ToolGuard(Policy.from_dict({"arg_checks": {"ssrf": "deny"}, "tools": tools}))
    assert explicit.evaluate(_call("edit_file", new=CODE)).reason_code == "arg.ssrf"
    per_tool = {"edit_file": {"allow_extra_args": True, "arg_checks": {"ssrf": "deny"}}}
    own = ToolGuard(Policy.from_dict({"tools": per_tool}))  # the tool's own entry: not scoped
    assert own.evaluate(_call("edit_file", new=CODE)).reason_code == "arg.ssrf"
    with pytest.raises(PolicyError, match="arg_checks_targets_only"):
        Policy.from_dict({"arg_checks_targets_only": ["xss"]})


def test_decision_outcome_maps_to_shared_type():
    from agentsec.sandbox.guard import REMEDIATION
    from agentsec.types import REASON_CODE, Action

    assert all(REASON_CODE.match(code) for code in REMEDIATION)
    tools = {"fetch": {"args": {"url": {"type": "string"}}}}
    guard = ToolGuard(Policy.from_dict({"tools": tools}))
    assert guard.evaluate(_call("fetch", url="https://example.com")).outcome.action == Action.ALLOW
    ask = guard.evaluate(_call("fetch", url="http://169.254.169.254/")).outcome
    assert (ask.action, ask.reason_code, ask.blocks) == (Action.ASK, "arg.ssrf", True)
    assert ask.remediation and ask.to_dict()["action"] == "ask"
    block = guard.evaluate(_call("shell", cmd="id")).outcome
    assert block.action == Action.BLOCK and block.reason_code == "tool.undeclared"
    monitor = ToolGuard(Policy.from_dict({"profile": "monitor", "tools": tools}))
    d = monitor.authorize(_call("shell", cmd="id"))
    assert d.allowed and d.outcome.action == Action.LOG and d.outcome.would_block
    assert d.outcome.reason_code == "tool.undeclared" and not d.outcome.blocks
