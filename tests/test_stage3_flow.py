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
