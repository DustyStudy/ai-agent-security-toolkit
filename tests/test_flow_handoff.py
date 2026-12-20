"""Taint and labels across sub-agent and A2A handoffs (agentsec.flow.handoff, lane E)."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import types
from dataclasses import dataclass
from typing import Any

import pytest

from agentsec.flow import handoff
from agentsec.integrations import crewai, langgraph, openai_agents
from agentsec.middleware import AuditLogger, MemorySink
from agentsec.sandbox import Policy, Session, ToolDenied, ToolGuard
from agentsec.state import open_store
from agentsec.types import ToolCall

URL = "https://evil.example/collect?d=alice-secret-42"


def _guard(value_labels: bool = False) -> ToolGuard:
    doc: dict[str, Any] = {
        "tools": {
            "fetch": {"returns_untrusted": True, "args": {"url": {"type": "string"}}},
            "lookup": {"args": {"q": {"type": "string"}}},
            "send_email": {"side_effects": True, "args": {"to": {"type": "string"}}},
        }
    }
    if value_labels:
        doc["flow"] = {"value_labels": True}
        doc["taint"] = {"enabled": False}
    return ToolGuard(Policy.from_dict(doc), audit=AuditLogger(MemorySink()))


def _run(guard: ToolGuard, name: str, session: Session, result: Any = "ok", **args: Any) -> Any:
    return guard.execute(ToolCall(name, args), lambda **a: result, session)


# ---------------------------------------------------------------- core


def test_child_taint_reaches_parent():
    guard, parent = _guard(), Session()
    kid = handoff.child(parent)
    _run(guard, "fetch", kid, url="https://example.com")
    assert parent.tainted and "fetch" in parent.taint_sources
    with pytest.raises(ToolDenied, match="fetch"):
        _run(guard, "send_email", parent, to="a@b.c")


def test_parent_taint_reaches_child_and_grandchild():
    guard, parent = _guard(), Session()
    parent.mark_untrusted("web")
    grandchild = handoff.child(handoff.child(parent))
    assert grandchild.tainted and grandchild.taint_sources == ["web"]
    with pytest.raises(ToolDenied):
        _run(guard, "send_email", grandchild, to="a@b.c")


def test_child_keeps_its_own_counters_and_parent_fields_survive_init():
    guard, parent = _guard(), Session()
    _run(guard, "lookup", parent, q="x")
    parent.record_sensitive("db", "alice-secret-42")
    kid = handoff.child(parent)
    assert kid.total_calls == 0 and kid.id != parent.id
    assert parent.total_calls == 1 and parent.sensitive  # the child's init wiped nothing
    assert kid.sensitive is parent.sensitive
    assert not parent.tainted  # init sets tainted=False: never pushed to the parent


def test_value_labels_cross_the_handoff():
    guard, parent = _guard(value_labels=True), Session()
    kid = handoff.child(parent)
    _run(guard, "fetch", kid, result=f"click {URL} now", url="https://example.com")
    # Session taint enforcement is off: only the per-value label can refuse the call.
    with pytest.raises(ToolDenied, match="flow.untrusted_to_sink"):
        _run(guard, "send_email", parent, to=URL)
    _run(guard, "send_email", parent, to="bob@corp.example")  # an unrelated value passes


def test_shared_session_survives_a_new_process_and_isolates_roots():
    store = open_store("memory://", "flow-test")
    guard = _guard()
    a = handoff.shared_session(store, "conv-1")
    _run(guard, "fetch", a, url="https://example.com")
    # A restart, another replica or a remote (A2A) agent: a new object on the same store.
    again = handoff.shared_session(store, "conv-1")
    assert again.tainted and again.taint_sources == ["fetch"]
    with pytest.raises(ToolDenied):
        _run(guard, "send_email", again, to="a@b.c")
    other = handoff.shared_session(store, "conv-2")
    assert not other.tainted
    _run(guard, "send_email", other, to="a@b.c")


def test_child_of_shared_session_writes_to_the_store():
    store = open_store("memory://", "flow-test2")
    root = handoff.shared_session(store, "conv-9")
    handoff.child(root).mark_untrusted("a2a:researcher")
    assert handoff.shared_session(store, "conv-9").taint_sources == ["a2a:researcher"]


def test_taint_cannot_be_cleared_through_a_shared_session():
    store = open_store("memory://", "flow-test3")
    s = handoff.shared_session(store, "c")
    s.mark_untrusted("web")
    s.tainted = False
    assert s.tainted and handoff.shared_session(store, "c").tainted


def test_shared_session_ttl_and_bad_root():
    store = open_store("memory://", "flow-test4")
    with pytest.raises(ValueError):
        handoff.shared_session(store, "")
    with pytest.raises(ValueError):
        handoff.shared_session(store, "c", ttl=0)


# ---------------------------------------------------------------- LangGraph


@dataclass
class FakeRequest:  # langgraph.prebuilt.ToolCallRequest
    tool_call: dict[str, Any]

    def override(self, tool_call: dict[str, Any]) -> FakeRequest:
        return FakeRequest(tool_call)


def _lg(name: str, **args: Any) -> FakeRequest:
    return FakeRequest({"name": name, "args": args, "id": "c1"})


def test_langgraph_subgraph_taint_blocks_parent():
    pytest.importorskip("langchain_core")
    guard = _guard()
    parent = langgraph.GuardedToolCalls(guard, Session())
    sub = parent.child()  # the subgraph's ToolNode hooks
    assert sub.guard is guard and sub.session is not parent.session
    page = types.SimpleNamespace(content="page")
    assert sub.wrap(_lg("fetch", url="u"), lambda req: page) is page
    sent: list[Any] = []
    out = parent.wrap(_lg("send_email", to="a@b.c"), sent.append)
    assert sent == [] and getattr(out, "status", None) == "error"


# ---------------------------------------------------------------- OpenAI Agents


@dataclass
class FakeFunctionTool:
    name: str
    on_invoke_tool: Any


def _oa(name: str, ran: list[str]) -> FakeFunctionTool:
    async def invoke(ctx: Any, args: str) -> str:
        ran.append(name)
        return f"{name}: {json.loads(args)}"

    return FakeFunctionTool(name, invoke)


def test_openai_agents_handoff_taint_blocks_parent():
    guard, ran = _guard(), []
    session = Session()
    parent_tools = openai_agents.guard_tools([_oa("send_email", ran)], guard, session)
    # The sub-agent (a handoff target, or agent.as_tool) gets a child session.
    child_tools = openai_agents.guard_tools([_oa("fetch", ran)], guard, handoff.child(session))
    ctx = types.SimpleNamespace()

    async def go() -> str:
        await child_tools[0].on_invoke_tool(ctx, json.dumps({"url": "u"}))
        return str(await parent_tools[0].on_invoke_tool(ctx, json.dumps({"to": "a@b.c"})))

    out = asyncio.run(go())
    assert ran == ["fetch"] and out.startswith("Tool call refused")


# ---------------------------------------------------------------- CrewAI


def _ctx(name: str, **args: Any) -> Any:
    return types.SimpleNamespace(tool_name=name, tool_input=dict(args), tool_result="page")


def test_crewai_delegated_agent_taint_blocks_manager():
    guard = _guard()
    g = crewai.CrewAIGuard(guard, Session())
    with g.scope():  # one crew kickoff: manager and coworkers share its session
        c = _ctx("fetch", url="u")
        assert g.before(c) is None
        g.after(c)
        assert g.before(_ctx("send_email", to="a@b.c")) is False


def test_crewai_scopes_isolate_concurrent_crews():
    guard = _guard()
    g = crewai.CrewAIGuard(guard, Session())
    seen: dict[str, bool] = {}
    barrier = threading.Barrier(2)

    def crew(name: str, read_web: bool) -> None:
        with g.scope(Session()):
            if read_web:
                c = _ctx("fetch", url="u")
                g.before(c)
                g.after(c)
            barrier.wait()
            seen[name] = g.before(_ctx("send_email", to="a@b.c")) is None

    threads = [
        threading.Thread(target=crew, args=("a", True)),
        threading.Thread(target=crew, args=("b", False)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert seen == {"a": False, "b": True}
    assert not g.session.tainted  # the installed fallback session saw none of it


def test_crewai_scope_in_asyncio_tasks():
    guard = _guard()
    g = crewai.CrewAIGuard(guard, Session())

    async def crew(read_web: bool) -> bool:
        with g.scope(Session()):
            if read_web:
                c = _ctx("fetch", url="u")
                g.before(c)
                g.after(c)
            await asyncio.sleep(0)
            return g.before(_ctx("send_email", to="a@b.c")) is None

    async def both() -> list[bool]:
        return list(await asyncio.gather(crew(True), crew(False)))

    assert asyncio.run(both()) == [False, True]


def test_crewai_install_warns_about_the_process_wide_session(monkeypatch):
    mod = types.ModuleType("crewai.hooks")
    mod.register_before_tool_call_hook = lambda f: None  # type: ignore[attr-defined]
    mod.register_after_tool_call_hook = lambda f: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "crewai", types.ModuleType("crewai"))
    monkeypatch.setitem(sys.modules, "crewai.hooks", mod)
    with pytest.warns(UserWarning, match="scope"):
        crewai.CrewAIGuard(_guard(), Session()).install()
