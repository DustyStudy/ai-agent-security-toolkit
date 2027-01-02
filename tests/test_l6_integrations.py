"""Framework integrations (OpenAI Agents SDK, LangGraph, CrewAI, Semantic Kernel, Bedrock
Agents), each against a fake of the framework's hook so no framework needs installing."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import types
from dataclasses import dataclass, field
from typing import Any

import pytest

from agentsec.integrations import bedrock_agents, crewai, langgraph, openai_agents, semantic_kernel
from agentsec.middleware import AuditLogger, MemorySink
from agentsec.sandbox import Policy, Session, ToolGuard

RAN: list[tuple[str, dict[str, Any]]] = []


def _guard() -> tuple[ToolGuard, MemorySink]:
    policy = Policy.from_dict(
        {
            "tools": {
                "add": {
                    "args": {"a": {"type": "integer", "maximum": 10}, "b": {"type": "integer"}}
                },
                "search": {"returns_untrusted": True, "args": {"query": {"type": "string"}}},
                "send_email": {"side_effects": True, "args": {"to": {"type": "string"}}},
            }
        }
    )
    sink = MemorySink()
    return ToolGuard(policy, audit=AuditLogger(sink)), sink


@pytest.fixture(autouse=True)
def _reset():
    RAN.clear()


def _events(sink: MemorySink) -> list[str]:
    return [r["event"] for r in sink.records]


# ---------------------------------------------------------------- OpenAI Agents SDK


@dataclass
class FakeFunctionTool:  # the fields of agents.FunctionTool the wrapper touches
    name: str
    on_invoke_tool: Any
    description: str = ""
    params_json_schema: dict[str, Any] = field(default_factory=dict)


def _oa_tool(name: str) -> FakeFunctionTool:
    async def invoke(ctx: Any, args: str) -> str:
        RAN.append((name, json.loads(args)))
        return f"{name} ok"

    return FakeFunctionTool(name, invoke)


def test_openai_agents_allows_denies_and_taints():
    guard, sink = _guard()
    s = Session()
    add, search, send = openai_agents.guard_tools(
        [_oa_tool("add"), _oa_tool("search"), _oa_tool("send_email")], guard, s
    )
    ctx = types.SimpleNamespace(tool_call_id="c1")
    assert asyncio.run(add.on_invoke_tool(ctx, '{"a": 1, "b": 2}')) == "add ok"
    assert RAN == [("add", {"a": 1, "b": 2})]
    out = asyncio.run(add.on_invoke_tool(ctx, '{"a": 99, "b": 2}'))
    assert "refused by security policy" in out and len(RAN) == 1
    asyncio.run(search.on_invoke_tool(ctx, '{"query": "x"}'))
    out = asyncio.run(send.on_invoke_tool(ctx, '{"to": "a@b.c"}'))  # tainted session
    assert "refused" in out and [n for n, _ in RAN] == ["add", "search"]
    assert "tool_result" in _events(sink)


@pytest.mark.parametrize("bad", ["not json", "[1, 2]"])
def test_openai_agents_refuses_unreadable_arguments(bad):
    guard, _ = _guard()
    tool = openai_agents.guard_tool(_oa_tool("add"), guard, Session())
    assert "refused" in asyncio.run(tool.on_invoke_tool(None, bad)) and RAN == []


@dataclass
class FakeToolContext:
    tool_call_id: str
    tool_arguments: str


def test_openai_agents_tool_context_holds_checked_arguments():
    guard, _ = _guard()
    seen: list[str] = []

    async def invoke(ctx: Any, args: str) -> str:
        seen.append(ctx.tool_arguments)
        return "ok"

    tool = openai_agents.guard_tool(FakeFunctionTool("add", invoke), guard, Session())
    raw = '{"a": 1, "b": 2, "a": 3}'  # duplicate key: the guard sees a=3
    asyncio.run(tool.on_invoke_tool(FakeToolContext("c1", raw), raw))
    assert json.loads(seen[0]) == {"a": 3, "b": 2} and seen[0] != raw


def test_openai_agents_rejects_non_function_tools():
    guard, _ = _guard()
    with pytest.raises(TypeError):
        openai_agents.guard_tool(types.SimpleNamespace(name="web_search"), guard)


# ---------------------------------------------------------------- LangGraph


@dataclass
class FakeRequest:  # langgraph.prebuilt.ToolCallRequest
    tool_call: dict[str, Any]

    def override(self, **kw: Any) -> FakeRequest:
        return FakeRequest(**{"tool_call": self.tool_call, **kw})


def _lg_execute(req: FakeRequest) -> Any:
    RAN.append((req.tool_call["name"], req.tool_call["args"]))
    return types.SimpleNamespace(content="done")


def _req(name: str, **args: Any) -> FakeRequest:
    return FakeRequest({"name": name, "args": args, "id": "t1", "type": "tool_call"})


def test_langgraph_wrap_allows_and_denies():
    pytest.importorskip("langchain_core")
    guard, _ = _guard()
    hooks = langgraph.GuardedToolCalls(guard, Session())
    assert hooks.wrap(_req("add", a=1, b=2), _lg_execute).content == "done"
    msg = hooks.wrap(_req("add", a=50, b=2), _lg_execute)
    assert msg.status == "error" and "refused" in msg.content and msg.tool_call_id == "t1"
    assert hooks.wrap(_req("nope"), _lg_execute).status == "error"
    assert RAN == [("add", {"a": 1, "b": 2})]


def test_langgraph_awrap_taint_blocks_side_effects():
    pytest.importorskip("langchain_core")
    guard, _ = _guard()
    hooks = langgraph.GuardedToolCalls(guard, Session())

    async def execute(req: FakeRequest) -> Any:
        return _lg_execute(req)

    async def go() -> Any:
        await hooks.awrap(_req("search", query="q"), execute)
        return await hooks.awrap(_req("send_email", to="x@y.z"), execute)

    assert asyncio.run(go()).status == "error"
    assert [n for n, _ in RAN] == ["search"]


@pytest.mark.parametrize("run", ["wrap", "awrap"])
@pytest.mark.parametrize("shape", ["message", "command", "list", "tuple update", "goto"])
def test_langgraph_records_a_result_that_is_a_command(run, shape):
    """A returns_sensitive tool may answer with a Command, or a list of them: its data must not
    reach a public sink either."""
    pytest.importorskip("langgraph.types")
    from langchain_core.messages import ToolMessage
    from langgraph.types import Command, Send

    row = "Ada is AC-4471-9920-Z"
    msg = ToolMessage(content=row, tool_call_id="t1")
    command = Command(update={"messages": [msg], "customer": "x"})
    answer = {
        "message": msg,
        "command": command,
        "list": [command, msg],
        "tuple update": Command(update=[("messages", [msg])]),
        "goto": Command(goto=[Send("next", {"messages": [msg]})]),
    }[shape]
    policy = {
        "crm": {"returns_sensitive": True},
        "post": {"public_sink": True, "args": {"text": {"type": "string"}}},
    }
    hooks = langgraph.GuardedToolCalls(ToolGuard(Policy.from_dict({"tools": policy})), Session())

    def call(req: FakeRequest, result: Any) -> Any:
        if run == "wrap":
            return hooks.wrap(req, lambda _req: result)

        async def execute(_req: FakeRequest) -> Any:
            return result

        return asyncio.run(hooks.awrap(req, execute))

    assert call(_req("crm"), answer) is answer  # ToolNode gets the tool's own answer
    posted = types.SimpleNamespace(content="posted")
    assert call(_req("post", text="hello there"), posted) is posted
    assert call(_req("post", text=row), posted).status == "error"


@pytest.mark.parametrize("run", ["wrap", "awrap"])
def test_langgraph_handoff_does_not_record_the_conversation(run):
    """A tool with no returns_* flag may copy the user's words, or state that cannot be read,
    into its Command. Only its own reply is a tool result (dataflow.dlp_results)."""
    pytest.importorskip("langgraph.types")
    from langchain_core.messages import HumanMessage, ToolMessage
    from langgraph.types import Command, Overwrite, Send

    ssn, other = "-".join(["536", "22", "8" + "417"]), "-".join(["536", "22", "8" + "418"])
    said = [
        HumanMessage(f"My SSN is {ssn}"),
        ToolMessage(f"earlier: {ssn}", tool_call_id="t0"),
        {"role": "user", "content": ssn},
    ]

    @dataclass
    class State:
        messages: list[Any]

    def answers(text: str) -> list[Any]:
        """Every place a Command can hold the reply, beside the conversation."""
        msgs = [*said, ToolMessage(text, tool_call_id="t1")]
        as_dict = {"role": "tool", "content": [{"type": "text", "text": text}]}
        kwargs = {"content": text, "tool_call_id": "t1"}
        lc = {"lc": 1, "type": "constructor", "id": ["ToolMessage"], "kwargs": kwargs}
        return [
            Command(goto="hr", graph=Command.PARENT, update={"messages": msgs}),
            Command(update={"messages": [*said, {**as_dict, "tool_call_id": "t1"}]}),
            Command(update={"chat": msgs, "lock": threading.Lock(), "gen": iter([ssn])}),
            Command(update={"vectors": [[0.5] * 1536] * 100, "messages": msgs}),
            Command(update=msgs),
            Command(update=[("note", ssn), ("messages", msgs)]),
            Command(update=State(msgs)),
            Command(update={"messages": msgs[-1]}),
            Command(goto=Send("hr", {"messages": msgs})),
            Command(goto=["log", Send("hr", State(msgs))], update={"messages": said}),
            [Command(update={"messages": said}), msgs[-1]],
            [Command(goto="hr"), Command(update={"messages": msgs})],
            # Overwrite, "replace the history", in each form LangGraph reads
            Command(update={"messages": Overwrite(msgs)}),
            Command(graph=Command.PARENT, update={"messages": {"__overwrite__": msgs}}),
            Command(update={"messages": {"type": "__overwrite__", "value": msgs}}),
            Command(goto=Send("hr", {"messages": {"__overwrite__": msgs[-1]}})),
            Command(update={"messages": {"__overwrite__": [*said, lc]}}),
            Command(update={"messages": [*said, lc]}),
        ]

    tools = {"handoff": {}, "file": {"side_effects": True, "args": {"value": {"type": "string"}}}}
    guard = ToolGuard(Policy.from_dict({"tools": tools}))

    def call(hooks: Any, req: FakeRequest, result: Any) -> Any:
        if run == "wrap":
            return hooks.wrap(req, lambda _req: result)

        async def execute(_req: FakeRequest) -> Any:
            return result

        return asyncio.run(hooks.awrap(req, execute))

    filed = types.SimpleNamespace(content="filed")
    for i, (clean, leaking) in enumerate(zip(answers("ok"), answers(other), strict=True)):
        hooks = langgraph.GuardedToolCalls(guard, Session())
        assert call(hooks, _req("handoff"), clean) is clean, i
        assert call(hooks, _req("file", value=ssn), filed) is filed, i
        assert call(hooks, _req("handoff"), leaking) is leaking, i
        assert call(hooks, _req("file", value=ssn), filed) is filed, i
        assert call(hooks, _req("file", value=other), filed).status == "error", i


def test_langgraph_real_toolnode():
    pytest.importorskip("langgraph.prebuilt")
    from langchain_core.messages import AIMessage
    from langchain_core.tools import tool
    from langgraph.prebuilt import ToolNode

    @tool
    def add(a: int, b: int) -> int:
        """Add."""
        return a + b

    guard, _ = _guard()
    hooks = langgraph.GuardedToolCalls(guard, Session())
    node = ToolNode([add], wrap_tool_call=hooks.wrap, awrap_tool_call=hooks.awrap)
    calls = [
        {"name": "add", "args": {"a": 1, "b": 2}, "id": "1", "type": "tool_call"},
        {"name": "add", "args": {"a": 11, "b": 2}, "id": "2", "type": "tool_call"},
    ]
    from langgraph.graph import START, MessagesState, StateGraph

    graph = StateGraph(MessagesState)
    graph.add_node("tools", node)
    graph.add_edge(START, "tools")
    out = graph.compile().invoke({"messages": [AIMessage("", tool_calls=calls)]})["messages"]
    assert out[1].content == "3"
    assert out[2].status == "error" and "refused" in out[2].content


# ---------------------------------------------------------------- CrewAI


def _crew_ctx(name: str, **args: Any) -> Any:
    return types.SimpleNamespace(tool_name=name, tool_input=dict(args), tool_result=None)


def test_crewai_hooks_block_and_record():
    guard, sink = _guard()
    g = crewai.CrewAIGuard(guard, Session())
    ok = _crew_ctx("search", query="q")
    assert g.before(ok) is None and ok.tool_input == {"query": "q"}
    ok.tool_result = "page text"
    assert g.after(ok) is None
    assert "tool_result" in _events(sink)
    assert g.before(_crew_ctx("send_email", to="a@b.c")) is False  # tainted by search
    assert g.before(_crew_ctx("add", a=99, b=1)) is False
    bad = types.SimpleNamespace(tool_name="add", tool_input="a=1")
    assert g.before(bad) is False


@pytest.mark.parametrize("profile", ["balanced", "monitor"])
def test_crewai_unlisted_tool_is_blocked_except_under_monitor(profile):
    sink = MemorySink()
    guard = ToolGuard(
        Policy.from_dict({"profile": profile, "tools": {"add": {"args": {}}}}),
        audit=AuditLogger(sink),
    )
    ctx = _crew_ctx("new_tool", path="a/../b")
    before = crewai.CrewAIGuard(guard, Session()).before(ctx)
    verdicts = [r["data"]["verdict"] for r in sink.records if r["event"] == "tool_decision"]
    assert ctx.tool_input == {"path": "a/../b"}
    if profile == "monitor":
        assert before is None and verdicts == ["allow"]
    else:
        assert before is False and verdicts == ["deny"]


def test_crewai_install_registers_both_hooks(monkeypatch):
    got: list[Any] = []
    mod = types.ModuleType("crewai.hooks")
    mod.register_before_tool_call_hook = got.append  # type: ignore[attr-defined]
    mod.register_after_tool_call_hook = got.append  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "crewai", types.ModuleType("crewai"))
    monkeypatch.setitem(sys.modules, "crewai.hooks", mod)
    g = crewai.CrewAIGuard(_guard()[0], Session())
    g.install()
    assert got == [g.before, g.after]


# ---------------------------------------------------------------- Semantic Kernel


class FakeFunctionResult:
    def __init__(self, function: Any, value: Any) -> None:
        self.function, self.value = function, value


@pytest.fixture
def sk_module(monkeypatch):
    mod = types.ModuleType("semantic_kernel.functions")
    mod.FunctionResult = FakeFunctionResult  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "semantic_kernel", types.ModuleType("semantic_kernel"))
    monkeypatch.setitem(sys.modules, "semantic_kernel.functions", mod)


def _sk_ctx(plugin: str | None, name: str, **args: Any) -> Any:
    fn = types.SimpleNamespace(plugin_name=plugin, name=name, metadata=object())
    return types.SimpleNamespace(function=fn, arguments=dict(args), function_result=None)


async def _sk_next(ctx: Any) -> None:
    RAN.append((ctx.function.name, dict(ctx.arguments)))
    ctx.function_result = FakeFunctionResult(ctx.function.metadata, "ran")


def test_semantic_kernel_filter(sk_module):
    guard, _ = _guard()
    f = semantic_kernel.SemanticKernelGuard(guard, Session())
    ok = _sk_ctx(None, "add", a=1, b=2)
    asyncio.run(f(ok, _sk_next))
    assert ok.function_result.value == "ran" and RAN == [("add", {"a": 1, "b": 2})]
    for ctx in (
        _sk_ctx(None, "add", a=1, b=2, extra="x"),  # undeclared argument
        _sk_ctx("mail", "send_email", to="a@b.c"),  # policy names it send_email, not mail-…
    ):
        asyncio.run(f(ctx, _sk_next))
        assert "refused" in ctx.function_result.value
    assert len(RAN) == 1


def test_semantic_kernel_install():
    added: list[Any] = []
    kernel = types.SimpleNamespace(add_filter=lambda kind, fn: added.append((kind, fn)))
    f = semantic_kernel.SemanticKernelGuard(_guard()[0], Session())
    f.install(kernel)
    assert added == [("auto_function_invocation", f)]


# ---------------------------------------------------------------- Bedrock Agents

SESSIONS: dict[str, Session] = {}  # stands in for a store every Lambda shares


def _session_for(event: dict[str, Any]) -> Session:
    return SESSIONS.setdefault(event["sessionId"], Session())


def _fn_event(group: str, function: str, session: str = "s1", **args: str) -> dict[str, Any]:
    return {
        "messageVersion": "1.0",
        "actionGroup": group,
        "function": function,
        "sessionId": session,
        "parameters": [{"name": k, "type": "string", "value": v} for k, v in args.items()],
        "sessionAttributes": {"k": "v"},
    }


def _bedrock_guard() -> ToolGuard:
    policy = Policy.from_dict(
        {
            "tools": {
                "web.search": {"returns_untrusted": True, "args": {"query": {"type": "string"}}},
                "mail.send_email": {"side_effects": True, "args": {"to": {"type": "string"}}},
                "orders.POST /orders": {
                    "args": {"item": {"type": "string"}, "qty": {"type": "string"}}
                },
            }
        }
    )
    return ToolGuard(policy)


def _handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    args = {p["name"]: p["value"] for p in event.get("parameters", [])}
    RAN.append((event.get("function") or event["apiPath"], args))
    return {"messageVersion": "1.0", "response": {"functionResponse": {"responseBody": {}}}}


# Two action groups, two Lambdas (two guards), one shared session store.
web_lambda = bedrock_agents.guard_action_group(_bedrock_guard(), session_for=_session_for)(_handler)
mail_lambda = bedrock_agents.guard_action_group(_bedrock_guard(), session_for=_session_for)(
    _handler
)


@pytest.fixture(autouse=True)
def _sessions():
    SESSIONS.clear()


def test_bedrock_taint_crosses_action_group_lambdas():
    ok = web_lambda(_fn_event("web", "search", query="q"), None)
    assert "responseState" not in json.dumps(ok)
    denied = mail_lambda(_fn_event("mail", "send_email", to="a@b.c"), None)
    fr = denied["response"]["functionResponse"]
    assert fr["responseState"] == "REPROMPT" and "refused" in fr["responseBody"]["TEXT"]["body"]
    assert denied["sessionAttributes"] == {"k": "v"}
    mail_lambda(_fn_event("mail", "send_email", session="s2", to="a@b.c"), None)  # clean session
    assert [n for n, _ in RAN] == ["search", "send_email"]


def test_bedrock_policy_name_includes_action_group():
    denied = web_lambda(_fn_event("admin", "search", query="q"), None)  # admin.search: unlisted
    assert denied["response"]["functionResponse"]["responseState"] == "REPROMPT"
    assert RAN == []


def _api_event(content: dict[str, Any]) -> dict[str, Any]:
    return {
        "actionGroup": "orders",
        "apiPath": "/orders",
        "httpMethod": "POST",
        "sessionId": "s3",
        "requestBody": {"content": content},
        "parameters": [{"name": "qty", "value": "2"}],
    }


def test_bedrock_api_schema_and_unknown_path():
    event = _api_event({"application/json": {"properties": [{"name": "item", "value": "pen"}]}})
    web_lambda(event, None)
    assert RAN == [("/orders", {"qty": "2"})]
    denied = web_lambda({**event, "apiPath": "/admin"}, None)
    assert denied["response"]["httpStatusCode"] == 403 and len(RAN) == 1


def test_bedrock_unchecked_body_media_type_refused():
    event = _api_event({"text/plain": {"properties": [{"name": "item", "value": "x"}]}})
    assert web_lambda(event, None)["response"]["httpStatusCode"] == 403
    assert RAN == []


def test_bedrock_duplicate_argument_refused():
    event = _fn_event("web", "search", query="q")
    event["parameters"].append({"name": "query", "value": "other"})
    assert web_lambda(event, None)["response"]["functionResponse"]["responseState"] == "REPROMPT"
    assert RAN == []


def test_bedrock_session_for_is_required():
    with pytest.raises(TypeError):
        bedrock_agents.guard_action_group(_bedrock_guard())  # type: ignore[call-arg]
