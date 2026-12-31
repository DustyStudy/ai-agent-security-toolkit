from __future__ import annotations

import asyncio
import json

import pytest

from agentsec.middleware import AgentMiddleware, AuditLogger, MemorySink
from agentsec.middleware.validators import Action, OutputGuard, ProtectedStringValidator
from agentsec.sandbox import Policy, Session, ToolGuard
from agentsec.sandbox.adapters import (
    arun_anthropic_tool_uses,
    arun_openai_tool_calls,
    parse_openai_tool_call,
    run_anthropic_tool_uses,
    run_openai_tool_calls,
)
from agentsec.sandbox.replay import learn, replay
from agentsec.types import ToolCall

TAINT_POLICY = {"tools": {"fetch": {"returns_untrusted": True}, "send": {"side_effects": True}}}


def _guard(sink: MemorySink | None = None) -> ToolGuard:
    audit = AuditLogger(sink) if sink is not None else None
    return ToolGuard(Policy.from_dict(TAINT_POLICY), audit=audit)


# ------------------------------------------------------------------ B1: taint on authorize
def test_authorize_taints_like_execute():
    guard, session = _guard(), Session()
    assert guard.authorize(ToolCall("fetch", {}), session).allowed
    assert session.tainted and session.taint_sources == ["fetch"]
    assert not guard.authorize(ToolCall("send", {}), session).allowed


def test_aauthorize_taints_like_aexecute():
    guard, session = _guard(), Session()

    async def go() -> bool:
        assert (await guard.aauthorize(ToolCall("fetch", {}), session)).allowed
        return (await guard.aauthorize(ToolCall("send", {}), session)).allowed

    assert asyncio.run(go()) is False
    assert session.tainted


def test_middleware_authorize_tool_taints():
    session = Session()
    mw = AgentMiddleware(guard=_guard())
    assert mw.authorize_tool(ToolCall("fetch", {}), session).allowed
    assert not mw.authorize_tool(ToolCall("send", {}), session).allowed


def test_denied_untrusted_tool_does_not_taint():
    guard, session = _guard(), Session()
    assert not guard.authorize(ToolCall("fetch", {"unexpected": 1}), session).allowed
    assert not session.tainted


# ------------------------------------------------- B2: withheld output stays out of the log
@pytest.mark.parametrize("action", [Action.BLOCK, Action.REDACT])
def test_screen_output_does_not_audit_withheld_text(action):
    sink = MemorySink()
    mw = AgentMiddleware(
        output_guard=OutputGuard([ProtectedStringValidator(["zebra-canary-7731"], action)]),
        audit=AuditLogger(sink),
    )
    result = mw.screen_output("the code is zebra-canary-7731 ok")
    assert "zebra-canary-7731" not in result.text
    assert "zebra-canary-7731" not in json.dumps(sink.records)
    logged = next(r for r in sink.records if r["event"] == "model_output")
    assert logged["data"]["text"] == result.text


# --------------------------------------------------------- B3: malformed model tool calls
@pytest.mark.parametrize("arguments", ["[" * 100_000, '{"n": ' + "9" * 5000 + "}"])
def test_openai_hostile_arguments_are_denied_and_audited(arguments):
    sink = MemorySink()
    guard = _guard(sink)
    tc = {"id": "c1", "function": {"name": "send", "arguments": arguments}}
    assert parse_openai_tool_call(tc)[1] == "Tool call refused: arguments were not valid JSON"
    messages = run_openai_tool_calls(guard, Session(), [tc], {"send": lambda: "sent"})
    assert messages == [
        {
            "role": "tool",
            "tool_call_id": "c1",
            "content": "Tool call refused: arguments were not valid JSON",
        }
    ]
    assert [r["data"]["verdict"] for r in sink.records if r["event"] == "tool_decision"] == ["deny"]


def test_openai_non_dict_entries_are_audited_denials_with_no_tool_message():
    sink = MemorySink()
    guard, session = _guard(sink), Session()
    entries = ["not a dict", None, 7]
    # No role:tool message: one with an empty tool_call_id would be rejected on the next turn.
    assert run_openai_tool_calls(guard, session, entries, {}) == []  # type: ignore[arg-type]
    assert asyncio.run(arun_openai_tool_calls(guard, session, entries, {})) == []  # type: ignore[arg-type]
    verdicts = [r["data"]["verdict"] for r in sink.records if r["event"] == "tool_decision"]
    assert verdicts == ["deny"] * 6


def test_openai_real_tool_call_next_to_a_non_dict_entry_still_runs():
    guard, session = _guard(), Session()
    entries = [None, {"id": "c1", "function": {"name": "fetch", "arguments": "{}"}}]
    expected = [{"role": "tool", "tool_call_id": "c1", "content": "page"}]
    registry = {"fetch": lambda: "page"}
    assert run_openai_tool_calls(guard, session, entries, registry) == expected  # type: ignore[arg-type]
    assert asyncio.run(arun_openai_tool_calls(guard, session, entries, registry)) == expected  # type: ignore[arg-type]


def test_parse_openai_tool_call_does_not_raise_on_a_non_dict_entry():
    call, refusal = parse_openai_tool_call(None)  # type: ignore[arg-type]
    assert (call.name, call.arguments, refusal) == ("", {}, None)


def test_anthropic_non_dict_blocks_are_audited_denials_with_no_tool_result():
    sink = MemorySink()
    guard, session = _guard(sink), Session()
    blocks = ["not a dict", {"type": "text", "text": "hi"}, None]
    # No tool_result: one with an empty tool_use_id would be rejected on the next turn.
    assert run_anthropic_tool_uses(guard, session, blocks, {}) == []  # type: ignore[arg-type]
    assert asyncio.run(arun_anthropic_tool_uses(guard, session, blocks, {})) == []  # type: ignore[arg-type]
    verdicts = [r["data"]["verdict"] for r in sink.records if r["event"] == "tool_decision"]
    assert verdicts == ["deny"] * 4


def test_anthropic_real_tool_use_next_to_a_non_dict_block_still_runs():
    blocks = [None, {"type": "tool_use", "id": "t1", "name": "fetch", "input": {}}]
    results = run_anthropic_tool_uses(_guard(), Session(), blocks, {"fetch": lambda: "page"})  # type: ignore[arg-type]
    assert results == [{"type": "tool_result", "tool_use_id": "t1", "content": "page"}]


# ------------------------------- a call the adapter refuses is never recorded as let through
_OPENAI, _ANTHROPIC = "openai", "anthropic"
_REFUSED = [
    (_OPENAI, {"id": "c", "function": {"name": "send", "arguments": "{not json"}}),
    (_OPENAI, {"id": "c", "function": {"name": "send", "arguments": "[1]"}}),
    (_OPENAI, {"id": "c", "function": {"name": "send", "arguments": {"a": 1}}}),
    (_OPENAI, {"id": "c", "function": {"name": "nope", "arguments": "[1]"}}),
    (_OPENAI, {"id": "c", "function": {"name": ["send"], "arguments": "{}"}}),
    (_OPENAI, "not a dict"),
    (_ANTHROPIC, {"type": "tool_use", "id": "c", "name": "send", "input": "text"}),
    (_ANTHROPIC, {"type": "tool_use", "id": "c", "name": "send", "input": [["a", 1], 2]}),
    (_ANTHROPIC, {"type": "tool_use", "id": "c", "name": "nope", "input": []}),
    (_ANTHROPIC, {"type": "tool_use", "id": "c", "name": "post", "input": []}),
    (_ANTHROPIC, {"type": "tool_use", "id": "c", "input": {}}),
    (_ANTHROPIC, "not a dict"),
]


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("profile", ["monitor", "balanced"])
@pytest.mark.parametrize(("api", "entry"), _REFUSED)
def test_malformed_call_leaves_one_block_record(api, entry, profile, is_async):
    sink, session, ran = MemorySink(), Session(), []
    tools = {"send": {"allow_extra_args": True}, "post": {"side_effects": True}}
    policy = Policy.from_dict({"profile": profile, "tools": tools})
    guard = ToolGuard(policy, audit=AuditLogger(sink))
    registry = dict.fromkeys(tools, lambda **kw: ran.append(kw))
    if is_async:
        arun = arun_openai_tool_calls if api == _OPENAI else arun_anthropic_tool_uses
        asyncio.run(arun(guard, session, [entry], registry))
    else:
        run = run_openai_tool_calls if api == _OPENAI else run_anthropic_tool_uses
        run(guard, session, [entry], registry)
    assert ran == []
    (record,) = [r for r in sink.records if r["event"] == "tool_decision"]
    assert (record["action"], record["reason_code"]) == ("block", "tool.malformed")
    assert record["data"]["verdict"] == "deny"
    assert "would_block" not in record and "would_block" not in record["data"]
    assert session.total_calls == 0  # nothing ran, so nothing counts
    assert learn(sink.records)["tools"] == {}
    replayed = replay(policy, sink.records)
    assert "allow" not in replayed["actions"]


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(("raw", "kwargs"), [("", {}), ([], {}), ([["a", 1]], {"a": 1})])
def test_monitor_still_runs_anthropic_input_that_converts_to_an_object(raw, kwargs, is_async):
    sink, ran = MemorySink(), []
    tools = {"send": {"allow_extra_args": True}}
    guard = ToolGuard(
        Policy.from_dict({"profile": "monitor", "tools": tools}), audit=AuditLogger(sink)
    )
    block = {"type": "tool_use", "id": "c", "name": "send", "input": raw}
    registry = {"send": lambda **kw: ran.append(kw)}
    if is_async:
        asyncio.run(arun_anthropic_tool_uses(guard, Session(), [block], registry))
    else:
        run_anthropic_tool_uses(guard, Session(), [block], registry)
    assert ran == [kwargs]
    (record,) = [r for r in sink.records if r["event"] == "tool_decision"]
    assert (record["action"], record["would_block"]) == ("log", True)


def test_a_refused_call_does_not_taint_or_count_and_needs_no_session():
    sink = MemorySink()
    guard = _guard(sink)
    bad = {"id": "1", "function": {"name": "fetch", "arguments": {"a": 1}}}
    good = {"id": "2", "function": {"name": "send", "arguments": "{}"}}
    out = run_openai_tool_calls(guard, None, [bad, good], {"send": lambda: "sent"})  # type: ignore[arg-type]
    assert [m["content"] for m in out] == [
        "Tool call refused: arguments were not valid JSON",
        "sent",
    ]
    assert not guard.default_session.tainted
