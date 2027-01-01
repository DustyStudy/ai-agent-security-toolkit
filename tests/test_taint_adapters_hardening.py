from __future__ import annotations

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor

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
    (_ANTHROPIC, {"type": "tool_use", "id": "c", "input": {}}),
    (_ANTHROPIC, "not a dict"),
]


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("profile", ["monitor", "balanced"])
@pytest.mark.parametrize(("api", "entry"), _REFUSED)
def test_malformed_call_leaves_one_block_record(api, entry, profile, is_async):
    sink, session, ran = MemorySink(), Session(), []
    tools = {"send": {"allow_extra_args": True}}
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


def _tool_use(name, raw):
    return {"type": "tool_use", "id": name, "name": name, "input": raw}


def _anthropic(guard, session, blocks, registry, is_async):
    if is_async:
        return asyncio.run(arun_anthropic_tool_uses(guard, session, blocks, registry))
    return run_anthropic_tool_uses(guard, session, blocks, registry)


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(("raw", "kwargs"), [("", {}), ([], {}), ([["a", 1]], {"a": 1})])
@pytest.mark.parametrize(
    ("first", "flow", "extra"),
    [
        ("fetch", {}, {}),  # tainted: the commit skips the value-label check
        ("fetch", {"value_labels": False}, {}),
        ("secret", {}, {}),
        ("secret", {"value_labels": False}, {}),  # the data-flow check reads the arguments
        ("plain", {}, {"max_total_calls": 1}),
        ("plain", {}, {}),
    ],
)
def test_monitor_runs_convertible_input_after_other_calls(
    first, flow, extra, raw, kwargs, is_async
):
    sink, session, ran = MemorySink(), Session(), []
    tools = {
        "fetch": {"returns_untrusted": True},
        "secret": {"returns_sensitive": True},
        "plain": {},
        "post": {"side_effects": True, "public_sink": True, "allow_extra_args": True},
    }
    policy = Policy.from_dict({"profile": "monitor", "flow": flow, "tools": tools, **extra})
    guard = ToolGuard(policy, audit=AuditLogger(sink))
    registry = dict.fromkeys(tools, lambda **kw: "secretvalue-1234567890")
    registry["post"] = lambda **kw: ran.append(kw)
    _anthropic(guard, session, [_tool_use(first, {})], registry, is_async)
    sink.records.clear()
    _anthropic(guard, session, [_tool_use("post", raw)], registry, is_async)
    assert ran == [kwargs]
    assert [r["event"] for r in sink.records] == ["tool_request", "tool_decision", "tool_result"]
    assert (sink.records[1]["action"], sink.records[1]["would_block"]) == ("log", True)
    assert session.total_calls == 2


def test_a_refused_call_does_not_taint_or_count_and_needs_no_session():
    tools = {
        "fetch": {"returns_untrusted": True, "allow_extra_args": True},
        "send": {"side_effects": True},
    }
    guard = ToolGuard(Policy.from_dict({"tools": tools, "max_total_calls": 1}))
    bad = {"id": "1", "function": {"name": "fetch", "arguments": {"a": 1}}}
    good = {"id": "2", "function": {"name": "send", "arguments": "{}"}}
    out = run_openai_tool_calls(guard, None, [bad, good], {"send": lambda: "sent"})  # type: ignore[arg-type]
    assert [m["content"] for m in out] == [
        "Tool call refused: arguments were not valid JSON",
        "sent",
    ]
    assert not guard.default_session.tainted
    assert guard.default_session.total_calls == 1


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("raw", ["", [], [["a", 1]]])
@pytest.mark.parametrize("profile", ["balanced", "strict", None])
def test_convertible_input_is_refused_outside_monitor(profile, raw, is_async):
    sink, ran = MemorySink(), []
    policy = {"tools": {"send": {"allow_extra_args": True}}}
    if profile:
        policy["profile"] = profile
    guard = ToolGuard(Policy.from_dict(policy), audit=AuditLogger(sink))
    registry = {"send": lambda **kw: ran.append(kw)}
    (out,) = _anthropic(guard, Session(), [_tool_use("send", raw)], registry, is_async)
    assert ran == [] and out["is_error"]
    (record,) = sink.records
    assert (record["action"], record["reason_code"]) == ("block", "tool.malformed")


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(
    ("raw", "extra"),
    [
        ([["to", "a"], ["cc", "b"]], {}),  # unexpected argument
        ([], {}),  # missing argument
        ([["to", "a"]], {"max_total_calls": 0}),
    ],
)
def test_policy_learn_does_not_learn_from_converted_input(raw, extra, is_async):
    sink = MemorySink()
    tools = {"send": {"args": {"to": {"type": "string", "required": True}}}}
    guard = ToolGuard(
        Policy.from_dict({"profile": "monitor", "tools": tools, **extra}), audit=AuditLogger(sink)
    )
    _anthropic(guard, Session(), [_tool_use("send", raw)], {"send": lambda **kw: "ok"}, is_async)
    (record,) = [r for r in sink.records if r["event"] == "tool_decision"]
    assert (record["action"], record["reason_code"]) == ("log", "tool.malformed")
    assert learn(sink.records)["tools"] == {}


@pytest.mark.parametrize("is_async", [False, True])
def test_a_failing_audit_sink_keeps_the_results_of_the_batch(is_async):
    class Failing(MemorySink):
        def write(self, record):
            if record["data"].get("tool") == "send":
                raise OSError("disk full")
            super().write(record)

    ran: list[str] = []
    guard = ToolGuard(
        Policy.from_dict({"tools": {"fetch": {}, "send": {}}}), audit=AuditLogger(Failing())
    )
    registry = {"fetch": lambda: ran.append("fetch") or "page", "send": lambda: ran.append("send")}
    blocks = [_tool_use("fetch", {}), _tool_use("send", "text")]
    out = _anthropic(guard, Session(), blocks, registry, is_async)
    assert ran == ["fetch"]
    assert out[0]["content"] == "page"
    assert out[1]["is_error"]


def test_a_call_refused_inside_an_approver_has_its_own_call_id():
    sink, session = MemorySink(), Session()
    tools = {"look": {}, "send": {"require_approval": True}}

    async def approver(call, decision):
        inner = {"id": "i", "function": {"name": "look", "arguments": "[1]"}}
        await arun_openai_tool_calls(guard, session, [inner], {"look": lambda: "x"})
        return True

    guard = ToolGuard(
        Policy.from_dict({"tools": tools}), approver=approver, audit=AuditLogger(sink)
    )
    outer = {"id": "o", "function": {"name": "send", "arguments": "{}"}}
    asyncio.run(arun_openai_tool_calls(guard, session, [outer], {"send": lambda: "sent"}))
    ids = {
        name: {r["data"]["call_id"] for r in sink.records if r["data"].get("tool") == name}
        for name in tools
    }
    assert len(ids["look"]) == len(ids["send"]) == 1
    assert ids["look"] != ids["send"]


class _OldAuthorize(ToolGuard):
    def authorize(self, call, session=None):  # type: ignore[override]
        return super().authorize(ToolCall(call.name, call.arguments, call.id), session)


class _OldExecute(ToolGuard):
    def execute(self, call, fn, session=None):
        return super().execute(call, fn, session)

    async def aexecute(self, call, fn, session=None):  # type: ignore[override]
        return await super().aexecute(call, fn, session)


class _DropsId(ToolGuard):
    def authorize(self, call, session=None, refuse=None):
        return super().authorize(ToolCall(call.name, call.arguments), session, refuse)

    async def aauthorize(self, call, session=None, refuse=None):
        return await super().aauthorize(ToolCall(call.name, call.arguments), session, refuse)


class _OtherThread(ToolGuard):
    def execute(self, call, fn, session=None):
        with ThreadPoolExecutor(1) as pool:  # does not copy the context
            return pool.submit(super().execute, call, fn, session).result()

    async def aexecute(self, call, fn, session=None):  # type: ignore[override]
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, super().execute, call, fn, session)


class _CopiesArguments(ToolGuard):
    def authorize(self, call, session=None, refuse=None):
        return super().authorize(ToolCall(call.name, call.arguments.copy()), session, refuse)

    async def aauthorize(self, call, session=None, refuse=None):
        copied = ToolCall(call.name, call.arguments.copy())
        return await super().aauthorize(copied, session, refuse)


class _Raises:
    def __iter__(self):
        raise RuntimeError("boom")


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(
    ("name", "raw"),
    [
        ("undeclared", ""),  # registered, but not in the policy
        ("unregistered", ""),  # in the policy, but without a function
        ("send", [[1, 2]]),  # a key that is not a string
        ("send", _Raises()),
    ],
)
def test_monitor_refuses_input_it_cannot_run(name, raw, is_async):
    sink, ran = MemorySink(), []
    tools = {"send": {"allow_extra_args": True}, "unregistered": {}}
    guard = ToolGuard(
        Policy.from_dict({"profile": "monitor", "tools": tools}), audit=AuditLogger(sink)
    )
    registry = dict.fromkeys(["send", "undeclared"], lambda **kw: ran.append(kw))
    (out,) = _anthropic(guard, Session(), [_tool_use(name, raw)], registry, is_async)
    assert ran == [] and out["is_error"]
    (record,) = sink.records
    assert (record["action"], record["reason_code"]) == ("block", "tool.malformed")


def test_a_url_in_a_refused_call_is_not_logged():
    sink = MemorySink()
    tools = {"get": {"args": {"u": {"type": "url"}}}}
    guard = ToolGuard(Policy.from_dict({"tools": tools}), audit=AuditLogger(sink))
    url = "https://files.example/?session=abc123def"
    call = {"id": "1", "function": {"name": "get", "arguments": {"u": url}}}
    run_openai_tool_calls(guard, Session(), [call], {"get": lambda u: u})
    (record,) = sink.records
    assert record["data"]["arguments"] == {"u": "[url withheld]"}


@pytest.mark.parametrize("raw", ["", [], [["a", 1]]])
@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(
    "cls", [_OldAuthorize, _OldExecute, _DropsId, _CopiesArguments, _OtherThread]
)
def test_converted_input_through_a_subclass_runs_and_stays_malformed(cls, is_async, raw):
    sink, ran = MemorySink(), []
    policy = Policy.from_dict({"profile": "monitor", "tools": {"send": {"allow_extra_args": True}}})
    guard = cls(policy, audit=AuditLogger(sink))
    registry = {"send": lambda **kw: ran.append(kw)}
    _anthropic(guard, Session(), [_tool_use("send", raw)], registry, is_async)
    assert ran == [dict(raw)]
    (record,) = [r for r in sink.records if r["event"] == "tool_decision"]
    assert (record["action"], record["reason_code"]) == ("log", "tool.malformed")


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("raw", ["", [], [["a", 1]]])
def test_an_enforcing_guard_asked_about_converted_input_refuses_it(raw, is_async):
    sink, ran = MemorySink(), []
    tools = {"tools": {"send": {"allow_extra_args": True}}}
    second = ToolGuard(Policy.from_dict({"profile": "balanced", **tools}), audit=AuditLogger(sink))

    class Chained(ToolGuard):  # asks the second guard first and returns its refusal
        def authorize(self, call, session=None, refuse=None):
            first = second.authorize(call, Session())
            return super().authorize(call, session, refuse) if first.allowed else first

        async def aauthorize(self, call, session=None, refuse=None):
            first = await second.aauthorize(call, Session())
            return await super().aauthorize(call, session, refuse) if first.allowed else first

    guard = Chained(Policy.from_dict({"profile": "monitor", **tools}))
    registry = {"send": lambda **kw: ran.append(kw)}
    (out,) = _anthropic(guard, Session(), [_tool_use("send", raw)], registry, is_async)
    assert ran == [] and out["is_error"]
    record = sink.records[-1]
    assert (record["action"], record["reason_code"]) == ("block", "tool.malformed")
    assert learn(sink.records)["tools"] == {}


@pytest.mark.parametrize("is_async", [False, True])
def test_the_rest_of_a_batch_runs_after_a_malformed_call_in_monitor(is_async):
    ran: list[str] = []
    tools = {"send": {"side_effects": True}, "look": {}}
    guard = ToolGuard(Policy.from_dict({"profile": "monitor", "tools": tools}))
    registry = {name: lambda name=name: ran.append(name) for name in tools}
    calls = [
        {"id": "1", "function": {"name": "send", "arguments": "[1]"}},
        {"id": "2", "function": {"name": "look", "arguments": "{}"}},
    ]
    if is_async:
        out = asyncio.run(arun_openai_tool_calls(guard, Session(), calls, registry))
    else:
        out = run_openai_tool_calls(guard, Session(), calls, registry)
    assert ran == ["look"] and len(out) == 2


@pytest.mark.parametrize("is_async", [False, True])
def test_the_converted_mark_does_not_reach_a_call_the_tool_makes(is_async):
    sink, session = MemorySink(), Session()
    policy = Policy.from_dict({"profile": "monitor", "tools": {"send": {}}})
    guard = ToolGuard(policy, audit=AuditLogger(sink))
    inner = ToolCall("send", {}, "send")  # the same name and id as the outer call
    registry = {"send": lambda: guard.execute(inner, lambda: "inner", session)}
    (out,) = _anthropic(guard, session, [_tool_use("send", [])], registry, is_async)
    assert out["content"] == "inner"
    actions = [r["action"] for r in sink.records if r["event"] == "tool_decision"]
    assert actions == ["log", "allow"]
