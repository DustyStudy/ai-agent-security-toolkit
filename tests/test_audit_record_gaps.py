"""Audit records of calls that never run, and logs whose arguments are not an object."""

import asyncio
import json

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.sandbox.adapters import (
    arun_anthropic_tool_uses,
    arun_openai_tool_calls,
    run_anthropic_tool_uses,
    run_openai_tool_calls,
)
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.policy import Policy
from agentsec.sandbox.replay import learn, replay
from agentsec.types import ToolCall

URL = "https://files.example/a?user=jane-doe"


def _guard(policy, **kwargs):
    sink = MemorySink()
    return ToolGuard(Policy.from_dict(policy), audit=AuditLogger(sink), **kwargs), sink


def _decision(sink):
    (record,) = [r for r in sink.records if r["event"] == "tool_decision"]
    return record


# ------------------------------------------------------------------ a tool without a function
def _adapter_call(guard, session, api, is_async, name):
    if api == "openai":
        entry = {"id": "c", "function": {"name": name, "arguments": "{}"}}
        run = arun_openai_tool_calls if is_async else run_openai_tool_calls
    else:
        entry = {"type": "tool_use", "id": "c", "name": name, "input": {}}
        run = arun_anthropic_tool_uses if is_async else run_anthropic_tool_uses
    out = run(guard, session, [entry], {})
    (message,) = asyncio.run(out) if is_async else out
    return message["content"]


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("api", ["openai", "anthropic"])
@pytest.mark.parametrize(
    ("profile", "name", "code", "text"),
    [
        ("monitor", "nope", "tool.undeclared", "no implementation registered"),
        ("monitor", "fetch", "tool.unregistered", "no implementation registered"),
        ("balanced", "fetch", "tool.unregistered", "no implementation registered"),
        ("balanced", "ask", "tool.unregistered", "no implementation registered"),
        ("balanced", "nope", "tool.undeclared", "tool not in policy (default deny)"),
    ],
)
def test_unregistered_tool_is_recorded_as_blocked(api, is_async, profile, name, code, text):
    tools = {"fetch": {"returns_untrusted": True}, "ask": {"require_approval": True}}
    guard, sink = _guard({"profile": profile, "tools": tools}, approver=lambda c, d: True)
    session = Session()
    assert _adapter_call(guard, session, api, is_async, name) == f"Tool call refused: {text}"
    record = _decision(sink)
    assert (record["action"], record["reason_code"]) == ("block", code)
    assert record["data"]["verdict"] == "deny" and "would_block" not in record
    if profile == "monitor" and name == "nope":
        assert "tool not in policy (default deny)" in record["data"]["reasons"]
    assert learn(sink.records)["tools"] == {}
    # Which later calls run must not change: it still counts and taints as before.
    let_through = text == "no implementation registered"
    assert session.total_calls == let_through
    assert session.tainted == (let_through and name != "ask")


def _openai(name, **arguments):
    return {"id": "c", "function": {"name": name, "arguments": json.dumps(arguments)}}


class _Override(ToolGuard):
    """A subclass from before: the signatures of 1.x, a copied call, another call asked first."""

    def authorize(self, call, session=None, refuse=None):
        super().authorize(ToolCall("seen", {}, id="other"), session)
        return super().authorize(ToolCall(call.name, call.arguments, call.id), session, refuse)

    async def aauthorize(self, call, session=None, refuse=None):
        await super().aauthorize(ToolCall("seen", {}, id="other"), session)
        return await super().aauthorize(
            ToolCall(call.name, call.arguments, call.id), session, refuse
        )


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("profile", ["monitor", "balanced"])
def test_a_subclass_that_overrides_authorize_still_works(profile, is_async):
    sink = MemorySink()
    policy = Policy.from_dict({"profile": profile, "tools": {"seen": {}, "fetch": {}}})
    guard = _Override(policy, audit=AuditLogger(sink))
    calls, registry = [_openai("fetch"), _openai("seen")], {"seen": lambda: "ran"}
    if is_async:
        out = asyncio.run(arun_openai_tool_calls(guard, Session(), calls, registry))
    else:
        out = run_openai_tool_calls(guard, Session(), calls, registry)
    refused = "Tool call refused: no implementation registered"
    assert [m["content"] for m in out] == [refused, "ran"]
    got = [(r["data"]["tool"], r["action"]) for r in sink.records if r["event"] == "tool_decision"]
    assert got == [("seen", "allow"), ("fetch", "block"), ("seen", "allow"), ("seen", "allow")]


@pytest.mark.parametrize("is_async", [False, True])
def test_a_call_the_approver_makes_is_not_marked_unregistered(is_async):
    ran = []

    def approver(call, decision):
        ran.append(guard.execute(ToolCall("ask", {}, id="c"), lambda: "ran", Session()))
        return True

    tools = {"ask": {"require_approval": True}}
    guard, sink = _guard({"tools": tools})
    inner_done = []
    guard.approver = lambda c, d: True if inner_done else (inner_done.append(1), approver(c, d))[1]
    if is_async:
        asyncio.run(arun_openai_tool_calls(guard, Session(), [_openai("ask")], {}))
    else:
        run_openai_tool_calls(guard, Session(), [_openai("ask")], {})
    assert ran == ["ran"]
    actions = [r["action"] for r in sink.records if r["event"] == "tool_decision"]
    assert actions == ["allow", "block"]


class _Nesting(ToolGuard):
    """Before its own answer, it runs the same tool (same name and id) through a guard, and asks
    about that tool under another id."""

    ran: list[str] = []

    def authorize(self, call, session=None, refuse=None):
        other = ToolGuard(self.policy)
        self.ran.append(other.execute(call, lambda: "sync", Session()))
        assert other.authorize(ToolCall(call.name, {}, id="other"), Session()).allowed
        return super().authorize(call, session, refuse)

    async def aauthorize(self, call, session=None, refuse=None):
        self.ran.append(await ToolGuard(self.policy).aexecute(call, lambda: "async", Session()))
        return await super().aauthorize(call, session, refuse)


def test_a_call_with_a_function_runs_inside_the_check_of_one_without():
    guard = _Nesting(Policy.from_dict({"tools": {"fetch": {}}}), audit=AuditLogger(MemorySink()))
    guard.ran = []
    run_openai_tool_calls(guard, Session(), [_openai("fetch")], {})
    asyncio.run(arun_openai_tool_calls(guard, Session(), [_openai("fetch")], {}))
    assert guard.ran == ["sync", "async"]


class _Layered(ToolGuard):
    """Asks a guard first (another one, or itself) and stops at a denial."""

    first: ToolGuard | None = None
    scratch = True

    def authorize(self, call, session=None, refuse=None):
        ask = self.first.authorize if self.first else super().authorize
        decision = ask(call, Session() if self.scratch else session)
        return super().authorize(call, session, refuse) if decision.allowed else decision

    async def aauthorize(self, call, session=None, refuse=None):
        ask = self.first.aauthorize if self.first else super().aauthorize
        decision = await ask(call, Session() if self.scratch else session)
        return await super().aauthorize(call, session, refuse) if decision.allowed else decision


@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize(("other_guard", "scratch"), [(True, True), (True, False), (False, True)])
@pytest.mark.parametrize("extra", [{}, {"max_total_calls": 1}])
def test_a_guard_asked_first_does_not_keep_the_session_clean(extra, other_guard, scratch, is_async):
    taints = {"returns_untrusted": not extra}
    tools = {"read": taints, "send": {"side_effects": True}}
    policy = Policy.from_dict({"tools": tools, **extra})
    sink, ran, session = MemorySink(), [], Session()
    guard = _Layered(policy, audit=AuditLogger(sink))
    other = ToolGuard(Policy.from_dict({"tools": {"read": {}, "send": {}}}))
    guard.first, guard.scratch = other if other_guard else None, scratch
    calls, registry = [_openai("read"), _openai("send")], {"send": lambda: ran.append(1)}
    if is_async:
        asyncio.run(arun_openai_tool_calls(guard, session, calls, registry))
    else:
        run_openai_tool_calls(guard, session, calls, registry)
    assert ran == [] and session.tainted == (not extra)
    actions = [r.get("action") for r in sink.records if r["data"].get("tool") == "read"]
    assert "block" in actions


@pytest.mark.parametrize("is_async", [False, True])
def test_an_approver_that_asks_the_same_guard_gets_the_policys_answer(is_async):
    answers = []

    def approver(call, decision):
        if answers:
            return True
        answers.append(None)
        answers[0] = guard.authorize(ToolCall("ask", {}, id="c"), session).allowed
        return True

    guard, _ = _guard({"tools": {"ask": {"require_approval": True}}}, approver=approver)
    session = Session()
    if is_async:
        asyncio.run(arun_openai_tool_calls(guard, session, [_openai("ask")], {}))
    else:
        run_openai_tool_calls(guard, session, [_openai("ask")], {})
    assert answers == [True]


def test_an_approver_that_raises_leaves_a_block_record_for_an_unregistered_tool():
    def approver(call, decision):
        raise RuntimeError

    guard, sink = _guard({"tools": {"ask": {"require_approval": True}}}, approver=approver)
    run_openai_tool_calls(guard, Session(), [_openai("ask")], {})
    assert (_decision(sink)["action"], _decision(sink)["reason_code"]) == (
        "block",
        "approval.failed",
    )


def test_unregistered_tool_keeps_the_policys_own_reason_code():
    tools = {"ask": {"require_approval": True, "allow_extra_args": True}}
    policy = {"profile": "monitor", "tools": tools}
    guard, sink = _guard(policy, policy_hook=lambda c, d: False)
    run_openai_tool_calls(guard, Session(), [_openai("ask")], {})
    assert _decision(sink)["reason_code"] == "policy.external_deny"
    guard, sink = _guard(policy)
    run_openai_tool_calls(guard, Session(), [_openai("ask", a="../../etc/passwd")], {})
    assert _decision(sink)["reason_code"] == "arg.traversal"


# ------------------------------------------------- non-object arguments under profile: monitor
@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("flow", [True, False])
@pytest.mark.parametrize("arguments", [[1], [], "", "text", None, [["to", "a"]]])
def test_monitor_refuses_arguments_the_flow_checks_cannot_read(arguments, flow, is_async):
    guard, sink = _guard(
        {
            "profile": "monitor",
            "flow": {"value_labels": flow},
            "tools": {"send": {"side_effects": True, "public_sink": True}},
        }
    )
    session = Session()
    if not flow:
        session.record_sensitive("crm", "account 4417-9921-0033 of jane.doe")
    call = ToolCall("send", arguments)  # type: ignore[arg-type]
    got = (
        asyncio.run(guard.aauthorize(call, session)) if is_async else guard.authorize(call, session)
    )
    assert not got.allowed
    record = _decision(sink)
    assert (record["action"], record["reason_code"]) == ("block", "tool.malformed")
    assert session.total_calls == 0
    with pytest.raises(ToolDenied):
        guard.execute(call, lambda **kw: pytest.fail("ran"), session)


def test_monitor_still_runs_empty_arguments_no_flow_check_reads():
    guard, sink = _guard({"profile": "monitor", "tools": {"read": {}}})
    assert guard.execute(ToolCall("read", []), lambda: "ok", Session()) == "ok"  # type: ignore[arg-type]
    assert _decision(sink)["action"] == "log"


# ------------------------------------------------------------------------ learn and replay
@pytest.mark.parametrize(
    "arguments",
    [
        [1],
        [],
        "text",
        "",
        None,
        5,
    ],
)
def test_logged_non_object_arguments_are_not_replayed_or_learned_as_empty(arguments):
    data = {"tool": "send", "tool_session": "s", "call_id": "1"}
    records = [
        {"event": "tool_request", "data": {**data, "arguments": arguments}},
        {"event": "tool_decision", "data": {**data, "verdict": "allow"}},
    ]
    policy = Policy.from_dict({"tools": {"send": {"allow_extra_args": True}}})
    report = replay(policy, records)
    assert report["actions"] == {"block": 1}
    assert report["reason_codes"] == {"tool.malformed": 1}
    assert learn(records)["tools"] == {}


def test_long_malformed_arguments_are_replayed_as_malformed():
    sink = MemorySink()
    policy = Policy.from_dict({"tools": {"send": {"allow_extra_args": True}}})
    for logger in (AuditLogger(sink), AuditLogger(sink, log_content=False)):
        guard = ToolGuard(policy, audit=logger)
        guard.authorize(ToolCall("send", "word " * 20_000), Session())  # type: ignore[arg-type]
    assert replay(policy, sink.records)["reason_codes"] == {"tool.malformed": 2}


def test_a_real_call_with_sha256_and_length_arguments_is_replayed_and_learned():
    guard, sink = _guard({"tools": {"check": {"allow_extra_args": True}}})
    guard.authorize(ToolCall("check", {"sha256": "ab" * 32, "length": 900}), Session())
    assert replay(guard.policy, sink.records)["actions"] == {"allow": 1}
    assert set(learn(sink.records)["tools"]["check"]["args"]) == {"sha256", "length"}


def test_monitor_does_not_learn_an_undeclared_tool_from_long_malformed_arguments():
    guard, sink = _guard({"profile": "monitor", "tools": {}})
    guard.authorize(ToolCall("send", "word " * 20_000), Session())  # type: ignore[arg-type]
    assert learn(sink.records)["tools"] == {}


# ---------------------------------------------------------------- URL arguments in the log
@pytest.mark.parametrize(
    "arguments",
    [
        URL,
        [URL],
        [["url", URL]],
        f'{{"url": "{URL}"',
        URL.replace("/", "\\/"),
        URL.encode(),
        {URL},
        {"url": [URL]},
        {"url": {"href": URL}},
        {"url": URL.encode()},
    ],
)
@pytest.mark.parametrize("profile", ["monitor", "balanced"])
def test_no_record_holds_the_url_of_malformed_arguments(arguments, profile):
    guard, sink = _guard(
        {"profile": profile, "tools": {"fetch": {"args": {"url": {"type": "url"}}}}}
    )
    guard.authorize(ToolCall("fetch", arguments), Session())  # type: ignore[arg-type]
    assert sink.records
    assert "jane-doe" not in str(sink.records)


def test_malformed_arguments_of_a_tool_without_url_arguments_stay_in_the_log():
    guard, sink = _guard({"tools": {"send": {}}})
    guard.authorize(ToolCall("send", "text"), Session())  # type: ignore[arg-type]
    assert sink.records[0]["data"]["arguments"] == ["text"]


# ------------------------------------------------ malformed calls of the helpers, both changes
@pytest.mark.parametrize("is_async", [False, True])
@pytest.mark.parametrize("registered", [True, False])
@pytest.mark.parametrize("profile", ["monitor", "balanced"])
def test_a_url_in_converted_or_refused_arguments_is_not_logged(profile, registered, is_async):
    tools = {"fetch": {"args": {"url": {"type": "url", "hosts": ["files.example"]}}}}
    guard, sink = _guard({"profile": profile, "tools": tools})
    ran = []
    registry = {"fetch": lambda url: ran.append(url)} if registered else {}
    block = {"type": "tool_use", "id": "c", "name": "fetch", "input": [["url", URL]]}
    out = (arun_anthropic_tool_uses if is_async else run_anthropic_tool_uses)(
        guard, Session(), [block], registry
    )
    if is_async:
        asyncio.run(out)
    runs = profile == "monitor" and registered
    assert ran == ([URL] if runs else [])
    record = _decision(sink)
    assert (record["action"], record["reason_code"]) == (
        "log" if runs else "block",
        "tool.malformed",
    )
    assert "jane-doe" not in json.dumps(sink.records)
    assert learn(sink.records)["tools"] == {}
