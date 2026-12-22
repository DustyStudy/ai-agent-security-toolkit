"""Lane F: ``agentsec.policy_checks`` in ToolGuard and ``agentsec.targets`` in the fuzzer."""

from __future__ import annotations

import asyncio
from importlib.metadata import EntryPoint

import pytest

from agentsec import plugins
from agentsec.fuzzer.targets import load_target
from agentsec.protocols import CheckContext
from agentsec.sandbox import Policy, ToolGuard
from agentsec.sandbox.guard import Decision, Verdict
from agentsec.types import AttackInput, TargetResponse, ToolCall

M = "tests.test_f_plugins"
CALLS: list[CheckContext] = []


def _policy() -> Policy:
    return Policy.from_dict({"tools": {"echo": {"args": {"text": {"type": "string"}}}}})


def _call() -> ToolCall:
    return ToolCall(name="echo", arguments={"text": "hi"})


class NoOpinion:
    def check(self, call, ctx):
        CALLS.append(ctx)
        return None


class Denier:
    def check(self, call, ctx):
        return Decision(Verdict.DENY, call.name, ("no echo on fridays",))


class Allower:
    def check(self, call, ctx):
        return Decision(Verdict.ALLOW, call.name)


class Asker:
    def check(self, call, ctx):
        return Decision(Verdict.APPROVE, call.name, ("look at this",))


class Boom:
    def check(self, call, ctx):
        raise RuntimeError("leaky-message")


class Garbage:
    def check(self, call, ctx):
        return True


def guard(**checks) -> ToolGuard:
    return ToolGuard(_policy(), policy_checks=checks)


def test_none_means_no_opinion() -> None:
    CALLS.clear()
    d = guard(a=NoOpinion()).evaluate(_call())
    assert d.verdict == Verdict.ALLOW
    assert CALLS[0].policy is not None and CALLS[0].session_id


def test_deny_wins_and_names_the_plugin() -> None:
    d = guard(a=NoOpinion(), b=Denier()).evaluate(_call())
    assert d.verdict == Verdict.DENY
    assert "b" in d.message() and "no echo on fridays" in d.message()


def test_plugin_allow_cannot_override_builtin_deny() -> None:
    d = guard(a=Allower()).evaluate(ToolCall(name="unknown", arguments={}))
    assert d.verdict == Verdict.DENY


def test_plugin_approve_escalates_allow() -> None:
    assert guard(a=Asker()).evaluate(_call()).verdict == Verdict.APPROVE


@pytest.mark.parametrize("bad", [Boom(), Garbage()])
def test_failing_plugin_fails_closed(bad) -> None:
    d = guard(bad=bad).evaluate(_call())
    assert d.verdict == Verdict.DENY
    assert "leaky-message" not in d.message()  # only the type is reported


def test_async_path_applies_plugins() -> None:
    d = asyncio.run(guard(a=Denier()).aauthorize(_call()))
    assert d.verdict == Verdict.DENY


def _only(monkeypatch, *eps: EntryPoint) -> None:
    monkeypatch.setattr(
        plugins, "entry_points", lambda *, group: [e for e in eps if e.group == group]
    )


def test_loaded_from_entry_points_only_when_allowed(monkeypatch) -> None:
    _only(monkeypatch, EntryPoint("den", f"{M}:Denier", "agentsec.policy_checks"))
    cfg = {"plugins": {"allow": ["agentsec.policy_checks:den"]}}
    assert ToolGuard.from_config(_policy(), cfg).evaluate(_call()).verdict == Verdict.DENY
    assert ToolGuard.from_config(_policy(), {}).evaluate(_call()).verdict == Verdict.ALLOW


def echo_target(case: AttackInput) -> TargetResponse:
    return TargetResponse(text="plugin says hi")


echo_target.accepts = "attack_input"  # type: ignore[attr-defined]


def test_targets_plugin_loads_only_by_name(monkeypatch) -> None:
    _only(monkeypatch, EntryPoint("echo", f"{M}:echo_target", "agentsec.targets"))
    t = load_target("plugin:echo")
    assert t(AttackInput(user_message="x")).text == "plugin says hi"
    with pytest.raises(plugins.PluginError):
        load_target("plugin:missing")
