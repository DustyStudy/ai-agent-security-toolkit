"""Adapters that put the toolkit's controls in front of agent frameworks and protocols."""

from __future__ import annotations

from typing import Any

from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.types import ToolCall


def authorize_call(guard: ToolGuard, call: ToolCall, session: Session | None = None) -> ToolCall:
    """What :meth:`ToolGuard.execute` does before it runs the tool, for frameworks whose hook
    only decides and then runs the tool itself (CrewAI's pre-tool hook).

    Returns the call to run, with any path arguments pinned as the policy requires; raises
    :class:`ToolDenied`. Pass the tool's result to :meth:`ToolGuard.record_result` afterwards.
    """
    session = session or guard.default_session
    call = guard._snapshot(call)
    decision = guard.authorize(call, session)
    if not decision.allowed:
        raise ToolDenied(decision)
    rule = guard._rule(call.name)  # None: an unlisted tool, let through by the monitor profile
    return call if rule is None else guard._pin_paths(call, rule, session)


def record_call_result(
    guard: ToolGuard, name: str, result: Any, session: Session | None = None
) -> None:
    """What :meth:`ToolGuard.execute` does after the tool ran: write-back record and audit."""
    session = session or guard.default_session
    guard.record_result(name, result, session)
    guard._audit("tool_result", session, tool=name, result=result)


def refusal(exc: ToolDenied) -> str:
    """The text a framework hands the model in place of a refused tool's output."""
    return f"Tool call refused by security policy: {exc.decision.message()}"
