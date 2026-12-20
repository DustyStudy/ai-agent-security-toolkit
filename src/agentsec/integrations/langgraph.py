"""Guard every tool a LangGraph ``ToolNode`` runs, with no change to the tools themselves.

:class:`GuardedToolCalls` supplies ``ToolNode``'s ``wrap_tool_call`` / ``awrap_tool_call``
hooks. Each call the model makes goes through the :class:`~agentsec.sandbox.ToolGuard` first;
a refused call becomes an error ``ToolMessage`` the model can read::

    from agentsec.integrations.langgraph import GuardedToolCalls

    hooks = GuardedToolCalls(guard, session)
    node = ToolNode(tools, wrap_tool_call=hooks.wrap, awrap_tool_call=hooks.awrap)

Unlike :func:`agentsec.integrations.langchain.guard_tools`, this also covers tools added later
and tools with injected arguments (``InjectedState``, ``InjectedToolCallId``): ``ToolNode``
injects those after the hook, so the guard sees only what the model sent.

A subgraph with its own ``ToolNode`` takes ``hooks.child()``: what its tools read taints this
conversation too (docs/MULTI_AGENT.md).

Requires ``langgraph`` (``ToolNode`` hooks need langgraph-prebuilt 1.0 or later).
"""

from __future__ import annotations

from typing import Any

from agentsec.integrations import refusal
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.types import ToolCall

__all__ = ["GuardedToolCalls"]


def _result(msg: Any) -> Any:
    # shortcut: a Command result is not recorded for the write-back check; record its
    # messages if a returns_sensitive tool ever answers with a Command.
    return getattr(msg, "content", None)


class GuardedToolCalls:
    """``wrap`` and ``awrap`` hooks for one conversation's ``ToolNode``."""

    def __init__(self, guard: ToolGuard, session: Session | None = None) -> None:
        _warn_if_shared(session)
        self.guard = guard
        self.session = session

    def child(self) -> GuardedToolCalls:
        """Hooks for a subgraph's ``ToolNode``: their own call counters, and taint and labels
        shared both ways with this conversation (:func:`agentsec.flow.handoff.child`)."""
        from agentsec.flow.handoff import child

        return GuardedToolCalls(self.guard, child(self.session or self.guard.default_session))

    @staticmethod
    def _call(request: Any) -> ToolCall:
        tc = request.tool_call
        args = tc.get("args") or {}
        return ToolCall(
            tc["name"], dict(args) if isinstance(args, dict) else {}, tc.get("id") or ""
        )

    @staticmethod
    def _refused(request: Any, exc: ToolDenied) -> Any:
        from langchain_core.messages import ToolMessage

        tc = request.tool_call
        return ToolMessage(
            content=refusal(exc), tool_call_id=tc.get("id") or "", name=tc["name"], status="error"
        )

    def wrap(self, request: Any, execute: Any) -> Any:
        out: list[Any] = []

        def run(**arguments: Any) -> Any:
            out.append(
                execute(request.override(tool_call={**request.tool_call, "args": arguments}))
            )
            return _result(out[0])

        try:
            self.guard.execute(self._call(request), run, self.session)
        except ToolDenied as exc:
            return self._refused(request, exc)
        return out[0]

    async def awrap(self, request: Any, execute: Any) -> Any:
        out: list[Any] = []

        async def run(**arguments: Any) -> Any:
            req = request.override(tool_call={**request.tool_call, "args": arguments})
            out.append(await execute(req))
            return _result(out[0])

        try:
            await self.guard.aexecute(self._call(request), run, self.session)
        except ToolDenied as exc:
            return self._refused(request, exc)
        return out[0]
