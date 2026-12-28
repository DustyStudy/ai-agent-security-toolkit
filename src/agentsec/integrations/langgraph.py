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

from functools import partial
from typing import Any

from agentsec.integrations import refusal
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.types import ToolCall

__all__ = ["GuardedToolCalls"]


def _unwrapped(value: Any) -> Any:
    """``value``, or what it holds if it is any form of LangGraph's Overwrite ("replace the
    history"): the object, ``{"__overwrite__": x}`` or ``{"type": "__overwrite__", "value": x}``."""
    if not isinstance(value, dict):
        return value.value if type(value).__name__ == "Overwrite" else value
    kind = value.get("type")
    if isinstance(kind, str) and kind == "__overwrite__":
        return value.get("value")
    return value.get("__overwrite__", value)


def _replies(item: Any, call_id: Any) -> list[Any]:
    """The content of ``item`` (a message), or of the messages in a Command that answer the call:
    in the state it updates, or in the input of a node it sends to."""
    if not hasattr(item, "_update_as_tuples"):  # what LangGraph itself reads a Command with
        return [getattr(item, "content", item)]
    goto = item.goto if isinstance(item.goto, list | tuple) else [item.goto]
    sent = [type(item)(update=send.arg) for send in goto if hasattr(send, "arg")]
    out = []
    for command in (item, *sent):
        for _key, held in command._update_as_tuples():
            value = _unwrapped(held)
            for msg in value if isinstance(value, list | tuple) else [value]:
                if isinstance(msg, dict) and "lc" in msg and isinstance(msg.get("kwargs"), dict):
                    msg = msg["kwargs"]  # a serialized message, which LangChain also reads
                read = msg.get if isinstance(msg, dict) else partial(getattr, msg)
                if str(read("tool_call_id", None)) == str(call_id):
                    out.append(read("content", None))
    return out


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

    def _result(self, request: Any, answer: Any) -> Any:
        """What to record of a tool's answer. A Command, or a list of them, whole if the policy
        flags what the tool returns; else only its reply to the call: a hand-off tool copies the
        conversation into its Command, and the user's own words are not a tool's result."""
        if hasattr(answer, "content"):
            return answer.content
        tc = request.tool_call
        rule = self.guard.policy.tools.get(tc["name"])
        if rule is None or rule.returns_sensitive or rule.returns_untrusted:
            return answer
        items = answer if isinstance(answer, list) else [answer]
        return [text for item in items for text in _replies(item, tc.get("id"))]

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
            return self._result(request, out[0])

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
            return self._result(request, out[0])

        try:
            await self.guard.aexecute(self._call(request), run, self.session)
        except ToolDenied as exc:
            return self._refused(request, exc)
        return out[0]
