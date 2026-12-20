"""Guard OpenAI Agents SDK function tools with a :class:`~agentsec.sandbox.ToolGuard`.

``guard_tool`` returns a copy of a ``FunctionTool`` whose ``on_invoke_tool`` runs every call
through the guard (allowlist, argument checks, limits, approval, taint, audit) before the
original tool. A refused call is returned to the model as a readable message, so the run goes
on::

    from agentsec.integrations.openai_agents import guard_tools

    agent = Agent(name="support", tools=guard_tools([lookup_order, send_email], guard, session))

Needs no import of the SDK (``pip install openai-agents``): the tool is copied with
``dataclasses.replace``. Hosted tools (web search, file search, computer use) and MCP servers
have no ``on_invoke_tool`` and are refused with ``TypeError``; guard MCP servers with
:mod:`agentsec.integrations.mcp` or the gateway.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from collections.abc import Iterable
from typing import Any

from agentsec.integrations import refusal
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.types import ToolCall

__all__ = ["guard_tool", "guard_tools"]


def guard_tool(
    tool: Any, guard: ToolGuard, session: Session | None = None, *, name: str | None = None
) -> Any:
    """Return ``tool`` (a ``FunctionTool``) guarded as policy tool ``name`` (default: its name).

    The guard sees the arguments the model sent, parsed from JSON; the original tool then gets
    them (with any paths the policy pins) as JSON again.
    """
    if not hasattr(tool, "__dataclass_fields__") or not callable(
        getattr(tool, "on_invoke_tool", None)
    ):
        raise TypeError(f"{type(tool).__name__} is not a FunctionTool; it cannot be guarded here")
    _warn_if_shared(session)
    policy_name = name or tool.name
    original = tool.on_invoke_tool

    async def on_invoke_tool(ctx: Any, input_json: str) -> Any:
        try:
            args = json.loads(input_json or "{}")
        except ValueError:
            return "Tool call refused: arguments are not valid JSON"
        if not isinstance(args, dict):
            return "Tool call refused: arguments must be a JSON object"

        async def call(**arguments: Any) -> Any:
            checked = json.dumps(arguments)
            run_ctx = ctx
            if hasattr(ctx, "tool_arguments"):  # ToolContext: the tool may read the raw JSON
                run_ctx = copy.copy(ctx)
                object.__setattr__(run_ctx, "tool_arguments", checked)
            return await original(run_ctx, checked)

        call_id = getattr(ctx, "tool_call_id", "") or ""
        try:
            return await guard.aexecute(ToolCall(policy_name, args, id=call_id), call, session)
        except ToolDenied as exc:
            return refusal(exc)

    return dataclasses.replace(tool, on_invoke_tool=on_invoke_tool)


def guard_tools(
    tools: Iterable[Any], guard: ToolGuard, session: Session | None = None
) -> list[Any]:
    """Guard every tool in ``tools``. See :func:`guard_tool`."""
    return [guard_tool(t, guard, session) for t in tools]
