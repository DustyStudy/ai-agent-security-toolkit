"""Guard every CrewAI tool call with a :class:`~agentsec.sandbox.ToolGuard`, via CrewAI's
tool-call hooks.

The before-hook asks the guard (allowlist, argument checks, limits, approval, taint, audit) and
blocks a refused call; the after-hook records the result for the taint and write-back checks::

    from agentsec.integrations.crewai import CrewAIGuard

    CrewAIGuard(guard, session).install()
    crew.kickoff()

CrewAI's hooks are process-wide: every crew in the process shares the one ``session``. Run one
conversation per process, or call the hooks from your own per-crew hook code. A blocked call
reaches the model as CrewAI's own "blocked by hook" message; the reason is in the audit log.

Limits (CrewAI runs the tool itself, so the guard only sees what its hooks pass): a tool that
raises is not recorded for the write-back check unless CrewAI calls the after-hook for it, and
pinned path arguments reach the tool only because CrewAI uses ``ctx.tool_input`` as given.
Where those matter, wrap the tools with :mod:`agentsec.integrations.langchain` or run them
through :meth:`ToolGuard.execute` in the tool's own ``_run``.

Requires ``crewai`` with ``crewai.hooks`` (``register_before_tool_call_hook``) for
:meth:`CrewAIGuard.install`; the hooks themselves import nothing.
"""

from __future__ import annotations

from typing import Any

from agentsec.integrations import authorize_call, record_call_result
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.types import ToolCall

__all__ = ["CrewAIGuard"]


class CrewAIGuard:
    def __init__(self, guard: ToolGuard, session: Session | None = None) -> None:
        _warn_if_shared(session)
        self.guard = guard
        self.session = session

    def before(self, ctx: Any) -> bool | None:
        """Before-tool hook: ``False`` blocks the call. Allowed arguments are written back into
        ``ctx.tool_input`` (paths pinned by the policy, nothing the guard did not see)."""
        tool_input = ctx.tool_input
        if not isinstance(tool_input, dict):
            return False  # nothing the guard can check
        try:
            call = authorize_call(
                self.guard, ToolCall(ctx.tool_name, dict(tool_input)), self.session
            )
        except ToolDenied:
            return False
        tool_input.clear()
        tool_input.update(call.arguments)
        return None

    def after(self, ctx: Any) -> None:
        """After-tool hook: record the result. Returns ``None`` so the result is unchanged."""
        record_call_result(self.guard, ctx.tool_name, ctx.tool_result, self.session)
        return None

    def install(self) -> None:
        """Register both hooks with CrewAI (process-wide)."""
        from crewai.hooks import register_after_tool_call_hook, register_before_tool_call_hook

        register_before_tool_call_hook(self.before)
        register_after_tool_call_hook(self.after)
