"""Guard every CrewAI tool call with a :class:`~agentsec.sandbox.ToolGuard`, via CrewAI's
tool-call hooks.

The before-hook asks the guard (allowlist, argument checks, limits, approval, taint, audit) and
blocks a refused call; the after-hook records the result for the taint and write-back checks::

    from agentsec.integrations.crewai import CrewAIGuard

    CrewAIGuard(guard, session).install()
    crew.kickoff()

CrewAI's hooks are process-wide. Run each kickoff inside :meth:`CrewAIGuard.scope` to give that
crew its own session (a context variable, so concurrent crews in threads or asyncio tasks stay
apart; the manager and every coworker it delegates to share it)::

    with crew_guard.scope(Session()):
        crew.kickoff()

Until :meth:`~CrewAIGuard.scope` is first used, every crew in the process shares the guard's
one ``session``, and :meth:`~CrewAIGuard.install` warns about it. Once a scope has been used,
a call that arrives with no active scope (a thread CrewAI starts without copying the context,
``threading.Thread``) is blocked rather than run under another crew's or the shared session.
A guard error (a state store outage) blocks the call too. A blocked call reaches the model
as CrewAI's own "blocked by hook" message; the reason is in the audit log.

Limits (CrewAI runs the tool itself, so the guard only sees what its hooks pass): a tool that
raises is not recorded for the write-back check unless CrewAI calls the after-hook for it, and
pinned path arguments reach the tool only because CrewAI uses ``ctx.tool_input`` as given.
Where those matter, wrap the tools with :mod:`agentsec.integrations.langchain` or run them
through :meth:`ToolGuard.execute` in the tool's own ``_run``.

Requires ``crewai`` with ``crewai.hooks`` (``register_before_tool_call_hook``) for
:meth:`CrewAIGuard.install`; the hooks themselves import nothing.
"""

from __future__ import annotations

import contextlib
import contextvars
import logging
import warnings
from collections.abc import Iterator
from typing import Any

from agentsec.integrations import authorize_call, record_call_result
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.types import ToolCall

__all__ = ["CrewAIGuard"]

_log = logging.getLogger(__name__)


class _NoScope(Exception):
    """A call with no active scope after scopes were used: blocked."""


_SCOPE: contextvars.ContextVar[Session | None] = contextvars.ContextVar(
    "agentsec_crewai_session", default=None
)


class CrewAIGuard:
    def __init__(self, guard: ToolGuard, session: Session | None = None) -> None:
        _warn_if_shared(session)
        self.guard = guard
        self.session = session
        self._scoped = False  # set for good by the first scope()

    @contextlib.contextmanager
    def scope(self, session: Session | None = None) -> Iterator[Session]:
        """Run one crew's kickoff inside this block: its tool calls use ``session`` (a new one
        by default) instead of the process-wide one."""
        session = session or Session()
        self._scoped = True
        token = _SCOPE.set(session)
        try:
            yield session
        finally:
            _SCOPE.reset(token)

    def _session(self) -> Session | None:
        """The active scope's session; the shared one only while no scope was ever used."""
        scoped = _SCOPE.get()
        if scoped is None and self._scoped:
            raise _NoScope
        return scoped or self.session

    def before(self, ctx: Any) -> bool | None:
        """Before-tool hook: ``False`` blocks the call. Allowed arguments are written back into
        ``ctx.tool_input`` (paths pinned by the policy, nothing the guard did not see)."""
        tool_input = ctx.tool_input
        if not isinstance(tool_input, dict):
            return False  # nothing the guard can check
        try:
            call = authorize_call(
                self.guard, ToolCall(ctx.tool_name, dict(tool_input)), self._session()
            )
        except ToolDenied:
            return False
        except Exception as exc:  # noqa: BLE001 - fail closed: CrewAI would run the tool
            self._blocked(ctx.tool_name, exc)
            return False
        tool_input.clear()
        tool_input.update(call.arguments)
        return None

    def after(self, ctx: Any) -> None:
        """After-tool hook: record the result. Returns ``None`` so the result is unchanged."""
        try:
            session = self._session()
        except _NoScope:
            return None  # before() blocked it: no session to record into
        record_call_result(self.guard, ctx.tool_name, ctx.tool_result, session)
        return None

    def _blocked(self, name: Any, exc: Exception) -> None:
        why = (
            "no active CrewAIGuard.scope() for this call"
            if isinstance(exc, _NoScope)
            else f"agentsec error ({type(exc).__name__}); refused"
        )
        _log.warning("agentsec: CrewAI tool %r blocked: %s", name, why)
        with contextlib.suppress(Exception):  # the audit log may be what failed
            session = self.session or self.guard.default_session
            self.guard._audit(
                "tool_decision", session, tool=str(name), verdict="deny", reasons=[why]
            )

    def install(self) -> None:
        """Register both hooks with CrewAI (process-wide)."""
        warnings.warn(
            "CrewAI tool hooks are process-wide: every crew shares one agentsec session unless "
            "each kickoff runs inside CrewAIGuard.scope(...)",
            UserWarning,
            stacklevel=2,
        )
        from crewai.hooks import register_after_tool_call_hook, register_before_tool_call_hook

        register_before_tool_call_hook(self.before)
        register_after_tool_call_hook(self.after)
