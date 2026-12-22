"""Guard Semantic Kernel function calls the model asks for, with an auto function invocation
filter and a :class:`~agentsec.sandbox.ToolGuard`.

Every function the model calls through automatic function calling goes through the guard
(allowlist, argument checks, limits, approval, taint, audit) first. A refused call never runs;
the model gets the refusal as the function's result::

    from agentsec.integrations.semantic_kernel import SemanticKernelGuard

    SemanticKernelGuard(guard, session).install(kernel)

Policy tool names are SK's fully qualified names, ``<plugin>-<function>`` (``email-send``).
The guard sees every argument the model sent, so the policy must declare each parameter.

Calls your own code makes with ``kernel.invoke`` are not model-driven and are not filtered.
Requires ``semantic-kernel``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from agentsec.integrations import refusal
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.types import ToolCall

__all__ = ["SemanticKernelGuard"]


def _function_result(function: Any, value: str) -> Any:
    from semantic_kernel.functions import FunctionResult

    return FunctionResult(function=function.metadata, value=value)


class SemanticKernelGuard:
    def __init__(self, guard: ToolGuard, session: Session | None = None) -> None:
        _warn_if_shared(session)
        self.guard = guard
        self.session = session

    async def __call__(self, context: Any, next: Callable[[Any], Awaitable[None]]) -> None:
        fn = context.function
        name = f"{fn.plugin_name}-{fn.name}" if fn.plugin_name else fn.name
        args = dict(context.arguments)

        async def run(**arguments: Any) -> Any:
            for k, v in arguments.items():
                context.arguments[k] = v
            await next(context)
            result = context.function_result
            return getattr(result, "value", result)

        try:
            await self.guard.aexecute(ToolCall(name, args), run, self.session)
        except ToolDenied as exc:
            context.function_result = _function_result(fn, refusal(exc))

    def install(self, kernel: Any) -> None:
        """Add this guard to ``kernel`` as an auto function invocation filter."""
        kernel.add_filter("auto_function_invocation", self)
