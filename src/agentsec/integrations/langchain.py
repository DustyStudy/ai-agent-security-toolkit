"""Guard LangChain and LangGraph tools with a :class:`~agentsec.sandbox.ToolGuard`.

``guard_tool`` returns a new tool with the same name, description and argument schema whose
every call goes through the guard (allowlist, argument checks, limits, approval, taint, audit)
before the original tool runs. Use it for both sync (``invoke``) and async (``ainvoke``)
code paths, and hand the result to any agent runtime, including LangGraph's ``ToolNode``
and ``create_react_agent``::

    guarded = guard_tools([search, send_email], guard, session)
    agent = create_react_agent(model, guarded)

A refused call is returned to the model as a readable message (a ``ToolException``, which the
returned tool reports as its output) instead of crashing the run.

Requires ``pip install "ai-agent-security-toolkit[langchain]"``. The caller's run configuration
(callbacks, tags, ``configurable``) reaches the original tool through LangChain's own context
propagation, so tracing and per-run settings keep working.

Not supported: tools with *injected* arguments (``InjectedState``, ``InjectedToolCallId``).
Those values would reach the guard as ordinary arguments, so wrap such tools by hand.
"""

import sys
from collections.abc import Iterable
from typing import Any

try:
    from langchain_core.tools import BaseTool, StructuredTool, Tool, ToolException
    from pydantic import BaseModel, ValidationError
    from pydantic_core import PydanticSerializationError, to_jsonable_python
except ImportError as exc:  # pragma: no cover - exercised only without the optional extra
    raise ImportError(
        'agentsec.integrations.langchain needs LangChain: pip install "ai-agent-security-toolkit[langchain]"'
    ) from exc

from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.types import ToolCall

__all__ = ["guard_tool", "guard_tools"]


_SINGLE_INPUT = "tool_input"


def _refusal(exc: ToolDenied) -> ToolException:
    return ToolException(f"Tool call refused by security policy: {exc.decision.message()}")


def _plain_input(value: Any) -> Any:
    """Refuse input that LangChain's ``invoke`` would unwrap as a ToolCall envelope.

    ``invoke`` runs a dict with ``type == "tool_call"`` on its nested ``args``, which the guard
    never checked (reachable with ``allow_extra_args`` and a schema that keeps unknown keys).
    """
    if isinstance(value, dict) and value.get("type") == "tool_call":
        raise ToolException("Tool call refused: arguments must not form a tool_call envelope")
    return value


def _v1_dict(value: Any) -> Any:
    """Serialize a pydantic.v1 model, which pydantic_core does not know, as its alias dict."""
    v1 = sys.modules.get("pydantic.v1")
    if v1 is not None and isinstance(value, v1.BaseModel):
        return value.dict(by_alias=True)  # v1 has one alias, for input and output alike
    raise PydanticSerializationError(f"Unable to serialize unknown type: {type(value).__name__}")


def _json_args(schema: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """LangChain's validated arguments as JSON-shaped data, the form the guard inspects.

    Validation turns a nested model, dataclass or set into an object the guard's argument
    checks and DLP walk past; the original tool validates the plain data again. A nested
    field with only a serialization alias validates under its field name, so when the alias
    form does not validate against a pydantic v2 schema the field-name form is used instead.
    """
    v2 = isinstance(schema, type) and issubclass(schema, BaseModel)
    try:
        for by_alias in (True, False):
            data = {
                k: to_jsonable_python(v, by_alias=by_alias, round_trip=True, fallback=_v1_dict)
                for k, v in arguments.items()
            }
            if not v2:
                return data
            try:
                schema.model_validate(_by_alias(schema, data))
                return data
            except ValidationError:
                continue
    except PydanticSerializationError as exc:  # an object it cannot check is refused
        raise ToolException(f"Tool call refused: arguments cannot be checked ({exc})") from None
    raise ToolException("Tool call refused: arguments do not validate once turned into JSON data")


def _by_alias(schema: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """Rename validated fields back to the names the tool's schema accepts as input.

    LangChain hands the guard (and so the tool) field names, but a field declared
    ``Field(alias="recipient")`` only validates under its alias: every call the guard allowed
    failed in the original tool with a ValidationError.
    """
    if not isinstance(schema, type):
        return arguments
    aliases: dict[str, str | None] = {}
    if issubclass(schema, BaseModel):
        config = schema.model_config
        if config.get("populate_by_name") or config.get("validate_by_name"):
            return arguments
        for key, info in schema.model_fields.items():
            va = info.validation_alias
            aliases[key] = va if isinstance(va, str) else info.alias
    elif (v1 := sys.modules.get("pydantic.v1")) is not None and issubclass(schema, v1.BaseModel):
        # pydantic.v1 models, which LangChain still accepts as args_schema. Looked up, not
        # imported: a v1 schema means it is loaded, and importing it warns on Python 3.14.
        v1_schema: Any = schema
        if getattr(v1_schema.__config__, "allow_population_by_field_name", False):
            return arguments
        aliases = {key: f.alias for key, f in v1_schema.__fields__.items()}
    else:
        return arguments
    return {aliases.get(key) or key: value for key, value in arguments.items()}


def guard_tool(
    tool: BaseTool,
    guard: ToolGuard,
    session: Session | None = None,
    *,
    name: str | None = None,
) -> BaseTool:
    """Return ``tool`` guarded as policy tool ``name`` (default: the tool's own name).

    The guard sees the arguments the model supplied after LangChain's own validation, including
    defaults LangChain fills in, so the policy must allow every argument in the tool's schema.
    They reach the guard as JSON-shaped data (a nested model becomes a dict, a set a list), so
    argument checks and DLP see every string; an argument that cannot be turned into it, or does
    not validate against the schema in that form, is refused.
    The original tool then validates them once more: a schema validator that changes its input
    (dollars to cents, say) must give the same result however often it runs.
    Tool artifacts (``response_format="content_and_artifact"``) are not passed through.
    The policy names arguments by field name, also for a field with an alias.

    A single-input ``Tool`` (no ``args_schema``) keeps its one-string schema; the policy
    names its argument ``tool_input``.
    """
    _warn_if_shared(session)
    policy_name = name or tool.name
    if tool.args_schema is None:
        return _guard_single_input(tool, guard, session, policy_name)
    schema = tool.args_schema

    def run(**kwargs: Any) -> Any:
        def call(**arguments: Any) -> Any:
            return tool.invoke(_plain_input(_by_alias(schema, arguments)))

        try:
            return guard.execute(ToolCall(policy_name, _json_args(schema, kwargs)), call, session)
        except ToolDenied as exc:
            raise _refusal(exc) from None

    async def arun(**kwargs: Any) -> Any:
        async def call(**arguments: Any) -> Any:
            return await tool.ainvoke(_plain_input(_by_alias(schema, arguments)))

        try:
            return await guard.aexecute(
                ToolCall(policy_name, _json_args(schema, kwargs)), call, session
            )
        except ToolDenied as exc:
            raise _refusal(exc) from None

    return StructuredTool.from_function(
        func=run,
        coroutine=arun,
        name=tool.name,
        description=tool.description,
        args_schema=tool.args_schema,
        infer_schema=False,
        return_direct=tool.return_direct,
        handle_tool_error=True,
        metadata=tool.metadata,
        tags=tool.tags,
    )


def _guard_single_input(
    tool: BaseTool, guard: ToolGuard, session: Session | None, policy_name: str
) -> Tool:
    """Guard a legacy single-input tool as a ``Tool`` with the same one-string schema.

    A ``StructuredTool`` built from it advertised a schema of ``args``/``config``/``kwargs``
    to the model and raised TypeError on the string input such tools take.
    """

    def run(tool_input: Any) -> Any:
        def call(**arguments: Any) -> Any:
            return tool.invoke(_plain_input(arguments[_SINGLE_INPUT]))

        try:
            return guard.execute(
                ToolCall(name=policy_name, arguments={_SINGLE_INPUT: tool_input}), call, session
            )
        except ToolDenied as exc:
            raise _refusal(exc) from None

    async def arun(tool_input: Any) -> Any:
        async def call(**arguments: Any) -> Any:
            return await tool.ainvoke(_plain_input(arguments[_SINGLE_INPUT]))

        try:
            return await guard.aexecute(
                ToolCall(name=policy_name, arguments={_SINGLE_INPUT: tool_input}), call, session
            )
        except ToolDenied as exc:
            raise _refusal(exc) from None

    return Tool(
        name=tool.name,
        func=run,
        coroutine=arun,
        description=tool.description,
        return_direct=tool.return_direct,
        handle_tool_error=True,
        metadata=tool.metadata,
        tags=tool.tags,
    )


def guard_tools(
    tools: Iterable[BaseTool], guard: ToolGuard, session: Session | None = None
) -> list[BaseTool]:
    """Guard every tool in ``tools``. See :func:`guard_tool`."""
    return [guard_tool(t, guard, session) for t in tools]
