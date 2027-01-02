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
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import MISSING, fields, is_dataclass
from typing import Any

try:
    from langchain_core.tools import BaseTool, StructuredTool, Tool, ToolException
    from pydantic import AliasChoices, BaseModel, TypeAdapter
    from pydantic_core import PydanticSerializationError, to_jsonable_python
except ImportError as exc:  # pragma: no cover - exercised only without the optional extra
    raise ImportError(
        'agentsec.integrations.langchain needs LangChain: pip install "ai-agent-security-toolkit[langchain]"'
    ) from exc

from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.sandbox.guard import warn_if_shared as _warn_if_shared
from agentsec.sandbox.validators import _same_value
from agentsec.types import ToolCall

__all__ = ["guard_tool", "guard_tools"]


_SINGLE_INPUT = "tool_input"
_SCALARS = (str, int, float, bool, type(None))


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


def _v1_model() -> Any:
    """The pydantic.v1 base class, which LangChain still accepts for an args_schema, or ``()``.

    Looked up, not imported: a v1 schema means it is loaded, and importing it warns on
    Python 3.14.
    """
    v1 = sys.modules.get("pydantic.v1")
    return v1.BaseModel if v1 is not None else ()


def _v1_dict(value: Any) -> Any:
    """Serialize a pydantic.v1 model, which pydantic_core does not know, as its alias dict.

    Not with ``.dict()``, which leaves out an ``exclude=True`` field.
    """
    if isinstance(value, _v1_model()):
        known = value.__fields__  # v1 has one alias, for input and output alike
        return {known[k].alias if k in known else k: v for k, v in value.__dict__.items()}
    raise PydanticSerializationError(f"Unable to serialize unknown type: {type(value).__name__}")


def _fields(value: Any) -> dict[str, Any] | None:
    """The fields of a model (``exclude=True`` ones too) or dataclass, else None."""
    if isinstance(value, BaseModel):
        return {k: getattr(value, k, None) for k in type(value).model_fields}
    if isinstance(value, _v1_model()):
        return dict(value.__dict__)
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: getattr(value, f.name, None) for f in fields(value)}
    return None


def _listed(value: Any) -> Any:
    """``value`` with every iterator (an ``Iterable`` field) as a list, so it can be read twice."""
    if type(value) in _SCALARS:
        return value
    if isinstance(value, Iterator):
        return [_listed(v) for v in value]
    if type(value) in (list, tuple):
        return type(value)(_listed(v) for v in value)
    if type(value) is deque:
        return deque((_listed(v) for v in value), value.maxlen)
    if type(value) is dict:
        return {k: _listed(v) for k, v in value.items()}
    for name, old in (_fields(value) or {}).items():
        new = _listed(old)
        if type(new) is not type(old):  # was an iterator
            object.__setattr__(value, name, new)  # frozen models too
    return value


def _validate(owner: Any, values: dict[str, Any]) -> Any:
    """An ``owner`` (model or dataclass) validated from ``values``, which have field names."""
    data = _by_alias(owner, values)
    if issubclass(owner, _v1_model()):
        return owner.parse_obj(data)
    if issubclass(owner, BaseModel):
        return owner.model_validate(data)
    return TypeAdapter(owner).validate_python(data)


def _is_default(owner: Any, name: str, value: Any) -> bool:
    """True if ``value`` is the default of ``owner``'s field ``name``."""
    try:
        if issubclass(owner, _v1_model()):
            default = owner.__fields__[name].get_default()
        elif issubclass(owner, BaseModel):
            default = owner.model_fields[name].get_default(call_default_factory=True)
        elif name in (known := getattr(owner, "__pydantic_fields__", {})):
            default = known[name].get_default(call_default_factory=True)
        else:
            field = owner.__dataclass_fields__[name]
            default = field.default if field.default is not MISSING else field.default_factory()
        return _same(value, default)
    except Exception:  # noqa: BLE001 - a default_factory is anyone's code; not known is no
        return False


def _same_fields(owner: Any, a: dict[str, Any], b: dict[str, Any], defaults: bool) -> bool:
    """:func:`_same` for the fields of a model or dataclass ``owner``.

    ``defaults``: a field may also hold its default, which pydantic did not validate
    ("https://a.example" for an ``HttpUrl``), and ``b`` that default validated.
    """
    if a.keys() != b.keys():
        return False
    differ = [k for k in a if not _same(a[k], b[k], defaults)]
    if not differ:
        return True
    if not defaults or not all(_is_default(owner, k, a[k]) for k in differ):
        return False
    # From the values themselves, not their JSON form, which a SecretStr does not survive.
    checked = _fields(_listed(_validate(owner, a))) or {}
    return all(k in checked and _same(checked[k], b[k]) for k in differ)


def _same(a: Any, b: Any, defaults: bool = False) -> bool:
    """True if ``b``, validated from the JSON form of ``a``, still holds the same values.

    Not ``a == b``, which also compares a model's private attributes (often random defaults).
    ``defaults``: see :func:`_same_fields`.
    """
    if type(a) is type(b) and type(a) in _SCALARS:
        return bool(a == b)
    mine, other = _fields(a), _fields(b)
    if mine is not None or other is not None:
        if mine is None or other is None or type(a) is not type(b):
            return False
        # Extras apart: one may have the name of the field whose value it should have been.
        if not _same(getattr(a, "model_extra", None), getattr(b, "model_extra", None)):
            return False
        return _same_fields(type(a), mine, other, defaults)
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k], defaults) for k in a)
    if isinstance(a, list | tuple | deque) and isinstance(b, list | tuple | deque):
        return len(a) == len(b) and all(_same(x, y, defaults) for x, y in zip(a, b, strict=True))
    if _same_value(a, b):
        return True
    if type(a) is type(b):
        # An object that cannot tell if it equals another: by its attributes, if it has any.
        plain = type(a).__eq__ is object.__eq__ and getattr(a, "__dict__", None)
        return bool(plain) and _same(vars(a), vars(b))
    # A default that pydantic did not validate: "." for a Path, 0 for a bool.
    try:
        return bool(to_jsonable_python(a) == to_jsonable_python(b))
    except PydanticSerializationError:
        return False


def _json_args(schema: Any, arguments: dict[str, Any]) -> dict[str, Any]:
    """LangChain's validated arguments as JSON-shaped data, the form the guard inspects.

    Validation turns a nested model, dataclass or set into an object the guard's argument
    checks and DLP walk past; the original tool validates the plain data again. A nested
    field with only a serialization alias validates under its field name, so when the alias
    form does not validate against the schema the field-name form is used instead.
    So it is when the form validates to other values than LangChain's: pydantic ignores a name
    it does not know, and the tool would run with the field's default.
    """
    try:
        arguments = _listed(arguments)
        # Once more when a default changed in validation, so the guard sees what the tool gets.
        # Each round shows the defaults one model deeper; what does not settle is refused.
        for _ in range(8):
            settled = None
            for by_alias in (True, False):
                data = {
                    k: to_jsonable_python(v, by_alias=by_alias, round_trip=True, fallback=_v1_dict)
                    for k, v in arguments.items()
                }
                if not isinstance(schema, type):  # a JSON schema: nothing validates
                    return data
                try:
                    model = _validate(schema, data)
                    values = {k: _listed(getattr(model, k, None)) for k in arguments}
                    if _same_fields(schema, arguments, values, False):
                        return data
                    if settled is None and _same_fields(schema, arguments, values, True):
                        settled = values
                except ValueError:  # the ValidationError of pydantic v2 and of v1
                    continue
            if settled is None:
                break
            arguments = settled
    except (ValueError, RecursionError) as exc:  # PydanticSerializationError is a ValueError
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
            if isinstance(va, AliasChoices):
                va = next((c for c in va.choices if isinstance(c, str)), None)
            aliases[key] = va if isinstance(va, str) else info.alias
    elif issubclass(schema, _v1_model()):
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
    not validate against the schema in that form to the same values, is refused. That refuses a
    nested field with a default and a ``validation_alias`` (add ``populate_by_name=True`` to its
    model), and a ``SecretStr``, whose JSON form is asterisks. A default the schema's own
    validation would change (``"https://a.example"`` for an ``HttpUrl``, ``{}`` for a model)
    reaches the guard and the tool as validation makes it.
    The original tool then validates them once more: a schema validator that changes its input
    (dollars to cents, say) must give the same result however often it runs, or is refused.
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
