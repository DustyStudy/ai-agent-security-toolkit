"""Tool calls and tool definitions in plain data, and edits applied to live objects."""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import (
    Iterator,
    Mapping,
    Sequence,
)
from typing import Any, NamedTuple

from agentsec.integrations.litellm_policy.config import (
    REMOVE,
    Edit,
    WriteBackError,
    _live,
    _Mark,
    _text,
)
from agentsec.integrations.litellm_policy.constants import (
    _ARG_KEYS,
    _FOREIGN,
    ATTEMPT,
    RETRIEVED,
    TAINT_KEY,
    Path_,
)
from agentsec.integrations.litellm_policy.joins import _join_signals
from agentsec.integrations.litellm_policy.walk import _fmt
from agentsec.integrations.mcp import poison_signals as _poison_signals
from agentsec.integrations.mcp import strings as _mcp_strings
from agentsec.middleware.injection import InjectionScanner
from agentsec.middleware.validators import unique_keys as _unique_keys
from agentsec.sandbox.adapters import parse_openai_tool_call
from agentsec.sandbox.guard import ToolCall


class _Call(NamedTuple):
    path: Path_
    id: str | None
    name: str
    arguments: Any
    arg_path: Path_ | None
    custom: bool = False  # a freeform custom tool: its input is a plain string


def tool_calls(node: Any, path: Path_ = ()) -> list[_Call]:
    """Every tool-call-shaped object: chat ``tool_calls`` (function and custom) and
    ``function_call``, Anthropic ``*tool_use`` blocks, Responses ``*_call`` items and
    ``mcp_approval_request`` (a hosted MCP call that runs once the client approves it), and any
    other type ending in :data:`_CALL_TYPES` (named by its type; refused if it also has a name).
    A ``tool_calls`` entry of any other shape is a call named by its type, so default deny
    refuses it."""
    out: list[_Call] = []
    if isinstance(node, list):
        for i, v in enumerate(node):
            out += tool_calls(v, (*path, i))
    elif isinstance(node, dict):
        call = _call(node, path)
        own_args = None
        if call is not None:
            # A call-shaped object may still hold real calls (a wrapper the client also reads):
            # look inside everything but the call's own arguments, which are data.
            out.append(call)
            if call.arg_path is not None and call.arg_path[:-1] == path:
                own_args = call.arg_path[-1] if call.arg_path[-1] in _ARG_KEYS else None
        for k, v in node.items():
            p = (*path, k)
            if k == own_args:
                continue
            if k == "function_call" and isinstance(v, dict):
                out.append(
                    _Call(p, None, str(v.get("name")), v.get("arguments"), (*p, "arguments"))
                )
                out += tool_calls({k2: v2 for k2, v2 in v.items() if k2 != "arguments"}, p)
            elif k == "tool_calls" and isinstance(v, list):
                for i, t in enumerate(v):
                    kind = t.get("type") if isinstance(t, dict) else None
                    if isinstance(t, dict) and _call(t, (*p, i)) is not None:
                        out += tool_calls(t, (*p, i))
                    else:
                        out.append(_Call((*p, i), None, f"?{kind or ''}", None, None))
            else:
                out += tool_calls(v, p)
    return out


def _call(node: dict[str, Any], path: Path_) -> _Call | None:
    call = _call_shape(node, path)
    if call is not None and node.get("namespace") not in (None, ""):
        # A namespaced call (Responses `namespace`) runs as namespace + name: never authorized
        # by its bare name.
        return call._replace(name="?namespace")
    return call


def _call_shape(node: dict[str, Any], path: Path_) -> _Call | None:
    kind, ident = node.get("type"), _text(node.get("id"))
    custom, fn = node.get("custom"), node.get("function")
    if "custom" in node and "function" in node:  # clients disagree on which one runs
        return _Call(path, ident, "?custom+function", None, None)
    # Clients run different argument keys (Anthropic `input`, Responses `arguments`): a call
    # carrying two is refused, so the checked one is always the one that runs.
    holder = custom if kind == "custom" else fn
    for args_node in (node, holder if isinstance(holder, dict) else {}):
        if sum(k in args_node for k in _ARG_KEYS) > 1:
            return _Call(path, ident, "?arguments", None, None)
    if kind == "custom" and isinstance(custom, dict):
        # Only the argument value is skipped from the output check, never the rest of its holder.
        args_at = (*path, "custom", "input")
        return _Call(path, ident, str(custom.get("name")), custom.get("input"), args_at, True)
    if isinstance(fn, dict):
        # Under another type a client may run it as this function or as that type: refused.
        name = str(fn.get("name")) if kind in (None, "function") else f"?{kind}"
        return _Call(path, ident, name, fn.get("arguments"), (*path, "function", "arguments"))
    hosted = _web_call(node, path)
    if hosted is not None:
        # Its action is left in the output check (arg_path None): only the query or URL is
        # the call's arguments.
        return _Call(path, ident, hosted[0], hosted[1], None)
    if isinstance(kind, str) and (kind == "tool_use" or kind.endswith(_CALL_TYPES)):
        key = next((k for k in _ARG_KEYS if k in node), None)
        args = node[key] if key else {}
        given = _text(node.get("name"))
        if kind in _NAMED_CALLS:
            name = given or kind
        else:
            # Clients run other types (shell_call, computer_call, ...) by type: a name the
            # upstream adds could borrow an allowed tool's rule, so it is refused.
            name = f"?{kind}" if given else kind
        at = (*path, key) if key else None
        return _Call(path, ident, name, args, at, kind == "custom_tool_call")
    return None


def _web_call(node: dict[str, Any], path: Path_) -> tuple[str, dict[str, str]] | None:
    """LiteLLM's chat record of a Claude server-side search or fetch
    (``provider_specific_fields.web_search_calls``), named as the request names the tool
    (``web_search``, ``web_fetch``) with the input LiteLLM built it from; None otherwise."""
    if node.get("type") != "web_search_call" or "name" in node:
        return None
    if tuple(path[-3:-1]) != ("provider_specific_fields", "web_search_calls"):
        return None
    action = node.get("action")
    if not isinstance(action, dict):
        return None
    # LiteLLM writes a web_fetch as a web_search_call too: the action type tells them apart. A
    # stream's first snapshot has no URL yet.
    for kind, name, key in (("search", "web_search", "query"), ("open_page", "web_fetch", "url")):
        if action.get("type") == kind:
            value = action.get(key)
            return name, {key: value} if isinstance(value, str) else {}
    return None


def parse_call(call: _Call) -> tuple[str, ToolCall, str | None]:
    """The call's arguments as the client gets them, the call ToolGuard decides, and why it is
    malformed (None when it is not)."""
    raw = call.arguments
    if call.custom and isinstance(raw, str) and not (raw.lstrip()[:1] == "{" and _json_ok(raw)):
        # A freeform input (Codex's apply_patch), judged as LiteLLM's chat bridge sends it.
        raw = json.dumps({"input": raw})
    raw = raw if isinstance(raw, str) else "{}" if raw is None else json.dumps(raw)
    parsed, refusal = parse_openai_tool_call(
        {
            "id": call.id or "",
            "type": "function",
            "function": {"name": call.name, "arguments": raw},
        }
    )
    if refusal is None:
        try:
            # The client gets exactly this string: refuse what parsers read differently.
            json.loads(raw or "{}", object_pairs_hook=_unique_keys)
        except (ValueError, RecursionError):
            refusal = "Tool call refused: duplicate key in arguments"
    return raw, parsed, refusal


# Endings of the item types that are calls, or ask the client to approve one.
_CALL_TYPES = ("_call", "_tool_use", "_approval_request")
# Call types a client dispatches by their `name`; any other type is named by its type.
_NAMED_CALLS = frozenset(
    """
        function_call custom_tool_call tool_use server_tool_use mcp_tool_use mcp_call
        mcp_approval_request
    """.split()
)


_TOOL_ITEMS = frozenset({"additional_tools", "tool_search_output"})


def _carries_tools(node: Any) -> bool:
    """An input item, message or content block that loads tools: its type, or a ``tools`` key
    on the item or block itself. Never inside tool-call arguments or other nested values."""
    items = node if isinstance(node, list) else [node]
    for item in items:
        if not isinstance(item, dict):
            continue
        content = item.get("content")
        for part in [item, *(content if isinstance(content, list) else [content])]:
            if isinstance(part, dict) and ("tools" in part or part.get("type") in _TOOL_ITEMS):
                return True
    return _replays_unknown(node)


# provider_specific_fields keys LiteLLM 1.113 replays to a provider that never define tools
# (their strings are checked as content). Any other key, tool_search_items and Anthropic
# tool_results among them, may load tools: refused rather than enumerated.
_PSF_KEYS = frozenset(
    {"phase", "signature", "thought_signature", "citations", "web_search_results", "namespace"}
)


def _replays_unknown(node: Any) -> bool:
    """A ``provider_specific_fields`` anywhere in ``node`` with a key outside _PSF_KEYS."""
    if isinstance(node, list):
        return any(_replays_unknown(v) for v in node)
    if not isinstance(node, dict):
        return False
    psf = node.get("provider_specific_fields")
    if psf is not None and not (isinstance(psf, dict) and _PSF_KEYS.issuperset(psf)):
        return True
    return any(_replays_unknown(v) for v in node.values())


def _names_models(value: Any) -> bool:
    """A fallback list naming models only: strings, ``{"model": name}`` entries, or router-style
    ``{group: [name, ...]}`` entries, the last two never mixed (LiteLLM would then read a
    group entry as request params)."""
    if not isinstance(value, list):
        return False
    kinds = set()
    for entry in value:
        if isinstance(entry, str):
            continue
        if not isinstance(entry, dict) or len(entry) != 1:
            return False
        ((key, names),) = entry.items()
        if key == "model" and isinstance(names, str):
            kinds.add("model")
        elif isinstance(names, list) and all(isinstance(n, str) for n in names):
            kinds.add("group")
        else:
            return False
    return len(kinds) <= 1


def _token_ids(value: Any) -> bool:
    """A prompt or embedding input given as token IDs, which no scanner here can read."""
    return isinstance(value, list) and any(isinstance(v, int | list) for v in value)


def _json_ok(text: str) -> bool:
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


_DEF_KEYS = ("name", "description", "parameters", "input_schema", "format")
# input_examples is model-visible: screened with the other tool settings.
_FN_TOOL_KEYS = frozenset(
    {"type", "function", "custom", *_DEF_KEYS, "strict", "cache_control", "defer_loading"}
    | {"input_examples"}
)


_NATIVE_FORBIDDEN = frozenset({"function", "custom", "parameters", "input_schema"})


def _tool_names(tools: Any) -> set[str]:
    """The names a client's ``tools`` list declares (as a client-side parser knows them)."""
    named: set[str] = set()
    for t in tools if isinstance(tools, list) else ():
        named |= {_tool_def(t)[0], str(t.get("name"))} if isinstance(t, dict) else set()
    return named


def _tool_def(tool: Any) -> tuple[str, Mapping[str, Any] | None]:
    """``(name, definition)``; definition None for a provider-native tool, which is named by
    its ``type``: a client-chosen name could borrow an allowed function tool's name. A function
    or custom tool defined in more than one place (top level, ``function``, ``custom``) is
    ``"?"``, refused: LiteLLM's provider mappers do not all read the same place. So is a tool
    holding a provider tool block (:data:`_FOREIGN`), or a function or custom tool holding any
    key outside :data:`_FN_TOOL_KEYS`: a mapper may pass it through raw."""
    if not isinstance(tool, dict) or _FOREIGN & tool.keys():
        return "?", None
    kind = tool.get("type")
    if kind not in (None, "function", "custom"):
        # LiteLLM's Gemini, Bedrock and /v1/messages mappers read these whatever the type.
        return ("?" if _NATIVE_FORBIDDEN & tool.keys() else str(kind)), None
    if tool.keys() - _FN_TOOL_KEYS:
        return "?", None
    nested = [tool[k] for k in ("function", "custom") if k in tool]
    if len(nested) + any(k in tool for k in _DEF_KEYS) != 1 or not all(
        isinstance(d, dict) for d in nested
    ):
        return "?", None
    d = nested[0] if nested else tool
    return str(d.get("name")), d


_GATEWAY_MCP_PATH = re.compile(r"^https?://.+/mcp/[^/]+$")


def _names_mcp_gateway(tool: Any) -> bool:
    """An ``mcp`` tool LiteLLM routes to its own MCP gateway (as
    ``litellm.responses.mcp.tool_precheck.may_name_litellm_mcp_gateway``): LiteLLM then runs
    the model's calls to the proxy's MCP servers itself, where no guardrail authorizes them."""
    url = tool.get("server_url") if isinstance(tool, dict) and tool.get("type") == "mcp" else None
    return isinstance(url, str) and (
        url.startswith("litellm_proxy") or _GATEWAY_MCP_PATH.match(url) is not None
    )


def _scannable(tool: Any) -> dict[str, Any]:
    name, d = _tool_def(tool)
    d = d if d is not None else tool if isinstance(tool, dict) else {}
    schema = d.get("parameters") or d.get("input_schema") or d.get("format")
    return {"name": name, "description": d.get("description"), "input_schema": schema}


# Characters read on each side of the join between two tools: far more than the gaps the
# scanner reads an instruction through, and a fixed cost per join, whatever the tools hold.
SPLIT_TOOL_REACH = 512


def _values(value: Any) -> Iterator[str]:
    """The strings in a nested value, mapping keys left out."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict | list):
        for v in value.values() if isinstance(value, dict) else value:
            yield from _values(v)


def split_tools(scanner: InjectionScanner, tools: Sequence[Any]) -> tuple[set[str], list[str]]:
    """Names of the tools on each side of a join where an instruction split across two
    adjacent definitions flags, and the signals: the injection scanner's (:func:`_join_signals`)
    and the tool-poisoning rules'. A signal either side has alone does not count. Removing a
    pair makes its neighbours adjacent, so their join is read too, until no join flags.
    The gateway's ``_split_tools`` does the same for MCP listings.
    shortcut: pairs only; a split over three tools with a long middle one is not read."""
    views = [_scannable(t) for t in tools]
    # Each tool's strings in the order a template renders them, keys included; an absent field
    # adds no key, so it does not widen the gap between two tools.
    parts = [" ".join(_mcp_strings({k: v for k, v in s.items() if v is not None})) for s in views]
    keys = [str(s["name"]) for s in views]
    # The poisoning rules read no gap: their view is the values alone, the name left out too.
    prose = [" ".join(_values(dict(s, name=None))) for s in views]
    seen: dict[tuple[int, int], list[str]] = {}  # each join read once: O(tools) reads in all

    def join(i: int, j: int) -> list[str]:
        if (i, j) not in seen:
            a, b = parts[i][-SPLIT_TOOL_REACH:], parts[j][:SPLIT_TOOL_REACH]
            found = _join_signals(scanner, [a, b], _live, budget=False)
            a, b = prose[i][-SPLIT_TOOL_REACH:], prose[j][:SPLIT_TOOL_REACH]
            poison = set(_poison_signals(f"{a} {b}"))
            poison -= {*_poison_signals(a), *_poison_signals(b)}
            seen[i, j] = sorted({*(found.signals if found else ()), *poison})
        return seen[i, j]

    names: set[str] = set()
    signals: set[str] = set()
    while True:
        live = [i for i, k in enumerate(keys) if k not in names]
        hits = [(i, j) for i, j in itertools.pairwise(live) if join(i, j)]
        if not hits:
            return names, sorted(signals)
        for i, j in hits:
            names |= {keys[i], keys[j]}
            signals.update(seen[i, j])


# ---------------------------------------------------------------------------- live objects
def _child(obj: Any, key: str | int) -> Any:
    if isinstance(obj, dict | list):
        return obj[key]  # type: ignore[index]
    return getattr(obj, str(key))


def apply_edits(target: Any, edits: Sequence[Edit]) -> None:
    """Write checked values back at their paths on ``target`` (dicts, lists and attribute
    objects such as LiteLLM's pydantic responses). Any mismatch raises WriteBackError."""
    removed = sorted(
        (e.path for e in edits if e.new is REMOVE),
        key=lambda p: tuple((isinstance(x, str), x) for x in p),
        reverse=True,  # later list elements first, so earlier indexes stay valid
    )
    try:
        for e in edits:
            if e.new is REMOVE or any(e.path[: len(r)] == r for r in removed):
                continue
            parent = target
            for key in e.path[:-1]:
                parent = _child(parent, key)
            key = e.path[-1]
            if isinstance(e.old, str) and _child(parent, key) != e.old:
                raise WriteBackError(f"value at {_fmt(e.path)} changed")
            if isinstance(parent, dict | list):
                parent[key] = e.new  # type: ignore[index]
            else:
                setattr(parent, str(key), e.new)
            if _child(parent, key) != e.new:
                raise WriteBackError(f"value at {_fmt(e.path)} not written")
        for path in removed:
            parent = target
            for key in path[:-1]:
                parent = _child(parent, key)
            if isinstance(parent, list) and isinstance(path[-1], int):
                del parent[path[-1]]
            elif isinstance(parent, dict):
                parent.pop(path[-1], None)
            else:
                raise WriteBackError(f"cannot remove {_fmt(path)}")
    except WriteBackError:
        raise
    except Exception as exc:  # KeyError, IndexError, AttributeError, pydantic errors
        raise WriteBackError(f"cannot write back: {type(exc).__name__}") from exc


def _bucket(data: dict[str, Any]) -> dict[str, Any]:
    for key in ("litellm_metadata", "metadata"):
        if isinstance(data.get(key), dict):
            bucket: dict[str, Any] = data[key]
            return bucket
    bucket = data["metadata"] = {}
    return bucket


def remember(data: dict[str, Any], mark: _Mark) -> None:
    """Keep the request's call type and taint in its metadata for the answer check."""
    _bucket(data)[TAINT_KEY] = mark
    call = data.get("litellm_logging_obj")
    # LiteLLM runs a comma list of models in parallel and delivers every answer.
    if call is not None and "," not in str(data.get("model")):
        setattr(call, ATTEMPT, None)


def _mark(data: Mapping[str, Any]) -> _Mark | None:
    """The request's mark, with the taint of what a vector store retrieved for the answer."""
    for key in ("litellm_metadata", "metadata"):
        bucket = data.get(key)
        mark = bucket.get(TAINT_KEY) if isinstance(bucket, dict) else None
        if isinstance(mark, _Mark):
            retrieved = getattr(data.get("litellm_logging_obj"), RETRIEVED, ())
            return _Mark((*mark, *retrieved), mark.offered) if retrieved else mark
    return None


mark = _mark
