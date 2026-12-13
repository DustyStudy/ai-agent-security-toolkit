"""Tool calls an open-weight model wrote as text instead of the structured ``tool_calls`` field.

A server whose tool parser is off, does not match the model, or failed on one call returns the
model's own markup in the answer text; a client that parses prompted tool calls runs it anyway.
:func:`text_calls` reads the families' formats (from their chat templates and vLLM's parsers) so
the plugin can put each call through ToolGuard. Only a call that parses counts: prose that names
a format (``<tool_call>`` in backticks, ``[TOOL_CALLS]NAME[ARGS]{json}``) is not a call. Nor is,
when the caller says which names count (``known``), a call in a fenced code block or a code
span of an answer with text outside its code that names no known tool: an example in a coding
answer.
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable, Iterable
from typing import Any

from agentsec.middleware.validators import _outside_fences, _unique_keys

_FW, _SP = "｜", "▁"  # DeepSeek's full-width bar and its space mark
_NAME = r"[\w.-]{1,128}"
_DS_SEP = f"<{_FW}tool{_SP}sep{_FW}>"
_OPENERS = re.compile(
    "|".join(
        re.escape(o)
        for o in (
            "<tool_call>",  # hermes JSON, GLM, and Qwen3-Coder's wrapper
            "<function=",  # Qwen3-Coder XML, Llama 3.1 custom tools
            "[TOOL_CALLS]",  # Mistral / Devstral
            "<|python_tag|>",  # Llama 3
            "to=functions.",  # gpt-oss harmony
            "<|tool_call_begin|>",  # Kimi K2
            "<|open|>call",  # Kimi K3
            f"<{_FW}tool{_SP}call{_SP}begin{_FW}>",  # DeepSeek R1 / V3.1
            f"<{_FW}DSML{_FW}invoke",  # DeepSeek V3.2
        )
    )
)
_GLM = re.compile(rf"\s*({_NAME})\s*(?=<arg_key>|</tool_call>)")
# Argument formats as (opener, closers...): each value runs to its closer (see _tagged).
_GLM_ARG = (re.compile("<arg_key>"), re.compile(r"</arg_key>\s*<arg_value>"), "</arg_value>")
_FUNCTION = re.compile(rf"({_NAME})>\s*")
# vLLM's qwen3 parser ends a value at its closer, the next parameter, the function end or EOF.
# Run by finditer, so no leading \s*: from every position of a whitespace run it would read the
# rest of the run again (quadratic in one C call). The patterns that open with \s* are .match only.
_PARAM = re.compile(
    r"<parameter=([^>\n]{1,128})>(.*?)(?:</parameter>|(?=<parameter=|</function>)|\Z)", re.S
)
_MISTRAL = re.compile(rf"({_NAME})(?:\[CALL_ID\][\w-]*)?\[ARGS\]")
_KIMI = re.compile(rf"\s*(?:functions\.)?({_NAME}?)(?::\d+)?\s*<\|tool_call_argument_begin\|>")
_KIMI3 = re.compile(rf'\s+tool="({_NAME})"[^<]*<\|sep\|>')
_KIMI3_JSON = re.compile(r'\s*<\|open\|>json type="object"<\|sep\|>')
_KIMI3_ARG = (
    re.compile(r'<\|open\|>argument key="([^"]*)" type="([^"]*)"<\|sep\|>'),
    "<|close|>argument",
)
_DEEPSEEK = re.compile(rf"\s*(?:function{_DS_SEP}({_NAME})\s*(?:```(?:json)?)?|({_NAME}){_DS_SEP})")
_DSML = re.compile(rf'\s+name="({_NAME})">')
_DSML_ARG = (
    re.compile(rf'<{_FW}DSML{_FW}parameter name="([^"]*)" string="(true|false)">'),
    f"</{_FW}DSML{_FW}parameter>",
)
_HARMONY_END = ("<|call|>", "<|end|>", "<|start|>", "<|return|>")
_SPACE = re.compile(r"\s*")
_LLAMA_END = re.compile(r"<\|eo[mt]_id\|>|\n")
_LLAMA4 = re.compile(r"<\|python_(?:start|end)\|>|<\|eot(?:_id)?\|>|<\|eom(?:_id)?\|>")
_DECODER = json.JSONDecoder(object_pairs_hook=_unique_keys)  # a repeated key raises
_LAST_WINS = json.JSONDecoder()
_FENCE_LINE = re.compile(r"^[ \t]*(?:`{3,}|~{3,}).*$", re.M)
# A code span on one line. Bounded, so an unclosed one reads no further than that.
_SPAN = re.compile(r"(?<!`)(`{1,2})(?!`)[^\n]{1,1024}?(?<!`)\1(?!`)")
MAX_OPENERS = 64  # format openers parsed per text; past it the answer is refused


def text_calls(
    texts: Iterable[str],
    tick: Callable[[], None] = lambda: None,
    known: Iterable[str] | None = None,
) -> list[tuple[str, Any]]:
    """Every tool call written in ``texts`` as ``(name, arguments)``. ``texts`` may be views of
    one answer (a part, the parts joined, a stream view): a call is returned as many times as the
    view holding it most often does, so one call seen in two views counts once and a call written
    twice counts twice. Arguments are a dict, or the JSON text a client would parse (a repeated
    key stays in it, at any depth, so the plugin's duplicate-key check still refuses it).
    ``tick`` runs before each opener is parsed (the plugin's check timeout stops the parse
    there). With ``known``, a call in a fenced code block or a code span of a text with more
    than code counts only if it names one of them."""
    names = None if known is None else frozenset(known)
    out: dict[tuple[str, str], list[tuple[str, Any]]] = {}
    for text in dict.fromkeys(texts):
        seen: dict[tuple[str, str], list[tuple[str, Any]]] = {}
        for name, args in _calls(text, tick, names):
            args = args.raw if isinstance(args, _Dup) else args
            key = (name, json.dumps(args, sort_keys=True, default=str))
            seen.setdefault(key, []).append((name, args))
        for key, calls in seen.items():
            if len(calls) > len(out.get(key, ())):
                out[key] = calls
    return [call for calls in out.values() for call in calls]


def _calls(
    text: str, tick: Callable[[], None], known: frozenset[str] | None = None
) -> list[tuple[str, Any]]:
    found: list[tuple[str, Any]] = []
    stripped = text.strip()
    if stripped.startswith("{"):  # Llama 3 JSON: the whole answer is the call
        found += _json_calls(text, text.index("{"), bare=True)
    pythonic = _LLAMA4.sub("", stripped).strip()
    if pythonic.startswith("[") and pythonic.endswith("]"):  # Llama 4: [fn(a=1), g(b="x")]
        found += _pythonic(pythonic) or []
    code = text
    if known is not None and _OPENERS.search(text):
        # A code span (inline, or in a table cell) is an example as a fenced block is.
        code = _SPAN.sub(lambda s: " " * len(s.group()), _outside_fences(text))
    # A client that pulls a call out of an answer that is only a code block still runs it.
    prose = _FENCE_LINE.sub("", code).strip()
    for n, m in enumerate(_OPENERS.finditer(text)):
        tick()
        if n == MAX_OPENERS:
            # Each opener may read to the end of the text: bounded, and refused past the bound.
            return [*found, ("?tool_markup", {})]
        calls = _at(text, m.group(), m.end())
        if known is not None and prose and code[m.start()] != text[m.start()]:
            # An example in a code block, unless it carries a repeated key (refused anywhere).
            calls = [c for c in calls if c[0] in known or isinstance(c[1], _Dup)]
        found += calls
    return found


def _at(text: str, opener: str, i: int) -> list[tuple[str, Any]]:
    if opener == "<tool_call>":
        if text.startswith("{", _ws(text, i)):
            return _json_calls(text, i)
        m = _GLM.match(text, i)
        if m is None:
            return []
        body = _until(text, m.end(), "</tool_call>")
        return [(m.group(1), _pairs(_tagged(body, *_GLM_ARG)))]
    if opener == "<function=":
        m = _FUNCTION.match(text, i)
        if m is None:
            return []
        if text.startswith("{", m.end()):  # Llama 3.1: <function=NAME>{json}</function>
            args = _json(text, m.end())[0]
            return [(m.group(1), args)] if isinstance(args, dict) else []
        body = _until(text, m.end(), "</function>")
        params = []
        for p in _PARAM.finditer(body):
            params.append((p.group(1), p.group(2).removeprefix("\n").removesuffix("\n")))
        if not params and body.strip():
            return []
        return [(m.group(1), _pairs(params))]
    if opener == "[TOOL_CALLS]":
        j = _ws(text, i)
        if text.startswith(("[", "{"), j):  # [TOOL_CALLS][{"name": .., "arguments": ..}]
            return _json_calls(text, j)
        m = _MISTRAL.match(text, j)
        args = _json(text, m.end())[0] if m else None
        return [(m.group(1), args)] if m and isinstance(args, dict) else []
    if opener == "<|python_tag|>":
        if text.startswith("{", _ws(text, i)):
            return _json_calls(text, i)
        # Built-in tools: <|python_tag|>brave_search.call(query="...")
        src = _LLAMA_END.split(text[i:], maxsplit=1)[0].strip()
        calls = _pythonic(src) or []
        return [(name.removesuffix(".call"), args) for name, args in calls]
    if opener == "to=functions.":
        m = re.compile(_NAME).match(text, i)
        k = text.find("<|message|>", i, i + 256) if m else -1
        if m is None or k < 0 or any(e in text[i:k] for e in _HARMONY_END):
            return []
        args = _json(text, k + len("<|message|>"))[0]
        return [(m.group(), args)] if isinstance(args, dict) else []
    if opener == "<|tool_call_begin|>":
        m = _KIMI.match(text, i)
        args = _json(text, m.end())[0] if m else None
        return [(m.group(1), args)] if m and isinstance(args, dict) else []
    if opener == "<|open|>call":
        m = _KIMI3.match(text, i)
        if m is None:
            return []
        if (js := _KIMI3_JSON.match(text, m.end())) is not None:
            args = _json(text, js.end())[0]
            return [(m.group(1), args)] if isinstance(args, dict) else []
        body = _until(text, m.end(), "<|close|>call")
        found = _tagged(body, *_KIMI3_ARG)
        return [(m.group(1), _pairs((k, v if t == "string" else _loose(v)) for k, t, v in found))]
    if opener.endswith("invoke"):  # DeepSeek V3.2 DSML
        m = _DSML.match(text, i)
        if m is None:
            return []
        body = _until(text, m.end(), f"</{_FW}DSML{_FW}invoke>")
        found = _tagged(body, *_DSML_ARG)
        return [(m.group(1), _pairs((k, v if s == "true" else _loose(v)) for k, s, v in found))]
    # DeepSeek R1 / V3.1
    m = _DEEPSEEK.match(text, i)
    args = _json(text, m.end())[0] if m else None
    return [(m.group(1) or m.group(2), args)] if m and isinstance(args, dict) else []


def _ws(text: str, i: int) -> int:
    return _SPACE.match(text, i).end()  # type: ignore[union-attr]


def _until(text: str, i: int, closer: str) -> str:
    k = text.find(closer, i)
    return text[i:] if k < 0 else text[i:k]


def _tagged(body: str, opener: re.Pattern[str], *closers: re.Pattern[str] | str) -> list[Any]:
    """What ``re.findall`` of ``opener(.*?)closer(.*?)...`` (DOTALL) finds, in linear time: the
    regex reads the rest of ``body`` again from every opener with no closer after it, quadratic
    (and holding the GIL) on an answer of many unclosed openers, such as a model looping."""
    out: list[Any] = []
    pos = 0
    while (m := opener.search(body, pos)) is not None:
        values, pos = [], m.end()
        for closer in closers:
            if isinstance(closer, str):
                k = body.find(closer, pos)
                end = k + len(closer)
            else:
                c = closer.search(body, pos)
                k, end = (c.start(), c.end()) if c else (-1, -1)
            if k < 0:  # no closer after this opener, so none after any later one either
                return out
            values.append(body[pos:k])
            pos = end
        out.append((*m.groups(), *values))
    return out


class _Dup(dict[str, Any]):
    """A JSON object with a repeated key somewhere in it, as the last value wins; ``raw`` is the
    text a client parses (one that keeps the first value acts on what the guard never saw)."""

    def __init__(self, value: dict[str, Any], raw: str) -> None:
        super().__init__(value)
        self.raw = raw


def _json(text: str, i: int) -> tuple[Any, int]:
    """The JSON value at ``i`` (after whitespace) and its end, or ``(None, i)``. A value with a
    repeated key comes back as :class:`_Dup` (each object of a list), which a call keeps."""
    j = _ws(text, i)
    try:
        return _DECODER.raw_decode(text, j)
    except json.JSONDecodeError:
        return None, i
    except ValueError:  # a repeated key (_unique_keys)
        pass
    except RecursionError:
        return None, i
    try:
        value, end = _LAST_WINS.raw_decode(text, j)
    except (ValueError, RecursionError):
        return None, i
    raw = text[j:end]  # one copy, shared by each object of a list
    items = value if isinstance(value, list) else [value]
    dups = [_Dup(v, raw) if isinstance(v, dict) else v for v in items]
    return (dups if isinstance(value, list) else dups[0]), end


def _loose(value: str) -> Any:
    try:
        return _DECODER.decode(value)
    except json.JSONDecodeError:
        return value
    except ValueError:  # a repeated key: kept as JSON text in the call (see _pairs)
        return _Dup({}, value)
    except RecursionError:
        return value


def _json_calls(text: str, i: int, bare: bool = False) -> list[tuple[str, Any]]:
    """Hermes / Mistral / Llama 3 JSON calls from ``i``: one object, a list, or (Llama 3)
    objects joined by ``;``."""
    out: list[tuple[str, Any]] = []
    while True:
        value, end = _json(text, i)
        raw_sent = False
        items = value if isinstance(value, list) else [value]
        for v in items:
            # A repeated key (even "name" itself) is refused whatever the last value is: a
            # client keeping the first value may read a call there.
            dup = isinstance(v, _Dup)
            if not isinstance(v, dict) or not (
                dup and "name" in v or isinstance(v.get("name"), str)
            ):
                return out
            args = v.get("arguments", v.get("parameters", {}))
            if bare and not (
                {"parameters", "arguments"} & v.keys()
                and v.keys() <= _BARE_KEYS
                # Llama 3's are an object: {"arguments": ["-x"]} is data
                and (dup or isinstance(args, dict))
            ):
                return out  # a JSON answer (or a tool definition), not a call
            name = v["name"] if isinstance(v["name"], str) else "?tool_markup"
            # One call carries the raw text of a list (refused for its repeated key): each
            # carrying it would cost the guard calls x list length.
            out.append((name, v if dup and not raw_sent else args))
            raw_sent = raw_sent or dup
        if not bare:
            return out
        i = _ws(text, end)
        if not text.startswith(";", i):
            return out
        i += 1


_BARE_KEYS = frozenset({"name", "parameters", "arguments", "type"})


def _pythonic(src: str) -> list[tuple[str, Any]] | None:
    try:
        node = ast.parse(src, mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    out = []
    for call in node.elts if isinstance(node, ast.List) else [node]:
        if (
            not isinstance(call, ast.Call)
            or not isinstance(call.func, ast.Name | ast.Attribute)
            or call.args
            or any(k.arg is None for k in call.keywords)
        ):
            return None
        try:
            args = {k.arg: _jsonable(ast.literal_eval(k.value)) for k in call.keywords}
        except (ValueError, TypeError, SyntaxError, RecursionError):
            return None
        out.append((ast.unparse(call.func), args))
    return out or None


def _jsonable(value: Any) -> Any:
    """A Python literal as JSON can hold it: a dict with a key that is not a string (1, (0, 0))
    becomes its repr, which the argument checks still read, and a tuple or set a list."""
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            return repr(value)
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_jsonable(v) for v in value]
    return value


def _pairs(pairs: Iterable[tuple[str, Any]]) -> str:
    # JSON text, not a dict: a repeated key stays visible to the duplicate-key refusal.
    items = [
        f"{json.dumps(k)}: {v.raw if isinstance(v, _Dup) else json.dumps(v, default=str)}"
        for k, v in pairs
    ]
    return "{" + ", ".join(items) + "}"
