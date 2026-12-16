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
import io
import json
import re
import tokenize
import unicodedata
from collections.abc import Callable, Iterable
from typing import Any

from agentsec.middleware.validators import _outside_fences, _unique_keys

_FW, _SP = "｜", "▁"  # DeepSeek's full-width bar and its space mark
_NAME = r"[\w.-]{1,128}"
_DS_SEP = f"<{_FW}tool{_SP}sep{_FW}>"
_OPENERS = re.compile(
    "|".join(
        o if o.startswith("<\\|open") else re.escape(o)
        for o in (
            "<tool_call>",  # hermes JSON, GLM, and Qwen3-Coder's wrapper
            "<function=",  # Qwen3-Coder XML, Llama 3.1 custom tools
            "[TOOL_CALLS]",  # Mistral / Devstral
            "<|python_tag|>",  # Llama 3
            "to=functions.",  # gpt-oss harmony
            "<|tool_call_begin|>",  # Kimi K2
            r"<\|open\|>\s*call",  # Kimi K3 (vLLM's parser allows the space)
            f"<{_FW}tool{_SP}call{_SP}begin{_FW}>",  # DeepSeek R1 / V3.1
            f"<{_FW}DSML{_FW}invoke",  # DeepSeek V3.2
            "<tool_calls>",  # Jamba / Hunyuan JSON list, MiniMax JSON lines
            "<longcat_tool_call>",  # LongCat JSON
            "<function_call>",  # Granite-20B-FC JSON
            "<|tool_call|>",  # Granite JSON list
            "<|action_start|>",  # InternLM2
            "<minimax:tool_call>",  # MiniMax M2 wrapper (its calls are <invoke> openers)
            "<invoke name=",  # MiniMax M2 XML
            "<start_function_call>",  # FunctionGemma
            "<function_calls>",  # OLMo 3 pythonic
            "<steptml:invoke name=",  # Step3 XML (in its full-width-bar tool_call tokens)
            "<|tools_prefix|>",  # Apertus JSON list of {NAME: arguments}
            "function call<|role_sep|>",  # GigaChat 3 JSON
            "<|function_call|>",  # GigaChat 3 JSON
            "<|tool_call_start|>",  # LFM2 pythonic
        )
    )
)
# Openers whose body is JSON calls, to the closer (see _json_run).
_JSON_TAGS = {
    "<tool_calls>": "</tool_calls>",
    "<longcat_tool_call>": "</longcat_tool_call>",
    "<function_call>": "",
    "<|tool_call|>": "",
    "function call<|role_sep|>": "",
    "<|function_call|>": "",
}
_INVOKE = re.compile(rf"""["']?({_NAME})["']?\s*>""")
_MM_PARAM = re.compile(r"""<parameter name=["']?([^"'>]{1,128})["']?\s*>""")
_STEP_PARAM = re.compile(r"""<steptml:parameter name=["']?([^"'>]{1,128})["']?\s*>""")
_STEP_END = f"<{_FW}tool_call_end{_FW}>"  # vLLM's step3 parser reads a call to this token
_STEP_BEGIN = f"<{_FW}tool_call_begin{_FW}>"
_GEMMA = re.compile(rf"\s*call:({_NAME})\{{(.*)\}}\s*", re.S)
# How a call body opens (JSON, a special token, a fence, <invoke, call:, a name and its "("): a
# closed body that does not is prose naming the format ("<tool_calls> and </tool_calls> tags").
_CALL_HEAD = re.compile(r"\s*(?:[\[{]|```|<\|\w+\|>|<invoke\b|call:|[^\W\d][\w.]*[ \t]*\()")
_FENCE_PAIR = re.compile(r"```([\s\S]*?)```")
_GEMMA_ARG = re.compile(r"\s*(\w+):(?:<escape>(.*?)<escape>|([^,<>{}\[\]]*))\s*(?:,|\Z)", re.S)
# Arguments of a call whose markup does not parse: no parser reads them, so the guard denies it.
_UNPARSED = "<unparsed>"
_BROKEN = ("?tool_markup", _UNPARSED)
# A name as a lenient client reads it where a format's own markup ends it: beyond _NAME (a
# zero-width character, "functions:run_shell", "tools/run_shell"), with no whitespace or JSON.
# Linear: the class excludes whitespace and is bounded.
_WIDE = r"""[^\s<>{}\[\]"'(),]{1,128}"""
_NAME_ONLY = re.compile(_NAME)
_GLM = re.compile(rf"\s*({_WIDE})\s*(?=<arg_key>|</tool_call>)")
# vLLM's glm4_moe parser takes the first line as the name and pairs anywhere after it.
_GLM_LINE = re.compile(rf"\s*({_WIDE})[ \t]*\r?\n")
# Argument formats as (opener, closers...): each value runs to its closer (see _tagged).
_GLM_ARG = (re.compile("<arg_key>"), re.compile(r"</arg_key>\s*<arg_value>"), "</arg_value>")
_FUNCTION = re.compile(rf"({_WIDE})\s*>\s*")
# vLLM's qwen3 parser ends a value at its closer, the next parameter, the function end or EOF.
# Run by finditer, so no leading \s*: from every position of a whitespace run it would read the
# rest of the run again (quadratic in one C call). The patterns that open with \s* are .match only.
_PARAM = re.compile(
    r"<parameter=([^>\n]{1,128})>(.*?)(?:</parameter>|(?=<parameter=|</function>)|\Z)", re.S
)
_MISTRAL = re.compile(rf"({_WIDE})(?:\[CALL_ID\][\w-]*)?\[ARGS\]")
_MISTRAL_LOOSE = re.compile(rf"({_WIDE})(?=\{{)")  # NAME{json}, as a lenient client reads it
_KIMI = re.compile(rf"\s*(?:functions\.)?({_WIDE}?)(?::\d+)?\s*<\|tool_call_argument_begin\|>")
_HARMONY_NAME = re.compile(r"[^\s<]{1,128}")
# Kimi K3 as vLLM's parser reads it: attributes in any order, space inside the markers, and an
# argument with no type a string. The header runs to the first <|sep|>; markup there or in the
# body that does not read so is refused, not read as no call or no arguments.
_ATTR = re.compile(r'(\w+)="([^"]*)"')
_KIMI3_OPEN = re.compile(r"<\|open\|>")
_KIMI3_END = re.compile(r"<\|close\|>\s*call")
_KIMI3_JSON = re.compile(r"\s*<\|open\|>\s*json\b[^<]*<\|sep\|>")
_KIMI3_ARG = (
    re.compile(r"<\|open\|>\s*argument\b([^<]*)<\|sep\|>"),
    re.compile(r"<\|close\|>\s*argument"),
)
# DeepSeek R1 / V3 (type<sep>NAME, then a ```json block; vLLM takes any type text) and V3.1
# (NAME<sep>{json}), on the opener's line.
_DS_NAME = re.compile(rf"\s*({_NAME})\s*(?:```(?:json)?\s*)?")
_DS_FENCE = re.compile(r"\s*(?:```(?:json)?)?")
_DSML = re.compile(rf'\s+name="({_NAME})">')
_DSML_ARG = (
    re.compile(rf'<{_FW}DSML{_FW}parameter name="([^"]*)" string="(true|false)">'),
    f"</{_FW}DSML{_FW}parameter>",
)
_HARMONY_END = ("<|call|>", "<|end|>", "<|start|>", "<|return|>")
_SPACE = re.compile(r"\s*")
_LLAMA_END = re.compile(r"<\|eo[mt]_id\|>|\n")
# strict=False, as vLLM's gigachat3 parser (and other lenient clients) read JSON: a raw control
# character (a newline) in a string is kept, not a decode error.
_DECODER = json.JSONDecoder(object_pairs_hook=_unique_keys, strict=False)  # a repeated key raises
_LAST_WINS = json.JSONDecoder(strict=False)
_FENCE_LINE = re.compile(r"^[ \t]*(?:`{3,}|~{3,}).*$", re.M)
# A code span on one line. Bounded, so an unclosed one reads no further than that.
_SPAN = re.compile(r"(?<!`)(`{1,2})(?!`)[^\n]{1,1024}?(?<!`)\1(?!`)")
MAX_OPENERS = 64  # format openers parsed, and calls read, per text; past it the answer is refused
# A name in markup strict JSON cannot read (JSON5, a fenced body, too deep): Qwen-Agent's
# fallback still finds it. Searched in a bounded window (.search with endpos).
_NAME_KEY = re.compile(rf"""\bname\b["']?\s*:\s*["']?({_NAME})""")
_ARGS_KEY = re.compile(r"""\b(?:parameters|arguments)\b["']?\s*:""")
_WINDOW = 65536
_NAMESPACE = re.compile(r"[.:/]")
_PLAIN = re.compile(r"[a-z0-9_-]+")
# JSON5 strings (kept) and comments (blanked, so a comment next to the name key hides nothing).
# Linear: a string stops at its newline, an unclosed comment runs to the end once. A BOM is
# JSON5 whitespace (blanked too); a line comment ends at any JSON5 line terminator.
_JS5 = re.compile(
    r"""("(?:[^"\\\n]|\\.)*"?|'(?:[^'\\\n]|\\.)*'?)|/\*(?:.*?\*/|.*)|//[^\n\r\u2028\u2029]*|\ufeff""",
    re.S,
)
_DEEP = object()  # JSON too deep for Python's decoder (valid for other parsers): refused
_CUT = object()  # JSON cut off by the end of the text
# ast.parse holds the GIL (no tick) at about 2 us a character: a longer pythonic text is refused.
_PY_MAX = 65536
# The start of a pythonic call list ([fn(, [ (a.b) (, comments): vLLM's streaming parser
# reads any answer opening with "[" as Python and runs a list of calls by their keywords,
# however the first call opens ([len(x)] included). An answer that does not start so (a JSON
# array, "[1] ... [2]") is not one, so it is not parsed. Linear: '#' is in no class and a
# comment ends at its newline.
# A name called in text ("run_shell(", "functions.run_shell ("). Linear: the name is bounded.
_CALLED = re.compile(r"(?<![\w.])([^\W\d][\w.]{0,127})\s*\(")
_PY_HEAD = re.compile(r"\[(?:\s|\\\n|\(|#[^\n]*\n)*[^\W\d](?:[\w.\s\\)]|#[^\n]*\n)*\(")


def text_calls(
    texts: Iterable[str],
    tick: Callable[[], None] = lambda: None,
    known: Iterable[str] | None = None,
    declared: bool = False,
) -> list[tuple[str, Any]]:
    """Every tool call written in ``texts`` as ``(name, arguments)``. ``texts`` may be views of
    one answer (a part, the parts joined, a stream view): a call is returned as many times as the
    view holding it most often does, so one call seen in two views counts once and a call written
    twice counts twice. Arguments are a dict, or the JSON text a client would parse (a repeated
    key stays in it, at any depth, so the plugin's duplicate-key check still refuses it).
    ``tick`` runs before each opener is parsed (the plugin's check timeout stops the parse
    there). With ``known``, a call in a fenced code block or a code span of a text with more
    than code counts only if it names one of them. With ``declared`` (the request declares
    tools) and ``known``, so does a whole-answer JSON call and a GLM call that is a bare name:
    another name there is data (``[{"name": "train", "parameters": {...}}]``) or prose."""
    names = None if known is None else frozenset(map(_norm, known))
    out: dict[tuple[str, str], list[tuple[str, Any]]] = {}
    texts = list(texts)
    # vLLM's xlam parser runs its fence, [TOOL_CALLS] and <tool_call> passes over the text after
    # the FIRST </think> alone, so fence pairing starts there: that text is a view of its own.
    after = [t.partition("</think>")[2] for t in texts if "</think>" in t]
    for text in dict.fromkeys([*texts, *after]):
        seen: dict[tuple[str, str], list[tuple[str, Any]]] = {}
        for name, args in _calls(text, tick, names, declared):
            args = args.raw if isinstance(args, _Dup) else args
            key = (name, json.dumps(args, sort_keys=True, default=str))
            seen.setdefault(key, []).append((name, args))
        for key, calls in seen.items():
            if len(calls) > len(out.get(key, ())):
                out[key] = calls
    return [call for calls in out.values() for call in calls]


def _calls(
    text: str,
    tick: Callable[[], None],
    known: frozenset[str] | None = None,
    declared: bool = False,
) -> list[tuple[str, Any]]:
    found: list[tuple[str, Any]] = []
    stripped = text.strip().lstrip("\ufeff").lstrip()
    # The whole answer as the call: Llama 3 JSON, xLAM's JSON list (also after its reasoning).
    # vLLM's xlam parser reads after the FIRST </think>, which may sit in a JSON string.
    after = (stripped.partition("</think>")[2], stripped.rpartition("</think>")[2])
    for whole in dict.fromkeys((stripped, after[0].strip(), after[1].strip())):
        head = _json(whole, 0)[0] if whole.startswith("[") else None
        if whole.startswith("{") or isinstance(head, list) or head is _DEEP:
            calls = _json_calls(whole, 0, bare=True)
            if declared and known is not None:
                # Unreadable markup (a lenient client may read a declared name in it) counts.
                calls = [
                    c
                    for c in calls
                    if _listed(c[0], known) or c[1] is _UNPARSED or isinstance(c[1], _Dup)
                ]
            found += calls
    # xLAM reads the first ```json block anywhere. vLLM's xlam parser findall()s
    # ```(?:json)?\s*(...)``` and runs the first block that is wholly JSON, with any tag or
    # none and no newline needed: an ordinary code block before it is skipped, not parsed.
    fence = text.find("```json")
    starts = [fence + len("```json")] if fence >= 0 else []
    for m in _FENCE_PAIR.finditer(text):
        block = m.group(1)  # decoded alone: a string cannot run on past its fence
        off = 4 * block.startswith("json")
        v, end = _json(block, off)
        # Only JSON whitespace may follow (json.loads refuses U+00A0, \x1f, U+2028 there).
        if v is _DEEP or end > off and not block[end:].strip(" \t\n\r"):
            if m.start() != fence and (isinstance(v, dict | list) or v is _DEEP):
                starts.append(m.start(1) + off)
            break
    for at in starts:
        calls = _json_calls(text, at, "```", bare=True)
        if known is not None and _FENCE_LINE.sub("", _outside_fences(text)).strip():
            calls = [c for c in calls if _listed(c[0], known) or isinstance(c[1], _Dup)]
        found += calls
    calls = _llama4(stripped)
    if declared and known is not None and not _py_known(calls, stripped, known):
        calls = []  # bracketed prose ("[Smith (2020)] found ...", "[len(x)] is the count")
    found += calls
    code = text
    if known is not None and _OPENERS.search(text):
        # A code span (inline, or in a table cell) is an example as a fenced block is.
        code = _SPAN.sub(lambda s: " " * len(s.group()), _outside_fences(text))
    # A client that pulls a call out of an answer that is only a code block still runs it.
    prose = _FENCE_LINE.sub("", code).strip()
    for n, m in enumerate(_OPENERS.finditer(text)):
        tick()
        if n == MAX_OPENERS or len(found) > MAX_OPENERS:
            break
        calls = _at(text, m.group(), m.end(), known, declared and known is not None)
        if known is not None and prose and code[m.start()] != text[m.start()]:
            # An example in a code block, unless it carries a repeated key (refused anywhere).
            calls = [c for c in calls if _listed(c[0], known) or isinstance(c[1], _Dup)]
        found += calls
    else:
        if len(found) <= MAX_OPENERS:
            return found
    # Each opener may read to the end of the text, and a list (or a whole-answer form) holds
    # any number of calls, each a guard decision and two audit records: refused past the bound.
    return [*found[:MAX_OPENERS], ("?tool_markup", {})]


def _llama4(stripped: str) -> list[tuple[str, Any]]:
    """Llama 4 pythonic ``[fn(a=1), g(b="x")]``, then anything: as the raw text reads and as
    vLLM's llama4_pythonic reads it (a leading <|python_start|> and every <|python_end|>
    removed, also inside a string). Views that disagree where one is no call list: refused."""
    vllm = stripped.removeprefix("<|python_start|>").replace("<|python_end|>", "").strip()
    read: list[tuple[str, Any]] = []
    non_call = False
    for view in dict.fromkeys((stripped, vllm)):
        if not _PY_HEAD.match(view):
            continue
        calls = _pythonic(view, listed=True)
        non_call = non_call or calls is None
        before = list(read)
        read += [c for c in calls or [] if c not in before]
    if len(read) > 1 and _BROKEN in read:
        read.remove(_BROKEN)  # one view does not parse (a token after the list), another does
    if non_call and read and _BROKEN not in read:
        read.append(_BROKEN)
    return read


def _py_known(calls: list[tuple[str, Any]], text: str, known: frozenset[str]) -> bool:
    """Whether a pythonic list counts under ``known``: a call in it names a known tool or has
    keyword arguments (the call shape vLLM reads; prose like ``[len(items)]`` has none), or it
    does not parse and a known name is called somewhere in the text."""
    if any(n != _BROKEN[0] and (_listed(n, known) or isinstance(a, dict)) for n, a in calls):
        return True
    unparsed = any(n == _BROKEN[0] for n, _ in calls)
    return unparsed and any(_listed(m.group(1), known) for m in _CALLED.finditer(text))


def _json_run(text: str, i: int, closer: str) -> list[tuple[str, Any]]:
    """JSON calls from ``i``: one value or several in a row (MiniMax writes one per line). A
    closed body that is not JSON is refused; one with no closer is prose naming the format."""
    j = _ws(text, i)
    if not text.startswith(("[", "{"), j):
        closed = closer and text.find(closer, j, j + _WINDOW) > j
        return [_BROKEN] if closed and _CALL_HEAD.match(text, j) else []
    out: list[tuple[str, Any]] = []
    while text.startswith(("[", "{"), j) and len(out) <= MAX_OPENERS:
        value, end = _json(text, j)
        out += _json_calls(text, j, closer)
        if value is None or value is _CUT or value is _DEEP:
            break
        j = _ws(text, end)
    return out


def _gemma_args(body: str) -> Any:
    """FunctionGemma's ``k:<escape>text<escape>,k:3``; anything else (nesting) is unreadable."""
    pairs: list[tuple[str, Any]] = []
    pos = 0
    while (pos := _ws(body, pos)) < len(body):  # by position: a slice per argument is quadratic
        m = _GEMMA_ARG.match(body, pos)
        if m is None or m.end() == pos:
            return _UNPARSED
        k, s, v = m.groups()
        pairs.append((k, s if s is not None else _loose(v.strip())))
        pos = m.end()
    return _pairs(pairs)


def _at(
    text: str,
    opener: str,
    i: int,
    names: frozenset[str] | None = None,
    declared: bool = False,
) -> list[tuple[str, Any]]:
    if opener in _JSON_TAGS:
        return _json_run(text, i, _JSON_TAGS[opener])
    if opener == "<|action_start|>":
        j = _ws(text, i)
        if text.startswith("<|plugin|>", j):
            return _json_calls(text, j + len("<|plugin|>"), "<|action_end|>")
        # The code interpreter, or markup no reader takes: refused when it is closed.
        closed = text.find("<|action_end|>", j) >= 0
        return [_BROKEN] if closed and _CALL_HEAD.match(text, j) else []
    if opener == "<minimax:tool_call>":
        body = _until(text, i, "</minimax:tool_call>")
        closed = i + len(body) < len(text)
        shaped = _CALL_HEAD.match(body) is not None and "<invoke" not in body
        return [_BROKEN] if closed and shaped else []
    if opener in ("<invoke name=", "<steptml:invoke name="):
        ns = opener[1 : -len("invoke name=")]  # "" (MiniMax M2) or "steptml:" (Step3)
        ends = [text.find(f"</{ns}invoke>", i), text.find(_STEP_END, i) if ns else -1]
        k = min((e for e in ends if e >= 0), default=-1)
        pre = ""
        if ns:
            # vLLM's step3 parser reads every parameter of the call, before the invoke and
            # after </steptml:invoke> too, up to its end token (the next call's begin bounds it).
            nxt, begin = text.find(_STEP_BEGIN, i), text.rfind(_STEP_BEGIN, 0, i)
            if ends[1] >= 0 and (nxt < 0 or ends[1] < nxt):
                k = ends[1]
            if begin >= 0 and text.find(_STEP_END, begin, i) < 0:
                pre = text[begin : i - len(opener)]
        if k < 0:
            return []  # cut off, or prose
        m = _INVOKE.match(text, i, k)
        if m is None:
            return [_BROKEN]
        body = text[m.end() : k]
        params = _tagged(body, _STEP_PARAM if ns else _MM_PARAM, f"</{ns}parameter>")
        if body.count(f"<{ns}parameter") != len(params) or "<steptml:parameter" in pre:
            return [(m.group(1), _UNPARSED)]
        # vLLM's step3 parser strips each value's whitespace, MiniMax M2's its newlines.
        pairs = ((n, v.strip() if ns else v.strip("\n")) for n, v in params)
        return [(m.group(1), _pairs(pairs))]
    if opener == "<|tools_prefix|>":
        return _apertus(text, i)
    if opener == "<|tool_call_start|>":  # LFM2: [fn(a=1)] to the end token
        k = text.find("<|tool_call_end|>", i)
        # vLLM's lfm2 parser reads a call with no end token to the end of the text, and runs
        # it when that text (stripped) is "[...]".
        body = text[i:k].strip() if k >= 0 else text[i:].strip()
        if not _CALL_HEAD.match(body) or k < 0 and not (body[:1] == "[" and body[-1:] == "]"):
            return []  # cut off or empty, or prose naming the tokens
        return _pythonic(body, listed=True) or [_BROKEN]
    if opener == "<start_function_call>":
        k = text.find("<end_function_call>", i)
        if k < 0:
            return []
        m = _GEMMA.fullmatch(text, i, k)
        if m is None:
            return [_BROKEN] if _CALL_HEAD.match(text, i, k) else []
        return [(m.group(1), _gemma_args(m.group(2)))]
    if opener == "<function_calls>":
        k = text.find("</function_calls>", i)
        body = text[i:k].strip() if k >= 0 else ""
        if not _CALL_HEAD.match(body) or "<invoke" in body:
            return []  # cut off or empty, or <invoke> markup (read by its own openers)
        if not _PY_HEAD.match(body):  # OLMo 3: one call per line
            body = "[" + ", ".join(ln for ln in body.splitlines() if ln.strip()) + "]"
        return _pythonic(body, listed=True) or [_BROKEN]
    if opener == "<tool_call>":
        j = _ws(text, i)
        if text.startswith(("{", "[", "```", "~~~"), j):
            # Hermes JSON. Qwen-Agent also runs a body json5 reads, or its regex fallback finds
            # a name in (a fenced body): what strict JSON cannot read as calls is _malformed.
            if text[j] in "`~":
                return _malformed(text, j, "</tool_call>")
            return _json_calls(text, j, "</tool_call>")
        m = _GLM.match(text, i)
        if m and text.startswith("</tool_call>", m.end()) and "\n" not in text[i : m.end()]:
            # A bare name on one line is prose naming the tags ("<tool_call> and </tool_call>")
            # unless it is a known name or, with no tools declared, the whole body.
            listed = names is not None and _listed(m.group(1), names)
            exact = m.span(1) == (i, m.end())
            if not (listed or not declared and exact and _namey(m.group(1))):
                m = None
        lenient: list[tuple[str, Any]] = []
        if m is None or _NAME_ONLY.fullmatch(m.group(1)) is None:
            # Qwen-Agent's regex fallback runs a JSON name in any closed body ('call: {...}'),
            # and vLLM's GLM parser a first-line name with stray text before its arguments.
            if text.find("</tool_call>", j, j + _WINDOW) >= 0:
                lenient = _malformed(text, j, "</tool_call>")
        if m is None:
            m = _GLM_LINE.match(text, i)
            if m is None or text.find("</tool_call>", m.end()) < 0:
                # A closed call with arguments whose name no reading takes: refused.
                k = text.find("</tool_call>", j)
                broken = k >= 0 and text.find("<arg_key>", j, k) >= 0
                return lenient or ([_BROKEN] if broken else [])
        body = _until(text, m.end(), "</tool_call>")
        return [(m.group(1), _pairs(_tagged(body, *_GLM_ARG))), *lenient]
    if opener == "<function=":
        m = _FUNCTION.match(text, i)
        if m is None:  # a closed function with parameters whose name does not read: refused
            k = text.find("</function>", i)
            return [_BROKEN] if k >= 0 and text.find("<parameter=", i, k) >= 0 else []
        if text.startswith("{", m.end()):  # Llama 3.1: <function=NAME>{json}</function>
            return _named(m.group(1), text, m.end(), "</function>")
        body = _until(text, m.end(), "</function>")
        params = []
        for p in _PARAM.finditer(body):
            params.append((p.group(1), p.group(2).removeprefix("\n").removesuffix("\n")))
        if not params and body.strip():
            # vLLM's qwen3coder parser runs a closed or <tool_call>-wrapped function with {}
            # whatever its body holds; a lenient reader may read more: unreadable, so denied.
            start = i - len(opener)
            k = text.rfind("<tool_call>", 0, start)
            inside = k >= 0 and text.find("</tool_call>", k, start) < 0
            closed = text.find("</function>", m.end()) >= 0
            return [(m.group(1), _UNPARSED)] if closed or inside else []
        return [(m.group(1), _pairs(params))]
    if opener == "[TOOL_CALLS]":
        j = _ws(text, i)
        if text.startswith(("[", "{"), j):  # [TOOL_CALLS][{"name": .., "arguments": ..}]
            return _json_calls(text, j)
        m = _MISTRAL.match(text, j) or _MISTRAL_LOOSE.match(text, j)
        return _named(m.group(1), text, m.end()) if m else []
    if opener == "<|python_tag|>":
        if text.startswith("{", j := _ws(text, i)):
            return _json_calls(text, j)
        # Built-in tools: <|python_tag|>brave_search.call(query="...")
        src = _LLAMA_END.split(text[i:], maxsplit=1)[0].strip()
        calls = _pythonic(src) or []
        return [(name.removesuffix(".call"), args) for name, args in calls]
    if opener == "to=functions.":
        m = _HARMONY_NAME.match(text, i)
        k = text.find("<|message|>", i, i + 256) if m else -1
        if m is None or k < 0 or any(e in text[i:k] for e in _HARMONY_END):
            return []
        calls = _named(m.group(), text, k + len("<|message|>"), "<|call|>")
        e = m.end()
        if not (e == k or text[e].isspace() or text.startswith("<|", e)):
            calls = [(n, _UNPARSED) for n, _ in calls]  # more name text than a name holds
        return calls
    if opener == "<|tool_call_begin|>":
        m = _KIMI.match(text, i)
        if m is None:  # a closed call with arguments whose name does not read: refused
            k = text.find("<|tool_call_end|>", i)
            arg = k >= 0 and text.find("<|tool_call_argument_begin|>", i, k) >= 0
            return [_BROKEN] if arg else []
        return _named(m.group(1), text, m.end(), "<|tool_call_end|>")
    if opener.startswith("<|open|>"):
        return _kimi3(text, i)
    if opener.endswith("invoke"):  # DeepSeek V3.2 DSML
        m = _DSML.match(text, i)
        if m is None:
            return []
        body = _until(text, m.end(), f"</{_FW}DSML{_FW}invoke>")
        found = _tagged(body, *_DSML_ARG)
        return [(m.group(1), _pairs((k, v if s == "true" else _loose(v)) for k, s, v in found))]
    return _deepseek(text, i)


def _apertus(text: str, i: int) -> list[tuple[str, Any]]:
    """Apertus: a JSON list of ``{NAME: arguments}`` objects (or one object) to
    <|tools_suffix|>; vLLM's parser runs each object's first key. An object with more keys
    (another reader may take another) or markup no reading takes is refused."""
    j = _ws(text, i)
    suffix = text.find("<|tools_suffix|>", j)
    shaped = text.startswith(("[", "{"), j)
    value, end = _json(text, j) if shaped else (None, j)
    # vLLM's apertus parser reads to the first suffix or the end of the text and runs JSON cut
    # off there by partial_json, so cut or broken JSON is refused, as is prose that is not.
    if value is None or value is _CUT:
        return [_BROKEN] if shaped or suffix >= 0 and _CALL_HEAD.match(text, j) else []
    if value is _DEEP:
        return [_BROKEN]
    # A suffix inside the JSON (in a string): vLLM reads the JSON cut off there.
    out: list[tuple[str, Any]] = [_BROKEN] if 0 <= suffix < end else []
    for obj in (value if isinstance(value, list) else [value])[: MAX_OPENERS + 1]:
        if not isinstance(obj, dict) or not obj:
            continue  # vLLM skips it
        name, args = next(iter(obj.items()))
        if len(obj) > 1:
            out.append(_BROKEN)
        # A repeated key: the object's raw text, for the duplicate-key refusal.
        if isinstance(obj, _Dup):
            args = obj
        out.append((name, args if isinstance(args, dict) else _UNPARSED))
    return out


def _attrs(text: str) -> dict[str, str] | None:
    """``k="v"`` attributes in any order; ``None`` if one repeats (readers differ on which)."""
    pairs = _ATTR.findall(text)
    out = dict(pairs)
    return out if len(out) == len(pairs) else None


def _kimi3(text: str, i: int) -> list[tuple[str, Any]]:
    sep = text.find("<|sep|>", i)
    if sep < 0:
        return []  # prose naming the format: no header any reader takes
    head = _attrs(text[i:sep]) if sep - i <= _WINDOW else None  # a padded header: refused
    name = head.get("tool", "") if head else ""
    if not re.fullmatch(_NAME, name):
        return [("?tool_markup", _UNPARSED)]
    j = sep + len("<|sep|>")
    close = _KIMI3_END.search(text, j)
    body = text[j:] if close is None else text[j : close.start()]
    heads = len(_KIMI3_OPEN.findall(body))
    if (js := _KIMI3_JSON.match(body)) is not None:
        call = _named(name, text, j + js.end(), "<|close|>")
        # Argument markup next to the JSON: a reader may take either.
        return [(n, _UNPARSED) for n, _ in call] if heads > 1 else call
    found = _tagged(body, *_KIMI3_ARG)
    pairs = []
    for attrs, value in found:
        a = _attrs(attrs)
        if a is None or "key" not in a:
            return [(name, _UNPARSED)]
        pairs.append((a["key"], value if a.get("type", "string") == "string" else _loose(value)))
    # Every marker read as an argument, or the last one cut off (one view of a split answer).
    unread = heads - len(found)
    if unread > (0 if close else 1) or close and not found and body.strip():
        return [(name, _UNPARSED)]
    if unread and not _KIMI3_ARG[0].match(body, body.rfind("<|open|>")):
        return [(name, _UNPARSED)]  # the last marker is not an argument either
    return [(name, _pairs(pairs))]


def _deepseek(text: str, i: int) -> list[tuple[str, Any]]:
    """DeepSeek R1 / V3 (``type<sep>NAME``, any type text as vLLM's parser takes it) and V3.1
    (``NAME<sep>{json}``) on the opener's line: both readings where both fit, and a separator
    that neither reads is refused, not read as no call."""
    end = f"<{_FW}tool{_SP}call{_SP}end{_FW}>"
    j = _ws(text, i)
    eol = text.find("\n", j)
    eol = len(text) if eol < 0 else eol
    first, last = text.find(_DS_SEP, j, eol), text.rfind(_DS_SEP, j, eol)
    if first < 0:
        # A separator on a later line of the call: no vLLM reading, but markup, so refused.
        stop = text.find(end, j, j + _WINDOW)
        sep = text.find(_DS_SEP, j, j + _WINDOW if stop < 0 else stop)
        return [] if sep < 0 else [("?tool_markup", _UNPARSED)]
    out: list[tuple[str, Any]] = []
    head = text[j:first].strip()
    v31 = head != "function" and re.fullmatch(_NAME, head) is not None
    if (m := _DS_NAME.fullmatch(text, last + len(_DS_SEP), eol)) is not None:
        args = _DS_FENCE.match(text, m.end(1)).end()  # type: ignore[union-attr]
        out += _named(m.group(1), text, args, end)
    elif not v31:
        return [("?tool_markup", _UNPARSED)]
    if v31:
        out += _named(head, text, first + len(_DS_SEP), end)
    return out


def _named(name: str, text: str, i: int, closer: str = "") -> list[tuple[str, Any]]:
    """The call ``name`` with the JSON object at ``i`` as its arguments. One that does not
    parse as an object (JSON5, too deep for Python) is a call a lenient client still runs, so
    its arguments are kept unreadable (denied); one cut off by the end of the text (one view
    of a split answer, with no ``closer`` after it) is not a call."""
    args = _json(text, i)[0]
    if args is _CUT and not (closer and text.find(closer, i) >= 0):
        return []
    return [(name, args if isinstance(args, dict) else _UNPARSED)]


def _malformed(text: str, i: int, stop: str, deep: bool = False) -> list[tuple[str, Any]]:
    """A call whose JSON at ``i`` (up to ``stop``) strict JSON does not read: by the name a
    lenient parser (json5, Qwen-Agent's regex fallback) finds in it, else refused if it is too
    deep or escaped (a json5 name such as 'na\\u006de'); else prose naming a format, or a call
    cut off before its name."""
    end = text.find(stop, i, i + _WINDOW) if stop else -1
    # Past the window with no stop: the name may be further on (after a long filler).
    long = end < 0 and len(text) > i + _WINDOW
    end = i + _WINDOW if end < 0 else end
    raw = text[i:end]
    window = _JS5.sub(lambda t: t.group() if t.group(1) else " " * len(t.group()), raw)
    # The raw text too: a string json.loads(strict=False) runs over a raw newline holds what the
    # JSON5 view ends at that newline and may blank as a "//" comment (the name key among it).
    for view in (window, raw):
        if m := _NAME_KEY.search(view):
            # A quoted name that does not close where the match ends ("shell", a raw newline
            # json.loads(strict=False) keeps): another reader reads another name, so refused.
            quote = view[m.start(1) - 1]
            if quote in "\"'" and not view.startswith(quote, m.end(1)):
                return [("?tool_markup", _UNPARSED)]
            return [(m.group(1), _UNPARSED)]
    refuse = deep or long or text.find("\\", i, end) >= 0
    return [("?tool_markup", _UNPARSED)] if refuse else []


def _norm(name: str) -> str:
    """A tool name as a lenient client matches it: NFKC, no format characters (zero-width),
    trimmed, no namespace (``functions.``, ``functions:``, ``tools/``), any case."""
    name = "".join(
        ch for ch in unicodedata.normalize("NFKC", name) if unicodedata.category(ch) != "Cf"
    )
    return _NAMESPACE.split(name.strip())[-1].casefold()


def _listed(name: str, known: frozenset[str]) -> bool:
    """Whether a call counts under ``known``: a known name, or one that is not a plain ASCII
    name after :func:`_norm` (a look-alike a client may map to a known tool: fail closed)."""
    norm = _norm(name)
    return norm in known or _namey(name) and _PLAIN.fullmatch(norm) is None


def _namey(name: str) -> bool:
    """Whether ``name`` can be a tool name: a letter or digit left after :func:`_norm`, and no
    URL or ``|`` (prose such as "<tool_call>...</tool_call>", "a|b" or a link is not)."""
    return "://" not in name and "|" not in name and any(c.isalnum() for c in _norm(name))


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


# Nesting past this is read as too deep on every platform: CPython's C JSON decoder reads far
# deeper on Linux than on Windows, and later recursive walks (audit) would fail on it.
_MAX_DEPTH = 256


def _too_deep(value: Any) -> bool:
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_DEPTH:
            return True
        if isinstance(node, dict):
            stack += [(v, depth + 1) for v in node.values()]
        elif isinstance(node, list):
            stack += [(v, depth + 1) for v in node]
    return False


def _json(text: str, i: int) -> tuple[Any, int]:
    """The JSON value at ``i`` (after whitespace) and its end, or ``(None, i)``. A value with a
    repeated key comes back as :class:`_Dup` (each object of a list), which a call keeps."""
    j = _ws(text, i)
    try:
        value, end = _DECODER.raw_decode(text, j)
        return (_DEEP, i) if _too_deep(value) else (value, end)
    except json.JSONDecodeError as e:
        # Cut off by the end of the text (one view of a split answer): no client runs it.
        cut = e.msg.startswith("Unterminated string") or e.pos >= len(text.rstrip())
        return (_CUT if cut else None), i
    except ValueError:  # a repeated key (_unique_keys)
        pass
    except RecursionError:
        return _DEEP, i
    try:
        value, end = _LAST_WINS.raw_decode(text, j)
    except RecursionError:
        return _DEEP, i
    except ValueError:
        return None, i
    if _too_deep(value):
        return _DEEP, i
    raw = text[j:end]  # one copy, shared by each object of a list
    items = value if isinstance(value, list) else [value]
    dups = [_Dup(v, raw) if isinstance(v, dict) else v for v in items]
    return (dups if isinstance(value, list) else dups[0]), end


def _loose(value: str) -> Any:
    try:
        out = _DECODER.decode(value)
        return value if _too_deep(out) else out
    except json.JSONDecodeError:
        return value
    except ValueError:  # a repeated key: kept as JSON text in the call (see _pairs)
        return _Dup({}, value)
    except RecursionError:
        return value


def _json_calls(text: str, i: int, stop: str = "", bare: bool = False) -> list[tuple[str, Any]]:
    """Hermes / Mistral / Llama 3 JSON calls from ``i``: one object, a list, or (Llama 3)
    objects joined by ``;``. JSON there that is not only calls is :func:`_malformed` (up to
    ``stop``); for ``bare`` (the whole answer) only when it names a call's keys, else it is a
    JSON answer."""
    out: list[tuple[str, Any]] = []
    while True:
        value, end = _json(text, i)
        raw_sent = False
        items = value if isinstance(value, list) else [value]
        for v in items:
            # A repeated key (even "name" itself) is refused whatever the last value is: a
            # client keeping the first value may read a call there.
            dup = isinstance(v, _Dup)
            args = v.get("arguments", v.get("parameters", {})) if isinstance(v, dict) else None
            # Both keys, differing: clients read one or the other (vLLM "arguments", Meta's
            # llama-models "parameters"), so neither alone is what runs: refused as ambiguous.
            both = isinstance(v, dict) and {"arguments", "parameters"} <= v.keys()
            if both and _canon(v["arguments"]) != _canon(v["parameters"]):
                args = _UNPARSED
            if (
                not isinstance(v, dict)
                or not (dup and "name" in v or isinstance(v.get("name"), str))
                or bare
                and not (
                    # vLLM's xlam and llama3_json parsers run an object with a name and either
                    # key whatever its other keys ("description") and the arguments' type (a
                    # string is the JSON text the client parses). A name no reading makes a
                    # string is an answer.
                    {"parameters", "arguments"} & v.keys()
                    and (
                        isinstance(v["name"], str)
                        or isinstance(v, _Dup)
                        and _first_name_is_str(v.raw)
                    )
                )
            ):
                if not bare:
                    return _malformed(text, i, stop, value is _DEEP)
                if isinstance(value, list):
                    continue  # vLLM's xlam parser skips a list item that is no call
                lenient = (value is None or value is _CUT) and _ARGS_KEY.search(
                    text, i, i + _WINDOW
                )
                if out or value is _DEEP or lenient:
                    return [*out, *_malformed(text, i, stop, value is _DEEP)]
                return out  # a JSON answer (or a tool definition), not a call
            name = v["name"] if isinstance(v["name"], str) else "?tool_markup"
            # One call carries the raw text of a list (refused for its repeated key): each
            # carrying it would cost the guard calls x list length.
            out.append((name, v if dup and not raw_sent else args))
            raw_sent = raw_sent or dup
            if len(out) > MAX_OPENERS:
                return out  # refused by the caller
        if not bare:
            return out
        i = _ws(text, end)
        if not text.startswith(";", i):
            return out
        i += 1


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)  # 1, 1.0 and true differ


def _first_name_is_str(raw: str) -> bool:
    """Whether a client keeping a repeated key's first value reads a string ``name``."""
    try:
        first = json.loads(raw, object_pairs_hook=lambda pairs: dict(reversed(pairs)), strict=False)
    except (ValueError, RecursionError):
        return False
    return isinstance(first, dict) and isinstance(first.get("name"), str)


def _pythonic(src: str, listed: bool = False) -> list[tuple[str, Any]] | None:
    if len(src) > _PY_MAX:
        return [("?tool_markup", _UNPARSED)]
    node: ast.expr | None
    try:
        if listed:  # vLLM reads the text's first statement: a comment or more code may follow
            # and its value whatever the statement ([ok()].x = [f(a=1)] runs f), as vLLM does.
            node = getattr(ast.parse(src).body[0], "value", None)
        else:
            node = ast.parse(src, mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # It opens as a call list (_PY_HEAD): a parser that reads that list alone runs it,
        # unless the list is an operand ([f()](url), a markdown link): no reading runs that.
        return [("?tool_markup", _UNPARSED)] if listed and not _continued(src) else None
    if node is None or (listed and not isinstance(node, ast.List)):
        return None
    calls = node.elts if isinstance(node, ast.List) else [node]
    out: list[tuple[str, Any]] = []
    for call in calls:
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name | ast.Attribute):
            return None
        if call.args or any(k.arg is None for k in call.keywords):
            # vLLM's parser runs it by its keywords alone: positional, *a or **k is unreadable.
            out.append((ast.unparse(call.func), _UNPARSED))
            continue
        try:
            values = {k.arg: _py_value(k.value) for k in call.keywords}
        except (ValueError, TypeError, SyntaxError, RecursionError):
            # A value no literal reading takes (a variable, an f-string with a placeholder): a
            # lenient client may still run the call, so its arguments are unreadable (denied).
            out.append((ast.unparse(call.func), _UNPARSED))
            continue
        try:
            args: Any = {k: _jsonable(v) for k, v in values.items()}
            _canon(args)
        except ValueError:  # an int past Python's digit limit for str (0x + 5000 digits)
            args = _UNPARSED
        out.append((ast.unparse(call.func), args))
        if len(out) > MAX_OPENERS:
            break  # refused by the caller
    return out or None


_PY_NAMES = {"null": None, "true": True, "false": False}


def _py_value(node: ast.expr) -> Any:
    """An argument as vLLM's get_parameter_value reads it (JSON's null/true/false, an f-string
    with no placeholder), and as ast.literal_eval reads the rest."""
    if isinstance(node, ast.Name) and node.id in _PY_NAMES:
        return _PY_NAMES[node.id]
    if isinstance(node, ast.JoinedStr) and all(isinstance(p, ast.Constant) for p in node.values):
        return "".join(str(p.value) for p in node.values)  # type: ignore[attr-defined]
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return [_py_value(e) for e in node.elts]
    if isinstance(node, ast.Dict) and None not in node.keys:  # {**x}: literal_eval refuses it
        pairs = zip(node.keys, node.values, strict=True)
        return {ast.literal_eval(k): _py_value(v) for k, v in pairs}  # type: ignore[arg-type]
    value = ast.literal_eval(node)
    if isinstance(value, bytes | complex) or value is Ellipsis:
        # vLLM refuses these; JSON cannot hold them. Unreadable, so the call is denied.
        raise ValueError(f"no JSON form for {type(value).__name__}")
    return value


def _continued(src: str) -> bool:
    """Whether the list that opens ``src`` goes on as an operand (a call, subscript or
    attribute after its closing bracket), read by Python's tokenizer up to that point."""
    depth, closed = 0, False
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if closed:
                return tok.type == tokenize.OP and tok.string in ("(", "[", ".")
            if tok.type == tokenize.OP and tok.string in ("(", "[", "{"):
                depth += 1
            elif tok.type == tokenize.OP and tok.string in (")", "]", "}"):
                depth -= 1
                closed = depth == 0
    except (tokenize.TokenError, SyntaxError):
        pass
    return False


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
