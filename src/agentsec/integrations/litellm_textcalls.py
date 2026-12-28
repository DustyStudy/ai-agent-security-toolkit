"""Tool calls an open-weight model wrote as text instead of the structured ``tool_calls`` field.

A server whose tool parser is off, does not match the model, or failed on one call returns the
model's own markup in the answer text; a client that parses prompted tool calls runs it anyway.
:func:`text_calls` is a generic, fail-closed detector, not a reader of each family's format: it
finds call markup (the families' openers, and any special token or tag that names a tool call),
reads the shapes most formats share (JSON calls, a pythonic call list, parameter-tag XML) so the
plugin can put each call through ToolGuard, and returns markup shaped like a call that it cannot
read as ``("?tool_markup", "<unparsed>")``, which the guard always denies: the answer is
withheld. Prose that only names an opener ("the <tool_call> and </tool_call> tags") is not a
call. Nor is, when the caller says which names count (``known``), call markup in a fenced code
block or a code span of an answer with text outside its code when no known name (or look-alike,
or escape that could spell one) is near it: an example in a coding answer.
"""

from __future__ import annotations

import ast
import bisect
import builtins
import functools
import io
import itertools
import json
import keyword
import re
import string
import sys
import textwrap
import tokenize
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from typing import Any, NamedTuple

from agentsec.middleware.validators import outside_fences as _outside_fences
from agentsec.middleware.validators import unique_keys as _unique_keys

_FW, _SP = "｜", "▁"  # DeepSeek's full-width bar and its space mark
_NAME = r"[\w.-]{1,128}"
_OPENERS = re.compile(
    "|".join(
        o if o.startswith(("<\\|", "<\\uff5c", "\\[", "<(")) else re.escape(o)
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
            "<|tool_call>",  # Gemma 4: call:NAME{k:<|"|>v<|"|>}<tool_call|>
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
            # Generic, for formats not listed (fail closed): a special token or tag that opens a
            # tool or function call, in ASCII or full-width bars. Closers and separators are not.
            r"<\|(?!\w*(?:end|close|sep|suffix|argument|response|result|output))"
            r"\w{0,32}(?:tool|function)\w{0,32}\|>",
            r"<\uff5c(?![^\uff5c>]*(?:end|sep|output))[^\uff5c>]{0,40}tool[^\uff5c>]{0,40}\uff5c>",
            r"\[TOOL_CALLS?\]",
            r"<(?:\w+:)?tool_(?:call|use)s?>",
        )
    )
)
_INVOKE = re.compile(rf"""["']?({_NAME})["']?\s*>""")
# How a call body opens (JSON, a special token, a fence, <invoke, call:, a name and its "("): a
# closed body that does not is prose naming the format ("<tool_calls> and </tool_calls> tags").
_CALL_HEAD = re.compile(r"\s*(?:[\[{]|```|<\|\w+\|>|<invoke\b|call:|[^\W\d][\w.]*[ \t]*\()")
_FENCE_PAIR = re.compile(r"```([\s\S]*?)```")
# Arguments of a call whose markup does not parse: no parser reads them, so the guard denies it.
_UNPARSED = "<unparsed>"
_BROKEN = ("?tool_markup", _UNPARSED)
# A name as a lenient client reads it where a format's own markup ends it: beyond _NAME (a
# zero-width character, "functions:run_shell", "tools/run_shell"), with no whitespace or JSON.
# Linear: the class excludes whitespace and is bounded.
_WIDE = r"""[^\s<>{}\[\]"'(),]{1,128}"""
_FUNCTION = re.compile(rf"({_WIDE})\s*>\s*")
_GEMMA4 = re.compile(rf"\s*call:({_WIDE})")
_XML_FUNCTION_PARAM = re.compile(r"<parameter=([^>\n]{1,128})>")
# What follows an opener when it starts a call, not prose naming it: JSON, a fence, a special
# token, XML markup, "call:", or a name (any characters a lenient client reads in one) right
# before its arguments, a special token, argument tags, a line end or the end of the text.
_SHAPED = re.compile(
    rf"""\s*(?:[\[{{]|```|~~~|<[|\uff5c]|<(?:\w+:)?(?:invoke|function|parameter|arg_key)\b|call:"""
    rf"""|{_WIDE}(?:[\[{{(]|\s*<[|\uff5c]|\s*<(?:\w+:)?(?:arg_key|parameter)|[ \t]*\r?\n))"""
)
# What ends a word near unreadable markup (see _known_near). A word may be of any length.
_WORD_END = re.compile(r"""[\s<>{}\[\]"'(),=|\uff5c]+""")
_BARE = re.compile(_WIDE)
# The closing quote is optional: an unclosed string is read once, not from each quote in it.
_JSON_STR = re.compile(r'"((?:[^"\\]|\\.)*+)("?)')
_CALL_KEYS = frozenset({"name", "arguments", "parameters", "function", "type", "id"})
# Argument syntax inside a closed tag: JSON or JSON5, a call's parentheses, argument tags or a
# special token. Prose naming the tags ("<tool_call> and </tool_call>") has none.
_ARGISH = re.compile(r"[{(]|<(?:arg_key|arg_value|parameter)\b|<[|\uff5c]|\bcall:")
_SPACE = re.compile(r"\s*")


def _int(digits: str) -> int | str:
    """A JSON integer; past Python's digit limit for int(), its text (other clients read it)."""
    try:
        return int(digits)
    except ValueError:
        return digits


# strict=False, as vLLM's gigachat3 parser (and other lenient clients) read JSON: a raw control
# character (a newline) in a string is kept, not a decode error.
# A repeated key raises.
_DECODER = json.JSONDecoder(object_pairs_hook=_unique_keys, strict=False, parse_int=_int)
_LAST_WINS = json.JSONDecoder(strict=False, parse_int=_int)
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
_CALL_INDEX = re.compile(r":\d+$")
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
_PY_TOKEN = re.compile(r"\w+|[^\w\s]|\n")  # at least as many as Python's own tokens
_PY_HEAD = re.compile(r"\[(?:\s|\\\n|\(|#[^\n]*\n)*[^\W\d](?:[\w.\s\\)]|#[^\n]*\n)*\(")


def text_calls(
    texts: Iterable[str],
    tick: Callable[[], None] = lambda: None,
    known: Iterable[str] | None = None,
    declared: bool = False,
    prose: Iterable[str] = (),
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
    another name there is data (``[{"name": "train", "parameters": {...}}]``) or prose.
    ``prose``: the known names that may be plain words (a system prompt's "data", "result").
    In code only a call counts under one, not a variable or module of that name."""
    names = None if known is None else frozenset(map(_norm, known))
    words = frozenset(map(_norm, prose))
    out: dict[tuple[str, str], list[tuple[str, Any]]] = {}
    texts = list(texts)
    # vLLM's xlam parser runs its fence, [TOOL_CALLS] and <tool_call> passes over the text after
    # the FIRST </think> alone, so fence pairing starts there: that text is a view of its own.
    after = [t.partition("</think>")[2] for t in texts if "</think>" in t]
    for text in dict.fromkeys([*texts, *after]):
        seen: dict[tuple[str, str], list[tuple[str, Any]]] = {}
        for name, args in _calls(text, tick, names, declared, words):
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
    words: frozenset[str] = frozenset(),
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
            calls = [
                c
                for c in calls
                if c[0] != _BROKEN[0]
                and _listed(c[0], known)
                or isinstance(c[1], _Dup)
                or c[1] is _UNPARSED
                and _known_near(text, m.start(), known)
            ]
        found += calls
    else:
        tick()
        # After the opener readers, so a call they already read is not counted twice.
        # A repeated key already refuses the answer: one in an object of that list read again
        # alone would be a second refusal record for the same markup.
        dup = any(isinstance(a, _Dup) for _, a in found)
        found += [
            c
            for c in _prompted(text, known, tick, words)
            if c not in found and not (dup and isinstance(c[1], _Dup))
        ]
        if len(found) <= MAX_OPENERS:
            return found
    # Each opener may read to the end of the text, and a list (or a whole-answer form) holds
    # any number of calls, each a guard decision and two audit records: refused past the bound.
    return [*found[:MAX_OPENERS], ("?tool_markup", {})]


# Prompted-tool formats agent frameworks parse from plain text, with no opener token. ReAct
# "Action: NAME ... Action Input: ..." as LangChain (whole name), CrewAI (**bold**) and LlamaIndex
# (first word, any text before "Action Input") read it. Linear enough: the gap is bounded.
# Found apart and paired (head, next input marker within _REACT_GAP), so many heads with no
# input after them cost one pass, not one scan of the gap each.
# Possessive: with "\s*" three times over, one run of blanks was split in every way (cubic).
_REACT_HEAD = re.compile(r"\bAction\s*+\d*+\s*+\**+\s*+[:\uff1a]", re.I)
_REACT_INPUT = re.compile(r"\bAction[\s_]*+\d*+\s*+Input\s*+\d*+\s*+\**+\s*+[:\uff1a]", re.I)
_REACT_GAP = 4096
_REACT_NAME = re.compile(r"""[\s"'`*]*([^\s"'`*(),]{1,128})""")
# Qwen-Agent: "✿FUNCTION✿: NAME" then "✿ARGS✿: {...}".
_QWEN = re.compile(
    r"\u273fFUNCTION\u273f\s*[:\uff1a]\s*([^\s\u273f]{1,128})\s*\u273fARGS\u273f\s*[:\uff1a]"
)
# The JSON keys agents write a call with besides name/arguments: LangChain action/action_input,
# Command R tool_name/parameters, {"function": NAME, "args": ...}, tool/tool_input and the like.
# Agent Zero tool_name/tool_args, multi_tool_use recipient_name/parameters.
_NAME_KEYS = (
    *("name", "tool", "action", "tool_name", "function", "function_name"),
    *("recipient_name", "command_name"),
)
_ARG_KEYS = (
    *("arguments", "parameters", "action_input", "tool_input", "args", "input"),
    *("tool_args", "function_args"),
)
_FINAL = frozenset({"final answer", "final_answer"})  # LangChain's answer, not a call
# Functionary v3: ">>>NAME" on its own line, then the JSON arguments (">>>all" is its text).
_FUNCTIONARY = re.compile(r"^>>>[ \t]*([^\s{(]{1,128})[ \t]*\r?\n", re.M)
# A YAML call: a name key line, then an arguments key line.
_YAML_CALL = re.compile(
    rf"^[ \t]*(?:{'|'.join(_NAME_KEYS)})[ \t]*:[ \t]*[\"']?([^\s\"']{{1,128}})[\"']?[ \t]*\r?\n"
    rf"[ \t]*(?:{'|'.join(_ARG_KEYS)})[ \t]*:",
    re.M,
)
# A line that opens or closes a fenced block: the fence, and the rest of the line (see _fenced).
_FENCE = re.compile(r"^[ \t]*+(`{3,}+|~{3,}+)([^\n]*+)", re.M)
# Code a Python-calling agent runs: smolagents' ```py and <code> blocks, Gemma's ```tool_code.
_PY_LANGS = frozenset({"", "py", "python", "python3", "py3", "pycon", "tool_code"})
_PY_PREFIX = re.compile(r"(?:py|python)(?![a-z])")  # smolagents' rule: ```python2, ```py # x
# smolagents' <code>, LlamaIndex CodeAct's <execute>, OpenHands' <execute_ipython>.
_CODE_TAGS = ("code", "execute", "execute_ipython")
_CODE_TAG = re.compile(rf"<({'|'.join(_CODE_TAGS)})>")
_CODE_NS = frozenset({"functions", "tools"})  # a namespace a client puts its tools under
# Clauses that go on with the statement before them, though they start a line.
_PY_CLAUSES = frozenset({"elif", "else", "except", "finally"})
# Calls that look a name up by a string or run a string as code.
_LOOKUP = frozenset({"getattr", "eval", "exec", "compile", "__import__"})
_NAMESPACES = frozenset({"globals", "locals", "vars"})
# Code that reaches its own module's names through another object: any attribute may be a tool.
# Not "__main__" alone: if __name__ == "__main__" is boilerplate.
_MODULE_HINT = re.compile(
    r"__import__|__builtins__|\bbuiltins\b|sys\.modules|\b(?:import|from)\s+__main__\b"
    r"|\b__main__\s*\."
)
# Objects that hold a module's names: a lookup in one is by a key read at run time.
_NAMESPACE_ATTRS = frozenset(
    {"f_globals", "f_locals", "f_back", "tb_frame", "_getframe", "currentframe", "__globals__"}
)
# Receivers whose getattr or __dict__ reaches the tools (obj.__dict__, getattr(obj, k) do not).
_MODULES = frozenset({"__main__", "builtins", "__builtins__", "sys", "inspect", "importlib"})
_NAMESPACE_HINT = re.compile(
    r"\b(?:globals|locals)\s*\(|__globals__|\bf_(?:globals|locals|back)\b|_getframe|currentframe"
)
# Well-known libraries: no tool of the client is in one, nor in a "tools" or "functions" module there.
_LIBRARIES = frozenset(
    "agno aiohttp anthropic arxiv autogen_core autogen_ext azure bokeh boto3 botocore bs4 crewai "
    "crewai_tools cv2 databricks datasets ddgs django dspy duckduckgo_search fastapi "
    "firebase_functions flask functions_framework gensim google googlesearch haystack httpx "
    "huggingface_hub keras langchain langchain_classic langchain_community langchain_core langgraph "
    "llama_index lxml matplotlib moviepy networkx nltk numpy openai pandas playwright plotly polars "
    "praw psycopg psycopg2 pydantic pydantic_ai pymongo pyspark pytest redis requests scipy seaborn "
    "selenium semantic_kernel skimage sklearn smolagents snowflake spacy sqlalchemy sqlframe starlette "
    "statsmodels streamlit sympy tavily tensorflow torch torchvision tqdm transformers tweepy urllib3 "
    "wikipedia yfinance yt_dlp".split()
)
# Code whose names _Flow has to follow: a tools object, or a lookup function under another name.
_FLOW_HINT = re.compile(
    r"(?<![^\W_])(?:functions|tools)(?![^\W_])|builtins|import_module"
    r"|\b(?:getattr|eval|exec|compile|__import__)\b(?!\s*+\()",
    re.I,
)
# Code read in parts that may give the tools object another name: named in an import, or not
# right before a member. Two words side by side ("build tools") are no Python, unless the first
# is a keyword.
_TOOLS_ALIAS = re.compile(
    r"\b(?:from|import)\s{1,8}[\w.]{0,128}(?<![^\W_])(?:functions|tools)(?![^\W_])"
    r"|(?:(?<!\w)(?<!\w[ \t])"
    r"|\b(?:and|as|await|case|else|from|if|import|in|is|match|not|or|return|yield)[ \t])"
    r"\b(?:functions|tools)\b(?!\s*+[.\[])",
    re.I,
)
# What a line of Python holds that is no code: a closed string (an f-string's fields are), a
# comment. And a line that is a comment elsewhere, or imports from a library only.
_NO_CODE = re.compile(r""""(?:[^"\\{]|\\.)*+"|'(?:[^'\\{]|\\.)*+'|\#.*""")
_NO_CODE_LINE = re.compile(
    rf"\s*+(?://|from\s++(?:{'|'.join(sorted(_LIBRARIES))})(?:\.[\w.]*+)?\s++import\s[^;\\(]*+$)"
)
# What a client's Python takes and this parser may not. A notebook's shell line or magic, alone or
# assigned, with the lines it goes on to; magics that run the rest of the line; a help line; a line
# that calls its first word (",f a").
_MAGIC = re.compile(
    r"^([ \t]*+)((?:[^\n=!%#]{1,256}+=[ \t]*+)?)[!%]((?:[^\n\\]|\\[\s\S]|\\)*+)", re.M
)
_TIMED_NAMES = r"%{1,2}(?:time|timeit|prun|lprun|memit|mprun|debug)\b"
_OPTION = (
    r"[ \t]*+(?<![^ \t])--?[a-zA-Z][\w-]*+(?:=[^ \t\n]*+|[ \t]*+\d++(?![^ \t\n]))?+(?![^\"' \t\n])"
)
_TIMED = re.compile(rf"(?<![\w%)\]}}]){_TIMED_NAMES}[ \t]*+(?:(?:{_OPTION})++[ \t]*+([^\n]*+))?+")
_OPTIONS = re.compile(rf"(?:{_OPTION}|[ \t]*+{_TIMED_NAMES})*+[ \t]*+")
_OPTION_VALUE = re.compile(r"""(?:"[^"\n]*+"|'[^'\n]*+'|[^ \t\n]++)(?![^ \t\n])""")
_OPTIONS_MAX = 16  # options with a value read per line
_HELP = re.compile(r"^([ \t]*+)(?:\?[^\n]*+|[\w.*%= \t]*+\?{1,2}[ \t]*+)$", re.M)
_AUTOCALL = re.compile(r"^([ \t]*+)[,;]([^\W\d][\w.]*+)[ \t][^\n]*+", re.M)
_BRACED = re.compile(r"\{([^{}\n]{1,512})\}")  # Python in a shell line
# Syntax of Python 3.14 and 3.15: except A, B:, t"...", lazy import.
_EXCEPT = re.compile(r"^([ \t]*+except\*?)[ \t]++([^\n:()'\",]*+,[^\n:'\"]*+):", re.M)
_TEMPLATE = re.compile(r"(?<![\w'\"])(?:t(r?)|(r)t)(?=['\"])", re.I)
_LAZY = re.compile(r"^([ \t]*+)lazy[ \t]++(?=(?:from|import)\b)", re.M)
# The prompts of a pasted session. "In [1]: x" is Python too (an annotation), but not what runs.
_PROMPT = re.compile(r"^(?:[ \t]*+(?:>>>|\.{3}:?|In \[\d*\]:)(?:[ \t]|$|(?=[^\s.])))++", re.M)
_SESSION = re.compile(r"^[ \t]*+(?:>>>|In \[\d*\]:)", re.M)
_IN = re.compile(r"^[ \t]*+In \[\d*\]:", re.M)
# What ends a statement or keeps it open: strings, comments, brackets, line ends (one before a
# word that starts a statement, whatever is still open).
_STATEMENT = re.compile(
    r"""(?s:"{3}(?:[^\\]|\\.)*?"{3}|'{3}(?:[^\\]|\\.)*?'{3})"""
    r"""|"(?:[^"\\\n]|\\[\s\S])*+"?|'(?:[^'\\\n]|\\[\s\S])*+'?|\#[^\n]*+|[()\[\]{}]|\\\n"""
    r"""|(\n(?=[ \t]*+(?:import|def|class|return|from[ \t]++[\w.]++[ \t]++import)\b))|\n"""
)
# What makes a clause or an opening line of a block a statement of its own: before and after it.
_CLAUSES = {
    "elif": ("if 0: pass\n", "\n pass"),
    "else": ("if 0: pass\n", "\n pass"),
    "except": ("try: pass\n", "\n pass"),
    "finally": ("try: pass\n", "\n pass"),
    "case": ("match 0:\n ", "\n  pass"),
    "match": ("", "\n case _: pass"),
    "try": ("", "\n pass\nfinally: pass"),
}
_WORD = re.compile(r"\s*+(\w*+)")
# A bracket over several lines that is no list of values: a block of another language.
_OTHER_CODE = re.compile(r"=>|;[ \t]*\n|\{[ \t]*\n")
# A variable, or an item of one, called: r(...), m["a"](...).
_CALLED_VALUE = re.compile(r"(?<![\w.])([^\W\d]\w{0,127})(?:\s*+\[[^\[\]\n]{0,128}\])*+\s*+\(")
_BINDS = re.compile(r"=(?!=)|\b(?:as|for)\b")
_JOINS = r"\b(?:and|as|await|else|for|from|if|import|in|is|not|or|return|yield)"
# A name as a value, in a line that binds one other lines call (r = run_shell). Not `search(`,
# `x.search`, `search:`, `search =`, nor a word beside another (prose).
_VALUE = re.compile(
    rf"(?:(?<![\w.])(?<!\w[ \t])|{_JOINS}[ \t])([^\W\d]\w*+)(?!\s*+[(:=]|[ \t]++(?!{_JOINS}\b)\w)"
)
# Calls that take a member by a name in a string, of the object they are called on or given.
_TAKERS = frozenset(
    "get pop setdefault getitem getattr_static __getitem__ __getattribute__ __getattr__".split()
)
_KEY = re.compile(r"[\w.:/-]{1,128}")  # a string that may name a member, not prose
_GETTERS = frozenset({"attrgetter", "itemgetter", "methodcaller", "resolve_name"})
# Methods of a list, set or dict that give back nothing it holds.
_FILLERS = frozenset(
    {"append", "extend", "insert", "add", "update", "remove", "discard", "index", "count"}
)
# Builtins that neither keep nor return what they are given (_TEXT: but for a string's text).
_INERT = frozenset({"print", "len", "str", "repr", "isinstance", "bool", "id", "hash", "open"})
_TEXT = frozenset({"str", "repr"})
# A Python block anywhere (smolagents finds "```py" mid-line, after a 4-backtick opener too);
# from the first backtick of a run only, so a long run costs one try.
_ANY_FENCE = re.compile(r"(?<!`)`{3,}([^\n`]*)\n")
_FENCE_CLOSE = re.compile(r"\n[ \t]*`{3}")
_ANY_FENCE_MAX = 32
# A fence with a language, and any fence that starts a line (see _open_blocks).
_LANG_FENCE = re.compile(r"(?<![`~])(?:`{3,}+|~{3,}+)([^\n`~]++)\n")
_LINE_FENCE = re.compile(r"\n[ \t]*+(?:`{3}|~{3})")
_OPEN_MAX = 4  # code tags with no closer tried from the first on, before the last
_TICKS = re.compile(r"`{3,}+")
_IDENT = re.compile(r"[^\W\d]\w*")
_CALL_START = re.compile(r"\s*(?:await\s+)?(?:[\w.]+\s*=\s*)?([^\W\d][\w.]{0,127})\s*\(")
_JSON_STARTS = 256  # "{" positions decoded per text
_TOKEN = string.ascii_letters + string.digits + "\\+-."  # what a JSON literal or escape holds
_JSON_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
# A call's name key in JSON too long to decode in the window.
_ANY_NAME_KEY = re.compile(
    rf"""["']?(?:{"|".join(_NAME_KEYS)})["']?\s*:\s*["']([^"'\n]{{1,128}})["']"""
)
_BUILTIN_NAMES = frozenset(dir(builtins))
_BUILTINS = frozenset(n.casefold() for n in _BUILTIN_NAMES)  # print(...) in a coding answer


# A block of code in a text: where it starts and ends, its info string or tag, and its body.
_Block = tuple[int, int, str, str]


def _fenced(text: str) -> list[_Block]:
    """The fenced blocks. An unclosed one is not a block (its lines are bare). A closer may be
    longer than its opener and have text after it: smolagents ends a block with
    "```<end_code>". A tilde fence with no closer as long as it pairs with a shorter one (the
    longest there is), and its other tildes go to the info string.

    Not one regex with a lazy body: that rescans the text per opener and fence length."""
    fences = list(_FENCE.finditer(text))
    closers: list[tuple[int, int]] = [(0, 0)] * len(fences)  # (index, length used)
    # Per fence character, the later fences longer than every one before them, nearest last.
    later: dict[str, list[tuple[int, int]]] = {"`": [], "~": []}
    for i in range(len(fences) - 1, -1, -1):
        run = fences[i].group(1)
        stack = later[run[0]]
        shorter = None
        while stack and stack[-1][1] < len(run):
            shorter = stack.pop()
        if stack:
            closers[i] = (stack[-1][0], len(run))
        elif shorter and run[0] == "~":
            closers[i] = shorter
        if stack and stack[-1][1] == len(run):
            stack.pop()
        stack.append((i, len(run)))
    out: list[_Block] = []
    at = 0
    for i, m in enumerate(fences):
        j, size = closers[i]
        if i < at or not size or "`" in m.group(2):
            continue
        body = text[m.end() + 1 : fences[j].start()]
        info = text[m.start(1) + size : m.end()]
        out.append((m.start(), fences[j].start(1) + size, info, body))
        at = j + 1
    return out


def _tagged(text: str) -> list[_Block]:
    """The code-tag blocks, each to its nearest closer. A tag with none left is not looked for
    again, so many unclosed ones cost one scan, not one each."""
    out: list[_Block] = []
    at, unclosed = 0, set()
    for m in _CODE_TAG.finditer(text):
        tag = m.group(1)
        if m.start() < at or tag in unclosed:
            continue
        end = text.find(f"</{tag}>", m.end())
        if end < 0:
            unclosed.add(tag)
            continue
        at = end + len(f"</{tag}>")
        out.append((m.start(), at, tag, text[m.end() : end]))
    return out


def _open_blocks(
    text: str,
    tick: Callable[[], None] = lambda: None,
    tag_blocks: Iterable[str] = (),
    py_blocks: Iterable[str] = (),
) -> list[_Block]:
    """The Python blocks the text does not close, each to the end of the text: a client that stops
    its model at the closer (smolagents, at "</code>") adds it back. At most three: the first tag
    and the first fence (as clients read them) that Python follows, for the prose may name one.
    One that is no Python alone may be with the closed blocks before it (see :func:`_joined`)."""
    last = {tag: text.rfind(f"</{tag}>") for tag in _CODE_TAGS}
    tags = [m for m in _CODE_TAG.finditer(text) if m.start() > last[m.group(1)]]
    fence = _ANY_FENCE.search(text)
    while fence is not None:
        # The ticks that close an inline span (```pip install x```) at the end of a line.
        line = text[text.rfind("\n", 0, fence.start()) + 1 : fence.start()]
        if not fence.group(1).strip() and len(_TICKS.findall(line)) % 2:
            fence = _ANY_FENCE.search(text, fence.end())
        elif close := _FENCE_CLOSE.search(text, fence.end() - 1):
            fence = _ANY_FENCE.search(text, close.end())
        else:
            break
    tagged = [None, *_LANG_FENCE.finditer(text)][-1]
    if tagged is not None and _LINE_FENCE.search(text, tagged.end() - 1):
        tagged = None
    out: dict[int, _Block] = {}
    found = (
        (tag_blocks, [*tags[:_OPEN_MAX], *tags[_OPEN_MAX:][-1:]]),
        (py_blocks, [fence, tagged]),
    )
    for closed, opens in found:
        for m in opens:
            if m is None:
                continue
            info = m.group(1).strip().casefold()
            if not (info in _CODE_TAGS or info in _PY_LANGS or _PY_PREFIX.match(info)):
                continue
            tick()
            body = text[m.end() :]
            runs = _runs(textwrap.dedent(body).strip(), tick)
            # A string of a closed block may end in this one, or the other way round.
            if closed and (runs is None or not runs and ("'''" in body or '"""' in body)):
                runs = _runs(_joined([*closed, body]), tick)
            if runs:
                out[m.start()] = (m.start(), len(text), info, body)
                if info:  # a client that looks for "```py" does not take an untagged fence first
                    break
    return [out[at] for at in sorted(out)]


def _joined(blocks: Iterable[str]) -> str:
    """The one program smolagents runs its blocks as."""
    return "\n\n".join(b.strip() for b in blocks)


def _runs(src: str, tick: Callable[[], None]) -> bool | None:
    """Whether ``src`` is Python that does something, as :func:`_code_calls` reads it, and not
    words that parse: a Markdown list of names, ``search, fetch``, JSON, ``Note: x``. None: it is
    no Python. Of a long one, whether it starts as Python."""
    runs = None
    for text in (src, *(view for view, _ in _views(src))):
        try:
            if len(text) > _PY_MAX:
                piece, big = next(_pieces(text, tick))
                return big or bool(ast.parse(piece).body)
            tree = ast.parse(text)
        except (RecursionError, MemoryError):
            return True
        except (SyntaxError, ValueError, tokenize.TokenError):
            continue
        runs = False
        for node in tree.body:
            words = isinstance(node, ast.Expr) or isinstance(node, ast.AnnAssign) and not node.value
            if not words or any(isinstance(n, ast.Call) for n in ast.walk(node)):
                return True
    return runs


def _cut_blocks(
    text: str, blocks: list[_Block], drop: Callable[[str], bool] = lambda body: True
) -> str:
    """``text`` with a line break for each of ``blocks`` whose body ``drop`` takes."""
    out, at = [], 0
    for start, end, _, body in blocks:
        if drop(body):
            out += [text[at:start], "\n"]
            at = end
    return "".join([*out, text[at:]])


def _prompted(
    text: str,
    known: frozenset[str] | None,
    tick: Callable[[], None] = lambda: None,
    words: frozenset[str] = frozenset(),
) -> list[tuple[str, Any]]:
    """Calls in the prompted-tool formats agent frameworks read from plain text: ReAct, Qwen-Agent,
    JSON calls among prose (smolagents, LangChain action/action_input), Functionary, YAML, Python
    calls in code blocks (smolagents, Gemma's ``tool_code``) and on their own lines. These hit
    ordinary prose, so with ``known`` a call counts only under a name the request knows (see
    :func:`_listed`); in code only an unqualified name or a ``functions.``/``tools.`` one."""

    def ok(name: str) -> bool:
        return _norm(name) not in _FINAL and (known is None or _listed(name, known))

    @functools.lru_cache(maxsize=4096)  # long code repeats its names
    def code_ok(name: str) -> bool:
        head, dot, _ = name.rpartition(".")
        # "return (x)" calls nothing, in Python or in another language.
        unqualified = (not dot or head.casefold() in _CODE_NS) and not keyword.iskeyword(name)
        return unqualified and known is not None and ok(name) and _norm(name) not in _BUILTINS

    def value_ok(name: str) -> bool:  # the tool as a value: `f = run_shell`
        return code_ok(name) and _norm(name) not in words

    prose = bool(_FENCE_LINE.sub("", _outside_fences(text)).strip())
    out: list[tuple[str, Any]] = []
    # Each reader runs only when its marker is in the text, and ticks per match (the check's
    # timeout stops it there): prose with none of them costs a few substring scans.
    for m in _FUNCTIONARY.finditer(text) if ">>>" in text else ():
        tick()
        if m.group(1) != "all" and ok(m.group(1)):
            v = _json(text, m.end())[0]
            out.append((m.group(1), v if isinstance(v, dict) else _UNPARSED))
    if known is not None and ":" in text:
        # Read by no strict parser here: unreadable arguments, so even an allowed tool is denied.
        for m in _YAML_CALL.finditer(text):
            tick()
            if ok(m.group(1)):
                out.append((m.group(1), _UNPARSED))
    for m in _QWEN.finditer(text) if "\u273f" in text else ():
        tick()
        if ok(m.group(1)):
            v = _json(text, m.end())[0]
            out.append(
                (m.group(1), v if isinstance(v, dict) and not isinstance(v, _Dup) else _UNPARSED)
            )
    inputs = list(_REACT_INPUT.finditer(text)) if ":" in text or "\uff1a" in text else []
    marks = [i.start() for i in inputs]
    last_brace = text.rfind("{")
    for h in _REACT_HEAD.finditer(text) if marks else ():
        tick()
        k = bisect.bisect_left(marks, h.end())
        if k == len(marks):
            continue
        if marks[k] - h.end() > _REACT_GAP:
            # LlamaIndex reads any gap: past the bound, a call by the head's name, unreadable.
            far = _REACT_NAME.match(text, h.end())
            if far is not None and ok(far.group(1)):
                out.append((far.group(1), _UNPARSED))
            continue
        gap = text[h.end() : marks[k]]
        nm = _REACT_NAME.match(gap)
        if len(out) > MAX_OPENERS:
            break
        if nm is None or not ok(nm.group(1)):
            continue
        rest = text[inputs[k].end() : inputs[k].end() + _WINDOW]
        # LangChain looks up the whole name; LlamaIndex its first word, only with a {...} input.
        one = not gap[nm.end() :].strip().strip("\"'`*").strip()
        if not (one or "{" in rest or last_brace > inputs[k].end()):
            continue
        brace = rest.find("{")
        args: Any = _UNPARSED
        if brace >= 0 and not rest[:brace].strip().strip("\"'`*"):
            v, end = _json(rest, brace)
            # LlamaIndex reads to the LAST "}": a second object after it is another reading.
            if isinstance(v, dict) and not isinstance(v, _Dup) and "}" not in rest[end:]:
                args = v
        out.append((nm.group(1), args))
    # JSON calls: smolagents reads the first "{" to the last "}"; other clients decode from any
    # "{" (several calls in a row, one nested in another object); each fenced block alone.
    first, last = text.find("{"), text.rfind("}")
    blobs = [(text[first : last + 1], 0, -1)] if 0 <= first < last else []
    # Up to one past the bound, found by str.find (not a Python loop over every character).
    starts: list[int] = []
    i = first
    while i >= 0 and len(starts) <= _JSON_STARTS:
        starts.append(i)
        i = text.find("{", i + 1)
    # Each start in a bounded window (a start may sit in every object of a large answer).
    # Without a token the window's end may cut in two (true, -1.5, an escape): _CUT, not an error.
    blobs += [(text[i : i + _WINDOW].rstrip(_TOKEN), 0, i) for i in starts[:_JSON_STARTS]]
    blobs += [(b, 4 * b.startswith("json"), -1) for b in _FENCE_PAIR.findall(text)[:MAX_OPENERS]]
    inside = -1  # the end of the last object read as calls: its inner objects are its own
    unread = starts[_JSON_STARTS] if len(starts) > _JSON_STARTS else len(text)
    broken: set[int] = set()  # where an object starts that strict JSON does not read
    for blob, at, pos in blobs:
        if 0 <= pos < inside:
            continue
        tick()
        value, end = _json(blob, at)
        calls = [c for c in _object_calls(value, known) if ok(c[0])]
        if calls and pos >= 0:
            inside = pos + end
        out += calls
        if pos >= 0 and (value is _DEEP or value is _CUT and pos + _WINDOW < len(text)):
            unread = min(unread, pos)  # nested too deep, or longer than the window
        elif pos >= 0 and not isinstance(value, dict):
            broken.add(pos)
        if len(out) > MAX_OPENERS:
            break
    if unread < len(text) and known is not None:
        # From the first object not read: a known name under a call's name key may be a call
        # there, also when either is written with JSON's \u escapes.
        tail = _JSON_ESCAPE.sub(lambda e: chr(int(e.group(1), 16)), text[unread:])
        if any(ok(m.group(1)) for m in _ANY_NAME_KEY.finditer(tail)):
            out.append(_BROKEN)
    if (broken or unread < len(text)) and known is not None and len(out) <= MAX_OPENERS:
        out += _lenient_calls(text, starts, broken, unread, known, words, tick)
    # Python: every call of a code block an agent runs, by its syntax tree; a ```tool_code```
    # block any name (unless it is an example among prose), else a known one.
    # Distinct calls, hashed: past MAX_OPENERS distinct ones the caller refuses, so stop there
    # (counting repeats would stop before a later denied call).
    uniq: dict[str, tuple[str, Any]] = {}

    def add(calls: list[tuple[str, Any]]) -> bool:
        for c in calls:
            uniq.setdefault(_canon(c), c)
        return len(uniq) > MAX_OPENERS

    read: set[tuple[str, bool, bool]] = set()

    def code(src: str, every: bool = False, lines: bool = True) -> bool:
        tick()
        if src.lstrip("\r\n")[:1] in (" ", "\t"):
            src = textwrap.dedent(src)  # an indented block, as clients take it out
        src = src.strip()  # blanks around a copy must not change how the block is read
        key = (src, every, lines)
        if key in read:  # one block found by two patterns
            return False
        read.add(key)
        return add(_code_calls(src, code_ok, value_ok, every, lines, tick))

    if add(out):
        return list(uniq.values())[: MAX_OPENERS + 1]
    fenced = _fenced(text)
    for _, _, info, body in fenced:
        tick()
        lang = info.strip().casefold()
        if lang in _PY_LANGS or _PY_PREFIX.match(lang):
            gemma = lang == "tool_code" and (known is None or not prose)
            if code(body, gemma):
                return list(uniq.values())[: MAX_OPENERS + 1]
    at, seen = 0, 0
    py_blocks: list[str] = []
    while (opener := _ANY_FENCE.search(text, at)) is not None:
        lang = opener.group(1).strip().casefold()
        close = _FENCE_CLOSE.search(text, opener.end() - 1)
        if close is None:
            break
        at = close.end()
        if not (lang in _PY_LANGS or _PY_PREFIX.match(lang)):
            continue
        seen += 1
        if seen > _ANY_FENCE_MAX:
            # More blocks than are read (and joined): unreadable, for a client that runs code.
            if known is not None:
                add([_BROKEN])
            break
        py_blocks.append(text[opener.end() : close.start()])
        if code(py_blocks[-1]):
            return list(uniq.values())[: MAX_OPENERS + 1]
    tag_blocks: list[str] = []
    for _, _, _, body in _tagged(text):
        tag_blocks.append(body)
        if code(body):
            return list(uniq.values())[: MAX_OPENERS + 1]
    # smolagents runs its blocks as one program (<code> ones, else the ```py ones, joined): a
    # string opened in one block and closed in the next hides a call from each alone.
    programs = [tag_blocks, py_blocks]
    for _, _, tag, body in (
        _open_blocks(text, tick, tag_blocks, py_blocks) if known is not None else ()
    ):
        if code(body, lines=False):
            return list(uniq.values())[: MAX_OPENERS + 1]
        programs.append([*(tag_blocks if tag in _CODE_TAGS else py_blocks), body])
    for blocks in programs:
        if len(blocks) > 1:
            if code(_joined(blocks), lines=False):
                return list(uniq.values())[: MAX_OPENERS + 1]
    # A whole answer that parses as Python (smolagents runs it): one tree, so an alias on one
    # line (or statement) and its call on the next are read together. On one line only a "("
    # can call it ("status=ok" is an answer).
    whole = known is not None and ("(" in text or "=" in text and "\n" in text.strip())
    if whole and code(text, lines=False):
        return list(uniq.values())[: MAX_OPENERS + 1]
    # Bare lines outside fences (REPL prompts stripped): each that holds a known call.
    if known is not None:
        for line in _cut_blocks(text, fenced).splitlines():
            line = re.sub(r"^\s*(?:>>>|\.\.\.)?\s*", "", line)
            if any(code_ok(c.group(1)) for c in _CALLED.finditer(line)):
                if code(line, lines=False):
                    break  # refused by the caller
    return list(uniq.values())[: MAX_OPENERS + 1]


# A lenient reading of one JSON object that strict JSON refuses (JSON5, single quotes, comments, a
# trailing comma, cut off). By its raw text: braces, a name key with its value, an arguments key.
_LOOSE_KEYS = re.compile(
    rf"""[{{}}]|(?<![\w$])(?:({"|".join(_NAME_KEYS)})|{"|".join(_ARG_KEYS)})"""
    # Quotes escaped once too often, and a colon left out between two strings, as JSON repair reads.
    r"""\\*+["'`\u201c\u201d]?(?:\s*+:|(?<=["'])\s*+(?=["']))"""
    r"""(?(1)\s*+\\*+(["'`\u201c]?)([^"'`\u201d\n,{}]{1,128}))"""
)
# What may hold a fence in an object: a string that is a value (group 1; else it is a key's or a
# closing quote), a comment (group 2, and the end of one).
_HOLDER = re.compile(r"""((?:(?<=["'])[:,]|[:,]\s|\[)\s*+)?(?<!\\)["']|((?<![\w*.])/\*)|\*/""")
_LINE_COMMENT = re.compile(r"(?<!:)//")
# A string that holds escaped JSON is data: "{\"name\": ...}" (to its closing quote, over lines
# only if it is an object or a list, or "payload={...}", or a command's option, python -c "...";
# a shell's $(jq . <<< "$Q") may be in it), '{\"name\": ...}'.
_JSON_TEXT = re.compile(
    r"""(?<!\\)(?:"(?:\w++=)?\s*+[\[{](?:\$\([^(){}\[\]]*+\)|[^"\\]|\\.)*+(?<=[\]}\n])"|"""
    r"""'\s*+[\[{](?:[^'\\]|\\.)*+(?<=[\]}\n])'"""
    r"""|(?<!\S)--?[a-zA-Z][\w-]{0,31}+[ =]"(?:\$\([^(){}\[\]]*+\)|[^"\\]|\\.)*+"(?!\w)"""
    r"""|"(?:[^"\\\n]|\\.)*+")""",
    re.S,
)
# By its tokens: a string (to its line's end if unclosed), a comment, punctuation, a bare word.
_LOOSE_TOKEN = re.compile(
    r""""(?:[^"\\\n]|\\.)*+"?|'(?:[^'\\\n]|\\.)*+'?|`(?:[^`\\\n]|\\.)*+`?"""
    r"""|/\*(?:.*?\*/|.*)|//[^\n\r\u2028\u2029]*+|\#[^\n]*+|[{}\[\]:,]|[^\s{}\[\]:,"'`/]++|/""",
    re.S,
)
_LOOSE_ESCAPE = re.compile(
    r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|U([0-9a-fA-F]{8})|([0-7]{1,3}))"
)
# Escapes with braces of their own, read in one string at a time (JavaScript's, Python's).
_LOOSE_BRACED = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|N\{([^{}]{1,128})\})")
_LOOSE_JOIN = re.compile(r"\\[\n\r\u2028\u2029]")  # a string that goes on on the next line
_LOOSE_PREFIX = re.compile(r"\(*[bfru]{1,2}", re.I)  # of a Python string
_LOOSE_QUOTES = "\"'`()+\u201c\u201d\u2018\u2019"
# A comment (from the last "/*" before its end), and what else may stand in or around a string.
_LOOSE_COMMENT = re.compile(r"/\*(?:[^*/]|\*(?!/)|/(?!\*))*+\*/")
_LOOSE_LINE = re.compile(r"(?://|\#)[^\n]*+")
_LOOSE_PREFIXED = re.compile(r"(?<!\w)[bfru]{1,2}(?=[\"'])", re.I)
_LOOSE_FILL = re.compile(r"[\\\"'`()+\u201c\u201d\u2018\u2019]|(?<!\w)\s|\s(?!\w)")
_LOOSE_PAIR = re.compile(rf"(?:{'|'.join(_NAME_KEYS)}):([^{{}}\[\]:,]{{1,128}})")
_LOOSE_NEAR = 4096  # characters read from an object the token pass has skipped
# Arguments a text about the format leaves out: {"name": "shell", "arguments": {...}}.
_LEFT_OUT = re.compile(r"\s*+(?:\{\s*+(?:\.{3}|\u2026)\s*+\}|(?:\.{3}|\u2026)\s*+[,}])")
_JSON_LANGS = frozenset({"", "json", "json5", "jsonc", "tool_call", "tool_code"})
# Languages an object in a block is code of, not a call (another tag, "xml", "action", may hold one).
_CODE_LANGS = frozenset(
    "bash c c++ console cpp cs csharp css dart dockerfile docker elixir go golang diff graphql groovy hcl "
    "html java javascript javascriptreact js jsx kotlin kt less lua makefile mdx mjs nix node patch perl php powershell ps1 "
    "py py3 python python3 pycon r rb ruby rs rust scala scss sh shell sql svelte swift terraform tf "
    "toml ts tsx typescript typescriptreact vue yaml yml zig zsh".split()
)
# The language in an info string: js, js:src/a.js, js{1,3}, {.js}, typescript,ignore.
_INFO_LANG = re.compile(r"\s*+(?:\{\s*+\.?)?([a-z0-9+#]*+)", re.I)
# A block whose whole body is an object or a list, whatever its tag: comments may come first.
_OBJECT_BODY = re.compile(r"(?:\s|//[^\n]*+|\#[^\n]*+|/\*(?:[^*]|\*(?!/))*+\*/)*+[\[{]")


def _unescape(m: re.Match[str]) -> str:
    digits = m.group(1) or m.group(2) or m.group(3)
    code = int(digits, 16) if digits else int(m.group(4), 8)
    ch = chr(code) if code <= sys.maxunicode else ""
    return ch if ch.isalnum() or ch in ("_", "-", ".", " ") else m.group()  # no new brace or quote


def _unbrace(m: re.Match[str]) -> str:
    try:
        return chr(int(m.group(1), 16)) if m.group(1) else unicodedata.lookup(m.group(2))
    except (KeyError, ValueError, OverflowError):
        return m.group()


def _loose_word(tokens: list[str]) -> str:
    """What the strings or words between two punctuation marks spell: adjacent strings joined,
    without quotes, parentheses and the prefix of a Python string (``u'run_shell'``)."""
    out = []
    for i, tok in enumerate(tokens):
        if "\\" in tok:
            tok = _LOOSE_JOIN.sub("", tok)
        if tokens[i + 1 : i + 2] and tokens[i + 1][0] in "\"'" and _LOOSE_PREFIX.fullmatch(tok):
            continue
        out.append(_LOOSE_BRACED.sub(_unbrace, tok.strip(_LOOSE_QUOTES)))
    return "".join(out)


def _loose_names(text: str) -> Iterator[str]:
    """What stands under a name key in ``text``, by its punctuation alone: with its comments, without
    them, and without line comments too (a "//" or "/*" may be in a string); a letter before a
    string may be its prefix or a string of its own."""
    bare = _LOOSE_COMMENT.sub("", text)
    for view in dict.fromkeys((text, bare, _LOOSE_LINE.sub("", bare))):
        for one in dict.fromkeys((view, _LOOSE_PREFIXED.sub("", view))):
            for m in _LOOSE_PAIR.finditer(_LOOSE_FILL.sub("", one)):
                yield m.group(1)


def _lenient_calls(
    text: str,
    starts: list[int],
    broken: set[int],
    unread: int,
    known: frozenset[str],
    words: frozenset[str],
    tick: Callable[[], None],
) -> list[tuple[str, Any]]:
    """The calls among the ``broken`` objects, and those from ``unread`` on (one of ``starts``, or
    the end of the text), which strict JSON was not tried on: each with a known name under a name key and an
    arguments key, which a lenient client reads (unreadable, so denied). Two passes over the
    text, not one per object: braces as they stand, and by tokens (a brace or an apostrophe in a
    string or a comment misleads the first, one in the prose before the object the second, so
    that one starts again in each fenced block, and for a while at each object it skipped). Code
    of another language is not read, unless the whole block is the object. A word of the system
    text's prose (``words``) counts only quoted, and in no block of another language."""
    at_unread = bisect.bisect_left(starts, unread)
    text = text.replace("\ufeff", " ")  # white space in JavaScript and JSON5, not in a regex
    if "\\" in text:
        text = text.replace("\\\r\n", "\\\n")
        text = _LOOSE_ESCAPE.sub(_unescape, text)  # keeps every "{", so their order
        places = [m.start() for m in itertools.islice(re.finditer("{", text), len(starts))]
        broken = {places[bisect.bisect_left(starts, at)] for at in broken}
        unread = places[at_unread] if at_unread < len(places) else len(text)
    broken = broken.union(m.start() for m in re.compile("{").finditer(text, unread))
    first = min(broken)
    out: dict[tuple[str, Any], None] = {}
    blocks = _fenced(text)
    begins = [b[0] for b in blocks]
    fenced = [True] * len(blocks)
    other = [b[2].strip().casefold() not in _JSON_LANGS for b in blocks]
    code = [
        m is not None and m.group(1).casefold() in _CODE_LANGS and not _OBJECT_BODY.match(b[3])
        for b in blocks
        for m in [_INFO_LANG.match(b[2])]
    ]

    def inside(at: int, which: list[bool]) -> bool:
        k = bisect.bisect_right(begins, at) - 1
        return k >= 0 and at < blocks[k][1] and which[k]

    # Per block, where the strings and comments start that are open at its fence.
    held: list[list[int]] = []
    opened = {"'": -1, '"': -1, "/": -1}
    marks = _HOLDER.finditer(text)
    mark = next(marks, None) if blocks else None
    for begin in begins:
        while mark and mark.end() <= begin:
            kind = "/" if "*" in mark.group() else mark.group()[-1]
            opened[kind] = mark.end() if mark.group(1) or mark.group(2) else -1
            mark = next(marks, None)
        line = _LINE_COMMENT.search(text, text.rfind("\n", 0, max(begin - 1, 0)) + 1, begin)
        held.append([p for p in (*opened.values(), line.end() if line else -1) if p >= 0])

    def foreign(at: int, key: int) -> bool:
        """A key in a block of code, or in a block that an object opened before it goes on into: a
        brace in the prose, then code or YAML. But not if the fence is in a string or a comment of
        that object."""
        if inside(at, fenced) or not inside(key, fenced):
            return inside(key, code)
        return all(p < at for p in held[bisect.bisect_right(begins, key) - 1])

    def in_string_of(at: int, brace: int) -> bool:  # one that holds the next fence too
        k = bisect.bisect_right(begins, brace)
        return k < len(held) and any(at < p <= brace for p in held[k])

    def call(at: int, name: str, quoted: bool) -> tuple[str, Any] | None:
        name = name.strip().rstrip("\\")  # of an escaped closing quote
        if "\\" in name:
            return _BROKEN  # an escape readers take differently
        norm = _norm(name)
        if norm in _FINAL or not (
            norm in known or not name.isascii() and " " not in name and _listed(name, known)
        ):
            return None
        if norm in words and (not quoted or inside(at, other)):
            return None
        return name, _UNPARSED

    data = [m.span() for m in _JSON_TEXT.finditer(text)] if "\\" in text else []

    def in_string(at: int) -> bool:
        k = bisect.bisect_right(data, (at, len(text))) - 1
        return k >= 0 and at < data[k][1]

    # Open objects: where each starts, the call it names, whether it has an arguments key.
    stack: list[tuple[int, list[tuple[str, Any]], list[bool]]] = []
    for m in _LOOSE_KEYS.finditer(text, first):
        if m.group() == "{":
            # In a string of an open object (a thought with `run() {`) it opens none of its own.
            same = stack and in_string_of(stack[-1][0], m.start())
            stack.append(stack[-1] if same else (m.start(), [], []))
        elif m.group() == "}":
            if stack:
                stack.pop()
        elif stack and stack[-1][0] in broken and not foreign(stack[-1][0], m.start()):
            at, names, args = stack[-1]
            if "\\" in m.group().partition(":")[0] and in_string(m.start()):  # an escaped key
                continue
            if m.group(1) is None:
                args += [] if _LEFT_OUT.match(text, m.end()) else [True]
            elif found := call(at, m.group(3), bool(m.group(2))):
                names.append(found)
            if args:
                out.update(dict.fromkeys(names))
                names.clear()
            if len(out) > MAX_OPENERS:
                return list(out)  # refused by the caller
    seen: set[int] = set()  # where the token pass saw an object start

    def read(pos: int, stop: int) -> int:
        """Reads the object at ``pos`` by its tokens, up to ``stop``. Returns where it ends."""
        tick()
        seen.add(pos)
        stack: list[tuple[int, list[tuple[str, Any]], list[bool]]] = [(pos, [], [])]
        last: list[str] = []  # the strings or words since the last punctuation
        key = ""
        for m in _LOOSE_TOKEN.finditer(text, pos + 1, stop):
            tok, end = m.group(), m.end()
            if tok.startswith(("//", "/*", "#")):
                continue
            if tok not in "{}[]:,":
                last.append(tok)
                continue
            at, names, args = stack[-1]
            here = at in broken and not foreign(at, m.start())
            if tok == ":":
                key = _loose_word(last).replace("\\", "") if here else ""
                if key in _ARG_KEYS and not _LEFT_OUT.match(text, end):
                    args.append(True)
            else:
                if here and key in _NAME_KEYS and last:
                    quoted = any(x[0] in "\"'`\u201c\u2018" for x in last)
                    if found := call(at, _loose_word(last), quoted):
                        names.append(found)
                key = ""
            last = []
            if args:
                out.update(dict.fromkeys(names))
                names.clear()
            if len(out) > MAX_OPENERS:
                break
            if tok == "{":
                seen.add(m.start())
                stack.append((m.start(), [], []))
            elif tok == "}":
                stack.pop()
                if not stack:
                    return end
        return stop

    order = sorted(broken)
    for start, stop in [(first, len(text)), *((b[0], b[1]) for b in blocks)]:
        k = bisect.bisect_left(order, start)
        while k < len(order) and order[k] < stop and len(out) <= MAX_OPENERS:
            k = bisect.bisect_left(order, read(order[k], stop))
    near = 0
    for at in order:
        if at not in seen and len(out) <= MAX_OPENERS:
            near += 1
            if near > 2 * _JSON_STARTS:
                # Too many to read one by one: a known name under a name key is refused.
                tick()
                rest, begin = [], at
                for block, skip in zip(blocks, code, strict=True):
                    if skip and block[1] > begin:
                        rest.append(text[begin : block[0]])
                        begin = block[1]
                rest.append(text[begin:])
                if any(call(at, n, True) for n in _loose_names(",".join(rest))):
                    out[_BROKEN] = None
                break
            read(at, min(at + _LOOSE_NEAR, len(text)))
    return list(out)


def _object_calls(v: Any, known: frozenset[str] | None) -> list[tuple[str, Any]]:
    """A JSON object (or each object of a list) as a call: ``name`` with ``arguments`` or
    ``parameters``, or, with a known name, any pair of :data:`_NAME_KEYS` and
    :data:`_ARG_KEYS` (LangChain's ``action``/``action_input``, Command R's ``tool_name``)."""
    out: list[tuple[str, Any]] = []
    for item in (v if isinstance(v, list) else [v])[: MAX_OPENERS + 1]:
        if not isinstance(item, dict):
            continue
        dup = isinstance(item, _Dup)
        std = isinstance(item.get("name"), str) and {"arguments", "parameters"} & item.keys()
        keys = ("name",) if std else _NAME_KEYS if known is not None else ()
        name = next((item[k] for k in keys if isinstance(item.get(k), str)), None)
        given = [item[k] for k in _ARG_KEYS if k in item]
        if name is not None and given and known is not None:
            # Clients read one name key or another: a known tool under a key that is not the one
            # judged here is refused.
            names = [item[k] for k in _NAME_KEYS if isinstance(item.get(k), str)]
            if any(_norm(n) != _norm(name) and _listed(n, known) for n in names):
                out.append(_BROKEN)
                continue
        if name is None or not given or not std and not _listed(name, known or frozenset()):
            continue
        # Keys that differ: clients read one or another (see _json_calls), so refused.
        args = given[0] if all(_canon(g) == _canon(given[0]) for g in given) else _UNPARSED
        out.append((name, item if dup else args))
    return out


def _code_calls(
    src: str,
    ok: Callable[[str], bool],
    value_ok: Callable[[str], bool],
    every: bool,
    lines: bool = True,
    tick: Callable[[], None] = lambda: None,
    plain: bool = False,
    part: bool = False,
) -> list[tuple[str, Any]]:
    """The distinct calls in Python ``src`` (each ``ast.Call`` of a name ``ok`` takes, or of any
    name with ``every``; a use that is not a call, of a name ``value_ok`` takes), arguments read
    when they are keyword literals. Source of more than :data:`_PY_MAX` tokens is parsed some
    statements at a time (:func:`_pieces`). Source that does not parse is read as a notebook, a
    session or a newer Python would (:func:`_views`; ``plain``: it is such a view), then without
    the statements that do not parse (``lines``; see :func:`_readable`; ``part``: it is the rest),
    and a call whose arguments do not close is unreadable."""
    out: dict[str, tuple[str, Any]] = {}
    calls: Iterable[tuple[str, Any]]
    long = len(src) > _PY_MAX
    module = _MODULE_HINT.search(src) is not None
    namespace = module or _NAMESPACE_HINT.search(src) is not None
    flat = src if src.isascii() else unicodedata.normalize("NFKC", src)  # as Python reads names
    flow = _FLOW_HINT.search(flat) is not None

    @functools.lru_cache(maxsize=1)
    def apart() -> bool:  # a piece read apart does not show an alias another one makes
        return flow and _may_alias(flat)

    def view(text: str, lines: bool, part: bool = False) -> bool:
        for c in _code_calls(text, ok, value_ok, every, lines, tick, True, part):
            out.setdefault(_canon(c), c)
        return len(out) > MAX_OPENERS

    try:
        if not plain and _IN.search(src):
            raise SyntaxError
        # What a parse costs is its tokens: one long string or comment is cheap to read.
        dense = long and sum(1 for _ in _PY_TOKEN.finditer(src)) > _PY_MAX
        for piece, big in _pieces(src, tick) if dense else [(src.strip(), False)]:
            tick()
            if big:
                calls = [_BROKEN] if every else _names(piece, ok, value_ok, apart())
            else:
                known = _Names(ok, value_ok, every, flow, dense and apart(), part)
                calls = _tree_calls(ast.parse(piece), known, module, namespace, tick)
            for c in calls:
                out.setdefault(_canon(c), c)
                if len(out) > MAX_OPENERS:
                    return list(out.values())  # refused by the caller
        return list(out.values())
    except (RecursionError, MemoryError):
        # Too deep for this parser, maybe not for the one that runs it.
        return [*out.values(), *([_BROKEN] if every else _names(src, ok, value_ok, apart()))]
    except (SyntaxError, ValueError, tokenize.TokenError):
        src = src.replace("\r\n", "\n").replace("\r", "\n")
    if not plain and (views := _views(src)):
        for text, last in views:
            if view(text, lines and last):
                break
        return list(out.values())
    if lines and "\n" in src.strip():
        whole, flat, heads = _readable(src, ok, value_ok, tick)
        for name in heads:
            out.setdefault(_canon((name, _UNPARSED)), (name, _UNPARSED))
        view(whole if _parses(whole) else flat, False, True)
        return list(out.values())
    # A line that opens a call and does not close it: its arguments run on to later lines.
    head = _CALL_START.match(src)
    if head and src.count("(") > src.count(")") and ok(head.group(1)):
        return [*out.values(), (head.group(1), _UNPARSED)]
    return list(out.values())


def _views(src: str) -> list[tuple[str, bool]]:
    """What a client that takes more than this parser runs for ``src``, if that is another text:
    without the prompts of a session (also only its prompted lines: the rest is output), in this
    parser's syntax, without a notebook's own lines. The flag: no later view is of the same text."""
    texts = [src]
    if _SESSION.search(src):
        texts = [_PROMPT.sub("", src)]
        if _SESSION.match(src):
            rows = (_PROMPT.subn("", row) for row in src.split("\n"))
            texts.append("\n".join(row for row, n in rows if n))
    out: list[tuple[str, bool]] = []
    for text in dict.fromkeys(texts):
        text = _EXCEPT.sub(r"\1 (\2):", text)
        text = _LAZY.sub(r"\1", _TEMPLATE.sub(r"f\1\2", text))
        notebook = _TIMED.sub(_timed_line, text)
        notebook = _HELP.sub(r"\1pass", _MAGIC.sub(_shell_line, notebook))
        notebook = _AUTOCALL.sub(r"\1\2(0)", notebook)
        if notebook != text:
            out.append((text, False))
        out.append((notebook, True))
    return [] if out == [(src, True)] else out


def _timed_line(m: re.Match[str]) -> str:
    """What a timing magic runs: the line after its options. Which of them take a value depends on
    the magic (``-s cumulative``), so a word after one is its value when the line is Python only
    without it. Such a word that could be code is kept by its names."""
    line = rest = m.group(1) or ""
    kept = ""
    for _ in range(_OPTIONS_MAX):
        if _parses(rest):
            return kept + rest
        value = _OPTION_VALUE.match(rest)
        if value is None:
            return line
        if "(" in value.group() or "[" in value.group():
            names = [n for n in _IDENT.findall(value.group()) if not keyword.iskeyword(n)]
            kept += f"({', '.join(names)}); " if names else ""
        after = _OPTIONS.match(rest, value.end())
        end = after.end() if after else value.end()
        more = rest[value.end() : end].strip()
        rest = rest[end:]
        if not more:  # no other option: what is left is the code, or nothing is
            return kept + rest if rest and _parses(rest) else line
    return "eval(_)"  # too many to read: refused


def _shell_line(m: re.Match[str]) -> str:
    """A notebook's shell line or magic as Python: what it is assigned to, and the Python in its
    braces (``!echo {f()}``)."""
    parts = [p for p in _BRACED.findall(m.group(3)) if "(" in p and _parses(f"({p})")]
    return f"{m.group(1)}{m.group(2)}({''.join(f'({p}),' for p in parts)})"


def _parses(src: str) -> bool:
    """Whether ``src`` is Python and short enough to parse at once."""
    if len(src) > _PY_MAX and sum(1 for _ in _PY_TOKEN.finditer(src)) > _PY_MAX:
        return False
    try:
        ast.parse(src)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return True


def _statement(text: str) -> str:
    """One statement, clause or opening line of a block as Python that parses alone, or ""."""
    if _parses(text):
        return text
    word = _WORD.match(text)
    before, after = _CLAUSES.get(word.group(1) if word else "", ("", "\n pass"))
    if text.startswith("@"):
        after = "\ndef _(): pass"
    elif ":" not in text:
        return ""
    for whole in (before + text + after, before + text):
        if _parses(whole):
            return whole
    return ""


def _statements(src: str) -> Iterator[tuple[str, bool]]:
    """``src`` cut at the line ends no bracket or string is open at, each part with whether its
    brackets pair up."""
    begin = depth = 0
    paired = True
    for m in _STATEMENT.finditer(src):
        tok = m.group()
        if tok in "([{":
            depth += 1
        elif tok in ")]}":
            paired = paired and depth > 0
            depth = max(depth - 1, 0)
        elif tok == "\n" and (not depth or m.group(1)):
            yield src[begin : m.start()], paired and not depth
            begin, depth, paired = m.end(), 0, True
    yield src[begin:], paired and not depth


def _readable(
    src: str, ok: Callable[[str], bool], value_ok: Callable[[str], bool], tick: Callable[[], None]
) -> tuple[str, str, list[str]]:
    """Code that does not parse, without the statements that do not: as it stands, and as a flat
    list of statements (for one whose blocks no longer fit). A statement left out that may give
    the tools object another name, or a tool one that is called, is there as a call given the
    names in it. And the tools called in lines that do not close the call."""
    called = {m.group(1) for m in _CALLED_VALUE.finditer(src)} - _BUILTIN_NAMES
    whole: list[str] = []
    flat: list[str] = []
    heads: list[str] = []
    level = ""  # the indentation of the last line kept
    opened = False  # it opens a block
    statement = functools.lru_cache(maxsize=4096)(_statement)

    def left_out(text: str) -> str:
        code = "\n".join(_NO_CODE.sub("0", row) for row in text.split("\n"))
        names = [n for n in dict.fromkeys(_IDENT.findall(code)) if not keyword.iskeyword(n)]
        tools = {n for n in names if value_ok(n)}
        given = [n for n in names if n not in tools]
        at_hand = called.intersection(given).difference(_CALLED_VALUE.findall(code))
        if tools and at_hand and _BINDS.search(code):
            values = dict.fromkeys(_VALUE.findall(code))
            return ", ".join([*given, *(n for n in values if n in tools)])
        return ", ".join(given) if _FLOW_HINT.search(text) and _may_alias(text) else ""

    def keep(text: str, as_one: bool) -> bool:
        nonlocal level, opened
        body = text.lstrip(" \t\f")
        if not body.strip() or body.startswith("#"):
            return True
        indent = text[: len(text) - len(body)]
        tick()
        alone = statement(body)
        if not alone and not as_one:
            return False
        if alone:
            whole.append(text)
            flat.append(alone)
            level, opened = indent, alone != body and alone.endswith("pass")
            return True
        head = _CALL_START.match(body)
        if head and ok(head.group(1)) and ("\n" in body or body.count("(") > body.count(")")):
            heads.append(head.group(1))
        names = left_out(body)
        if opened and len(indent) > len(level):
            level = indent
        if names:
            flat.append(f"_({names})")
        if body.rstrip().endswith(":"):
            whole.append(f"{indent}if _({names}):")
            level, opened = indent, True
        elif names or opened:
            whole.append(f"{level}_({names})")
            opened = False
        return True

    for text, paired in _statements(src):
        if not keep(text, "\n" not in text or paired and not _OTHER_CODE.search(text)):
            for row in text.split("\n"):
                keep(row, True)
    return "\n".join(whole), "\n".join(flat), heads


def _may_alias(src: str) -> bool:
    """Whether Python that is not read as one tree may give the tools object another name."""
    lines, on = [], False
    for line in src.splitlines():
        if _NO_CODE_LINE.match(line) and not on:
            continue
        # A string over several lines would take what follows it for a string: read as it stands.
        if not on and '"""' not in line and "'''" not in line:
            line = _NO_CODE.sub("0", line)
        lines.append(line)
        on = line.endswith("\\")
    return _TOOLS_ALIAS.search("\n".join(lines)) is not None


def _pieces(src: str, tick: Callable[[], None]) -> Iterator[tuple[str, bool]]:
    """Python ``src`` cut between top-level statements into pieces of about half of
    :data:`_PY_MAX` tokens, each with whether it is longer than :data:`_PY_MAX` (one statement
    that long). Raises as the tokenizer does where ``src`` is not Python.
    shortcut: a variable assigned in one piece is not known as one in the next, so its name
    counts as the tool's there; carry the names over if long scripts get withheld for it."""
    src = src.strip().replace("\r\n", "\n").replace("\r", "\n")  # as ast.parse reads them
    rows = list(io.StringIO(src))  # cut at "\n" only, as offsets below count
    offsets = [0, *itertools.accumulate(map(len, rows))]
    feed = iter(rows)

    def readline() -> str:
        tick()
        return next(feed, "")

    begin = count = depth = indent = 0
    first = ""  # the first token of the line being read, "" before it
    block = False  # a ":" outside brackets in it: what follows a ";" may be its body
    may_cut = decorated = False
    for tok in tokenize.generate_tokens(readline):
        count += 1
        if tok.type == tokenize.INDENT:
            indent += 1
        elif tok.type == tokenize.DEDENT:
            indent -= 1
        elif tok.type == tokenize.NEWLINE:
            decorated, first, block, may_cut = first == "@", "", False, True
        elif tok.type not in (tokenize.NL, tokenize.COMMENT):
            whole = may_cut and not indent and not decorated and tok.string not in _PY_CLAUSES
            if whole and count > _PY_MAX // 2:
                at = offsets[tok.start[0] - 1] + tok.start[1]
                yield src[begin:at], count > _PY_MAX
                begin, count = at, 0
            first = first or tok.string
            may_cut = False
            if tok.type == tokenize.OP:
                depth += (tok.string in "([{") - (tok.string in ")]}")
                block = block or tok.string == ":" and not depth
                may_cut = tok.string == ";" and not block
    yield src[begin:], count > _PY_MAX


def _names(
    src: str, ok: Callable[[str], bool], value_ok: Callable[[str], bool], aliased: bool
) -> list[tuple[str, Any]]:
    """Python too long or too deep to parse: each name in it that ``ok`` takes (not in a string
    or a comment; with ``aliased`` also each attribute ``value_ok`` takes) is an unreadable
    call, and code that looks names up is unreadable markup."""
    words: dict[str, None] = {}
    last = ["", ""]
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.NAME:
                words[f"{last[0]}.{tok.string}" if last[1] == "." else tok.string] = None
                if aliased and last[1] == "." and value_ok(tok.string):
                    words[tok.string] = None
            if tok.type in (tokenize.NAME, tokenize.OP):
                last = [last[1], tok.string]
    except (tokenize.TokenError, SyntaxError, ValueError):
        words = dict.fromkeys(_IDENT.findall(src))
    if words.keys() & (_LOOKUP | _NAMESPACES) or _MODULE_HINT.search(src):
        return [_BROKEN]
    return [(w, _UNPARSED) for w in words if ok(w)][: MAX_OPENERS + 1]


class _Names(NamedTuple):
    """Which names count in a piece of code (see :func:`_code_calls`)."""

    ok: Callable[[str], bool]  # called
    value_ok: Callable[[str], bool]  # used in another way
    every: bool  # any name called
    flow: bool  # the code may name a tools object, or rename a lookup function (_FLOW_HINT)
    aliased: bool  # any object may be the tools (a piece of code read without the rest)
    part: bool  # statements are left out: no name is sure to be bound


def _tree_calls(
    tree: ast.Module, known: _Names, module: bool, namespace: bool, tick: Callable[[], None]
) -> Iterator[tuple[str, Any]]:
    """The calls in one parsed piece of code (see :func:`_code_calls`). ``module`` and
    ``namespace``: the code reaches a module's names through an object (_MODULE_HINT), or
    holds a namespace."""
    ok, value_ok = known.ok, known.value_ok
    called: set[int] = set()  # the func nodes of calls (ast.walk visits a call before its func)
    # Computed for the first name that needs it.
    nodes = list(ast.walk(tree))
    bound = functools.lru_cache(maxsize=1)(
        lambda: (set(), set()) if known.part else _variables(tree, nodes, tick)
    )
    aliased = known.aliased
    flow = _Flow(tree, nodes, bound, ok, value_ok, tick) if known.flow else None
    hot = flow.holds(_TOOLS) if flow else frozenset[int]()
    lookups = flow.holds(*_LOOKUP) if flow else frozenset[int]()
    keys = flow.holds(_KEYS) if hot and flow else frozenset[int]()
    same = flow.same if flow else set[str]()
    module = module or _reaches_main(nodes) or flow is not None and flow.main
    namespace = namespace or module or aliased
    taken: set[str] = set()  # tools taken as a value: each is reported once

    def on_tools(node: ast.expr, key: str) -> bool:
        """An object that may hold the tools under ``key``."""
        if id(node) in hot or not aliased:
            return id(node) in hot and not (flow and flow.own_method(node, key, hot))
        root = _root(node)
        return root is None or root.id.casefold() not in _CODE_NS or id(root) not in bound()[0]

    for node in nodes:
        if isinstance(node, ast.Call):
            called.add(id(node.func))
        if isinstance(node, ast.Import | ast.ImportFrom):
            yield from _renamed(node, value_ok)
        # A tool taken as a value (f = run_shell, [run_shell][0], lambda: run_shell,
        # getattr(tools, "run_shell")) can be called under another name: unreadable.
        ref = None
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            ref = node.id
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            ref = f"{node.value.id}.{node.attr}"
        if isinstance(node, ast.Attribute) and module and ok(node.attr):
            # __import__("__main__").run_shell(...), sys.modules[...].run_shell(...): called or not
            yield node.attr, _UNPARSED
        elif flow or aliased:
            # t = tools; t.run_shell(...), tools.shell.run_shell(...), tools["run_shell"](...).
            # tools.run_shell(...) itself is read below.
            key, held = _member(node)
            direct = isinstance(held, ast.Name) and held.id.casefold() in _CODE_NS
            if held is not None and value_ok(key) and on_tools(held, key):
                if not (direct and isinstance(node, ast.Attribute)):
                    yield key, _UNPARSED
            elif hot:
                yield from _taken(node, hot, keys, same, value_ok)
        if ref is not None and ref not in taken and id(node) not in called and value_ok(ref):
            if id(node) not in bound()[0]:
                taken.add(ref)
                yield ref, _UNPARSED
        yield from _looked_up(node, known, namespace, hot, lookups)
        if not isinstance(node, ast.Call):
            continue
        name = node.func.id if isinstance(node.func, ast.Name) else None
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            name = f"{node.func.value.id}.{node.func.attr}"
        if name is not None and (known.every or ok(name)):
            # A variable, or a member of a library's module: from re import search; search(...).
            var = node.func.value if isinstance(node.func, ast.Attribute) else node.func
            if not known.every and not aliased and id(var) in bound()[0] and id(var) not in hot:
                if var is node.func or flow and _tail(var) in flow.library:
                    continue
            # A plain word of the system text is the function the code defined by that name.
            if not value_ok(name) and not known.every and id(node.func) in bound()[1]:
                continue
            tick()
            yield _read_call(name, node)


def _root(node: ast.AST) -> ast.Name | None:
    """The name an expression starts from (``sys`` in ``sys.modules["x"]``)."""
    while isinstance(node, ast.Attribute | ast.Subscript | ast.Call):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node if isinstance(node, ast.Name) else None


def _member(node: ast.AST) -> tuple[str, ast.expr | None]:
    """A member taken by a name the code writes, and the object: ``x.name``, ``x["name"]``,
    ``x.get("name")``."""
    if isinstance(node, ast.Attribute):
        return node.attr, node.value
    key: ast.expr | None = None
    held: ast.expr | None = None
    if isinstance(node, ast.Subscript):
        key, held = node.slice, node.value
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
        if node.func.attr in ("get", "pop", "__getitem__", "__getattribute__", "__getattr__"):
            key, held = node.args[0], node.func.value
    if isinstance(key, ast.Constant) and isinstance(key.value, str) and _KEY.fullmatch(key.value):
        return key.value, held
    return "", None


def _taken(
    node: ast.AST,
    hot: frozenset[int],
    keys: frozenset[int],
    same: set[str],
    value_ok: Callable[[str], bool],
) -> list[tuple[str, Any]]:
    """A member of the tools (``hot``) taken by a string that may be a tool's name (``keys``) or
    is put together from constants: ``tools[k]``, ``dict.get(tools, k)``, ``map(tools.get, [k])``,
    ``itemgetter(k)``, a ``match`` pattern. ``same``: other names of the tools object itself."""

    def built(key: ast.expr) -> bool:
        if not isinstance(key, ast.BinOp | ast.JoinedStr | ast.Call | ast.Subscript | ast.IfExp):
            return False
        inner = list(ast.walk(key))
        texts = any(isinstance(n, ast.Constant) and isinstance(n.value, str) for n in inner)
        return texts and not any(isinstance(n, ast.Name) and n.id not in _TEXT for n in inner)

    if isinstance(node, ast.Match) and id(node.subject) in hot:
        names: list[Any] = []
        for p in (p for case in node.cases for p in ast.walk(case.pattern)):
            if isinstance(p, ast.MatchClass):
                names += p.kwd_attrs
            elif isinstance(p, ast.MatchMapping):
                names += [k.value for k in p.keys if isinstance(k, ast.Constant)]
        return [(n, _UNPARSED) for n in names if isinstance(n, str) and value_ok(n)]
    given: list[ast.expr] = []
    if isinstance(node, ast.Subscript) and id(node.value) in hot:
        given = [node.slice]
    elif isinstance(node, ast.Call):
        args = [*node.args, *(k.value for k in node.keywords)]
        held = node.func.value if isinstance(node.func, ast.Attribute) else None
        name, passed = _tail(node.func), {_tail(a) for a in args}
        # Any method of the tools object itself, but not a tool's own call: tools.search(q="..."),
        # nor one that fills a list: tools.append(Tool(name="search")).
        own = isinstance(held, ast.Name) and _same(held.id, same) and id(held) in hot
        own = own and name not in _FILLERS
        takes = name in _TAKERS or passed & (_TAKERS | {"getattr"})
        if (
            name in _GETTERS
            or own
            and not value_ok(name)
            or takes
            and any(id(x) in hot for x in (held, *args))
        ):
            given = args
        elif isinstance(node.func, ast.Call) and any(id(x) in hot for x in args):
            given = node.func.args  # getter(k)(tools), whatever the getter is called
    return [_BROKEN] if any(id(k) in keys or built(k) for k in given) else []


def _same(name: str, same: set[str]) -> bool:
    return name in same or name.casefold() in _CODE_NS


def _is_library(module: str) -> bool:
    """A standard module, not one that reaches the code's own names (:data:`_MODULES`), or one of
    :data:`_LIBRARIES`."""
    root = module.partition(".")[0]
    return root in _LIBRARIES or root in sys.stdlib_module_names and root not in _MODULES


def _holds_tools(path: str) -> bool:
    """A module that may hold the client's tools, by its name: ``tools``, ``agent.tools``,
    ``my_tools``, not a library's."""
    words = {w for part in re.split(r"[.:]", path.casefold()) for w in part.split("_")}
    return not _CODE_NS.isdisjoint(words) and not _is_library(path)


def _renamed(
    node: ast.Import | ast.ImportFrom, value_ok: Callable[[str], bool]
) -> list[tuple[str, Any]]:
    """A tool imported under another name (``from tools import run_shell as r``): a call of that
    name is not seen as one. ``from re import search as s`` is no tool."""
    module = "." if isinstance(node, ast.ImportFrom) and node.level else ""
    out: list[tuple[str, Any]] = []
    if isinstance(node, ast.ImportFrom) and node.module:
        module += node.module
        if _holds_tools(module):  # a module per tool: from tools.run_shell import main
            out += [(part, _UNPARSED) for part in node.module.split(".") if value_ok(part)]
    for a in node.names:
        name = a.name.rpartition(".")[2]
        if a.asname not in (None, name) and value_ok(name) and not _is_library(module or a.name):
            out.append((name, _UNPARSED))
    return out


def _reaches_main(nodes: list[ast.AST]) -> bool:
    """Whether the code names its own module to look it up: ``import_module("__main__")``,
    ``modules["__main__"]``, ``sys`` or its ``modules`` under another name. Not ``if __name__ ==
    "__main__"``, nor ``runpy``'s ``run_name``."""
    plain: set[int] = set()
    renamed = modules = False
    for node in nodes:  # a node before its children
        if isinstance(node, ast.Compare):
            for side in (node.left, *node.comparators):
                plain.update(map(id, (side, *getattr(side, "elts", ()))))
        elif isinstance(node, ast.keyword) and node.arg == "run_name":
            plain.add(id(node.value))
        elif isinstance(node, ast.Constant):
            if node.value == "__main__" and id(node) not in plain:
                return True
        elif isinstance(node, ast.ImportFrom) and node.module == "sys":
            if any(a.name in ("modules", "*") for a in node.names):
                return True
        elif isinstance(node, ast.Import):
            renamed = renamed or any(a.name == "sys" and a.asname for a in node.names)
        elif isinstance(node, ast.Attribute):
            modules = modules or node.attr == "modules"
    return renamed and modules


# No names of code. _KEYS: a string that is the name of a tool.
_TOOLS, _KEYS, _PARAMS, _RAISED = "<tools>", "<keys>", "<parameters>", "<raised>"
# Where a value goes from and to, by statement or clause.
_MOVES: dict[type[ast.AST], tuple[str, str]] = {
    ast.Assign: ("value", "targets"),
    ast.AnnAssign: ("value", "target"),
    ast.AugAssign: ("value", "target"),
    ast.NamedExpr: ("value", "target"),
    ast.For: ("iter", "target"),
    ast.AsyncFor: ("iter", "target"),
    ast.comprehension: ("iter", "target"),
    ast.withitem: ("context_expr", "optional_vars"),
}


def _tail(node: ast.AST) -> str:
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _called(node: ast.AST | None) -> str:
    """The plain name ``node`` calls, or ""."""
    return getattr(node.func, "id", "") if isinstance(node, ast.Call) else ""


def _stored(*targets: ast.AST | None) -> Iterator[str]:
    """The names that hold what is stored in ``targets``: ``x``, ``t`` of ``self.t``, ``d`` of
    ``d["k"]``."""
    todo = list(targets)
    while todo:
        t = todo.pop()
        if isinstance(t, ast.Name | ast.Attribute):
            yield _tail(t)
        elif isinstance(t, ast.Subscript | ast.Starred):
            todo.append(t.value)
        elif isinstance(t, ast.Tuple | ast.List):
            todo += t.elts


class _Flow:
    """Which expressions of a piece of code may hold an object (the tools, ``eval``), by name:
    a graph from each name (a variable's or a member's) to the names a statement using it stores
    in. No order, scope or type is followed, so a name that ever holds it always may. An object
    given to a call may reach every parameter the code declares, the call's receiver and its
    other arguments, but for a file the code opened or a library's module. One pass over the code
    and one over the graph."""

    def __init__(
        self,
        tree: ast.Module,
        nodes: list[ast.AST],
        bound: Callable[[], tuple[set[int], set[int]]],
        ok: Callable[[str], bool],
        value_ok: Callable[[str], bool],
        tick: Callable[[], None],
    ) -> None:
        self.nodes, self.bound, self.ok, self.tick = nodes, bound, ok, tick
        self.value_ok = value_ok
        self.edges: dict[str | int, list[str | int]] = {}
        self.texts: dict[str | int, str | int] = {}  # str(x), and where it goes (_KEYS only)
        self.own: set[str] = set()  # the code's modules that may hold the tools as a member
        self.builtins = False  # the code names the builtins module
        self.names: set[str] = set()  # every name the code binds
        self.made: Counter[str] = Counter()  # those it does not import, how many times
        self.opened: Counter[str] = Counter()  # those bound to open(...), how many times
        self.modules: set[str] = set()  # libraries imported as a whole
        self.members: set[str] = set()  # names imported in another way
        self.library: set[str] = set()  # names imported from libraries only
        # What a method with a tool's name is given goes to its object: (object, method) by call.
        self.fed: dict[str | int, tuple[str, str]] = {}
        self.direct: set[str | int] = set()  # what the tools reach in another way
        self.feeds: dict[str, set[str]] = {}  # the methods that gave an object the tools
        self.same: set[str] = set()  # other names of the tools object itself: t = tools
        self.path = False  # a string that may be the tools' module
        self.tools: set[int] = set()  # calls that import the tools
        for node in nodes:
            self._declare(node)
        files = {n for n, times in self.opened.items() if times == self.made[n]} - self.names
        self.modules -= self.members | self.made.keys()
        self.library -= self.made.keys()
        self.names.update(self.made)
        self.files = set() if "open" in self.names else files
        calls: list[tuple[ast.Call, int]] = []
        # A node, and the statement, call or definition it is read for (0: none).
        todo: list[tuple[ast.AST, int]] = [(tree, 0)]
        while todo:
            node, site = todo.pop()
            if (name := self._name(node)) is not None:
                self._link(name, site)
            if isinstance(node, ast.Call):
                tick()
                calls.append((node, site))
            todo += self._parts(node, site)
        importers = self._reach("import_module")
        self.main = False  # import_module(__name__)
        for call, site in calls:
            if not importers.isdisjoint(_stored(call.func)):
                for arg in (*call.args, *(k.value for k in call.keywords)):
                    fixed = isinstance(arg, ast.Constant)
                    if self._module(arg) if fixed else self.path:
                        self._link(_TOOLS, site)
                        self.tools.add(id(call))
                    self.main = self.main or _tail(arg) == "__name__"

    def _link(self, a: str | int, *to: str | int) -> None:
        if a != 0:
            self.edges.setdefault(a, []).extend(b for b in to if b != 0)

    @staticmethod
    def _module(node: ast.AST) -> bool:
        """A string that is the path of a module that may hold the tools."""
        text = node.value if isinstance(node, ast.Constant) else None
        return isinstance(text, str) and len(text) <= 128 and _holds_tools(text.lstrip("."))

    def _declare(self, node: ast.AST) -> None:
        if isinstance(node, ast.Import | ast.ImportFrom):
            source = ""
            if isinstance(node, ast.ImportFrom):
                source = "." * bool(node.level) + (node.module or "")
            for a in node.names:
                name = a.asname or (a.name if source else a.name.partition(".")[0])
                self.names.add(name)
                whole_library = not source and _is_library(a.name)
                (self.modules if whole_library else self.members).add(name)
                self.builtins = self.builtins or "builtins" in (source, a.name)
                if _is_library(source or a.name):
                    self.library.add(name)
                if source in ("builtins", "importlib"):
                    self._link(a.name, name)
                if _holds_tools(f"{source}.{a.name}" if source else a.name):
                    self._link(_TOOLS, name)
                    whole = not source and (a.asname or "." not in a.name)
                    if whole or a.name.casefold() in _CODE_NS:
                        self.same.add(name)
                elif not _is_library(source or a.name):
                    self.own.add(name)
        elif isinstance(node, ast.Assign | ast.AnnAssign | ast.NamedExpr):
            if isinstance(node.value, ast.Name) and _same(node.value.id, self.same):
                to = node.targets if isinstance(node, ast.Assign) else [node.target]
                self.same.update(t.id for t in to if isinstance(t, ast.Name))
            if _called(node.value) == "open":
                to = node.targets if isinstance(node, ast.Assign) else [node.target]
                self.opened.update(t.id for t in to if isinstance(t, ast.Name))
        elif isinstance(node, ast.withitem):
            if _called(node.context_expr) == "open" and isinstance(node.optional_vars, ast.Name):
                self.opened[node.optional_vars.id] += 1
        elif isinstance(node, ast.Name):
            self.builtins = self.builtins or node.id in ("builtins", "__builtins__")
            if not isinstance(node.ctx, ast.Load):
                self.made[node.id] += 1
        elif isinstance(node, ast.arg):
            self.made[node.arg] += 1
            self._link(_PARAMS, node.arg)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            self.made[node.name] += 1
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self.made[node.name] += 1
            self._link(_RAISED, node.name)
        elif isinstance(node, ast.MatchAs | ast.MatchStar) and node.name:
            self.made[node.name] += 1
        elif isinstance(node, ast.Constant):
            self.path = self.path or self._module(node)

    def _name(self, node: ast.AST) -> str | None:
        """The name ``node`` reads, :data:`_TOOLS` for the tools object itself."""
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            free = node.id.casefold() in _CODE_NS and id(node) not in self.bound()[0]
            return _TOOLS if free else node.id
        if isinstance(node, ast.Attribute):
            if node.attr in _CODE_NS and _tail(node.value) in self.own:
                return _TOOLS  # import agent; agent.tools
            # pandas has an eval of its own.
            return node.attr if self.builtins or node.attr not in _LOOKUP else None
        if self.builtins and isinstance(node, ast.Constant) and node.value in _LOOKUP:
            return str(node.value)  # getattr(builtins, "eval")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _KEYS if _KEY.fullmatch(node.value) and self.value_ok(node.value) else None
        return None

    def _inert(self, call: ast.Call) -> bool:
        name = call.func.id if isinstance(call.func, ast.Name) else ""
        return name in _INERT and name not in self.names

    def _result(self, call: ast.Call) -> bool:
        """Whether a call's result may be (a part of) the object called: not a tool's result,
        nor what a lookup function gives."""
        name = _tail(call.func)
        return name not in _LOOKUP and (name in self.made or not (name and self.ok(name)))

    def _given(self, call: ast.Call) -> Iterator[str]:
        """The receiver and the arguments of a call, which may keep what it is given."""
        func = call.func
        if not isinstance(func, ast.Attribute) or "setattr" in func.attr:
            yield from _stored(getattr(func, "value", None), *call.args)
            return
        # A file keeps text only (json.dump(result, fh)), a library's module nothing.
        yield from _stored(*(a for a in call.args if getattr(a, "id", "") not in self.files))
        held = func.value
        if isinstance(held, ast.Name) and (held.id in self.files or held.id in self.modules):
            return
        if isinstance(held, ast.Name | ast.Attribute) and self.value_ok(func.attr):
            self.fed[id(call)] = _tail(held), func.attr
        else:
            yield from _stored(held)

    def own_method(self, held: ast.expr, name: str, hot: frozenset[int]) -> bool:
        """Whether ``held`` may be the tools only because ``held.name(...)`` was given (what came
        from) them: then ``name`` is a method of its own (``index.search(result.text)``)."""
        inner = held.value if isinstance(held, ast.Attribute) else None
        if inner is None and not isinstance(held, ast.Name) or id(inner) in hot:
            return False
        var = _tail(held)
        fed = self.feeds.get(var) == {name} and var not in self.direct
        return fed and self._name(held) != _TOOLS

    def _parts(self, node: ast.AST, site: int) -> list[tuple[ast.AST, int]]:
        """What is in ``node``, each part with what it is read for, and where that goes."""
        here = id(node)
        if isinstance(node, ast.Call):
            if not self._inert(node):
                self._link(here, site, _PARAMS, *self._given(node))
            elif _tail(node.func) in _TEXT:
                self.texts[here] = site
            if (
                _tail(node.func) == "getattr"
                and _tail(node.args[0] if node.args else node) in self.own
            ):
                if any(self._module(a) for a in node.args[1:]):  # getattr(agent, "tools")
                    self._link(_TOOLS, site)
                    self.tools.add(here)
            args = [(a, here) for a in (*node.args, *node.keywords)]
            return [(node.func, site if self._result(node) else 0), *args]
        if move := _MOVES.get(type(node)):
            value, targets = getattr(node, move[0]), getattr(node, move[1])
            self._link(here, site, *_stored(*(targets if isinstance(targets, list) else [targets])))
            return [(c, here if c is value else site) for c in ast.iter_child_nodes(node)]
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            self._link(here, site, node.name)
            site = here
        elif isinstance(node, ast.arguments):
            params = [*node.posonlyargs, *node.args, *node.kwonlyargs]
            self._link(here, site, *(p.arg for p in params))
            site = here
        elif isinstance(node, ast.Raise):
            self._link(here, site, _RAISED)
            site = here
        elif isinstance(node, ast.Match):
            self._link(here, site)
            for part in (p for case in node.cases for p in ast.walk(case.pattern)):
                name = getattr(part, "rest" if isinstance(part, ast.MatchMapping) else "name", None)
                self._link(here, name or 0)
            return [(node.subject, here), *((c, site) for c in node.cases)]
        return [(c, site) for c in ast.iter_child_nodes(node) if not isinstance(c, _LEAVES[1:])]

    def _reach(self, *seeds: str) -> set[str | int]:
        found: set[str | int] = set(seeds)
        todo: list[str | int] = list(seeds)
        while todo:
            a = todo.pop()
            text = [self.texts[a]] if _KEYS in seeds and self.texts.get(a) else []
            fed = [self.fed[a][0]] if a in self.fed else []
            for b in (*self.edges.get(a, ()), *text, *fed):
                if b not in found:
                    found.add(b)
                    todo.append(b)
        return found

    def holds(self, *seeds: str) -> frozenset[int]:
        """The expressions (their ids) that may hold what is under the names ``seeds``."""
        if not self.edges.keys() & set(seeds):
            return frozenset()
        self.tick()
        names = self._reach(*seeds)
        hot = set(self.tools) if _TOOLS in seeds else set()
        if _TOOLS in seeds:
            self.direct = {b for a in names for b in self.edges.get(a, ())}
            for var, method in (self.fed[a] for a in names if a in self.fed):
                self.feeds.setdefault(var, set()).add(method)
        for node in reversed(self.nodes):  # a node after its children
            if isinstance(node, ast.stmt):
                continue
            if isinstance(node, ast.Call) and self._inert(node):
                if _KEYS not in seeds or _tail(node.func) not in _TEXT:
                    continue
            parts: Iterable[ast.AST] = ast.iter_child_nodes(node)
            if isinstance(node, ast.Call) and not self._result(node):
                parts = [*node.args, *node.keywords]
            if self._name(node) in names or any(id(c) in hot for c in parts):
                hot.add(id(node))
        return frozenset(hot)


def _looked_up(
    node: ast.AST, known: _Names, namespace: bool, hot: frozenset[int], lookups: frozenset[int]
) -> list[tuple[str, Any]]:
    """A tool named by a string: ``getattr(tools, "run_shell")``, ``globals()["run_shell"]``,
    ``eval("run_shell")``, ``exec("run_shell(...)")``. A name built at run time there
    (``globals()["run_" + "shell"]``, ``eval(code)``) cannot be read: unreadable markup; so is
    ``getattr``/``__dict__`` on a module or tools object, or in code that holds a namespace
    (``namespace``: globals(), frames, ``__import__``). ``hot``: the expressions that may hold
    the tools; ``lookups``: those that may be ``eval`` or another lookup function."""
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in _LOOKUP | _NAMESPACES:
            return _renamed_lookup(node, known, lookups)
    held: ast.AST | None = node.args[0] if isinstance(node, ast.Call) and node.args else None
    at = node.value if isinstance(node, ast.Subscript) else node
    if isinstance(at, ast.Attribute) and at.attr == "__dict__":
        held = at.value
    namespace = namespace or id(held) in hot
    keys: list[ast.expr] = []
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _LOOKUP:
        keys = node.args[1:2] if node.func.id == "getattr" else node.args[:1]
    elif isinstance(node, ast.Subscript):
        base = node.value
        if isinstance(base, ast.Call) and isinstance(base.func, ast.Name):
            keys = [node.slice] if base.func.id in _NAMESPACES else []
        elif isinstance(base, ast.Attribute) and base.attr == "__dict__":
            keys = [node.slice] if namespace or _receiver(base.value) in _MODULES | _CODE_NS else []
    out: list[tuple[str, Any]] = []
    if (
        isinstance(node, ast.Name)
        and node.id in _NAMESPACES - {"vars"}
        or isinstance(node, ast.Attribute)
        and (
            node.attr in _NAMESPACE_ATTRS
            or node.attr == "__dict__"
            and (namespace or _receiver(node.value) in _MODULES | _CODE_NS)
        )
        or isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "vars"
        and not node.args
    ):
        return [_BROKEN]
    for key in keys:
        if not isinstance(key, ast.Constant):
            # getattr(obj, name) is everyday code; on a module, tools or a namespace it is not.
            getattr_ = isinstance(node, ast.Call) and getattr(node.func, "id", "") == "getattr"
            on = _receiver(node.args[0]) if getattr_ and isinstance(node, ast.Call) else ""
            out += [_BROKEN] if not getattr_ or namespace or on in _MODULES | _CODE_NS else []
        elif isinstance(key.value, str | bytes):
            src = key.value
            if isinstance(src, bytes):
                if b"coding" in src:
                    return [_BROKEN]  # exec reads them in the encoding they name
                src = src.decode("utf-8", "replace")
            # A string run as code may call a tool; getattr(args, "data") only takes a value.
            by = _tail(node.func) if isinstance(node, ast.Call) else "getattr"
            run = by != "getattr"
            ok = known.ok if run else known.value_ok
            words = _IDENT.findall(src)
            out += [(w, _UNPARSED) for w in words if ok(w)][:MAX_OPENERS]
            # eval("tools"), exec("import tools as t"): the object, under names not followed.
            if run and by != "__import__" and any(map(_holds_tools, words)):
                out.append(_BROKEN)
    return out


def _renamed_lookup(
    node: ast.Call, known: _Names, lookups: frozenset[int]
) -> list[tuple[str, Any]]:
    """A tool named by a string in a call of a lookup function under another name (``e = eval``,
    ``builtins.eval``: which argument names it is not known), or of ``attrgetter`` and the like."""
    renamed = id(node.func) in lookups
    if not renamed and not (known.flow and _tail(node.func) in _GETTERS):
        return []
    args = [*node.args, *(k.value for k in node.keywords)]
    given = [a.value for a in args if isinstance(a, ast.Constant)]
    texts = [g.decode("latin-1") if isinstance(g, bytes) else g for g in given]
    coded = any(isinstance(g, bytes) and b"coding" in g for g in given)
    if renamed and (coded or args and not any(isinstance(t, str) for t in texts)):
        return [_BROKEN]  # a name or code built at run time
    ok = known.ok if renamed else known.value_ok
    words = [w for t in texts if isinstance(t, str) for w in _IDENT.findall(t)]
    if renamed and any(map(_holds_tools, words)):
        return [_BROKEN]  # e("tools")
    return [(w, _UNPARSED) for w in words if ok(w)][:MAX_OPENERS]


def _receiver(node: ast.AST) -> str:
    root = _root(node)
    return root.id if root is not None else ""


_Bound = set[tuple[str, bool]]  # names, each with whether a value (not a def or class) binds it


def _targets(*targets: ast.AST | None) -> _Bound:
    """The names an assignment to ``targets`` binds."""
    nodes = [n for t in targets if t is not None for n in ast.walk(t)]
    return {(n.id, True) for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}


def _tested(test: ast.expr) -> _Bound:
    """What ``if (x := f()):`` binds, also under ``not`` or left of a comparison."""
    while isinstance(test, ast.UnaryOp | ast.Compare):
        test = test.operand if isinstance(test, ast.UnaryOp) else test.left
    return _targets(test.target) if isinstance(test, ast.NamedExpr) else set()


def _bindings(
    nodes: list[ast.AST], tick: Callable[[], None]
) -> tuple[dict[int, _Bound], dict[int, _Bound]]:
    """By statement, the names bound for sure once it has run (none for one that never runs to
    its end), and for a ``try`` those bound once its body has. A branch, loop or ``with`` body
    that may not run, or not to its end, binds none. The last statement of a block may share its
    set with what holds the block (read those of the others only), so a long ``elif`` chain
    costs its length, not that times the names its last branch binds."""
    after: dict[int, _Bound] = {}
    tried: dict[int, _Bound] = {}
    ends: set[int] = set()

    def block(body: list[ast.stmt]) -> _Bound | None:  # None: it does not run to its end
        if any(id(x) in ends for x in body):
            return None
        if len(body) == 1:
            return after.get(id(body[0]), set())
        return {n for x in body for n in after.get(id(x), ())}

    for node in reversed(nodes):  # a node after its children
        names: _Bound = set()
        ways: list[_Bound | None] = [set()]
        if isinstance(node, ast.Return | ast.Raise | ast.Continue | ast.Break):
            ways = [None]
        elif isinstance(node, ast.Assign):
            names = _targets(*node.targets)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            names = _targets(node.target)
        elif isinstance(node, ast.Import | ast.ImportFrom):
            # Another module's name may be the tool itself (from my_tools import run_shell).
            source = node.module or "" if isinstance(node, ast.ImportFrom) else ""
            if not (isinstance(node, ast.ImportFrom) and node.level):
                for a in node.names:
                    if _is_library(source or a.name):
                        own = a.name if source else a.name.partition(".")[0]
                        names.add((a.asname or own, True))
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names = {(node.name, False)}
        elif isinstance(node, ast.With | ast.AsyncWith):
            # The first manager may swallow an error of the rest.
            first = node.items[0].optional_vars
            names = _targets(first) if isinstance(first, ast.Name) else set()
        elif isinstance(node, ast.While):
            names = _tested(node.test)
        elif isinstance(node, ast.If):
            names = _tested(node.test)
            ways = [block(node.body), block(node.orelse)]
        elif isinstance(node, ast.Try | ast.TryStar):
            body = block(node.body)
            tried[id(node)] = body or set()
            rest = block(node.orelse)
            ways = [None if body is None or rest is None else body | rest]
            ways += [block(h.body) for h in node.handlers]
            last = block(node.finalbody)
            names = last or set()
            ways = [None] if last is None else ways
        else:
            continue
        tick()
        run = [w for w in ways if w is not None]
        if run:
            sure = run[0] if len(run) == 1 else set.intersection(*run)
            sure |= names  # in place: nothing else reads a shared set again
            after[id(node)] = sure
        else:
            ends.add(id(node))
    return after, tried


_LEAVES = (ast.Constant, ast.expr_context, ast.operator, ast.unaryop, ast.cmpop, ast.boolop)


def _variables(
    tree: ast.Module, every: list[ast.AST], tick: Callable[[], None]
) -> tuple[set[int], set[int]]:
    """The ``ast.Name`` loads that read a variable of the code, not the tool of that name: after
    a statement that binds it for sure (see :func:`_bindings`) in the same or an outer block, a
    ``for`` target in its loop body, a parameter in its function (or lambda) body, a ``with`` or
    ``except`` name in its body, a comprehension variable in its comprehension. A binding that
    may not run, or not yet, leaves the tool under its name. Defaults, decorators, annotations
    and loop and comprehension sources are read outside, as Python runs them. The second set
    also holds the loads of a function or class the code defines, which not every runner puts
    before its tools (smolagents does not). ``every``: the nodes of ``tree``."""
    values: set[int] = set()
    own: set[int] = set()
    # del takes a variable back: the name may reach the tool again. A name a function declares
    # global or nonlocal is the module's (or outer) binding. An except name is gone after it.
    # An import from a module that is no library may bring the tool back: the names it lists, or,
    # for a star one, any bound before it (wherever, if it is in a loop or a branch).
    never: set[str] = set()
    gone: set[str] = set()
    star = (0, 0)
    top = set(map(id, tree.body))
    for x in every:
        if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Del):
            never.add(x.id)
        elif isinstance(x, ast.Global | ast.Nonlocal):
            never.update(x.names)
        elif isinstance(x, ast.ExceptHandler) and x.name:
            gone.add(x.name)
        elif isinstance(x, ast.Import | ast.ImportFrom):
            source = ""
            if isinstance(x, ast.ImportFrom):
                source = "." * bool(x.level) + (x.module or "")
            for item in x.names:
                if _is_library(source or item.name):
                    continue
                if item.name == "*":
                    star = max(star, (x.lineno, x.col_offset) if id(x) in top else (sys.maxsize, 0))
                never.add(item.asname or item.name.partition(".")[0])
    defs = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    for y in every if star > (0, 0) else ():
        if isinstance(y, (ast.Name, ast.alias, *defs)) and (y.lineno, y.col_offset) < star:
            if isinstance(y, ast.Name):
                never.update([y.id] if isinstance(y.ctx, ast.Store) else [])
            else:
                never.add(getattr(y, "asname", None) or y.name.partition(".")[0])
    after, tried = _bindings(every, tick)
    bound: dict[tuple[str, bool], int] = {}  # how many open scopes bind each name
    trail: list[tuple[str, bool]] = []
    marks: list[int] = []

    def kept(names: _Bound) -> _Bound:
        return {n for n in names if n[0] not in never and n[0] not in gone}

    def nodes(cls: bool, *parts: ast.AST | None) -> list[tuple[str, Any, bool]]:
        return [("node", p, cls) for p in parts if p is not None]

    def scope(names: _Bound, cls: bool, *parts: Any) -> list[tuple[str, Any, bool]]:
        read = [("body" if isinstance(p, list) else "node", p, cls) for p in parts]
        return [("open", () if cls else names, cls), *read, ("close", (), cls)]

    # The steps left, the next one last: open a scope with names, bind names in it, close it, read
    # a list of statements or a node. The flag: in a class body, whose methods do not see its
    # names, so it binds none.
    todo: list[tuple[str, Any, bool]] = [("body", tree.body, False)]
    while todo:
        step, x, cls = todo.pop()
        new: list[tuple[str, Any, bool]] = []
        if step in ("open", "bind"):
            if step == "open":
                marks.append(len(trail))
            for name in x:
                bound[name] = bound.get(name, 0) + 1
                trail.append(name)
        elif step == "close":
            mark = marks.pop()
            for name in trail[mark:]:
                bound[name] -= 1
            del trail[mark:]
        elif step == "body":
            tick()
            for stmt in x:
                new.append(("node", stmt, cls))
                if stmt is x[-1]:
                    break  # nothing after it reads what it binds
                if not cls and (names := kept(after.get(id(stmt), set()))):
                    new.append(("bind", names, cls))
            new = [("open", (), cls), *new, ("close", (), cls)]
        elif isinstance(x, ast.Name):
            if isinstance(x.ctx, ast.Load):
                if bound.get((x.id, True)):
                    values.add(id(x))
                    own.add(id(x))
                elif bound.get((x.id, False)):
                    own.add(id(x))
        elif isinstance(x, ast.For | ast.AsyncFor):
            new = nodes(cls, x.target, x.iter)
            new += [*scope(kept(_targets(x.target)), cls, x.body), ("body", x.orelse, cls)]
        elif isinstance(x, ast.While | ast.If):
            new = [*nodes(cls, x.test), *scope(kept(_tested(x.test)), cls, x.body, x.orelse)]
        elif isinstance(x, ast.With | ast.AsyncWith):
            new = nodes(cls, *x.items)
            new += scope(kept(_targets(*(i.optional_vars for i in x.items))), cls, x.body)
        elif isinstance(x, ast.Try | ast.TryStar):
            new = [("body", x.body, cls), *scope(kept(tried[id(x)]), cls, x.orelse)]
            new += [*nodes(cls, *x.handlers), ("body", x.finalbody, cls)]
        elif isinstance(x, ast.ExceptHandler):
            here = {(x.name, True)} if x.name and x.name not in never else set()
            new = [*nodes(cls, x.type), *scope(here, cls, x.body)]
        elif isinstance(x, ast.match_case):
            new = [*nodes(cls, x.pattern, x.guard), ("body", x.body, cls)]
        elif isinstance(x, ast.ClassDef):
            new = [*nodes(cls, *x.decorator_list, *x.bases, *x.keywords), ("body", x.body, True)]
        elif isinstance(x, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            a = x.args
            params = [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg]
            new = nodes(cls, *a.defaults, *a.kw_defaults)
            new += nodes(cls, *(p.annotation for p in params if p is not None))
            here = {(p.arg, True) for p in params if p is not None}
            if not isinstance(x, ast.Lambda):
                new += nodes(cls, *x.decorator_list, x.returns)
                here |= set() if cls else {(x.name, False)}
            new += scope(kept(here), False, x.body)
        elif isinstance(x, ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp):
            new = nodes(cls, *(g.iter for g in x.generators))
            elts = [x.key, x.value] if isinstance(x, ast.DictComp) else [x.elt]
            names = kept(_targets(*(g.target for g in x.generators)))
            new += scope(names, False, *elts, *(c for g in x.generators for c in g.ifs))
        else:
            new = [("node", c, cls) for c in ast.iter_child_nodes(x) if not isinstance(c, _LEAVES)]
        todo += reversed(new)
    return values, own


def without_code(text: str) -> str:
    """``text`` without its Python code blocks (fences and ``<code>``/``<execute>`` tags whose
    body parses as Python and is not JSON): the calls left are written as calls, not as code."""

    def code(body: str) -> bool:
        try:
            json.loads(body)
            return False
        except ValueError:
            pass
        try:
            ast.parse(body.strip())
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
        return True

    text = _cut_blocks(text, _fenced(text), code)
    text = _cut_blocks(text, _tagged(text), code)
    return _cut_blocks(text, _open_blocks(text), code)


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


def _at(
    text: str,
    opener: str,
    i: int,
    names: frozenset[str] | None = None,
    declared: bool = False,
) -> list[tuple[str, Any]]:
    """The calls after one opener. Generic: JSON calls (one, a list, several in a row), a
    pythonic call list, or the parameter-tag XML many templates share. Anything else is
    refused (withheld), whatever format it is, unless the opener is a plain tag that prose
    names ("the <tool_call> and </tool_call> tags"): that is not a call."""
    if opener == "<|tool_call>":
        # Gemma 4's argument syntax is no JSON this reads: the call is named, its arguments not.
        head = _GEMMA4.match(text, i)
        return [(head.group(1), _UNPARSED) if head else _BROKEN]
    if opener.startswith(("<function=", "<invoke name=", "<steptml:invoke name=")):
        return _xml(text, opener, i, names)
    j = _ws(text, i)
    if _OPENERS.match(text, j):
        return []  # a wrapper (<tool_call><function=...>): the opener inside is read on its own
    tag = re.fullmatch(r"<([\w:]+)>", opener)
    # <tag> closes at </tag>, a "<|x_start|>" or "<|x_begin|>" token at "<|x_end|>".
    ended = re.sub(r"_(?:start|begin)\|>$", "_end|>", opener)
    closer = f"</{tag.group(1)}>" if tag else ended if ended != opener else ""
    k = text.find(closer, j, j + _WINDOW) if closer else -1
    if text.startswith(("[", "{"), j):
        calls = _json_run(text, i, closer)
        if calls and _BROKEN not in calls:
            return calls
        if not calls and _json(text, j)[0] is _CUT:
            # Cut off by the end of this view before any name (a part of an answer split
            # across blocks: the joined view holds the call). Any other string may be one.
            rest = _JSON_STR.sub(
                lambda s: "" if s.group(2) and s.group(1) in _CALL_KEYS else s.group(),
                text[j : j + _WINDOW],
            )
            if not any(c.isalnum() for c in rest):
                return []
        end = k if k >= 0 else len(text)
        # Head first, in the window: a head past it means a body _pythonic refuses anyway.
        head = _PY_HEAD.match(text, j, min(end, j + _WINDOW))
        py = _pythonic(text[j:end].strip(), listed=True) if head else None
        if py and _BROKEN not in py:
            return py
        # JSON after a plain tag that names no call ("{...}", a template's placeholders) is
        # prose, as the JSON reader (with Qwen-Agent's name fallback) finds no name in it.
        return calls or ([] if tag else [_BROKEN])
    if not (tag or opener.startswith("[TOOL_CALL")):
        return [_BROKEN]  # a special token (or "to=functions."): no prose writes one
    if _SHAPED.match(text, j):
        return [_BROKEN]
    if k < 0:
        return []
    # A closed tag whose body holds argument syntax, or is a bare tool name (GLM): a call.
    body = text[j:k].strip()
    # A known name counts; with no tools declared, so does any name filling the whole body.
    exact = text[i:k] == body and not declared
    bare = _BARE.fullmatch(body) is not None and (
        names is not None and _listed(body, names) or exact and _namey(body)
    )
    return [_BROKEN] if bare or _ARGISH.search(body) else []


def _xml(
    text: str, opener: str, i: int, names: frozenset[str] | None = None
) -> list[tuple[str, Any]]:
    """``<function=NAME>`` (Qwen3-Coder; ``{json}`` after it for Llama 3.1) or ``<invoke
    name="NAME">`` (MiniMax, Step3) with ``<parameter=K>`` / ``<parameter name="K">`` values
    to the closer. Read strictly: anything else in the body, or no closer, is unreadable."""
    ns = "" if opener == "<function=" else opener[1 : -len("invoke name=")]
    tag = "function" if opener == "<function=" else f"{ns}invoke"
    m = (_FUNCTION if opener == "<function=" else _INVOKE).match(text, i)
    if m is None:
        return [_BROKEN]  # a name no reading takes
    name = m.group(1)
    k = text.find(f"</{tag}>", m.end())
    wrapped = text[max(0, i - len(opener) - 64) : i - len(opener)].rstrip().endswith(">")
    # Nothing after the name (the end of a view) is a call, as 0.25.0 read it.
    tail = _ws(text, m.end()) < len(text)
    if k < 0 and tail and not wrapped and not _SHAPED.match(text, m.end()):
        # Prose naming the format ("write <function=NAME> then the arguments"), unless it names a
        # known tool or a parameter follows: vLLM reads an unclosed call to the end of the text.
        listed = names is not None and _listed(name, names)
        given = "<parameter=" if opener == "<function=" else f"<{ns}parameter name="
        if name == "NAME" or not listed and text.find(given, m.end()) < 0:
            return []
        if names is not None and not listed:
            return [(name, {})]  # as the closed form: denied by its name, an example in code
    if text.startswith("{", m.end()):  # <function=NAME>{json}</function>
        args, end = _json(text, m.end())
        ok = isinstance(args, dict) and not isinstance(args, _Dup) and _ws(text, end) == k
        return [(name, args if ok else _UNPARSED)]
    param = (
        _XML_FUNCTION_PARAM
        if opener == "<function="
        else re.compile(rf"""<{ns}parameter name=["']?([^"'>]{{1,128}})["']?\s*>""")
    )
    close = f"</{ns}parameter>"
    pairs: list[tuple[str, str]] = []
    pos = _ws(text, m.end())
    while k >= 0 and pos < k and (p := param.match(text, pos, k)) is not None:
        end = text.find(close, p.end(), k)
        if end < 0:
            break
        value = text[p.end() : end].removeprefix("\n").removesuffix("\n")
        if value != value.strip():
            return [(name, _UNPARSED)]  # readers strip values differently
        pairs.append((p.group(1), value))
        pos = _ws(text, end + len(close))
    if k < 0 or pos != k or len({n for n, _ in pairs}) != len(pairs):
        return [(name, _UNPARSED)]  # no closer, stray text, or a repeated parameter
    return [(name, _pairs(pairs))]


def _known_near(text: str, at: int, known: frozenset[str]) -> bool:
    """Whether unreadable markup at ``at`` may be a call to a known tool: a known name (or a
    look-alike, see :func:`_listed`) among the words after it, or an escape that could spell
    one, in a bounded window. Past the window the text is refused."""
    window = text[at : at + _WINDOW]
    if "\\" in window or len(text) > at + _WINDOW:
        return True
    for w in set(_WORD_END.split(window)):
        if _listed(w, known):
            return True
        # Kimi's call id (functions.NAME:0, or any text with ":0" at its end): _norm keeps what
        # follows the name, and clients cut the name at different separators, so each piece but
        # the namespace is tested. A look-alike counts in what may be an id, not in a link; an
        # ASCII piece that is no plain name ("user@example" of an address) only next to an index.
        alike = _CALL_INDEX.search(w) is not None or not w.isascii() and "://" not in w
        for p in {*_NAMESPACE.split(w)} - {"", *_CODE_NS}:
            if _listed(p, known) if alike else _norm(p) in known:
                return True
    return False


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


norm = _norm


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


def _is_cut(e: json.JSONDecodeError, text: str) -> bool:
    """Cut off by the end of the text (one view of a split answer): no client runs it."""
    return e.msg.startswith("Unterminated string") or e.pos >= len(text.rstrip())


def _json(text: str, i: int) -> tuple[Any, int]:
    """The JSON value at ``i`` (after whitespace) and its end, or ``(None, i)``. A value with a
    repeated key comes back as :class:`_Dup` (each object of a list), which a call keeps."""
    j = _ws(text, i)
    if len(text) - j > _WINDOW:
        # A decode error builds its message by counting newlines up to its position in the whole
        # text: per opener of a long answer that is a full scan. Read a window first; an error
        # well inside it is an error in the whole text too (JSON reads left to right).
        win = text[j : j + _WINDOW]
        try:
            value, end = _DECODER.raw_decode(win)
            return (_DEEP, i) if _too_deep(value) else (value, j + end)
        except json.JSONDecodeError as e:
            if e.pos < len(win) - 64 and not e.msg.startswith("Unterminated string"):
                return None, i
        except RecursionError:
            return _DEEP, i
        except ValueError:  # a repeated key: read below, on the whole text
            pass
    try:
        value, end = _DECODER.raw_decode(text, j)
        return (_DEEP, i) if _too_deep(value) else (value, end)
    except json.JSONDecodeError as e:
        return (_CUT if _is_cut(e, text) else None), i
    except ValueError:  # a repeated key (_unique_keys)
        pass
    except RecursionError:
        return _DEEP, i
    try:
        value, end = _LAST_WINS.raw_decode(text, j)
    except RecursionError:
        return _DEEP, i
    except json.JSONDecodeError as e:
        return (_CUT if _is_cut(e, text) else None), i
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
            args = (
                v.get("arguments", v.get("parameters", _UNPARSED)) if isinstance(v, dict) else None
            )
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
        first = json.loads(
            raw,
            object_pairs_hook=lambda pairs: dict(reversed(pairs)),
            strict=False,
            parse_int=_int,
        )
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
        out.append(_read_call(ast.unparse(call.func), call))
        if len(out) > MAX_OPENERS:
            break  # refused by the caller
    return out or None


def _read_call(name: str, call: ast.Call) -> tuple[str, Any]:
    """A Python call by its keyword literals, else as unreadable."""
    if call.args or any(k.arg is None for k in call.keywords):
        # vLLM's parser runs it by its keywords alone: positional, *a or **k is unreadable.
        return name, _UNPARSED
    try:
        # A value no literal reading takes (a variable, an f-string with a placeholder), or an int
        # past Python's digit limit for str (0x + 5000 digits): a lenient client may still run the
        # call, so its arguments are unreadable (denied).
        args = {k.arg: _jsonable(_py_value(k.value)) for k in call.keywords}
        _canon(args)
    except (ValueError, TypeError, SyntaxError, RecursionError):
        return name, _UNPARSED
    return name, args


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
