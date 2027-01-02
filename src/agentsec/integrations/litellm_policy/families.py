"""Model families and served models: which special tokens count on the model a request names."""

from __future__ import annotations

import contextvars
import json
import os
import re
import sys
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from typing import Any
from urllib.parse import urlsplit

_JSON_DEPTH = 4  # JSON inside JSON strings, decoded this deep

# fake_delimiter tokens by the families whose tokenizer reads them as a special token (named
# with their bars, brackets and "/" dropped; docs/LITELLM.md, Model-family delimiters). On
# another family's model, or a closed one, a token is plain text: a Llama stop list, a GPT-2
# pad token. A token not listed counts on every model. ChatML and <|endoftext|> also count on
# the families whose tokenizers were not checked for them (Phi, GLM): fail closed.
_TOKEN_FAMILIES: dict[str, frozenset[str]] = {}
for _family, _names in {
    "llama": "begin_of_text end_of_text start_header_id end_header_id eot_id eom_id python_tag "
    "header_start header_end eot eom python_start python_end inst",
    "gemma": "start_of_turn end_of_turn",
    "gpt-oss": "startoftext endoftext start end message channel call return constrain",
    "phi": "im_start im_end im_sep endoftext end tool tool_call tool_response system user "
    "assistant",
    "glm": "endoftext observation system user assistant",
    "kimi": "im_end im_user im_assistant im_system im_middle start_header_id end_header_id open "
    "close sep end_of_msg tool_calls_section_begin tool_calls_section_end tool_call_begin "
    "tool_call_argument_begin tool_call_end",
    "deepseek": "begin_of_sentence end_of_sentence eot user assistant tool_calls_begin "
    "tool_calls_end tool_call_begin tool_call_end tool_outputs_begin tool_outputs_end "
    "tool_output_begin tool_output_end tool_sep dsml",
    "mistral": "inst available_tools tool_results system_prompt tool_calls tool_content",
    "qwen": "im_start im_end endoftext",
    "hermes": "im_start im_end",  # Nous Hermes fine-tunes of Llama and Mistral write ChatML
}.items():
    for _name in _names.split():
        _TOKEN_FAMILIES[_name] = _TOKEN_FAMILIES.get(_name, frozenset()) | {_family}
# A family by a word in the served model's name (a deployment's, or the provider's model id).
_FAMILY_WORDS = {
    "gpt-oss": ("gpt-oss", "gpt_oss"),
    "llama": ("llama",),
    "gemma": ("gemma",),
    "kimi": ("kimi", "moonshot"),
    "deepseek": ("deepseek",),
    "glm": ("glm", "zai-org"),
    "phi": ("phi-", "phi3", "phi4"),
    "mistral": ("mistral", "devstral", "codestral", "magistral", "ministral", "mixtral"),
    "qwen": ("qwen", "qwq"),
    "hermes": ("hermes",),
    "closed": ("claude", "gpt-3", "gpt-4", "gpt-5", "gemini"),  # no listed token is special
}
# The families of the model a check is for; None (a model no word names) counts every token.
_SERVED: contextvars.ContextVar[frozenset[str] | None] = contextvars.ContextVar(
    "agentsec_served", default=None
)


# A closed model's name is believed only from its vendor's provider at the vendor's host: a
# self-hosted server named for an OpenAI model (vLLM --served-model-name gpt-4o, hosted_vllm/,
# openai/ with an api_base) may serve a ChatML model. Env: where LiteLLM moves the default host.
_CLOSED_HOSTS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "openai": ((".api.openai.com",), ("OPENAI_BASE_URL", "OPENAI_API_BASE")),
    "anthropic": ((".api.anthropic.com",), ("ANTHROPIC_API_BASE", "ANTHROPIC_BASE_URL")),
    "azure": ((".openai.azure.com", ".cognitiveservices.azure.com"), ("AZURE_API_BASE",)),
    "bedrock": ((".amazonaws.com",), ("AWS_BEDROCK_RUNTIME_ENDPOINT",)),
    "vertex_ai": ((".googleapis.com",), ()),
    "gemini": ((".googleapis.com",), ("GEMINI_API_BASE",)),
}


def _closed_host(params: Mapping[str, Any]) -> bool:
    """Whether a deployment (its ``model``, ``custom_llm_provider``, ``api_base``) is a closed
    vendor's own service, so a closed name there is a closed model."""
    model = str(params.get("model") or "").lower()
    provider = params.get("custom_llm_provider") or (
        model.split("/", 1)[0]
        if "/" in model
        else "anthropic"
        if "claude" in model
        else "vertex_ai"
        if "gemini" in model
        else "openai"
    )
    hosts, env = _CLOSED_HOSTS.get(str(provider), ((), ()))
    base = params.get("api_base") or getattr(sys.modules.get("litellm"), "api_base", None)
    base = base or next((os.environ[k] for k in env if os.environ.get(k)), None)
    if not hosts or not base:
        return bool(hosts)  # the vendor's default host, or not a closed vendor
    try:
        host = "." + (urlsplit(str(base)).hostname or "")
    except ValueError:
        return False
    return host.endswith(hosts)


def _families(models: Sequence[Any]) -> frozenset[str] | None:
    """The families of the served models: names, or deployments' ``litellm_params``."""
    out: set[str] = set()
    for served in models:
        params = served if isinstance(served, Mapping) else {"model": served}
        model = params.get("model")
        # The Ollama provider's name holds "llama"; the model it serves is what counts.
        low = model.lower().replace("ollama", "") if isinstance(model, str) else ""
        found = {f for f, words in _FAMILY_WORDS.items() if any(w in low for w in words)}
        if "closed" in found and not _closed_host(params):
            found.discard("closed")  # every token counts on an unknown server
        if not found:
            return None
        out |= found
    return frozenset(out) if out else None


def _served_models(data: Mapping[str, Any]) -> list[Any]:
    """The models a request's ``model`` names: its deployments' ``litellm_params`` when the
    proxy's router knows them (a group's name is the operator's alias), else the name itself."""
    model = data.get("model")
    router = getattr(sys.modules.get("litellm.proxy.proxy_server"), "llm_router", None)
    try:
        found = router.registry().deployments(model) if router and isinstance(model, str) else None
        models = [dict(d["litellm_params"]) for d in found or ()]
    except Exception:  # noqa: BLE001 - no router answer: the name alone
        models = []
    return models or [{"model": model, "api_base": data.get("api_base")}]


_MAPS = ("extra_body", "extra_headers", "headers")


def _without(entries: Mapping[str, Any] | None, names: set[str]) -> dict[str, Any]:
    return {k: v for k, v in (entries or {}).items() if k.lower() not in names}


def operator_maps(kwargs: Mapping[str, Any]) -> dict[str, Any]:
    """What one deployment's call must send for the maps its operator configured: LiteLLM lets a
    request's ``extra_body``, ``extra_headers`` or ``headers``, even an empty one, replace the whole
    map of the deployment and of the router's ``default_litellm_params``. Here the request's entries
    are added to the operator's (the deployment's over the router's), which win where both set a
    name; a header's name counts in both header maps. Raises if the router does not know the deployment (fail closed)."""
    info = kwargs.get("model_info")
    # A caller's own provider key gets a deployment id of its own, which the router cannot look up.
    ident = (info.get("original_model_id") or info.get("id")) if isinstance(info, Mapping) else None
    router = getattr(sys.modules.get("litellm.proxy.proxy_server"), "llm_router", None)
    if router is None or ident is None or not any(k in kwargs for k in _MAPS):
        return {}  # not a deployment of the proxy, or no map to check
    deployment = router.registry().deployment_dict(ident)
    if deployment is None:
        raise RuntimeError("agentsec: the deployment is not in LiteLLM's router")
    defaults = router.settings().default_litellm_params or {}
    ours: dict[str, dict[str, Any]] = {}
    for key in _MAPS:
        own = deployment["litellm_params"].get(key) or {}
        ours[key] = {**_without(defaults.get(key), {n.lower() for n in own}), **own}
    headers = {n.lower() for key in ("extra_headers", "headers") for n in ours[key]}
    out: dict[str, Any] = {}
    for key in _MAPS:
        names = {n.lower() for n in ours[key]} if key == "extra_body" else headers
        if key in kwargs and names:
            out[key] = {**_without(kwargs[key], names), **ours[key]}
    return out


_WORD = re.compile(r"[\w.-]{1,128}")
# The ASCII in a word of a script that puts no space around a name, or a suffix on it (Chinese,
# Japanese, Korean). Not next to a Latin letter ("r\u00e9sum\u00e9").
_LATIN = r"\u00aa-\u024f\u0300-\u036f\u1e00-\u1eff"
_ASCII_WORD = re.compile(rf"(?<![A-Za-z0-9_.\-{_LATIN}])[A-Za-z0-9_.-]{{1,128}}+(?![{_LATIN}])")
# Where a system text writes a word as a tool's name, not as a word of a sentence. Linear: each
# run is bounded or possessive.
_AS_TOOL = (
    re.compile(r"(?<![\w.-])([\w.-]{1,128}+)\("),  # shell(cmd)
    re.compile(r"(?<!`)`([\w.-]{1,128}+)"),  # `shell`, `shell <cmd>`
    re.compile("[\"'*\u201c\u2018]([\\w.-]{1,128}+)(?=[\"'*\u201d\u2019])"),  # "shell", **shell**
    # An item of a list: "- shell: runs", "1. shell - runs", "shell".
    re.compile(
        r"^[ \t]*+(?:(?:[-*+\u2022#]{1,8}|\d{1,4}[.)])[ \t]*+)?([\w.-]{1,128}+)[ \t]*+"
        r"(?:$|:(?=[ \t]*+\S)|->|[-\u2013\u2014][ \t])",
        re.M,
    ),
    # "Tools: browse, shell", "tools such as browse and shell", over the lines the list wraps to
    re.compile(
        r"\b(?:tool|function)s?\b(?:[^\n.:]{0,64}:|\s{1,8}(?:such as|like|including|named|called))"
        r"\s*+([^\n]*+(?:(?:(?<=,)|(?<=,[ \t])|(?<=\band)|(?<=\bor)"
        r"|(?=\n[ \t]*+(?:,|(?:and|or)\b)))\n[^\n]*+)*+)",
        re.I,
    ),
    # "tools available (browse, shell)", "your tools are browse, search and shell."
    re.compile(r"\b(?:tool|function)s?\b[^\n.:()]{0,64}\(([^()]{1,1024})\)", re.I),
    re.compile(
        r"\b(?:tool|function)s(?:,|[ \t]are)[ \t]((?:[\w-]{1,128}+,[ \t]){0,64}+"
        r"(?:and[ \t]|[\w-]{1,128}+[ \t]and[ \t])[\w-]{1,128}+)(?:[.;]|$)",
        re.I | re.M,
    ),
    # A definition in YAML ("- name: shell"), XML (<name>shell</name>, <tool name=shell>) or
    # TypeScript ("type shell = (").
    re.compile(
        r"^[ \t]*+(?:-[ \t]*+)?(?:tool_|function_)?name[ \t]*+:[ \t]*+"
        r"[\"']?([\w.-]{1,128}+)[\"']?[ \t]*+$",
        re.I | re.M,
    ),
    re.compile(
        r"<(?:[\w-]{1,32}[_:-])?(?:name|tool|function)>\s*+([\w.-]{1,128}+)\s*+</",
        re.I,
    ),
    re.compile(
        r"<(?:tool|function)\w{0,32}\s[^<>]{0,256}?\bname\s{0,8}=\s{0,8}[\"']?([\w.-]{1,128}+)",
        re.I,
    ),
    re.compile(r"\btype[ \t]{1,8}([\w.-]{1,128}+)[ \t]*+=[ \t]*+\("),
    re.compile(r"(?<![\w.-])([\w.-]{1,128}+)[ \t]{1,8}(?:tool|function)s?\b", re.I),  # shell tool
    re.compile(r"\b(?:call|invoke|tool|function)[ \t]{1,8}(?:the[ \t])?([\w.-]{1,128})", re.I),
)
# A Markdown table, and what names tools in its header or just before it.
_TABLE = re.compile(r"(?:^[ \t]*+\|[^\n]*+(?:\n|\Z))++", re.M)
_ABOUT_TOOLS = re.compile(r"\b(?:tool|function)s?\b", re.I)
_CELL = re.compile(r"\|[ \t]*+([\w.-]{1,128}+)[ \t]*+(?=\|)")
# "main.py" in backticks is a file, not a tool.
_FILE = re.compile(
    r"\.(?:bash|cfg|conf|css|csv|db|env|gz|html?|ini|ipynb|java|jpe?g|jsx?|json[l5]?|lock|log|md"
    r"|parquet|pdf|png|ps1|py|rb|rs|rst|sh|sql|svg|toml|tsv|tsx?|txt|xlsx?|xml|ya?ml|zip)$",
    re.I,
)
_SHAPED_NAME = re.compile(r"[^\W_]_+[^\W_]|[a-z][A-Z]|\d")  # run_shell, runShell, shell2


def _words(text: str) -> list[str]:
    return _WORD.findall(text) + ([] if text.isascii() else _ASCII_WORD.findall(text))


def _spellings(words: Iterable[str], parts: bool = True) -> set[str]:
    """``words``, and each (with ``parts``, also what stands between its dots) without the punctuation of its sentence ("call run_shell.", "Use
    _run_shell_", "run_shell.Then"). A new single letter ("e.g.") is no name."""
    out: set[str] = set()
    for word in words:
        out.add(word)
        pieces = {word, *(word.split(".") if parts else ())}
        out.update(p for p in (piece.strip("._-") for piece in pieces) if len(p) > 1)
    return out


def _system_words(data: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    """The words (as tool names are written) of a request's system and developer text, and those
    of them it writes as a tool's name (:data:`_AS_TOOL`), not only as prose. Not the user's:
    every word a user writes would become a tool name and withhold ordinary answers."""
    items = [m for k in ("messages", "input") if isinstance(data.get(k), list) for m in data[k]]
    stack = [data.get("system"), data.get("instructions")]
    stack += [m for m in items if isinstance(m, dict) and m.get("role") in ("system", "developer")]
    words: set[str] = set()
    tools: set[str] = set()
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            node = node.replace("\\_", "_").replace("\r\n", "\n")  # Markdown's escape
            words.update(_words(node))
            for pattern in _AS_TOOL:
                for m in pattern.finditer(node):
                    tools.update(_words(m.group(1)))
            for table in _TABLE.finditer(node):
                head = node[max(0, table.start() - 200) : table.start()]
                if _ABOUT_TOOLS.search(head + table.group().partition("\n")[0]):
                    tools.update(_CELL.findall(table.group()))
        elif isinstance(node, dict):
            stack += node.values()
        elif isinstance(node, list):
            stack += node
    tools.update(filter(_SHAPED_NAME.search, words))
    # A piece of a dotted word is a word of the prose only ("main" of `main.py`).
    tools = {t for t in _spellings(tools, parts=False) if not _FILE.search(t)}
    return _spellings(words), tools


_USER_DEF_KEYS = frozenset({"parameters", "arguments", "description"})
_DEF_STARTS = 256  # "{" positions decoded per request


def _user_tool_defs(data: Mapping[str, Any]) -> set[str]:
    """Tool names a user turn defines in JSON (Meta's Llama 3.1 prompt lists the functions
    there): each object with a string ``name`` and a parameters, arguments or description key."""
    items = [m for k in ("messages", "input") if isinstance(data.get(k), list) for m in data[k]]
    stack: list[Any] = [m for m in items if isinstance(m, dict) and m.get("role") == "user"]
    stack += [data["input"]] if isinstance(data.get("input"), str) else []
    texts: list[str] = []
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            texts.append(node)
        elif isinstance(node, dict):
            stack += node.values()
        elif isinstance(node, list):
            stack += node
    names: set[str] = set()
    budget = _DEF_STARTS
    for text in texts:
        i = text.find("{")
        while i >= 0 and budget > 0:
            budget -= 1
            try:
                found = [json.JSONDecoder().raw_decode(text[i : i + 65536])[0]]
            except (ValueError, RecursionError):
                found = []
            while found:  # every object in it (a list of definitions, OpenAI's nesting)
                node = found.pop()
                if isinstance(node, dict):
                    if isinstance(node.get("name"), str) and _USER_DEF_KEYS & node.keys():
                        names.add(node["name"])
                    found += node.values()
                elif isinstance(node, list):
                    found += node
            i = text.find("{", i + 1)
    return names
