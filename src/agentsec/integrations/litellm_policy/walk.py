"""Walkers over plain request and answer data: every string, its path, and what taints it."""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import json
import re
import sys
from collections.abc import (
    Iterable,
    Iterator,
    Mapping,
)
from dataclasses import dataclass
from typing import Any

from agentsec.integrations.litellm_policy.config import _live, _sha256
from agentsec.integrations.litellm_policy.constants import (
    _ARG_KEYS,
    _BENIGN,
    _CREDENTIAL_HEADERS,
    _DATA_URI,
    _DATA_URL,
    _DATED,
    _FILE_REFS,
    _FOREIGN,
    _HOSTED,
    _HOSTED_KEYS,
    _MEDIA,
    _NO_FETCH,
    _OPAQUE,
    _PLAIN_KEY,
    _SIDE,
    _STRUCTURAL,
    _URL,
    Path_,
)
from agentsec.integrations.litellm_policy.families import _JSON_DEPTH
from agentsec.middleware import audit as _ev


def _fmt(path: Path_) -> str:
    """A path for the audit log. A client dict key that is long or not a plain name is shown as
    its hash: reason paths are kept readable even with agentsec_log_content false."""
    return "".join(
        f"[{p}]"
        if isinstance(p, int)
        else f".{p}"
        if _PLAIN_KEY.fullmatch(str(p))
        else f".<sha256:{_sha256(str(p))[:12]}>"
        for p in path
    ).lstrip(".")


fmt = _fmt


# ---------------------------------------------------------------------------- walkers
@dataclass(frozen=True)
class _Str:
    kind: str  # text | remote | inline | media | file
    path: Path_
    text: str
    holder: Any  # the dict or list that holds it


def strings(
    node: Any, *, answer: bool, skip: Iterable[Path_] = (), every: bool = False
) -> list[_Str]:
    """Every string in ``node`` with its path, classified. Opaque payloads are ``media`` (or
    left out), URLs a provider would fetch are ``remote`` / ``inline`` (requests only).
    ``every``: also the strings normally left out (ids, enums, signatures, token copies)."""
    out: list[_Str] = []
    _walk(
        node, (), out, answer=answer, skip=frozenset(skip), parent_key="", cite=False, every=every
    )
    return out


def _walk(
    node: Any,
    path: Path_,
    out: list[_Str],
    *,
    answer: bool,
    skip: frozenset[Path_],
    parent_key: str,
    cite: bool,
    every: bool,
) -> None:
    if path in skip:
        return
    if isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                if v:
                    out.append(_Str("text", (*path, i), v, node))
            else:
                _walk(
                    v,
                    (*path, i),
                    out,
                    answer=answer,
                    skip=skip,
                    parent_key=parent_key,
                    cite=cite,
                    every=every,
                )
        return
    if not isinstance(node, dict):
        return
    for k, v in node.items():
        p = (*path, k)
        if (k in _SIDE and not every) or p in skip:
            continue
        if not isinstance(v, str):
            _walk(
                v,
                p,
                out,
                answer=answer,
                skip=skip,
                parent_key=str(k),
                cite=cite or k in _NO_FETCH,
                every=every,
            )
            continue
        if not v or (k in _STRUCTURAL and not every):
            continue
        if answer and (
            # Only where media can sit: answer text that merely starts with "data:" is text.
            (
                _DATA_URI.match(v)
                and (k in _MEDIA or k == "url" or str(k).endswith("_url") or _media_part(node))
            )
            or str(k).endswith("_b64")  # e.g. partial_image_b64
            or (k == "result" and node.get("type") == "image_generation_call")
        ):
            out.append(_Str("media", p, v, node))  # an image
            continue
        # Storage URIs (Bedrock s3Location) are read with the provider's own credentials. A
        # `uri` only where a media `url` would be: in a tool call's input it is an argument.
        storage = not any(a in _ARG_KEYS for a in path[1:]) and (
            (parent_key == "s3Location" and k == "uri")
            or (
                k == "uri"
                and _URL.match(v)
                and (parent_key in ("source", "file") or _media_part(node))
            )
        )
        if not answer and not cite and (storage or (k in _FILE_REFS and _URL.match(v))):
            out.append(_Str("remote", p, v, node))
            continue
        if k in _OPAQUE and not (k == "data" and node.get("type") == "text"):  # text document
            if k in _MEDIA and node.get("type") != "redacted_thinking":
                out.append(_Str("media", p, v, node))
                continue
            if not every:
                continue
        # LiteLLM's media mappers also read a bare `url` on the media part itself.
        url_key = str(k).endswith("_url") or (
            k == "url"
            and (parent_key == "source" or parent_key.endswith("_url") or _media_part(node))
        )
        if url_key and answer and _DATA_URL.match(v):
            out.append(_Str("media", p, v, node))  # an inline image, like audio data
        elif not answer and not cite and url_key:
            out.append(_Str("inline" if v.startswith("data:") else "remote", p, v, node))
        elif not answer and k == "file_id":
            out.append(_Str("file", p, v, node))
        else:
            out.append(_Str("text", p, v, node))


def _keys(node: Any, skip: frozenset[Path_], path: Path_ = ()) -> Iterator[str]:
    """Every dict key in ``node`` outside the ``skip`` paths."""
    if isinstance(node, list):
        for i, v in enumerate(node):
            yield from _keys(v, skip, (*path, i))
    elif isinstance(node, dict):
        for k, v in node.items():
            if (*path, k) not in skip:
                yield str(k)
                yield from _keys(v, skip, (*path, k))


def _float32s(vec: str) -> bool:
    """Strict base64 of a non-empty float32 array (what ``encoding_format: base64`` returns)."""
    try:
        raw = base64.b64decode(vec, validate=True)
    except ValueError:
        return False
    return len(raw) > 0 and len(raw) % 4 == 0 and base64.b64encode(raw).decode() == vec


def _vectors(view: Any, base64_asked: bool) -> list[Path_] | None:
    """The vector paths of an embeddings answer (``data[i].embedding``: numbers, or base64
    float32s if the request asked for base64), or None if the answer is not of that shape."""
    items = view.get("data") if isinstance(view, dict) else None
    if not isinstance(items, list):
        return None
    out: list[Path_] = []
    for i, item in enumerate(items):
        vec = item.get("embedding") if isinstance(item, dict) else None
        numbers = isinstance(vec, list) and all(
            isinstance(x, int | float) and not isinstance(x, bool) for x in vec
        )
        if not numbers and not (base64_asked and isinstance(vec, str) and _float32s(vec)):
            return None
        out.append(("data", i, "embedding"))
    return out


def _media_part(node: Mapping[Any, Any]) -> bool:
    kind = node.get("type")
    return isinstance(kind, str) and any(
        m in kind for m in ("image", "video", "audio", "file", "document")
    )


def _embedded(s: _Str) -> _Str:
    """Embedding input that LiteLLM's mappers send as media: data URLs (Cohere, Titan, Jina,
    Vertex) and storage URIs (Vertex reads `gs://` anywhere in the string, Nova and Marengo
    `s3://`). Any input starting with a URL is refused as remote: a provider may fetch it.
    A dict element is a Vertex multimodal instance: every string but its `text` is media."""
    if s.kind != "text" or s.path[:1] != ("input",):
        return s
    if _URL.match(s.text) or "gs://" in s.text:
        return dataclasses.replace(s, kind="remote")
    if _DATA_URL.match(s.text) or (len(s.path) > 2 and s.path[-1] != "text"):
        return dataclasses.replace(s, kind="inline")
    return s


_JSON_ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))')
_ESCAPED = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _unescaped(text: str) -> str | None:
    """``text`` with its JSON string escapes decoded wherever they are (whole JSON, JSON in
    prose or a code fence, invalid JSON), again for JSON inside JSON strings up to
    :data:`_JSON_DEPTH`. None when nothing decodes. Linear: one regex pass per level."""
    out = text
    for _ in range(_JSON_DEPTH):
        if "\\" not in out:
            break
        new = _JSON_ESCAPE.sub(
            lambda m: chr(int(m[1], 16)) if m[1] else _ESCAPED.get(m[2], m[2]), out
        )
        if new == out:
            break
        out = new
    if out == text:
        return None
    # Escaped surrogate pairs (an emoji) joined; a lone one replaced, never passed on.
    return out.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _decoded(text: str) -> str | None:
    """The strings of a JSON text with escapes, decoded: LiteLLM's mappers json.loads tool-call
    arguments and tool results (Anthropic, Gemini, Ollama, Cohere) and send what an escape hid
    from the raw scan in clear. None when there is no escape or no JSON."""
    if "\\" not in text:
        return None
    try:
        stack = [json.loads(text)]
    except (ValueError, RecursionError):
        return None
    out: list[str] = []
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            out += [str(k) for k in node]
            stack += node.values()
        elif isinstance(node, list):
            stack += node
    return "\n".join(out) or None


def _fixed(node: Any, path: Path_ = ()) -> Iterator[tuple[Path_, str]]:
    """Dict keys, identifier values and JSON numbers (as their decimal text, which DLP sees as
    it would a string), with their paths (a key's is its dict's): sent upstream, but not
    rewritable in place."""
    if isinstance(node, int | float) and not isinstance(node, bool):
        yield path, json.dumps(node)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _fixed(v, (*path, i))
    elif isinstance(node, dict):
        for k, v in node.items():
            yield path, str(k)
            if k in _STRUCTURAL and isinstance(v, str):
                yield (*path, k), v
            else:
                yield from _fixed(v, (*path, k))


class _Labels:
    """The prompt audit record's form of a string at a path in ``root``, redacted by the labels
    on that path as AuditLogger._clean redacts a dict or a [name, value] pair: flattened, the
    labels are gone. A credential label anywhere hides the whole value; an SSN label
    ({"ssn": x}, taxpayer_id, [["ssn", x]]) redacts a 9-digit SSN in it."""

    def __init__(self, root: Any) -> None:
        # path -> (credential kind, under an SSN label, node there or None past a gap)
        self.memo: dict[Path_, tuple[str | None, bool, Any]] = {(): (None, False, root)}
        self.kinds: dict[str, tuple[str | None, bool]] = {}

    def _at(self, path: Path_) -> tuple[str | None, bool, Any]:
        if (hit := self.memo.get(path)) is not None:
            return hit
        cred, ssn, parent = self._at(path[:-1])
        k, name, node = path[-1], None, None
        if isinstance(parent, str) and k == "(json)":
            # The walk's step into a JSON string (OpenAI arguments, tool results): decoded the
            # same bounded way, so its keys and [name, value] pairs label what is under them.
            if path.count("(json)") <= _JSON_DEPTH and parent.lstrip()[:1] in ("{", "["):
                with contextlib.suppress(ValueError, RecursionError):
                    node = json.loads(parent)
        elif isinstance(parent, dict) and k in parent:
            name, node = str(k), parent[k]
        elif isinstance(parent, list) and isinstance(k, int) and 0 <= k < len(parent):
            node = parent[k]
            if k == 1 and len(parent) == 2 and isinstance(parent[0], str):
                name = parent[0]  # a [name, value] pair, as in header lists
        elif isinstance(k, str):
            name = k  # a step the walk added (not in ``root``) still labels what is under it
        if name is not None and cred is None:
            if (kind := self.kinds.get(name := name[-200:])) is None:
                _live()  # a body of many unique keys: the check timeout can stop this walk
                kind = self.kinds[name] = (_ev._credential_key(name), _ev._ssn_key(name))
            cred, ssn = kind[0], ssn or kind[1]
        self.memo[path] = hit = (cred, ssn, node)
        return hit

    def __call__(self, path: Path_, text: str) -> str:
        if self._at(path)[0] is None and isinstance(
            tree := self._at(inner := (*path, "(json)"))[2], dict | list
        ):
            # Never the raw string: its decoded form, redacted as the object form would be.
            try:
                return json.dumps(self._tree(inner, tree), ensure_ascii=False)
            except RecursionError:
                return "[REDACTED:json]"
        return self._label(path, text)

    def _label(self, path: Path_, text: str) -> str:
        cred, ssn, _ = self._at(path)
        if cred is not None:
            return f"[REDACTED:{cred}]"
        if ssn:
            shown: str = _ev._ssn_relabel(text)
            return shown
        return text

    def _tree(self, path: Path_, node: Any) -> Any:
        cred, ssn, _ = self._at(path)
        if cred is not None:
            return f"[REDACTED:{cred}]"
        if isinstance(node, dict):
            return {self._label(path, str(k)): self._tree((*path, k), v) for k, v in node.items()}
        if isinstance(node, list):
            return [self._tree((*path, i), v) for i, v in enumerate(node)]
        if isinstance(node, str):
            return self(path, node)
        if ssn and isinstance(node, int | float) and not isinstance(node, bool):
            return _ev._ssn_relabel(json.dumps(node))
        return node


def _fixed_shown(node: Any) -> dict[str, str]:
    """Each non-empty text of ``_fixed(node)`` (screened as is), deduplicated in order, mapped
    to its prompt-record form: redacted if any of its occurrences is (see ``_Labels``)."""
    labels = _Labels(node)
    out: dict[str, str] = {}
    for path, raw in _fixed(node):
        if raw and out.get(raw, raw) == raw:
            out[raw] = labels(path, raw)
    return out


def _credential(path: Path_) -> bool:
    """A credential header's value in a header map LiteLLM forwards (``headers``,
    ``extra_headers``, ``provider_specific_header[i].extra_headers``), nowhere else. The path
    must be that exact shape: a string key right under each dict, an index only where LiteLLM
    takes a list of ``provider_specific_header`` entries."""
    head = path[:-1]
    if isinstance(path[-1], int) or str(path[-1]).lower() not in _CREDENTIAL_HEADERS:
        return False
    if len(head) == 3 and type(head[1]) is int:
        head = (head[0], head[2])
    return head in _HEADER_MAPS


_HEADER_MAPS = frozenset(
    {("headers",), ("extra_headers",), ("provider_specific_header", "extra_headers")}
)
# Any spelling of an X-Amzn-Bedrock-* or X-Amzn-SageMaker-* header name: case, and separators a
# proxy may rewrite.
_AWS_SETTING_HEADER = re.compile(r"[\W_]*x[\W_]*amzn[\W_]*(?:bedrock|sagemaker)", re.IGNORECASE)


def _header_maps(data: Mapping[str, Any]) -> list[Any]:
    """The header maps LiteLLM sends (see :data:`_HEADER_MAPS`), as given: one that is not a dict,
    or a ``provider_specific_header`` entry that is not one, is in the list as it is."""
    maps = [data.get("headers"), data.get("extra_headers")]
    specific = data.get("provider_specific_header")
    for entry in specific if isinstance(specific, list) else [specific]:
        maps.append(entry.get("extra_headers") if isinstance(entry, dict) else entry)
    return [m for m in maps if m is not None]


# Provider tools known to read nothing from outside, by the last name _hosted gives them (the
# undated type, or a Gemini built-in's policy name): sandboxed code, image output, and client-run
# tools whose results come back as tool results (which taint). Any other provider tool may read
# the web, files or a remote service and leave no trace in the answer (LiteLLM keeps Gemini
# grounding in _hidden_params), so offering one taints the request: fail closed.
_NO_RETRIEVAL = frozenset(
    """
        code_execution code_interpreter image_generation bash text_editor computer computer_use
        local_shell apply_patch memory
    """.split()
)
# Top-level answer keys LiteLLM fills with what a provider-run search read (Gemini grounding and
# URL context, Perplexity citations and search results), in the answer or its hidden params.
_EVIDENCE = (
    "vertex_ai_grounding_metadata",
    "vertex_ai_url_context_metadata",
    "citations",
    "search_results",
)
# Message keys LiteLLM fills with what a provider-run search read, as items with no type: Bedrock
# Nova web grounding's provider_specific_fields.citationsContent (cited page text).
_NESTED_EVIDENCE = frozenset({"citationsContent"})
# Roles (or none) whose text is the client's or the model's own; any other (tool, function,
# ipython, ...) is outside content. A tuple: a client's role may be unhashable.
_OWN_ROLES = (None, "system", "developer", "user", "assistant")


def _taint(data: Mapping[str, Any]) -> list[str]:
    """Why the request's history cannot be trusted: tool results, server-side history, or an
    item or block of a type not known to be benign (it may hold tool output); and a provider-run
    tool it offers that may read outside content, whose results the model reads before this
    answer's calls."""
    sources = [k for k in ("previous_response_id", "conversation") if data.get(k)]
    for key in ("messages", "input", "system"):
        _items(data.get(key), (key,), sources)
    # toolConfig and tool_config are only settings: their tools are judged one by one below.
    sources += [
        f"hosted:{n}"
        for k, n in _HOSTED.items()
        if data.get(k) is not None and k not in ("toolConfig", "tool_config")
    ]
    # The tools list, and Bedrock's toolConfig.tools (systemTool nova_grounding).
    lists = [data.get("tools")]
    lists += [
        c.get("tools") for k in ("toolConfig", "tool_config") if isinstance(c := data.get(k), dict)
    ]
    for tool in (t for tools in lists if isinstance(tools, list) for t in tools):
        names = _hosted(tool) if isinstance(tool, dict) else ()
        # Files in its settings (a code_interpreter container's) are outside content too.
        if names and (names[-1] not in _NO_RETRIEVAL or _tool_refs(tool)):
            sources.append(f"hosted:{names[-1]}")
    return sources


def _tool_refs(tool: Mapping[str, Any]) -> list[_Str]:
    """Files and URLs a provider tool's settings hand the provider, which the check never reads:
    a ``file_id`` or media URL (an image_generation ``input_image_mask``), a code_interpreter
    container's ``file_ids`` or an existing container's id (``container``, or a hosted shell's
    ``environment.container_id``). None for a function tool (its schema is not read by the
    provider) or an MCP tool's own server address."""
    if not _hosted(tool):
        return []
    skip = [("server_url",)] if tool.get("type") == "mcp" else []
    out = []
    for s in strings(tool, answer=False, skip=skip):
        if s.kind == "text" and (
            s.path == ("container",)
            or s.path[-1] == "container_id"
            or s.path[-2:-1] == ("file_ids",)
        ):
            s = dataclasses.replace(s, kind="file")
        if s.kind in ("file", "remote", "inline"):
            out.append(s)
    return out


def _items(node: Any, path: Path_, sources: list[str]) -> None:
    if isinstance(node, list):
        for i, item in enumerate(node):
            _item(item, (*path, i), sources)
    elif isinstance(node, dict):
        _item(node, path, sources)


def _item(item: Any, path: Path_, sources: list[str]) -> None:
    if not isinstance(item, dict):
        return
    kind, role = item.get("type"), item.get("role")
    # A role not known to be the client's or the model's own (Llama's "ipython" tool output,
    # any custom role a chat template renders) fails closed, as an unknown item type does.
    if role not in _OWN_ROLES or ("type" in item and kind not in _BENIGN):
        sources.append(_fmt(path))
    for k, v in item.items():
        if k in _ARG_KEYS:
            continue  # the assistant's own call arguments: data, not items
        if k in _NESTED_EVIDENCE and v:
            sources.append(_fmt((*path, k)))
        if isinstance(v, list):
            _items(v, (*path, k), sources)
        elif isinstance(v, dict):
            for k2, v2 in v.items():  # e.g. provider_specific_fields.web_search_results
                if k2 in _NESTED_EVIDENCE and v2:
                    sources.append(_fmt((*path, k, k2)))
                if isinstance(v2, list):
                    _items(v2, (*path, k, k2), sources)


def _operator_keys(data: Mapping[str, Any]) -> frozenset[str]:
    """``{"api_base"}`` when it is the operator's ``litellm --api_base``: the proxy writes that
    into every request, over any client value, before the guardrail runs."""
    base = getattr(sys.modules.get("litellm.proxy.proxy_server"), "user_api_base", None)
    return frozenset({"api_base"}) if base and data.get("api_base") == base else frozenset()


def _hosted(tool: Mapping[str, Any]) -> tuple[str, ...]:
    """The policy names that allow a provider-run tool, () for a function: its type (as the
    request hook names a native tool) or that type undated (Anthropic server tools); a Gemini
    or Bedrock built-in by its key, its snake_case, or the name of the option it comes from."""
    kind = tool.get("type")
    if isinstance(kind, str) and kind not in ("function", "custom"):
        return kind, _DATED.sub("", kind)
    for key in tool:
        if key in _FOREIGN and key not in ("toolSpec", "cachePoint"):
            snake = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", key).lower()
            if key == "systemTool" and tool[key] == {"name": "nova_grounding"}:
                return key, snake, "web_search"  # Bedrock's mapping of web_search_options (Nova)
            return key, snake, _HOSTED_KEYS.get(key, snake)
    return ()
