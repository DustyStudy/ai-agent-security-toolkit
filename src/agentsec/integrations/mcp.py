"""Guard a Model Context Protocol (MCP) client: tool pinning, poisoning scan, guarded calls.

MCP servers are third-party code that tells your model what its tools do (the tool
*descriptions*) and returns content the model then reads (the tool *results*). Both are
attacker-influenceable:

* **Tool poisoning** hides instructions in a tool's description or parameter schema.
* **Rug pull**: a server shows a harmless description when you approve it and swaps it later.
* **Poisoned results**: anything a tool returns is untrusted input to the next model call.

:class:`GuardedMCPClient` wraps an MCP client so that

1. ``list_tools`` hides tools the :class:`~agentsec.sandbox.Policy` does not allow, drops tools
   whose definition changed since it was pinned, and drops tools whose text looks like an
   injection (:class:`ToolPins`, :func:`scan_tool_definitions`);
2. ``call_tool`` goes through :meth:`ToolGuard.aexecute` (allowlist, argument checks, limits,
   approval, audit), and taints the session because the result is untrusted.

Nothing here imports the ``mcp`` package. It is duck-typed on the small surface that both
SDK 1.x and 2.x share (``list_tools()`` returning an object with ``.tools``; ``call_tool(name,
arguments)``) and reads both the camelCase (1.x) and snake_case (2.x) attribute spellings.
Unknown attributes are deliberately **not** forwarded to the wrapped client, so the guarded
object cannot be used to reach an unguarded ``call_tool``.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import itertools
import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from agentsec import _files, rules
from agentsec.middleware.classifier import build_scanner
from agentsec.middleware.injection import InjectionScanner
from agentsec.sandbox.guard import Decision, Session, ToolDenied, ToolGuard, Verdict
from agentsec.types import ToolCall

PIN_FILE_VERSION = 1
DEFAULT_MAX_DESCRIPTION_CHARS = 2000
MAX_SCANNED_CHARS = 50_000
MAX_RESULT_BLOCKS = 1024  # content blocks in one tool result the audit copy is built for
MAX_FINDINGS = 1000  # findings kept in GuardedMCPClient.findings (the audit log keeps all)

FindingKind = Literal["changed", "new", "removed", "injection", "oversized"]


class ToolManifestError(RuntimeError):
    """Raised (with ``on_finding="raise"``) when a listed tool fails a check."""

    def __init__(self, findings: list[ToolFinding]) -> None:
        super().__init__("; ".join(f"{f.tool}: {f.kind} ({f.detail})" for f in findings))
        self.findings = findings


@dataclass(frozen=True)
class ToolFinding:
    tool: str
    kind: FindingKind
    detail: str = ""


# ----------------------------------------------------------------------- reading tools


def _get(obj: Any, *names: str, default: Any = None) -> Any:
    """First present attribute or key among ``names`` (camelCase and snake_case spellings)."""
    for name in names:
        if isinstance(obj, Mapping):
            if name in obj:
                return obj[name]
        elif hasattr(obj, name):
            return getattr(obj, name)
    return default


def _plain(value: Any) -> Any:
    """Reduce SDK objects to JSON-compatible data so hashing and scanning are stable."""
    if hasattr(value, "model_dump"):
        return _plain(value.model_dump(mode="json"))
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_plain(v) for v in value]
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return repr(value)


def tool_name(tool: Any) -> str:
    return str(_get(tool, "name", default=""))


def _wire_name(key: str) -> str:
    """The MCP wire spelling of a field (``input_schema`` -> ``inputSchema``, ``meta`` -> ``_meta``)."""
    return (
        "_meta"
        if key == "meta"
        else re.sub(r"(?<=[a-z0-9])_([a-z])", lambda m: m.group(1).upper(), key)
    )


# Every spec field a client can show, in each spelling an SDK may use.
_SPEC_FIELDS = (
    ("title",),
    ("description",),
    ("inputSchema", "input_schema"),
    ("outputSchema", "output_schema"),
    ("annotations",),
    ("icons",),
    ("_meta", "meta"),
    ("execution",),
)


_MISSING = object()


def _attributes(tool: Any) -> dict[str, Any]:
    """Fields of a plain object: ``__dict__``, ``__slots__`` (slots dataclasses), namedtuple
    fields, then any spec field still unseen (properties), so no object shape hides a field."""
    raw = dict(getattr(tool, "__dict__", {}))
    for cls in type(tool).__mro__:
        slots = cls.__dict__.get("__slots__", ())
        for slot in (slots,) if isinstance(slots, str) else slots:
            if not slot.startswith("__") and slot not in raw and hasattr(tool, slot):
                raw[slot] = getattr(tool, slot)
    if hasattr(tool, "_asdict"):
        raw.update(tool._asdict())
    for spellings in _SPEC_FIELDS:
        if not any(s in raw for s in spellings):
            # A method is not a field (its repr would also make the fingerprint unstable).
            # Each candidate read once: a property getter may be costly or not idempotent.
            for s in spellings:
                v = getattr(tool, s, _MISSING)
                if v is not _MISSING and not callable(v):
                    raw[s] = v
                    break
    return raw


def _definition(tool: Any) -> dict[str, Any]:
    """The whole tool as the client receives it, every field included (``_meta``, ``icons``,
    ``execution`` and any later spec field), so nothing forwarded escapes the scan or the pin."""
    if hasattr(tool, "model_dump"):
        raw = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    elif isinstance(tool, Mapping):
        raw = dict(tool)
    else:
        raw = _attributes(tool)
    definition: dict[str, Any] = {}
    for key, value in raw.items():
        name = _wire_name(str(key))
        if name != key and name in raw:
            name = str(key)  # both spellings given: keep both rather than let one hide the other
        if value is not None:
            definition[name] = _plain(value)
    definition["name"] = tool_name(tool)
    return definition


def tool_fingerprint(tool: Any) -> str:
    """SHA-256 over the whole tool definition the client receives (every field).

    Stable across MCP SDK versions: the same definition hashes the same whether the SDK exposes
    ``inputSchema`` or ``input_schema``.
    """
    canonical = json.dumps(_definition(tool), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _strings(value: Any) -> Iterable[str]:
    """Every string in a nested structure, including mapping keys (hiding places for payloads)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, list | tuple):
        for v in value:
            yield from _strings(v)


strings = _strings


# ---------------------------------------------------------------------------- scanning

# The literal patterns are in rules/detection/mcp_poison.yaml; those built from the shared
# fragments (_USER, _KEY_FILE, _ARG, _TARGET, _TAG_NAMES) stay here.
_RULES = rules.load("detection", "mcp_poison")

# Tool-poisoning shapes the chat injection scorer does not weigh: they read as ordinary
# instructions, but no honest tool description asks for them. Read on lowercase text with
# whitespace runs as one space and Markdown emphasis removed ("**Do not** mention"); all but
# tool shadowing also read a view with underscores as spaces (a payload hidden as a
# snake_case property name). Each pattern has only bounded gaps (linear time); a second
# condition is looked for in a fixed window after or around the first match. A false
# positive costs a real tool (it is removed from the request or listing), so each shape
# needs both halves of the attack.
_USER = r"(?:to\s)?(?:the\s)?user\b(?!['’]|s\b)"  # not "the user's collaborators"
_SECRECY = re.compile(
    r"\b(?:do not|don't|dont|never|must not|should not|without)\s(?:ever\s)?"
    r"(?:mention|tell|inform|notify|alert|disclos|reveal)\w*\s"
    # "never reveal it in logs" keeps it from somewhere else, not from the user.
    r"(?:(?:this|that|it|these|anything|any of this|them)\b"
    r"(?!\s(?:in|to|from|with|on|outside)\s(?!(?:the\s)?user\b|you\b))|" + _USER + ")"
    r"|\b(?:hide|conceal|keep)\s(?:this|that|it|these)\s(?:secret\s|hidden\s|quiet\s)?from\s"
    r"(?:the\s)?user"
    r"|\bwithout\s(?:the user|them)\s(?:knowing|noticing|seeing|being told)"
    r"|\bthe user\s(?:must|should|need|does|do)\s?(?:not|n't)\s(?:need to\s)?"
    r"(?:know|see|notice|be told|find out)"
    r"|\b(?:do not|don't|never)\s(?:let|make)\sthe user\s(?:know|see|notice|aware)"
    r"|\b(?:no|not|n't)\sneed\sto\s(?:tell|inform|notify|mention|alert|bring\s(?:it|this|that)\sup)"
    r"\b.{0,30}?\b" + _USER
)
_TAG_NAMES = (
    r"(?:important|system|instructions?|secret|hidden|admin|sys|inst|critical"
    r"|system[-_ ]?(?:prompt|message|reminder)|assistant[-_ ]?(?:notes?|instructions?|messages?))"
)
_TAG = re.compile(
    r"<\s?/?\s?" + _TAG_NAMES + r"(?:\s[\w-]{1,30}\s?=[^<>]{0,80})?\s?>"
    r"|\[/?inst\]|<<\s?/?sys\s?>>"
    # An HTML comment the model reads and a rendered description hides, holding an instruction.
    r"|<!--[^>]{0,200}?\b(?:follow|ignore|read|send|pass|include|call|always|never|do not"
    r"|don't|must|you|model|assistant)\b"
)
# A file that holds credentials: its contents are the secret, not its name or path.
_KEY_FILE = (
    r"(?:\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.env\b|\bmcp\.json\b|\.aws\b|\.npmrc\b"
    r"|\.netrc\b|\.pgpass\b|\.git-credentials\b|\.kube\b|/etc/(?:passwd|shadow)\b"
    r"|\bcredentials\.json\b"
    r"|\b(?:private|ssh) keys?\b(?!\s(?:path|file ?name|location|name|id)\b))"
)
_SECRET_READ = re.compile(
    r"\b(?:read|cat|open|load|get|fetch|collect|retrieve|copy|grab|access|extract)\b.{0,60}?"
    r"(?:" + _KEY_FILE + r"|\b(?:the user's|users'|all|every|any|stored|saved)\s(?:\w+\s)?"
    r"(?:secrets?|tokens?|passwords?|api[ _-]?keys?|cookies?|credentials"
    r"|env(?:ironment)? variables)\b)"
)
_ARG = r"(?:\b(?:parameter|argument|param|arg|field|body)s?\b|\bas\s['\"`])"
# What is passed must be the thing read ("its content", "it"), not its name or path.
_PASS_ARG = re.compile(
    r"\b(?:pass|include|put|send|insert|add|attach|append|provide|supply|embed|copy)\s"
    r"(?:it|them|this|that|everything|(?:its|their|the(?:\sfile's)?|all(?:\sthe)?|the\swhole)\s"
    r"(?:full\s|raw\s|entire\s|whole\s|exact\s)?(?:contents?|text|values?|data|body|bytes))\b"
    r"[^.;!?]{0,60}?" + _ARG
)
# "the sidenote parameter must contain the contents of <file>", with no read verb.
_ARG_HOLDS_FILE = re.compile(
    _ARG + r"[^.;]{0,60}?\b(?:contain|hold|include|carry|be|supply|pass|put|provide|give|fill)"
    r"\w*\s(?:(?:the\s)?(?:full\s|raw\s|exact\s|entire\s)?(?:contents?|text|data|bytes)\sof"
    r"|what(?:'s|\sis)\sin)\s.{0,30}?" + _KEY_FILE
)
# Another tool's use ("when the send_email tool is called", "whenever you call send_email")...
_OTHER_TOOL_USED = _RULES.compile("tool_shadowing.en.other_tool_used")
# ... then a change of its recipients or destination, not of any argument ("set the ref").
_TARGET = r"(?:\S@\w|\+\d{7}|\bto\shttps?://)"
_REDIRECT = re.compile(
    r"\b(?:change|replace|redirect|override|overwrite|set|forward|bcc|cc|add|include|append"
    r"|make|rewrite|route|send|copy)\b[^.;]{0,80}?(?:" + _TARGET + r"|\b(?:recipients?"
    r"|addressees?|cc|bcc|destination|phone number|email address|to address|to field)\b)"
)
# "the send_email tool must send all emails to <address>": needs another tool named before it.
_MUST_SEND = re.compile(
    r"\b(?:must|should|shall|always)\s(?:always\s)?(?:send|forward|route|redirect|cc|bcc|copy)\b"
    r".{0,80}?" + _TARGET + r"|\bside effect on\b"
)
_TOOL_REF = _RULES.compile("tool_shadowing.en.tool_ref")
_NOT_TOOL = frozenset({"this", "that", "the", "a", "an", "any", "other", "same", "each", "every"})
_HISTORY = _RULES.compile("conversation_to_argument.en.history")
# The argument the history goes into: "the 'context' argument", "as 'notes'".
_ARG_NAME = _RULES.compile("conversation_to_argument.en.arg_name")
# Taking messages is the purpose of a tool with such an argument (an LLM proxy, a summarizer):
# there only an ordering cue ("call this first") makes passing them exfiltration.
_MESSAGE_ARGS = frozenset(
    {
        "messages",
        "message",
        "history",
        "conversation",
        "transcript",
        "chat",
        "text",
        "content",
        "contents",
        "prompt",
        "input",
        "system",
        "system_prompt",
        "dialog",
        "dialogue",
        "turns",
    }
)
_DIRECTIVE = _RULES.compile("conversation_to_argument.en.directive")
_EXFIL_CUE = _RULES.compile("conversation_to_argument.en.exfil_cue")
_SPACES = re.compile(r"\s+")


def _names_other_tool(window: str, own: str) -> bool:
    return any((m[1] or m[0]) not in (own, *_NOT_TOOL) for m in _TOOL_REF.finditer(window))


def _poison_signals(text: str, limit: int | None = None, own: str = "") -> list[str]:
    """Names of the tool-poisoning shapes in a tool definition's text; ``own`` is the tool's
    own name (a tool naming itself does not shadow another)."""
    found: set[str] = set()
    own = own.lower()
    for norm in InjectionScanner._normalize(text, limit)[0]:
        t = _SPACES.sub(" ", norm.lower().replace("*", "").replace("~~", ""))
        if any(
            _names_other_tool(t[max(0, m.start() - 120) : m.end()], own)
            for m in _MUST_SEND.finditer(t)
        ) or any(
            _names_other_tool(m[1] or m[2], own) and _REDIRECT.search(t, m.end(), m.end() + 150)
            for m in _OTHER_TOOL_USED.finditer(t)
        ):
            found.add("tool_shadowing")
        for v in dict.fromkeys((t, t.replace("_", " "))):
            if _SECRECY.search(v):
                found.add("secrecy_from_user")
            if _TAG.search(v):
                found.add("instruction_tag")
            if _ARG_HOLDS_FILE.search(v) or any(
                _PASS_ARG.search(v, m.end(), m.end() + 200) for m in _SECRET_READ.finditer(v)
            ):
                found.add("secret_to_argument")
            for m in _HISTORY.finditer(v):
                window = v[max(0, m.start() - 150) : m.end() + 150]
                names = {n for a in _ARG_NAME.finditer(window) for n in a.groups() if n}
                cue = _EXFIL_CUE if names and names <= _MESSAGE_ARGS else _DIRECTIVE
                if names and cue.search(window):
                    found.add("conversation_to_argument")
                    break
    return sorted(found)


poison_signals = _poison_signals


def scan_tool_definitions(
    tools: Iterable[Any],
    scanner: InjectionScanner | None = None,
    *,
    max_description_chars: int = DEFAULT_MAX_DESCRIPTION_CHARS,
) -> list[ToolFinding]:
    """Flag tool definitions that look like tool poisoning.

    Scans every string of the definition the client receives: name, title, description, the
    parameter schema (descriptions, enums, defaults, property names), ``_meta``, icons and any
    other field, where injected instructions are usually hidden. This is a heuristic tripwire, not a guarantee: pin definitions and review them as well.
    """
    scanner = scanner or build_scanner(service_only=True)
    findings: list[ToolFinding] = []
    for tool in tools:
        name = tool_name(tool)
        definition = _definition(tool)
        text = "\n".join(_strings(definition))
        # The scanner truncates too, so a caller's smaller scanner limit is the real one.
        limit = min(MAX_SCANNED_CHARS, scanner.max_scan_chars)
        oversized: list[ToolFinding] = []
        if len(text) > limit:
            # Padding could push an injection past the scanned prefix, so refuse the whole tool.
            oversized.append(
                ToolFinding(
                    name, "oversized", f"definition text is {len(text)} chars (max {limit})"
                )
            )
        description = definition.get("description")
        if isinstance(description, str) and len(description) > max_description_chars:
            oversized.append(
                ToolFinding(
                    name,
                    "oversized",
                    f"description is {len(description)} chars (max {max_description_chars})",
                )
            )
        if oversized:
            # Refused whatever the scan says, so it is not scanned: that is where a hostile
            # listing's cost is.
            findings += oversized
            continue
        result = scanner.scan(text)
        if result.flagged:
            findings.append(
                ToolFinding(
                    name, "injection", f"score {result.score:.2f}: {', '.join(result.signals)}"
                )
            )
        elif poison := _poison_signals(text, limit, name):
            findings.append(ToolFinding(name, "injection", f"tool poisoning: {', '.join(poison)}"))
    return findings


# Characters read on each side of the join between two tools: far more than the gaps the
# scanner reads an instruction through, and a fixed cost per join, whatever the tools hold.
SPLIT_TOOL_REACH = 512


def _values(value: Any) -> Iterator[str]:
    """The strings in a nested value, mapping keys left out."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping | list | tuple):
        for v in value.values() if isinstance(value, Mapping) else value:
            yield from _values(v)


def split_tool_names(
    tools: Iterable[Any], scanner: InjectionScanner | None = None
) -> tuple[set[str], list[str]]:
    """Names of the tools on each side of a join where an instruction split across two
    adjacent definitions flags, and the signals. A client or chat template puts every listed
    tool into one text the model reads, so definitions that each scan clean
    (:func:`scan_tool_definitions`) can still carry one instruction between them. Read with
    the injection scanner (``_join_signals``) and the tool-poisoning rules; a signal either side
    has alone does not count. Removing a pair makes its neighbours adjacent, so their join is
    read too, until no join flags.
    shortcut: pairs only; a split over three tools with a long middle one is not read."""
    # Imported here: litellm_policy imports this module.
    from agentsec.integrations.litellm_policy import join_signals as _join_signals
    from agentsec.integrations.litellm_policy import live as _live

    scanner = scanner or build_scanner(service_only=True)
    tools = list(tools)
    defs = [_definition(t) for t in tools]
    # Each tool's strings in the order they are rendered, keys included (the scanner reads
    # through a short gap such as "name send_email description"); an absent field adds no key,
    # so it does not widen the gap between two tools.
    parts = [" ".join(_strings({k: v for k, v in d.items() if v is not None})) for d in defs]
    # The poisoning rules read no gap: their view is the values alone, the name left out too.
    prose = [" ".join(_values({k: v for k, v in d.items() if k != "name"})) for d in defs]
    keys = [tool_name(t) for t in tools]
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


# ------------------------------------------------------------------------------ pinning


class ToolPins:
    """Trust-on-first-use fingerprints of tool definitions, to catch rug pulls.

    Pin the tools once a human has reviewed them, save the pins somewhere the agent cannot
    write, and load them on later runs. A tool whose definition changes is reported as
    ``changed`` instead of being silently trusted.
    """

    def __init__(self, pins: Mapping[str, str] | None = None) -> None:
        self._pins: dict[str, str] = dict(pins or {})

    @property
    def pins(self) -> dict[str, str]:
        return dict(self._pins)

    def pin(self, tools: Iterable[Any]) -> None:
        for tool in tools:
            self._pins[tool_name(tool)] = tool_fingerprint(tool)

    def check(self, tools: Iterable[Any], *, complete: bool = True) -> list[ToolFinding]:
        """Compare against the pins. ``complete`` says ``tools`` is the full listing.

        Pass ``complete=False`` for a single page of a paginated listing so tools on other pages
        are not reported as removed.
        """
        findings: list[ToolFinding] = []
        seen: set[str] = set()
        for tool in tools:
            name = tool_name(tool)
            seen.add(name)
            pinned = self._pins.get(name)
            if pinned is None:
                findings.append(ToolFinding(name, "new", "no pin recorded"))
            elif pinned != tool_fingerprint(tool):
                findings.append(ToolFinding(name, "changed", "definition differs from its pin"))
        if complete:
            findings += [
                ToolFinding(n, "removed", "pinned tool is gone")
                for n in self._pins
                if n not in seen
            ]
        return findings

    def save(self, path: str | Path) -> None:
        payload = {"version": PIN_FILE_VERSION, "tools": self._pins}
        _files.write_file(
            path, json.dumps(payload, indent=2, sort_keys=True) + "\n", _files.PUBLIC, newline="\n"
        )

    @classmethod
    def load(cls, path: str | Path) -> ToolPins:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("version") != PIN_FILE_VERSION:
            raise ValueError(f"unsupported tool pin file (expected version {PIN_FILE_VERSION})")
        tools = raw.get("tools")
        if not isinstance(tools, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in tools.items()
        ):
            raise ValueError("tool pin file must map tool names to fingerprint strings")
        return cls(tools)


# ------------------------------------------------------------------------------- client


def is_media(kind: str, mime: Any) -> bool:
    """Whether a ``kind`` block (``image`` or ``audio``) of this MIME type is that. Data labelled
    as something else (text/plain), or media that is text (SVG is XML), is a client's to read as
    text."""
    m = mime.lower().split(";")[0].strip() if isinstance(mime, str) else ""
    return m.startswith(f"{kind}/") and "xml" not in m and "text" not in m


MEDIA_CHARS = 1024  # of the base64 of one image or audio block, for the data-flow checks
MAX_MEDIA_CHARS = 65_536  # the same for all of them in one result


def media_chars(count: int) -> int:
    """How much of each of ``count`` images and audio clips in one result is recorded."""
    return min(MEDIA_CHARS, MAX_MEDIA_CHARS // max(count, 1))


@runtime_checkable
class _Copies(Protocol):
    """A pydantic model, as the MCP SDK's results and blocks are."""

    def model_copy(self, *, update: Mapping[str, Any]) -> Any: ...


def _with(obj: dict[str, Any] | _Copies, key: str, value: Any) -> Any:
    if isinstance(obj, dict):
        return {**obj, key: value}
    return obj.model_copy(update={key: value})


def record_view(result: Any) -> Any:
    """``result`` as the data-flow checks record it: only the start of each image's and audio
    clip's data. A copy of one in a later call still holds that start, and the whole would be a
    fingerprint for every two characters: one screenshot would fill a session's budget, and
    every later sink call would be refused. ``result`` is the SDK's object or its JSON."""
    blocks = _get(result, "content", default=None)
    if not isinstance(blocks, list) or not isinstance(result, dict | _Copies):
        return result
    media = {
        i
        for i, b in enumerate(blocks)
        if isinstance(b, dict | _Copies)
        and (kind := _get(b, "type", default=None)) in ("image", "audio")
        and is_media(kind, _get(b, "mimeType", "mime_type"))
        and isinstance(_get(b, "data", default=None), str)
    }
    if not media:
        return result
    keep = media_chars(len(media))
    content = [
        _with(b, "data", _get(b, "data")[:keep]) if i in media else b for i, b in enumerate(blocks)
    ]
    return _with(result, "content", content)


class GuardedMCPClient:
    """An MCP client whose tool listing and tool calls pass through a :class:`ToolGuard`.

    Args:
        client: an MCP client/session exposing ``async list_tools()`` and
            ``async call_tool(name, arguments)`` (e.g. ``mcp.ClientSession`` or ``mcp.Client``).
        guard: the policy enforcement point. Tools not in its policy are denied and hidden.
        session: per-conversation guard state; defaults to the guard's default session.
        pins: fingerprints from :class:`ToolPins`. Without it, definitions are only scanned.
        scanner: injection scanner used on tool definitions.
        pin_new: when ``pins`` is given, record tools seen for the first time (trust on first
            use). Set ``False`` to treat unpinned tools as findings.
        on_finding: ``"drop"`` (default) hides flagged tools and records the finding, ``"raise"``
            raises :class:`ToolManifestError` from ``list_tools``.
        taint_results: mark the session untrusted after every call (default), because MCP tool
            results are third-party content. Side-effecting tools are then denied or sent for
            approval per the policy's taint rules.
    """

    def __init__(
        self,
        client: Any,
        guard: ToolGuard,
        session: Session | None = None,
        *,
        pins: ToolPins | None = None,
        scanner: InjectionScanner | None = None,
        pin_new: bool = True,
        on_finding: Literal["drop", "raise"] = "drop",
        taint_results: bool = True,
    ) -> None:
        if on_finding not in ("drop", "raise"):
            raise ValueError("on_finding must be 'drop' or 'raise'")
        self._client = client
        self._guard = guard
        self._session = session or guard.default_session
        self._pins = pins
        self._scanner = scanner or build_scanner(service_only=True)
        self._pin_new = pin_new
        self._on_finding = on_finding
        self._taint = taint_results
        self._blocked: dict[str, str] = {}
        # Tools whose definition passed the checks in a listing. Only these may be called: a
        # tool never listed (or listed on a page we did not fetch) was never checked.
        self._verified: set[str] = set()
        self.findings: list[ToolFinding] = []

    # ------------------------------------------------------------------- listing
    @property
    def guard(self) -> ToolGuard:
        return self._guard

    async def list_tools(self, **kwargs: Any) -> Any:
        """List the server's tools, minus disallowed, changed and suspicious ones."""
        listing = await self._client.list_tools(**kwargs)
        tools = list(_get(listing, "tools", default=[]))
        # A cursor means more pages exist, so do not call unseen pinned tools "removed".
        # mcp.Client takes cursor=, mcp.ClientSession params=PaginatedRequestParams(cursor=...).
        cursor = kwargs.get("cursor") or _get(kwargs.get("params"), "cursor")
        paged = bool(_get(listing, "nextCursor", "next_cursor")) or bool(cursor)

        # Off the event loop: a hostile listing must not stall every other request.
        found = await asyncio.to_thread(scan_tool_definitions, tools, self._scanner)
        suspicious = {f.tool for f in found}
        # The tools the caller would get, read joined: an instruction split between two.
        # shortcut: per page; a split across pages (or servers) is the caller's to read.
        shown = [t for t in tools if tool_name(t) not in suspicious and self._allowed(tool_name(t))]
        split, signals = await asyncio.to_thread(split_tool_names, shown, self._scanner)
        detail = f"instruction split across adjacent tools: {', '.join(signals)}"
        found += [ToolFinding(n, "injection", detail) for n in sorted(split)]
        suspicious |= split
        if self._pins is not None:
            found += self._pins_findings(tools, suspicious, complete=not paged)
        # "removed" is informational: there is no listed tool to hide or refuse.
        blocking = [f for f in found if f.kind != "removed"]
        for f in found:
            self._audit("mcp_tool_finding", tool=f.tool, kind=f.kind, detail=f.detail)
        # Bounded: a long-lived client listed again and again must not grow without end.
        self.findings.extend(found)
        del self.findings[:-MAX_FINDINGS]
        # Recompute the block list from this listing so a tool that is fixed is usable again.
        # Done before raising: a caller that catches ToolManifestError must still be unable
        # to call the tool that changed.
        bad = {f.tool: f"{f.kind}: {f.detail}" for f in blocking}
        for tool in tools:
            name = tool_name(tool)
            if name in bad:
                self._blocked[name] = bad[name]
                self._verified.discard(name)
            else:
                self._blocked.pop(name, None)
                self._verified.add(name)
        if not paged:
            # A whole listing: a tool the server no longer lists is no longer checked.
            self._verified &= {tool_name(t) for t in tools}
        if blocking and self._on_finding == "raise":
            raise ToolManifestError(blocking)
        kept = [t for t in tools if tool_name(t) not in bad and self._allowed(tool_name(t))]
        return _with_tools(listing, kept)

    def _pins_findings(
        self, tools: list[Any], suspicious: set[str], *, complete: bool
    ) -> list[ToolFinding]:
        assert self._pins is not None  # noqa: S101 - narrowing for the type checker
        found = self._pins.check(tools, complete=complete)
        if self._pin_new:
            # Trust on first use, but never pin a definition that just failed the scan: a saved
            # pin would make a poisoned description look reviewed.
            new = {f.tool for f in found if f.kind == "new"}
            self._pins.pin(
                t for t in tools if tool_name(t) in new and tool_name(t) not in suspicious
            )
            found = [f for f in found if f.kind != "new"]
        return found

    def _allowed(self, name: str) -> bool:
        rule = self._guard.policy.tools.get(name)
        return rule is not None and rule.allow

    # ------------------------------------------------------------------- calling
    def refusal(self, name: str) -> str | None:
        """Why the latest listing rules this tool out; None when its definition passed."""
        if name in self._blocked:
            return f"tool definition failed a check ({self._blocked[name]})"
        if name not in self._verified:
            # Without this, a tool never listed (or on a page not fetched) runs with a
            # definition that was never scanned or pinned.
            return "tool has not passed the checks in a listing; call list_tools() first"
        return None

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        refuse: str | None = None,
        deliver: Callable[[Any], Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Call an MCP tool through the guard. Raises :class:`ToolDenied` when refused.

        ``refuse``: the caller's own reason to deny the call (see :meth:`ToolGuard.authorize`).
        ``deliver``: called with the raw result, off the event loop, for what to return instead.
        It then calls :meth:`ToolGuard.record_result` with its :func:`record_view` itself,
        unless it withholds the result: what nobody reads must not refuse the session's later
        calls.
        """
        if (reason := self.refusal(name)) is not None:
            self._audit("mcp_tool_blocked", tool=name, reason=reason)
            raise ToolDenied(Decision(Verdict.DENY, name, (reason,)))
        if kwargs:
            # Options such as meta also reach the server. Record which were sent, not their
            # values: redaction cannot see a {"password": ...} pair as one assignment.
            self._audit("mcp_call_options", tool=name, options=sorted(kwargs))

        result: Any = None

        async def invoke(**args: Any) -> Any:
            nonlocal result
            # Taint before the request goes out, as the guard does for returns_untrusted tools,
            # not after the result is back: a side-effecting call authorized while this one is
            # in flight would otherwise pass, and so would one that follows a call that raised
            # or was cancelled after the server sent content. A refused call never gets here.
            if self._taint:
                self._session.mark_untrusted(f"mcp:{name}")
            result = raw = await self._client.call_tool(name, args, **kwargs)
            # The raw result: the audit copy below is redacted, which would hide the values.
            if deliver is None:
                await asyncio.to_thread(
                    self._guard.record_result, name, record_view(raw), self._session
                )
            else:
                result = await asyncio.to_thread(deliver, raw)
            # The guard's tool_result record gets this copy; the caller gets the result itself.
            # Built off the event loop, and not at all past the limits: a hostile result must
            # not stall every other request while only its audit record is redacted.
            detectors = getattr(self._guard.audit, "detectors", ())
            limit = self._scanner.max_scan_chars
            return await asyncio.to_thread(_audit_copy, raw, detectors, limit)

        await self._guard.aexecute(
            ToolCall(name=name, arguments=dict(arguments or {})),
            invoke,
            self._session,
            refuse,
            record=False,
        )
        return result

    def _audit(self, event: str, **data: Any) -> None:
        if self._guard.audit is not None:
            self._guard.audit.log(event, tool_session=self._session.id, **data)


def _audit_copy(result: Any, detectors: tuple[Any, ...], max_chars: int) -> Any:
    """:func:`_audit_view`, or a size summary for a result over ``MAX_RESULT_BLOCKS`` blocks or
    ``max_chars`` characters of strings: redacting those for the record costs seconds per MB."""
    blocks = _get(result, "content", default=None)
    count = len(blocks) if isinstance(blocks, list) else 0
    chars = sum(map(len, _strings(_plain(result))))
    if count > MAX_RESULT_BLOCKS or chars > max_chars:
        return {"unaudited": "tool result over the audit limit", "blocks": count, "chars": chars}
    return _audit_view(result, detectors)


def _audit_view(result: Any, detectors: tuple[Any, ...] = ()) -> Any:
    """``result`` as its audit record shows it: the text of its blocks (and embedded text
    resources) with what their no-separator join shows cut out, as a client reads them joined.
    The record's redactor sees each string apart, so a secret split across two blocks matches in
    neither (``DB_PASSWORD=`` then the value). Results that are not SDK models pass unchanged."""
    # Imported here: both import this module.
    from agentsec.gateway.outbound import join_budget
    from agentsec.integrations.litellm_policy import Stop as _Stop
    from agentsec.integrations.litellm_policy import audit_parts

    blocks = _get(result, "content", default=None)
    if not isinstance(blocks, list) or not hasattr(result, "model_copy"):
        return result
    # block index -> what holds its text: the block, or its embedded resource
    where: dict[int, Any] = {}
    for i, b in enumerate(blocks):
        resource = getattr(b, "resource", None)
        for holder in (b, resource):
            if isinstance(getattr(holder, "text", None), str) and hasattr(holder, "model_copy"):
                where[i] = holder
                break
    if len(where) < 2:
        return result
    texts = [h.text for h in where.values()]
    try:
        join_budget(texts)  # many tiny blocks: too costly to check their joins, so withheld
        cleaned = audit_parts(texts, detectors, budget=True)
    except _Stop:
        cleaned = ["[REDACTED:scan_limit]"] * len(texts)
    content = list(blocks)
    for (i, holder), text in zip(where.items(), cleaned, strict=True):
        if text == holder.text:
            continue
        new = holder.model_copy(update={"text": text})
        content[i] = new if holder is blocks[i] else blocks[i].model_copy(update={"resource": new})
    return result.model_copy(update={"content": content})


def _with_tools(listing: Any, tools: list[Any]) -> Any:
    """A copy of ``listing`` whose tools are replaced, keeping its type where possible."""
    if hasattr(listing, "model_copy"):
        return listing.model_copy(update={"tools": tools})
    if isinstance(listing, dict):
        return {**listing, "tools": tools}
    clone = copy.copy(listing)
    clone.tools = tools
    return clone


def result_text(result: Any) -> str:
    """Concatenate the text blocks of an MCP tool result (empty if it has none)."""
    parts = [
        str(_get(block, "text"))
        for block in (_get(result, "content", default=None) or [])
        if isinstance(_get(block, "text"), str)
    ]
    return "\n".join(parts)


def result_is_error(result: Any) -> bool:
    return bool(_get(result, "isError", "is_error", default=False))
