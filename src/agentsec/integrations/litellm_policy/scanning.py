"""The final-body walk, the scan memo and scanner, and what every check shares."""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import itertools
import json
import re
import threading
import time
import uuid
from collections.abc import (
    Callable,
    Collection,
    Mapping,
    Sequence,
)
from types import SimpleNamespace
from typing import Any

from agentsec.integrations.litellm_policy.config import (
    Blocked,
    PluginConfig,
    _Ctx,
    _live,
    _LiveSink,
    _sha256,
    _Stop,
    _text,
)
from agentsec.integrations.litellm_policy.constants import (
    _BASE64,
    _DATA_URI,
    _MEDIA,
    CHECK_S_PER_CHAR,
    INPUT_CODES,
    MAX_CHECK_S,
    MEMO_ENTRIES,
    Path_,
    _tool_counted,
    _ToolText,
)
from agentsec.integrations.litellm_policy.families import _JSON_DEPTH, _SERVED, _TOKEN_FAMILIES
from agentsec.integrations.litellm_policy.joins import _windows
from agentsec.middleware.audit import AuditLogger
from agentsec.middleware.cancel import CANCEL
from agentsec.middleware.classifier import build_scanner
from agentsec.middleware.dlp import (
    MAX_ARG_DEPTH,
    DlpMatch,
    DlpPolicy,
    DlpResult,
)
from agentsec.middleware.injection import InjectionScanner, ScanResult
from agentsec.middleware.pipeline import AgentMiddleware
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS
from agentsec.middleware.validators import (
    ENTITY_REF,
)
from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.sandbox.policy import Policy
from agentsec.types import decided

# Text the final-body check scans before it refuses, and the longest one string either layer
# reads (past the detectors' scan limit, in overlapping windows) before it refuses it unread.
FINAL_MAX_CHARS = 8 * 1024 * 1024


# ---------------------------------------------------------------------------- final body
@dataclasses.dataclass
class _Walk:
    """Everything in a provider-bound body the final check reads, collected in one pass:
    dicts and lists (structure), strings with their paths, dict keys and numbers (``fixed``),
    and base64 media. A string holding JSON is walked again, decoded (provider mappers
    json.loads tool arguments), as text only."""

    deadline: float
    dicts: list[tuple[Path_, Mapping[str, Any]]] = dataclasses.field(default_factory=list)
    lists: list[tuple[Path_, list[Any]]] = dataclasses.field(default_factory=list)
    texts: list[tuple[Path_, str, int]] = dataclasses.field(default_factory=list)  # with depth
    fixed: list[str] = dataclasses.field(default_factory=list)
    media: list[Path_] = dataclasses.field(default_factory=list)
    size: int = 0

    def tick(self) -> None:
        if time.monotonic() > self.deadline:
            raise _Stop("timeout")

    def walk(self, node: Any, path: Path_, depth: int, key: Any = None) -> None:
        """``depth``: how many JSON strings deep (0: the body itself). ``key``: the dict key
        that holds ``node`` (or the list it is in)."""
        if isinstance(node, Mapping):
            self.tick()
            if depth == 0:
                self.dicts.append((path, node))
            for k, v in node.items():
                self.fixed.append(str(k))
                if depth == 0 and _call_args(node, key, k):
                    # Decoded by the mapper (json.loads): text only, as while a JSON string.
                    self.walk(v, (*path, k), depth + 1, k)
                else:  # redacted_thinking data is opaque model state, not media (as strings())
                    opaque = node.get("type") == "redacted_thinking"
                    self.walk(v, (*path, k), depth, None if opaque else k)
        elif isinstance(node, list):
            self.tick()
            if depth == 0:
                self.lists.append((path, node))
            for i, v in enumerate(node):
                self.walk(v, (*path, i), depth, key)
        elif isinstance(node, str):
            if depth == 0 and _media(key, node):
                self.media.append(path)
                if _opaque_media(node):
                    return
                # Readable after its prefix (message text "data:text/plain,..."): screened too.
            self.size += len(node)
            if self.size > FINAL_MAX_CHARS:
                raise _Stop("size_limit")
            self.texts.append((path, node, depth))
            if depth < _JSON_DEPTH and node.lstrip()[:1] in ("{", "["):
                try:
                    inner = json.loads(node)
                except (ValueError, RecursionError):
                    return
                self.walk(inner, (*path, "(json)"), depth + 1)
        elif isinstance(node, int | float) and not isinstance(node, bool):
            self.fixed.append(json.dumps(node))


# Keys provider bodies keep media bytes under (OpenAI, Anthropic, Gemini; Bedrock; Ollama).
_MEDIA_KEYS = _MEDIA | {"bytes", "images"}
_CALL_BLOCKS = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})
# Client tool types LiteLLM's mappers rename (web_search_preview to web_search_options, then the
# provider's web search tool; mcp to mcp_servers): the name the request hook allowed still counts.
_RENAMED = {"web_search": ("web_search_preview",), "mcp_servers": ("mcp",)}


def _call_args(node: Mapping[str, Any], key: Any, k: Any) -> bool:
    """``node[k]`` is a tool call's arguments or result a mapper decoded into an object
    (Anthropic tool_use ``input``, Bedrock toolUse ``input``, Gemini function_call ``args`` and
    function_response ``response``, Ollama tool_calls ``function.arguments``): data the model
    or a tool wrote, never a file or media the provider resolves."""
    if k == "input":
        return node.get("type") in _CALL_BLOCKS or key == "toolUse"
    if k == "arguments":  # still a JSON string everywhere else: read as one
        return key == "function" and isinstance(node[k], Mapping)
    if k == "response":  # Gemini reads a part only from its sibling "parts" (or a $ref string)
        return key in ("functionResponse", "function_response")
    return k == "args" and key in ("functionCall", "function_call")


# Keys whose scalar values the keyed scan skips in a schema (their text is still scanned as
# is): JSON Schema words that describe a field, not hold its value ({"password": {"type":
# "string"}} is a password field's schema, not "password: string"). Only in a tool or response
# schema: elsewhere (tool-call inputs, history, metadata) and under a value keyword such a key is
# data, and a dict under one is always read ({"description": {"password": x}} is data).
_UNKEYED = frozenset(
    {"type", "description", "title", "format", "pattern", "$ref", "$schema", "$id", "$comment"}
    | {"required", "nullable", "minLength", "maxLength", "minimum", "maximum", "propertyOrdering"}
    | {"contentEncoding", "contentMediaType", "multipleOf", "exclusiveMinimum"}
    | {"exclusiveMaximum", "minItems", "maxItems", "minProperties", "maxProperties"}
    | {"uniqueItems", "readOnly", "writeOnly", "deprecated", "$anchor", "$dynamicRef"}
)
# Top-level keys holding tool or response schemas (request and provider bodies).
_SCHEMA_ROOTS = frozenset(
    {"tools", "functions", "toolConfig", "tool_config", "response_format", "text", "format"}
    | {"output_format", "output_config", "generationConfig", "generation_config"}
)
_SCHEMA_VALUES = frozenset({"default", "const", "enum", "examples", "input_examples"})
# Schema keys whose own keys are field names (a property named "default" or "type"), not words.
_FIELD_MAPS = frozenset({"properties", "patternProperties", "$defs", "definitions"})


# Top-level keys whose list holds an embeddings request's documents (OpenAI; Hugging Face,
# SageMaker, watsonx; Cohere).
_DOCS = ("input", "inputs", "texts")


def _keyed(dlp: DlpPolicy, node: Any, docs: bool = False) -> list[str] | None:
    """:meth:`DlpPolicy.keyed_texts` of ``node`` (a whole body) without the scalars under
    :data:`_UNKEYED` in its tool and response schemas, so a schema with a ``password``
    property is no credential; its ``default``, ``const``, ``enum`` and ``examples`` still
    are. A top-level ``prompt_cache_key`` is an id despite its name. A JSON string (OpenAI
    ``function.arguments``) is read decoded, its keys labelling its values. Only texts a key
    labelled: a plain string scanned in place may still be redacted there. ``docs``: an
    embeddings body, whose :data:`_DOCS` strings are separate texts: each is read alone, so
    one ending in "password:" does not label the next. None: too deep (fail closed)."""
    plain: set[str] = set()

    def drop(v: Any, depth: int, schema: bool, names: bool = False, json_depth: int = 0) -> Any:
        # names: v's keys are field names (v is a schema's properties map), so a field named
        # default or title is neither a value keyword nor a dropped word.
        if depth > MAX_ARG_DEPTH:  # keyed_texts refuses past this anyway
            return v
        if isinstance(v, Mapping):
            plain.update(map(str, v))
            if names:
                return {k: drop(x, depth + 1, schema, json_depth=json_depth) for k, x in v.items()}
            return {
                k: drop(
                    x,
                    depth + 1,
                    (schema or (depth == 0 and k in _SCHEMA_ROOTS)) and k not in _SCHEMA_VALUES,
                    schema and k in _FIELD_MAPS,
                    json_depth,
                )
                for k, x in v.items()
                if not (schema and k in _UNKEYED and _scalars(x))
                and not (depth == 0 and k == "prompt_cache_key")
            }
        if isinstance(v, list):
            return [drop(x, depth + 1, schema, json_depth=json_depth) for x in v]
        if isinstance(v, str) and json_depth < _JSON_DEPTH and v.lstrip()[:1] in ("{", "["):
            with contextlib.suppress(ValueError, RecursionError):
                return drop(json.loads(v), depth + 1, schema, json_depth=json_depth + 1)
        if isinstance(v, str):
            plain.add(v)
        elif isinstance(v, int | float) and not isinstance(v, bool):
            plain.add(json.dumps(v))
        return v

    parts = [node]
    if docs and isinstance(node, Mapping):
        lists = {k: v for k in _DOCS if isinstance(v := node.get(k), list)}
        rest = {k: [d for d in v if not isinstance(d, str)] for k, v in lists.items()}
        alone = ({k: [d]} for k, v in lists.items() for d in v if isinstance(d, str))
        parts = [{**node, **rest}, *alone]
    found: list[str] = []
    for part in parts:
        texts = dlp.keyed_texts(drop(part, 0, False))
        if texts is None:
            return None
        found += texts
    return [t for t in found if t not in plain]


keyed = _keyed


def _scalars(v: Any) -> bool:
    """A scalar, or a list of them (``"type": ["string", "null"]``, ``"required": [...]``)."""
    return not isinstance(v, Mapping) and not (
        isinstance(v, list) and any(isinstance(x, Mapping | list) for x in v)
    )


def _media(key: Any, value: str) -> bool:
    """Inline media: a data URI, or a long base64 run under a media key (shorter: scanned)."""
    return bool(_DATA_URI.match(value)) or (
        key in _MEDIA_KEYS and len(value) >= 64 and bool(_BASE64.fullmatch(value))
    )


def _opaque_media(value: str) -> bool:
    """Media no scanner reads: a bare base64 run, or a data URI whose payload is one."""
    head, sep, payload = value.partition(",")
    if not sep:
        return bool(_BASE64.fullmatch(value))
    return head.rstrip().lower().endswith(";base64") and bool(_BASE64.fullmatch(payload))


def _tool_entry(path: Path_) -> bool:
    """A tool definition: an item of a ``tools`` list outside the conversation."""
    return (
        len(path) > 1
        and path[-2] == "tools"
        and isinstance(path[-1], int)
        and not {"messages", "contents", "input"} & set(path)
    )


def _file_ref(node: Mapping[str, Any]) -> bool:
    """A provider-side file the check cannot read (OpenAI and Anthropic file ids, Anthropic
    container uploads, Gemini file data: one with a file URI, not a schema property so named).
    Container ids and ``file_ids`` count only in a hosted tool's settings (_tool_refs)."""
    gemini = (node.get(k) for k in ("fileData", "file_data"))
    return (
        isinstance(node.get("file_id"), str)
        or node.get("type") == "container_upload"
        or any(isinstance(v, Mapping) and {"fileUri", "file_uri"} & v.keys() for v in gemini)
    )


def _still_flagged(
    scanner: InjectionScanner,
    text: str,
    depth: int,
    signals: Sequence[str],
    screened: Collection[str],
    w: _Walk,
) -> bool:
    """Whether ``text`` (with ``signals``, flagged whole) stays flagged once the request hook's
    weak strings in it (``screened``: screened alone, signals too weak to flag) are screened
    apart, as the request hook did and as providers that keep them apart are: a mapper that
    joins them (text parts, a system prompt merged into the first turn, tool definitions
    written into the prompt) adds no refusal. Everything else in ``text`` (the mapper's or the
    operator's text, never screened alone) and any signal only the join makes counts with each
    of them, so it refuses as before. A tool result's string (:class:`_ToolText`) counts
    its own signals as :func:`_tool_counted`, as in the request hook."""
    spans: list[tuple[int, int]] = []
    tool_spans: set[tuple[int, int]] = set()
    # As written, JSON-escaped, as Python writes it in a dict's str() (Ollama's tool prompt), or
    # stripped, as a chat template writes a message (litellm_gate._texts). A text also screened
    # as other than a tool result counts in full.
    forms: dict[str, bool] = {}
    for t in screened:
        for f in filter(None, (t, json.dumps(t)[1:-1], repr(t)[1:-1], t.strip())):
            forms[f] = forms.get(f, True) and isinstance(t, _ToolText)
    for form in sorted(forms, key=len, reverse=True):
        at = text.find(form)
        while at >= 0:
            w.tick()
            end = at + len(form)
            free = all(end <= lo or hi <= at for lo, hi in spans)
            if free:
                spans.append((at, end))
                if forms[form]:
                    tool_spans.add((at, end))
            at = text.find(form, end if free else at + 1)
    if not spans:
        return True

    def found(lo: int, hi: int) -> set[str]:
        piece = text[lo:hi]  # off the text's start: no start-anchored signal (see _final)
        return set(scanner.scan(piece if lo == 0 and not depth else f" {piece}").signals)

    cuts = sorted({0, len(text), *(x for span in spans for x in span)})
    own = [found(lo, hi) for lo, hi in spans]
    rest = [found(lo, hi) for lo, hi in itertools.pairwise(cuts) if (lo, hi) not in spans]
    shared = set().union(*rest) | (set(signals) - set().union(*own))
    own = [
        _tool_counted(sig) if span in tool_spans else sig
        for sig, span in zip(own, spans, strict=True)
    ]
    weight = {s.name: s.weight for s in scanner.signals}
    return any(
        min(sum(weight.get(n, 1.0) for n in sig | shared), 1.0) >= scanner.threshold for sig in own
    )


# ---------------------------------------------------------------------------- the checks
class _Memo:
    """Scan verdicts by a digest of the text (never the text itself), least recently used
    dropped past :data:`MEMO_ENTRIES`: a coding client resends the whole history every turn,
    and the final-body gate reads what the request hook just read. A verdict holds no text."""

    def __init__(self) -> None:
        self.items: dict[tuple[Any, ...], Any] = {}
        self.lock = threading.Lock()

    def get(self, key: tuple[Any, ...], text: str, compute: Callable[[], Any]) -> Any:
        digest = hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=20).digest()
        k = (*key, digest)
        with self.lock:
            if k in self.items:
                value = self.items[k] = self.items.pop(k)
                return value
        value = compute()
        with self.lock:
            self.items[k] = value
            if len(self.items) > MEMO_ENTRIES:
                del self.items[next(iter(self.items))]
        return value


class _Scanner(InjectionScanner):
    """``inner``'s verdicts, remembered (:class:`_Memo`), and for a text past its scan limit
    up to :data:`FINAL_MAX_CHARS`, the signals of its overlapping windows (a signal spans far
    less than half a window) instead of a truncated scan. shortcut: hidden_characters counts
    invisible characters per window, so three spread over separate windows do not add up."""

    def __init__(self, inner: InjectionScanner) -> None:
        super().__init__(inner.threshold, max_scan_chars=FINAL_MAX_CHARS)
        self.signals = inner.signals
        self.inner = inner
        self.memo = _Memo()

    def scan(self, text: str) -> ScanResult:
        weight = {s.name: s.weight for s in self.signals}
        if len(text) > FINAL_MAX_CHARS or len(text) <= self.inner.max_scan_chars:
            r = self.memo.get((), text, lambda: self.inner.scan(text))
            r = dataclasses.replace(r, signals=list(r.signals))
            served = _SERVED.get()
            if served is not None and "fake_delimiter" in r.signals and not self._served(text):
                r.signals.remove("fake_delimiter")
                r.score = min(sum(weight.get(n, 0.6) for n in r.signals), 1.0)
                r.flagged = r.score >= self.threshold
            return r
        found: set[str] = set()
        # One short of the limit: a window off the start gets a leading space.
        for lo, hi in _windows([text], size=self.inner.max_scan_chars - 1):
            _live()
            # Off the text's start: no start-anchored signal (a "## System" heading) applies.
            found.update(self.scan(text[lo:hi] if lo == 0 else f" {text[lo:hi]}").signals)
        # exfil_markdown's reference form (an image reference, then anywhere after it a
        # definition with a query) can span more than a window: read once on the whole text.
        ref = next((s for s in self.signals if s.name == "exfil_markdown"), None)
        if ref is not None and ref.name not in found and ref.pattern.search(text):
            found.add(ref.name)
        hits = [s.name for s in self.signals if s.name in found]
        if "hidden_characters" in found:
            hits.insert(0, "hidden_characters")
        score = min(sum(weight.get(n, 0.6) for n in hits), 1.0)
        return ScanResult(score=score, signals=hits, flagged=score >= self.threshold)

    def _served(self, text: str) -> bool:
        """Whether a fake_delimiter token in ``text`` is special on the served model: a served
        family's, one every model reads, or one only a folded view shows (fails closed)."""
        served = _SERVED.get() or frozenset()
        delimiter = next(s.pattern for s in self.signals if s.name == "fake_delimiter")
        found = False
        for view in (text, InjectionScanner.normalize(text)):
            for m in delimiter.finditer(view):
                found = True
                name = re.sub(r"[<>\[\]|\uff5c/]", "", m.group()).lower().replace("\u2581", "_")
                families = _TOKEN_FAMILIES.get(name)
                if families is None or families & served:
                    return True
        return not found


class _CheckerBase:
    """What every check of :class:`Checker` shares: config, scanner, limits, audit log."""

    def __init__(self, config: PluginConfig, scanner: InjectionScanner | None = None) -> None:
        self.config = config
        self.scanner = _Scanner(
            scanner or build_scanner(profile=config.profile)
        )  # one for all calls
        self.memo = _Memo()

    def timeout(self, chars: int) -> float:
        """The time a check of ``chars`` characters gets (see :data:`CHECK_S_PER_CHAR`)."""
        base = self.config.timeout_s
        return max(base, min(base + chars * CHECK_S_PER_CHAR, MAX_CHECK_S))

    def _upstream(self, text: str, cap: bool = True) -> DlpResult:
        """``dlp.scan(text, "upstream")``, its matches remembered (:class:`_Memo`). A text past
        the detectors' scan limit, up to :data:`FINAL_MAX_CHARS`, is read in overlapping
        windows: its matches, its text unchanged (the caller refuses an acted match there)."""
        dlp = self.config.dlp
        if len(text) > FINAL_MAX_CHARS:
            return dlp.scan(text, "upstream", cap=cap)  # scan_limit
        if len(text) <= DEFAULT_MAX_SCAN_CHARS:
            key = ("upstream", dlp.clock().date())  # allowlist entries expire by the day
            found = self.memo.get(key, text, lambda: tuple(dlp.find(text, "upstream")))
            return dlp._result(text, list(found), cap)
        seen: dict[tuple[int, int, str], DlpMatch] = {}
        for lo, hi in _windows([text]):
            _live()
            for m in self._upstream(text[lo:hi], cap=False).matches:
                at = lo + m.offset
                seen.setdefault((at, m.length, m.kind), dataclasses.replace(m, offset=at))
        matches = sorted(seen.values(), key=lambda m: m.offset)
        # Its action and records only: the windows' spans can overlap, so nothing is rewritten.
        return dataclasses.replace(dlp._result("", matches, False), text=text)

    def _escaped(self, text: str, path: str, found: set[tuple[str, str, str]]) -> list[DlpMatch]:
        """The gateway's :func:`~agentsec.gateway.outbound.escaped` (string escapes decoded
        anywhere in ``text``, level by level, as blocks) read through :meth:`_upstream`, so a long
        text is scanned in windows as it is raw, not refused for its size. HTML references
        (&quot;, &#95;) are decoded there too."""
        if "\\" not in text and not ENTITY_REF.search(text):
            return []
        from agentsec.gateway.outbound import escaped  # imports this module: not at the top

        dlp = self.config.dlp
        scan = SimpleNamespace(scan=lambda t, _s: self._upstream(t), strictest=dlp.strictest)
        return escaped(text, path, scan, found)  # type: ignore[arg-type]

    @property
    def enforce(self) -> bool:
        return self.config.mode == "enforce"

    def _logger(self, data: Mapping[str, Any], who: Mapping[str, Any]) -> AuditLogger:
        dlp = self.config.dlp
        actor = who.get("actor") or "anonymous"
        # The client may set LiteLLM's call id (x-litellm-call-id): bound to the key, so one
        # key cannot file its records under another key's call.
        call_id = _text(data.get("litellm_call_id"))
        owner = who.get("key_hash") or actor
        session = _sha256(f"{owner}\0{call_id}")[:32] if call_id else uuid.uuid4().hex
        log = self.config.audit.bind(
            actor=actor, session_id=session, email_key=dlp.fingerprint_key, detectors=dlp.detectors
        )
        if CANCEL.get() is not None:
            log.sink = _LiveSink(log.sink)
        if self.config.risk is not None:
            # One count per hook call: the session id comes from a call id the client may
            # set, so a repeated one must not fold every request into one.
            risk, nonce = self.config.risk, uuid.uuid4().hex
            log.observer = lambda lg, rec: risk.observe(lg, rec, nonce)
            log._risk_request = nonce  # type: ignore[attr-defined]
        return log

    def _ctx(self, data: Mapping[str, Any], who: Mapping[str, Any]) -> _Ctx:
        """Per-call state. Team policy by the authenticated key's team, never a client field."""
        log = self._logger(data, who)
        cfg = self.config
        policy, name = self._policy(who)
        guard = ToolGuard(policy, audit=log, dlp=cfg.dlp, report_only=not self.enforce)
        mw = AgentMiddleware(
            guard=guard,
            output_guard=cfg.output_guard,
            scanner=self.scanner,
            audit=log,
            block_on_injection=cfg.block_on_injection,
            spotlight_untrusted=False,
            report_only=not self.enforce,
        )
        return _Ctx(log, mw, guard, Session(id=log.session_id), name)

    def _policy(self, who: Mapping[str, Any]) -> tuple[Policy, str]:
        team = who.get("team")
        if team is not None and team in self.config.team_policies:
            return self.config.team_policies[team], f"team:{team}"
        return self.config.policy, "default"

    def _policy_rev(self, who: Mapping[str, Any]) -> str | None:
        """The revision of the policy file that decides for ``who``, as the gateway writes it."""
        return self.config.policy_revs.get(self._policy(who)[1])

    def _block(
        self,
        c: _Ctx,
        code: str,
        message: str,
        status: int = 400,
        reason_code: str | None = None,
        **data: Any,
    ) -> None:
        """``code`` is what the client sees; ``reason_code``, where it says less than the audit
        record should (``injection`` for a text too long to scan)."""
        top = decided(reason_code or INPUT_CODES.get(code, "input.blocked"), self.enforce)
        rev = self.config.policy_revs.get(c.policy_name)
        c.log.log(
            "litellm_input_blocked", top, code=code, policy_rev=rev, enforced=self.enforce, **data
        )
        if self.enforce:
            raise Blocked(code, message, status=status)
