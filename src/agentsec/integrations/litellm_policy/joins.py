"""Text across parts: join windows, the audit scan of joined parts, and cross-part matches."""

from __future__ import annotations

import bisect
import contextvars
import dataclasses
import functools
import itertools
import re
from collections.abc import (
    Callable,
    Collection,
    Iterable,
    Mapping,
    Sequence,
)
from typing import Any

from agentsec.integrations.litellm_policy.config import _Ctx, _live, _Stop
from agentsec.integrations.litellm_policy.constants import (
    _TOOL_ONLY,
    JOIN_MIN_REACH,
    JOIN_RUN_CHARS,
    JOIN_SCAN_RATIO,
    Path_,
    _tool_counted,
)
from agentsec.integrations.litellm_policy.walk import _EVIDENCE, _item, _items
from agentsec.middleware.dlp import (
    DlpMatch,
    DlpPolicy,
    DlpResult,
)
from agentsec.middleware.injection import COMPACT as _COMPACT
from agentsec.middleware.injection import InjectionScanner, ScanResult
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS, find_sensitive


@dataclasses.dataclass
class _Joins:
    """One check's join-window budget (``left``; None: each run on its own) and the windows
    each run got, so every scan of a run in the check uses the same ones."""

    left: float | None = None
    seen: dict[tuple[str, ...], list[tuple[int, int]]] = dataclasses.field(default_factory=dict)


_JOINS: contextvars.ContextVar[_Joins | None] = contextvars.ContextVar(
    "agentsec_joins", default=None
)


def _join_budget(groups: Iterable[tuple[Any, Sequence[str]]]) -> None:
    """Start the current check's shared join budget from its text runs (see :data:`_JOINS`)."""
    joins = _JOINS.get()
    if joins is not None:
        size = sum(len(p) for _, group in groups for p in group)
        # Twice: each text is scanned joined in about two runs (its LiteLLM join, and its
        # content list, turn or audit record).
        joins.left = 2 * max(JOIN_RUN_CHARS, JOIN_SCAN_RATIO * size)


def _end(m: re.Match[str] | None) -> int:
    if m is None:  # a pattern with {0,n} always matches
        raise RuntimeError("reach pattern did not match")
    return m.end()


def _windows(
    parts: Sequence[str],
    reach: int = 1024,
    size: int = DEFAULT_MAX_SCAN_CHARS,
    budget: bool = False,
) -> list[tuple[int, int]]:
    """Where to scan the no-separator join of ``parts``: all of it (past the detectors' scan
    limit, in windows of that size overlapping by half, so a match up to half of it long is
    whole in one), and, at each join with no whitespace on either side (the character before
    can defeat a key's boundary guard: ``abcd1234_`` + ``Authorization``, ``4`` + ``--password``),
    the parts ending and the parts starting there, as each part alone ends or starts with a
    boundary. ``budget`` (the LiteLLM hooks, which have no part cap; the gateway caps parts at
    MAX_EXTRA_PARTS): the joins add at most :data:`JOIN_RUN_CHARS` or :data:`JOIN_SCAN_RATIO`
    times the text, and within the check's shared budget (:data:`_JOINS`), by halving ``reach``
    (whole adjacent parts are always in), else ``_Stop("too_many_parts")``.
    shortcut: about ``reach`` non-whitespace chars of whole parts each way (whitespace runs are
    in whole, charged to the budget); raise it for longer split secrets."""
    shared = _JOINS.get() if budget else None
    if shared is not None and (hit := shared.seen.get(key := tuple(parts))) is not None:
        return hit
    starts = [0, *itertools.accumulate(len(p) for p in parts)]
    joined = "".join(parts)
    step = size // 2
    out = {(lo, min(lo + size, len(joined))) for lo in range(0, max(len(joined) - step, 1), step)}
    glued = [
        k
        for k in range(1, len(parts))
        if 0 < (e := starts[k]) < len(joined)
        and not (joined[e - 1].isspace() or joined[e].isspace())
    ]
    # Each join's windows are about 2 * reach however short its parts: thousands of tiny parts
    # would cost about 1,000 times their size to scan.
    limit = max(JOIN_RUN_CHARS, JOIN_SCAN_RATIO * len(joined)) if budget else float("inf")
    if shared is not None and shared.left is not None:
        # And out of the request's budget: many small runs do not each get JOIN_RUN_CHARS.
        limit = min(limit, shared.left)
    n = len(joined)
    rev = joined[::-1] if glued else ""  # once per run: the backward reach matches on it
    while True:
        wins: set[tuple[int, int]] = set()
        left = limit
        # ``reach`` non-whitespace chars: padding between a key and its value takes no reach.
        ahead = re.compile(rf"(?:\s*+\S){{0,{reach}}}")
        for k in glued:
            e = starts[k]
            _live()
            # At least ``reach`` chars each way: a long value after a short key is scanned with
            # it. Out to the next whole part when that part is short (the same windows recur
            # at nearby joins, so many tiny parts cost no more), else cut mid-part.
            t = n - _end(ahead.match(rev, n - e))
            j = bisect.bisect_right(starts, t) - 1
            lo = min(starts[j] if starts[j + 1] - starts[j] <= reach else t, starts[k - 1])
            t = _end(ahead.match(joined, e))
            j = bisect.bisect_left(starts, t)
            hi = max(starts[j] if starts[j] - starts[j - 1] <= reach else t, starts[k + 1])
            for win in ((lo, e), (e, hi)):
                # One whole part is that part alone, which every caller scans on its own (or
                # its audit record's redactor does): a 75k-character part is not scanned twice.
                if win in ((starts[k - 1], e), (e, starts[k + 1])):
                    continue
                if win not in out and win not in wins:
                    wins.add(win)
                    left -= win[1] - win[0]
            if left < 0:
                break
        if left >= 0:
            windows = sorted(out | wins)
            if shared is not None:
                if shared.left is not None:
                    shared.left -= limit - left
                shared.seen[key] = windows
            return windows
        if reach <= JOIN_MIN_REACH:
            raise _Stop("too_many_parts")
        reach = max(reach // 2, JOIN_MIN_REACH)


windows = _windows


def _audit_text(c: _Ctx, parts: Sequence[str]) -> str:
    """Strings joined with newlines for an audit record, with what their no-separator join
    shows cut out first (see ``audit_parts``)."""
    if sum(map(len, parts)) > DEFAULT_MAX_SCAN_CHARS:
        return "\n".join(parts)  # longer still with newlines: the logger withholds it whole
    return "\n".join(audit_parts(parts, getattr(c.log, "detectors", ()), budget=True))


def audit_parts(
    parts: Sequence[str], extra: tuple[Any, ...] = (), budget: bool = False
) -> list[str]:
    """``parts`` with every sensitive span found in their no-separator join (as LiteLLM,
    clients and model servers join them) replaced where it falls. An audit record's own
    redactor sees the parts apart: a secret split across them matches in none, and a value
    wholly inside one part (``pw='`` + ``S3cr3t'``) needs the key in the part before it.
    ``raw``: a trailing superscript or zero-width-joined letter breaks a folded match.
    ``budget``: see :func:`_windows`; past it every part is withheld."""
    if len(parts) < 2:
        return list(parts)
    joined = "".join(parts)
    starts = [0, *itertools.accumulate(len(p) for p in parts)]
    spans: dict[int, list[tuple[int, int, str]]] = {}

    @functools.cache
    def emails(i: int) -> frozenset[int]:
        found = find_sensitive(parts[i], include_email=True, max_scan_chars=len(parts[i]))
        return frozenset(f.start for f in found if f.kind == "email")

    try:
        windows = _windows(parts, budget=budget)
    except _Stop:  # too many joins to redact: withheld, as the logger withholds an unscanned text
        return ["[REDACTED:scan_limit]"] * len(parts)
    for lo, hi in windows:
        _live()
        text = joined[lo:hi]
        found = find_sensitive(
            text, include_email=True, extra=extra, max_scan_chars=len(text), raw=True
        )
        for f in found:
            start, stop = f.start + lo, f.end + lo
            first = bisect.bisect_right(starts, start) - 1
            last = bisect.bisect_right(starts, stop - 1) - 1
            # An address the logger finds in its own part needs no key: left to it, it keeps
            # its HMAC fingerprint (the join may glue the next part to its TLD: that is cut).
            own = f.kind == "email" and start - starts[first] in emails(first)
            for i in range(first + own, last + 1):
                cut = (max(start, starts[i]) - starts[i], min(stop, starts[i + 1]) - starts[i])
                if cut[0] < cut[1]:
                    spans.setdefault(i, []).append((*cut, f.kind))
    out = list(parts)
    for i, cuts in spans.items():
        _live()
        # A join cut can erase this part's key (`--password`, `Authorization`) whose value the
        # join never matched (no key boundary after the previous part): cut what the part shows
        # alone too. Its own addresses the cuts leave whole stay with the logger (fingerprint).
        cuts += [
            (f.start, f.end, f.kind)
            for f in find_sensitive(
                parts[i], include_email=True, extra=extra, max_scan_chars=len(parts[i]), raw=True
            )
            if f.kind != "email" or any(a < f.end and f.start < b for a, b, _ in cuts)
        ]
        merged: list[list[Any]] = []
        for a, b, kind in sorted(cuts):
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b, kind])
        for a, b, kind in reversed(merged):
            out[i] = f"{out[i][:a]}[REDACTED:{kind}]{out[i][b:]}"
    return out


def _is_tool_result(part: Any) -> bool:
    """An Anthropic ``tool_result`` block, or a server tool's (``mcp_tool_result``,
    ``web_fetch_tool_result``, ``code_execution_tool_result``...)."""
    return isinstance(part, dict) and str(part.get("type")).endswith("tool_result")


# Responses items whose result sits in the item itself (the call's arguments do not).
_CALL_RESULTS = {"mcp_call": ("output", "error"), "code_interpreter_call": ("outputs",)}
_RESULT_KEYS = ("toolResult", "functionResponse", "function_response")


def _in_tool_result(node: Any, path: Path_) -> bool:
    """Whether ``path`` in ``node`` lies in a tool's result, as :func:`_upstream_joins` reads
    one: a tool or function message, a Responses ``*_output`` item or ``mcp_call`` /
    ``code_interpreter_call`` output, an Anthropic ``tool_result`` block (a server tool's
    too), a Converse ``toolResult`` or a Gemini ``functionResponse``."""
    prev: Any = None
    for key in path:
        if isinstance(node, dict):
            kind = node.get("type")
            if node.get("role") in ("tool", "function") or _is_tool_result(node):
                return True
            if isinstance(kind, str) and kind.endswith("_output"):
                return True
            # A result key on a content block or part (a list's item), not one inside a
            # call's arguments ({"functionCall": {"args": {"functionResponse": ...}}}).
            if key in _RESULT_KEYS and isinstance(prev, int):
                return True
            if isinstance(kind, str) and key in _CALL_RESULTS.get(kind, ()):
                return True
            node = node.get(key)
        elif isinstance(node, list) and isinstance(key, int) and 0 <= key < len(node):
            node = node[key]
        else:
            return False
        prev = key
    return False


_CUT: Any = object()  # in _upstream_joins: a tool result starts here


class _Result(str):
    """A string of a tool's result in :func:`_upstream_joins`; ``at`` tells one result from
    another (the same text elsewhere, a user quoting it, is not one)."""

    at: int

    def __new__(cls, text: str, at: int) -> _Result:
        self = super().__new__(cls, text)
        self.at = at
        return self


def _marked(found: list[Any], at: int) -> list[Any]:
    """``found``'s strings as the result ``at``'s, but for a result nested in it (its own)."""
    return [t if t is _CUT or isinstance(t, _Result) else _Result(t, at) for t in found]


def _upstream_joins(body: Mapping[str, Any], turns: bool = False) -> list[Any]:
    """The strings LiteLLM joins with no separator across items, in its order: a prompt list
    (Ollama's text path), and every message's content then its ``search_results`` texts
    (get_str_from_messages / convert_content_list_to_str), the system prompt or instructions
    first (the bridges make them the first message). Tool output is content too: the bridges
    make a Responses item's ``output`` and an Anthropic ``tool_result`` block's own ``content``
    tool messages, the latter ahead of the rest of its message. ``turns``: one join per run the
    model reads as one turn instead (the system prompt, then each run of consecutive messages
    of one role, which Converse merges, a tool result's in the user's turn), each at its first
    message's path. A tool result starts a run of its own there: separate calls' results are
    separate texts, though the user text after one is read on from it. A tool result's strings
    are :class:`_Result`, each result's own ``at``."""
    ids = itertools.count()

    def text(value: Any) -> list[str]:
        return [value] if isinstance(value, str) else []

    def content(value: Any, nested: bool = False) -> list[Any]:  # strings and _CUT
        if not isinstance(value, list):
            return text(value)
        out: list[Any] = []
        # The /v1/messages bridge sends a message's tool_result blocks first, as tool messages.
        for part in sorted(value, key=lambda p: not _is_tool_result(p)):
            if isinstance(part, dict):
                result = part.get("toolResult")  # a Converse body's tool result
                cut = _is_tool_result(part) or isinstance(result, dict)
                part = result if isinstance(result, dict) else part
                t = part.get("text")
                found = text(t) if isinstance(t, str) else content(part.get("content"), True)
                out += [_CUT, *_marked(found, next(ids))] if cut else found
            elif nested:  # the bridge reads a bare string in a tool_result's content as text
                out += text(part)
        return out

    joins: list[Any] = []
    prompt = body.get("prompt")
    if isinstance(prompt, list):
        joins.append((("prompt",), [p for p in prompt if isinstance(p, str)]))
    for key in ("messages", "input"):
        items = body.get(key)
        if key == "input" and isinstance(items, str):  # Responses: one user message
            items = [{"role": "user", "content": items}]
        if not isinstance(items, list):
            continue
        group: list[str] = []
        for head in ("system", "instructions"):
            group += [t for t in content(body.get(head)) if t is not _CUT]
        where: Path_ = (key,)
        role: Any = object()  # no message's role: the first message starts a run
        for i, m in enumerate(items):
            if not isinstance(m, dict):
                continue
            kind = str(m.get("type"))
            tool = m.get("role") in ("tool", "function") or kind.endswith("_output")
            tool = tool or kind in _CALL_RESULTS
            if turns and ("user" if tool else m.get("role")) != role:
                joins.append((where, group))
                where, group, role = (key, i), [], "user" if tool else m.get("role")
            found = content(m.get("content")) + content(m.get("output"))
            for t in [_CUT, *_marked(found, next(ids))] if tool else found:
                if t is not _CUT:
                    group.append(t)
                elif turns and group:
                    joins.append((where, group))
                    where, group = (key, i), []
            results = m.get("search_results")
            for r in results if isinstance(results, list) else []:
                if not isinstance(r, dict):
                    continue
                group += text(r.get("source")) + text(r.get("title"))
                found = content(r.get("content") if isinstance(r.get("content"), list) else None)
                group += [t for t in found if t is not _CUT]
        joins.append((where, group))
    return joins


def _join_signals(
    scanner: InjectionScanner,
    parts: Sequence[str],
    tick: Callable[[], None],
    tool: Collection[str] = (),
    budget: bool = True,
) -> ScanResult | None:
    """Injection signals in the join of ``parts`` (one run the model reads) that no
    part has alone, when with one part's own they flag: an instruction split across the parts.
    Signals of separate parts never add up, as each part alone was screened. A part in ``tool``
    (a tool's result) counts its own signals as :func:`_tool_counted`. A :data:`_TOOL_ONLY`
    signal counts where it lies in one tool's result: in the join of a run of that result's
    parts (:class:`_Result`, by occurrence: the same text quoted by a user is not one)."""
    parts = [p for p in parts if p]
    if len(parts) < 2:
        return None
    weight = {s.name: s.weight for s in scanner.signals}
    own: list[set[str]] = []
    runs: list[list[int]] = []  # [first, last + 1) of each run of one tool result's parts
    ats = [p.at if isinstance(p, _Result) else None for p in parts]
    for i, at in enumerate(ats):
        if at is not None and runs and runs[-1][1] == i and ats[i - 1] == at:
            runs[-1][1] = i + 1
        elif at is not None:
            runs.append([i, i + 1])

    def in_results(name: str, text: str, starts: list[int], lo: int, hi: int) -> bool:
        for first, last in runs:
            a, b = max(lo, starts[first]), min(hi, starts[last])
            if a < b:
                tick()
                if name in scanner.scan(text[a:b] if a == 0 else f" {text[a:b]}").signals:
                    return True
        return False

    def alone(p: str) -> set[str]:
        tick()
        return set(scanner.scan(p).signals)

    # The model may read two parts as one word ("instruc" + "tions") or as two ("previous" +
    # "instructions"): the join is screened both ways.
    for spaced in (parts, [*(f"{p} " for p in parts[:-1]), parts[-1]]):
        text = "".join(spaced)
        starts = [0, *itertools.accumulate(map(len, spaced))]
        # budget: the LiteLLM hooks have no part cap; the gateway caps parts and passes False
        for lo, hi in _windows(spaced, budget=budget):
            tick()
            found = set(scanner.scan(text[lo:hi] if lo == 0 else f" {text[lo:hi]}").signals)
            found.discard("encoded_blob")  # runs of letters glued across parts (two hashes)
            # hidden_characters counts invisible characters across the parts: alone, or beside
            # a weak signal (tool_coercion, ai_addressed), it is the join adding up stray ones
            # (emoji joiners, bidi isolates); beside a phrase signal the compact view reads (one
            # split across parts with invisibles in and between words) it counts as in one text.
            if not found & _COMPACT.keys():
                found.discard("hidden_characters")
            if not found:
                continue
            own = own or [alone(p) for p in parts]
            new = found.difference(*own)
            counted = [
                _tool_counted(o) if p in tool else o for o, p in zip(own, parts, strict=True)
            ]
            only = {
                n: _TOOL_ONLY[n]
                for n in new & _TOOL_ONLY.keys()
                if in_results(n, text, starts, lo, hi)
            }
            score = max(
                min(sum(only.get(n, weight.get(n, 1.0)) for n in o | new), 1.0) for o in counted
            )
            if new - {"hidden_characters"} and score >= scanner.threshold:
                return ScanResult(score=score, signals=sorted(new), flagged=True)
    return None


join_signals = _join_signals


def _acted_spans(matches: Sequence[DlpMatch]) -> list[tuple[int, int]]:
    """Where a string's own DLP scan redacts or blocks, as (start, stop) in that string."""
    return [(m.offset, m.offset + m.length) for m in matches if m.action in ("redact", "block")]


def _cross_matches(
    dlp: DlpPolicy,
    parts: Sequence[str],
    known: Mapping[str, list[tuple[int, int]]],
    surface: str = "upstream",
    scan: Callable[..., DlpResult] | None = None,
    budget: bool = False,
) -> list[DlpMatch]:
    """Redact or block matches in the no-separator join of the unredacted ``parts`` that no
    part's own scan acts on at that span: one across a part boundary, or one whose context
    (``password = ``) is in an earlier part. Unredacted, since redacting one part can hide the
    rest of a match (``DB_PASSWORD=Hunt`` then ``er2...``). A match within a span a part's own
    scan acts on is skipped: it is redacted whole in its part (or, where two parts' spans
    meet, in both). ``known``: each part's acted spans, by text, where already scanned.
    ``budget``: see :func:`_windows`.
    ``scan``: ``dlp.scan`` on ``surface`` (by default), or one that remembers its verdicts."""
    scan = scan or functools.partial(dlp.scan, surface=surface)
    text = "".join(parts)
    starts = itertools.accumulate((len(p) for p in parts), initial=0)
    covered: list[list[int]] = []  # the acted spans in the joined text, merged, in order
    for start, p in zip(starts, parts, strict=False):
        own = known[p] if p in known else _acted_spans(scan(p, cap=False).matches)
        for a, b in own:
            if covered and start + a <= covered[-1][1]:
                covered[-1][1] = max(covered[-1][1], start + b)
            else:
                covered.append([start + a, start + b])
    lows = [a for a, _ in covered]

    def redacted(lo: int, hi: int) -> bool:
        i = bisect.bisect_right(lows, lo) - 1
        return i >= 0 and hi <= covered[i][1]

    out: list[DlpMatch] = []
    for lo, hi in _windows(parts, budget=budget):
        _live()
        # Uncapped: 50 covered matches in front must not push a crossing one out of the records.
        out += [
            m
            for m in scan(text[lo:hi], cap=False).matches
            if m.action in ("redact", "block")
            and not redacted(lo + m.offset, lo + m.offset + m.length)
        ]
    return out


cross_matches = _cross_matches


def _answer_taint(view: Any) -> list[str]:
    """Hosted tool results inside the answer itself (Anthropic server tool results, Responses
    hosted *_call items, web citations): the model read them before it made this answer's
    calls. Judged as the same items would be in the next request's history."""
    if not isinstance(view, dict):
        return []
    sources = [k for k in _EVIDENCE if view.get(k)]
    for key in ("content", "output"):
        _items(view.get(key), (key,), sources)
    choices = view.get("choices")
    for i, choice in enumerate(choices if isinstance(choices, list) else []):
        for key in ("message", "delta"):
            m = choice.get(key) if isinstance(choice, dict) else None
            if isinstance(m, dict):  # its own calls are what is being authorized
                rest = {k: v for k, v in m.items() if k not in ("tool_calls", "function_call")}
                _item(rest, ("choices", i, key), sources)
    return sources
