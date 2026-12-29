"""The scan: the literal prefilter, find_sensitive, redact_text and warm."""

from __future__ import annotations

import bisect
import functools
import hashlib
import itertools
import re
import threading
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from typing import Any

from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.redact.fold import (
    _CONTROL,
    _EACH_RUN,
    _FOLD_RUN,
    _JOIN_RUN,
    _JOIN_RUNS_C1,
    ANY_CONTROL,
    C1,
    DEFAULT_MAX_SCAN_CHARS,
    ESCAPED_TAG,
    INLINE_TAG,
    TAG_RUN,
    _folded,
    _lowered,
    _scan_fold_char,
    _strip_char,
)
from agentsec.middleware.redact.rule import Finding, _in_jwk, _Rule
from agentsec.middleware.redact.rules_vendor import (
    _EMAIL,
    _PREFIXED_RULES,
    _RAW_RULES,
    _RULES,
    _SECRET_RULES,
)
from agentsec.middleware.redact.tables import _table_findings
from agentsec.middleware.redact.views import (
    _ESC,
    _HTML_REF,
    _b64_views,
    _doubled_views,
    _esc_decoded,
    _esc_windows,
    _line_views,
    _pct_windows,
    _spaced_views,
)

# Literal prefilter: from a rule's parsed regex, a set of lowercase ASCII strings one of which
# every match must contain. A text (see fold._lowered) holding none of them cannot match, so
# the rule's search is skipped: same findings, without ~170 full scans of ordinary prose.
_PREFILTER_ON = True  # tests turn it off to compare against the unfiltered scan
try:  # private modules: a Python without them scans unfiltered
    from re import _constants as _c
    from re import _parser

    _REPEATS = (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT)
except Exception:  # pragma: no cover
    _PREFILTER_ON = False
_MAX_SET = 64
_Lits = frozenset[str] | None


def _minimal(lits: frozenset[str]) -> frozenset[str]:
    """Drop a string that holds another one: a text holding it holds the shorter one too."""
    kept: list[str] = []
    for s in sorted(lits, key=len):
        if not any(t in s for t in kept):
            kept.append(s)
    return frozenset(kept)


def _best(candidates: list[frozenset[str]]) -> _Lits:
    ok = [_minimal(c) for c in candidates if c and "" not in c]
    ok = [c for c in ok if len(c) <= _MAX_SET]
    return max(ok, key=lambda c: (min(map(len, c)), -len(c)), default=None)


_Memo = dict[int, tuple[_Lits, _Lits]]


def _elem(op: Any, av: Any, memo: _Memo) -> tuple[_Lits, _Lits]:
    """(exact, required) for one parsed element; see _lits. An element not named here is
    unknown: (None, None), so it never adds a literal or extends a start."""
    c = _c
    if op is c.LITERAL:
        return (frozenset({chr(av).lower()}) if 1 < av < 128 else None), None
    if op is c.IN:
        if all(o is c.LITERAL and 1 < a < 128 for o, a in av) and len(av) <= 8:
            return frozenset(chr(a).lower() for _, a in av), None  # no NUL or \x01: _AFTER, _AT_0
        return None, None
    if op in (c.AT, c.ASSERT, c.ASSERT_NOT):  # zero-width
        return frozenset({""}), None
    if op not in (c.SUBPATTERN, c.ATOMIC_GROUP, c.BRANCH, *_REPEATS):
        return None, None
    if id(av) in memo:
        return memo[id(av)]
    exact: _Lits = None
    req: _Lits = None
    if op is c.SUBPATTERN:
        exact, req = _lits(av[3], memo)
    elif op is c.ATOMIC_GROUP:
        exact, req = _lits(av, memo)
    elif op is c.BRANCH:
        parts = [_lits(b, memo) for b in av[1]]
        if all(e is not None for e, _ in parts):
            exact = frozenset().union(*(e for e, _ in parts if e is not None))
        if all(r is not None for _, r in parts):
            req = frozenset().union(*(r for _, r in parts if r is not None))
    else:  # a repeat
        lo, hi, sub = av
        e, r = _lits(sub, memo)
        if lo >= 1:
            req = r if r is not None else e
        if hi == 1 and e is not None:
            exact = e if lo == 1 else e | {""}
    if exact is not None and len(exact) > _MAX_SET:
        exact = None
    memo[id(av)] = exact, req
    return exact, req


def _lits(items: Iterable[tuple[Any, Any]], memo: _Memo) -> tuple[_Lits, _Lits]:
    """(exact, required) for a parsed sequence: exact, every string the sequence matches (None:
    not a small finite set); required, a set one of which every match contains (None: none)."""
    run: frozenset[str] = frozenset({""})  # exact strings of the elements since the last break
    whole: _Lits = run
    candidates: list[frozenset[str]] = []
    for op, av in items:
        exact, req = _elem(op, av, memo)
        if req is not None:
            candidates.append(req)
        if exact is not None and len(run) * len(exact) <= _MAX_SET:
            run = frozenset(a + b for a in run for b in exact)
        else:
            candidates.append(run)
            run = exact if exact is not None else frozenset({""})
        if whole is not None:
            whole = (
                frozenset(a + b for a in whole for b in exact)
                if exact is not None and len(whole) * len(exact) <= _MAX_SET
                else None
            )
    candidates.append(run)
    return whole, _best(candidates)


def _starts(items: Iterable[tuple[Any, Any]], memo: _Memo, free: bool = True) -> _Lits:
    """A set of lowercase strings every match of a parsed sequence starts with (None: none).
    ``free``: no anchor stands before it, so what an optional repeat reads is worth a look."""
    c = _c
    run: frozenset[str] = frozenset({""})
    items = list(items)
    for at, (op, av) in enumerate(items):
        if run == {""} and (anchor := _anchor(op, av, memo)) is not None:
            # What follows starts at the same place: its literals, if any, are rarer.
            return _starts(items[at + 1 :], memo, False) or anchor
        exact, _ = _elem(op, av, memo)
        if exact is not None and len(run) * len(exact) <= _MAX_SET:
            run = frozenset(a + b for a in run for b in exact)
            continue
        if (
            free and op in _REPEATS and av[0] == 0 and run == {""}
        ):  # \\{0,7}["']: with it or without
            some, none = _starts(av[2], memo, free), _starts(items[at + 1 :], memo)
            return None if some is None or none is None else _prefixes(some | none)
        head: _Lits = None
        if op is c.SUBPATTERN:
            head = _starts(av[3], memo, free)
        elif op is c.ATOMIC_GROUP:
            head = _starts(av, memo, free)
        elif op in _REPEATS and av[0] >= 1:
            head = _starts(av[2], memo, free)
        elif op is c.BRANCH:
            heads = [_starts(b, memo, free) for b in av[1]]
            if all(h is not None for h in heads):
                head = _prefixes(frozenset().union(*(h for h in heads if h is not None)))
        if head is not None and run == {""}:
            run = head
        elif head is not None and len(run) * len(head) <= 4 * _MAX_SET:
            if not any(h[0] in (_AFTER, _AT_0) for h in head):  # an anchor ends a start
                run = frozenset(a + b for a in run for b in head)
        break
    return None if "" in run else _prefixes(run)


# Start tokens that are positions, not literals: _AT_0, the text's start; _AFTER + c, right
# after a c. The literals hold neither character (see _elem).
_AFTER, _AT_0 = "\x00", "\x01"


def _anchor(op: Any, av: Any, memo: _Memo) -> _Lits:
    """Start tokens for a zero-width element that pins where a match starts: ^ (with or
    without re.M), \\A, a one-character lookbehind, or a group or alternation of such that
    matches only the empty string; None for any other element (a group that goes on to
    consume text after its anchor starts where _starts reads its body)."""
    c = _c
    if op in (c.SUBPATTERN, c.BRANCH) and _elem(op, av, memo)[0] != {""}:
        return None
    if op is c.AT and av in (c.AT_BEGINNING, c.AT_BEGINNING_LINE, c.AT_BEGINNING_STRING):
        return frozenset({_AT_0, _AFTER + "\n"})
    if op is c.ASSERT and av[0] == -1 and len(av[1]) == 1:
        ((o, a),) = av[1]
        chars = [a] if o is c.LITERAL else [x for k, x in a if k is c.LITERAL] if o is c.IN else []
        if chars and (o is c.LITERAL or len(chars) == len(a)) and all(1 < x < 128 for x in chars):
            return frozenset(_AFTER + chr(x).lower() for x in chars)
        return None
    if op is c.SUBPATTERN and len(av[3]) >= 1:
        return _anchor(av[3][0][0], av[3][0][1], memo)
    if op is c.BRANCH:
        alts = [_anchor(b[0][0], b[0][1], memo) if len(b) >= 1 else None for b in av[1]]
        if all(x is not None for x in alts):
            return frozenset().union(*(x for x in alts if x is not None))
    return None


def _prefixes(lits: frozenset[str]) -> frozenset[str]:
    """Drop a string that starts with another one: a match starting with it starts with both."""
    kept: list[str] = []
    for s in sorted(lits, key=len):
        if not any(s.startswith(t) for t in kept):
            kept.append(s)
    return frozenset(kept)


def _builtin_keys() -> list[tuple[re.Pattern[str], tuple[str, int]]]:
    # re.ASCII (and re.UNICODE) change no literal: _RAW_RULES share _RULES' analysis.
    return [
        (p, (p.pattern, p.flags & ~(re.ASCII | re.UNICODE)))
        for r in (*_RULES, *_RAW_RULES, _EMAIL)
        for p in (r.pattern, *r.lead)
    ]


def computed_builtin_analysis() -> dict[tuple[str, int], tuple[_Lits, _Lits]]:
    """_analyze for every built-in rule, from scratch (about 2 s): what
    scripts/gen_redact_analysis.py writes to _redact_analysis.py."""
    done: dict[tuple[str, int], tuple[_Lits, _Lits]] = {}
    for _pattern, key in _builtin_keys():
        if key not in done:
            done[key] = _analyze(*key)
    return done


@functools.cache
def _builtin_analysis() -> dict[re.Pattern[str], tuple[_Lits, _Lits]]:
    """_analyze for every built-in rule, once. Rules passed in ``extra`` (operator-written
    DLP detectors, PII matchers) are not in it: they always run unfiltered. Read from the
    generated table, so a short-lived process (a hook, one per tool call) does not parse
    every rule on its first scan; a rule missing from the table is analysed here."""
    from agentsec.middleware._redact_analysis import ANALYSIS

    done: dict[tuple[str, int], tuple[_Lits, _Lits]] = {}
    out = {}
    for pattern, key in _builtin_keys():
        if key not in done:
            found = ANALYSIS.get(analysis_key(*key))
            done[key] = found if found is not None else _analyze(*key)
        out[pattern] = done[key]
    return out


def analysis_key(source: str, flags: int) -> str:
    """The generated table's key for a rule: its pattern's SHA-256 (the sources are 300 KB)
    and its flags, so an edited rule misses the table and is analysed afresh."""
    return f"{hashlib.sha256(source.encode('utf-8', 'surrogatepass')).hexdigest()}:{int(flags)}"


@functools.cache
def _analysis_by_id() -> tuple[dict[int, tuple[_Lits, _Lits]], frozenset[str]]:
    """_builtin_analysis keyed by the pattern's id (hashing a compiled pattern hashes its whole
    program: that lookup, once per rule per pass, cost more than the scan of a short text), and
    every literal any rule needs. The built-in patterns live as long as the module, so no other
    pattern can have one of their ids."""
    analysis = dict(_builtin_analysis())
    for rule in (*_RULES, *_RAW_RULES):
        if rule.check is _in_jwk:  # the check wants a "kty" near the match
            analysis[rule.pattern] = frozenset({"kty"}), analysis[rule.pattern][1]
    need = frozenset().union(*(n for n, _ in analysis.values() if n is not None))
    return {id(p): v for p, v in analysis.items()}, need


@functools.cache
def _needed() -> tuple[list[str], list[str], dict[str, list[str]]]:
    """The needed literals that hold no shorter one, without a blank and with one, and by such a
    literal the longer ones that hold it (each under one of those it holds)."""
    words: list[str] = []
    blank: list[str] = []
    longer: dict[str, list[str]] = {}
    for x in sorted(_analysis_by_id()[1], key=lambda x: (len(x), x)):
        if held := next((y for y in (*words, *blank) if y in x), None):
            longer.setdefault(held, []).append(x)
        else:
            (words if x.split() == [x] else blank).append(x)
    return words, blank, longer


# What a decoded view may hold that the text does not, unless _ESC_ASCII is in that: a literal with
# one of these.
_MADE = frozenset("\n\r\t\"'/\\")
# An escape that may decode to an ASCII character, or to one that matches a letter (see _LOWER).
_ESC_ASCII = re.compile(r"&|\\u(?:00[0-7]|212a|013[01]|017f)", re.I)


def _present(low: str, known: frozenset[str] | None = None) -> frozenset[str]:
    """The needed literals in ``low``. ``known``: those in the text it was decoded from."""
    # One without a blank stands in a word: a word that comes again is not searched again.
    once = low if len(low) < 1_000 else " ".join(set(low.split()))
    words, blank, longer = _needed()
    if known is not None:
        words = [x for x in words if x in known or not _MADE.isdisjoint(x)]
        blank = [x for x in blank if x in known or not _MADE.isdisjoint(x)]
    here = [x for x in words if x in once]
    here += [x for x in blank if x in low]
    here += [y for x in here if x in longer for y in longer[x] if y in low]
    return frozenset(here)


@functools.cache
def _held(start: str) -> frozenset[str]:
    """The needed literals in a start token."""
    return frozenset(x for x in _analysis_by_id()[1] if x in start)


@functools.cache
def _places(which: str) -> tuple[tuple[_Rule, ...], tuple[int, ...], dict[str, tuple[int, ...]]]:
    """The built-in rules of one kind of pass, the places of those that need no literal, and by
    literal those of the rules that need it (or another)."""
    rules = _KINDS[which]
    analysis = _analysis_by_id()[0]
    always: list[int] = []
    by: dict[str, list[int]] = {}
    for i, rule in enumerate(rules):
        need = analysis[id(rule.pattern)][0]
        for x in need or ():
            by.setdefault(x, []).append(i)
        if need is None:
            always.append(i)
    return rules, tuple(always), {x: tuple(v) for x, v in by.items()}


def _may_match(rules: tuple[_Rule, ...], present: frozenset[str]) -> Iterable[_Rule]:
    """``rules`` without the built-in ones that need a literal not ``present``, in order: most
    of them, on most texts."""
    which = next((k for k, v in _KINDS.items() if v is rules), None)
    if which is None and rules[: len(_RULES)] == _RULES:
        which = "all"  # and others behind them
    if which is None:
        return rules
    known, always, by = _places(which)
    places = {*always, *(i for x in present for i in by.get(x, ()))}
    return [*(known[i] for i in sorted(places)), *rules[len(known) :]]


def computed_heads() -> tuple[list[tuple[str, _Lits, _Lits]], dict[tuple[str, int], int]]:
    """Every built-in rule's head (see heads.py) with its own analysis, each once, and by rule
    key its place in that list (-1: none), from scratch, as computed_builtin_analysis."""
    from agentsec.middleware.redact.heads import head_of

    places: dict[str, int] = {}
    of: dict[tuple[str, int], int] = {}
    for rule in (*_RULES, _EMAIL):
        key = (rule.pattern.pattern, rule.pattern.flags & ~(re.ASCII | re.UNICODE))
        if key not in of:
            head = head_of(*key)
            of[key] = places.setdefault(head, len(places)) if head else -1
    return [(h, *_analyze(h, 0)) for h in places], of


def _analyze(source: str, flags: int) -> tuple[_Lits, _Lits]:
    """(one of these is in every match, every match starts with one of these); None: unknown.
    Any failure (a parser that changed shape, a deep pattern) gives unknown: the rule runs."""
    try:
        data = _parser.parse(source, flags)
        memo: _Memo = {}
        exact, req = _lits(data, memo)
        return _best([s for s in (exact, req) if s is not None]), _starts(data, memo)
    except Exception:
        return None, None


def _gate(
    pattern: re.Pattern[str],
    need: _Lits,
    heads: _Lits,
    low: str,
    present: frozenset[str],
    at: dict[str | frozenset[str], list[int] | None],
) -> Callable[[str, int], re.Match[str] | None] | None:
    """The search to run for a rule on a text lowered to low: None when no match can be there
    (none of need in low; ``present``: at least every needed literal in it), or only at the starts if they
    are rare."""
    if need is not None and need.isdisjoint(present):
        return None
    if heads is not None:
        # Every match starts at one of these: try only there (match at a start is what search
        # tries at it; lookbehinds still see the text before it). Worth it only while the
        # starts are rare: a match call costs a few chars.
        if heads not in at:  # several rules have the same ones
            at[heads] = _spots(heads, low, present, at)
        if (spots := at[heads]) is not None:
            return functools.partial(_search_at, pattern, spots) if spots else None
    return pattern.search


def _spots(
    heads: frozenset[str],
    low: str,
    present: frozenset[str],
    at: dict[str | frozenset[str], list[int] | None],
) -> list[int] | None:
    """Where one of the start tokens ``heads`` stands in ``low``; None if they are not rare."""
    spots: set[int] = set()
    total = 0
    for h in heads:
        if h not in at:  # none if it holds a needed literal that is not there
            at[h] = _starts_at(low, h) if _held(h) <= present else []
        got = at[h]
        if got is None or (total := total + len(got)) > len(low) // _SPOT_RATE:
            return None
        spots.update(got)
    return sorted(spots)


def _search_at(
    pattern: re.Pattern[str], spots: list[int], text: str, pos: int
) -> re.Match[str] | None:
    # By index: islice(spots, k, None) steps over the first k spots on every call, which made a
    # text with one match per spot quadratic (each search resumes past the last match).
    for j in range(bisect.bisect_left(spots, pos), len(spots)):
        if (m := pattern.match(text, spots[j])) is not None:
            return m
    return None


def _search_to(pattern: re.Pattern[str], end: int, text: str, pos: int) -> re.Match[str] | None:
    return pattern.search(text, pos, end)


def _matches_at(
    search: Callable[[str, int], re.Match[str] | None] | None, text: str, start: int = 0
) -> list[int]:
    """Every position from ``start`` on where a match starts, overlaps too."""
    out: list[int] = []
    while search is not None and (m := search(text, out[-1] + 1 if out else start)) is not None:
        out.append(m.start())
    return out


def _lines_with(
    need: _Lits,
    low: str,
    starts: list[int],
    present: frozenset[str],
    holds: dict[str, list[int] | None],
) -> list[int] | None:
    """The lines of ``low`` (they start at ``starts``) with one of ``need``: a head reads one line,
    so it matches in no other. None unless they are few: then the whole text is searched."""
    most = len(starts) // _SPOT_RATE
    if need is None or not most:
        return None
    lines: set[int] = set()
    for x in need & present:
        if x not in holds:
            got: list[int] = []
            at = low.find(x)
            while at >= 0 and len(got) <= most:
                got.append(line := bisect.bisect_right(starts, at) - 1)
                at = low.find(x, starts[line + 1]) if line + 1 < len(starts) else -1
            holds[x] = got if len(got) <= most else None
        if (some := holds[x]) is None:
            return None
        lines.update(some)
    return sorted(lines)


_SPOT_RATE = 8


def _starts_at(low: str, lit: str) -> list[int] | None:
    """Where a start token starts in low; None past one per _SPOT_RATE characters."""
    if lit == _AT_0:
        return [0]
    shift = 1 if lit[0] == _AFTER else 0
    lit = lit[shift:]
    out: list[int] = []
    cap = len(low) // _SPOT_RATE
    if low.count(lit) > cap:  # count skips overlaps: it never overstates
        return None
    i = low.find(lit)
    while i != -1:
        if len(out) >= cap:
            return None
        out.append(i + shift)
        i = low.find(lit, i + 1)
    return out


# A text of _LINES_MIN characters is scanned by its lines' heads if its readings share them (see
# shared_lines) or the heads are compiled already. Compiling them (0.2 s, once per process) pays
# off alone on one of _LINES_ALONE characters.
_LINES_MIN = 2_000
_LINES_ALONE = 100_000


@functools.cache
def _heads() -> tuple[tuple[tuple[str, _Lits, _Lits], ...], dict[int, int]]:
    """The generated heads, and by a built-in rule's pattern's id, its head's place (no entry: it
    has none, and is searched for as a whole)."""
    from agentsec.middleware._redact_analysis import HEAD_OF, HEADS

    of = {}
    for rule in (*_RULES, *_RAW_RULES, _EMAIL):
        key = analysis_key(rule.pattern.pattern, rule.pattern.flags & ~(re.ASCII | re.UNICODE))
        if (place := HEAD_OF.get(key, -1)) >= 0:
            of[id(rule.pattern)] = place
    return HEADS, of


@functools.cache
def _head_patterns(ascii_only: bool) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(h, re.ASCII if ascii_only else 0) for h, _, _ in _heads()[0])


@functools.lru_cache(maxsize=64)
def _needs(heads: frozenset[int]) -> frozenset[str]:
    """Every literal one of ``heads`` needs."""
    known = _heads()[0]
    return frozenset().union(*(n for h in heads if (n := known[h][1]) is not None))


def _joined(lines: list[str]) -> str:
    """Lines as _Lines keys them, back in one text: a text's last one, if there, stands last."""
    if lines and lines[-1].startswith("\n"):
        return "\n".join((*lines[:-1], lines[-1][1:]))
    return "\n".join((*lines, ""))


class _Lines:
    """Where each rule's head matches in the lines seen so far: a head reads one line only, so a
    line that comes again (in the next pass, or in another reading of an answer) is not searched
    again. It holds the text's lines: one per call, dropped with it."""

    def __init__(self) -> None:
        self.present: frozenset[str] = frozenset()  # the needed literals in the lines seen
        self.heads: set[int] = set()  # those searched for in every line seen
        # By line, under Unicode and under ASCII rules: (head, offset) of each match.
        self.seen: tuple[dict[str, tuple[tuple[int, int], ...]], ...] = ({}, {})

    def spots(
        self, text: str, rules: list[_Rule], ascii_only: bool, decoded: bool = False
    ) -> dict[int, list[int]]:
        """By head, where it matches in ``text``: each head of ``rules`` that may (others too).
        ``decoded``: from a text read before, as :func:`_present` wants it."""
        lines = text.split("\n")
        lines[-1] = "\n" + lines[-1]  # it ends at the text's end, not at a line feed: its own kind
        analysis, needed = _analysis_by_id()
        low, here = "", frozenset[str]()  # the new lines in small letters, the literals in them
        seen = self.seen[ascii_only]
        new = [x for x in dict.fromkeys(lines) if x not in seen]
        if ascii_only:  # an ASCII line reads the same under both rules
            other = self.seen[False]
            seen.update((x, other[x]) for x in new if x in other and x.isascii())
            new = [x for x in new if x not in seen]
        joined = _joined(new)
        if new:
            low = _lowered(joined)
            here = _present(low, self.present if decoded else None)
            self.present |= here
        place = _heads()[1]
        heads = {
            place[id(r.pattern)]
            for r in rules
            if id(r.pattern) in place
            and ((need := analysis[id(r.pattern)][0]) is None or not need.isdisjoint(self.present))
        }
        if not heads <= self.heads:  # rare: an answer's readings hold about the same literals
            self.heads |= heads
            self.seen = {}, {}
            seen = self.seen[ascii_only]
            if len(new) < len(whole := list(dict.fromkeys(lines))):
                new, joined = whole, _joined(whole)
                low = _lowered(joined)
                here = _present(low)
        if new:
            here |= {x for x in _needs(frozenset(self.heads)) - needed if x in low}
            self._search(new, joined, low, here, seen, ascii_only)
        spots: dict[int, list[int]] = {}
        at = 0
        for x in lines:
            if hits := seen[x]:
                for head, offset in hits:
                    spots.setdefault(head, []).append(at + offset)
            at += len(x) + 1
        return spots

    def _search(
        self,
        new: list[str],
        text: str,
        low: str,
        present: frozenset[str],
        seen: dict[str, tuple[tuple[int, int], ...]],
        ascii_only: bool,
    ) -> None:
        starts = list(itertools.accumulate((len(x) + 1 for x in new[:-1]), initial=0))
        found: list[list[tuple[int, int]]] = [[] for _ in new]
        known, patterns = _heads()[0], _head_patterns(ascii_only)
        at: dict[str | frozenset[str], list[int] | None] = {}
        holds: dict[str, list[int] | None] = {}  # by literal, the lines that hold it
        for head in sorted(self.heads):
            checkpoint()
            if (some := _lines_with(known[head][1], low, starts, present, holds)) is not None:
                for line in some:
                    start = starts[line]
                    end = starts[line + 1] if line + 1 < len(starts) else len(text)
                    at_line = functools.partial(_search_to, patterns[head], end)
                    found[line] += ((head, x - start) for x in _matches_at(at_line, text, start))
                continue
            search = _gate(patterns[head], *known[head][1:], low, present, at)
            for spot in _matches_at(search, text):  # none at the end: a head reads a character
                line = bisect.bisect_right(starts, spot) - 1
                found[line].append((head, spot - starts[line]))
        seen.update(zip(new, map(tuple, found), strict=True))


_SHARED = threading.local()


@contextmanager
def shared_lines() -> Iterator[None]:
    """While open, this thread's scans share what they find in the lines of their texts: for the
    many readings of one text. Closing it drops them."""
    if getattr(_SHARED, "lines", None) is not None:  # opened by a caller already
        yield
        return
    _SHARED.lines = _Lines()
    try:
        yield
    finally:
        _SHARED.lines = None


# Rules for one unbroken value that its own shape gives away, whatever is around it.
_SHAPED_RULES = _PREFIXED_RULES + tuple(
    r for r in _RULES if r.kind in ("jwt", "bearer_token", "us_ssn", "payment_card")
)
_KINDS = {
    "all": _RULES,
    "secret": _SECRET_RULES,
    "raw": _RAW_RULES,
    "prefixed": _PREFIXED_RULES,
    "shaped": _SHAPED_RULES,
}
# A control character other than the start of a CSI (what colours a terminal's output).
_NOT_CSI = re.compile(r"[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f-\x84\x86-\x9f]|\x1b(?!\[)")


def _join_runs(text: str) -> list[re.Pattern[str]]:
    """How else to read ``text`` than by _FOLD_RUN. If it has inline HTML tags: without them, as
    a browser draws it. If it has control characters: with \\x1c-\\x1f and sequences of any length
    dropped (\\s reads \\x1c-\\x1f as blanks, but a client draws them as nothing), as each kind of
    terminal reads them; and with each control character dropped alone, as a browser, which shows
    the text inside a sequence (not for colour codes only: that text splits what they colour)."""
    tags = [TAG_RUN] if INLINE_TAG.search(text) else []
    if not ANY_CONTROL.search(text):
        return tags
    return [
        *tags,
        _JOIN_RUN,
        *(_JOIN_RUNS_C1 if C1.search(text) else ()),
        *((_EACH_RUN,) if _NOT_CSI.search(text) else ()),
    ]


def _tag_view(text: str, escapes: bool) -> tuple[str, list[int], list[int] | None] | None:
    """``text`` as a browser draws it, if it has inline HTML tags: its character references (and
    JSON escapes, with ``escapes`` or where they hide a tag) decoded, then without the tags. With
    each character's start and end (None: start + 1) in ``text``."""
    hidden = ESCAPED_TAG.search(text) is not None
    if not hidden and INLINE_TAG.search(text) is None:
        return None
    esc = _ESC if escapes or (hidden and "\\u003c" in text.lower()) else _HTML_REF
    if esc.search(text) is None:  # nothing to decode
        drawn, origin = _folded(text, _scan_fold_char, TAG_RUN)
        return None if origin is None else (drawn, origin, None)
    shown, starts, ends = _esc_decoded(text, range(len(text)), esc)
    drawn, origin = _folded(shown, _scan_fold_char, TAG_RUN)
    if INLINE_TAG.search(shown) is None or origin is None:
        return None
    starts, ends = starts[:], ends[:]
    return drawn, [starts[i] for i in origin], [ends[i] for i in origin]


def _end_of(origin: Sequence[int], ends: Sequence[int] | None, end: int) -> int:
    return origin[end - 1] + 1 if ends is None else ends[end - 1]


def _secret_first(f: Finding) -> int:
    return f.category != "pii"


def find_sensitive(
    text: str,
    *,
    include_pii: bool = True,
    max_scan_chars: int = DEFAULT_MAX_SCAN_CHARS,
    include_email: bool = False,
    extra: tuple[_Rule, ...] = (),
    rank: Callable[[Finding], int] | None = None,
    skip: Callable[[Finding], bool] | None = None,
    builtin: bool = True,
    raw: bool = False,
    escapes: bool = False,
) -> list[Finding]:
    """Return non-overlapping findings, ordered by position. ``extra``: more rules (DLP's
    custom detectors), run after the built-in ones; ``builtin=False`` skips the built-in
    secret and PII rules (not email). ``raw``: also run the built-in rules, with ASCII word
    boundaries, on the unfolded text (folding a trailing superscript into a digit, or dropping
    a zero-width space before a letter, breaks a value's end guard) and on the text with only
    invisible characters dropped and fullwidth forms folded (a soft hyphen inside a value and a
    footnote mark after it). Still missed: a trick inside a value plus a fullwidth or
    zero-width-joined character after it, or a superscript both inside and after. Overlapping findings merge into one span
    that keeps the kind ``rank`` scores highest (default: a secret beats PII), so a stricter
    match is never hidden inside a laxer, longer one. ``skip`` drops a finding before the
    merge, so it cannot take a real finding that overlaps it down with it. ``escapes``: also run
    the secret rules on windows decoded from JSON string escapes and HTML character references;
    off by default, so callers that block an escaped secret as evasion still see it unfound.

    Only the first ``max_scan_chars`` characters are scanned; pass ``max_scan_chars=len(text)``
    (or ``math.inf``) to scan all of it regardless of size.
    """
    prefix = text if len(text) <= max_scan_chars else text[:max_scan_chars]
    scanned, fold_of = _folded(prefix, _scan_fold_char, _FOLD_RUN)
    folds = [(scanned, fold_of)]
    controls = ANY_CONTROL.search(prefix) is not None
    joins = _join_runs(prefix)
    for run in joins:
        if run is TAG_RUN:
            continue  # _tag_view reads the page decoded too
        joined = _folded(prefix, _scan_fold_char, run)
        if all(joined[0] != f[0] for f in folds):
            folds.append(joined)
    found: list[Finding] = []
    rules = (
        *(_RULES if builtin else ()),
        *((_EMAIL,) if include_email and include_pii else ()),
        *extra,
    )
    # Each pass: text, each character's start in the caller's text, its end (None: start + 1),
    # rules.
    passes: list[tuple[str, Sequence[int] | None, Sequence[int] | None, tuple[_Rule, ...]]] = [
        (*fold, None, rules) for fold in folds
    ]
    if (drawn := _tag_view(prefix, escapes)) is not None:
        passes.append((*drawn, rules))
        folds.append(drawn[:2])
    if controls and _CONTROL.search(prefix):
        # Also as written: an escape sequence takes the character after it ("ESC SP A" ends in
        # the A of AKIA...), which the stripped view then loses.
        passes.append((*_folded(prefix), None, rules))
    undecoded = len(passes)
    read: list[list[tuple[int, int]]] = []  # of each fold, what its strings' views read
    for shown, starts in folds if builtin else ():
        if "%" in shown:
            # A token hidden by percent-escapes (gh%70_...): the secret rules on decoded windows.
            passes.extend((*view, _SECRET_RULES) for view in _pct_windows(shown, starts))
        inside: list[tuple[int, int]] = []
        if "\\n" in shown or "\\t" in shown:
            # A file or a command's output in a JSON string: the lines it holds.
            lined, inside = _line_views(shown, starts)
            passes.extend((*view, _SECRET_RULES) for view in lined)
        read.append(inside)
        if "&" in shown or (escapes and "\\" in shown):
            # A key or token behind JSON or HTML escapes ({"password": ...}, &quot;).
            esc = _ESC if escapes else _HTML_REF
            passes.extend(
                (*view, _SECRET_RULES) for view in _esc_windows(shown, starts, esc, inside)
            )
    # Of them, passes[fresh:views] show nothing new but what _MADE says.
    views = len(passes)
    # In the folded texts, not prefix: a fullwidth % is one only there.
    fresh = views if any("%" in f[0] or _ESC_ASCII.search(f[0]) for f in folds) else undecoded
    known: frozenset[str] = frozenset()  # the needed literals in the passes read
    if builtin:
        for shown, first, stops, _ in tuple(passes):
            passes.extend((*view, _SECRET_RULES) for view in _doubled_views(shown, first, stops))
        for (shown, starts), done in () if escapes else zip(folds, read, strict=True):
            # A JSON string that holds such a string: its doubled quotes are escaped too.
            for decoded in _esc_windows(shown, starts, _ESC, done) if '\\"\\"' in shown else ():
                passes.extend((*view, _SECRET_RULES) for view in _doubled_views(*decoded))
        # A vendor token base64-encoded, or spelled out with a space after every character.
        # shortcut: one decoding round at the run's own alignment; hex, base32 and nested
        # encodings are not read (docs/DETECTION.md).
        passes.extend((*view, _PREFIXED_RULES) for view in _spaced_views(prefix))
        passes.extend((*view, _PREFIXED_RULES) for view in _b64_views(prefix))
    if raw and builtin and fold_of is not None:  # ASCII text folds to itself
        passes.append((prefix, None, None, _RAW_RULES))
        stripped = _folded(prefix, _strip_char, _FOLD_RUN)
        if stripped[0] != prefix:  # nothing to strip (accents, emoji, CJK): the pass above
            passes.append((*stripped, None, _RAW_RULES))
    vendor = len(passes)
    shared: _Lines | None = getattr(_SHARED, "lines", None)
    by_line = len(prefix) >= _LINES_MIN and (
        shared is not None
        or len(prefix) >= _LINES_ALONE
        or _head_patterns.cache_info().currsize > 0
    )
    lines = shared or _Lines()
    if builtin and "\x00" in prefix:
        # Values with a shape of their own also with NUL dropped. NUL separates fields
        # (find -print0, git -z), so other rules would join two of them.
        nul_free = prefix.replace("\x00", "\x01")
        for run in joins:
            view = _folded(nul_free, _scan_fold_char, run)
            if all(view[0] != p[0] for p in passes):
                passes.append((*view, None, _SHAPED_RULES))
    for n, (scanned, origin, ends, rules) in enumerate(passes):
        # A token found whole above ends there: what follows a NUL is the next field.
        # shortcut: the tail of a token split by a NUL past its shortest valid form stays; it
        # reads the same as a next field.
        whole = {(f.kind, f.start) for f in found} if n >= vendor else ()
        # On short texts too: a request holds dozens (keys, ids), and each rule that is not skipped
        # costs a checkpoint(), which reads two clocks in the gateway.
        filtered = _PREFILTER_ON
        low: str | None = None
        present: frozenset[str] = frozenset()  # the needed literals in low, found once
        place: dict[int, int] = {}  # see _heads: the rules tried only where their head matches
        spots_of: dict[int, list[int]] = {}
        if filtered:
            analysis = _analysis_by_id()[0]
            if by_line and rules is not _PREFIXED_RULES and rules is not _SHAPED_RULES:
                place = _heads()[1]
                wanted = [r for r in rules if include_pii or r.category != "pii"]
                spots_of = lines.spots(scanned, wanted, rules is _RAW_RULES, fresh <= n < views)
                present = lines.present  # in these lines or others: more than there are
            else:
                low = _lowered(scanned)
                present = _present(low, known if fresh <= n < views else None)
            known |= present
        at: dict[str | frozenset[str], list[int] | None] = {}
        leads: dict[int, list[int]] = {}
        led: dict[tuple[int, int], list[int]] = {}  # of a head's places, those of a lead
        for rule in _may_match(rules, present) if filtered else rules:
            if rule.category == "pii" and not include_pii:
                continue
            search: Callable[[str, int], re.Match[str] | None] = rule.pattern.search
            if filtered and (lits := analysis.get(id(rule.pattern))) is not None:
                if (head := place.get(id(rule.pattern))) is not None:
                    if head not in spots_of:
                        continue
                    places = spots_of[head]
                    if len(rule.lead) == 1:  # it reads on past the head: once for its rules
                        if (key := (id(rule.lead), head)) not in led:
                            lead = rule.lead[0]
                            led[key] = [i for i in places if lead.match(scanned, i)]
                        places = led[key]
                    search = functools.partial(_search_at, rule.pattern, places)
                else:
                    low = _lowered(scanned) if low is None else low
                    if rule.lead:
                        if (spots := leads.get(id(rule.lead))) is None:
                            starts_of: set[int] = set()
                            for lead in rule.lead:
                                gated = _gate(lead, *analysis[id(lead)], low, present, at)
                                starts_of.update(_matches_at(gated, scanned))
                            spots = leads[id(rule.lead)] = sorted(starts_of)
                        if not spots:
                            continue
                        search = functools.partial(_search_at, rule.pattern, spots)
                    elif (gated := _gate(rule.pattern, *lits, low, present, at)) is not None:
                        search = gated
                    else:
                        continue
            checkpoint()  # an abandoned check stops here instead of scanning to the end
            pos = 0
            while (m := search(scanned, pos)) is not None:
                if rule.check and not rule.check(m):
                    # Retry from the next start, not past the rejected span: "ref 12 <card>"
                    # would otherwise hide the card inside a longer candidate that fails.
                    pos = m.start() + 1
                    continue
                start, end = m.start(rule.group), m.end(rule.group)
                if rule.rest is not None:
                    rest: re.Pattern[str] = (
                        rule.rest if isinstance(rule.rest, re.Pattern) else rule.rest(m)
                    )
                    end = rest.match(scanned, end).end()  # type: ignore[union-attr]
                next_pos = max(m.end(), m.start() + 1, end)  # past what was read: stays linear
                if origin is not None:  # back to positions in the caller's text
                    start, end = origin[start], _end_of(origin, ends, end)
                f = Finding(rule.kind, start, end, rule.category)
                if start >= end:  # only what a view adds after a string, none of the text
                    pass
                elif (f.kind, f.start) not in whole and (skip is None or not skip(f)):
                    found.append(f)
                pos = next_pos
        if builtin and n < vendor:  # the built-in rules read tables too
            for start, end, kind in _table_findings(scanned):
                if origin is not None:
                    start, end = origin[start], _end_of(origin, ends, end)
                f = Finding(kind, start, end, "secret")
                if skip is None or not skip(f):
                    found.append(f)
    found.sort(key=lambda f: (f.start, -(f.end - f.start)))
    if rank is None:
        rank = _secret_first
    merged: list[Finding] = []
    # The rank of the finding whose kind merged[-1] keeps, worked out once: ranking the grown
    # span again for every overlap (DLP folds it) cost findings x span length.
    best: int | None = None
    for f in found:
        if merged and f.start < merged[-1].end:
            previous = merged[-1]
            if best is None:
                best = rank(previous)
            # The stricter kind wins: the password in "scheme://user:pw@host", or the SSN in
            # "123-45-6789@corp.io", also reads as part of a (monitor-only) email.
            kind, category = previous.kind, previous.category
            if (score := rank(f)) > best:
                kind, category, best = f.kind, f.category, score
            merged[-1] = Finding(kind, previous.start, max(f.end, previous.end), category)
            continue
        merged.append(f)
        best = None
    return merged


def redact_text(
    text: str,
    *,
    include_pii: bool = True,
    max_scan_chars: int = DEFAULT_MAX_SCAN_CHARS,
    raw: bool = False,
    escapes: bool = True,
) -> tuple[str, list[Finding]]:
    """Replace sensitive spans with ``[REDACTED:<kind>]``. ``raw``, ``escapes``: see :func:`find_sensitive`.

    Oversized fields are withheld whole because a credential can cross the scan boundary.
    """
    if len(text) > max_scan_chars:
        return "[REDACTED:scan_limit]", [Finding("scan_limit", 0, len(text), "unscanned")]
    findings = find_sensitive(
        text, include_pii=include_pii, max_scan_chars=max_scan_chars, raw=raw, escapes=escapes
    )
    if not findings:
        return text, []
    out: list[str] = []
    cursor = 0
    for f in findings:
        out.append(text[cursor : f.start])
        out.append(f"[REDACTED:{f.kind}]")
        cursor = f.end
    out.append(text[cursor:])
    return "".join(out), findings


def warm() -> None:
    """Load the built-in rules' analysis and compile their heads now (0.2 s, once per process).
    A long-lived host (the gateway, LiteLLM) calls this at startup."""
    _builtin_analysis()
    _head_patterns(False)
    _head_patterns(True)
