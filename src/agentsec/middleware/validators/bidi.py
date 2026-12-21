"""Bidirectional text: UAX #9 display order and the bidi-control validator."""

from __future__ import annotations

import re
import unicodedata

from agentsec import rules
from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.validators.base import Action, Violation
from agentsec.middleware.validators.content import _blank_code_spans
from agentsec.middleware.validators.css import css_decoded
from agentsec.middleware.validators.markdown import _outside_fences
from agentsec.middleware.validators.markdown import markdown_renderer as _check_renderer

_RULES = rules.load("detection", "validators")


# Explicit bidi controls (UAX #9 X1-X10): opener -> (isolate, right-to-left, override).
_BIDI_OPEN = {
    "\u202a": (False, False, False),  # LRE
    "\u202b": (False, True, False),  # RLE
    "\u202d": (False, False, True),  # LRO
    "\u202e": (False, True, True),  # RLO
    "\u2066": (True, False, False),  # LRI
    "\u2067": (True, True, False),  # RLI
    "\u2068": (True, False, False),  # FSI: its direction is found per P2/P3
}
_BIDI_EXPLICIT = _RULES.compile("bidi_explicit")  # an opener, PDF or PDI
_BIDI_PARAGRAPH = _RULES.compile("bidi_paragraph")
_BIDI_DEPTH = 125  # UAX #9 max_depth: a client applies an override nested this deep
_BIDI_CONTROL = _RULES.compile("bidi_control")
_BIDI_NEUTRAL = frozenset(("B", "S", "WS", "ON", "BN", "LRI", "RLI", "FSI", "PDI"))


def _bidi_rtl(text: str) -> bool:
    """Whether a bidi client could show ``text`` in an order other than as stored."""
    return (
        bool(_BIDI_CONTROL.search(text))
        or not text.isascii()
        and any(unicodedata.bidirectional(c) in ("R", "AL", "AN") for c in text)
    )


def _bidi_strong_rtl(text: str) -> bool:
    return not text.isascii() and any(unicodedata.bidirectional(c) in ("R", "AL") for c in text)


def _bidi_resolve(types: list[str], level: int, sos: str, eos: str) -> list[int]:
    """W1-W7, N1-N2 and I1-I2 over one run at explicit ``level``: each character's level.
    ``sos``/``eos``: the direction at its edges (X10), from the higher of its level and the
    level beside it, so a neutral between two embeddings takes theirs."""
    edge = "R" if level % 2 else "L"
    if len(set(types)) == 1 and types[0] in ("L", "R"):  # an override's run: one direction
        return [level + (types[0] == ("L" if level % 2 else "R"))] * len(types)
    strong = sos
    for i, t in enumerate(types):  # W1-W3, W7 left to right
        if not i & 4095:
            checkpoint()  # a gateway check past its CPU budget stops here
        if t == "NSM":
            t = types[i - 1] if i else sos
        if t in ("EN", "EN*") and strong == "AL":
            t = "AN"
        elif t in ("EN", "EN*") and strong == "L":
            t = "EN*"  # W7: shown as L, kept apart until the number rules are done
        if t in ("L", "R", "AL"):
            strong = t
        types[i] = "R" if t == "AL" else t
    n = len(types)
    num = lambda t: "EN" if t == "EN*" else t  # noqa: E731
    # W4 in order (a changed separator is the next one's neighbour); only separators change.
    for i in [k for k in range(1, n - 1) if types[k] in ("ES", "CS")]:
        a, b = num(types[i - 1]), num(types[i + 1])
        if types[i] in ("ES", "CS") and a == b == "EN" or types[i] == "CS" and a == b == "AN":
            types[i] = types[i - 1]
    for order in (range(n), range(n - 1, -1, -1)):  # W5
        near = None
        for i in order:
            if types[i] == "ET" and near:
                types[i] = near
            t = types[i]
            near = t if t in ("EN", "EN*") else near if t == "ET" else None
    types = ["L" if t == "EN*" else "ON" if t in ("ES", "ET", "CS") else t for t in types]  # W6
    out: list[int] = []
    i = 0
    while i < n:
        t = types[i]
        if t in _BIDI_NEUTRAL:  # N1, N2: a neutral run takes the direction around it
            j = i
            while j < n and types[j] in _BIDI_NEUTRAL:
                j += 1
            before = ("R" if types[i - 1] in ("R", "EN", "AN") else "L") if i else sos
            after = ("R" if types[j] in ("R", "EN", "AN") else "L") if j < n else eos
            t = before if before == after else edge
            out += [level + (t == ("L" if level % 2 else "R"))] * (j - i)
            i = j
            continue
        if level % 2:  # I2
            out.append(level + (t in ("L", "EN", "AN")))
        else:  # I1
            out.append(level + (t == "R") + 2 * (t in ("EN", "AN")))
        i += 1
    return out


def _fsi_directions(line: str) -> dict[int, bool]:
    """Each FSI's direction (P2/P3): right-to-left when the first strong character before
    its PDI, nested isolates skipped, is R or AL (an RLM or ALM too). One pass."""
    found: dict[int, bool] = {}
    open_isolates: list[int] = []
    for at, ch in enumerate(line):
        if ch in "\u2066\u2067\u2068":
            open_isolates.append(at)
        elif ch == "\u2069":
            if open_isolates:
                open_isolates.pop()
        elif open_isolates and line[top := open_isolates[-1]] == "\u2068" and top not in found:
            if (kind := unicodedata.bidirectional(ch)) in ("L", "R", "AL"):
                found[top] = kind != "L"
    return found


def _bidi_line(line: str, base: int = 0) -> str:
    """One paragraph in the order a bidi client shows it at paragraph level ``base``: the
    explicit controls, then the weak, neutral and implicit rules in each level's run (an
    isolate is read as an embedding), then L2. The controls themselves show as nothing."""
    chars: list[str] = []
    types: list[str] = []
    explicit: list[int] = []
    # (level, override direction or None, isolate)
    stack: list[tuple[int, bool | None, bool]] = [(base, None, False)]
    over = 0  # openers past max_depth: their closers close nothing real
    fsi_rtl = _fsi_directions(line) if "\u2068" in line else {}
    if not _BIDI_EXPLICIT.search(line):
        # No explicit control: every character at the paragraph level, read in one C pass.
        chars, types = list(line), list(map(unicodedata.bidirectional, line))
        explicit, line = [base] * len(chars), ""
    for at, ch in enumerate(line):
        if not at & 4095:
            checkpoint()
        if (opened := _BIDI_OPEN.get(ch)) is not None:
            isolate, rtl, override = opened
            rtl = fsi_rtl.get(at, rtl)
            level = stack[-1][0]
            level = level + 1 + ((level % 2 == 1) == rtl)  # the next odd (rtl) or even level
            if level <= _BIDI_DEPTH and not over:
                stack.append((level, rtl if override else None, isolate))
            else:
                over += 1
        elif ch in ("\u202c", "\u2069"):  # PDF closes an embedding or override, PDI an isolate
            if over:
                over -= 1
            elif ch == "\u202c":
                if len(stack) > 1 and not stack[-1][2]:
                    stack.pop()
            elif any(s[2] for s in stack[1:]):
                while not stack.pop()[2]:
                    pass
        else:
            level, forced, _ = stack[-1]
            chars.append(ch)
            types.append(
                unicodedata.bidirectional(ch) if forced is None else "R" if forced else "L"
            )
            explicit.append(level)
    levels: list[int] = []
    i = 0
    while i < len(explicit):
        j = i
        while j < len(explicit) and explicit[j] == explicit[i]:
            j += 1
        side = (explicit[i - 1] if i else base, explicit[j] if j < len(explicit) else base)
        sos, eos = ("R" if max(explicit[i], lv) % 2 else "L" for lv in side)
        levels += _bidi_resolve(types[i:j], explicit[i], sos, eos)
        i = j
    # L2 reverses the runs at each level from the highest down to 1. Levels with none between
    # them reverse the same runs, so a gap of two reverses a run twice (no change): only each
    # gap's parity counts, and the levels compress to that.
    rank: dict[int, int] = {}
    last = prev = 0
    for lv in sorted(set(levels)):
        rank[lv] = last = last + (lv - prev) % 2 if rank else lv % 2
        prev = lv
    shown = "".join(chars)
    marks = "".join(chr(0x100 + rank[lv]) for lv in levels)  # a level as a character
    for k in range(max(rank.values(), default=0), 0, -1):
        spans = [m.span() for m in re.finditer(f"[{chr(0x100 + k)}-\U0010ffff]+", marks)]
        out: list[str] = []
        out_marks: list[str] = []
        at = 0
        for i, j in spans:
            out += (shown[at:i], shown[i:j][::-1])
            out_marks += (marks[at:i], marks[i:j][::-1])
            at = j
        shown, marks = "".join(out) + shown[at:], "".join(out_marks) + marks[at:]
    return shown


def _bidi_shown(text: str) -> list[str]:
    """``text`` as a bidi client shows it at left-to-right paragraph level and, when it holds a
    right-to-left letter or mark, at right-to-left level too (a client may take the level from
    the first strong letter, or be set right-to-left)."""
    parts = _BIDI_PARAGRAPH.split(text)
    rtl = [not i % 2 and _bidi_rtl(p) for i, p in enumerate(parts)]
    shown = ["".join(_bidi_line(p) if r else p for p, r in zip(parts, rtl, strict=True))]
    # A backstop for what the reading above models wrong: a client shows the pieces between
    # controls in some order, and a split value is most often pieces swapped end to end.
    if any(_BIDI_CONTROL.search(p) for p, r in zip(parts, rtl, strict=True) if r):
        shown.append(
            "".join(
                "".join(_BIDI_CONTROL.split(p)[::-1]) if r else p
                for p, r in zip(parts, rtl, strict=True)
            )
        )
    held = [r and _bidi_strong_rtl(p) for p, r in zip(parts, rtl, strict=True)]
    if any(held):
        shown.append(
            "".join(_bidi_line(p, 1) if h else p for p, h in zip(parts, held, strict=True))
        )
    return shown


# --------------------------------------------------------------------------- guard
# Explicit bidi formatting (embeddings, overrides, isolates and their closers) and the
# directional marks (LRM, RLM, ALM). Arabic and Hebrew letters carry their own direction
# and render without them; with them, text can show in an order it is not stored in.
# Their character references too: a client that renders HTML or markdown decodes them.
_BIDI_FORMAT = _RULES.compile("bidi_format")


# The same in HTML a client renders: <bdo>/<bdi>, dir= (and SVG direction= and
# unicode-bidi=) attributes, and the CSS direction and unicode-bidi properties.
_BIDI_HINT = _RULES.compile("bidi_hint")
_BIDI_TAG = _RULES.compile("bidi_tag")
_BIDI_STYLE = _RULES.compile("bidi_style")
_BIDI_ATTR = _RULES.compile("bidi_attr")
_BIDI_CSS = _RULES.compile("bidi_css")


def _bidi_markup_spans(text: str, renderer: str = "python-markdown") -> list[tuple[int, int]]:
    """Where ``text`` sets direction in markup a client renders (not in fenced code or
    code spans, which show it as text)."""
    if "<" not in text or not _BIDI_HINT.search(text):
        return []
    view = _blank_code_spans(_outside_fences(text, renderer))
    if len(view) != len(text):
        view = text
    spans: list[tuple[int, int]] = []
    for tag in _BIDI_TAG.finditer(view):
        if tag[0][1:3].lower() in ("bd", "/b") and re.match(r"</?bd[io]", tag[0], re.I):
            spans.append(tag.span())
            continue
        for pattern in (_BIDI_ATTR, _BIDI_CSS):
            spans += [
                (tag.start() + m.start(), tag.start() + m.end()) for m in pattern.finditer(tag[0])
            ]
    for style in _BIDI_STYLE.finditer(view):
        spans += [
            (style.start(1) + m.start(), style.start(1) + m.end())
            for m in _BIDI_CSS.finditer(style[1])
        ]
    return spans


def _drop_spans(text: str, spans: list[tuple[int, int]]) -> str:
    parts, cursor = [], 0
    for start, end in sorted(spans):
        if start >= cursor:
            parts.append(text[cursor:start])
            cursor = end
        else:
            cursor = max(cursor, end)
    return "".join(parts) + text[cursor:]


class BidiControlValidator:
    """Removes bidi controls, so output shows in the order it is stored and checked: a
    key whose pieces an override, embedding or isolate swaps on screen (Trojan Source)
    reads as it is written. Direction set in HTML a client renders (``<bdo>``, ``dir=``,
    CSS ``direction``/``unicode-bidi``) is removed too; written with escapes it cannot
    remove (``direction&#58;rtl``, ``unicode-b\\69di``), the output is withheld. Part of
    :meth:`OutputGuard.default` unless ``keep_bidi_controls=True``."""

    name = "bidi_controls"

    def __init__(self, *, markdown_renderer: str = "python-markdown") -> None:
        self.markdown_renderer = _check_renderer(markdown_renderer)

    def check(self, text: str) -> list[Violation]:
        n = len(_BIDI_FORMAT.findall(text)) + len(_bidi_markup_spans(text, self.markdown_renderer))
        if n:
            return [Violation(self.name, "bidi controls removed", Action.REDACT, {"count": n})]
        if "<" in text and _bidi_markup_spans(css_decoded(text), self.markdown_renderer):
            return [Violation(self.name, "escaped bidi markup", Action.BLOCK)]
        return []

    def sanitize(self, text: str) -> str:
        text = _BIDI_FORMAT.sub("", text)
        return _drop_spans(text, _bidi_markup_spans(text, self.markdown_renderer))
