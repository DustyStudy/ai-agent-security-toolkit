"""Unicode folding: the confusable, invisible and compatibility characters a scan reads through."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable

# Same rationale as agentsec.middleware.injection.DEFAULT_MAX_SCAN_CHARS: this runs over
# attacker-influenceable text of unbounded size (audit log fields, tool output, tool-call
# exception text) across a dozen regex rules, so it needs a cost ceiling.
DEFAULT_MAX_SCAN_CHARS = 200_000

# Invisible characters outside category Cf, dropped like Cf before matching: the rest of
# Unicode's Default_Ignorable_Code_Point set. Combining grapheme joiner, Hangul fillers, Khmer
# inherent vowels, variation selectors (which carry "emoji smuggling") including the Mongolian
# free ones, and the reserved default-ignorables that renderers also show as nothing.
_INVISIBLE_NON_CF = frozenset(
    "\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180e\u180f\u2065\u3164\uffa0"
    + "".join(map(chr, range(0xFE00, 0xFE10)))
    + "".join(map(chr, range(0xFFF0, 0xFFF9)))
    + "".join(map(chr, range(0xE0000, 0xE1000)))
)
# The longest fold that holds an ASCII letter or digit is 6 characters (U+33AF "rad/s2"). Only
# two Arabic ligatures fold to more (U+FDFA to 18, U+FDFB to 8); kept as they are, a scan of
# them costs what a scan of any other text of that length costs, not 18 times as much.
MAX_FOLD_CHARS = 6


# Separators NFKC leaves as they are but a reader takes for ":" or "=" (password, U+A789, x),
# and the double hyphens that look like "=". Every other dash (U+2011 in an SSN, U+2013,
# the U+2212 minus) reads as "-", so the SSN, card and flag rules see it.
_LOOKALIKE = {
    **dict.fromkeys("\ua789\u2236\u02d0\u02f8\u0589\u05c3\u205a\u1361", ":"),
    **dict.fromkeys("\ua78a\u30a0\u2e40", "="),
    # Curly quotes (smart quotes in chat and docs) read as straight ones, so labels match.
    **dict.fromkeys("\u2018\u2019", "'"),
    **dict.fromkeys("\u201c\u201d", '"'),
}


def _fold_char(ch: str) -> str:
    if unicodedata.category(ch) == "Cf" or ch in _INVISIBLE_NON_CF:
        return ""
    if ch in _LOOKALIKE:
        return _LOOKALIKE[ch]
    folded = unicodedata.normalize("NFKC", ch)
    if len(folded) == 1 and (folded == "\u2212" or unicodedata.category(folded) == "Pd"):
        return "-"
    return folded if len(folded) <= MAX_FOLD_CHARS else ch


fold_char = _fold_char


# Letters drawn like ASCII ones (Cyrillic, Greek, Latin, Armenian, Cherokee, Lisu): a token with one swapped in (U+0410 for A
# in AKIA) still reads, and is retyped, as the key. Only the secret scan reads them this way.
_CONFUSABLE = dict(
    zip(
        "АВЕКМНОРСТХаеорсухЅѕІіЈјԚԛԜԝһԁҮкΑΒΕΖΗΙΚΜΝΟΡΤΥΧοινρκυɡԍɑαьτոᎪꓮӀӏıȷ",
        "ABEKMHOPCTXaeopcyxSsIiJjQqWwhdYkABEZHIKMNOPTYXoivpkuggaabtnAAIlij",
        strict=True,
    )
)


def _scan_fold_char(ch: str) -> str:
    # After NFKC, so a math or fullwidth form of a look-alike (U+1D6A8) maps too.
    if unicodedata.category(ch) == "Mn":
        return ""  # a combining mark on a letter (U+0300 after A) is drawn over it
    return "".join(_CONFUSABLE.get(c, c) for c in _fold_char(ch))


def fold(text: str) -> str:
    """``text`` as a reader sees it: invisible characters dropped, compatibility forms
    (fullwidth, circled, math alphanumerics) folded to their plain form."""
    return text if str.isascii(text) else str.translate(text, _fold_table(_fold_char))


# Non-ASCII characters whose ASCII case match str.lower() misses: the Kelvin sign, dotted and
# dotless i, long s (re's IGNORECASE matches them to k, i, s). Checked over all of Unicode in
# tests/test_lane_a_redact_prefilter.py.
_LOWER = str.maketrans({"\u212a": "k", "\u0130": "i", "\u0131": "i", "\u017f": "s"})


def _lowered(text: str) -> str:
    """``text`` in small letters, one character for one, as IGNORECASE matches ASCII ones."""
    if not str.isascii(text) and any(chr(c) in text for c in _LOWER):
        text = text.translate(_LOWER)
    return text.lower()


def _strip_char(ch: str) -> str:
    """Invisible characters dropped and fullwidth forms folded; superscripts, circled digits
    and the like kept as written, so one can still end a value under ASCII rules."""
    if unicodedata.category(ch) == "Cf" or ch in _INVISIBLE_NON_CF:
        return ""
    return _fold_char(ch) if unicodedata.decomposition(ch).startswith("<wide>") else ch


def _folded(
    text: str,
    fold_char: Callable[[str], str] = _fold_char,
    controls: re.Pattern[str] | None = None,
) -> tuple[str, list[int] | None]:
    """``fold(text)`` plus, for each folded character, the index it came from in ``text``.

    A zero-width space or a fullwidth letter inside a key ("AKIA\u200b...") hides it from every
    detector but not from the person or program that reads it, so detectors run on this.
    ``controls``: also drop the terminal escapes and control characters it matches as ``ctl``
    (_FOLD_RUN, _JOIN_RUN, _JOIN_RUNS_C1 or _EACH_RUN; NUL reads as a space), or the HTML tags
    TAG_RUN does; off for callers that use a control character as a marker.
    """
    # str.isascii: a str subclass may override isascii (in-process callers only).
    if (
        str.isascii(text)
        and controls is not TAG_RUN
        and (controls is None or ANY_CONTROL.search(text) is None)
    ):
        return text, None
    out: list[str] = []
    origin: list[int] = []
    cursor = 0
    # ASCII folds to itself: only the other characters go through fold_char, one at a time.
    # Terminal escapes and control characters print as nothing (grep --color, jq -C put SGR
    # codes inside a key or token), so they are dropped too.
    for m in (controls or _NON_ASCII).finditer(text):
        out.append(text[cursor : m.start()])
        origin.extend(range(cursor, m.start()))
        if m.lastgroup == "ctl":
            if m.group() == "\x00":  # a field separator (find -print0, git -z), not a join
                out.append(" ")
                origin.append(m.start())
            cursor = m.end()
            continue
        table = _fold_table(fold_char)
        run = text[m.start() : m.end()]
        folded_run = run.translate(table)  # each character's fold, computed once per process
        if table.one.issuperset(run):  # the common case: one character for one
            out.append(folded_run)
            origin.extend(range(m.start(), m.end()))
        else:
            for i in range(m.start(), m.end()):
                folded = table[ord(text[i])]
                out.append(folded)
                origin += [i] * len(folded)
        cursor = m.end()
    out.append(text[cursor:])
    origin.extend(range(cursor, len(text)))
    return "".join(out), origin


folded = _folded


class _FoldTable(dict[int, str]):
    """A str.translate table that computes a character's fold on first use and keeps it (up to
    _FOLD_CACHE_MAX characters, so text of every code point cannot grow it without bound).
    ``one``: the characters seen that fold to exactly one character."""

    def __init__(self, fold_char: Callable[[str], str]) -> None:
        super().__init__()
        self.fold_char = fold_char
        self.one: set[str] = set()

    def __missing__(self, code: int) -> str:
        folded = self.fold_char(chr(code))
        if len(self) < _FOLD_CACHE_MAX:
            self[code] = folded
            if len(folded) == 1:
                self.one.add(chr(code))
        return folded


_FOLD_CACHE_MAX = 1 << 16
_FOLD_TABLES: dict[Callable[[str], str], _FoldTable] = {}


def _fold_table(fold_char: Callable[[str], str]) -> _FoldTable:
    table = _FOLD_TABLES.get(fold_char)
    if table is None:
        table = _FOLD_TABLES.setdefault(fold_char, _FoldTable(fold_char))
    return table


_NON_ASCII = re.compile(r"[^\x00-\x7f]+")
# ESC, NUL, DEL and the other C0/C1 controls but tab, line ends and the \x1c-\x1f separators
# (regex \s, so rules already read them as blanks) and NEL.
_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]")
_FOLD_RUN = re.compile(
    r"(?P<ctl>\x1b\[[0-?]{0,64}[ -/]{0,8}[@-~]"  # CSI (SGR colours, erase in line)
    r"|\x1b\][^\x07\x1b]{0,4096}(?:\x07|\x1b\\)"  # OSC (window title, hyperlink)
    # 8-bit CSI with a parameter (a bare one before a letter is dropped alone below).
    r"|\x9b[0-?]{1,64}[ -/]{0,8}[@-~]"
    r"|\x1b[P_^X][^\x1b\x9c]{0,4096}(?:\x1b\\|\x9c)"  # DCS, APC, PM, SOS strings
    # Their 8-bit forms: up to the next one, so a run of openers with no end stays cheap.
    r"|[\x90\x98\x9d-\x9f][^\x07\x1b\x90\x98\x9c-\x9f]{0,4096}+(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[ -/]{0,4}[0-~]"  # other escape sequences (charset, keypad)
    r"|[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f])"
    r"|[^\x00-\x84\x86-\x9f]+"  # other non-ASCII (C1 controls are matched above)
)
# Every control character a client may draw as nothing: _CONTROL and \x1c-\x1f.
_ANY = r"\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f"
ANY_CONTROL = re.compile(f"[{_ANY}]")
# What starts a sequence of more than one character (ESC, and the 8-bit CSI, OSC, DCS, ...).
SEQUENCE = re.compile(r"[\x1b\x90\x98\x9b\x9d-\x9f]")
C1 = re.compile(r"[\x80-\x9f]")


def _terminal(c1: str, ends: str) -> re.Pattern[str]:
    """What a terminal draws as nothing, read as its parser reads it (Williams' VT500 state
    machine), at any length and well formed or not: a CSI takes parameters and intermediates in
    any order, controls inside a sequence are run or ignored and it goes on, and CAN, SUB or
    the next escape cuts it short. ``c1``: the C1 controls a sequence reads through; ``ends``:
    those that end a control string (none: no C1 control starts a sequence either). Linear: a
    sequence always matches, up to where it stopped."""
    mid = rf"\x00-\x08\x0e-\x17\x19\x1c-\x1f\x7f{c1}"
    csi = rf"[{mid} -?]*+[@-~]?+"
    osc = rf"[^\x07\x18\x1a\x1b{ends}]*+\x07?+"
    string = rf"[^\x18\x1a\x1b{ends}]*+"  # DCS, SOS, PM, APC
    eight_bit = rf"|\x9b{csi}|\x9d{osc}|[\x90\x98\x9e\x9f]{string}" if ends else ""
    return re.compile(
        rf"(?P<ctl>\x1b[{mid}]*+(?:\[{csi}|\]{osc}|[PX^_]{string}|[ -/][{mid} -/]*+[0-~]?+|[0-~])?+"
        rf"{eight_bit}|[{_ANY}])|[^\x00-\x84\x86-\x9f]+"
    )


# _FOLD_RUN with sequences of any length, and \x1c-\x1f, dropped too.
_JOIN_RUN = _terminal("", r"\x90\x98\x9b-\x9f")
# Terminals that take C1 controls otherwise: any of them ends a string (DEC), or all are
# ignored (conhost, and others in UTF-8 mode).
_JOIN_RUNS_C1 = (_terminal("", r"\x80-\x9f"), _terminal(r"\x80-\x9f", ""))
# The tags a browser draws nothing for and highlighters write (<span>password</span> <span>=...).
# Not <a>: a link's text is not the value of the label before it. And comments (React writes one
# between a text and a value). An attribute's quotes may hold a ">" (class="[&>svg]:size-4").
# Neither reads past the next start, so a run of starts with no end is linear.
INLINE_TAG = re.compile(
    r"</?(?:span|code|b|i|em|strong|u|font|mark|kbd|samp|var|tt|ins|del|small)"
    r"(?:\s(?:[^<>\"']|\"[^\"<]*+\"|'[^'<]*+'|[\"']){0,1024}+)?>"
    r"|<!--(?:[^-<]|-(?!->)|<(?!!--)){0,4096}+-->",
    re.I,
)
# "<" as an HTML reference or a JSON escape, as in a page inside a feed or Go's JSON.
ESCAPED_TAG = re.compile(r"&(?:amp;)?(?:lt;|#0*+60(?!\d)|#x0*+3c(?![0-9a-f]))|\\u003c", re.I)
TAG_RUN = re.compile(rf"(?P<ctl>{INLINE_TAG.pattern})|[^\x00-\x7f]+", re.I)
# Each control character dropped alone: a browser shows the text inside a sequence.
_EACH_RUN = re.compile(rf"(?P<ctl>[{_ANY}])|[^\x00-\x84\x86-\x9f]+")
