"""Secret and PII detection/redaction used by both audit logging and output validation."""

from __future__ import annotations

import base64
import bisect
import functools
import hashlib
import itertools
import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Any

from agentsec.middleware.cancel import checkpoint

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


def _strip_char(ch: str) -> str:
    """Invisible characters dropped and fullwidth forms folded; superscripts, circled digits
    and the like kept as written, so one can still end a value under ASCII rules."""
    if unicodedata.category(ch) == "Cf" or ch in _INVISIBLE_NON_CF:
        return ""
    return _fold_char(ch) if unicodedata.decomposition(ch).startswith("<wide>") else ch


def _folded(
    text: str, fold_char: Callable[[str], str] = _fold_char, controls: bool = False
) -> tuple[str, list[int] | None]:
    """``fold(text)`` plus, for each folded character, the index it came from in ``text``.

    A zero-width space or a fullwidth letter inside a key ("AKIA\u200b...") hides it from every
    detector but not from the person or program that reads it, so detectors run on this.
    ``controls``: also drop terminal escapes and control characters (NUL reads as a space);
    off for callers that use a control character as a marker.
    """
    # str.isascii: a str subclass may override isascii (in-process callers only).
    if str.isascii(text) and (not controls or _CONTROL.search(text) is None):
        return text, None
    out: list[str] = []
    origin: list[int] = []
    cursor = 0
    # ASCII folds to itself: only the other characters go through fold_char, one at a time.
    # Terminal escapes and control characters print as nothing (grep --color, jq -C put SGR
    # codes inside a key or token), so they are dropped too.
    for m in (_FOLD_RUN if controls else _NON_ASCII).finditer(text):
        out.append(text[cursor : m.start()])
        origin.extend(range(cursor, m.start()))
        if controls and m.lastgroup == "ctl":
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
    r"|[\x90\x98\x9d\x9e\x9f][^\x1b\x9c\x07]{0,4096}(?:\x07|\x1b\\|\x9c)"  # their 8-bit forms
    r"|\x1b[ -/]{0,4}[0-~]"  # other escape sequences (charset, keypad)
    r"|[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f])"
    r"|[^\x00-\x84\x86-\x9f]+"  # other non-ASCII (C1 controls are matched above)
)
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")


# An escape of a token character [A-Za-z0-9_+=.-], which ordinary URL encoding never makes
# (%20, %2F, %3A do not count), also double-encoded (%2570).
_PCT_SUSPECT = re.compile(r"%(?:25)?(?:[46][1-9A-Fa-f]|[57][0-9Aa]|5[Ff]|3[0-9Dd]|2[BbDdEe])")
_PCT_REACH = 1024
# A credential keyword or header name (separators maybe escaped) next to any escape: the
# ordinary URL encoding of "Authorization: Bearer ..." or {"password": ...} needs the decoded
# pass too. Only searched within _PCT_NEAR of an escape, so text without one pays nothing.
_PCT_KEY = re.compile(
    r"(?i)pass|pwd|secret|token|bearer|authori[sz]ation|BEGIN"
    r"|(?:api|access)(?:[_-]|%5F|%2D)?key"
)
_PCT_NEAR = 64
# An HTML character reference as a browser decodes it: leading zeros past 7 decimal (6 hex)
# digits, no ";" when a non-digit follows (gh&#112_...), and a few named ones beyond the five.
_HTML_NAMED = {"quot": '"', "amp": "&", "apos": "'", "lt": "<", "gt": ">"}
_HTML_NAMED_CS = {
    "lowbar": "_",
    "UnderBar": "_",
    "period": ".",
    "hyphen": "-",  # U+2010 in HTML: "-" here, as fold_char would read it
    "dash": "-",
    "colon": ":",
    "sol": "/",
    "num": "#",
    "equals": "=",
    "plus": "+",
    "commat": "@",
    "percnt": "%",
    "nbsp": "\xa0",
}
_HTML_REF_SRC = (
    r"(?P<num>&#(?:0*+[0-9]{1,7}+(?:;|(?![0-9]))|[xX]0*+[0-9a-fA-F]{1,6}+(?:;|(?![0-9a-fA-F]))))"
    r"|(?P<named>&(?:(?i:quot|amp|apos|lt|gt)|" + "|".join(_HTML_NAMED_CS) + r");)"
)
# A JSON string escape (a surrogate pair first, as one) or an HTML character reference.
_ESC = re.compile(
    r"(?P<pair>\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2})"
    r"|(?P<u>\\u[0-9a-fA-F]{4})|(?P<bs>\\[\"/\\])"
    r"|" + _HTML_REF_SRC
)
# HTML character references only: the gateway decodes JSON escapes itself and blocks what they
# hide, but reads HTML references as written.
_HTML_REF = re.compile(_HTML_REF_SRC)
_WS = re.compile(r"\s")
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_\-+=./%]+")


def _pct_round(
    text: str, starts: Sequence[int], ends: Sequence[int]
) -> tuple[str, list[int], list[int]]:
    """``text`` with each %XX decoded; ``starts[i]``/``ends[i]``: ``text[i]``'s span in the
    caller's text, carried to each decoded character so a match redacts the whole encoded span."""
    out: list[str] = []
    s: list[int] = []
    e: list[int] = []
    cursor = 0
    for m in _PCT.finditer(text):
        out.append(text[cursor : m.start()])
        s.extend(starts[cursor : m.start()])
        e.extend(ends[cursor : m.start()])
        out.append(chr(int(m[0][1:], 16)))
        s.append(starts[m.start()])
        e.append(ends[m.end() - 1])
        cursor = m.end()
    out.append(text[cursor:])
    s.extend(starts[cursor:])
    e.extend(ends[cursor:])
    return "".join(out), s, e


def _pct_windows(text: str, origin: list[int] | None) -> list[tuple[str, list[int], list[int]]]:
    """Decoded views (gh%70_..., ghp%5F..., gh%2570_...) of the windows of ``text`` around suspicious
    escapes, each with its characters' starts and ends in the caller's text (``origin`` maps
    ``text`` back to it, as from :func:`_folded`). Empty when there is no suspicious escape, so
    ordinary percent-encoded text costs no second scan."""
    raw = [(m.start(), m.end()) for m in _PCT_SUSPECT.finditer(text)]
    near: list[list[int]] = []
    for m in _PCT.finditer(text):
        a, b = max(0, m.start() - _PCT_NEAR), m.end() + _PCT_NEAR
        if near and a <= near[-1][1]:
            near[-1][1] = b
        else:
            near.append([a, b])
    raw += [k.span() for a, b in near for k in _PCT_KEY.finditer(text, a, b)]

    def decode(chunk: str, starts: Sequence[int]) -> tuple[str, list[int], list[int]]:
        view = _pct_round(chunk, starts, [i + 1 for i in starts])
        if "%25" in chunk:  # double-encoded (gh%2570_...): one more round, no more
            view = _pct_round(*view)
        return view

    return _windows(text, origin, raw, decode)


def _esc_char(m: re.Match[str]) -> str:
    """The character an :data:`_ESC` match names; empty for none (a lone surrogate)."""
    g, t = m.lastgroup, m[0]
    if g == "pair":
        code = 0x10000 + ((int(t[2:6], 16) - 0xD800) << 10) + int(t[8:12], 16) - 0xDC00
    elif g == "u":
        code = int(t[2:], 16)
    elif g == "bs":
        return t[1]
    elif g == "num":
        # Leading zeros dropped: int() refuses more than 4300 digits.
        body = t.rstrip(";")
        hexa = body[2] in "xX"
        code = int(body[3 if hexa else 2 :].lstrip("0") or "0", 16 if hexa else 10)
    else:
        name = t[1:-1]
        return _HTML_NAMED_CS.get(name) or _HTML_NAMED[name.lower()]
    return chr(code) if code <= 0x10FFFF and not 0xD800 <= code < 0xE000 else ""


def _esc_round(
    text: str, starts: Sequence[int], ends: Sequence[int], esc: re.Pattern[str] = _ESC
) -> tuple[str, list[int], list[int]]:
    """``text`` with JSON string escapes and HTML character references decoded, each decoded
    character carrying its escape's span in the caller's text, as in :func:`_pct_round`."""
    out: list[str] = []
    s: list[int] = []
    e: list[int] = []
    cursor = 0
    for m in esc.finditer(text):
        if not (ch := _esc_char(m)):
            continue
        out.append(text[cursor : m.start()])
        s.extend(starts[cursor : m.start()])
        e.extend(ends[cursor : m.start()])
        out.append(ch)
        s.append(starts[m.start()])
        e.append(ends[m.end() - 1])
        cursor = m.end()
    out.append(text[cursor:])
    s.extend(starts[cursor:])
    e.extend(ends[cursor:])
    return "".join(out), s, e


# An escape whose decoding may leave another: &amp;#112; or, for JSON, \\u0070.
_ESC_TWICE = re.compile(r"(?i)&amp;|\\\\u")


def _esc_windows(
    text: str, origin: list[int] | None, esc: re.Pattern[str] = _ESC
) -> list[tuple[str, list[int], list[int]]]:
    """Decoded views of the windows of ``text`` around JSON string escapes (a \\u0070 in a key,
    \\" around one) and HTML character references (&quot;, &#95;), as :func:`_pct_windows`.
    ``esc``: which escapes (_HTML_REF for HTML references alone). Empty when there is none."""
    spans = [m.span() for m in esc.finditer(text)]

    def decode(chunk: str, starts: Sequence[int]) -> tuple[str, list[int], list[int]]:
        view = _esc_round(chunk, starts, [i + 1 for i in starts], esc)
        if _ESC_TWICE.search(chunk):  # double-encoded: one more round, no more
            view = _esc_round(*view, esc)
        return view

    return _windows(text, origin, spans, decode)


def _windows(
    text: str,
    origin: list[int] | None,
    raw: list[tuple[int, int]],
    decode: Callable[[str, Sequence[int]], tuple[str, list[int], list[int]]],
) -> list[tuple[str, list[int], list[int]]]:
    """``decode`` (a window, its characters' starts in the caller's text) of each window of
    ``text`` within _PCT_REACH of a ``raw`` span, widened so it cuts no token."""
    raw.sort()
    spans: list[list[int]] = []
    for s, e in raw:
        a, b = max(0, s - _PCT_REACH), e + _PCT_REACH
        if spans and a <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], b)
        else:
            spans.append([a, b])
    if spans:
        # An edge inside a run of token characters moves to the run's end, however long, so a
        # long escaped token (a 2k JWT) is never cut; then overlapping windows merge again.
        runs = [m.span() for m in _TOKEN_RUN.finditer(text)]
        run_starts = [s for s, _ in runs]

        def _run_at(i: int, lo: int) -> tuple[int, int] | None:
            k = bisect.bisect_right(run_starts, i) - 1
            return runs[k] if k >= 0 and runs[k][0] + lo <= i < runs[k][1] else None

        merged: list[list[int]] = []
        for a, b in spans:
            # One character before the run, so the whitespace widening below keeps the word
            # in front of it (the "Bearer" of "Bearer <run>").
            a = max(0, r[0] - 1) if (r := _run_at(a, 0)) else a
            b = r[1] if (r := _run_at(b, 1)) else b
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        spans = merged
    views = []
    for a, b in spans:
        # Widen each cut to whitespace (at most 256 more characters), so it does not make a
        # word start or end mid-token.
        lead = [m.start() for m in _WS.finditer(text, max(0, a - 256), a)]
        a = lead[-1] if lead else a
        b = min(len(text), b)
        b = n.end() if (n := _WS.search(text, b, b + 256)) is not None else b
        starts: Sequence[int] = range(a, b) if origin is None else origin[a:b]
        views.append(decode(text[a:b], starts))
    return views


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    category: str  # "secret" or "pii"

    def preview(self, text: str) -> str:
        """A safe preview: never echoes more than the first 4 characters."""
        return text[self.start : self.start + 4] + "…"


def _luhn_ok(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# (first digits, valid lengths) per card network. A Luhn-valid run of digits with no network
# prefix is an order number or a timestamp one time in ten, not a card.
_CARD_NETWORKS: tuple[tuple[tuple[int, int], tuple[int, ...]], ...] = (
    ((4, 4), (13, 16, 19)),  # Visa
    ((51, 55), (16,)),  # Mastercard
    ((2221, 2720), (16,)),  # Mastercard 2-series
    ((34, 34), (15,)),  # Amex
    ((37, 37), (15,)),
    ((6011, 6011), (16, 17, 18, 19)),  # Discover
    ((644, 649), (16, 17, 18, 19)),
    ((65, 65), (16, 17, 18, 19)),
    ((35, 35), (16, 17, 18, 19)),  # JCB
    ((30, 30), (14, 15, 16, 17, 18, 19)),  # Diners
    ((36, 36), (14, 15, 16, 17, 18, 19)),
    ((38, 39), (14, 15, 16, 17, 18, 19)),
    ((62, 62), (16, 17, 18, 19)),  # UnionPay
)


def _card_ok(candidate: str) -> bool:
    """Luhn, a known network prefix and length, and one consistent grouping."""
    if not _luhn_ok(candidate):
        return False
    digits = "".join(c for c in candidate if c.isdigit())
    seps = set(candidate) - set(digits)
    if len(seps) > 1:
        return False
    if seps:
        groups = [len(g) for g in candidate.split(seps.pop())]
        if not (
            all(n == 4 for n in groups[:-1])
            and 1 <= groups[-1] <= 4  # 4-4-4-4(-3)
            or groups in ([4, 6, 5], [4, 6, 4])  # Amex, Diners
        ):
            return False
    for (low, high), lengths in _CARD_NETWORKS:
        width = len(str(low))
        if low <= int(digits[:width]) <= high and len(digits) in lengths:
            return True
    return False


@dataclass(frozen=True)
class _Rule:
    kind: str
    category: str
    pattern: re.Pattern[str]
    check: Callable[[re.Match[str]], bool] | None = None  # vets a match before it counts
    group: int = 0
    # What a value cut at its length cap runs on through (to its closing quote), matched at the
    # group's end: a long secret is redacted whole, not only its first 4096 characters. A
    # function of the match when the closer is one of its groups (see _rest_to).
    rest: re.Pattern[str] | Callable[[re.Match[str]], re.Pattern[str]] | None = None


Rule = _Rule


def _discord_id(match: re.Match[str]) -> bool:
    """A Discord bot token's first part decodes to the bot's numeric user id."""
    head = match.group(0).split(".", 1)[0]
    try:
        return base64.b64decode(head + "=" * (-len(head) % 4), altchars=b"-_").isdigit()
    except ValueError:
        return False


def _b64_head(text: str) -> bytes:
    """The first bytes a (possibly line-wrapped) base64 run decodes to, leading blanks
    stripped (b"" if it does not decode). 512 bytes: a PEM header can run past 96."""
    run = re.sub(r"\s+|\\[rn]", "", text[:1024])[:684]
    try:
        return base64.b64decode(run[: len(run) - len(run) % 4]).lstrip()
    except ValueError:
        return b""


# The base64 of "-----BEGIN " after no, or a few, leading blanks (each only its fixed chars).
_B64_BEGIN = "|".join(
    base64.b64encode(p).decode()[: len(p) * 4 // 3]
    for p in (b"-----BEGIN ", b"\n-----BEGIN ", b"\r\n-----BEGIN ", b" -----BEGIN ")
)

# "kty" with a real key type: JSON (also escaped inside a string), a Python repr or YAML.
_JWK_KTY = re.compile(
    r"(?<![A-Za-z0-9_-])kty\\{0,7}[\"']?[ \t]*:[ \t]*\\{0,7}[\"']?(?:RSA|EC|OKP|oct)(?![A-Za-z0-9])"
)
_JWK_WINDOW = 16384


@functools.lru_cache(maxsize=4)
def _kty_spots(s: str) -> list[int]:
    # Once per text (str caches its hash): a scan per member was quadratic in the members.
    return [m.start() for m in _JWK_KTY.finditer(s)]


def _in_jwk(m: re.Match[str]) -> bool:
    """A "kty" member sits within 16 KiB of the match. No brace scoping: a nested object
    (multi-prime "oth"), escaped JSON and YAML defeated it."""
    spots = _kty_spots(m.string)
    i = bisect.bisect_left(spots, m.start() - _JWK_WINDOW)
    return i < len(spots) and spots[i] <= m.end() + _JWK_WINDOW


def _rest_to(unit: Callable[[str], str], group: int) -> Callable[[re.Match[str]], re.Pattern[str]]:
    """``rest`` for a value that ends at the quote in ``group``: ``unit(quote)`` reads one of
    its characters (re caches the compiled pattern)."""
    return lambda m: re.compile("(?:" + unit(re.escape(m.group(group))) + ")*+")


def _capped(unit: str, closer: str) -> str:
    """A quoted value's group: at most 4096 ``unit``s, then its ``closer`` or (cut at the cap)
    more of it, which the rule's ``rest`` reads on through. Possessive: one parse, linear."""
    return "((?:" + unit + "){1,4096}+)(?:" + closer + "|(?=" + unit + "))"


def _json_unit(q: str) -> str:
    return "(?!" + q + r")(?:[^\\\n]|\\.)"


def _call_unit(q: str) -> str:  # no blanks: a call argument that is one token
    return "(?!" + q + r")(?:[^\\\s]|\\.)"


def _sql_unit(q: str) -> str:  # SQL doubles a quote inside its string ('it''s')
    return "(?:(?!" + q + r")[^\\\n]|\\.|" + q + q + ")"


# A value cut at its cap on a line-based format: the rest of the line, trailing blanks left.
_LINE_REST = re.compile(r"(?:[^\r\n]*\S)?")
# The same in an XML element: to the next tag, or through the end of a CDATA section.
_TAG_REST = re.compile(r"(?:[^<\n]*[^<\s])?")
_CDATA_REST = re.compile(r"(?<!\]\]>)(?:[^\]]|\](?!\]>))*+(?:\]\]>)?|")


# The key starts a word or a camelCase part of one (adminPassword, DBPassword, apiToken), not
# the middle of a word (bypass, compass). Case-sensitive, so the case change can be seen.
_KEY_START = r"(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
# An unquoted true/false/null is a flag about the credential (hasPassword: false), not one.
_NOT_LITERAL = r"(?!(?i:true|false|null)(?:[\s,;&}\])]|$))"
# Paging cursors (NextToken, nextPageToken, ContinuationToken, next_token) are not credentials,
# nor are a tokenizer's special tokens (tok.pad_token = "<|endoftext|>", "eos_token": "</s>").
_NOT_PAGING = "".join(
    f"(?<!(?i:{p}{sep}))"
    for p in (
        "next",
        "page",
        "pagination",
        "continuation",
        "pad",
        "eos",
        "bos",
        "unk",
        "sep",
        "cls",
    )
    for sep in "_-"
) + "".join(f"(?<!(?i:{p}))" for p in ("next", "page", "pagination", "continuation"))
# The key's closing quote, plain or backslash-escaped: JSON text inside a string or a shell
# command (curl -d "{\"password\": ...}") writes it as \", or \\\" one level deeper. A "]"
# after it is a subscript: ENV['DB_PASSWORD'] ||= ..., config["password"] = ...
# Markdown emphasis or a code span, or a closing inline HTML tag, around the key or after the
# separator: **Password:** x, `DB_PASSWORD` = `x`, <b>Password:</b> x render as "Password: x".
_MARKUP = r"(?:[*_`]{1,3}|</[A-Za-z][A-Za-z0-9]{0,9}>)"
_ESC_QUOTE = r"(?:\\{0,7}[\"']\]?|" + _MARKUP + ")?"
# Not our own placeholder (redaction stays idempotent), but only a whole one: the value
# "[REDACTED:x]Sup3rS3cretPw" still holds the password after it.
_REDACTED = r"(?!\[REDACTED:[a-z0-9_]+\][*_`]{0,3}(?:[\s\"'`&,;@)\]}\\|<>]|[.!?:]*(?:\s|$)))"
# A type annotation before a string literal (password: str = "x", let pw: &'static str = "x",
# TypeScript password?: string = `x`) belongs to the operator, so the value after "=" is the one
# taken. Commas only inside brackets (Dict[str, str]), so def f(token: str, x="y") is not one.
_TYPE = r"(?=[\w&*\[])(?:[\w.&*|?'\]> \t]|\[[^\]\n]{0,64}\]|<[^>\n]{0,64}>){1,64}?"
# The literal may have a string prefix (b"x", r"x", f"x") or be a backtick template, and may be
# passed to a wrapper (SecretStr("x")): the prefix and wrapper stay with the operator.
_TYPED_VALUE = r"(?:[\w.]{1,64}\()?[rRbBuUfF]{0,2}(?=\\{0,7}[\"'`])"
_TYPED_TAIL = _TYPE + r"[ \t]*:?=[ \t]*" + _TYPED_VALUE
# Go's var password string = "x" takes a single type word: with more words it is SQL or prose
# (WHERE token IS NOT NULL AND status = 'active').
_GO_TAIL = r"[ \t]+[\w.*\[\]]{1,64}[ \t]*=[ \t]*" + _TYPED_VALUE
# YAML node properties before the scalar: a tag (!!str, !secret) or an anchor (&pw). Only when
# a value follows on the same line, or on an indented next line that is not a key or list item,
# so a value that itself starts with "!" or "&" still counts. Each one ends at a blank and is
# bounded, and there are at most 4: unbounded, "pw: !" repeated is quadratic.
_YAML_PROPS = (
    r"(?:[ \t]*(?:!\S{0,64}|&\S{1,64})(?=[ \t]+[^\s#]"
    r"|[ \t]*\r?\n[ \t]+(?![-?][ \t]|[^\s:#]{1,64}:(?!\S))[^\s#])){0,4}"
)
# "=" and ":", plus Go/Makefile ":=", "::=", "?=", "+=", Ruby/JS "||=" and "&&=", PHP ".=",
# PHP/Ruby/Perl "=>" and R "<-"/"<<-". "=>" and "<-" count only before a quoted value: unquoted,
# they are an arrow function (token => token.trim()) or a Haskell bind (password <- getLine).
# TypeScript optional and definite properties write password?: and password!: before the type.
_ASSIGN_OP = (
    r"(?:[?!]?[ \t]*:[ \t]*"
    + _TYPED_TAIL
    + "|"
    + _GO_TAIL
    + r"|\s*(?:(?:=>|<<?-)(?=\s*\\{0,7}[\"'])|::?=|[?+.]=|\|\|=|&&=|=(?!>)"
    + r"|:(?![ \t]*"
    + _TYPED_TAIL
    + ")"
    + _YAML_PROPS
    + r")\s*)(?:"
    + _MARKUP
    + r"[ \t]*(?:\r?\n[ \t]*)?)?"
)
# At the start of a line, KEY=>value (no space before the "=") is a value that starts with ">".
_LINE_OP = r"(?:=(?=>)|" + _ASSIGN_OP + ")"
# PGPASSWORD / SSHPASS / MYSQL_PWD: the tool-specific prefix is part of the word, so the
# lookbehind alone would skip them.
_PW_NAME = (
    _KEY_START
    + r"(?i:(?:pg|ssh|mysql_?)?(?:password|pass[ \t]?phrase|passcode|passwd|pwd|pass|pw))"
)
_PW_KEY = _PW_NAME + _ESC_QUOTE + _ASSIGN_OP + _NOT_LITERAL
# The separator after auth/psk up to the value, for the value-shape lookaheads below.
_AUTH_SEP = r"\\{0,7}[\"']?\]?[ \t]*[:=][ \t]*\\{0,7}[\"']?"
_FETCH_MODE = r"(?i:same-origin|include|omit)"
# api_key=..., client_secret: ..., "access_token": "...", AccountKey=... (Azure). The key must
# sit right before the separator, so max_tokens: 1024 or secretary=x do not match. A "key"
# name may be written as words (API Key, the AWS console's "Secret access key").
_CREDENTIAL_NAME = (
    _KEY_START
    + r"(?i:api[ \t_-]?key|client[_-]?secret|secret|(?:access|auth|refresh|identity)?[_-]?"
    + _NOT_PAGING
    + "token"
    r"|account[ \t_.-]?key|shared[ \t_-]?access[ \t_-]?key|sig"  # sig=: Azure SAS
    # Ocp-Apim-Subscription-Key, x-functions-key; X-Amz-/X-Goog-Signature and a query
    # string's Signature= (CloudFront) sign a URL that works until it expires.
    r"|ocp-apim-subscription-key|subscription[ \t-]key|x-functions-key"
    r"|x-(?:amz|goog)-signature|(?<=[?&])signature(?![ \t]*=[ \t]*(?:\{|(?i:rsa|sha|hmac)))"
    # A PIN is 4-12 digits (pin = "GPIO17" names a pin); fetch's credentials: "include",
    # "same-origin" and "omit" are a request mode (the word alone: include.x is a value).
    r"|pin(?=" + _AUTH_SEP + r"\d{4,12}(?![\w.-]))"
    # Quoted, the word is the whole string; unquoted, only closers follow it to the line end
    # (credentials: "include x" and include, x hold more than the mode).
    r"|credentials(?!\\{0,7}[\"']?\]?[ \t]*[:=][ \t]*(?:\\{0,7}\""
    + _FETCH_MODE
    + r"\\{0,7}\"|\\{0,7}'"
    + _FETCH_MODE
    + r"\\{0,7}'|"
    + _FETCH_MODE
    + r"(?=[,;})\]]*[ \t]*(?:\r?\n|\Z))))"
    # SECRET_KEY (Django), private_key, signing_key, aws_secret_access_key, access_key,
    # WordPress AUTH_KEY ...
    # Dotted too, as Java .properties and Hadoop write them (jwt.secret.key, fs.s3a.secret.key).
    r"|(?:private|secret|signing|encryption|master|auth|(?:secret[ \t_.-]?)?access)[ \t_.-]?key"
    # fs.azure.account.key.<account>.blob.core.windows.net
    # (only a storage host, so a URL path holding "account.key.x=" is not one)
    r"|account\.key\.[\w-]{1,63}\.(?:blob|dfs|file|queue|table)\.core\.[\w.-]{1,48}"
    # Secrets Manager's SecretString/SecretBinary hold the secret itself.
    r"|secret[_-]?(?:string|binary)"
    # A Docker config.json "auth" and npm's _auth hold padded base64 user:password, so only
    # such a value counts (auth: basic, auth: required, auth: authenticate are settings): a
    # length that is a multiple of 4, at least 12, and not one lowercase or Capitalized word.
    # wpa_supplicant's psk is 8-63 characters, so a short word or a flag (psk: none) is not one.
    r"|_?auth(?=" + _AUTH_SEP + r"(?![A-Z]?[a-z]*+(?![\w+/=]))"
    r"(?:[A-Za-z0-9+/]{4}){3,}+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![\w+/=]))"
    r"|psk(?=" + _AUTH_SEP + r"(?!(?i:none|true|false|enabled|disabled|required|optional)\b)"
    r"[^\s\"',;]{8})"
    r")"
)
# A JSON number ({"maxToken": 1024}); a bare number ending a line (PIN=1234) still counts.
_NOT_NUMBER = r"(?!-?\d+(?:\.\d+)?[,}\]])"
_CREDENTIAL_FIELD = _CREDENTIAL_NAME + _ESC_QUOTE + _ASSIGN_OP + _NOT_LITERAL + _NOT_NUMBER

# Edges for tokens, SSNs, cards and header/command names: not \b, which counts "_" as a word
# character, so Markdown _KEY_ / __KEY__ (rendered as the bare key), MY_ghp_..., _123-45-6789_
# and __Cookie: ...__ had no boundary and those rules missed them.
_EDGE_START = r"(?<![A-Za-z0-9])"
_EDGE_END = r"(?![A-Za-z0-9])"


def _mixed(chars: str) -> str:
    """Lookaheads: the next run of ``chars`` (first 256) holds a digit, an upper and a lower
    case letter, as a random token body does and a code identifier (getOrgMembers) does not."""
    return "".join(rf"(?=[{chars}]{{0,256}}?[{c}])" for c in ("0-9", "A-Z", "a-z"))


# Command lines give the secret after a space, with no "=" or ":" for the rules above to key
# on: --password X, sshpass -p X, mysql -pX, docker login -p X. "-p" stays case-sensitive
# (mysql -P is the port), and a following "-" is the next flag, not a value. The gap after
# the command name is bounded so a long run of command names cannot go quadratic.
# The same command as a JSON array in a string ("--password", "X") or a Python list repr
# ('--password', 'X') has a quote and a comma between its words. _ARGV_GAP takes both quotes.
# _ARGV_SEP leaves the value's opening quote to the value rules: a quoted value, not the next
# flag (an unquoted one is code: ["--password", pw]). Pretty-printed JSON breaks lines there.
_ARGV_END = r"\\{0,7}[\"']\s*,"
_ARGV_GAP = r"(?:[ \t]+|" + _ARGV_END + r"\s*\\{0,7}[\"'])"
# The next flag: a dash word with no digits (-v, --verbose). Any other dash token (-Xq7v...)
# is the value itself.
_NEXT_FLAG = r"-{1,2}[A-Za-z][A-Za-z-]{0,23}(?![^\s\"',=])"
# A dash word that does not look like a flag is the value after all: at the end of the command
# line, an uppercase letter or one dash and 4+ letters (--Hunter-two, -abcd, -Xyz); with more
# words after it, one dash and 8+ letters or 6+ with a capital after a small letter (-abcdefgh
# db, -abCdef db). A flag cluster is a flag wherever it is: one dash and up to 5 letters, either
# 1-3 small letters (-v, -abc) or small letters then 1-3 capitals (-sBN, -vvvB, -X).
_DASH_VALUE = (
    r"(?!-(?=[A-Za-z]{1,5}(?![A-Za-z-]))(?:[a-z]{1,3}|[a-z]{0,4}[A-Z]{1,3})(?![A-Za-z-]))"
    r"(?:(?:-[A-Za-z]{4,24}|-{1,2}[A-Za-z-]{0,24}[A-Z][A-Za-z-]{0,24})[ \t]*(?:[\"'\r\n;|&]|\Z)"
    r"|-(?:[A-Za-z]{8,24}|(?=[A-Za-z]{0,22}[a-z][A-Z])[A-Za-z]{6,24})(?![^\s\"',=]))"
)
# The next flag rather than the value: bare, or quoted alone ('-v'; "-abc def" is a value).
_QUOTED_ALONE = r"(?:\\{0,7}[\"'](?=-{1,2}[A-Za-z][A-Za-z-]{0,23}\\{0,7}[\"'])|(?!\\{0,7}[\"']))"
_FLAG_NOT_VALUE = _QUOTED_ALONE + "(?=" + _NEXT_FLAG + ")(?!" + _DASH_VALUE + ")"
_ARGV_SEP = _ARGV_END + r"\s*(?=\\{0,7}[\"'])(?!" + _FLAG_NOT_VALUE + ")"
# A --flag's quoted value counts only as an array item: "]" or another quoted item follows it.
# Code that names a flag has a parameter or env var name there: @click.option("--password",
# "password", hide_input=True), ("--client-secret", "CLIENT_SECRET").
# shortcut: a value holding a quote ("it's") is missed here; match the value's own quote if
# such secrets turn up.
_ARGV_ITEM = (
    r"(?=\\{0,7}[\"'](?:[^\"'\\\n]|\\(?!\\{0,6}[\"']))*+\\{0,7}[\"']"
    r"\s*(?:\]|,\s*\\{0,7}[\"']))"
)
# -p then the value: a JSON item after it, or attached or after blanks (but not the item's end).
_P_VALUE = r"-p(?:" + _ARGV_SEP + r"|[ \t]*+(?!" + _ARGV_END + r"))"
# A blank, or "=" (--value=x), before a value.
_FLAG_GAP = r"(?:=|[ \t]+|" + _ARGV_SEP + r")"
# A secret store's entry named like a credential, then its value, in either order: aws ssm
# put-parameter --name /prod/db/password --value x, az keyvault secret set --name db-password.
_CRED_ENTRY = r"[\"']?[^\s\"']{0,128}?(?:" + _PW_NAME + "|" + _CREDENTIAL_NAME + r")[\"']?(?=\s|\Z)"
_VALUE_FLAG = r"--(?:value|body|secret-string)"
_OTHER_ARGS = r"(?:[ \t]+\S{1,256}+){0,8}?[ \t]+"
# mysqladmin password, then the gap before NEW (a blank, or the next argv item).
_MYSQLADMIN_BARE = r"mysqladmin(?:\.exe)?" + _ARGV_GAP + r"password(?:[ \t]+|" + _ARGV_END + r"\s*)"
# NEW's optional quote, and not a placeholder (<new>, NEW_PASSWORD) or a word ending a sentence.
_MYSQLADMIN_NEW = (
    r"\\{0,7}[\"']?(?!<|[A-Z][A-Z0-9]{0,63}(?:_[A-Z0-9]{1,64}){1,8}(?![^\s\"';|&])"
    r"|[A-Za-z]{1,64}[.!?:,][ \t]*(?:[\"'\r\n]|\Z))"
)
# Up to 4 wrappers between a command's start and the command itself: sudo -u root --, env -i,
# nice -n 5, timeout 5, nohup, time, exec, xargs, a VAR=x assignment, ssh [-p 22] host,
# kubectl/docker exec ... (up to 8 words). Their arguments are options, numbers or VAR=x, so
# prose ("time to run mysqladmin") is not one.
_WRAPPER_ARGS = (
    r"(?:[ \t]+(?:-[A-Za-z][ \t]+[^\s;&|<>=-][^\s;&|<>]{0,63}|-{1,2}[^\s;&|<>]{0,32}"
    r"|\d[\w.]{0,15}|\w{1,64}=[^\s\"';&|]{0,256}+)){0,8}"
)
_CMD_PREFIX = (
    r"(?:(?:(?:sudo|doas|env|nice|ionice|time|exec|command|xargs|nohup|timeout|stdbuf|taskset)"
    + _WRAPPER_ARGS
    + r"|\w{1,64}=[^\s\"';&|]{0,256}+"
    r"|ssh(?:[ \t]+-[A-Za-z](?:[ \t]+[^\s;&|<>-][^\s;&|<>]{0,63})?){0,8}[ \t]+[^\s;&|<>-][^\s;&|<>]{0,128}"
    r"|(?:kubectl|oc|docker|podman)[ \t]+exec(?:[ \t]+[^\s;&|<>]{1,64}){1,8}?"
    r")[ \t]+){0,4}"
)
# A path before a command, quoted ("C:\Program Files\...\") or bare (/usr/bin/).
_CMD_PATH = r"(?:[\"'][^\"'\n]{0,256}[/\\]|[^\s\"'`;&|()$<>]{0,256}[/\\])?"
# A one-line Python string literal (a call's positional argument).
_PY_LIT = r"(?:\"[^\"\n]{1,256}\"|'[^'\n]{1,256}')"
# A positional argument before a password: a literal, a name or attribute chain, or a number.
_PY_ARG = r"(?:" + _PY_LIT + r"|[A-Za-z_][\w.]{0,128}+|\d{1,10}+)"
# Also a name called or subscripted once (os.environ["H"], cfg.get("h")), or a negative number:
# only for the DB, FTP and Redis calls, whose name alone says what they are (a bare
# Connection(...) or .bind_s(...) is often not LDAP's).
_PY_ARG_X = (
    r"(?:" + _PY_LIT + r"|[A-Za-z_][\w.]{0,128}+(?:\([^()\n]{0,128}+\)|\[[^\[\]\n]{0,128}+\])?"
    r"|-?\d{1,10}+)"
)
# What may come between a command's start and mysqladmin password: wrappers, then a path.
_MYSQLADMIN_CMD = (
    _CMD_PREFIX + r"(?:[\"'][^\"'\n]{0,256}[/\\]mysqladmin(?:\.exe)?[\"'][ \t]+password[ \t]+"
    r"|(?:[^\s\"'`;&|()$<>]{0,256}[/\\])?" + _MYSQLADMIN_BARE + ")"
)
_CLI_FLAG = (
    r"(?:(?:(?<![\w-])--(?i:(?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|pass|pw|token|secret"
    r"|secret[-_]string|(?:secret|access)[-_]key|api[-_]?key))"
    # A blank, an argv item, or a shell-quoted flag and value ('--password' 'x').
    r"(?:[ \t]+|"
    + _ARGV_SEP
    + _ARGV_ITEM
    + r"|\\{0,7}[\"'][ \t]+(?=\\{0,7}[\"']))"
    + r"|(?<![\w-])--name(?:=|[ \t]+)"
    + _CRED_ENTRY
    + _OTHER_ARGS
    + _VALUE_FLAG
    + _FLAG_GAP
    + r"|(?<![\w-])"
    + _VALUE_FLAG
    + r"(?:=|[ \t]+)(?=(?:\"[^\"\n]{0,4096}\"|'[^'\n]{0,4096}'|\S{1,4096}+)"
    + _OTHER_ARGS
    + r"--name(?:=|[ \t]+)"
    + _CRED_ENTRY
    + r")"
    # gh secret set NAME --body x and az keyvault secret set ... --value x hold a secret
    # whatever it is named.
    + r"|"
    + _EDGE_START
    + r"(?:gh[ \t]+secret[ \t]+set\b[^\n]{0,200}?[ \t](?:--body|-b)"
    + r"|az[ \t]+keyvault[ \t]+secret[ \t]+set\b[^\n]{0,200}?[ \t]--value)"
    + _FLAG_GAP
    # sqlcmd, bcp: -P is the password.
    + r"|"
    + _EDGE_START
    + r"(?:sqlcmd|bcp|osql|isql)\b[^\n;&|]{0,200}?[\s\"']-P(?:[ \t]+|"
    + _ARGV_SEP
    + r")"
    + r"|"
    + _EDGE_START
    + r"ssh-keygen\b[^\n;&|]{0,200}?[\s\"']-[NP](?:[ \t]+|"
    + _ARGV_SEP
    + r")"
    + r"|"
    + _EDGE_START
    + r"sshpass"
    + _ARGV_GAP
    + _P_VALUE
    + r"|"
    + _EDGE_START
    + r"mysql(?:dump|admin)?\b[^\n]{0,200}?[\s\"']"
    + _P_VALUE
    # A bare -p then a blank prompts: "password" after it is mysqladmin's command (or a
    # database name), so the mysqladmin password NEW branch below reads NEW.
    + r"(?![ \t]*password(?:[ \t]|\Z))"
    + r"|"
    + _EDGE_START
    + r"(?:docker|podman|buildah|nerdctl|skopeo|oc|az|helm"
    + _ARGV_GAP
    + r"registry)"
    + _ARGV_GAP
    + r"login\b[^\n]{0,200}?[\s\"']-p(?:[ \t]+|"
    + _ARGV_SEP
    + r")"
    # keytool -storepass/-keypass (and -srcstorepass, -destkeypass ...), redis-cli -a.
    + r"|(?<![\w-])-(?:src|dest|new)?(?:store|key)pass(?:[ \t]+|"
    + _ARGV_SEP
    + r")|"
    + _EDGE_START
    + r"redis-cli\b[^\n]{0,200}?[\s\"']-a(?:[ \t]++|"
    + _ARGV_SEP
    + r")"
    # Each tool's own password option: mongosh -p, ldapsearch -w, ipmitool -P, psexec -p,
    # openssl enc -k, zip/unzip -P, xfreerdp /p:, 7z -pX.
    + r"|"
    + _EDGE_START
    + r"(?:(?:mongosh|mongo|psexec(?:64)?)(?:\.exe)?\b[^\n]{0,200}?[\s\"']-p"
    r"|(?:un)?zip\b[^\n]{0,200}?[\s\"']-P"
    r"|openssl\b[^\n]{0,200}?[\s\"']-k)(?:[ \t]++|"
    + _ARGV_SEP
    + r")|"
    # ldapsearch -w and ipmitool -P also take the value attached (-wX, -PX).
    + _EDGE_START
    + r"(?:ldap(?:search|modify|add|delete|whoami|passwd|compare|modrdn|exop)\b[^\n]{0,200}?[\s\"']-[A-Za-z]{0,8}?w"
    r"|ipmitool\b[^\n]{0,200}?[\s\"']-P)(?:[ \t]++|"
    + _ARGV_SEP
    # Attached, also quoted: -wX, -xwX, -w"X", -P'X'.
    + r"|(?=[^\s\"']|\\{0,7}[\"'][^\s\"',]))|"
    + _EDGE_START
    + r"(?:(?:xfreerdp|wlfreerdp|sdl-freerdp)\b[^\n]{0,200}?[\s\"']/p:"
    r"|7z[ar]?(?:\.exe)?\b[^\n]{0,200}?[\s\"']-p(?=[^\s\"']))"
    # Positional: sqlplus user/X@db, net use \\srv\share X, rabbitmqctl add_user u X,
    # htpasswd -b FILE USER X (-nb USER X), echo X | sudo -S, echo user:X | chpasswd.
    + r"|"
    + _EDGE_START
    + r"(?:(?i:sqlplus|expdp|impdp|sqlldr|dgmgrl)(?:\.exe)?(?:[ \t]++-[A-Za-z]{1,8})*+[ \t]++"
    r"(?i:userid=)?\\{0,7}[\"']?[^\s/@\"']{1,128}+/"
    # userid= after other arguments: sqlldr control=x.ctl userid=u/X.
    r"|(?i:sqlplus|expdp|impdp|sqlldr)(?:\.exe)?[ \t][^\n]{0,200}?[ \t](?i:userid)=\\{0,7}[\"']?"
    r"[^\s/@\"']{1,128}+/"
    # exp/imp u/X only as a command (line start or after ; & | ( or a $ prompt), not prose.
    r"|(?:(?m:^)|(?<=[;&|(]))[ \t]*+(?:\$[ \t]++)?(?i:exp|imp)(?:\.exe)?[ \t]++[^\s/@\"'-][^\s/@\"']{0,127}+/"
    r"(?=[^\s/@\"'])"
    # Oracle: rman target|auxiliary|catalog u/X@db, and SQL*Plus CONNECT u/X as a statement.
    r"|(?i:rman)\b[^\n]{0,200}?[ \t](?i:target|auxiliary|catalog)(?:[ \t]*+=[ \t]*+|[ \t]++)"
    r"\\{0,7}[\"']?[^\s/@\"']{1,128}+/"
    # After SQL> any u/X counts; elsewhere (line start, echo '...' | sqlplus) only u/X@db or
    # u/X as sysdba, so "connect input/output" stays prose. "connect a/b@c" still counts.
    r"|(?m:^)[ \t]*+SQL>[ \t]*+(?i:conn(?:ect)?)[ \t]++[A-Za-z_][\w$#]{0,127}+/"
    r"(?=(?:\"[^\"\n]{1,128}\"|[^\s/@\"']{1,128}+)(?:@|[ \t]++(?i:as)[ \t]|[ \t]*+(?:;|\r?\n|\Z)))"
    r"|(?:(?m:^)[ \t]*+|(?:echo|printf)[ \t]++(?:-[neE]{1,3}[ \t]++)?\\{0,7}[\"'])"
    r"(?i:conn(?:ect)?)[ \t]++[A-Za-z_][\w$#]{0,127}+/"
    r"(?=(?:\"[^\"\n]{1,128}\"|[^\s/@\"']{1,128}+)(?:@[^\s\"';]"
    r"|[ \t]++(?i:as[ \t]++sys(?:dba|oper|dg|km|backup|asm))(?!\w)))"
    # net use [Z:|*] \\srv\share [/user:u] X; net user u X [/add]. "*" prompts for it.
    # The target may be quoted or a WebDAV URL; options (/savecred, /u:bob) may come first.
    r"|(?i:net(?:\.exe)?[ \t]++use)(?:[ \t]++(?:[A-Za-z]:|\*))?[ \t]++"
    r"(?:\"\\\\[^\"\n]{1,256}\"|\\\\[^\s]{1,256}+|(?i:https?://)[^\s]{1,256}+)"
    r"(?:[ \t]++/(?!(?i:d(?:elete)?)(?![^\s]))[A-Za-z][^\s]{0,256}+){0,4}[ \t]++(?=[^\s/*])"
    r"|(?i:net(?:\.exe)?[ \t]++user)(?:[ \t]++/(?i:add|domain))?[ \t]++"
    r"(?:\"[^\"\n]{1,256}\"|[^\s/\"]{1,256}+)[ \t]++"
    r"(?=[^\s/*][^\s]{0,255}+(?:[ \t]++/|[ \t]*+(?:\r?\n|\Z|[;&|\"'])))"
    r"|rabbitmqctl\b[^\n]{0,200}?[ \t](?:change_password|add_user)[ \t]++[^\s]{1,256}+[ \t]++"
    r"|htpasswd(?:[ \t]++-[A-Za-z]{1,8}+){0,6}?[ \t]++-(?![A-Za-z]{0,8}n)[A-Za-z]{0,8}b[A-Za-z]{0,8}+"
    r"(?:[ \t]++-[A-Za-z]{1,8}+)*+(?:[ \t]++[^\s-][^\s]{0,255}+){2}[ \t]++"
    r"|htpasswd(?:[ \t]++-[A-Za-z]{1,8}+){0,6}?[ \t]++-(?=[A-Za-z]{0,8}n)[A-Za-z]{0,8}b[A-Za-z]{0,8}+"
    r"(?:[ \t]++-[A-Za-z]{1,8}+)*+[ \t]++[^\s-][^\s]{0,255}+[ \t]++"
    # printf may take a format first: printf '%s\n' X | sudo -S (the format is not X).
    r"|(?:echo[ \t]++(?:-[neE]{1,3}[ \t]++)?|printf[ \t]++"
    r"(?:'[^'\n%]{0,64}%[^'\n]{0,64}'[ \t]++|\"[^\"\n%]{0,64}%[^\"\n]{0,64}\"[ \t]++)?)"
    r"(?=(?:\"[^\"\n]{1,256}\"|'[^'\n]{1,256}'|[^\s\"'|]{1,256}+)"
    r"[ \t]*+\|[ \t]*+sudo[ \t][^\n|]{0,64}?(?:-[A-Za-z]{0,4}S|--stdin))"
    # Here-strings: sudo -S cmd <<< X, chpasswd <<< user:X.
    r"|sudo(?:[ \t]++-[A-Za-z]{1,8}+(?:[ \t]++[^\s-]\S{0,63}+)?){0,4}?[ \t]++"
    r"(?:-[A-Za-z]{0,4}S[A-Za-z]{0,4}+|--stdin)(?![\w-])[^\n|<]{0,200}+<<<[ \t]*+"
    r"|chpasswd[^\n|<]{0,64}+<<<[ \t]*+\\{0,7}[\"']?[^\s:\"']{1,64}+:"
    r"|echo[ \t]++(?:-[neE]{1,3}[ \t]++)?\\{0,7}[\"']?[^\s:\"'|]{1,64}+:"
    r"(?=[^\s\"'|]{1,256}+\\{0,7}[\"']?[ \t]*+\|[ \t]*+(?:sudo[ \t]++)?chpasswd))"
    # Code: smtp.login("u", "x"), requests auth=("u", "x"): both string literals.
    # The user may be a variable (login(sender_email, "x")), and HTTPBasicAuth("u", "x"),
    # aiohttp/httpx BasicAuth and DigestAuth take the same pair; only a literal X counts.
     + r"|(?:\.login|(?<![\w-])auth[ \t]*=[ \t]*"
    r"|(?<![\w-])(?:HTTPBasicAuth|HTTPDigestAuth|HTTPProxyAuth|BasicAuth|DigestAuth))"
    # The user may also be one call or subscript (get_user(), cfg['user']); either side of
    # the comma may break the line; X may be an r/b/u literal or an f-string (_fstring_literal).
    r"\(\s{0,64}+(?:\"[^\"\n]{1,256}\"|'[^'\n]{1,256}'"
    r"|[A-Za-z_][\w.]{0,128}+(?:\([^()\n]{0,128}\)|\[[^\[\]\n]{0,128}\])?)\s{0,64}+,\s{0,64}+"
    r"(?:password[ \t]*=[ \t]*)?(?:(?i:fr|rf|f)(?=[\"']))?(?=(?i:rb|br|[rbu])?[\"'])"
    # Positional DB passwords, literals only: cx_Oracle/oracledb.connect("u", X, dsn),
    # connect("u/X@dsn"); pymysql/MySQLdb/mysql.connector.connect(host, "u", X, db), the host
    # a literal or a variable (so may the user be). Blanks may come before "(".
    # shortcut: aliased imports (import cx_Oracle as ora) are not followed; needs import tracking.
    r"|(?:(?<![\w-])|(?=\.))(?:(?:cx_Oracle|oracledb)\.connect[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+"
    r"(?=(?i:fr|rf|rb|br|[rbuf])?[\"'])|[\"'][^\s/@\"']{1,128}+/(?=[^\s/@\"']))"
    r"|(?:pymysql|MySQLdb|mysql\.connector)\.connect[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+){2}(?=(?i:fr|rf|rb|br|[rbuf])?[\"'])"
    # Other positional passwords: ldap .simple_bind_s(dn, X), .bind_s(dn, X); ldap3
    # Connection(server, dn, X); ftplib.FTP(host, user, X), FTP_TLS; redis.Redis(host, port,
    # db, X), StrictRedis. Only a literal X counts.
    r"|(?:\.(?:simple_bind_s|simple_bind|bind_s)[ \t]*+\(\s{0,64}+"
    + _PY_ARG
    + r"|(?<![\w-])(?:ldap3\.Connection|(?:ftplib\.)?FTP(?:_TLS)?)[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+)"
    + _PY_ARG_X
    # A bare Connection is ldap3's when its user is a DN ('cn=...') or named for one (bind_dn).
    + r"|(?<![\w.-])Connection[ \t]*+\(\s{0,64}+"
    + _PY_ARG
    + r"\s{0,64}+,\s{0,64}+(?:[\"'][^\"'\n]{0,128}=[^\"'\n]{0,128}[\"']"
    r"|[A-Za-z_][\w.]{0,64}(?i:dn|user)\w{0,32}+)"
    + r"|(?<![\w-])(?:redis\.)?(?:Strict)?Redis[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+){2}"
    + _PY_ARG_X
    # .NET NetworkCredential(u, X): New-Object, new, or [System.Net.NetworkCredential]::new.
    + r"|\.?(?i:NetworkCredential)\]?(?:::(?i:new))?[ \t]*+\(\s{0,64}+\$?"
    + _PY_ARG
    + r")\s{0,64}+,\s{0,64}+(?=(?i:fr|rf|rb|br|[rbuf])?[\"']))"
    r")(?!"
    + _FLAG_NOT_VALUE
    + ")"
    # mysqladmin ... password NEW sets the new password, which may start with "-". An option
    # (or an argv array) must come first: prose naming mysqladmin and a password is not read.
    + r"|"
    + _EDGE_START
    + r"mysqladmin(?:\.exe)?(?:[ \t]+-|"
    + _ARGV_END
    + r")[^\n]{0,200}?[\s\"']password(?:[ \t]+|"
    + _ARGV_END
    + r"\s*(?=\\{0,7}[\"']))"
    # Bare mysqladmin password NEW (see _MYSQLADMIN_NEW): the last word only where mysqladmin
    # starts a command (line start, $ prompt, ; & | ( or a quote before it, then the prefixes
    # and path of _MYSQLADMIN_CMD), so "Run mysqladmin password first" stays prose; anywhere
    # when NEW is secret-shaped or a mysqladmin command follows it. A line may lead with a
    # quote or list marker, Dockerfile RUN or a shell prompt (root@db:~#, PS C:\>); NEW may be
    # followed by a redirection, an option, a comment or a line continuation.
    + r"|(?:(?m:^)[ \t]*+(?:>[ \t]*+){0,8}(?:(?:[-*+]|\d{1,9}[.)]|RUN"
    r"|(?:PS[ \t]++)?[^\s#$>]{0,128}+[#$>])[ \t]++)?|[;&|(`\"'$])[ \t]*+"
    + _MYSQLADMIN_CMD
    + r"(?="
    + _MYSQLADMIN_NEW
    + r"[^\s\"';|&]{1,256}+(?:[ \t]*+(?:[\"'\r\n;|&]|\Z)"
    r"|[ \t]++(?:#|\d?>|<|-{1,2}[A-Za-z]|\\[ \t]*+(?:\r?\n|\Z))))"
    + r"|"
    + _EDGE_START
    + _MYSQLADMIN_BARE
    + r"(?="
    + _MYSQLADMIN_NEW
    + r"(?:[^\s\"']{0,255}?(?:\d|[a-z][A-Z]|\w[^\w\s\"']++\w)"
    r"|[^\s\"']{1,256}+[ \t]+(?:status|extended-status|flush-[a-z-]{1,32}|reload|refresh"
    r"|shutdown|ping|version|processlist|variables|kill|create|drop|debug|old-password|password"
    r"|(?:start|stop)-(?:slave|replica))(?![^\s\"';|&])))" + r")"
)
# A later rman clause (rman target u/X@a auxiliary u/Y): the scan resumes past X, so the rman
# above is behind it; _rman_context finds it (or a CONNECT) on the line, and u/Y needs no @db.
_RMAN_CLAUSE = (
    r"(?<![\w-])(?i:auxiliary|catalog)(?:[ \t]*+=[ \t]*+|[ \t]++)\\{0,7}[\"']?"
    r"[^\s/@\"']{1,128}+/(?=[^\s/@\"'])"
)
_RMAN_LINE = re.compile(r"(?<![\w-])(?i:rman)(?![\w-])|(?<![\w-])(?i:conn(?:ect)?)[ \t]++\Z")


def _rman_context(m: re.Match[str]) -> bool:
    """The clause is RMAN's: its line (backslash or backtick continuations joined, at most
    512 characters back) names rman or an RMAN> prompt, or CONNECT comes right before it."""
    floor = max(0, m.start() - 512)
    head = re.split(r"(?<![\\`^])(?<![\\`^]\r)\n", m.string[floor : m.start()])[-1]
    return _RMAN_LINE.search(head) is not None


# PowerShell's (and Go flag's) single-dash parameters, any case: -Password x, -AccountPassword
# (...), -NuGetApiKey x, -Token:x; and the plain text ConvertTo-SecureString turns into one.
_PS_PARAM = (
    r"(?<![\w-])-(?i:\w{0,32}?(?:password|passphrase|api[-_]?key|token|secret))(?::|[ \t]+)(?!"
    + _NEXT_FLAG
    + ")"
)
# -AsPlainText, -Force and -String in any order and number (up to 8) before the value, as any
# unique prefix PowerShell accepts (-AsP, -Fo, -Str), a switch maybe given :$true or :$false,
# separated by blanks or a backtick line continuation; never a flag as the value.
_PS_GAP = r"(?:[ \t]*+`\r?\n[ \t]*+|[ \t]++)"
_PS_SECURE = (
    r"(?<![\w-])(?i:ConvertTo-SecureString)(?:"
    + _PS_GAP
    # Called like a method: ConvertTo-SecureString('x') -AsPlainText -Force.
    + r"|[ \t]*+\([ \t]*+)(?:-(?i:A(?:s(?:P(?:l(?:a(?:i(?:n(?:T(?:e(?:xt?)?)?)?)?)?)?)?)?)?"
    r"|F(?:o(?:r(?:ce?)?)?)?|St(?:r(?:i(?:ng?)?)?)?)(?![\w-])"
    r"(?::\$(?i:true|false)(?![\w-])" + _PS_GAP + r"|:|" + _PS_GAP + r")){0,8}+(?!-)"
)


def _ps_literal(m: re.Match[str]) -> bool:
    """An unquoted PowerShell argument is a literal unless it is a variable, a splat or a
    subexpression: $cred, @args, (ConvertTo-SecureString ...) (whose literal has its rule).
    A flag that opens a line, then a tab or two blanks, is a help listing (  -password    x)."""
    line_start = m.string.rfind("\n", 0, m.start()) + 1
    gap = m.string[m.start(1) - 2 : m.start(1)]
    if not m.string[line_start : m.start()].strip(" \t") and ("\t" in gap or gap == "  "):
        return False
    # Help and prose name the value's type or the flag itself: -Password <SecureString>,
    # -token string, the -secret option, -Password Required.
    if _PS_NOT_A_VALUE.fullmatch(m.group(1)):
        return False
    return not re.match(r"[$@(]", m.group(1))


_PS_NOT_A_VALUE = re.compile(
    r"\[?<[^<>\n]*>\]*|\[[^\[\]\n]*\][.,:;]?|(?i:string|int|bool|securestring|pscredential"
    r"|flag|option|parameter|switch|argument|value|required|optional|none|is|to|for|the)[.,:;]?"
)


# curl -u user:PASSWORD - the user name stays for context.
_CURL_USER = _EDGE_START + r"curl\b[^\n]{0,200}?[\s\"'](?:-u|--user)(?:" + _ARGV_SEP + r"|[ \t]*)"
# An Authorization credential written as auth-params (Digest, OAuth 1.0): name=value or
# name="value", comma separated on one line, with optional blanks around "=" (RFC 7235 BWS).
# A quoted value may be in backslash-escaped quotes (JSON inside a JSON string). A cut-off quoted
# value runs to the line end. A closing quote followed by a word character is the enclosing
# string's (Bearer abc=", "Host"), so the param does not match there. An unquoted value never
# takes a backslash before a quote: that closes the enclosing escaped string.
_AUTH_PARAM = (
    r"[A-Za-z0-9_-]+[ \t]*=[ \t]*(?:"
    r"\"(?:[^\"\\\n]|\\.)*(?:\"(?!\w)|(?=\n|\Z))"
    r"|\\{1,7}\"(?:[^\"\\\n]|\\(?!\\{0,6}\")[^\n])*(?:\\{1,7}\"(?!\w)|(?=\n|\Z))"
    r"|(?:[^\s,\"'\\]|\\(?!\\{0,6}[\"']))+)"
)
_AUTH_PARAMS = _AUTH_PARAM + r"(?:[ \t]*,[ \t]*" + _AUTH_PARAM + r")*"
# A header name's separator and the value's opening quote, either plain or backslash-escaped
# (\"Authorization\":\"Basic ...\" is JSON inside a JSON string), or Go's "[" before an unquoted
# list (fmt.Println(http.Header) writes map[Authorization:[Basic ...]]).
_HDR_SEP = _ESC_QUOTE + r"\s*[=:]\s*(?:\[(?!REDACTED:|[\\\"'])|\\{0,7}[\"'])?"


def _list_rule(kind: str, key: str, first: str = "") -> _Rule:
    """A value given as a JSON or JS list after ``key``: Go's json.Marshal(http.Header) writes
    {"Authorization":["Basic ..."]}, Node's res.headers 'set-cookie': [ 'sid=...' ].

    Every element is taken, from the first one's text to the last one's, so later values
    (a second Set-Cookie) go too. An element ends at the quote that opened it, plain or
    escaped the same way; a later element may switch quotes (Node and Python repr write
    "it's" in double quotes). ``first``: a lookahead the first element must pass.
    """

    def unit(quote: str, escapes: str = r"\1") -> str:
        # An escaped quote right after an escaped backslash (\\\") is one level deeper: content.
        return r"(?:(?!" + quote + r")(?!(?<!\\)" + escapes + quote + r")(?:[^\n\\]|\\.))"

    def elem(quote: str) -> str:
        return unit(quote) + "{1,4096}"

    return _Rule(
        kind,
        "secret",
        re.compile(
            key
            + r"\[\s{0,64}(\\{0,7})([\"'])"
            + _REDACTED
            + first
            + "("
            + elem(r"\2")
            + r"(?:\1[\"']\s{0,64},\s{0,64}\1([\"'])"
            + elem(r"\4")
            + "){0,64})"
        ),
        group=3,
        # The last element's quote and escapes: a long one is read on to its end.
        rest=lambda m: re.compile(
            unit(re.escape(m.group(4) or m.group(2)), re.escape(m.group(1))) + "*+"
        ),
    )


# An unquoted value that is code naming a credential, not holding one: a variable that is
# itself a credential name (password=password, self.token = token), a type (password: str),
# an attribute naming one (settings.SECRET_KEY), a call or subscript whose only literals are
# lookup keys or empty (os.getenv("DB_PASSWORD"), headers.get("Authorization", ""), getpass(),
# kwargs.pop("password", None)), a variable reference (${DB_PASSWORD}), a template that only
# interpolates one (f"Bearer {token}") or a placeholder (your-api-key-here, <password>).
# A literal anywhere else is the value: getenv("X", "lit"), getenv("X") or "lit", SecretStr("lit").
# Rust's expect("OPENAI_API_KEY must be set") is a message.
_LOOKUP_KEY = re.compile(
    r"((?:(?<![\w$])(?i:get\w*|\w*env|fetch|var|input|prompt|pop|expect)[ \t]*\("
    r"(?:[ \t]*(?!(?i:\w*(?:default|fallback|value)))\w+[ \t]*=)?"  # a fallback's is a value
    r"|[\w$)\]]\[)\s*)"
    r"(?:\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|`[^`\n]*`)"
)
_IDENT = r"[A-Za-z_$][\w$]*+"
# Nor is a literal in a call that is a keyword argument's other than a fallback's
# (algorithm='HS256', name="X-API-Key"; a credential-named one has its own match), a separator
# (split(" ")), or a credential's or header's name (FormValue("password"), token_type="bearer").
_ARG_LITERAL = re.compile(
    r"(?<![\w$])(\w+[ \t]*=[ \t]*)?(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|`[^`\n]*`)"
)
_NAME_LITERAL = re.compile(
    r"\s*|.|(?i:(?:x-)?(?:[a-z0-9]+[-_])*(?:password|passwd|token|secret|api[-_]?key"
    r"|authorization|bearer|basic))"
)
# The second argument of an environment lookup is its fallback: getenv("X", "lit"). Not a secret
# store's or env()'s: get_secret("prod/db", "password") names a field, django-environ's a cast.
_ENV_FALLBACK = re.compile(r"(?i:\w*getenv|environ\.get)[ \t]*\([^(),]*,\s*\Z")


def _not_a_value(lit: re.Match[str]) -> str:
    name = lit.group(1) or ""
    body = lit.group(2)[1:-1]
    fallback = re.search(r"(?i)default|fallback|value", name)
    if name and not fallback:
        return name
    # A fallback is the value however it looks: getenv("X", "dev-token"). Elsewhere a name in a
    # later slot is a key: config.get("db", "password"), getattr(settings, "DB_PASSWORD").
    if fallback or _ENV_FALLBACK.search(lit.string, 0, lit.start()):
        return name if re.fullmatch(r"\s*|.", body) else lit.group()
    return name if _NAME_LITERAL.fullmatch(body) else lit.group()


# A variable the shell, a .env loader, CI or Terraform fills in: $GITHUB_TOKEN, ${DB_PASSWORD},
# ${{ secrets.X }}, ${var.db_password}, $(cat /run/secrets/db). Not $uperS3cret: environment
# variables are upper case, and many passwords start with "$". ${X:-fallback} holds one.
_REFERENCE = re.compile(
    r"\$(?:\{\{[ \t]*[\w.]+[ \t]*\}\}|\{[A-Za-z_][\w.]*\}|[A-Z_][A-Z0-9_]*+"
    # Not $(echo x) or $(printf x): the literal there is the value.
    r"|\((?![ \t]*(?:echo|printf)\b)[^()\n]{0,256}\)?)"
)
REFERENCE = _REFERENCE
_SCHEME_REFERENCE = re.compile(r"(?:[A-Za-z][\w-]{0,31}[ \t]+)?(?:" + _REFERENCE.pattern + ")")
_PLACEHOLDER = r"%[A-Za-z_]\w*+%|(?i:your[-_][a-z_-]*+)|<[\w -]{1,64}>"
# A name for a credential: lowercase or camelCase (db_password, apiKey), or a constant with an
# underscore before the word (OPENAI_API_KEY). A password can look like a name (SuperSecret).
_CREDENTIAL_VAR = (
    r"(?:(?=[a-z_$])[\w$]*?(?:" + _PW_NAME + "|" + _CREDENTIAL_NAME + ")"
    r"|[A-Z][A-Z0-9_]*?_(?:PASSWORD|PASSWD|PWD|PASS|SECRET|TOKEN|KEY))(?![\w$])"
)
_NO_VALUE = re.compile(
    # A call or subscript: code that computes the value. Numbers only in a function's or a
    # method's (secrets.token_hex(32)): Summer(2024) is a password. Not $(echo x): a literal.
    r"(?![ \t]*\$\([ \t]*(?:echo|printf)\b)"
    r"(?:(?:new|await)\s+)?(?=[^(\[]*[(\[])(?:(?=[a-z_$]|[^(\[]*\.)"
    + _IDENT
    + r"(?:[\s()\[\],.=?:|&!+*/%-]|"
    + _IDENT
    + r"|\d++)*+|[A-Za-z_$]++(?:[\s()\[\],.=?:|&!]|"
    + _IDENT
    + r")*+)"
    # An attribute chain naming a credential. A passphrase (Correct.Horse.Battery.Staple) or a
    # token (v1.abc123, pk.eyJ1...) names none.
    r"|(?:" + _IDENT + r"\.)+" + _CREDENTIAL_VAR + r"(?:\." + _IDENT + r")*+"
    r"|" + _CREDENTIAL_VAR + r"(?:\." + _IDENT + r")++"
    # A reference as _REFERENCE reads one (its "}" may have been stripped): $Summer2024 and
    # $uperS3cret are passwords.
    r"|" + _REFERENCE.pattern + r"|\$\{[A-Za-z_][\w.]*+|" + _PLACEHOLDER + "|"
    r"None|nil|undefined|str|bytes|string|String|object|Any|SecretStr|SecretBytes|await"
)
# Where the key is an environment variable, a CLI flag or a URL parameter (DB_PASSWORD=x,
# --password=x, ?token=x), a value is never code, whatever it looks like (Hunter(two),
# company.secret): only a reference (see _REFERENCE), a placeholder or an upper-case setting
# (process.env.API_KEY in a JS object) holds none.
_LITERAL_KEY = re.compile(r"(?:(?<![\w$.-])[A-Z][A-Z0-9_]*|--[\w-]+|[?&][\w.-]+)(?:=|:[ \t]+)\Z")
_NAMED = re.compile(
    _REFERENCE.pattern + "|" + _PLACEHOLDER + "|(?:" + _IDENT + r"\.)+[A-Z][A-Z0-9_]*+"
)
# A config file's line (.properties, INI, my.cnf: key=value with no blanks; YAML key: value)
# that the value ends: a bare lowercase name there is the value. With blanks around "=" it is
# a Python or Ruby assignment (password = db_password), and a trailing "," a keyword argument.
_CONFIG_KEY = re.compile(r"(?m:^)[ \t]*(?:-[ \t]+)?[\w.-]+(?:=|:[ \t]+)\Z")
_CONFIG_END = re.compile(r"[ \t]*(?:[#;][^\n]*)?(?:\r?\n|\Z)")
_TEMPLATE = re.compile(r"[fF]?([\"'`])(?:(?i:bearer|basic|token)[ \t]+)?(?:\$?\{[^{}\"'`\n]*\})+\1")


# A whole call or subscript chain: get_secret(name), config.get(name)[0], os.environ[] (its
# lookup key dropped). A value that ends a config line ends there, so every bracket closes.
_CALL_ARG = r"(?:" + _IDENT + r"(?:\." + _IDENT + r")*+|\d++|[ \t,=*])"
_CALL_ARGS = r"(?:" + _CALL_ARG + r"|\(" + _CALL_ARG + r"*+\)|\[" + _CALL_ARG + r"*+\])*+"
_CALL = re.compile(
    r"(?:(?:new|await)[ \t]+)?"
    + _IDENT
    + r"(?:\."
    + _IDENT
    + r"|\("
    + _CALL_ARGS
    + r"\)|\["
    + _CALL_ARGS
    + r"\])*+"
)


def _brackets_ok(code: str) -> bool:
    """Brackets that code could hold: every closer closes the bracket open before it, and no
    name or number is glued after one (xK9-mP2(q!)Lz and a7)Kp are not code). An opener may
    stay open: the value may end inside a call that a later line closes."""
    stack: list[str] = []
    for i, ch in enumerate(code):
        if ch in "([":
            stack.append(ch)
        elif ch in ")]":
            if not stack or stack.pop() != "(["[ch == "]"]:
                return False
            if i + 1 < len(code) and (code[i + 1].isalnum() or code[i + 1] in "_$"):
                return False
    return True


def _config_line(m: re.Match[str], start: int) -> bool:
    """Whether the value at ``start`` is a config file line's (see _CONFIG_KEY): the key
    opens the line and the value ends it."""
    return bool(
        _CONFIG_KEY.search(m.string, max(start - 200, 0), start)
        and _CONFIG_END.match(m.string, m.end(1))
    )


def _holds_value(m: re.Match[str]) -> bool:
    """Whether the value in group 1 of an assignment match holds a value (see _NO_VALUE)."""
    value = m.group(1)
    # KEY=\ (or KEY=ab\) at a line end: a continuation, the value is on the next line.
    if re.fullmatch(r"[^\\]{0,3}\\", value) and re.match(r"\r?\n", m.string[m.end(1) :][:2]):
        return True
    # One mark repeated is a rule line or a mask: "token" ending a line, then a setext
    # underline or pytest's "=====" banner (two texts joined), or password=********.
    if re.fullmatch(r"([^\w\s])\1*", value):
        return False
    # A closing tag after the label (<dt>Password:</dt>, the value on the next line) is markup.
    if re.fullmatch(r"</[A-Za-z][A-Za-z0-9]{0,9}>", value):
        return False
    # In escaped text (a file in a JSON string) the line ends at an escaped line break, if no
    # bracket or quote is open there; else the value runs on, as the brackets do (fail closed).
    head = re.split(r"\\[rn]", value, maxsplit=1)[0]
    shut = all(head.count(a) == head.count(b) for a, b in ("()", "[]"))
    if head != value and shut and not (head.count('"') % 2 or head.count("'") % 2):
        value = head
    if value.count('"') % 2 or value.count("'") % 2:
        # Cut at a blank inside a literal (password = input("Password: ")): read to the line end.
        end = m.string.find("\n", m.end(1))
        value += m.string[m.end(1) : end if end >= 0 else len(m.string)].rstrip()
    # A rejected match is retried from the next character, so only a short value may be
    # cleared: a long one is kept (fail closed), or a long line would be rescanned per key.
    if len(value) > 256:
        return True
    if _TEMPLATE.fullmatch(value.rstrip(")]};,")):
        return False
    # Escaped quotes are code inside a JSON string; a trailing quote closes that string.
    code = _LOOKUP_KEY.sub(r"\1", re.sub(r"\\+(?=[\"'`]|$)", "", value))
    start = m.start(1)
    if _LITERAL_KEY.search(m.string, max(start - 80, 0), start):
        return not _NAMED.fullmatch(code.rstrip(",;!"))
    called = _ARG_LITERAL.sub(_not_a_value, code)
    code = called.rstrip(")]};,:!\"'")  # "!": TypeScript's non-null
    if _NO_VALUE.fullmatch(code) and _brackets_ok(code):
        # On a config file's line (password: x, password=x) brackets make a value code only in
        # the shape of a whole call or subscript: a7)Kp[2x9Qm and r8[Tq.9!zW] are passwords.
        bracketed = "(" in code or "[" in code
        return bracketed and _config_line(m, start) and not _CALL.fullmatch(called.rstrip(";,!"))
    if not re.fullmatch(_CREDENTIAL_VAR, code):
        return True
    return bool(
        re.fullmatch(r"[a-z0-9_]+", code)
        and _CONFIG_KEY.search(m.string, max(start - 200, 0), start)
        and _CONFIG_END.match(m.string, start + len(code))
    )


def _not_a_closer(m: re.Match[str]) -> bool:
    """A quoted value holds one, unless its "quote" closed the key's string, or it is a
    reference (see _REFERENCE: "$GITHUB_TOKEN", "${var.db_password}")."""
    value = m.group(1)
    return (
        re.fullmatch(r"[\s)\]};,]*", value) is None
        and not _REFERENCE.fullmatch(value)
        and _fstring_literal(m, 1)
    )


# An f prefix right before the opening quote(s), and an f-string's replacement field (one
# nested level, {x:{w}}; one cut off by the 4096 cap runs to the end) or its {{ and }}.
_F_PREFIX = re.compile(r"(?<![\w$])(?i:fr|rf|f)(?:\"{1,3}|'{1,3})\Z")
_F_FIELD = re.compile(r"\{\{|\}\}|\{(?:[^{}]|\{[^{}]*+\})*+\}?")


def _fstring_literal(m: re.Match[str], group: int) -> bool:
    """A non-f literal holds a value, as does an f-string with no replacement field. With
    fields ({x} is code), its literal text (fields removed, {{ and }} literal) must still hold
    a secret-looking run of 8 non-blank characters: f"Bearer {tok}" and f'{u}:{pw}' hold none,
    f'Zq9vTmx4{x}' and f'{""}Zq9vTmx4' do."""
    start = m.start(group)
    if not _F_PREFIX.search(m.string, max(start - 5, 0), start):
        return True
    fields = False

    def literal(f: re.Match[str]) -> str:
        nonlocal fields
        if f.group() in ("{{", "}}"):
            return f.group()[0]
        fields = True
        return ""

    text = _F_FIELD.sub(literal, m.group(group))
    return not fields or re.search(r"\S{8}", text) is not None


# A mysql-family client in command position: a prompt, bracket or quote ($ , [", sh -c "), then
# wrappers and a path. "deploy --db mysql" names mysql as an argument, not the command.
_MYSQL_CLIENT = re.compile(
    r"[ \t]*(?:[$(\[{`\"'][ \t]*){0,4}"
    + _CMD_PREFIX
    + _CMD_PATH
    + r"(?i:mysql(?:admin|dump|import|show|check|slap|binlog)?|mariadb[a-z-]{0,16})"
    r"(?i:\.exe)?(?![\w-])"
)


def _not_mysql_client(m: re.Match[str]) -> bool:
    """This command is not a mysql-family client: the command starts after the last newline,
    ";", "|" or "&" (so && and || too), at most 512 characters back."""
    floor = max(0, m.start() - 512)
    start = max(m.string.rfind(sep, floor, m.start()) + 1 for sep in "\n;|&")
    return _MYSQL_CLIENT.match(m.string, max(start, floor), m.start()) is None


def _not_a_reference(m: re.Match[str]) -> bool:
    return not _REFERENCE.fullmatch(m.group(1))


# A literal's prefix before its quote: Python (password=b'x', rb"x", f'x', whose {x} code
# _fstring_literal vets), Rust raw strings (r#"x"#, br##"x"##, up to 255 #), C# verbatim
# (@"x"), C/C++ (L"x", u8"x") and Swift raw strings (#"x"#).
_LITERAL_PREFIX = (
    r"(?>(?i:fr|rf|f)(?=[\"'])"
    r"|(?i:b?r#{1,255}+|rb|br|u8|[rbul@]|#{1,255}+))?"
)
# An escape in a quoted value; a backslash line continuation keeps the value going.
_ESCAPE = r"\\(?:\r?\n|.)"


def _assignment_rules(
    kind: str, key: str, check: Callable[[re.Match[str]], bool] | None
) -> tuple[_Rule, ...]:
    """Unquoted, double-quoted and single-quoted values after ``key``.

    Quoted values may hold spaces and escapes, so they get their own rules. ``check`` vets
    the unquoted value only: a quoted one is a literal, unless its "quote" closed the string
    the key is in (input("Password: ") leaves ")").
    """
    return (
        _Rule(
            kind,
            "secret",
            # A shorter first part counts when a backslash continues it (KEY=ab\, KEY=\).
            re.compile(
                key
                + r"(?!\\{0,7}[\"'])"
                + _REDACTED
                + r"([^\s\"'&,;]{4,}|[^\s\"'&,;\\]{0,3}\\(?=\r?\n))"
            ),
            check=check,
            group=1,
            # A trailing backslash continues the value on the next line (shell, .properties).
            rest=re.compile(r"(?:(?<=\\)\r?\n[ \t]*[^\s\"'&,;]*+)*+"),
        ),
        _Rule(
            kind,
            "secret",
            re.compile(
                key
                + _LITERAL_PREFIX
                + r"\"(?!\[REDACTED:[a-z_]+\]\")((?:[^\"\\\n]|"
                + _ESCAPE
                + r"){1,4096})\"?"
            ),
            check=_not_a_closer,
            group=1,
            rest=re.compile(r"(?:[^\"\\\n]|" + _ESCAPE + r")*+"),
        ),
        _Rule(
            kind,
            "secret",
            re.compile(
                key
                + _LITERAL_PREFIX
                + r"'(?!\[REDACTED:[a-z_]+\]')((?:[^'\\\n]|"
                + _ESCAPE
                + r"){1,4096})'?"
            ),
            check=_not_a_closer,
            group=1,
            rest=re.compile(r"(?:[^'\\\n]|" + _ESCAPE + r")*+"),
        ),
        # Python triple quotes ("""x""", '''x'''), which may span lines.
        *(
            _Rule(
                kind,
                "secret",
                re.compile(
                    key
                    + _LITERAL_PREFIX
                    + "("
                    + q
                    + r")(?!\[REDACTED:[a-z_]+\]\1)((?:(?!\1)[^\\]|\\[\s\S]){1,4096})"
                ),
                check=lambda m: _fstring_literal(m, 2),
                group=2,
                rest=re.compile("(?:(?!" + q + r")[^\\]|\\[\s\S])*+"),
            )
            for q in ('"""', "'''")
        ),
        # A value in backslash-escaped quotes (\"x\"): it ends at the next escaped quote.
        _Rule(
            kind,
            "secret",
            re.compile(
                key
                + r"\\{1,7}\"(?!\[REDACTED:[a-z_]+\]\\)"
                + r"((?:[^\"\\\n]|\\(?!\\{0,7}\")[^\n]){1,4096})"
            ),
            group=1,
            rest=re.compile(r"(?:[^\"\\\n]|\\(?!\\{0,7}\")[^\n])*+"),
        ),
        _list_rule(kind, key),
    )


_LINE_START = r"(?m:^)[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?[\w.-]{0,64}?"
# The value runs to a blank, so after redaction only a blank or the end follows the placeholder.
_LINE_VALUE = r"(?!\\{0,7}[\"'])(?!\[REDACTED:[a-z0-9_]+\](?:\s|$))(\S{4,})"
# Anywhere else (ENV KEY=..., set KEY=..., -e "KEY=...", `KEY=...`), a '&', ',' or ';' in the
# value's first 4 characters fails closed: the value runs to whitespace or a quote, unless the
# separator starts the next field (Password=abc;Database=app) or no 4-character run follows
# (token: str, x: int). The lookaheads are bounded: unbounded, "pw=a;!" repeated is quadratic.
_SPLIT_VALUE = (
    r"(?!\\{0,7}[\"'])" + _REDACTED + r"(?![^\s\"'&,;]{4})"
    r"(?![^\s\"'`]{0,64}?[&,;][\w.-]{1,64}[=:])"
    r"((?=[^\s\"'`]{0,64}?[^\s\"'`&,;=:]{4})[^\s\"'`]{4,})"
)
# A value that is a call or a fallback expression carries its literal later on the line:
# os.environ.get("X", "lit"), getenv("X") or "lit", process.env.X || "lit", new String("lit"),
# ConvertTo-SecureString "lit". The value runs to the last literal or closing bracket before ";"
# or the line end (fail closed: a later field on the line goes too), or through a literal cut
# off at the end. A bracket closed on a later line (black wraps a long call as
# get(\n    "X", "lit"\n)) and a backslash continuation carry the value across lines.
# Also from a quoted first argument whose call the typed operator took (x: str = getenv("X", ...
_QUOTED = r"\"(?:[^\"\\\n]|\\.){0,4096}\"|'(?:[^'\\\n]|\\.){0,4096}'|`[^`\n]{0,4096}`"


def _not_scheme_reference(group: int) -> Callable[[re.Match[str]], bool]:
    # Adjacent literals (group 3) that are both names are a lookup or a rename:
    # replace("password", "token").
    return lambda m: (
        not _SCHEME_REFERENCE.fullmatch(m.group(group))
        and (group != 3 or not _NAME_LITERAL.fullmatch(m.group(group)))
    )


def _brackets(inner: str) -> str:
    return r"\((?:" + inner + r"){0,256}\)|\[(?:" + inner + r"){0,256}\]"


# Balanced brackets up to 3 deep, which may span lines. Each element starts with a different
# character, so there is one parse and a failed match backtracks linearly.
_IN_BRACKETS = r"[^()\[\]\"'`]|" + _QUOTED
_BRACKETED = _brackets(_IN_BRACKETS + "|" + _brackets(_IN_BRACKETS + "|" + _brackets(_IN_BRACKETS)))
# await getSecret(...), not getenv (...), [getenv("X"), "lit"]: keyword prefixes, a blank before
# the bracket, and a value that opens with a bracket.
_EXPR_HEAD = (
    r"(?:(?:new|await|yield|typeof|not)[ \t]+){0,2}[A-Za-z_$][\w$.:\[\]-]{0,128}"
    r"(?=[ \t]*[(\[]|[ \t]*(?:\|\||\?\?|or\b)|[ \t]+[rRbBuUfF]{0,2}[\"'`])"
)
# Atomic: a bracket closed later is never re-read as an unclosed one when the match
# backtracks. An unclosed bracket is one character and the value stays on its line.
# One element: a run of up to 64 plain characters, a closing ")" or "]", a quoted string or
# a whole bracket. Every failed start reads up to the cap, so 256 single characters cost
# seconds on 200K characters of "pw=a[[" repeated. A run holds no closer, so the value can
# still end after any ")" or "]".
_EXPR_ELEM = (
    r"[^\r\n;\"'`()\[\]\\]{1,64}+|[)\]]|\\(?:\r?\n|(?![\r\n]))|"
    + _QUOTED
    + r"|(?>"
    + _BRACKETED
    + r"|[(\[])"
)
_EXPR_VALUE = (
    r"((?:(?=[(\[]\s{0,64}"
    + _EXPR_HEAD
    + ")|"
    + _EXPR_HEAD
    + r"|(?<=\()(?=(?:"
    + _QUOTED
    + r")[ \t]*(?:,|\)[ \t]*(?:\|\||\?\?|or\b))))"
    # 16 elements, then the rest of the line up to ";" (or past it once a quote opens): a
    # longer expression fails closed rather than ending at an earlier ")" with a literal after
    # it. Under 16, the value ends at its last closer or quote.
    r"(?:(?:" + _EXPR_ELEM + r"){16}[^\r\n;\"'`]*+(?:[\"'`][^\r\n]*)?"
    r"|(?:" + _EXPR_ELEM + r"){0,15}(?:(?<=[\"'`)\]])|[\"'`][^\r\n]*)))"
)


# Each node property must end at a blank, so a run of "!" has one reading (no exponential
# split). Blank lines inside the block are part of it. ``indicator``: the block header;
# ``indent``: what the value's indent must start with (group bi is that indent).
def _yaml_block(indicator: str, indent: str = "") -> str:
    return (
        r"[ \t]*+:(?:[ \t]*+(?:!\S{0,64}|&\S{1,64})(?=[ \t])){0,4}[ \t]*+"
        + indicator
        + r"[ \t]*+(?:#[^\n]{0,256})?\r?\n(?:[ \t]*+\r?\n)*+(?P<bi>"
        + indent
        + r"[ \t]+)"
        + _REDACTED
        + r"(\S[^\r\n]*(?:(?:\r?\n[ \t]*(?=\r?\n))*\r?\n(?P=bi)[^\r\n]*){0,256})"
    )


_YAML_BLOCK = _yaml_block(r"[|>][1-9+-]{0,2}")

_URL_QUOTE = r"[\"'<>`](?![\s,:;}\])]|$)"
# A field list's flag word under a credential label (Password:\n- required), not a value.
_NOT_A_FLAG_WORD = r"(?!(?i:required|optional|yes|no|none|n/a)[ \t]*(?:<|\r?\n|\Z))"

# {name, value} objects: the field that names the entry and the one that holds its value
# (HAR, k8s/ECS env, SSM Name/Value, CloudFormation ParameterKey/ParameterValue, 1Password
# label/value, Beanstalk OptionName/Value).
_NV_LABEL = r"(?i:name|key|label|parameter_?(?:key|name)|option_?name|variable)"
_NV_VALUE = r"(?i:value|parameter_?value)"
# Other fields of the same object between the two, field by field (so the scan never leaves
# the object): a string, number or literal, or an object or array ("tags": {}) nested up to 3
# deep ("meta": {"a": {"b": 1}}). Group 1 is the quote. Lazily, and each field has one parse
# (runs and repeats are possessive), so a failed scan is linear.
# shortcut: deeper nesting hides the pair from the text rules (a regex cannot count brackets);
# scan_args pairs dicts structurally.
_NEST_RUN = r"[^{}\[\]]{1,1024}+"
# A string in group 1's quotes, of any length.
_NV_STR = r"\1(?:(?!\1)(?:[^\\\n]|\\.))*+\1"


def _nest(inner: str) -> str:
    return r"\{(?:" + inner + r"){0,4096}+\}|\[(?:" + inner + r"){0,4096}+\]"


def _nested(run: str) -> str:
    return _nest(run + "|" + _nest(run + "|" + _nest(run)))


_NESTED = _nested(_NEST_RUN)
_NV_FIELD = (
    # A key or string field of any length (possessive, so one parse): a long one, or one with
    # a quote or bracket in it, cannot break the pair. Strings in a nested value are read as
    # strings ({"a": "{"}); if that does not parse (an escaped quote in escaped text), as runs.
    _NV_STR
    + r"[ \t]*:\s*(?:"
    + _NV_STR
    + "|(?>"
    + _nested(r"(?:(?!\1)[^{}\[\]]){1,1024}+|" + _NV_STR)
    + "|"
    + _NESTED
    + r")|[\w.+-]{1,64})"
)
# shortcut: up to 32 fields between them (a scan per "name"/"value" key reads that many);
# raise it if real objects carry more.
_NV_GAP = r"(?:\s*+,\s*+" + _NV_FIELD + r"){0,32}?\s*"
# YAML lines between "- name: X" and "value: y": comments, blank lines, other keys of the same
# entry (any key, any value length) and block scalar lines, but not a new list item, a
# document separator (--- or ...) or a line indented less than the first key (another
# mapping). _YAML_IN is that indent: the line's own (group yi) plus one if it began "- "
# (ys: the blanks after the "- " beyond the first).
# shortcut: at most 16 lines between them; raise it if real entries carry more.
_YAML_START = r"(?m:^)(?P<yi>[ \t]*)(?P<yd>-[ \t](?P<ys>[ \t]*+))?"
_YAML_IN = r"(?P=yi)(?(yd)[ \t])"
# The other key's column: exactly the first key's, so a deeper line in the gap is a
# nested mapping's field (options:\n    value: x), not the entry's.
_YAML_KEY_IN = r"(?P=yi)(?(yd)[ \t]{2}(?P=ys))"
# Each line is atomic: a blank line reads as both branches, and retrying the other one on a
# failed scan was exponential in the gap length.
# A dash line deeper than the entry is a nested list inside it (tags:\n    - a).
_YAML_GAP = (
    r"(?>(?!(?P=yi)-[ \t])(?!(?:---|\.\.\.)(?!\S))(?:(?=[ \t]*(?:#|\r?\n))|"
    + _YAML_IN
    + r")[^\r\n]*+\r?\n){0,16}?"
)
# A key in optional quotes ("name":), and anchors and tags before a scalar (&n, !!str).
_YAML_Q = r"[\"']?"
_YAML_NODE_PROPS = r"(?:[&!]\S{0,64}+[ \t]++){0,4}+"
_YAML_NAME = (
    _YAML_Q + _NV_LABEL + _YAML_Q + r":[ \t]*" + _YAML_NODE_PROPS + r"[\"']?[^\s\"']{0,128}?"
)
# An inline value (not a block header): a quoted one runs to its closing quote, across lines,
# for up to 4096 characters (an unclosed quote does not withhold the rest of the text; past
# the cap the rest of that line is withheld).
_YAML_INLINE = (
    r":[ \t]+(?!"
    + _YAML_NODE_PROPS
    + r"[|>][1-9+-]{0,2}[ \t]*(?:#|\r?\n|\Z))"
    + _REDACTED
    + r"(\"(?:[^\"\\]|\\[\s\S]){0,4096}+\"?|'[^']{0,4096}+'?|\S[^\r\n]{0,4095}+)"
)


def _yaml_rest(m: re.Match[str]) -> re.Pattern[str]:
    """An inline value's rest: its line, then the lines deeper than the entry's keys (a plain
    scalar's continuation lines, or a quoted one's cut at the cap), at most 256."""
    key_in = re.escape(m["yi"]) + (r"[ \t]{2}" + re.escape(m["ys"]) if m["yd"] else "")
    return re.compile(r"(?:[^\r\n]*\S)?(?:\r?\n" + key_in + r"[ \t]+\S(?:[^\r\n]*\S)?){0,256}+")


# The key's column: its indent, past a list entry's "- ".
_LINE_INDENT = re.compile(r"[ \t]*+(?:-[ \t]++)?")
_NO_REST = re.compile("")


@functools.lru_cache(maxsize=1024)
def _deeper_lines(key_col: int) -> re.Pattern[str]:
    # One token per line, not a comment: a line with blanks (a stack frame under
    # "Password: expired") is not a secret's continuation. Block scalars have their own rule.
    return re.compile(
        r"(?:[ \t]*+\r?\n[ \t]{"
        + str(key_col)
        + r"}[ \t]+[^\s#]\S*+(?=[ \t]*+(?:\r?\n|\Z))){0,256}+"
    )


def _line_rest(m: re.Match[str]) -> re.Pattern[str]:
    """A YAML key's plain value (password: x) goes on over lines deeper than the key, as
    _yaml_rest reads them; KEY=x has no continuation lines."""
    ind = _LINE_INDENT.match(m.string, m.start())
    if ind is None or "=" in m.string[m.start() : m.start(1)]:
        return _NO_REST
    return _deeper_lines(ind.end() - m.start())


# A block scalar (value: |) or a plain scalar on the next lines, deeper than the entry.
_YAML_NV_BLOCK = _yaml_block(r"(?:[|>][1-9+-]{0,2})?", _YAML_IN)


def _yaml_name_first(name: str, value: str) -> re.Pattern[str]:
    return re.compile(
        _YAML_START
        + _YAML_NAME
        + name
        + r"[\"']?[ \t]*(?:#[^\r\n]*)?\r?\n"
        + _YAML_GAP
        + _YAML_KEY_IN
        + _YAML_Q
        + _NV_VALUE
        + _YAML_Q
        + value
    )


def _yaml_value_first(name: str, value: str) -> re.Pattern[str]:
    return re.compile(
        _YAML_START
        + _YAML_Q
        + _NV_VALUE
        + _YAML_Q
        + value
        + r"[^\r\n]*+\r?\n(?="
        + _YAML_GAP
        + _YAML_KEY_IN
        + _YAML_NAME
        + name
        + r"[\"']?[ \t]*(?:#|\r?\n|\Z))"
    )


# The same pair with "=" or ":" after unquoted keys: Terraform HCL (env { name = "X" ... }),
# TOML, YAML flow mappings ({name: X, value: y}), CloudFormation shorthand
# (ParameterKey=X,ParameterValue=y) and helm --set (env[0].name=X,env[0].value=y). Fields of
# the same entry may sit between, but not another entry's name.
_KEY_PATH = r"(?:[\w\[\]-]{1,32}\.){0,4}"
_NVU_SEP = r"\s*+[,;]?\s*+"
_NVU_FIELD = (
    r"(?!"
    + _KEY_PATH
    + _NV_LABEL
    + r"[ \t]*[:=])"
    + _KEY_PATH
    + r"[\w-]{1,64}+[ \t]*[:=][ \t]*(?:\"[^\"\n]{0,1024}\"|'[^'\n]{0,1024}'|"
    + _NESTED
    + r"|[^\s,;{}\[\]\"']{1,256}+)"
)


_NVU_GAP = r"(?:" + _NVU_SEP + _NVU_FIELD + r"){0,16}?" + _NVU_SEP
# The value key's path (env[0].value) only after a gap: a match that starts there would try
# the path at every word character.
_NVU_VALUE_KEY = r"(?<![\w-])" + _NV_VALUE + r"[ \t]*[:=][ \t]*" + _REDACTED


# A Python string or bytes prefix before a quote (name=b'x-api-key', value=b'...').
_STR_PREFIX = r"(?i:[rbuf]{1,2})?"


def _nvu_name(name: str) -> str:
    return (
        r"(?<![\w-])"
        + _NV_LABEL
        + r"[ \t]*[:=][ \t]*"
        + _STR_PREFIX
        + r"(?:\"[^\"\n]{0,128}?"
        + name
        + r"\"|'[^'\n]{0,128}?"
        + name
        + r"'|[^\s\"',;{}]{0,128}?"
        + name
        + r")(?=[\s,;})\]]|\Z)"
    )


# A character of a Markdown cell's value: an escaped pipe (x7\|y) does not end the cell.
_MD_CELL_CHAR = r"[^\s|\\]|\\[^\s]|\\(?=\s|$)"
# A short qualifier after a table label: | Admin password (default) | x |.
_QUALIFIER = r"(?:[ \t]*\([^()|<>\n]{0,48}\))?"
# Inline HTML tags around a table cell's text: <td><b>Password</b></td>, <td><code>x</code>.
_OPEN_TAGS = r"(?:\s{0,64}<[A-Za-z][^<>\n]{0,64}>){0,4}\s*"
# Possessive end: a "<" must follow, and a backtracking \s* split a blank run quadratically.
_CLOSE_TAGS = r"(?:\s{0,64}</[A-Za-z][A-Za-z0-9]{0,9}>){0,4}?\s*+"

_RULES: tuple[_Rule, ...] = (
    _Rule(
        "aws_access_key_id",
        "secret",
        # Access key ids (AKIA, ASIA) have no edges: the prefix and the fixed length bound them.
        # LiteLLM joins Converse text blocks with no separator, so any letter or digit can sit
        # on either side ("...KEY" + "AND ...", "Access key ID" + "KEY ..."). The other
        # prefixes start IAM unique ids, 21 characters long: edges keep those out.
        re.compile(
            r"(?:AKIA|ASIA)[A-Z0-9]{16}|"
            + _EDGE_START
            + r"(?:AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}"
            + _EDGE_END
        ),
    ),
    _Rule(
        "aws_secret_access_key",
        "secret",
        # Also keyed on the STS/boto field names, which have no "aws" before them. The end
        # is a lookahead, not \b: a key ending in "/" or "+" has no word boundary after it.
        # A word glued on (Converse text blocks joined) may follow; a longer run with "/", "+"
        # or "=" in it (a file path) is not a key. The lookahead stops at the first of those:
        # scanning the whole run made each key prefix in one long run rescan it (quadratic).
        re.compile(
            r"(?i)(?:aws.{0,30}?(?:secret|sk)|secret[ \t_-]?access[ \t_-]?key).{0,20}?[\"'=:\s]+"
            r"([A-Za-z0-9/+=]{40})(?![A-Za-z0-9]*[/+=])"
        ),
        group=1,
    ),
    _Rule(
        "url_credentials",
        "secret",
        # postgres://user:PASSWORD@host and redis://:PASSWORD@host - redact the password,
        # keep the rest for context. The scheme is bounded: unbounded, "a.a.a.a..." retries
        # from every "." (quadratic). Skipping our own placeholder keeps redaction idempotent,
        # so OutputGuard's recheck does not mistake a redacted value for a leftover secret.
        # URL parsers end the userinfo at the last "@" before the path (P@ssw0rd@db), so the
        # password runs on through later "@"s. A quote, "<", ">" or "`" is part of it unless it
        # ends the URL (a JSON string close: '","email":"a@b'), so the match stays in its field.
        re.compile(
            _EDGE_START
            + r"[a-z][a-z0-9+.-]{0,31}://[^\s:/@]*:"
            + _REDACTED
            + r"((?:[^\s/@\"'<>`]|"
            + _URL_QUOTE
            + r")+"
            r"(?:@(?:[^\s/?#@\"'<>`]|" + _URL_QUOTE + r")+)*)@",
            re.IGNORECASE,
        ),
        check=_not_a_reference,  # postgresql://app:${DB_PASSWORD}@db
        group=1,
    ),
    # Azure storage connection strings. Before the assignment rules, which match the same span
    # as a generic secret_assignment: the named kind wins a tie.
    _Rule(
        "azure_storage_key",
        "secret",
        re.compile(r"(?i)" + _EDGE_START + r"AccountKey\s*=\s*([A-Za-z0-9+/]{86}==)"),
        group=1,
    ),
    # password=..., DB_PASSWORD=..., PWD: ..., "password": "..." (JSON/YAML/env/connection
    # strings). A lookbehind, not \b: "_" before PASSWORD is a word character.
    *_assignment_rules("password_assignment", _PW_KEY, _holds_value),
    *_assignment_rules("secret_assignment", _CREDENTIAL_FIELD, _holds_value),
    # credentials: include, S / include<TAB>S: the rule above takes the mode word only; what
    # follows a blank or a comma is the rest of the value when it is secret-shaped (a digit, a
    # capital after a small letter, or 12+ characters) and not another mode word, so prose
    # (include, which sends cookies) and code (include, headers) keep their words.
    _Rule(
        "secret_assignment",
        "secret",
        re.compile(
            _KEY_START
            + r"(?i:credentials)"
            + _AUTH_SEP
            + _FETCH_MODE
            + r"[ \t]*+,?[ \t]*+(?<=[ \t,])"
            + _REDACTED
            + r"(?!"
            + _FETCH_MODE
            + r"(?![^\s\"',;)\]}]))"
            + r"(?=[^\s\"',;)\]}]{12}|[^\s\"',;)\]}]{0,4095}?(?:\d|[a-z][A-Z]))"
            + r"([^\s\"',;)\]}]{1,4096}+)"
        ),
        group=1,
    ),
    *_assignment_rules("cli_credential", _CLI_FLAG, None),
    # Value read 128 at most before the context check, the rest only once it passes: a long
    # line of clauses with no rman on it would otherwise read to its end for every clause.
    _Rule(
        "cli_credential",
        "secret",
        re.compile(_RMAN_CLAUSE + r"(?!\\{0,7}[\"'])" + _REDACTED + r"([^\s\"'&,;]{4,128}+)"),
        check=_rman_context,
        group=1,
        rest=re.compile(r"[^\s\"'&,;]*+"),
    ),
    # ssh-keygen -p -P OLD -N NEW: the flag rule takes the first passphrase, this the last.
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            _EDGE_START + r"ssh-keygen\b[^\n;&|]{0,200}[\s\"']-[NP][ \t]++[\"']?"
            r"((?<=[\"'])[^\"'\n]{1,256}|(?<![\"'])[^\s\"';&|]{1,256})"
        ),
        group=1,
    ),
    # The rules above read a short dash word (-abc, -sBN, -abcdef db) as the next flag. Outside
    # mysql-family clients (whose --password never takes a value after a blank) any one-dash
    # word of 2+ letters is the value: tool --password -sBN. A single letter (-v) stays a flag,
    # as do --verbose and negated flags (--no-password).
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            r"(?<![\w-])--(?!(?i:no|ask|prompt|skip|without|read)[-_])"
            r"(?i:(?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|pass|pw|token|secret"
            r"|(?:secret|access)[-_]key|api[-_]?key))"
            r"(?:[ \t]+|" + _ARGV_END + r"\s*|\\{0,7}[\"'][ \t]+)"
            # Quoted, the word must close the quote: "-abc def" is the value rules' whole span.
            r"(?:\\{0,7}[\"'](?=-[A-Za-z][A-Za-z-]{0,22}[A-Za-z]\\{0,7}[\"'])|(?!\\{0,7}[\"']))"
            r"(-[A-Za-z][A-Za-z-]{0,22}[A-Za-z])"
            r"(?![^\s\"',;|&)\]])"
        ),
        check=_not_mysql_client,
        group=1,
    ),
    *_assignment_rules("cli_credential", _PS_PARAM, _ps_literal),
    *_assignment_rules("cli_credential", _PS_SECURE, _ps_literal),
    # "x" | ConvertTo-SecureString -AsPlainText
    *(
        _Rule(
            "cli_credential",
            "secret",
            re.compile(
                q
                + r"([^"
                + q
                + r"\n]{1,4096}+)(?=[^"
                + q
                + r"\n]*+"
                + q
                + r"[ \t]*\|[ \t]*(?i:ConvertTo-SecureString))"
            ),
            group=1,
            rest=re.compile("[^" + q + r"\n]*+"),
        )
        for q in "\"'"
    ),
    # A key that starts a line (.env, export, compose "- KEY=...", YAML) has no fields after it:
    # the value runs to whitespace, '&', ',' and ';' included (DB_PASSWORD=xY;9kQ2...).
    *(
        _Rule(
            kind,
            "secret",
            re.compile(start + name + _ESC_QUOTE + op + tail + value),
            check=_holds_value,
            group=1,
            rest=_line_rest if start == _LINE_START else None,
        )
        for kind, name, tail in (
            ("password_assignment", _PW_NAME, _NOT_LITERAL),
            ("secret_assignment", _CREDENTIAL_NAME, _NOT_LITERAL + _NOT_NUMBER),
        )
        for start, op, value in (
            (_LINE_START, _LINE_OP, _LINE_VALUE),
            ("", _ASSIGN_OP, _SPLIT_VALUE),
            ("", _ASSIGN_OP, _EXPR_VALUE),
        )
    ),
    # A Markdown table row: | DB password | x |. A one-word cell only, and not a field table's
    # type or flag column (| password | string | required |).
    *(
        _Rule(
            kind,
            "secret",
            re.compile(
                # A row starts its line: "grep password | head" is a pipe.
                r"^[ \t]*(?:\|[^|\n]{0,256}){0,8}?\|[^|\n]{0,64}?"
                + name
                + _MARKUP
                + r"?"
                + _QUALIFIER
                + r"[ \t]*:?[ \t]*\|[ \t]*"
                r"(?:[*_`]{1,3})?"
                + _REDACTED
                + r"(?!(?i:required|optional|yes|no|none|n/a)(?:[*_`]{1,3})?[ \t]*(?:\||$))"
                # An escaped pipe (\|) is part of the cell.
                r"(?=(?:" + _MD_CELL_CHAR + r"){4})((?:" + _MD_CELL_CHAR + r")+?)"
                r"(?:[*_`]{1,3})?[ \t]*(?:\||$)",
                re.MULTILINE,
            ),
            check=_holds_value,
            group=1,
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
    ),
    # {"name": "Authorization", "value": "..."} in JSON (escaped too) or a Python repr, and
    # "- name: DB_PASSWORD\n  value: x" in YAML: HAR and Postman headers, k8s and ECS env
    # entries, SSM parameters (other fields may sit in between, in either order); a credential
    # key holding an object with a "value" (terraform output -json); <name>/<value> XML; and a
    # name and value as adjacent call arguments.
    *(
        _Rule(
            kind,
            "secret",
            pattern,
            # A reference, or one after a scheme ("Bearer $TOKEN"), or a name literal (above).
            check=_not_scheme_reference(group),
            group=group,
            rest=rest,
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
            ("authorization_header", r"(?i:(?:proxy-)?authorization)"),
            ("cookie_header", r"(?i:(?:set-)?cookie)"),
        )
        for pattern, group, rest in (
            (
                re.compile(
                    r"(\\{0,7}[\"'])"
                    + _NV_LABEL
                    + r"\1[ \t]*:\s*\1[^\"'\n]{0,128}?"
                    + name
                    + r"\1"
                    + _NV_GAP
                    + r",\s*\1"
                    + _NV_VALUE
                    + r"\1[ \t]*:\s*\1"
                    + _REDACTED
                    + _capped(_json_unit(r"\1"), r"\1")
                ),
                2,
                _rest_to(_json_unit, 1),
            ),
            (  # The value first: JSON key order means nothing.
                re.compile(
                    r"(\\{0,7}[\"'])"
                    + _NV_VALUE
                    + r"\1[ \t]*:\s*\1"
                    + _REDACTED
                    + "((?:"
                    + _json_unit(r"\1")
                    + "){1,4096}+)(?=(?:"
                    + _json_unit(r"\1")
                    + r")*+\1"
                    + _NV_GAP
                    + r",\s*\1"
                    + _NV_LABEL
                    + r"\1[ \t]*:\s*\1[^\"'\n]{0,128}?"
                    + name
                    + r"\1)"
                ),
                2,
                _rest_to(_json_unit, 1),
            ),
            (  # terraform output -json, Azure DevOps variables: "db_password": {..., "value": x}
                re.compile(
                    r"(\\{0,7}[\"'])[\w.-]{0,64}?"
                    + name
                    + r"\1[ \t]*:\s*\{\s*(?:"
                    + _NV_FIELD
                    + _NV_GAP
                    + r",\s*)?\1"
                    + _NV_VALUE
                    + r"\1[ \t]*:\s*\1"
                    + _REDACTED
                    + _capped(_json_unit(r"\1"), r"\1")
                ),
                2,
                _rest_to(_json_unit, 1),
            ),
            # Group: after yi, yd and ys (and bi for a block).
            (_yaml_name_first(name, _YAML_INLINE), 4, _yaml_rest),
            (_yaml_name_first(name, _YAML_NV_BLOCK), 5, _LINE_REST),
            (_yaml_value_first(name, _YAML_INLINE), 4, _yaml_rest),
            (_yaml_value_first(name, _YAML_NV_BLOCK), 5, _LINE_REST),
            (  # Hadoop/Hive *-site.xml: <property><name>x.password</name><value>v</value>
                re.compile(
                    r"(?i:<name>)[ \t]*[^<\s]{0,128}?"
                    + name
                    + r"[ \t]*(?i:</name>)\s*(?:(?i:<description>)[^<]{0,1024}"
                    r"(?i:</description>)\s*)?(?i:<value>)[ \t]*"
                    + _REDACTED
                    # Cut at the cap, the value runs on to the next tag or line end.
                    + r"([^<\s](?:(?:[^<\n]{0,4094}[^<\s])?(?=[ \t]*(?i:</value>))"
                    r"|[^<\n]{4095}+(?=[^<\n])))"
                ),
                1,
                _TAG_REST,
            ),
            (  # The same with the value first: <value>v</value><name>x.password</name>
                re.compile(
                    r"(?i:<value>)[ \t]*"
                    + _REDACTED
                    + r"([^<\s](?:[^<\n]{0,4094}[^<\s])?)(?=[ \t]*(?i:</value>)\s*"
                    r"(?:(?i:<description>)[^<]{0,1024}(?i:</description>)\s*)?"
                    r"(?i:<name>)[ \t]*[^<\s]{0,128}?" + name + r"[ \t]*(?i:</name>))"
                ),
                1,
                _TAG_REST,
            ),
            (  # Adjacent literals in a call: define('DB_PASSWORD', 'x'), Header.Set("Authorization", "x")
                re.compile(
                    r"[\w$]\(\s*(\\{0,7}[\"'])(?!-)[\w.:/-]{0,64}?"
                    + name
                    + r"\1\s*,\s*(\\{0,7}[\"'])"
                    + _REDACTED
                    # No blanks but after an auth scheme: logger.info('token', 'refreshed ok')
                    # and _('Password', 'Mot de passe') are not credentials.
                    + r"((?:(?i:basic|bearer|token|digest|negotiate)[ \t]+)?"
                    + "(?:"
                    + _call_unit(r"\2")
                    + r"){1,4096}+)(?:\2|(?="
                    + _call_unit(r"\2")
                    + "))"
                ),
                3,
                _rest_to(_call_unit, 2),
            ),
        )
    ),
    # The same pairs with unquoted keys and "=" (see _NVU_FIELD), in either order.
    *(
        _Rule(
            kind,
            "secret",
            re.compile(pattern),
            check=check,
            group=1,
            rest=re.compile("(?:" + unit + ")*+"),
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
            ("authorization_header", r"(?i:(?:proxy-)?authorization)"),
            ("cookie_header", r"(?i:(?:set-)?cookie)"),
        )
        # Opening quote, one character, closing quote. The first 4096 characters are the group;
        # the lookahead reads the rest to the closer (one parse each, so linear).
        for start, unit, close, check in (
            (_STR_PREFIX + '"', r"[^\"\\\n]|\\.", '"', _not_scheme_reference(1)),
            (_STR_PREFIX + "'", r"[^'\\\n]|\\.", "'", _not_scheme_reference(1)),
            (r"(?!" + _STR_PREFIX + r"[\"'])", r"[^\s,;}\]\"']", "", _holds_value),
        )
        for value in (start + "((?:" + unit + "){1,4096}+)(?=(?:" + unit + ")*+" + close,)
        for pattern in (
            _nvu_name(name) + _NVU_GAP + _KEY_PATH + _NVU_VALUE_KEY + value + ")",
            _NVU_VALUE_KEY + value + _NVU_GAP + _KEY_PATH + _nvu_name(name) + ")",
        )
    ),
    # A YAML block scalar (password: |, >-, |2) holds the value on the indented lines after it;
    # the value runs while lines keep the first line's indent.
    *(
        _Rule(kind, "secret", re.compile(name + _ESC_QUOTE + _YAML_BLOCK), group=2)
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
    ),
    # Plain on-disk credential formats with no "=" or ":" after the key: a YAML list under the
    # key, an XML element (Maven settings.xml <password>x</password>), a .netrc entry. The list
    # and table forms take a one-token value only: "Password:\n- at least 12 characters" is prose.
    *(
        _Rule(kind, "secret", pattern, check=check, group=group, rest=rest)
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
        for pattern, group, check, rest in (
            (
                re.compile(
                    # Comments are bounded: an unbounded one rescans the line per key (quadratic).
                    name + _ESC_QUOTE + r"[ \t]*:[ \t]*(?:#[^\n]{0,256})?\r?\n(?:[ \t]*\r?\n)*"
                    r"[ \t]*-[ \t]+"
                    + _REDACTED
                    + _NOT_A_FLAG_WORD
                    + r"(\"[^\"\r\n]{4,256}\"|'[^'\r\n]{4,256}'|\S{4,256})"
                    r"(?:[ \t]+#[^\n]{0,256})?[ \t]*(?=\r?\n|\Z)"
                ),
                1,
                _holds_value,
                None,
            ),
            (
                re.compile(
                    r"<([\w.:-]{0,64}?"
                    + name
                    + r")(?:[ \t][^<>\n]{0,256})?>[ \t]*"
                    + _NOT_LITERAL
                    + _REDACTED
                    # Cut at the cap, a value runs on to the end of its CDATA, or to the next
                    # tag or line end.
                    + r"((?:<!\[CDATA\[[^\]]{1,4096}\]\]>|[^<\s][^<\n]{3,4095}?)(?=[ \t]*</\1>)"
                    r"|<!\[CDATA\[[^\]]{4096}+(?=[^\]])|[^<\s][^<\n]{4095}+(?=[^<\n]))"
                ),
                2,
                lambda m: not _REFERENCE.fullmatch(m.group(2)),
                lambda m: _CDATA_REST if m.group(2).startswith("<![CDATA[") else _TAG_REST,
            ),
            (  # An HTML table: <td>Password</td><td>x</td>, any case, tags or line breaks.
                re.compile(
                    name
                    + _QUALIFIER
                    + r"[ \t]*+:?"
                    + _CLOSE_TAGS
                    # A definition list (<dt>Password</dt><dd>x</dd>) renders the same pair.
                    + r"(?i:</t[dh]>\s*<td|</dt>\s*<dd)(?:\s[^<>]{0,256})?>"
                    + _OPEN_TAGS
                    + _REDACTED
                    + _NOT_A_FLAG_WORD
                    # One token only: "<td>Must be 12 chars</td>" is prose, not a value. Cut at
                    # the cap, the token runs on (rest) to a blank or the next tag.
                    + r"([^\s<]{4,4095}+)(?:"
                    + _CLOSE_TAGS
                    + r"(?i:</td>|</dd>)|(?=[^\s<]))"
                ),
                1,
                _holds_value,
                re.compile(r"[^\s<]*+"),
            ),
        )
    ),
    _Rule(
        "password_assignment",
        "secret",
        re.compile(
            r"(?<![\w-])(?:machine[ \t]+\S{1,256}|default)"
            r"(?:\s+(?:login|account|port)[ \t]+\S{1,256}){0,4}\s+password[ \t]+"
            + _REDACTED
            + r"(\S+)"
        ),
        group=1,
    ),
    # A .pgpass line: host:port:database:user:password.
    _Rule(
        "password_assignment",
        "secret",
        re.compile(
            r"(?m:^)[ \t]*[^\s:#]{1,256}:(?:\d{1,5}|\*):[^\s:]{1,256}:[^\s:]{1,256}:"
            + _REDACTED
            + r"(\S[^\r\n]{0,4095})"
        ),
        group=1,
        rest=_LINE_REST,
    ),
    # SQL: CREATE USER u IDENTIFIED BY 'x' (MySQL, Oracle), IDENTIFIED WITH plugin BY 'x',
    # CREATE ROLE u WITH LOGIN PASSWORD 'x' and ALTER USER u PASSWORD 'x' (PostgreSQL).
    *(
        _Rule(
            "password_assignment",
            "secret",
            re.compile(head + r"(['\"])" + _REDACTED + _capped(_sql_unit(r"\1"), r"\1")),
            check=lambda m: not _REFERENCE.fullmatch(m.group(2)),
            group=2,
            rest=_rest_to(_sql_unit, 1),
        )
        for head in (
            r"(?i:identified[ \t]+(?:with[ \t]+\S{1,64}[ \t]+)?by[ \t]+(?:password[ \t]+)?)",
            r"(?i:(?<![\w-])(?:create|alter)[ \t]+(?:user|role|login)[ \t][^;\n]{0,256}?"
            r"(?<![\w-])password[ \t]+)",
            # MySQL SET PASSWORD FOR 'u'@'%' = 'x' (or = PASSWORD('x')).
            r"(?i:(?<![\w-])set[ \t]+password[ \t]+for[ \t][^=;\n]{0,256}=[ \t]*"
            r"(?:password[ \t]*\([ \t]*)?)",
        )
    ),
    # Key and value split by blanks only: vault kv get's table (password    x), a TSV line,
    # Dockerfile ENV NAME value, setx NAME value, redis.conf requirepass/masterauth. Line
    # anchored, and two blanks or a tab unless a keyword leads, so prose is not read as one.
    # Without a keyword the value is one token or a quoted string, and a leading "-" is a CLI
    # help listing (--password    Password for the admin user), not a key.
    *(
        _Rule(
            kind,
            "secret",
            re.compile(
                r"(?m:^)[ \t]*+(?:(?i:ENV|setx)[ \t]+[\w.-]{0,64}?"
                + name
                + r"[ \t]+|(?!-)[\w.-]{0,64}?"
                + name
                # Possessive: the blanks before a "=" otherwise split quadratically.
                + r"(?:\t|[ \t]{2})[ \t]*+(?=[\"']|[^\s\"']++[ \t]*+(?:\r?\n|\Z|#))"
                + (r"|(?i:requirepass|masterauth)[ \t]+" if kind == "password_assignment" else "")
                + r")"
                + _REDACTED
                # Not an aligned operator (password    = x): the assignment rules take that.
                # The value runs to the line end, blanks inside included (ENV takes it so).
                + r"(?![=:]|<-)"
                # Cut at the cap (the quoted form checked to close at the line end), the rest of
                # the line goes too.
                r"((?:\"[^\"\n]{1,4096}\"|'[^'\n]{1,4096}'|[^\s\"'][^\r\n]{2,4093}\S)"
                r"(?=[ \t]*(?:\r?\n|\Z))"
                r"|\"[^\"\n]{4096}+(?=[^\"\n]*+\"[ \t]*(?:\r?\n|\Z))"
                r"|'[^'\n]{4096}+(?=[^'\n]*+'[ \t]*(?:\r?\n|\Z))"
                r"|[^\s\"'][^\r\n]{4094}+(?=[^\r\n]))"
            ),
            check=_holds_value,
            group=1,
            rest=_LINE_REST,
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
    ),
    # smbclient -U user%password.
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            _EDGE_START
            + r"smbclient\b[^\n]{0,200}?[\s\"'](?:-U|--user)(?:=|[ \t]+)[\"']?[^\s%\"']{1,256}%"
            + _REDACTED
            + r"([^\s\"']+)"
        ),
        check=_not_a_reference,
        group=1,
    ),
    _Rule(
        "password_assignment",
        "secret",
        re.compile(
            r"(?i:identified[ \t]+(?:with[ \t]+\S{1,64}[ \t]+)?by[ \t]+(?!values[ \t]))"
            + _REDACTED
            + r"([^\s'\";]{4,})"
        ),
        check=_not_a_reference,
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        re.compile(_CURL_USER + r"[^\s:\"']+:" + _REDACTED + r"([^\s\"']+)"),
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        re.compile(_CURL_USER + r"\"[^\":\n]*:" + _REDACTED + r"((?:[^\"\\\n]|\\.)+)"),
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        re.compile(_CURL_USER + r"'[^':\n]*:" + _REDACTED + r"([^'\n]+)"),
        group=1,
    ),
    _Rule(
        "cli_credential",
        "secret",
        # In backslash-escaped quotes (a JSON argv array inside a JSON string).
        re.compile(
            _CURL_USER + r"\\{1,7}\"[^\"\\\n:]*:" + _REDACTED + r"((?:[^\"\\\n]|\\(?!\\{0,6}\"))+)"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # -H "Authorization: Bearer X" with a token shorter than the general rules accept.
        re.compile(
            r"(?:-H|--header)[ \t]*(?:\\{0,7}[\"'])?(?i:(?:proxy-)?authorization):[ \t]*"
            r"(?:[A-Za-z][A-Za-z0-9-]*[ \t]+)?+"
            + _REDACTED
            + r"("
            + _AUTH_PARAMS
            + r"|(?:[^\s\"'\\]|\\(?!\\{0,6}[\"']))+)"
        ),
        check=_not_a_reference,  # -H "Authorization: Bearer $GITHUB_TOKEN"
        group=1,
    ),
    # Stripe secret/restricted keys use "_", which the OpenAI-style sk- rule does not cover.
    _Rule(
        "stripe_api_key",
        "secret",
        re.compile(_EDGE_START + r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ),
    _Rule(
        "basic_auth",
        "secret",
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"authorization"
            + _HDR_SEP
            + r"basic\s+([A-Za-z0-9+/]{8,}={0,2})"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # A known scheme marks what follows as the credential, however short it is:
        # "Authorization: Bearer abc.def" was left whole by the 12-character rule below.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:proxy-)?authorization"
            + _HDR_SEP
            + r"(?:bearer|token|apikey|api-key|key|dpop|digest|hmac|negotiate|ntlm|sso-key)\s+"
            + _REDACTED
            + r"(?:\[REDACTED:[a-z0-9_]+\])*+("
            + _AUTH_PARAMS
            + r"|[A-Za-z0-9._~+/=:-]+)"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # Any other scheme ("Token", "ApiKey", custom) and a bare credential with no scheme.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"authorization"
            + _HDR_SEP
            + r"(?:[a-z][a-z0-9-]*\s+)?"
            + _REDACTED
            + r"(?:\[REDACTED:[a-z0-9_]+\])*+("
            + _AUTH_PARAMS
            + r"|[A-Za-z0-9._~+/=:-]{12,})"
        ),
        group=1,
    ),
    _Rule(
        "authorization_header",
        "secret",
        # A Digest server's rspauth (curl -v "< Authentication-Info:") is derived from the
        # password like the request's response, so it allows the same offline guessing.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:proxy-)?authentication-info"
            + _HDR_SEP
            + _REDACTED
            + r"("
            + _AUTH_PARAMS
            + r")"
        ),
        group=1,
    ),
    # A list of them: the first must look like a credential (a scheme and a value, a long
    # token or auth-params), so a role list such as "authorization": ["read"] stays.
    _list_rule(
        "authorization_header",
        r"(?i)"
        + _EDGE_START
        + r"(?:proxy-)?(?:authorization|authentication-info)"
        + _ESC_QUOTE
        + r"\s*[=:]\s*",
        r"(?=[a-z][a-z0-9-]*[ \t]+[^\s\"'\\]|[A-Za-z0-9._~+/=:-]{12,}|" + _AUTH_PARAM + ")",
    ),
    _Rule("gateway_access_token", "secret", re.compile(r"agt_[A-Za-z0-9_-]{43}")),
    _Rule(
        "github_token",
        "secret",
        re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}" + _EDGE_END),
    ),
    # Personal access, runner, deploy and feed tokens.
    _Rule(
        "gitlab_token",
        "secret",
        # Also CI build, OAuth app secret, pipeline trigger, agent, incoming mail, feature flag
        # client, SCIM, workspace and routable runner tokens; those newer prefixes need a digit
        # in the body, so a kebab-case slug after the prefix is not one.
        re.compile(
            r"gl(?:pat|rt|dt|ft)-[A-Za-z0-9_-]{20,}"
            r"|gl(?:cbt|oas|ptt|agent|imt|ffct|soat|wt|rtr)-(?=[A-Za-z_-]{0,64}[0-9])"
            r"[A-Za-z0-9_-]{20,}+"
        ),
    ),
    _Rule(
        "sendgrid_api_key",
        "secret",
        re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
    ),
    _Rule(
        "digitalocean_token",
        "secret",
        re.compile(r"do[opr]_v1_[a-f0-9]{64}"),
    ),
    _Rule(
        "shopify_token",
        "secret",
        re.compile(r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}"),
    ),
    _Rule(
        "databricks_token",
        "secret",
        re.compile(r"dapi[a-f0-9]{32}(?:-\d)?"),
    ),
    _Rule("npm_token", "secret", re.compile(r"npm_[A-Za-z0-9]{36}")),
    _Rule(
        "huggingface_token",
        "secret",
        re.compile(r"hf_[A-Za-z0-9]{30,}" + _EDGE_END),
    ),
    # A PyPI upload token is a macaroon whose base64 starts with its location, pypi.org or
    # test.pypi.org.
    _Rule(
        "pypi_token",
        "secret",
        re.compile(r"pypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)[A-Za-z0-9_-]{16,}+"),
    ),
    # The prefix is specific enough to match glued to a word (KEY_tskey-..., xtskey-...).
    _Rule(
        "tailscale_key",
        "secret",
        re.compile(r"tskey-(?:auth|api|client|scim|webhook)-[A-Za-z0-9-]{16,}+"),
    ),
    # Fixed-prefix tokens that leaked when they stood alone (argv, CLI output, prose): only a
    # credential key name caught them before. Vault service/batch/recovery tokens, Stripe
    # webhook signing secrets, Pulumi, Doppler, Linear, Supabase, Hugging Face org, Atlassian,
    # Figma, Grafana service account, New Relic user key, Heroku, Okta SSWS.
    _Rule(
        "vendor_token",
        "secret",
        re.compile(
            _EDGE_START
            # Bodies a code identifier could also fill need a digit and both letter cases.
            + r"(?:hv[sbr]\."
            + _mixed(r"A-Za-z0-9_+/=-")
            + r"[A-Za-z0-9_+/=-]{20,}+"
            r"|whsec_[A-Za-z0-9+/=]{24,}+"
            r"|pul-[a-f0-9]{40}"
            r"|dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,}+"
            r"|lin_oauth_[a-f0-9]{64}"
            r"|lin_api_"  # exactly 40, so a longer camelCase name with digits is not one
             + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{40}"
            r"|sbp_(?:v0_)?[a-f0-9]{40}"
            r"|(?:sb_secret_|figd_|ATATT3|ATCTT3|ATBB|HRKU-)"
            + _mixed(r"A-Za-z0-9_=-")
            + r"[A-Za-z0-9_=-]{20,}+"
            r"|(?:api_org_|glsa_)" + _mixed("A-Za-z0-9_") + r"[A-Za-z0-9_]{30,}+"
            r"|glc_eyJ[A-Za-z0-9+/_=-]{20,}+"  # Grafana Cloud: base64 of a JSON object
            r"|NRAK-(?=[A-Z]{0,26}[0-9])[A-Z0-9]{27}"
            # Groq, Docker Hub, xAI, Perplexity, Replicate, LangSmith, Pinecone, Tavily,
            # Postman, Sentry, Notion, Neon, Netlify, Fly.io, PlanetScale, Alibaba key id.
            r"|gsk_[A-Za-z0-9]{48,52}"
            r"|dckr_pat_[A-Za-z0-9_-]{27,}+"
            r"|xai-" + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{80}"
            r"|pplx-[A-Za-z0-9]{48}"
            r"|r8_" + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{37}"
            r"|lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}"
            r"|pcsk_[A-Za-z0-9]{5,8}_[A-Za-z0-9]{50,}+"
            r"|tvly-(?:dev-|prod-)?[A-Za-z0-9]{32}"
            r"|PMAK-[a-f0-9]{24}-[a-f0-9]{34}"
            r"|sntrys_[A-Za-z0-9+/=_]{100,}+"
            r"|ntn_[0-9]{11}[A-Za-z0-9]{35}"
            r"|napi_[a-z0-9]{64}"
            r"|nfp_[A-Za-z0-9]{36}"
            r"|fo1_[A-Za-z0-9_-]{43}"
            r"|FlyV1[ \t]++fm[12][ar]?_[A-Za-z0-9+/=_,-]{20,}+"  # current Fly.io tokens
            r"|pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{43}"
            r"|LTAI" + _mixed("A-Za-z0-9") + r"[A-Za-z0-9]{12,20}"
            # Airtable, Terraform Cloud, Square, Mapbox secret, Cloudflare Origin CA.
            r"|pat[A-Za-z0-9]{14}\.[a-f0-9]{64}"
            r"|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,}+"
            r"|EAAA" + _mixed("A-Za-z0-9_-") + r"[A-Za-z0-9_-]{60}"
            r"|sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43}"
            r"|sk\.eyJ[A-Za-z0-9_-]{20,}+\.[A-Za-z0-9_-]{22}"
            r"|v1\.0-[a-f0-9]{24}-[a-f0-9]{146}"
            r"|(?i:SSWS)[ \t]++00[A-Za-z0-9_-]{38,}+)" + _EDGE_END
        ),
    ),
    # A JWK's private members (RSA d p q dp dq qi, EC/OKP d, oct k), only near a "kty": JSON
    # (also escaped inside a string), a Python repr ('d': ...), YAML (d: ...) or a JS/YAML flow
    # literal ({kty: 'RSA', d: ...}); the value may sit on the next line.
    _Rule(
        "private_key_block",
        "secret",
        re.compile(
            r"(?:\\{0,7}[\"'](?:d|p|q|dp|dq|qi|k)\\{0,7}[\"']"
            r"|(?m:^)[ \t]*+(?:-[ \t]++)?(?:d|p|q|dp|dq|qi|k)"
            r"|[{,][ \t]*+(?:\r?\n[ \t]*+)?(?:d|p|q|dp|dq|qi|k))"
            r"[ \t]*:[ \t]*+(?:\r?\n[ \t]*+)?(?:\\{0,7}[\"'])?([A-Za-z0-9_-]{16,}+=*+)(?![+/.])"
        ),
        check=_in_jwk,
        group=1,
    ),
    # crypt(3) hashes: md5 ($1$, htpasswd $apr1$), bcrypt, sha256/512 (salt as written, not
    # cut at 16), yescrypt and gost-yescrypt (/etc/shadow), scrypt ($7$), argon2 (PHC).
    _Rule(
        "password_hash",
        "secret",
        re.compile(
            r"\$(?:(?:1|apr1)\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}"
            r"|2[abxy]\$\d\d\$[./0-9A-Za-z]{53}"
            r"|[56]\$(?:rounds=\d{1,9}\$)?[./0-9A-Za-z]{1,64}\$[./0-9A-Za-z]{43,86}"
            r"|g?y\$[./0-9A-Za-z]{1,32}\$[./0-9A-Za-z]{1,64}\$[./0-9A-Za-z]{43}"
            r"|7\$[./0-9A-Za-z]{11,64}\$[./0-9A-Za-z]{43}"
            r"|argon2(?:id|i|d)\$(?:v=\d{1,4}\$)?m=\d{1,10},t=\d{1,10},p=\d{1,4}"
            r"\$[A-Za-z0-9+/]{8,64}\$[A-Za-z0-9+/]{16,}+)"
            r"(?![./0-9A-Za-z])"
        ),
    ),
    _Rule(
        "github_fine_grained_pat",
        "secret",
        re.compile(r"github_pat_[A-Za-z0-9_]{22,}" + _EDGE_END),
    ),
    # xoxe-: refresh tokens, xapp-: app-level tokens. Possessive, not \b: a token ending in
    # "-" kept its last character in the output.
    _Rule(
        "slack_token",
        "secret",
        re.compile(r"(?:xox[abeprs]|xapp)-[A-Za-z0-9-]{10,}+"),
    ),
    # The path of an incoming webhook is its credential: anyone holding it can post.
    _Rule(
        "slack_webhook",
        "secret",
        re.compile(
            _EDGE_START
            + r"hooks\.slack(?:-gov)?\.com/((?:services|workflows|triggers)/[A-Za-z0-9/_-]+)"
        ),
        group=1,
    ),
    # Discord webhooks too: the id and token in the path are the credential.
    _Rule(
        "discord_webhook",
        "secret",
        re.compile(
            r"discord(?:app)?\.com/api/(?:v[0-9]{1,2}/)?webhooks/([0-9]{5,20}/[A-Za-z0-9_-]{60,}+)"
        ),
        group=1,
    ),
    # Telegram bot token (id:AA...); "bot" glued before it in an API URL.
    _Rule(
        "telegram_bot_token",
        "secret",
        re.compile(
            r"(?<![0-9])[0-9]{8,12}:AA"
            + _mixed("A-Za-z0-9_-")
            + r"[A-Za-z0-9_-]{32,33}(?![A-Za-z0-9_-])"
        ),
    ),
    # Discord bot token: base64 user id (M, N or O), 6-char timestamp, HMAC.
    _Rule(
        "discord_bot_token",
        "secret",
        check=_discord_id,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_.-])[MNO]"
            + _mixed("A-Za-z0-9_-")
            + r"[A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}(?![A-Za-z0-9_.-])"
        ),
    ),
    # Entra ID (Azure AD) client secret: 3 characters, a digit, "Q~", then 31-34 more.
    _Rule(
        "azure_client_secret",
        "secret",
        re.compile(
            r"(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])"
        ),
    ),
    _Rule("anthropic_api_key", "secret", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}+")),
    _Rule("google_oauth_token", "secret", re.compile(r"ya29\.[A-Za-z0-9_-]{20,}+")),
    # Current OpenAI keys are sk-proj-/sk-svcacct-/sk-admin- with "-" and "_" in the body.
    _Rule(
        "openai_style_api_key",
        "secret",
        # Glued to a word ("token" + key) only with the base64 "OpenAI" marker every current
        # key carries: "sk-" ends many words (task-, disk-, flask-).
        re.compile(
            _EDGE_START
            + r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}"
            + r"|sk-[A-Za-z0-9_-]{20,80}?T3BlbkFJ[A-Za-z0-9_-]{20,}"
        ),
    ),
    # A key may end in "-": \b alone then needed a word character after it, so a key at the
    # end of the text or before a quote, space or "." was missed.
    _Rule(
        "google_api_key",
        "secret",
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    ),
    _Rule(
        "private_key_block",
        "secret",
        # The whole block, not just the BEGIN line: matching only the header would leave the
        # base64 key material itself in the log/output. An unterminated block (truncated
        # output) is redacted to the end of the text rather than left exposed.
        # Also RFC 4716 (SSH2) armor, a PuTTY .ppk file's private lines and MAC, and an age
        # secret key.
        re.compile(
            # Any case and spacing: a hand-edited "-----begin  private\tkey-----" kept its body.
            r"(?i:-----BEGIN[ \t]++(?:[A-Z0-9]+[ \t]++)*PRIVATE[ \t]++KEY(?:[ \t]++BLOCK)?-----)"
            r"[\s\S]*?"
            r"(?:(?i:-----END[ \t]++(?:[A-Z0-9]+[ \t]++)*PRIVATE[ \t]++KEY(?:[ \t]++BLOCK)?-----)"
            r"|\Z)"
            # "-" only inside a label word: a word able to take "----" ran each header on to
            # the next one, a rescan of the rest of the text per header.
            r"|(?i:---- BEGIN (?:[A-Z0-9]++(?:-[A-Z0-9]++)*+ ){0,8}PRIVATE KEY ----)[\s\S]*?"
            r"(?:(?i:---- END (?:[A-Z0-9]++(?:-[A-Z0-9]++)*+ ){0,8}PRIVATE KEY ----)|\Z)"
            # .ppk lines also indented, with trailing blanks, or in a JSON string (escaped \n).
            r"|(?:(?<![A-Za-z0-9-])|(?<=\\[nr]))(?i:private-lines):[ \t]*+\d{1,6}[ \t]*+"
            r"(?:\r?\n|\\r\\n|\\n)"
            r"(?:[ \t]*+[A-Za-z0-9+/=]++[ \t]*+(?:\r?\n|\\r\\n|\\n|\Z))*+"
            r"(?:[ \t]*+(?i:private-mac):[ \t]*+[0-9A-Fa-f]*+)?"
            # Bech32 is one case throughout; the prefix is specific enough to match glued.
            r"|(?i:AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58,}+)"
        ),
    ),
    _Rule(
        "private_key_block",
        "secret",
        # A PEM private key in base64 (kubeconfig client-key-data): base64 of "-----BEGIN".
        # A certificate (client-certificate-data) is public, so the header must name a key.
        # Wrapped (GNU base64, a YAML block scalar), the whole block goes: each further line
        # must be base64 to its end, so a following "key: value" line stays. A further line
        # never starts a new header: a match the check refuses then ends where the next
        # candidate starts, not at the end of the text (a rescan per header).
        re.compile(
            r"(?:(?<![A-Za-z0-9+/])|(?<=\\[nr]))(?:" + _B64_BEGIN + r")[A-Za-z0-9+/]*+"
            # Line breaks also escaped (\n, \r\n): the block inside a JSON string or bytes repr.
            r"(?:(?:\r?\n|\\r\\n|\\n)[ \t]*+(?!" + _B64_BEGIN + r")[A-Za-z0-9+/]++"
            r"(?==*+[ \t]*+(?:\r?\n|\\r\\n|\\n|\Z|\\{0,7}[\"'])))*+"
            r"=*+"
        ),
        check=lambda m: b"PRIVATE KEY-----" in _b64_head(m.group()),
    ),
    _Rule(
        "jwt",
        "secret",
        # One start per run of token characters ("-" included in the lookbehind): with \b,
        # "eyJ-eyJ-eyJ-..." restarted at every "eyJ" and rescanned the rest of the run. Text
        # glued before it (MY_eyJ..., tokeneyJ..., x-eyJ...) is skipped up to the run's first eyJ.
        re.compile(
            r"(?<![A-Za-z0-9_-])(?:(?!eyJ)[A-Za-z0-9_-])*+"
            # Further segments too: a decoy "eyJabcdefghij." glued before a real token shifted
            # the match by one segment and left its signature.
            r"(eyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+"
            r"(?:\.[A-Za-z0-9_-]{8,}+)*+)"
        ),
        group=1,
    ),
    _Rule(
        "bearer_token",
        "secret",
        re.compile(r"(?i)" + _EDGE_START + r"bearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    ),
    _Rule(
        "cookie_header",
        "secret",
        # Cookie: sid=...; csrftoken=... and Set-Cookie: sid=...: session cookies are bearer
        # credentials. Only name=value lists match, so prose such as "Cookie: oatmeal" stays.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:set-)?cookie"
            + _ESC_QUOTE
            + r"[ \t]*:[ \t]*(?:[rb]{0,2}\\{0,7}[\"'])?"
            + _REDACTED
            + r"([^\s=;,\"'\\]{1,256}=(?:[^\r\n\"'\\]|\\(?!\\{0,6}[\"'])){0,4096})"
        ),
        group=1,
        rest=re.compile(r"(?:[^\r\n\"'\\]|\\(?!\\{0,6}[\"']))*+"),
    ),
    _list_rule(
        "cookie_header",
        r"(?i)" + _EDGE_START + r"(?:set-)?cookie" + _ESC_QUOTE + r"[ \t]*:[ \t]*",
        r"(?=[^\s=;,\"'\\]{1,256}=)",
    ),
    _Rule(
        "us_ssn",
        "pii",
        # 123-45-6789 or 123 45 6789, with the same separator twice.
        re.compile(
            _EDGE_START + r"(?!000|666|9\d\d)\d{3}([- ])(?!00)\d{2}\1(?!0000)\d{4}" + _EDGE_END
        ),
    ),
    _Rule(
        "us_ssn",
        "pii",
        # A bare 9-digit run only right after a label: bare 9-digit numbers are everywhere.
        re.compile(
            r"(?i)"
            + _EDGE_START
            + r"(?:ssn|social[ _-]?security(?:[ _-]?(?:number|no\.?))?|tin)"
            + _EDGE_END
            + r"[^\d\n]{0,20}?"
            r"(?<!\d)((?!000|666|9\d\d)\d{3}(?!00)\d{2}(?!0000)\d{4})(?!\d)"
        ),
        group=1,
    ),
    _Rule(
        "payment_card",
        "pii",
        # Lazy: the shortest run that ends at a boundary, so a number written right after a
        # card ("<card> 2 items") does not make one too-long candidate.
        # shortcut: a 19-digit card written in groups is read as its first 16 digits; widen
        # the search if 19-digit cards in 4-4-4-4-3 form show up in practice.
        re.compile(_EDGE_START + r"(?:\d[ -]?){12,18}?\d" + _EDGE_END),
        check=lambda m: _card_ok(m.group()),
    ),
)
RULES = _RULES

# Not in _RULES: the audit log redacts _RULES everywhere, and an email address is often the
# actor's own name there. DLP asks for it with include_email=True.
_EMAIL = _Rule(
    "email",
    "pii",
    # One start per run of address characters, bounded parts: linear on "a@a@a@...".
    re.compile(
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,63}(?![A-Za-z0-9-])"
    ),
)
EMAIL = _EMAIL

# _RULES for the unfolded text, with ASCII-only \b, \w and \d: a trailing superscript or
# fullwidth digit is a word character to a Unicode \b, so it would hide the value's end there too.
_SECRET_RULES = tuple(r for r in _RULES if r.category == "secret")
# Vendor-prefixed tokens: next to no false positives, so these alone also run on the decoded
# base64 and the despaced views below (a ghp_ token sent base64-encoded or as "g h p _ ...").
_PREFIXED_KINDS = frozenset(
    {
        "aws_access_key_id",
        "gateway_access_token",
        "github_token",
        "github_fine_grained_pat",
        "gitlab_token",
        "sendgrid_api_key",
        "digitalocean_token",
        "shopify_token",
        "databricks_token",
        "npm_token",
        "huggingface_token",
        "pypi_token",
        "tailscale_key",
        "slack_token",
        "anthropic_api_key",
        "google_oauth_token",
        "openai_style_api_key",
        "google_api_key",
        "stripe_api_key",
    }
)
_PREFIXED_RULES = tuple(
    r for r in _RULES if r.kind in _PREFIXED_KINDS and r.group == 0 and r.check is None
)
# A run of single characters each followed by one or two spaces or tabs, or a line break:
# "g h p _ A b C ...".
_SPACED_RUN = re.compile(r"\S(?:(?:[ \t]{1,2}|\r?\n)\S){15,}+")
_NON_SPACE = re.compile(r"\S")
# A base64 or base64url run long enough to hold a token (24 characters = 18 bytes), also
# wrapped in lines of 16 or more characters (MIME, PEM).
_B64_CHARS = "[A-Za-z0-9+/_-]"
_B64_RUN = re.compile(
    rf"(?<!{_B64_CHARS})(?:{_B64_CHARS}{{16,}}+\r?\n(?={_B64_CHARS}{{16}}))*+{_B64_CHARS}{{16,}}+=?=?"
)
_B64_LINE_BREAKS = re.compile(r"[\r\n=]")


def _joined_view(
    parts: Iterable[tuple[str, int, int]],
) -> list[tuple[str, list[int], list[int]]]:
    """One view of ``parts`` (text, start, end in the caller's text: every character of the
    text maps to that span), joined by newlines, so the rules run once however many parts."""
    text: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    for part, a, b in parts:
        text.append(part + "\n")
        starts += [a] * (len(part) + 1)
        ends += [b] * (len(part) + 1)
    return [("".join(text), starts, ends)] if text else []


def _spaced_views(text: str) -> list[tuple[str, list[int], list[int]]]:
    """``text``'s spaced-out runs with the spacing taken out, each character mapped back."""
    out: list[str] = []
    starts: list[int] = []
    for m in _SPACED_RUN.finditer(text):
        for c in _NON_SPACE.finditer(text, m.start(), m.end()):
            out.append(c[0])
            starts.append(c.start())
        out.append("\n")
        starts.append(m.end() - 1)
    return [("".join(out), starts, [i + 1 for i in starts])] if out else []


def _b64_decoded(run: str) -> str | None:
    run = run.replace("-", "+").replace("_", "/")
    run = run[: len(run) - 1] if len(run) % 4 == 1 else run + "=" * (-len(run) % 4)
    try:
        raw = base64.b64decode(run, validate=True)
    except ValueError:
        return None
    if len(raw) > 3 and raw[1::2].count(0) * 2 >= len(raw) // 2:  # UTF-16LE (-EncodedCommand)
        raw = raw.replace(b"\x00", b"")
    decoded = raw.decode("latin-1")
    if not decoded.isprintable():
        decoded = "".join(c if c.isprintable() else " " for c in decoded)
    return decoded


def _b64_views(text: str) -> list[tuple[str, list[int], list[int]]]:
    """``text``'s base64 runs decoded at each of the four alignments (a path or a word before
    the encoded text shifts it), every decoded character mapped to its whole run. Linear: the
    decoded text is shorter than the run, four times over."""
    parts = []
    for m in _B64_RUN.finditer(text):
        run = _B64_LINE_BREAKS.sub("", m[0])
        if len(run) < 24:
            continue
        for shift in range(4):
            if (decoded := _b64_decoded(run[shift:])) is not None:
                parts.append((decoded, m.start(), m.end()))
    return _joined_view(parts)


_RAW_RULES = tuple(
    replace(r, pattern=re.compile(r.pattern.pattern, r.pattern.flags & ~re.UNICODE | re.ASCII))
    for r in _RULES
)


# Tables the row rules cannot read: a credential column named in the header row (| user |
# password |, CSV/TSV "username,password") holds the values of the rows below it, and a GFM
# row may have no outer pipes (Password | x). Both need the table's other lines.
_TABLE_LABEL = re.compile(
    r"[^|,\t]{0,64}?(?:(" + _PW_NAME + r")|" + _CREDENTIAL_NAME + r")" + _QUALIFIER
)
# GFM's delimiter row, psql's (----+----) and a MySQL border (+----+----+). Matched on the
# stripped line: blanks at both ends split quadratically.
_DELIM_ROW = re.compile(r"[|+]?[ \t]*+:?-+:?[ \t]*+(?:[|+][ \t]*+:?-+:?[ \t]*+)*[|+]?")
DELIM_ROW = _DELIM_ROW
# A header column holds credentials only under an unambiguous name: a bare token, secret,
# key or sig column is often a word list (| Token | ID |, CSV "token,count").
_HEADER_LABEL = re.compile(
    r"[^|,\t]{0,64}?(?:("
    + _KEY_START
    + r"(?i:(?:pg|ssh|mysql_?)?(?:password|pass[ \t]?phrase|passwd|pwd)))|"
    + _KEY_START
    + r"(?i:api[_ -]?key|client[_ -]?secret|(?:access|auth|refresh|id|identity|bearer)[_ -]?token"
    r"|(?:private|secret|signing|encryption|account|shared[_ -]?access|secret[_ -]?access)"
    r"[_ -]?key))" + _QUALIFIER
)
HEADER_LABEL = _HEADER_LABEL
# A header cell: one name, or up to 4 plain words right after the separator (the AWS console
# CSV's "Secret access key"). Prose after a comma has a blank first ("a token, not a key").
_HEADER_WORD = r"[A-Za-z][\w()/-]{0,63}+"
_CSV_HEADER_CELL = re.compile(
    r"[ \t]*(?:\"[\w .()/#-]{1,64}\"|[\w.()/#-]{1,64})[ \t]*"
    r"|" + _HEADER_WORD + r"(?: " + _HEADER_WORD + r"){1,3}"
)
CSV_HEADER_CELL = _CSV_HEADER_CELL
# sqlite3's a|b|c header, with no delimiter row: one-word cells only, so a shell pipe is not one.
_PSV_HEADER_CELL = re.compile(r"[ \t]*[\w.-]{1,64}[ \t]*")
PSV_HEADER_CELL = _PSV_HEADER_CELL
_CSV_CELL = {
    sep: re.compile(r"(?:^|" + sep + r")[ \t]*(\"(?:[^\"\n]|\"\"){0,4096}\"|[^" + sep + r"\n]*)")
    for sep in ",;"
}
_HTML_TABLE_TAG = re.compile(r"<(/?)(table|tr|t[dh])(?:\s[^<>]{0,256})?>", re.IGNORECASE)
_HTML_CELL_TEXT = re.compile(r"(?:\s|<[^<>]{0,256}>)*+")
# A type, flag or masked cell, not a value.
_NOT_A_CELL_VALUE = re.compile(
    r"[^\w]*|\[REDACTED:[a-z0-9_]+\]|"
    + _PLACEHOLDER
    + r"|(?i:required|optional|yes|no|none|n/a|null|nil|true|false|string|str|int|integer"
    r"|bool|boolean|number|text|secret|password|sensitive|hidden|masked|redacted|empty|unset)"
)


def _table_cells(line: str, kind: str) -> list[tuple[int, int]]:
    """Each cell's text span (blanks, quotes and Markdown marks trimmed) in one table line."""
    spans: list[tuple[int, int]] = []
    if kind in ("md", "psv"):
        bars = [m.start() for m in re.finditer(r"(?<!\\)\|", line)]
        edges = [-1, *bars, len(line)]
        spans = [(a + 1, b) for a, b in itertools.pairwise(edges)]
        if bars and not line[: bars[0]].strip():
            spans = spans[1:]  # the outer pipe opens the row
        if spans and bars and line[bars[-1] + 1 :].strip() == "":
            spans = spans[:-1]
    elif kind == "tsv":
        edges = [-1, *(i for i, c in enumerate(line) if c == "\t"), len(line)]
        spans = [(a + 1, b) for a, b in itertools.pairwise(edges)]
    else:
        spans = [m.span(1) for m in _CSV_CELL[kind].finditer(line)]
    out = []
    for a, b in spans:
        while a < b and line[a] in " \t*_`":
            a += 1
        while b > a and line[b - 1] in " \t*_`\r":
            b -= 1
        if kind in ",;" and b - a >= 2 and line[a] == line[b - 1] == '"':
            a, b = a + 1, b - 1
        out.append((a, b))
    return out


table_cells = _table_cells


def _value_cell(text: str, a: int, b: int) -> bool:
    value = text[a:b]
    return not _NOT_A_CELL_VALUE.fullmatch(value) and not _REFERENCE.fullmatch(value)


def _table_findings(text: str) -> Iterator[tuple[int, int, str]]:
    lines = text.split("\n")
    starts = list(itertools.accumulate((len(x) + 1 for x in lines), initial=0))
    i = 0
    while i < len(lines):
        line = lines[i]
        kind = None
        bare = line.rstrip("\r")
        if "|" in line:
            if i + 1 < len(lines) and _DELIM_ROW.fullmatch(lines[i + 1].strip()):
                kind = "md"
            elif all(_PSV_HEADER_CELL.fullmatch(c) for c in bare.strip(" \t|").split("|")):
                kind = "psv"
        elif "\t" in line or "," in line or ";" in line:
            sep = "\t" if "\t" in line else "," if "," in line else ";"
            parts = bare.split(sep)
            if parts[-1].strip() == "" and len(parts) > 1:
                parts.pop()  # a trailing separator
            # Two columns at least: "api_key," alone is a line of a Python list or import.
            if len(parts) > 1 and all(_CSV_HEADER_CELL.fullmatch(c) for c in parts):
                kind = "tsv" if sep == "\t" else sep
        if kind is None:
            i += 1
            continue
        header = _table_cells(line, kind)
        columns = {}
        for col, (a, b) in enumerate(header):
            if (m := _HEADER_LABEL.fullmatch(line, a, b)) is not None:
                columns[col] = "password_assignment" if m.group(1) else "secret_assignment"
        if not columns and kind != "md":  # prose with commas: its next line may be a header
            i += 1
            continue
        j = i + (2 if kind == "md" else 1)
        while j < len(lines) and lines[j].strip():
            row = lines[j]
            if kind == "md" and "|" not in row:
                break
            cells = _table_cells(row, kind)
            # Unquoted separators inside a value add cells: a credential column then reads
            # every cell it may have moved to (fail closed). Fewer cells end the table.
            extra = len(cells) - len(header)
            if kind != "md" and (extra < -1 or (extra == -1 and header[-1][0] < header[-1][1])):
                break
            extra = max(extra, 0) if kind != "md" else 0
            base = starts[j]
            for col, (a, b) in enumerate(cells):
                if col in columns and a < b:
                    end = cells[min(col + extra, len(cells) - 1)][1]
                    if _value_cell(row, a, end):
                        yield base + a, base + end, columns[col]
                # A label cell then its value (a pipe-less row the row rule cannot anchor):
                # one token, as the row rule takes.
                if (
                    kind == "md"
                    and col + 1 < len(cells)
                    and (m := _TABLE_LABEL.fullmatch(row, a, b)) is not None
                ):
                    c, d = cells[col + 1]
                    if d - c >= 4 and not re.search(r"\s", row[c:d]) and _value_cell(row, c, d):
                        kind_ = "password_assignment" if m.group(1) else "secret_assignment"
                        yield base + c, base + d, kind_
            j += 1
        i = j
    if "<" in text:
        yield from _html_table_findings(text)


def _html_cell(text: str, a: int, b: int) -> tuple[int, int]:
    """A cell's text span, the blanks and inline tags around it trimmed."""
    a = _HTML_CELL_TEXT.match(text, a, b).end()  # type: ignore[union-attr]
    while b > a:
        if text[b - 1].isspace():
            b -= 1
        elif text[b - 1] == ">" and (k := text.rfind("<", max(a, b - 258), b)) >= 0:
            b = k
        else:
            break
    return a, b


def _html_value_cell(text: str, a: int, b: int) -> bool:
    """One token, as the Markdown row rule takes, and no flag word in brackets: <td>see
    vault</td> and <td>(hidden)</td> are notes, not values."""
    value = text[a:b]
    return (
        not re.search(r"\s", value)
        and _value_cell(text, a, b)
        and not _NOT_A_CELL_VALUE.fullmatch(value.strip("()[]{}"))
    )


def _html_table_findings(text: str) -> Iterator[tuple[int, int, str]]:
    """An HTML table whose <th> header row names a credential column: the <td> cells under
    it in the rows below hold the values."""
    columns: dict[int, str] = {}
    row: list[tuple[int, int]] = []
    header_row = True
    opened: int | None = None
    for m in _HTML_TABLE_TAG.finditer(text):
        tag = m.group(2).lower()
        if opened is not None:  # any table tag ends the open cell
            row.append(_html_cell(text, opened, m.start()))
            opened = None
        if tag in ("td", "th"):
            if not m.group(1):
                opened = m.end()
                header_row = header_row and tag == "th"
            continue
        # A row ends at <tr>, </tr>, <table> or </table>.
        if row and header_row:
            columns = {}
            for col, (a, b) in enumerate(row):
                if (label := _HEADER_LABEL.fullmatch(text, a, b)) is not None:
                    columns[col] = "password_assignment" if label.group(1) else "secret_assignment"
        elif row:
            for col, kind in columns.items():
                if col < len(row) and (span := row[col])[0] < span[1]:
                    if _html_value_cell(text, *span):
                        yield span[0], span[1], kind
        row, header_row = [], True
        if tag == "table":
            columns = {}
    if opened is not None:
        row.append(_html_cell(text, opened, len(text)))
    if row and not header_row:
        for col, kind in columns.items():
            if col < len(row) and row[col][0] < row[col][1] and _html_value_cell(text, *row[col]):
                yield row[col][0], row[col][1], kind


# Literal prefilter: from a rule's parsed regex, a set of lowercase ASCII strings one of which
# every match must contain. A text (lowered with _LOWER) holding none of them cannot match, so
# the rule's search is skipped: same findings, without ~170 full scans of ordinary prose.
# Non-ASCII characters whose ASCII case match str.lower() misses: the Kelvin sign, dotted and
# dotless i, long s (re's IGNORECASE matches them to k, i, s). Checked over all of Unicode in
# tests/test_lane_a_redact_prefilter.py.
_LOWER = str.maketrans({"K": "k", "İ": "i", "ı": "i", "ſ": "s"})
_PREFILTER_ON = True  # tests turn it off to compare against the unfiltered scan
try:  # private modules: a Python without them scans unfiltered
    from re import _constants as _c
    from re import _parser

    _REPEATS = (_c.MAX_REPEAT, _c.MIN_REPEAT, _c.POSSESSIVE_REPEAT)
except Exception:  # pragma: no cover
    _PREFILTER_ON = False
_PREFILTER_MIN = 24  # below this its setup (finding ~290 literals) costs more than it saves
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


def _starts(items: Iterable[tuple[Any, Any]], memo: _Memo) -> _Lits:
    """A set of lowercase strings every match of a parsed sequence starts with (None: none)."""
    c = _c
    run: frozenset[str] = frozenset({""})
    items = list(items)
    for at, (op, av) in enumerate(items):
        if run == {""} and (anchor := _anchor(op, av, memo)) is not None:
            # What follows starts at the same place: its literals, if any, are rarer.
            return _starts(items[at + 1 :], memo) or anchor
        exact, _ = _elem(op, av, memo)
        if exact is not None and len(run) * len(exact) <= _MAX_SET:
            run = frozenset(a + b for a in run for b in exact)
            continue
        head: _Lits = None
        if op is c.SUBPATTERN:
            head = _starts(av[3], memo)
        elif op is c.ATOMIC_GROUP:
            head = _starts(av, memo)
        elif op in _REPEATS and av[0] >= 1:
            head = _starts(av[2], memo)
        elif op is c.BRANCH:
            heads = [_starts(b, memo) for b in av[1]]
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
        (r.pattern, (r.pattern.pattern, r.pattern.flags & ~(re.ASCII | re.UNICODE)))
        for r in (*_RULES, *_RAW_RULES, _EMAIL)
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
    analysis = _builtin_analysis()
    need = frozenset().union(*(n for n, _ in analysis.values() if n is not None))
    return {id(p): v for p, v in analysis.items()}, need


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
    at: dict[str, list[int] | None],
) -> Callable[[str, int], re.Match[str] | None] | None:
    """The search to run for a rule on a text lowered to low: None when no match can be there
    (none of need in low, as ``present`` says), a search of only the start positions when they
    are rare."""
    if need is not None and need.isdisjoint(present):
        return None
    if heads is not None:
        # Every match starts at one of these: try only there (match at a start is what search
        # tries at it; lookbehinds still see the text before it). Worth it only while the
        # starts are rare: a match call costs a few chars.
        lists: list[list[int]] = []
        total = 0
        for h in heads:
            got = at[h] if h in at else at.setdefault(h, _starts_at(low, h))
            if got is None or (total := total + len(got)) > len(low) // _SPOT_RATE:
                break
            lists.append(got)
        else:
            spots = sorted({i for s in lists for i in s})
            return functools.partial(_search_at, pattern, spots)
    return pattern.search


def _search_at(
    pattern: re.Pattern[str], spots: list[int], text: str, pos: int
) -> re.Match[str] | None:
    # By index: islice(spots, k, None) steps over the first k spots on every call, which made a
    # text with one match per spot quadratic (each search resumes past the last match).
    for j in range(bisect.bisect_left(spots, pos), len(spots)):
        if (m := pattern.match(text, spots[j])) is not None:
            return m
    return None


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


def _end_of(origin: list[int], ends: list[int] | None, end: int) -> int:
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
    scanned, origin = _folded(prefix, _scan_fold_char, controls=True)
    found: list[Finding] = []
    rules = (
        *(_RULES if builtin else ()),
        *((_EMAIL,) if include_email and include_pii else ()),
        *extra,
    )
    # Each pass: text, each character's start in the caller's text, its end (None: start + 1),
    # rules.
    passes: list[tuple[str, list[int] | None, list[int] | None, tuple[_Rule, ...]]] = [
        (scanned, origin, None, rules)
    ]
    if _CONTROL.search(prefix):
        # Also as written: an escape sequence takes the character after it ("ESC SP A" ends in
        # the A of AKIA...), which the stripped view then loses.
        passes.append((*_folded(prefix), None, rules))
    if builtin and "%" in scanned:
        # A token hidden by percent-escapes (gh%70_...): the secret rules on decoded windows.
        passes.extend((*view, _SECRET_RULES) for view in _pct_windows(scanned, origin))
    if builtin and ("&" in scanned or (escapes and "\\" in scanned)):
        # A key or token behind JSON or HTML escapes ({"password": ...}, &quot;).
        esc = _ESC if escapes else _HTML_REF
        passes.extend((*view, _SECRET_RULES) for view in _esc_windows(scanned, origin, esc))
    if builtin:
        # A vendor token base64-encoded, or spelled out with a space after every character.
        # shortcut: one decoding round at the run's own alignment; hex, base32 and nested
        # encodings are not read (docs/DETECTION.md).
        passes.extend((*view, _PREFIXED_RULES) for view in _spaced_views(prefix))
        passes.extend((*view, _PREFIXED_RULES) for view in _b64_views(prefix))
    if raw and builtin and origin is not None:  # ASCII text folds to itself
        passes.append((prefix, None, None, _RAW_RULES))
        stripped = _folded(prefix, _strip_char, controls=True)
        if stripped[0] != prefix:  # nothing to strip (accents, emoji, CJK): the pass above
            passes.append((*stripped, None, _RAW_RULES))
    for scanned, origin, ends, rules in passes:
        # A short text costs the rules little: there the prefilter's own work would dominate.
        filtered = _PREFILTER_ON and len(scanned) >= _PREFILTER_MIN
        low = scanned.translate(_LOWER).lower() if filtered else ""
        present: frozenset[str] = frozenset()  # the needed literals in low, found once
        if filtered:
            analysis, needed = _analysis_by_id()
            present = frozenset(x for x in needed if x in low)
        at: dict[str, list[int] | None] = {}
        for rule in rules:
            if rule.category == "pii" and not include_pii:
                continue
            search: Callable[[str, int], re.Match[str] | None] = rule.pattern.search
            if filtered and (known := analysis.get(id(rule.pattern))) is not None:
                # Most rules stop here on most texts: the per-rule cost is this check.
                if known[0] is not None and known[0].isdisjoint(present):
                    continue
                gated = _gate(rule.pattern, *known, low, present, at)
                if gated is None:
                    continue
                search = gated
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
                if skip is None or not skip(f):
                    found.append(f)
                pos = next_pos
        if builtin:  # the built-in rules read tables too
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
    """Load the built-in rules' analysis now (read from the generated table: milliseconds,
    once per process). A long-lived host (the gateway, LiteLLM) calls this at startup."""
    _builtin_analysis()
