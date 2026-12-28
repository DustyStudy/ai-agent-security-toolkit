"""Decoders for the readings: HTML character references, JSON string escapes, %XX."""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from urllib.parse import unquote

from agentsec import rules
from agentsec.middleware.audit import REPR_ESCAPE as _REPR_ESCAPE
from agentsec.middleware.audit import unescape as _repr_unescape
from agentsec.middleware.cancel import checkpoint

_RULES = rules.load("detection", "validators")


# A numeric character reference: hex digits or decimal ones, leading zeros apart.
_NUM_REF = _RULES.compile("num_ref")


def _num_ref(m: re.Match[str]) -> str:
    x, digits = m[1] or "", m[2] or m[3]
    if len(digits) > (6 if x else 7):  # past U+10FFFF, so U+FFFD; the same kind of digits
        digits = "FFFFFFF" if x else "99999999"  # so the reference ends where it did
    return f"&#{x}{digits}"


# A character reference as HTML reads one: numeric, hex or named, the ";" optional (HTML
# accepts some named ones without it). Searching for it, not for any "&", keeps decoded
# passes off coding text full of "&&", "&mut" and query strings.
ENTITY_REF = _RULES.compile("entity_ref")


def _unescape(text: str) -> str:
    """html.unescape() without its ValueError on a reference of over 4300 digits (zeros
    included), which model output can hold: same result otherwise."""
    return html.unescape(_NUM_REF.sub(_num_ref, text) if "&#" in text else text)


unescape = _unescape


_STRING_LEVELS = 8  # as gateway outbound: JSON in JSON doubles each backslash, so a run of 256
_MIDDLE_READ_BUDGET = 20_000  # characters of middle decode levels also read rendered


def _string_unescape(m: re.Match[str]) -> str:
    # A whitespace escape reads as a space, not a line break: the JSON around a value stays in
    # this reading, and at a line start "key = value"} would read as an assignment.
    return " " if m[0] in ("\\n", "\\r", "\\t", "\\b", "\\f") else _repr_unescape(m)


def _string_levels(text: str, lines: bool = False) -> list[str]:
    """``text`` with its string escapes decoded once, twice, ... (each level that differs).
    Every level is kept: a client that decodes JSON in JSON sees a middle one exactly, and a
    further decode can break the value there ("123-45-6789\\x41" -> "...6789A").
    ``lines``: an escaped line break reads as one, not as a space."""
    unescape = _repr_unescape if lines else _string_unescape
    levels: list[str] = []
    while "\\" in text and len(levels) < _STRING_LEVELS:
        decoded = _REPR_ESCAPE.sub(unescape, text)
        if decoded == text:
            break
        levels.append(text := decoded)
    return levels


string_levels = _string_levels


_PERCENT_ROUNDS = 3  # "%25255A" -> "%255A" -> "%5A" -> "Z"
# Characters of a line read around each %XX run or form "+" run. shortcut: a protected string
# longer than this with only one end encoded is not read whole; raise it if one shows up.
_PCT_CONTEXT = 4096
_PCT_RUN = _RULES.compile("pct_run")
_PCT_U = _RULES.compile("pct_u")  # IIS "%u005A"
_PCT_OVERLONG = _RULES.compile("pct_overlong")  # "%C1%9A" = "Z" to a lax decoder
# "+" read as a space in a query or form value: after "=" or "?", or (runs of) "+" joining 3+
# words, "-" and other value characters included ("ZEBRA-+++CANARY"), or one "+" with two
# value characters on one side ("are+HelperBot", "Bot,+the": a client encodes the raw spaces
# and keeps the "+"). Code's "a+b" and "i+1" have one on each side. No branch can scan past
# the next "=", "?", space or "&", so a search stays linear.
_FORM_RUN = _RULES.compile("form_run")


def _pct_char(m: re.Match[str]) -> str:
    n = int(m[1], 16)
    return m[0] if 0xD800 <= n < 0xE000 else chr(n)


def _pct_decode(text: str) -> str:
    """One round of %XX decoding, as lenient servers do: IIS %uXXXX and overlong 2-byte UTF-8
    too."""
    if "%u" in text or "%U" in text:
        text = _PCT_U.sub(_pct_char, text)
    text = _PCT_OVERLONG.sub(lambda m: chr(int(m[1]) << 6 | int(m[2], 16) & 0x3F), text)
    return unquote(text)


def _pct_hit(line: str, m: re.Match[str]) -> bool:
    """Whether the %XX run ``m`` decodes to something a reader sees: not only invalid UTF-8
    (SQL's "LIKE '%ab%'"), and whitespace only between two visible characters ("ZEB%20RA",
    "Bot,%20the", "Project:%09Falcon"; not "a %20 b", nor a lone path segment "/docs/%20/")."""
    decoded = _pct_decode(m[0]).replace("�", "")
    if not decoded.isspace():
        return decoded != ""
    s, e = m.span()
    if s == 0 or e == len(line):
        return False
    a, b = line[s - 1], line[e]
    return not (a.isspace() or b.isspace() or a == b == "/")


def _pct_windows(line: str) -> Iterator[str]:
    """The parts of ``line`` within _PCT_CONTEXT of a %XX run that decodes to something
    (_pct_hit) or of a form "+" run, overlapping parts merged."""
    spans = [m.span() for m in _PCT_RUN.finditer(line) if _pct_hit(line, m)]
    if "+" in line:
        spans += [m.span() for m in _FORM_RUN.finditer(line)]
    lo = hi = -1
    for s, e in sorted(spans):
        if hi < 0 or s - _PCT_CONTEXT > hi:
            if hi >= 0:
                yield line[lo:hi]
            lo = max(0, s - _PCT_CONTEXT)
        hi = max(hi, min(len(line), e + _PCT_CONTEXT))
    if hi >= 0:
        yield line[lo:hi]


def _pct_rounds(text: str) -> list[str]:
    """``text`` %XX-decoded once, twice, ... (each round that differs, at most
    _PERCENT_ROUNDS). Every round is read: a server that decodes once sees round 1, and a
    later round can break the value there ("...alpha%25CC%2581" adds U+0301 to the "a")."""
    rounds: list[str] = []
    for _ in range(_PERCENT_ROUNDS):
        if "%" not in text or (decoded := _pct_decode(text)) == text:
            break
        rounds.append(text := decoded)
    return rounds


pct_rounds = _pct_rounds


def _percent_view(*sources: str) -> str:
    """Every line of ``sources`` that holds %XX or "+" (each distinct line once), cut to the
    windows around what may decode (_pct_windows), read as a URL or form handler reads it:
    each %XX round (_pct_rounds) and, where a form "+" run is, "+" read as a space then
    decoded; the last round of each also HTML-decoded ("%26%2390;" -> "&#90;" -> "Z"). Each
    distinct reading once, one per line. Not cached: a cache saved no measurable time, and
    would keep recent argument text in memory."""
    lines = dict.fromkeys(
        line for src in sources if "%" in src or "+" in src for line in src.split("\n")
    )
    out: dict[str, None] = {}
    for line in lines:
        checkpoint()
        if "%" not in line and "+" not in line:
            continue
        for seg in _pct_windows(line):
            chains = [_pct_rounds(seg)]
            if "+" in seg and _FORM_RUN.search(seg):
                form = seg.replace("+", " ")
                chains.append(_pct_rounds(form) or [form])
            for rounds in chains:
                out.update(dict.fromkeys(rounds))
                if rounds and "&" in rounds[-1]:
                    out[_unescape(rounds[-1])] = None
    return "\n".join(out)


def _percent_views(text: str) -> list[str]:
    """``text`` as a URL or form handler reads it (see _percent_view); [] if nothing decodes."""
    view = _percent_view(text)
    return [view] if view else []
