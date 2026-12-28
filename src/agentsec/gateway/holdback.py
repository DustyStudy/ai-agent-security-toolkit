"""Holdback streaming: release model text only once it is checked and far enough behind.

Text is released when it is more than ``hold`` characters behind the newest text, and only if
the output guard finds nothing in the window around it (the released tail plus everything
not yet released). The window is checked once per step of ``max(64, hold // 4)`` visible
characters (``hold`` if smaller), not per chunk, so a release can lag that much. Everything after an unclosed ``[``, ``![``, ``<`` or code fence is held,
so a link or a fenced block is checked whole. A link closes at its own ``)``, as in cmark.
With the python-markdown renderer, so is the rest of a line from a ``{`` that a ``=`` follows.
A code span is released whole, and a backtick with no closer is held to the end of its
paragraph (see _code_cut). A line with right-to-left letters is released whole (_bidi_cut).

Markup a reading of the checks may drop is no context (see _markup). Once the window is not
clean, is read in a way _markup does not model, holds a CSS fetch (``url(``, ``@import``, ``image-set(``),
a ``<style`` tag or two URLs joined by a mark, or the held text grows past ``8 * hold``, nothing more is
released: the rest goes out after the final check of the full text, as in buffer mode. A
secret longer than the window, or a rule that needs the whole text, can still only be caught
by that final check; the gateway then ends the stream with an error (see app.py).
"""

from __future__ import annotations

import re
import string
from bisect import bisect_left
from collections.abc import Iterable
from urllib.parse import unquote

from agentsec.middleware.redact import (
    CREDENTIAL_LABEL as _CREDENTIAL_LABEL,
)
from agentsec.middleware.redact import (
    CSV_HEADER_CELL as _CSV_HEADER_CELL,
)
from agentsec.middleware.redact import (
    DELIM_ROW as _DELIM_ROW,
)
from agentsec.middleware.redact import (
    HEADER_LABEL as _HEADER_LABEL,
)
from agentsec.middleware.redact import (
    PSV_HEADER_CELL as _PSV_HEADER_CELL,
)
from agentsec.middleware.redact import (
    RECORD_ROW as _RECORD_ROW,
)
from agentsec.middleware.redact import (
    box_ascii,
    fold,
)
from agentsec.middleware.redact import (
    fold_char as _fold_char,
)
from agentsec.middleware.redact import (
    table_cells as _table_cells,
)
from agentsec.middleware.redact.fold import SEQUENCE as _SEQUENCE
from agentsec.middleware.validators import (
    _BLANK_LINE,
    _SPAN_BREAK,
    OutputGuard,
    css_decoded,
)
from agentsec.middleware.validators import (
    TAG_NAME as _TAG_NAME,
)
from agentsec.middleware.validators import (
    VOID_TAGS as _VOID_TAGS,
)
from agentsec.middleware.validators import (
    hides as _hides,
)
from agentsec.middleware.validators import (
    parens as _parens,
)
from agentsec.middleware.validators import (
    pct_rounds as _pct_rounds,
)
from agentsec.middleware.validators import (
    skips as _skips,
)
from agentsec.middleware.validators import (
    string_levels as _string_levels,
)
from agentsec.middleware.validators import (
    unescape as _unescape,
)
from agentsec.middleware.validators import (
    variants as _variants,
)
from agentsec.middleware.validators.bidi import _bidi_rtl
from agentsec.middleware.validators.markdown import list_lines as _list_lines

FENCE = "```"
_SPACES = re.compile(r"\s+")


def _credential_header(line: str, nxt: str) -> bool:
    """Whether ``line`` heads a table with a credential column, read as redact's
    _table_findings reads it (``nxt`` is the line after, for a Markdown delimiter row)."""
    if _RECORD_ROW.fullmatch(line.strip()):  # psql expanded: any line below may name one
        return True
    bare = line.rstrip("\r")
    if "|" in line:
        if not (
            _DELIM_ROW.fullmatch(nxt.strip())
            or all(_PSV_HEADER_CELL.fullmatch(c) for c in bare.strip(" \t|").split("|"))
        ):
            return False
        kind = "md"
    elif "\t" in line or "," in line or ";" in line:
        sep = "\t" if "\t" in line else "," if "," in line else ";"
        parts = bare.split(sep)
        if parts[-1].strip() == "" and len(parts) > 1:
            parts.pop()
        if len(parts) < 2 or not all(_CSV_HEADER_CELL.fullmatch(c) for c in parts):
            return False
        kind = "tsv" if sep == "\t" else sep
    else:
        return False
    return any(_HEADER_LABEL.fullmatch(line, a, b) for a, b in _table_cells(line, kind))


# Values a rule reads only once closed (or 4096 long), or near a marker that may come later:
# a window ending inside one, or holding one, flags nothing yet, so the rest waits.
_OPEN_VALUE = re.compile(
    # SQL IDENTIFIED BY / PASSWORD / SET PASSWORD ... = 'x, the quote not yet closed.
    r"(?i:identified[ \t]+(?:with[ \t]+\S{1,64}[ \t]+)?by[ \t]+(?:password[ \t]+)?"
    r"|(?<![\w-])(?:create|alter)[ \t]+(?:user|role|login)[ \t][^;\n]{0,256}?"
    r"(?<![\w-])password[ \t]+"
    r"|(?<![\w-])set[ \t]+password[ \t]+for[ \t][^=;\n]{0,256}=[ \t]*"
    r"(?:password[ \t]*\([ \t]*)?)"
    r"(['\"])(?:(?!\1)[^\\\n]|\\.|\1\1)*+\Z"
    # (An element named for a credential, still open: _open_element.)
    # An HTML row whose label cell names a credential, the value cell still open.
    r"|(?:(?i:pass\w*|pwd|secret\w*|token)|"
    + _CREDENTIAL_LABEL
    + r")\W{0,8}(?i:</t[dh]>\s*<td|</dt>\s*<dd)"
    r"(?:\s[^<>]{0,256})?>(?:\s|<[^<>]{0,256}>)*+[^\s<]*+\Z"
    # A JWK private member (d p q dp dq qi k): its "kty" may come after the window.
    # (also escaped inside a JSON string: {\"d\": \"...\"}).
    r"|(?:\\{0,7}[\"'](?:d|p|q|dp|dq|qi|k)\\{0,7}[\"']"
    r"|(?m:^)[ \t]*+(?:[-*][ \t]++)?(?:d|p|q|dp|dq|qi|k)"
    r"|[{,][ \t]*+(?:\r?\n[ \t]*+)?(?:d|p|q|dp|dq|qi|k))"
    r"[ \t]*+(?:\r?\n[ \t]*+)?:[ \t]*+(?:\r?\n[ \t]*+)?(?:\\{0,7}[\"'])?[A-Za-z0-9_-]{16}"
)


# An element named for a credential (CDATA included). It is open when no closing tag of its
# name follows it; if the last opener of a name is closed, so is every earlier one. Read
# from the openers and closers once: a body regex per opener was quadratic in openers.
_CRED_OPENER = re.compile(
    r"<([\w.:-]{0,64}?(?i:pass|pwd|secret|token|key|credential|auth)[\w.:-]{0,64})"
    r"(?:[ \t][^<>\n]{0,256})?>"
)
_CLOSER = re.compile(r"</([\w.:-]+)\s*>")


def _open_element(text: str) -> bool:
    last_open = {m[1]: m.end() for m in _CRED_OPENER.finditer(text)}
    if not last_open:
        return False
    last_close = {m[1]: m.start() for m in _CLOSER.finditer(text)}
    return any(last_close.get(name, -1) < end for name, end in last_open.items())


def _open_value(window: str) -> bool:
    # Also every reading the final check takes (JSON \u escapes, rendered Markdown and HTML),
    # or a value it finds only there streams first.
    readings = _readings(window)
    if any(c in window[1:] for c in "\\*_`<&~["):  # [1:]: the window opens with "<\n"
        readings += [fold(v) for v in _variants(window)]
    return any(_OPEN_VALUE.search(r) or _open_element(r) for r in readings)


def _readings(text: str) -> list[str]:
    """``text`` as the detectors read it: folded, HTML-decoded, percent-decoded, and with the
    JSON string escapes of a table quoted inside a string read as line breaks and tabs."""
    readings = [fold(text)]
    if "&" in readings[0]:
        readings.append(fold(_unescape(readings[0])))
    if "%" in readings[0]:
        readings.append(fold(unquote(readings[0])))
    if "\\" in readings[0]:
        escaped = readings[0].replace("\\r", "").replace("\\n", "\n")
        readings.append(escaped.replace("\\t", "\t"))
    return [box_ascii(r) for r in readings]


def _table_header(text: str) -> bool:
    """Whether a complete line of ``text`` heads a table with a credential column."""
    for reading in _readings(text):
        lines = reading.split("\n")
        if any(_credential_header(lines[i], lines[i + 1]) for i in range(len(lines) - 1)):
            return True
    return False


def _loose_header(line: str) -> bool:
    """Whether a line too long to read whole could head a table with a credential column: a
    table separator and a credential name anywhere in it (fail closed)."""
    return any(
        "[ RECORD " in r or any(c in r for c in "|,\t;") and _HEADER_LABEL.search(r) is not None
        for r in _readings(line)
    )


_TH = re.compile(r"<th(?:\s[^<>]{0,256})?>", re.IGNORECASE)
_TAGS = re.compile(r"<[^<>]{0,256}>")


def _html_header(text: str) -> bool:
    """Whether ``text`` has an HTML header cell naming a credential column, read loosely
    (fail closed): up to 300 characters after the <th>, tags dropped."""
    if not any(c in text for c in "<&%"):
        return False
    for reading in _readings(text):
        for m in _TH.finditer(reading):
            if _HEADER_LABEL.search(_TAGS.sub(" ", reading[m.end() : m.end() + 300])):
                return True
    return False


def _one_space(run: re.Match[str]) -> str:
    return "\n" if "\n" in run[0] or "\r" in run[0] else " "


def _context(text: str) -> str:
    """Released text as the next windows hold it: invisible characters dropped and whitespace
    runs collapsed. A run with a line break ("\n" or a lone "\r") stays "\n", so ^-anchored
    rules (reference definitions) see the same line starts as the final check, and a blank line
    stays one: backticks do not pair across it. Split at blank lines first, as an invisible
    character on a line makes it no blank one."""
    parts = _BLANK_LINE.split(text)
    parts = [_SPACES.sub(_one_space, p if p.isascii() else _visible(p)) for p in parts]
    return _SPACES.sub(lambda run: "\n\n" if "\n\n" in run[0] else run[0], "\n\n".join(parts))


# A CSS fetch (in a <style> body, say) is not held like a tag: escaped newlines, comments or
# slashes can pad its URL out of the window, so one sends the rest to the final check.
# So does any <style>: in <svg> or <math> its text is HTML-decoded, and "&#000...117;" (any
# number of zeros) pads the opener itself ("url(") apart, past what one window can decode.
# Python-Markdown drops the backslash of "url\(" in an attribute list.
_CSS_FETCH = re.compile(r"(?:url|image-set)\\*+\(|@import|<style", re.IGNORECASE)
# A URL that runs into another behind a "|", a mark or a character reference: whether a client ends
# the first there can hang on a table row, an opening mark or an open <a> any distance back
# (validators.urls._end_marks). Behind any other text ("?u=https://x") the window tells.
_JOINED_URL = re.compile(
    r"""START(?:(?!START|END)[^\x00-\x20<>"')\]])*+END(?:(?!START)[^\x00-\x20<>"')\]])*+START""".replace(
        "START", r"(?:https?://|www\.)"
    ).replace("END", r"(?:[|*_~^$]|==|\+\+|&#?\w{1,31};)"),
    re.IGNORECASE,
)
# A value-first name/value pair ("value": x, ..., "name": "DB_PASSWORD") is redacted only once
# its name arrives, which can be far past the window: a value key sends the rest to the final check.
_VALUE_KEY = re.compile(
    r"(?<![\w-])(?:parameter[_-]?)?value(\\{0,7}[\"'])?[ \t]*([:=])", re.IGNORECASE
)
# A quoted value attribute whose tag closes after it (<input name="items[]" value="a">): the
# unquoted-key rule's gap of fields cannot cross the ">", so no name can follow. Strings are
# read as that rule reads them (a backslash escapes a quote).
_SHUT_VALUE = re.compile(
    r"""[ \t]*(?:"(?:[^"\\\n]|\\.)*+"|'(?:[^'\\\n]|\\.)*+')"""
    r"""(?:\s++[\w-]++\s*+=\s*+(?:"[^"\n]*+"|'[^'\n]*+'))*+\s*+/?>"""
)


def _value_first(window: str) -> bool:
    """Whether ``window`` has a value key that a value-first name/value rule could still pair
    with a name past it. Read as the detectors read it: folded (a zero-width space or soft
    hyphen inside, fullwidth letters, quotes or colon), and HTML-decoded ("&#118;alue")."""
    readings = [fold(window)]
    if "&" in readings[0]:
        readings.append(fold(_unescape(readings[0])))
    if "%" in readings[0]:  # the secret rules also read percent-decoded windows ("%76alue")
        readings.append(fold(unquote(readings[0])))
    for text in readings:
        pos = 0
        while m := _VALUE_KEY.search(text, pos):
            shut = None if m[1] or m[2] != "=" else _SHUT_VALUE.match(text, m.end())
            if shut is None:
                return True
            pos = shut.end()  # the value keys inside this tag close at the same ">": linear
    return False


def unclosed(text: str, fence_open: bool) -> int:
    """Index in ``text`` of the earliest construct still open; ``len(text)`` if none."""
    cut = len(text)
    fences = text.count(FENCE)
    if fences % 2 != fence_open:  # odd overall: the last fence opened a block
        cut = text.rfind(FENCE) if fences else 0
    i = text.find("<")
    while i != -1 and i < cut:
        end = _tag_end(text, i)
        # A "<" inside the span is held too: _tag_end's quote model is not a browser's
        # ("<'" is text there), so a fake tag must not swallow the start of a real one.
        if end == -1 or text.find("<", i + 1, end) != -1:
            cut = i
            break
        # Resume after this tag: a "<" inside it is part of it, and rescanning each one is
        # quadratic in a run of "<" (CPU on every streamed chunk).
        i = text.find("<", end + 1)
    # Brackets pair as in cmark: an image inside alt text is still an image, so the outer
    # "![" of "![![b](c)](d" is open until its own destination closes. Escaped and code-span
    # brackets count here too, which can only hold more.
    openers: list[int] = []  # cut index of each unmatched "[" ("!" for an image)
    pos = 0
    while (m := _BRACKET.search(text, pos, cut)) is not None:
        pos = m.end()
        if m[0] != "]":
            openers.append(m.start())
            continue
        opener = openers.pop() if openers else -1
        image = opener != -1 and text[opener] == "!"
        if text.startswith("(", pos):
            end = _dest_end(text, pos, cut)
            if end == -1:  # held from the earliest "[" still open (the "]" if none)
                return openers[0] if openers else (opener if opener != -1 else m.start())
            # cmark reads "(not a link)" as no destination at all, so "![r](not a link)" is
            # a reference image: held like one. A "![" inside such a link's "(...)" may be.
            if not _INLINE.fullmatch(text, pos, end + 1) and (image or "![" in text[pos:end]):
                return _held(text, openers, opener if image else text.index("![", pos))
            pos = end + 1  # a "[" or "]" in the destination is not a bracket
        # A reference image (![a] or ![a][b]) fetches a URL defined anywhere in the answer,
        # before or after it, which no window can see: held to the final check. A "]" at
        # the end may still get its "(".
        elif opener != -1 and (image or pos == len(text)):
            return _held(text, openers, opener)
    return _held(text, openers, cut)


def _held(text: str, openers: list[int], cut: int) -> int:
    """The earliest open image, or plain "[" with no "]" after it, else ``cut``. A plain "["
    with a later "]" (a stray one in code, say) is released: a "](" is held from its "]"."""
    last = text.rfind("]")
    return next((o for o in openers if o > last or text[o] == "!"), cut)


_BRACKET = re.compile(r"!?\[|\]")
_TICKS = re.compile("`+")


# A table's delimiter row ("|---|:-:|"), its line end included in the search.
_DELIM_LINE = re.compile(r"(?:^|(?<=\r))(?=[^\r\n|]*\|)[ \t>|:-]++(?=[\r\n])", re.MULTILINE)


def _one_pairing(text: str, start: int, end: int, cells: bool = True) -> bool:
    """Whether every reading pairs the backtick runs of text[start:end] alike: no backslash may
    escape a backtick, and no paragraph may end in it, nor a table cell (``cells``: whether it
    may be in a table), as written or with its string escapes decoded."""
    span = text[start:end]
    return "\\`" not in span and not any(
        _BLANK_LINE.search(r) or any(cells or m[0] != "|" for m in _SPAN_BREAK.finditer(r))
        for r in (span, *_string_levels(span))
    )


_LINE_REST = re.compile(r"[ \t]*+[\r\n]")


def _fenced(text: str, start: int, end: int, size: int) -> bool:
    """Whether text[start:end], from one run of ``size`` backticks to the next, is a code fence:
    both runs start a line and nothing follows the closer on its own. ``text`` starts one."""
    if size < 3 or not _LINE_REST.match(text, end):
        return False
    for at in (start, end - size):
        while at and text[at - 1] in " \t":
            at -= 1
        if at and text[at - 1] not in "\r\n":
            return False
    return True


def _code_cut(text: str, limit: int) -> int:
    """``limit``, or the start of an earlier code span that ends past it or may still open:
    a backtick run pairs with a later one of its length in the paragraph, however far, and a
    check then reads through both. ``text`` starts outside a span. Runs that readings may
    pair differently (_one_pairing) are held until the paragraph ends. Linear: each run is
    popped once, and the spans read do not overlap.
    shortcut: rendering._rendered's _SPAN_BREAK reading pairs runs across a blank line, which
    no client does, and ends a cell at any "|". Following it would buffer every answer with a
    stray backtick or a shell pipe in a code span, so such a pair is left to the final check,
    unless the "|" is in a table: after another on its line, or below a delimiter row."""
    start = 0
    for blank in _BLANK_LINE.finditer(text):
        start = blank.end()  # no span crosses one: only the last paragraph can be open
    runs = [m.span() for m in _TICKS.finditer(text, start)]
    later: dict[int, list[int]] = {}  # length -> starts, the next one last
    for a, b in reversed(runs):
        later.setdefault(b - a, []).append(a)
    pos = start
    row = table = False  # whether a "|" is before the run on its line, a delimiter row above
    for a, b in runs:
        if a >= limit:
            break
        if a < pos:  # inside the last span
            continue
        line = max(text.rfind("\n", pos, a), text.rfind("\r", pos, a))
        row = text.find("|", max(line, pos), a) != -1 or (row and line == -1)
        table = table or _DELIM_LINE.search(text, pos, a) is not None
        same = later[b - a]
        while same and same[-1] <= a:
            same.pop()
        pos = same[-1] + b - a if same else len(text) + 1
        fenced = _fenced(text, a, pos, b - a)
        a -= text[a - 1 : a] == "\\"  # a backslash before it stays with it
        if pos > limit or not (fenced or _one_pairing(text, a, pos, row or table)):
            return a
    return limit


# Where a bidi client starts a new line (validators.bidi splits its text there too).
_LINE_END = re.compile("[\n\r\u2029\x1c-\x1e\x85]")


def _bidi_cut(text: str, mask: bytearray) -> int:
    """Start of the last, unfinished line of ``text`` if a bidi client may reorder it, else
    ``len(text)``: digits after right-to-left letters show before them, right after what stands
    before the letters, however many there are. A line end in markup (``mask``) or in a code
    span ends no line.
    shortcut: each line is read on its own; a protected string whose halves meet only over a
    line end once both lines are reordered is left to the final check."""
    if text.isascii() and "&" not in text and "\\" not in text:
        return len(text)
    ends = [m.end() for m in _LINE_END.finditer(text) if not mask[m.start()]]
    # The last 8 are tried (each reads the text once), then all of it counts as one line.
    line = next((e for e in ends[:-9:-1] if _code_cut(text, e) == e), 0)
    last = text[line:]
    levels = [last, *_string_levels(last)]
    return line if any(_bidi_rtl(r) for x in levels for r in (x, _unescape(x))) else len(text)


# cmark: spaces and tabs, with at most one line end. Possessive, so a failed match cannot
# retry each split of a long space run (polynomial backtracking, on every streamed chunk).
_WS = r"[ \t]*+(?:(?:\r\n|\r|\n)[ \t]*+)?+"
# A pointy destination ("<...>", escapes skipped), unclosed if group 1 did not match.
_POINTY = re.compile(rf"\({_WS}<(?:\\.|[^\\>])*(>)?", re.DOTALL)
# "(destination title)" as cmark accepts it for an inline link. A title over a line end is
# refused (cmark takes one if no line is blank), which only holds more.
_INLINE = re.compile(
    rf"\({_WS}(?:(?:<(?:\\.|[^<>\\\r\n])*>|(?!<)"
    + _parens(r"\\[^\x00-\x20\x7f]|[^()\\\x00-\x20\x7f]")
    + rf")(?:(?=[ \t\r\n]){_WS}"
    + r"""(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\((?:\\.|[^()\\\r\n])*\)))?)?"""
    + rf"{_WS}\)"
)
_PAREN = re.compile(r"\\.|[()]", re.DOTALL)


def _dest_end(text: str, start: int, stop: int) -> int:
    """Index of the ")" that ends the inline link whose "(" is at ``start``, as cmark reads
    it: parentheses nest and escaped ones do not count (as in _MD_DEST), nor do any in a
    pointy destination. -1 while it is still open before ``stop``."""
    pos = start + 1
    if m := _POINTY.match(text, start, stop):
        if m[1] is None:
            return -1
        pos = m.end()
    depth = 0
    for m in _PAREN.finditer(text, pos, stop):
        if m[0] == "(":
            depth += 1
        elif m[0] == ")":
            if not depth:
                return m.start()
            depth -= 1
    return -1


# A tag as the HTML tokenizer reads it: a quote opens a value only right after "=" (elsewhere
# it is part of a name or unquoted value), and an unclosed one runs to the end of the text.
# The match stops only at the ">" that ends the tag, or at the end of the text.
_TAG_OPEN = re.compile(
    r"""<[^\t\n\f\r />]*(?:[\t\n\f\r /]+|[^\t\n\f\r />][^\t\n\f\r />=]*"""
    r"""(?:[\t\n\f\r ]*=[\t\n\f\r ]*(?:"[^"]*"?|'[^']*'?|[^\t\n\f\r >]*))?)*"""
)


def _tag_end(text: str, start: int) -> int:
    """The ``>`` that ends the tag opened at ``start``, skipping quoted attribute values."""
    end = _TAG_OPEN.match(text, start).end()  # type: ignore[union-attr]
    return end if end < len(text) else -1


def _unseen(ch: str, gap: bool) -> tuple[bool, bool]:
    """Whether ``ch`` folds to nothing the validators read, and whether what follows it comes
    after whitespace (``gap``: whether ``ch`` does). That is whitespace, a character fold()
    drops (zero-width, variation selector, tag), a combining mark on whitespace, or a spacing
    accent that folds to a space plus a mark ("´", "‾").

    Counted as the validators read text: ProtectedStringValidator ignores whitespace and the
    marks on it, and the detectors run on fold(), so "A" and "B" 100 spaces, zero-width spaces
    or acute accents apart still match "AB", and that padding must not push "A" out of the
    window.
    """
    seen = False
    for f in ch if ch.isascii() else _fold_char(ch):
        skip, gap = _skips(f, gap)
        seen = seen or not skip
    return not seen, gap


def _shown(text: str, gap: bool) -> tuple[list[int], bool]:
    """Indexes in ``text`` of the characters that count toward the window, and _unseen's
    ``gap`` after it: letters and digits as fold() reads them. Those are all that every check
    keeps: the secret scan drops combining marks and control characters, and a protected
    token is matched with everything else dropped (validators.readings._bare)."""
    at = []
    for i, ch in enumerate(text):
        if ch.isascii():  # folds to itself
            gap, seen = ch.isspace(), ch.isalnum()
        else:
            unseen, gap = _unseen(ch, gap)
            seen = not unseen and any(map(str.isalnum, fold(ch)))
        if seen:
            at.append(i)
    return at, gap


def _all_unseen(text: str) -> bool:
    gap = True  # where a reference sits is not tracked: a mark counts as on whitespace
    for ch in text:
        unseen, gap = _unseen(ch, gap)
        if not unseen:
            return False
    return True


_PUNCTUATION = frozenset(string.punctuation)


def _visible(text: str) -> str:
    """``text`` with what _unseen skips dropped; whitespace kept, and a space for a character
    that ends on whitespace ("´"), so runs still collapse. One is kept after punctuation, or
    dropping it could make markup ("`\u200b`" is not "``", nor "<\u200bb>" a tag)."""
    out = [""]
    gap = False
    for ch in text:
        unseen, gap = _unseen(ch, gap)
        if not unseen or ch.isspace() or (not gap and out[-1] in _PUNCTUATION):
            out.append(ch)
        elif gap:
            out.append(" ")
    return "".join(out)


# A character reference as html.unescape() reads it.
_CHAR_REF = re.compile(r"&(?:#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)")


def _ref_padding(text: str) -> bool:
    """Whether ``text`` has a character reference a client shows as nothing or whitespace
    ("&#8203;", "&nbsp;"), or one padded with zeros ("&#000...51;" is "3"). Each counts as
    several visible characters here but one or none on screen, so a run of them could push
    the start of a secret out of the window."""
    return "&" in text and any(
        (ref.startswith("&#") and len(ref) > len("&#1114111;"))
        or _all_unseen(_unescape(ref))  # unchanged (not a reference): keeps its "&"
        for ref in _CHAR_REF.findall(text)
    )


# Markup a reading of the output checks may drop (validators._readings): a backslash escape
# (markdown, or JSON/repr, any number of levels), a markdown marker, a character reference,
# a reference link's label, and what a URL or form reading (validators._percent_views) may
# decode to whitespace: every "%" with the hex digits and "%" after it ("%2520", or "%%320"
# a round later, "%u0020"), and every "+". All of them, not only the lines _hides_text picks,
# so this holds however _percent_views chooses its lines.
_PCT = r"%[%0-9A-Fa-fuU]*"
_DROPPED = re.compile(
    r"\\+(?:[xX][0-9a-fA-F]{0,2}|u[0-9a-fA-F]{0,4}|U[0-9a-fA-F]{0,8}|N\{[^}]{0,99}\}?|[0-7]{1,3}|.)?"
    rf"|\]\[[^\]]*\]?|[*~_`\[\]+]|{_PCT}|" + _CHAR_REF.pattern,
    re.DOTALL,
)
# A URL reading then HTML-decodes what it decoded, so a %-encoded "&" ("%26", "%2526",
# "%u0026") starts a character reference: "%26nbsp%3B" is a space, "%26#000...8203;" nothing.
# Masked from it to the next whitespace or raw "&" (a reference's name and any zeros).
_PCT_RUN = re.compile(_PCT)
_REF_REST = re.compile(r"[^\s&]*+")
# "<!--", "<![CDATA[", "<?" and "<!x" (validators._MD_HIDDEN): shown as nothing to the closer.
_HIDDEN_HTML = (("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>"), ("<!", ">"))
# Where a reading may see a tag (validators._MD_TAG, _LAX_TAG: a letter after "<"); "</" with
# anything after it is read as one too, which only masks more.
_TAG_START = re.compile(r"<[/A-Za-z]")
# An end tag every reading takes: a line break or an attribute in it, or a backslash before
# it, makes it text to some.
_END_TAG = re.compile(r"</[A-Za-z][A-Za-z0-9-]*[ \t]*>")
# What a decoding can make that a rendered reading then reads as markup: a string escape any
# of these ("\u003c!--" is a comment once decoded), a character reference (decoded after
# rendering, before links are read) a bracket, parenthesis or "!" ("&#91;" opens alt text).
_LEVEL_MARKUP = (*"<>[]()!&`*~_\\%+", "\\`")
_REF_MARKUP = "[]()!"


def _more(decoded: str, text: str, chars: Iterable[str]) -> bool:
    return any(decoded.count(c) > text.count(c) for c in chars)


def _decodes_to_markup(text: str) -> bool:
    """Whether a string-escape decoding the output checks read makes markup that ``text`` does
    not have raw, which _markup cannot place (character references: see _ref_brackets)."""
    return "\\" in text and any(
        _more(level, text, _LEVEL_MARKUP)
        or _SEQUENCE.search(level) is not None
        or ("&" in level and _more(_unescape(level), text, _REF_MARKUP))
        for level in _string_levels(text)
    )


def _ref_brackets(text: str) -> str:
    """``text`` with each character reference that decodes to a bracket, parenthesis or "!"
    replaced by what it decodes to, padded with spaces to the reference's length, so positions
    stay: "]" and "!" at its end (a "(" or "[" may follow), else at its start. A reading
    decodes references before it pairs brackets (validators._readings)."""

    def decoded(ref: re.Match[str]) -> str:
        d = _unescape(ref[0])
        if not any(c in d for c in _REF_MARKUP):
            return ref[0]
        return d.rjust(len(ref[0])) if d[-1] in "]!" else d.ljust(len(ref[0]))

    return _CHAR_REF.sub(decoded, text) if "&" in text else text


def _has_bracket(text: str, start: int, end: int) -> bool:
    return text.find("[", start, end) != -1 or text.find("]", start, end) != -1


def _pairs_out(text: str, start: int, end: int) -> bool:
    """Whether a bracket in the tag text[start:end] may pair with one outside it once a
    reading drops the tag. Not when they balance among themselves with no "](" (a link
    destination that may run past the tag): ``Promise<string[]>``, ``name="items[]"``. A "<"
    or "\\" inside may make a reading cut the tag elsewhere or skip a bracket: not trusted."""
    if not _has_bracket(text, start, end):
        return False
    if text.find("<", start + 1, end) != -1 or text.find("\\", start, end) != -1:
        return True
    if text.find("](", start, end) != -1:
        return True
    depth = 0
    for m in _BRACKET.finditer(text, start, end):
        depth += -1 if m[0] == "]" else 1
        if depth < 0:
            return True
    return depth != 0


def _splits_code(text: str, start: int, end: int) -> bool:
    """Whether only one end of the element text[start:end] may sit in a code span, where it is
    no tag. Not when its backtick runs pair among themselves."""
    runs = _TICKS.findall(text, start, end)
    return bool(runs) and (
        len(runs) % 2 == 1 or len(set(runs)) > 1 or not _one_pairing(text, start, end)
    )


def _markup(text: str) -> bytearray | None:
    """1 for each character of ``text`` that some reading of the output checks may drop: tags,
    comments, the content of an element that may hide it (any with an attribute, as
    _rendered's widest reading, and tables, whose text is moved), the text of every link and
    image (a reading drops an image's alt, and markup can make a link's "[" an image's),
    link destinations, escapes, character references, markdown markers and %XX and "+".
    Unclosed, it runs to the end. Wider than any one reading, which only holds more.

    None (buffer the rest) where a reading may pair brackets or backticks other than the raw
    text does: one in a tag, comment or hidden element, or one a decoding makes. Also where
    readings may end a hidden element at different end tags (_END_TAG), and at a
    terminal escape, raw or decoded: the secret scan drops the text in it (redact.fold).
    Linear: each "<" and bracket is read once, and each outermost bracket pair masked once."""
    if _SEQUENCE.search(text) or _decodes_to_markup(text):
        return None
    mask = bytearray(len(text))
    for m in _DROPPED.finditer(text):
        mask[m.start() : m.end()] = b"\x01" * (m.end() - m.start())
    done = 0  # end of the last such reference: each character is masked once (linear)
    for m in _PCT_RUN.finditer(text) if "%" in text else ():
        rounds = _pct_rounds(m[0])
        if any(map(_SEQUENCE.search, rounds)):
            return None
        if m.start() >= done and any("&" in r for r in rounds):
            done = _REF_REST.match(text, m.end()).end()  # type: ignore[union-attr]
            mask[m.start() : done] = b"\x01" * (done - m.start())
    raw, text = text, _ref_brackets(text)
    if len(text) != len(raw):  # a reference decoded longer than itself: not placeable
        return None
    hidden, depth, hidden_name, i = (
        -1,
        0,
        "",
        text.find("<"),
    )  # start of the open hiding element, if any
    while i != -1:
        opener = next((o for o in _HIDDEN_HTML if text.startswith(o[0], i)), None)
        if opener is None and not _TAG_START.match(text, i):
            i = text.find("<", i + 1)  # "a < b", "Vec<[u8; 32]>": no reading has a tag there
            continue
        if opener is not None:
            end = text.find(opener[1], i + 2)
            end = len(text) if end == -1 else end + len(opener[1])
            tag = text[i:end]
        else:
            end_at = _tag_end(text, i)
            end = len(text) if end_at == -1 else end_at + 1
            tag = text[i:end]
            name = nm[1].lower() if (nm := _TAG_NAME.match(tag)) else ""
            if hidden == -1:
                if (
                    tag[1:2] != "/"
                    and name not in _VOID_TAGS
                    and (name == "table" or _hides(tag, name, 2))
                ):
                    hidden, depth, hidden_name = i, 1, name
            elif name == hidden_name and end_at != -1:
                if tag[1:2] == "/" and (text[i - 1] == "\\" or not _END_TAG.fullmatch(tag)):
                    return None  # a reading that takes it as text hides more than this
                depth += -1 if tag[1:2] == "/" else 1
                if not depth:
                    if _has_bracket(text, hidden, end) or _splits_code(text, hidden, end):
                        return None
                    mask[hidden:end] = b"\x01" * (end - hidden)
                    hidden = -1
        if end < len(text) and "`" in tag:
            return None
        if hidden == -1:
            if _pairs_out(text, i, end):
                return None
            mask[i:end] = b"\x01" * (end - i)
        i = text.find("<", end)
    if hidden != -1:
        if _has_bracket(text, hidden, len(text)):
            return None
        mask[hidden:] = b"\x01" * (len(text) - hidden)
    # Brackets pair as validators._link_texts reads them, innermost first (a stack); "](...)"
    # skips its destination, as in unclosed().
    openers: list[int] = []
    pos = 0
    while (br := _BRACKET.search(text, pos)) is not None:
        pos = br.end()
        if br[0] != "]":
            openers.append(br.start())
            continue
        if openers:
            start = openers.pop()
            if not openers:  # an outermost pair: masked once, so nesting stays linear
                mask[start:pos] = b"\x01" * (pos - start)
        if text.startswith("(", pos):
            end = _dest_end(text, pos, len(text))
            end = len(text) if end == -1 else end + 1
            mask[br.start() : end] = b"\x01" * (end - br.start())
            pos = end
    if openers:  # a "]" still to come may close it: what follows may yet be alt text
        mask[openers[0] :] = b"\x01" * (len(text) - openers[0])
    return mask


class Holdback:
    def __init__(self, guard: OutputGuard, hold: int) -> None:
        self._guard = guard
        self._hold = hold
        self._cap = 8 * hold
        self._sent: list[str] = []
        self._tail = ""  # the end of the released text: context for the window check
        self._pending = ""  # received, not released, bounded by the cap
        # Where each visible character of the stream is (absolute index), and where _pending
        # starts: kept as text arrives, so invisible padding is not rescanned on every feed.
        self._seen: list[int] = []
        self._base = 0
        self._gap = False  # the text so far ends on whitespace (see _unseen)
        # Checks run once per step of visible text, not per chunk: each reads a window of
        # ~3 * hold, so one per hold // 4 keeps a stream's guard work O(N) at any hold.
        # Longer windows wait longer (see feed).
        self._step = min(hold, max(64, hold // 4))
        self._count = 0  # visible characters received
        self._next = 0  # _count at which the next check runs
        self._overflow: list[str] = []  # once buffering: everything else, unjoined
        self._fence_open = False  # whether the released text ends inside a code fence
        self._line = ""  # released text after the last line read for a table header
        self._lists = any(
            getattr(v, "markdown_renderer", "") == "python-markdown" for v in guard.validators
        )
        self._brace = False  # whether the released part of the last line holds a "{"
        self.buffering = False

    def feed(self, piece: str) -> str:
        """Add model text; return what may be released now (possibly empty)."""
        if self.buffering:
            self._overflow.append(piece)
            return ""
        start = self._base + len(self._pending)
        self._pending += piece
        if len(self._pending) > self._cap:
            self.buffering = True
            return ""
        new, self._gap = _shown(piece, self._gap)
        self._seen += [start + i for i in new]
        self._count += len(new)
        # Holding on is always safe: released or stalled, the next check waits for a step more
        # visible text, so padding and per-token chunks never rescan the window each time.
        if len(self._seen) <= self._hold or self._count < self._next:
            return ""
        # A window long with markup or padding waits longer: at most 16 window characters
        # checked per visible character received, so guard work stays O(N) whatever the text.
        window_len = len(self._tail) + len(self._pending)
        self._next = self._count + max(self._step, window_len // 16)
        # Counted as the checks read the text: markup a reading drops (a long empty tag between
        # two parts of a secret, say) is no context, or the window would hold only part of it.
        # The tail starts outside markup (see below), so it is read the same way here.
        mask = _markup(self._tail + self._pending)
        if mask is None:  # read in a way _markup does not model: the final check decides
            self.buffering = True
            return ""
        at = len(self._tail) - self._base
        # Nor does text after a backtick that may still open a span: it may join what is before.
        end = self._base + _code_cut(self._pending, len(self._pending) - 1)
        shown = [p for p in self._seen if p < end and not mask[at + p]]
        behind = shown[-self._hold - 1] + 1 - self._base if len(shown) > self._hold else 0
        limit = min(
            behind,
            unclosed(self._pending, self._fence_open),
            _bidi_cut(self._pending, mask[len(self._tail) :]),
        )
        if self._lists:
            # A Python-Markdown attribute list runs from a line's first "{" to its last "}", and
            # sets something only with a "=": such a line is not split after the "{" (a line with
            # no "=" yet is, or one-line JSON would never stream).
            flat = _list_lines(self._pending)
            if self._brace and "=" in flat.partition("\n")[0]:
                self.buffering = True
                return ""
            brace = flat.find("{", flat.rfind("\n", 0, limit) + 1, limit)
            if brace != -1 and ("\n" in flat[limit:] or "=" in flat[brace:]):
                limit = brace
        while limit > 0 and self._pending[limit - 1] in "`\\":
            limit -= 1  # never split a fence, so fence parity stays countable, nor "\" and "`"
        limit = _code_cut(self._pending, limit)
        if limit <= 0:
            return ""
        # A window can start inside a code fence, and the tail's spaces are collapsed, so its
        # fences are not the client's: the "<" line first makes the output checks read every
        # fence body as text (validators._outside_fences). The final check reads them.
        window = "<\n" + self._tail + self._pending
        checked = self._guard.process(window)
        if (
            not checked.allowed
            or checked.violations
            or checked.text != window
            or _CSS_FETCH.search(css_decoded(window))
            or _JOINED_URL.search(window)
            or _value_first(window)
            or _open_value(window)
            or _ref_padding(window)
        ):
            self.buffering = True  # something to redact or block: the final check decides
            return ""
        # A credential column's header names the values in every row below it, however far (the
        # window soon drops it, and its spaces are collapsed): from the text that completes one,
        # the answer waits for the final check. Before that text is released: a header wider
        # than the window (psql's record rule) may end in the same step as its first rows. A "|"
        # line is read with the next one (a Markdown delimiter row), so the last complete one
        # is kept a line longer. Of a line too long to carry only the last 8192 characters are
        # kept; one that could head a table (a separator and a credential name) holds the rest.
        out = self._pending[:limit]
        lines = (self._line + out).split("\n")
        done = len(lines) - (2 if len(lines) > 1 and "|" in box_ascii(lines[-2]) else 1)
        line = "\n".join(lines[done:])
        if _table_header(self._line + out) or (len(line) > 8192 and _loose_header(lines[-1])):
            self.buffering = True
            return ""
        self._line = line[-8192:]
        if self._lists:
            _, newline, last = _list_lines(out).rpartition("\n")
            self._brace = "{" in last or (self._brace and not newline)
        self._pending = self._pending[limit:]
        self._base += limit
        del self._seen[: bisect_left(self._seen, self._base)]
        self._sent.append(out)
        # Cut to start at the 2 * hold-th character from the end that no reading drops: markup
        # does not crowd the context out, and the cut is never inside markup. Released text ends
        # outside markup (it ends after a shown character). Nor is it inside a code span, whose
        # closer alone would pair with the next backtick: such a span is kept whole (in a
        # paragraph that has ended, which nothing to come pairs with, only if it fits).
        tail = _context(self._tail + out)
        mask = _markup(tail)
        keep = [i for i in _shown(tail, False)[0] if not (mask and mask[i])]
        cut = keep[-2 * self._hold] if len(keep) >= 2 * self._hold else 0
        if cut and "`" in tail:
            blank = _BLANK_LINE.search(tail, cut)
            start = _code_cut(tail[: blank.start()] if blank else tail, cut)
            if not blank or len(tail) - start <= self._cap:
                cut = start
        # Markup-heavy (the context would cost too much CPU), or read in a way _markup does
        # not model (collapsing spaces can join a "\" to what follows): buffer the rest.
        if mask is None or len(tail) - cut > self._cap:
            self.buffering = True
        self._tail = tail[cut:]
        if _html_header(self._tail):  # an HTML <th> row: the same, and its cells span lines
            self.buffering = True
        self._fence_open ^= out.count(FENCE) % 2 == 1
        return out

    @property
    def released(self) -> str:
        return "".join(self._sent)

    @property
    def text(self) -> str:
        return self.released + self._pending + "".join(self._overflow)
