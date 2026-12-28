"""Readings of a text: every way a client may show it, scanned by the leak checks."""

from __future__ import annotations

import re
import threading
import unicodedata
from collections.abc import Callable

from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.redact import shared_lines
from agentsec.middleware.validators.base import Violation
from agentsec.middleware.validators.bidi import _bidi_rtl, _bidi_shown
from agentsec.middleware.validators.decoding import (
    _MIDDLE_READ_BUDGET,
    _percent_view,
    _string_levels,
    _unescape,
)
from agentsec.middleware.validators.markdown import (
    _BLANK_LINE,
    _MD_ESCAPE,
    _MD_UNESCAPE,
    _SPAN_BREAK,
    _link_texts,
)
from agentsec.middleware.validators.rendering import _drop_underscores, _fostered, _rendered


def _readings(text: str, foster: bool = True) -> list[str]:
    """The decoded and rendered readings of ``text`` (see _also_decoded). ``foster``: also of its
    fostered layout, read once: a table tag that removing another one builds is text."""
    decoded: list[str] = []
    if foster and "<" in text and (fostered := _fostered(text)) != text:
        # "123-45-<table><td>x</td>6789</table>"
        decoded += [fostered, *_readings(fostered, foster=False)]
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
        shown
        for r in dict.fromkeys((text, *decoded))
        if _bidi_rtl("".join(set(r)))  # any one character makes it so
        for shown in _bidi_shown(r)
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
    with shared_lines():  # the readings share most of their lines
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
