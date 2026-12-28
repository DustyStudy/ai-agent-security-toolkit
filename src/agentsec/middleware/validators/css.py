"""CSS syntax: comments, strings, url() and escapes, as a browser reads them."""

from __future__ import annotations

import bisect
import re

from agentsec import rules
from agentsec.middleware.validators.decoding import _unescape

_RULES = rules.load("detection", "validators")


# A quoted url() value is read whole (an unclosed one to the end), so a leading space or tab
# inside the quotes, which the URL parser strips, does not hide it. An unquoted one ends only
# at CSS whitespace: "//ok.com\xa0@evil.com" is one value, with host evil.com.
# These run on _css_unescape output, where an escaped quote, parenthesis, backslash or space
# is still escaped ("\'"): it is a character of the value, not its end. _css_value decodes.
_CSS_URL = _RULES.compile("css_url")
# The string an @import names, read where _css_gap_end says the gap after the keyword ends.
_CSS_IMPORT_STRING = _RULES.compile("css_import_string")
_CSS_WS = _RULES.compile("css_ws")
# An unclosed comment runs to the end; one lazy scan per comment keeps a scan linear.
_CSS_COMMENT = r"/\*[\s\S]*?(?:\*/|\Z)"
# image-set("a.png" 1x, ...) takes bare strings as well as url(); -webkit- included. A string
# written elsewhere reaches it too (a custom property, @property, @function, a var() fallback),
# so in text that holds one every quoted string counts. Quotes are not paired: the text after
# each one is read to the next of its kind, and also to the first character that may end the
# attribute or element around a string left open, past an escaped one or not.
_CSS_QUOTED = [re.compile(rf"(?<={q})(?:\\.|[^{q}\\])++", re.DOTALL) for q in "\"'"]
_CSS_LEFT_OPEN = (
    re.compile(r"""[^"'<>]*+"""),
    re.compile(r"""(?:\\.|[^"'<>\\])*+""", re.DOTALL),
)
_CSS_STRING = _RULES.compile("css_string")
_CSS_SYNTAX = "\"'()\\ \t\n\r\f"  # kept escaped by _css_unescape
_CSS_KEPT = _RULES.compile("css_kept")
_CSS_NEWLINE = _RULES.compile("css_newline")
_CSS_ESCAPE = _RULES.compile("css_escape")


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


def _css_image_strings(css: str) -> list[str]:
    """Every string an image-set() in ``css`` may fetch, still escaped."""
    if "image-set(" not in css.lower():
        return []
    found: list[str] = []
    for quoted in _CSS_QUOTED:
        for m in quoted.finditer(css):
            found.append(m[0])
            found += [left.group() for p in _CSS_LEFT_OPEN if (left := p.match(m[0]))]
    return found


def css_decoded(text: str) -> str:
    """Text as CSS reads it: HTML-decoded (style attributes), then CSS-decoded."""
    return _css_unescape(_unescape(text))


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
