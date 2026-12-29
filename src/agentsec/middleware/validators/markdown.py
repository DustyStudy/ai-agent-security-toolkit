"""Markdown structure: link destinations, code spans, images, fences."""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator

from agentsec import rules
from agentsec.middleware.validators.decoding import _unescape

_RULES = rules.load("detection", "validators")


# After an image's closing "]": an inline destination, or a reference label. Reference
# labels cannot contain brackets; their length is not capped, as cmark caps it at 999
# characters and Python-Markdown and markdown-it do not.
# A destination ends where CommonMark ends it, or the host is judged from a prefix: a pointy
# one ("<...>", group 1) holds spaces and ends at the first unescaped ">"; a bare one (group
# 2) ends only at an ASCII space or control, so NBSP and U+3000 are part of it, and a
# backslash escape ("\)", "\@", "\>") is a character, not an end. markdown-it reads any
# character but a space after a backslash so, a tab or line end too (_ESCAPED).
# Reads must not overlap, or one per "]" is quadratic (a long run of "![]("). So the scheme
# part and the path stop at a bracket (escaped or not), and only the authority, from the
# first "/" to the next unescaped "/", "?", "#" or ")", reads through brackets: there a "]"
# can be userinfo ("https://ok.com]@evil.com") or an IPv6 host, so the whole host is always
# read. Two authorities never overlap, because each one ends at the next "/".
# A bare destination also holds balanced parentheses, nested up to 32 deep as in cmark and
# markdown-it, so "https://ok.com:(a)@evil.com" is read whole. When a "(" is left open
# (unbalanced, or a bracket inside the pair), _md_dest reads again with _MD_DEST_LOOSE, which
# runs to the first ")". That can be a prefix, so _paren_dests also reads every destination
# with a pair in it whole.
def _parens(atom: str, depth: int = 32) -> str:
    """Any run of ``atom`` (which matches no parenthesis) and balanced pairs around such runs."""
    inner = atom
    for _ in range(depth):
        inner = rf"{atom}|\((?:{inner})*\)"
    return f"(?:{inner})*"


parens = _parens


# After an escaped line end, the quote markers and indent of the next line are not in the URL.
_ESCAPED_EOL = r"(?:\r\n|[\r\n])[ \t>]*+"
_ESCAPED = rf"\\(?:{_ESCAPED_EOL}|[^ \r\n])"
_ESCAPED_NO_BRACKET = rf"\\(?:{_ESCAPED_EOL}|[^ \r\n\[\]])"
_MD_POINTY = rf"\(\s*(?:<((?:\\(?:{_ESCAPED_EOL}|[^\r\n])|[^<>\n\\])*)>"
_MD_DEST = re.compile(
    rf"{_MD_POINTY}|<?("
    + _parens(_ESCAPED_NO_BRACKET + r"|[^()\x00-\x20\x7f\[\]/\\]")
    + "(?:/+"
    + _parens(_ESCAPED + r"|[^()/?#\x00-\x20\x7f\\]")
    + ")?"
    + _parens(_ESCAPED_NO_BRACKET + r"|[^()\x00-\x20\x7f\[\]\\]")
    + "))"
)
_MD_DEST_LOOSE = re.compile(
    rf"{_MD_POINTY}|<?((?:{_ESCAPED_NO_BRACKET}|[^)\x00-\x20\x7f\[\]/\\])*"
    rf"(?:/+(?:{_ESCAPED}|[^/?#)\x00-\x20\x7f\\])*)?"
    rf"(?:{_ESCAPED_NO_BRACKET}|[^)\x00-\x20\x7f\[\]\\])*))"
)
# A link shows its text: "[text](destination title)" (group 2), "[text][label]" (group 3),
# "[text][]" or "[text]" when the label is defined. An image ("![alt](...)") shows its alt
# text at most (nothing once loaded, or a pixel), so its "!" goes too. A definition of a web
# address shows nothing: matched first, with no group, so "[the token]: https://x" stays as is.
_MD_LINK = re.compile(
    r"(?m:^)[ \t>]*+\[[^\[\]]*+\]:[ \t]*+<?(?i:https?)://|!?\[([^\[\]]*+)\](?:(\(\s*+(?:<[^<>\n]*+>|"
    + _parens(r"\\[^\x00-\x20\x7f]|[^()\\\x00-\x20\x7f]")
    + r""")(?:\s++(?:"[^"\n]*+"|'[^'\n]*+'|\([^()\n]*+\)))?\s*+\))|\[([^\[\]]*+)\])?"""
)
_MD_DEFINED = _RULES.compile("md_defined")


def _link_texts(text: str, alt: bool = True) -> str:
    """Links replaced by their text, images by their alt text (or by nothing, ``alt=False``:
    a loaded image shows none). Other brackets stay: "[REDACTED:kind]" shows as is."""
    labels = {" ".join(m[1].split()).casefold() for m in _MD_DEFINED.finditer(text)}

    def shown(m: re.Match[str]) -> str:
        if m[1] is None:
            return m[0]
        label = m[3] or m[1]
        if not (m[2] or " ".join(label.split()).casefold() in labels):
            return m[0]
        return m[1] if alt or m[0][0] != "!" else ""

    # An image inside a link ("[![](i)](x)", a badge) shows only once both are read.
    for _ in range(8):  # shortcut: nesting past 8 levels stays partly unread; loop on if seen
        if (text := _MD_LINK.sub(shown, prev := text)) == prev:
            break
    return text


_MD_ESCAPE = _RULES.compile("md_escape")
# A backslash escape or a character reference, decoded together in one pass as CommonMark does.
# No CommonMark digit limits: markdown-it also decodes zero-padded refs such as "&#00000064;".
_MD_UNESCAPE = _RULES.compile("md_unescape")
# A label holds no unescaped bracket; an escaped one ("[a\\]b]") is allowed, as in CommonMark.
_MD_LABEL = _RULES.compile("md_label")
_MD_BRACKET = _RULES.compile("md_bracket")
# The first line end cannot be a bare "\r" before "\n": one CRLF is not a blank line.
_BLANK_LINE = _RULES.compile("blank_line")
# Where a paragraph may end before a blank line (a fence, heading, setext or thematic line,
# quote, list item or HTML block start), and a "|" that may split GFM table cells. A superset:
# splitting at one that is not real re-pairs the backtick runs after it, so _code_spans never
# splits here; a paragraph with a pair across one gets no spans, which fails closed.
_SPAN_BREAK = _RULES.compile("span_break")
# A definition can sit inside blockquotes and list items ("> [r]: ...", "- [r]: ...") and its
# destination can start on the next line. Any indent is accepted: a superset (indented code
# too), which fails closed. A lone "\r" is a line end too (CommonMark), not only "\n".
# A GFM footnote definition ("[^1]: [r]: //x") is a container too, and its definitions are
# global. Matches overlap (a lookahead at every line start), so a match that reads "[^1]:" as
# a label, or takes the next line as its destination, cannot hide a definition on that line.
# cmark and micromark drop a leading BOM before parsing; any line may start with one here.
_MD_REF_DEF = _RULES.compile("md_ref_def")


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


def _definitions(text: str) -> list[tuple[str, list[str]]]:
    """(label, URLs) of each reference definition. Older markdown-it reads a bare destination
    on past an escaped line end. Followed from every line that would be quadratic, so the
    pattern stops there, and a "[" stands for the rest: unless a "/" ended it before, the
    host is unreadable (fails closed), as with a destination cut at a bracket."""
    return [
        (label, _md_urls(pointy or bare + "[" * bare.endswith(("\r", "\n"))))
        for label, pointy, bare in _MD_REF_DEF.findall(text)
    ]


_ESCAPED_OR_PAREN = re.compile(r"\\.|[()]", re.DOTALL)
_PM_OPEN = re.compile(r"\]\(\s*+(?:<([^<>]*+)>)?")
_PM_TITLE_END = {q: re.compile(q + r" *+\)") for q in "\"'"}
# A line end, and the quote markers and indent Python-Markdown strips from the next line.
_PM_LINE_END = re.compile(r"[\r\n][\r\n \t>]*+")
# What a link in a destination loses as Python-Markdown puts its text there: "[", "](...)".
_PM_LINK = re.compile(r"\](?:\([^()]*+\)|\s?\[[^\[\]]*+\])|\[")
# The host part of an http(s), "//" or "www." URL, for _no_browser_host.
_HOST_PART = re.compile(r"(?:https?:/*|//+|(?=www\.))(?:[^/?#]*@)?([^/?#]*)", re.IGNORECASE)
_UNREAD_DEST = "https://unread-destination.invalid/?unread=1"


def _external_start(ticks: str) -> re.Pattern[str]:
    """How a destination on another host starts in any reading of _pm_readings: "//", "http:",
    "https:", "www." or "data:", with whitespace, the ">" of a quote and ``ticks`` skipped
    between the characters. An escape, reference, tag or link can stand for any of them, so the
    match ends at one. Code that only looks like a link ("handlers[i](left, right)") and a path
    ("[text](/page)") do not match, and go unread."""
    skip = rf"[\x00-\x20\x7f-\xa0>\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff{ticks}]*+"
    words = []
    for word in ([r"[/\\]"] * 2, ["h", "t", "t", "p", "s?", ":"], ["w", "w", "w", r"\."], "data:"):
        out = ""
        for atom in reversed(word):
            out = rf"{skip}(?:[\\&<\[\]`]|{atom}{out})"
        words.append(out)
    return re.compile("|".join(words), re.IGNORECASE)


# A code span is replaced by its text, so its backticks are skipped. But where a run closes at a
# longer one, its text starts late ("`xh``ttps:"): there a backtick can stand for anything.
_PM_EXTERNAL = {False: _external_start("`"), True: _external_start("")}


def _no_browser_host(url: str) -> bool:
    """Whether ``url`` has a space in its host ("// a comment"): a browser refuses it. In the
    userinfo ("https://ok.com @evil.com") a space is only percent-encoded."""
    url = re.sub(r"[\t\r\n]", "", url).strip().replace("\\", "/")
    m = _HOST_PART.match(url)
    return m is not None and " " in m[1]


def _pm_code(text: str, breaks: list[int]) -> list[tuple[int, int, int, int]]:
    """(start, code start, code end, end) of each code span, as BacktickInlineProcessor finds
    them: a run closes at the next of its length in the paragraph, else at the longest one after
    it, and then its code starts as many characters late as that one is longer ("a`]b``" is
    "ab")."""
    runs = [m.span() for m in re.finditer("`+", text)]
    closer: list[int | None] = [None] * len(runs)
    later: dict[int, int] = {}  # the next run of each length in this paragraph
    paragraph = None
    for k in range(len(runs) - 1, -1, -1):
        if (here := bisect.bisect_left(breaks, runs[k][0])) != paragraph:
            later, longest, paragraph = {}, 0, here
        size = runs[k][1] - runs[k][0]
        closer[k] = later.get(size, later.get(longest))
        later[size], longest = k, max(longest, size)
    found: list[tuple[int, int, int, int]] = []
    k = 0
    while k < len(runs):
        start = runs[k][0]
        if (j := closer[k]) is not None:
            stop, end = runs[j]
            found.append((start, min(start + end - stop, stop), stop, end))
            k = j
        k += 1
    return found


def _pm_dests(text: str) -> dict[int, list[str]]:
    """Each inline destination as Python-Markdown reads it, by the index of its "(": all up to
    the balanced ")" or a trailing quoted title, spaces and line ends kept (a browser drops a
    line end: "ht\\ntps://evil"), as LinkInlineProcessor.getLink. Raw, with line ends (and the
    ">" after them) dropped, and with the code spans and links Python-Markdown replaces first
    read as their text ("ht`tp`s://evil", "ht[tp](u)s://evil").

    Linear: parentheses and quotes are paired once. Only a destination inside another one's
    is read twice; past 8 times the text's length (plus 20,000) in all, the rest read as one external URL."""
    found: dict[int, list[str]] = {}
    if "](" not in text:
        return found
    breaks = [m.start() for m in _BLANK_LINE.finditer(text)]
    # Python-Markdown takes code spans out before it pairs parentheses.
    code = [False] * (len(text) + 1) if "`" in text else []
    for start, _, _, stop in _pm_code(text, breaks) if code else ():
        code[start:stop] = [True] * (stop - start)
    sizes: dict[int, set[int]] = {}  # the lengths of the backtick runs in each paragraph
    for run in re.finditer("`+", text):
        sizes.setdefault(bisect.bisect_left(breaks, run.start()), set()).add(len(run[0]))
    budget = 8 * len(text) + 20_000
    for coded in (False, True) if any(code) else (False,):
        parens: list[int] = []  # positions, then how many "(" are open after each
        depths = [0]
        closes: dict[int, int] = {}
        stack: list[int] = []
        paragraph = 0
        for m in _ESCAPED_OR_PAREN.finditer(text):
            at = m.start()
            if m[0][0] == "\\" or (coded and code[at]):
                continue
            while paragraph < len(breaks) and breaks[paragraph] < at:
                paragraph += 1
                stack.clear()
            parens.append(at)
            depths.append(depths[-1] + (1 if m[0] == "(" else -1))
            if m[0] == "(":
                stack.append(at)
            elif stack:
                closes[stack.pop()] = at
        quotes = {
            q: [i for i in _positions(text, q) if not (coded and code[i])] for q in _PM_TITLE_END
        }
        ends = {
            q: [m.start() for m in p.finditer(text) if not (coded and code[m.start()])]
            for q, p in _PM_TITLE_END.items()
        }

        for m in _PM_OPEN.finditer(text):
            at = m.start() + 1
            if coded and code[at]:
                continue  # code shows it as text; the uncoded pass read it raw
            dests = found.setdefault(at, [])
            if m[1] is not None:
                dests += _pm_readings(m[1])
            b = bisect.bisect_left(breaks, at)
            limit = breaks[b] if b < len(breaks) else len(text)
            start = m.start(1) - 1 if m[1] is not None else m.end()
            if not _PM_EXTERNAL[len(sizes.get(b, ())) > 1].match(text, start):
                continue
            stop = _pm_dest_end(text, at, start, limit, closes, parens, depths, quotes, ends)
            if stop <= start:
                continue
            budget -= stop - start
            if budget < 0:
                dests.append(_UNREAD_DEST)
                return found
            dests += _pm_readings(text[start:stop])
    return {at: list(dict.fromkeys(d)) for at, d in found.items() if d}


def _positions(text: str, char: str) -> list[int]:
    return [m.start() for m in re.finditer(char, text)]


def _pm_dest_end(
    text: str,
    at: int,
    start: int,
    limit: int,
    closes: dict[int, int],
    parens: list[int],
    depths: list[int],
    quotes: dict[str, list[int]],
    ends: dict[str, list[int]],
) -> int:
    """Where the destination read from ``start`` (its "(" at ``at``) ends, as getLink: at the
    balanced ")", or at the quote that opens a title closed right before a ")". A title that
    never closes: at the parenthesis where its fallback count, which "(" lowers too, ends.
    ``limit`` if nothing does: a link inside it may hold the "(" too many."""

    def after(positions: list[int], i: int) -> int:
        k = bisect.bisect_left(positions, i)
        return positions[k] if k < len(positions) and positions[k] < limit else limit

    close = closes.get(at)
    first = {q: after(quotes[q], start) for q in quotes}
    title = min(first.values())
    if title == limit or (close is not None and close < title):
        return limit if close is None else close
    # Each quote's first end after it opens: the title that closes first wins.
    end = {q: after(ends[q], first[q] + 1) for q in first}
    q = min(end, key=end.__getitem__)
    if end[q] < limit:
        return first[q]
    k = bisect.bisect_left(parens, title)
    left = depths[k] - depths[bisect.bisect_left(parens, at)]  # still open at the title
    # left is 0 when the "(" itself is in a code span.
    if left < 1 or k + left > len(parens) or (last := parens[k + left - 1]) >= limit:
        return limit
    return last if text[last] == ")" else max(limit - 2, start)


def _pm_readings(dest: str) -> list[str]:
    """``dest`` (see _pm_dests) as written and as Python-Markdown and a browser read it."""
    flat = _PM_LINE_END.sub("", dest)
    views = [flat]
    if "`" in flat:
        views = ["".join(p.strip() for p in flat.split("`"))]
        # Line ends count among the characters a longer closer drops: paired with them, too.
        lines = re.sub(r"\r\n?", "\n", dest)
        for source in dict.fromkeys((flat, lines, re.sub(r"\n {0,3}> ?", "\n", lines))):
            parts: list[str] = []
            pos = 0
            for start, begin, stop, end in _pm_code(source, []):
                parts += (source[pos:start], source[begin:stop].strip())
                pos = end
            views.append(_PM_LINE_END.sub("", "".join(parts) + source[pos:]))
    if "](" in flat or "][" in flat or "] [" in flat:
        views += [_PM_LINK.sub("", view) for view in views]
    urls = dict.fromkeys(u for d in (dest.strip(), *views) for u in _md_urls(d))
    return [u for u in urls if not (_no_browser_host(u) and _no_browser_host(_unescape(u)))]


# A line start, inside any block quote or list item, where an HTML block may begin.
# Also a footnote definition ("[^1]: <pre>") and a leading BOM, as _MD_REF_DEF reads them; ">"
# needs no space after it.
_CONTAINER = (
    r"(?m)^\ufeff?(?:[ \t]*(?:>|[-+*](?=[ \t]|$)|\d{1,9}[.)](?=[ \t]|$)"
    r"|\[\^(?:\\[\s\S]|[^\[\]\\])++\]:))*[ \t]*"
)
_HTML_BLOCK = re.compile(_CONTAINER + "<")
_HTML_BLOCK_LONG = re.compile(_CONTAINER + r"<(?:(?:pre|script|style|textarea)\b|[!?])", re.I)
# Python-Markdown keeps raw HTML from a block-level tag at a line start to its end tag as it is,
# blank lines and backticks included. Its own list of those tags.
_PM_HTML_BLOCK = re.compile(
    r"(?m)^ {0,3}<(?:address|article|aside|blockquote|body|canvas|center|colgroup|dd|details|div|dl|dt"
    r"|fieldset|figcaption|figure|footer|form|group|h[1-6]|header|hgroup|hr|html|iframe|legend|li|main"
    r"|map|math|menu|nav|noscript|object|ol|option|output|p|pre|progress|script|section|style|summary"
    r"|table|tbody|td|textarea|tfoot|th|thead|tr|ul|video)(?=[\s/>])",
    re.IGNORECASE,
)
# One of those with the tags in it, closed at the end of a line: read the same by any HTML parser
# (no ">" in an attribute, no other tag of that name, none whose content is text). "<hr>" is empty.
_HTML_ATTRS = r"""(?:[^<>"'`=]|=\s*(?:"[^"<>]*"|'[^'<>]*'|[^\s"'<>`=]+))*+"""
_PM_HTML_CLOSED = re.compile(
    rf"(?m) *(?:<hr\s*/?>|<([a-z][a-z0-9]*){_HTML_ATTRS}(?<!/)>"
    r"(?:[^<>]|<(?!/?(?:\1|script|style|textarea|title|xmp|iframe|no\w+|plaintext)\b)"
    rf"/?[a-z][a-z0-9]*{_HTML_ATTRS}>)*+</\1>)[ \t]*$",
    re.IGNORECASE,
)
# Where its def_list extension (part of "extra") starts a definition.
_PM_DEFINITION = re.compile(r"\n {0,3}:[ \t]")


# Math some clients render (remark-math, markdown-it-katex, MathJax delimiters, a bare LaTeX
# environment, mhchem's \ce{} and \pu{}): what opens it and what closes it. Math takes a
# backtick inside it, as an autolink does.
_MATH = (
    (re.compile(r"(?<!\\)(?:\\\\)*+\$"), re.compile(r"\$")),
    (re.compile(r"\\\("), re.compile(r"\\\)")),
    (re.compile(r"\\\["), re.compile(r"\\\]")),
    (re.compile(r"\\begin\{"), re.compile(r"\\end\{")),
    (re.compile(r"\\(?:ce|pu)\{"), re.compile(r"\}")),
)
# Display math opened at a line start runs past blank lines, and ends the paragraph before it.
_MATH_BLOCK = (
    re.compile(_CONTAINER + r"\$\$"),
    None,
    re.compile(_CONTAINER + r"\\\["),
    re.compile(_CONTAINER + r"\\begin\{"),
    None,
)
# A line that is a block of its own, so the next line starts another: a heading, or (4 spaces or
# a tab in its margin) indented code.
_ONE_LINE_BLOCK = re.compile(r"(?m)^\ufeff?(?:[ \t>+*-]|\d{1,9}[.)])*?(?:#|\t| {4})")
# A line that may be a table's delimiter row ("|---|", ":-:"), after quote and list markers.
_TABLE_LIKE = re.compile(r"[ \t>*+\d.)\ufeff]*+[|:-][ \t|:-]*+\Z")
# A fence line, after the quote, list and footnote markers it may sit in.
_ANY_FENCE = re.compile(
    r"\ufeff?([ \t>]*+(?:(?:[-+*]|\d{1,9}[.)]|\[\^[^\[\]]*+\]:)[ \t]*+[ \t>]*+)*+)(?:(`{3,}+)([^`]*+)|(~{3,}+)(.*+))\Z"
)


def _closes_fence(f: re.Match[str], run: str, prefix: str) -> bool:
    """Whether the _ANY_FENCE line ``f`` closes, in every renderer, the fence that ``run``
    opened after ``prefix``. A longer run closes it in CommonMark only."""
    return (
        (f[2] or f[4]) == run
        and not (f[3] or f[5] or "").strip()
        and not f[1].strip(" \t>")
        and f[1].count(">") <= prefix.count(">")
        and len(f[1].expandtabs(4)) <= len(prefix.expandtabs(4))
    )


def _fences(text: str) -> list[tuple[int, int, int, int, str]]:
    """(start, body start, body end, end, info) of each fenced block, in any container, read to
    the first line that closes it in every renderer or to the end of the text."""
    found: list[tuple[int, int, int, int, str]] = []
    if "```" not in text and "~~~" not in text:
        return found
    run, prefix, info, line, start = "", "", "", 0, 0
    for m in _LINE.finditer(text):
        if f := _ANY_FENCE.match(m[1]):
            if not run:
                run, prefix, info = f[2] or f[4], f[1], f[3] or f[5] or ""
                line, start = m.start(), m.end()
            elif _closes_fence(f, run, prefix):
                found.append((line, start, m.start(), m.end(1), info))
                run = ""
        if not m[2]:
            break
    return [*found, (line, start, len(text), len(text), info)] if run else found


def _code_spans(text: str, renderer: str = "python-markdown") -> list[tuple[int, int]]:
    """CommonMark code spans: a backtick run closes at the next run of the same length in the
    same paragraph. A span never crosses a blank line: a stray backtick two paragraphs apart
    must not hide the image between them. A paragraph where a pair crosses a line or "|" that
    may end a block or table cell (_SPAN_BREAK) gets no code spans: it fails closed.

    Other syntax can take a backtick before a span does: autolinks and raw HTML
    (``<https://ok/`>``), a backslash escape (``\\` ``), and a link destination, title or
    reference label after "]", or a definition after "]:" (``[x](https://ok/`)``). Rather than
    mirror each renderer, a paragraph where a backtick run is escaped or sits between a "<" and
    a ">", or where a span opens after a line starting "<" (also in a quote or list item) or
    after a "](", "][" or "]:", gets no code spans: it fails closed. Nor does one where a span
    opens inside a bare URL (``https://ok/a` ``): GFM runs that on to a space or "<", backtick
    included. After a line starting
    "<pre", "<script", "<style", "<textarea", "<!" or "<?" (an HTML block that may run past a
    blank line) no span counts. An HTML block (a line starting "<div" or "<x-y>") keeps backticks literal
    and runs to the blank line, so an unclosed tag after it ("<div>\n`<form a=b `") is live.

    Nor does a paragraph where math opened before a span closes inside it (``$`$ <form> ` ``):
    a client that renders math takes the span's first backtick as part of the formula. A "$"
    alone, or two around whole spans, takes none. Nor one with a "[" before a span and a run
    with no partner after it: looking for the "]", markdown-it reads to that run, and then
    takes the span's backticks as text. Nor one where a pair runs on past a heading
    or an indented code line (_ONE_LINE_BLOCK), and no span opens in a fenced block: only
    blocks _fence_bodies_blanked left are here, and one in a list item ends with the item.

    ``renderer`` "python-markdown": a run with no later run of its length pairs with a run of
    another length there (``a run of 3, "a", then `<form>` ``: the form is live), so its
    paragraph gets no spans either. No span counts after a block-level tag at a line start
    (_PM_HTML_BLOCK), or up to its end tag where that plainly closes it (_PM_HTML_CLOSED)."""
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
    raw_html: list[tuple[int, int]] = []
    if renderer == "python-markdown":
        at = 0
        while raw := _PM_HTML_BLOCK.search(lines, at):
            if not (closed := _PM_HTML_CLOSED.match(lines, raw.start())):
                text_end = min(text_end, raw.start())
                break
            at = closed.end()
            raw_html.append((raw.start(), at))
        maybe = sorted(maybe + [m.start() for m in _PM_DEFINITION.finditer(lines)])
    # Each line after a table's delimiter row is a row, "|" in it or not: no span crosses its end.
    rows, table = [], False
    for m in _LINE.finditer(lines):
        table = bool(m[1].strip(" \t>")) and (
            table or ("-" in m[1] and bool(_TABLE_LIKE.match(m[1])))
        )
        if table:
            rows.append(m.end(1))
        if not m[2]:
            break
    links = [m.start() for m in re.finditer(r"\][(\[:]", text)]
    brackets = _positions(text, r"\[")
    bare = [m.start() for m in re.finditer(r"www\.|://", text, re.IGNORECASE)]
    bare_ends = [m.end() for m in re.finditer(r"[\t-\r <]", text)]
    math = [
        ([m.end() - 1 for m in o.finditer(text)], [m.start() for m in c.finditer(text)])
        for o, c in _MATH
    ]
    math_lines = [[m.start() for m in b.finditer(lines)] if b else [] for b in _MATH_BLOCK]
    display = [found[0] if found else len(text) for found in math_lines]
    ends = [m.start() for m in re.finditer("\n", lines)]
    single = {m.start() for m in _ONE_LINE_BLOCK.finditer(lines)}
    fenced = [(start, stop) for start, _, _, stop, _ in _fences(lines)]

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
    outside, in_math = (-1, 0), [False] * len(_MATH)  # (paragraph, end of the last span in it)
    bracketed = -1  # the last paragraph with a "[" (not in a span) before a span
    while k < len(runs):
        j = following[k]
        if j is None:
            # An unmatched run is literal backticks, but not to Python-Markdown.
            if bracketed == paragraphs[k] or (
                renderer == "python-markdown" and paragraphs[k : k + 2].count(paragraphs[k]) == 2
            ):
                unsure.add(paragraphs[k])
            k += 1
        else:
            here = paragraphs[k]
            if outside[0] != here:
                outside = (here, breaks[here - 1] if here else 0)
                in_math = [d < outside[1] for d in display]
            for i, (openers, closers) in enumerate(math):
                in_math[i] |= between(openers, outside[1], runs[k][0])
                if in_math[i] and between(closers, runs[k][1], runs[j][0]):
                    unsure.add(here)
            if between(brackets, outside[1], runs[k][0]):
                bracketed = here
            word = bisect.bisect_right(bare_ends, runs[k][0])
            if between(bare, max(outside[1], bare_ends[word - 1] if word else 0), runs[k][0]):
                unsure.add(here)
            outside = (here, runs[j][1])
            # Only an opener is checked here: "`![a](//x)`" closes after a "](" of its own.
            first = breaks[here - 1] if here else 0
            if (
                between(links, first, runs[k][0])
                or between(blocks, first, runs[k][0] + 1)
                or between(maybe, runs[k][1], runs[j][0])
                or between(rows, runs[k][1], runs[j][0])
                or any(between(found, runs[k][1], runs[j][0]) for found in math_lines)
                or (
                    between(ends, runs[k][1], runs[j][0])
                    and (ends[e - 1] + 1 if (e := bisect.bisect_left(ends, runs[k][0])) else 0)
                    in single
                )
            ):
                unsure.add(here)
            found_spans.append((here, runs[k][0], runs[j][1]))
            k = j + 1

    def within(blocks: list[tuple[int, int]], at: int) -> bool:
        i = bisect.bisect_right(blocks, (at, len(text))) - 1
        return i >= 0 and at < blocks[i][1]

    return [
        (start, stop)
        for here, start, stop in found_spans
        if here not in unsure
        and start < text_end
        and not within(fenced, start)
        and not within(raw_html, start)
    ]


code_spans = _code_spans


# A "(" (after a "]", with the space before the destination), ")", space or escape.
_PAREN_TOKEN = re.compile(rf"(?<=\])\([\t-\r ]*+|{_ESCAPED}|[()\t-\r ]")


def _paren_dests(text: str) -> dict[int, list[str]]:
    """Each bare destination that holds a pair of parentheses, whole, by the index of its "(".
    _MD_DEST can stop short in one: at a bracket ("//ok.com:()([@evil)"), or past the depth
    cmark reads (commonmark.js and older marked pair any depth).
    Linear: one pass, and past the budget of _pm_dests the rest read as one external URL."""
    found: dict[int, list[str]] = {}
    if text.count("(") < 2:
        return found
    budget = 8 * len(text) + 20_000
    # Each open "(": its index, where the destination after it starts (0: none), if it holds one.
    stack: list[list[int]] = []
    for m in _PAREN_TOKEN.finditer(text):
        piece, pos = m[0], m.start()
        if piece[0] == "\\":
            continue
        if piece[0] == "(":
            if len(piece) > 1:
                stack.clear()
            stack.append([pos, m.end() if text[pos - 1 : pos] == "]" else 0, 0])
            continue
        if stack:
            at, start, holds = stack.pop()
            if stack:
                stack[-1][2] = 1
            if start and holds:
                budget -= pos - start
                found[at] = _md_urls(text[start:pos]) if budget >= 0 else [_UNREAD_DEST]
        if piece != ")":  # a space ends a destination
            stack.clear()
    return found


def _inline_dests(text: str, renderer: str) -> dict[int, list[str]]:
    """What _MD_DEST may not read: _paren_dests and, for that renderer, _pm_dests."""
    found = _paren_dests(text)
    for at, dests in (_pm_dests(text) if renderer == "python-markdown" else {}).items():
        found[at] = found.get(at, []) + dests
    return found


def _md_dests(text: str, pos: int, more: dict[int, list[str]]) -> list[str]:
    """The inline destination whose "(" is at ``pos``, as CommonMark reads it and as other
    clients do (``more``, from _inline_dests)."""
    m = _MD_DEST.match(text, pos)
    return list(dict.fromkeys((_md_urls(_md_dest(m)) if m else []) + more.get(pos, [])))


def _md_target(
    text: str, pos: int, dests: list[str], refs: list[str], more: dict[int, list[str]]
) -> bool:
    """Record the inline destination or reference label that starts at ``pos``, if any."""
    if found := _md_dests(text, pos, more):
        dests += found
    elif (m := _MD_LABEL.match(text, pos)) and m[1]:
        refs.append(m[1])
    else:
        return False
    return True


def _md_images(text: str, renderer: str = "python-markdown") -> tuple[list[str], list[str]]:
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
    if "![" not in text:
        return dests, refs
    more = _inline_dests(text, renderer)
    spans = _code_spans(text, renderer)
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
                _md_target(text, t.end(), dests, refs, more)
        else:
            start, image = stack.pop()
            images_open -= image
            if not image and (images_open or suspect):  # a "[...](" inside an open alt
                _md_target(text, t.end(), dests, refs, more)
                # Its title or destination can hide the alt's "]": ``![[a](x "](//ok)")y](//evil)``.
                suspect |= images_open > 0
            if image:
                end = t.end()
                alt = text[start : t.start()]
                suspect |= "<" in alt or "`" in alt
                # ![alt] and ![alt][] use the alt text as the label. A label has no brackets,
                # which also keeps nested alts from costing N^2.
                # So does ![alt](...) when cmark finds no valid destination in the "(...)"
                # ("![r](not a link)"): the label is added after any "(", which fails closed.
                if not (target := _md_target(text, end, dests, refs, more)):
                    suspect = True
                    # Python-Markdown takes the label after one space or line end: "![a] [r]".
                    gap = 2 if text.startswith("\r\n", end) else 1  # read as one "\n"
                    if text[end : end + 1].isspace() and (m := _MD_LABEL.match(text, end + gap)):
                        refs.append(m[1])
                # So does ![alt][label] in Python-Markdown when the label is not defined.
                if (
                    not target or text.startswith("(", end) or renderer == "python-markdown"
                ) and _MD_LABEL.fullmatch(text, start - 1, end):
                    refs.append(alt)
    return dests, refs


_LINE = _RULES.compile("line")
# Up to 3 spaces, or more after a blank line (a fence in a list item, or indented code).
_FENCE_OPEN = _RULES.compile("fence_open")
_FENCE_LIKE = _RULES.compile("fence_like")
# A line that may start an HTML block, also inside a list item or block quote ("- <div>"),
# or open a <style> whose CSS runs on through the code a renderer writes after it (code is
# HTML-escaped, but CSS needs no "<").
_FENCE_STOP = re.compile(_CONTAINER.removeprefix("(?m)^") + "<|.*<style", re.IGNORECASE)
# A line that opens display math, and one that also closes it ("$$ x $$", "\\[ x \\]").
_MATH_LINE = re.compile(_CONTAINER.removeprefix("(?m)^") + r"(\$\$|\\\[|\\begin(\{[^{}]*\}))")
_MATH_ONE_LINE = re.compile(
    r".*?(?:\$\$[^$]++\$\$|\\\[(?:(?!\\[\[\]]).)++\\\]"
    r"|\\begin(\{[^{}]*\})(?:(?!\\(?:begin|end)\{).)*+\\end\1)[ \t]*+"
)
# A table's delimiter row (|---|:--:|): the rows after it, up to a blank line, are the table's.
_TABLE_RULE = _RULES.compile("table_rule")


# What Python-Markdown's fenced_code takes after the opener's backticks. With anything else
# ("``` python title=x") the lines are no block, and markup in them is live.
_PM_INFO = re.compile(
    r"""[ \t]*+(?:\{[^\n]*\}|(?:(?!hl_lines=)\.?[\w#.+-]*+[ \t]*+)?+"""
    r"""(?:hl_lines=(?:"[^"\n]*"|'[^'\n]*')[ \t]*+)?)"""
)


def _fence_bodies_blanked(text: str, python_markdown: bool) -> str:
    """``text`` with its fenced code blocks blanked (fence lines too, or their backticks would
    pair with later ones): a renderer shows them as code, so markup there fetches and runs
    nothing.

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
    may read as one more row. Nor is a block that holds what closes display math ("$$", "\\[",
    "\\begin{x}") opened before it, nor anything after it: a client whose math is still open ends
    it there, and what follows is live. Math that opens and closes on lines of its own, at the
    margin, with no fence line in it (or all on one line), is closed in every client.

    ``python_markdown``: also as Python-Markdown renders it. Without its fenced_code extension
    (and for an indented fence, with it) backticks are a code span, which a blank line or a
    run as long as the opener's ends, and a tilde fence is text, its raw HTML live. So only a
    backtick fence with neither in its body, and with an info string fenced_code takes, is
    blanked; any other ends the scan there. Not covered: without fenced_code, a body line that
    starts with a block-level tag ("<form>") is live in any fence."""
    out: list[str] = []
    pos, opener, indent, start, prev, attrs = 0, "", 0, -1, "", ""
    loose: set[str] = set()  # what closes display math that some client may still have open
    # The one of them that a line of its own closes for all, and whether it holds blank lines.
    math, blank_ok = "", False
    table = False
    for m in _LINE.finditer(text):
        line = m[1]
        table = bool(line.strip(" \t")) and (table or bool(_TABLE_RULE.fullmatch(line)))
        if opener:
            if any(close in line for close in loose):
                break
            if line.strip(" \t"):
                lead = len(line) - len(line.lstrip(" "))
                run = line.strip(" \t")
                tab = "\t" in line[: len(line) - len(line.lstrip(" \t"))]
                if lead < indent:
                    break
                if run == opener and lead <= max(indent, 3) and not tab:
                    blank = re.sub(r"[^\r\n]", " ", text[start + len(attrs) : m.end(1)])
                    out += (text[pos:start], attrs, blank)
                    pos, opener = m.end(1), ""
                elif run.startswith(opener) and (tab or lead <= indent + 3):
                    # A longer run closes it in CommonMark, not in every renderer. So may one
                    # indented up to 3 past the list item the block may be in (its content
                    # starts at or before the opener's indent), or one after a tab.
                    break
                elif python_markdown and opener in line:
                    break  # ends Python-Markdown's code span
            elif python_markdown:
                break  # a blank line ends Python-Markdown's code span
        elif math and line.rstrip(" \t") == math:
            loose.discard(math)
            math = ""
        elif (
            (f := _FENCE_OPEN.match(line))
            and (len(f[1]) <= 3 or not prev.strip(" \t"))
            and not (table and "|" in prev)
            and not (python_markdown and (f[2][0] == "~" or not _PM_INFO.fullmatch(line, f.end())))
        ):
            if any(close in line for close in loose):
                break
            opener, indent, start, math = f[2], len(f[1]), m.start(), ""
            # Python-Markdown puts "``` { .py onclick=x }" on the block it writes: kept.
            info = line[f.end() :]
            listed = python_markdown and info.lstrip(" ").startswith("{")
            attrs = " " * f.end() + info if listed else ""
        elif _FENCE_LIKE.search(line) or _FENCE_STOP.match(line):
            break
        elif (k := _MATH_LINE.match(line)) and not _MATH_ONE_LINE.fullmatch(line):
            close = "\\end" + k[2] if k[2] else "$$" if k[1] == "$$" else "\\]"
            if close == math:
                math = ""
            elif not math and close not in loose and line.rstrip(" \t") == k[1]:
                math, blank_ok = close, not prev.strip(" \t")
            loose.add(close)
        elif math and (math in line or not (blank_ok or line.strip(" \t"))):
            math = ""
        prev = line
        if not m[2]:
            break
    return "".join(out) + text[pos:]


# How the client renders answers, which decides what fenced code the output checks skip.
MARKDOWN_RENDERERS = ("commonmark", "python-markdown")


def markdown_renderer(value: object) -> str:
    """``value`` if it names one of MARKDOWN_RENDERERS, else ValueError (refused at load)."""
    if not isinstance(value, str) or value not in MARKDOWN_RENDERERS:
        raise ValueError(f"markdown_renderer must be one of {', '.join(MARKDOWN_RENDERERS)}")
    return value


def _outside_fences(text: str, renderer: str = "python-markdown") -> str:
    """What a renderer runs: code blanked as CommonMark reads it ("commonmark", see
    outside_fences), or only where CommonMark and Python-Markdown agree ("python-markdown")."""
    return _fence_bodies_blanked(text, python_markdown=renderer == "python-markdown")


_MERMAID = re.compile(r"(?<!\w)mermaid(?!\w)", re.IGNORECASE)


def _diagram_bodies(text: str) -> list[str]:
    """The body of each fence whose language is mermaid: many clients draw it, and a node, a
    style or an HTML label in it loads a URL with no click. A mermaid fence inside another block
    counts too: either may be the real one. Each body runs to the first line that closes it in
    every renderer, or to the end of the text; bodies that overlap are read as one."""
    if not _MERMAID.search(_unescape(text)):  # an info string decodes references
        return []
    bodies: list[tuple[int, int]] = []
    opened: list[tuple[str, str, int]] = []  # (run, prefix, body start) of each open one
    for m in _LINE.finditer(text):
        if f := _ANY_FENCE.match(m[1]):
            shut = [o for o in opened if _closes_fence(f, o[0], o[1])]
            bodies += ((o[2], m.start()) for o in shut)
            opened = [o for o in opened if o not in shut]
            if _MERMAID.search(_unescape(f[3] or f[5] or "")):
                opened.append((f[2] or f[4], f[1], m.end()))
        if not m[2] or len(opened) > 32:  # that many open: all the rest counts, so it is linear
            break
    bodies += ((start, len(text)) for _, _, start in opened)
    merged: list[tuple[int, int]] = []
    for start, stop in sorted(bodies):
        if merged and start <= merged[-1][1]:
            start, last = merged.pop()
            stop = max(stop, last)
        merged.append((start, stop))
    return [text[start:stop] for start, stop in merged]


# A tag or comment in an attribute list: Python-Markdown takes it, line ends included, out first.
_LIST_HTML = re.compile(r"<!--(?:(?!<!--|-->)[\s\S])*+-->|<[^<>]*+>")
# An attribute of a list that fetches, links, runs or turns text, and its value. "once=1" and
# the like are words of code, not handlers.
_LIST_ATTR = re.compile(
    r"""(?<=[ \t{:"'}>])"""
    r"(on(?!(?:e|ce|ly|to|line)=)[a-z]+|src|srcset|background|href|ping|style|dir)"
    r"""=(?=("[^"\r\n]*"|'[^'\r\n]*'|[^\s=}]+))""",
    re.IGNORECASE,
)


def list_lines(text: str) -> str:
    """``text`` with the line ends inside its tags and comments blanked (same length): a line of
    it holds an attribute list whole."""
    return _LIST_HTML.sub(lambda m: re.sub(r"[\r\n]", " ", m[0]), text)


def _list_attrs(text: str) -> Iterator[tuple[str, str, int, int]]:
    """(name, value, start, end) of each attribute an attribute list may set: "{: name=value }"
    or "{ name=value }", which Python-Markdown's attr_list extension (part of "extra") puts on
    the element before it. Any on a line between a "{" and a "}": a superset."""
    if "{" not in text:
        return
    flat = list_lines(text)
    for line in _LINE.finditer(flat):
        start, stop = line[1].find("{"), line[1].rfind("}")
        if 0 <= start < stop:
            for m in _LIST_ATTR.finditer(flat, line.start() + start, line.start() + stop + 1):
                value = m[2][1:-1] if m[2][0] in "\"'" and m[2][-1] == m[2][0] else m[2]
                yield m[1].lower(), value, m.start(), m.end(2)
        if not line[2]:
            break


def outside_fences(text: str) -> str:
    """Prose outside CommonMark fences (a reader's view, not a renderer's: tool-call text)."""
    return _fence_bodies_blanked(text, python_markdown=False)
