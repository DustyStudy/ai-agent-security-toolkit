"""Markdown structure: link destinations, code spans, images, fences."""

from __future__ import annotations

import bisect
import re

from agentsec import rules
from agentsec.middleware.validators.decoding import _unescape

_RULES = rules.load("detection", "validators")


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
_MD_DEFINED = _RULES.compile("md_defined")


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


_LINE = _RULES.compile("line")
# Up to 3 spaces, or more after a blank line (a fence in a list item, or indented code).
_FENCE_OPEN = _RULES.compile("fence_open")
_FENCE_LIKE = _RULES.compile("fence_like")
# A line that may start an HTML block, also inside a list item or block quote ("- <div>"),
# or open a <style> whose CSS runs on through the code a renderer writes after it (code is
# HTML-escaped, but CSS needs no "<").
_FENCE_STOP = re.compile(_CONTAINER.removeprefix("(?m)^") + "<|.*<style", re.IGNORECASE)
# A table's delimiter row (|---|:--:|): the rows after it, up to a blank line, are the table's.
_TABLE_RULE = _RULES.compile("table_rule")


def _fence_bodies_blanked(text: str, python_markdown: bool) -> str:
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
    may read as one more row.

    ``python_markdown``: also as Python-Markdown renders it. Without its fenced_code extension
    (and for an indented fence, with it) backticks are a code span, which a blank line or a
    run as long as the opener's ends, and a tilde fence is text, its raw HTML live. So only a
    backtick fence with neither in its body is blanked; a tilde fence or a blank body line
    ends the scan there."""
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
                elif python_markdown and opener in line:
                    break  # ends Python-Markdown's code span
            elif python_markdown:
                break  # a blank line ends Python-Markdown's code span
        elif (
            (f := _FENCE_OPEN.match(line))
            and (len(f[1]) <= 3 or not prev.strip(" \t"))
            and not (table and "|" in prev)
            and not (python_markdown and f[2][0] == "~")
        ):
            opener, indent, start = f[2], len(f[1]), m.end()
        elif _FENCE_LIKE.search(line) or _FENCE_STOP.match(line):
            break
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


def outside_fences(text: str) -> str:
    """Prose outside CommonMark fences (a reader's view, not a renderer's: tool-call text)."""
    return _fence_bodies_blanked(text, python_markdown=False)
