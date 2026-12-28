"""Text as a client shows it: inline markdown and HTML rendered, hidden parts dropped."""

from __future__ import annotations

import bisect
import re

from agentsec import rules
from agentsec.middleware.validators.css import _CSS_COMMENT, css_decoded
from agentsec.middleware.validators.markdown import _MD_LINK
from agentsec.middleware.validators.tags import _closed_tags

_RULES = rules.load("detection", "validators")


_MD_INLINE = _RULES.compile("md_inline")
# Raw HTML a client shows as nothing, opener and closer: comment ("<!-->" included),
# processing instruction, CDATA, declaration (an ASCII letter after "<!").
_MD_HIDDEN = (("<!--", "-->", 2), ("<?", "?>", 2), ("<![CDATA[", "]]>", 9), ("<!", ">", 2))
# A tag as CommonMark reads one (a quoted attribute value may hold ">"; a stray character
# makes it text, shown) and an autolink (shown as its text).
_MD_TAG = _RULES.compile("md_tag")
_MD_AUTOLINK = _RULES.compile("md_autolink")
# A tag as a browser reads one in an HTML block, where CommonMark's stricter rule does not
# apply ('<span hidden=x"y>', "<span/hidden>"): its name, attributes split at whitespace or
# "/", a quote opening a value only after "=". It never holds "<", so each try stops at the
# next one (linear); _closed_tags reads one that does ('<span title="<"hidden>').
_LAX_TAG = _RULES.compile("lax_tag")
_TAG_NAME = _RULES.compile("tag_name")
TAG_NAME = _TAG_NAME
_TAG_ATTR = _RULES.compile("tag_attr")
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
_HIDING_STYLE = _RULES.compile("hiding_style")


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


# A line break in code. After a line that ends in the placeholder of an unclosed quoted value,
# right after the quote that closed its label (print('password:'[REDACTED:x]), it is kept: the
# redaction took the rest of that line, and joined, the next line reads as the value's.
_CODE_BREAK = re.compile(
    r"""(?:(?m:^)((?:(?!\[REDACTED:)[^"'\r\n]|"(?:\\.|[^"\\\r\n])*+"|'(?:\\.|[^'\\\r\n])*+')*+"""
    r"""(?<=["'])\[REDACTED:[a-z0-9_]++\]))?+(?:\r\n|\r|\n)"""
)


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
    closed: dict[int, int] | None = None  # _closed_tags(text), read once it is needed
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
                code = text[i + k : starts[b]]
                if "[REDACTED:" in code:
                    code = _CODE_BREAK.sub(lambda m: m[1] + "\n" if m[1] else " ", code)
                else:
                    code = re.sub(r"\r\n|\r|\n", " ", code)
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
            elif end == -1 and hide:
                closed = _closed_tags(text) if closed is None else closed
                if (stop := closed.get(i, -1)) != -1 and one_paragraph(i, stop):
                    end = stop
                    tag = None if in_dest(i) else text[i:end]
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
_TABLE_TAG = re.compile(rf"</?({'|'.join(sorted(_TABLE_PARTS))})(?=[\t\n\f\r />])", re.IGNORECASE)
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
    removed; what is left can form a new one ("<<td>td>"), which a browser shows as text, so do
    not call this on its own output. Linear: one pass over the tags, each piece of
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

    closed = _closed_tags(text) if "table" in text.lower() else {}
    done = 0
    for m in _TABLE_TAG.finditer(text):
        start = m.start()
        if start < done:
            continue  # inside the last tag's quoted value
        lax = _LAX_TAG.match(text, start)
        if (done := lax.end() if lax else closed.get(start, 0)) == 0:
            continue
        name = m[1].lower()
        keep(text[pos:start])
        pos, end = done, text[start + 1] == "/"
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
