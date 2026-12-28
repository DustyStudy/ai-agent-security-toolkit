"""URLs in markup: what a client fetches or links, from HTML, CSS, markdown and data: URLs."""

from __future__ import annotations

import binascii
import bisect
import functools
import itertools
import re
import string
import unicodedata
from collections.abc import Callable, Iterable
from urllib.parse import unquote_to_bytes

from agentsec import rules
from agentsec.middleware.validators.css import (
    _CSS_IMPORT_STRING,
    _CSS_KEPT,
    _CSS_URL,
    _css_gap_end,
    _css_image_strings,
    _css_unescape,
    css_decoded,
)
from agentsec.middleware.validators.decoding import _string_levels, _unescape
from agentsec.middleware.validators.markdown import (
    _BLANK_LINE,
    _definitions,
    _diagram_bodies,
    _inline_dests,
    _labels,
    _list_attrs,
    _md_dests,
    _md_images,
    _md_urls,
    _no_browser_host,
)
from agentsec.middleware.validators.tags import _closed_tags, _html_attrs

_RULES = rules.load("detection", "validators")


_FETCH_ATTRS = {"src", "poster", "background", "data"}
# Elements whose href is fetched without a click: stylesheets/preloads and SVG resources.
# <base> too: it re-bases every relative fetch after it (images included) onto its host.
_FETCH_HREF_TAGS = {"link", "image", "use", "feimage", "base", "script"}  # SVG <script href>
# SVG animation can point an image's href anywhere: <set attributeName=href to=...>.
_ANIMATE_TAGS = {"set", "animate"}
_ANIMATE_ATTRS = {"to", "from", "by", "values"}
# Markup an SVG <style>'s CSS text leaves out. A comment ends at "-->", "--!>" or an abrupt
# "<!-->", or runs to the end unclosed; a tag ends at the next "<" or ">": each scan is linear.
_FOREIGN_MARKUP = _RULES.compile("foreign_markup")
# Comments, CDATA markers and self-closing tags, then an innermost element with its content
# (no "<" inside). Possessive, so a long name or attribute run is scanned once per start.
# A <style> itself is kept: removing it would remove the CSS being read.
_FOREIGN_LEAF = _RULES.compile("foreign_leaf")
_CHILD_ELEMENT = _RULES.compile("child_element")
_CHILD_PASSES = 8
# A <style> element's text, to its end tag or the next <style>. The tag name must end there,
# so a custom element such as <style-guide> is not one.
_STYLE_START = _RULES.compile("style_start")
STYLE_START = _STYLE_START
_STYLE_END = _RULES.compile("style_end")
STYLE_END = _STYLE_END
# What a <style> nested deeper than _CHILD_PASSES reads as: an untrusted fetch with data.
_NESTED_FETCH = " url(https://nested-style.invalid/?nested=1)"
# In CSS that applies: a custom property's name, or an escape or markup that may hide one.
_CUSTOM_PROPERTY = re.compile(r"--|[\\&<]")
# A srcset comma, written or as a character reference ("&#44;" splits a browser's list too).
_SRCSET_COMMA = _RULES.compile("srcset_comma")
SRCSET_COMMA = _SRCSET_COMMA
# HTML splits srcset and ping on ASCII whitespace only: a raw U+00A0 is part of the URL.
_ASCII_WS = "\t\n\f\r "
_ASCII_WS_RUN = re.compile(f"[{_ASCII_WS}]+")
# <meta http-equiv=refresh content="0; url='//x'">, read as the HTML refresh algorithm does:
# a delay, then ";", "," or whitespace, then an optional "url =" and an optional quote. Any
# meta content is read this way, which fails closed.
_REFRESH = _RULES.compile("refresh")
_NO_HOST = _RULES.compile("no_host")
# Stripped from both ends before a URL is read: the URL parser's C0 controls and space, plus
# the Unicode spaces a markdown renderer's JS trim() removes first (markdown-it's mdurl).
_URL_TRIM = "".join(map(chr, range(0x21))) + "\x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004"
URL_TRIM = _URL_TRIM
_URL_TRIM += "\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
# Autolinks and bare URLs end only at an ASCII space or control, as in CommonMark and
# cmark-gfm: NBSP and U+3000 are part of "<https://ok.com\xa0@evil.com>" (host evil.com).
_URL = _RULES.compile("url")
_AUTOLINK = _RULES.compile("autolink")
_LINK_ATTRS = {"href", "xlink:href", "action", "formaction"}
# GFM extended autolinks: "www." text becomes an http link with no scheme written.
_WWW = _RULES.compile("www")
# GFM runs a bare URL on past ")", "]" and quotes, so before the first "/", "?" or "#" they are
# userinfo: "https://ok.com)@evil.com/" goes to evil.com. Group 1 is that authority. A match
# consumes its authority, and the next "https://" holds a "/", so the scan stays linear.
_BARE_AUTHORITY = _RULES.compile("bare_authority")
# An authority every autolinker reads the same: maybe a short userinfo, a host, a port, and
# ASCII punctuation after it (some clients read any other as part of the host).
_PLAIN_AUTHORITY = re.compile(
    r"(?:[!-'*-.0-?A-Z\\^-~]{1,50}@)?LABEL(?:\.LABEL)*+(?::[1-5]?\d{1,4})?+[!-%'-,./:-?\[-^`{-~]*+".replace(
        "LABEL", "[a-z0-9]++(?:-++[a-z0-9]++)*+"
    ),
    re.IGNORECASE,
)
# A plain authority that some client links nothing at: micromark needs a letter or digit first and
# no "_" in the name it reads up to a sign, linkify-it a label of at most 63 characters.
_UNLINKED_AUTHORITY = re.compile(r"[^a-z0-9]|[\w.-]*_|.*[a-z0-9-]{64}", re.IGNORECASE)
# Where a bare URL starts, inside a longer match of _URL or _WWW too.
_URL_START = re.compile("https?://|" + _WWW.pattern.partition("www")[0] + r"www\.", re.IGNORECASE)
# What may end a bare URL's path in some client: a Unicode space or control character, U+FF5C, a
# code mark, a bracket, a brace whose partner is not in the URL, "??", and dots before a sign
# (linkify-it). Other signs outside ASCII (accents, vowel signs, dashes, emoji) are part of it.
_URL_END = re.compile(r"[\s\x7f-\x9f\ufeff\uff5c\"'()<>\[\]\\`{}]|\?\?|\.{2,}+(?![a-zA-Z0-9%/&])")
# A character reference as markdown decodes it: with its ";". "&notify_url=" holds none.
_REFERENCE = re.compile(r"&#?\w{1,31};")
_BRACES = re.compile(r"\{[^{}\s]*+\}")  # "https://ok.com/{id}/x"
# A mark of emphasis, strikethrough, math, superscript, "==" or "++" ends one only with a partner
# in its paragraph: "~jane", "?$top=5" and "c++" have none.
_MARK = re.compile(r"\*++|_++|~++|\^++|\$++|={2,}+|\+{2,}+")
# A plain "**Word**" between spaces: every client pairs the two, so neither is a partner.
_MARKED_WORDS = re.compile(
    r"(?<![^ \t\r\n])(\*{1,3}|_{1,3}|~{1,2}|==|\+\+)[^\W_](?:[^\W_]|[ ,.:'-]){0,200}+"
    r"(?<! )\1(?=[.,:;!?)]?(?:[ \t\r\n]|\Z))"
)
# "|" ends one only in a table, which has a delimiter row.
_DELIMITER_ROW = re.compile(
    r"(?:(?m:^)|(?<=\r))(?=[^\r\n|:]*+[|:])(?=[^\r\n-]*+-)[ \t>|:-]++(?=[\r\n]|\Z)"
)
# What keeps micromark or markdown-it from linking the URL after it. markdown-it reads the "https"
# of "ftp://https://ok.com" and "mailto:x@https://ok.com" as the first link's host.
_NO_URL_AFTER = (*string.ascii_lowercase, *string.digits, *"+-.\\@", "//", "mailto:", "ftp:")
# An <a> tag, and what follows one that every client closes: words and plain tags, over a line
# break only with no character reference.
_LINK_TAG = re.compile(r"<a[\s>]", re.IGNORECASE)
_LINK_CLOSED = re.compile(
    r"(?:(?:[^SIGNS\r\n]|TAG)*+|(?:[^SIGNS&]|TAG)*+)</a\s*>".replace("SIGNS", r"<>`|\\$\[").replace(
        "TAG", r"</?(?!a\b)[a-z][a-z0-9]*+(?: [a-z-]++=\"[^\"<>`\r\n]*+\")*+ ?/?>"
    ),
    re.IGNORECASE,
)
_NAME_END = frozenset("Pc Pd Ps Pe Pi Pf Po Zs Zl Zp Cc".split())


def _fetched_urls(text: str, renderer: str = "python-markdown") -> list[str]:
    """URLs a renderer fetches with no click: images, srcset, poster, stylesheets, CSS, and a
    <base> href (relative fetches after it go to its host). ``renderer``: the markdown reading
    (see markdown_renderer); the default also reads what only Python-Markdown makes an image."""
    urls, refs = _md_images(text, renderer)
    # Every definition of a label counts, not only the first: one inside a code block is not
    # a definition to a renderer, so the "first" one cannot be picked reliably here.
    definitions: dict[str, list[str]] = {}
    for label, dests in _definitions(text):
        for key in _labels(label):
            definitions.setdefault(key, []).extend(dests)
    if definitions:
        # A set: each referenced label's URLs are added once, however often it is used
        # (otherwise N references x M definitions of one label is quadratic).
        used = set().union(*map(_labels, refs))
        urls += dict.fromkeys(u for key in used & definitions.keys() for u in definitions[key])
    live = [_STYLE_END.split(piece, maxsplit=1)[0] for piece in _STYLE_START.split(text)[1:]]
    for tag_name, name, value in _html_attrs(text):
        urls += _attr_urls(tag_name, name, value)
        live += [value] * (name == "style")
    listed = _list_attrs(text) if renderer == "python-markdown" else ()
    styles: list[str] = []  # also without the escapes markdown removes ("url\(//x\)")
    for name, value, *_ in listed:
        for v in _md_urls(value):
            urls += _attr_urls("", name, v)
            styles += [css_decoded(v)] * (name == "style")
            live += [v] * (name == "style")
    # Style attributes are HTML-decoded once, then CSS-decoded, before the URL is read. A
    # <style> element's text is not HTML-decoded at all, so the text is read as written too.
    # In SVG a <style> is foreign content: its comments, CDATA markers and child elements are
    # not CSS ("u<!---->rl("), so the text is also read with them removed (all of it: fails
    # closed).
    found = []
    foreign = css_decoded(_FOREIGN_MARKUP.sub("", text))
    readings = (css_decoded(text), _css_unescape(text), foreign, _child_text(text), *styles)
    # The string may be in another reading than the image-set(: a style attribute's own holds only
    # that attribute (Python-Markdown's "image-set\(var(--a) 1x)", with --a set on its parent).
    # Or in another answer on the page, which a custom property here hands its string.
    image_set = any("image-set(" in css.lower() for css in readings) or any(
        map(_CUSTOM_PROPERTY.search, live)
    )
    for css in dict.fromkeys(readings):
        found += _CSS_URL.findall(css)
        closes = [m.start() for m in re.finditer(r"\*/", css)]
        gap_ends: dict[int, int] = {}
        for m in re.finditer("@import", css, re.IGNORECASE):
            if s := _CSS_IMPORT_STRING.match(css, _css_gap_end(css, m.end(), closes, gap_ends)):
                found.append(s.groups())
        quoted = _css_image_strings(css) if image_set else ()
        strings = (_CSS_KEPT.sub(r"\1", s) for s in quoted)
        urls += [s for s in dict.fromkeys(strings) if s and not _no_browser_host(s)]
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


def _in_name(c: str) -> bool:
    """Whether an autolinker reads a host on past ``c``: not at punctuation, a space (U+FEFF is
    one in JavaScript), a control character or linkify-it's separator U+FF5C."""
    return c in ".-_" or not (c in "\ufeff\uff5c" or unicodedata.category(c) in _NAME_END)


# marked ends a URL before an open "(" and the signs next to it: a mark there follows no word.
_OPEN_PAREN = re.compile(r"[?!.,:;*_'\"~)]{0,64}+\(")


def _flanks(text: str, m: re.Match[str]) -> tuple[bool, bool]:
    """Whether the mark ``m`` can open and can close a pair in CommonMark. A sign outside ASCII
    that is no punctuation counts either way: clients differ on it."""
    before, after = text[m.start() - 1 : m.start()] or " ", text[m.end() : m.end() + 1] or " "

    def sign(c: str) -> bool:
        return c in string.punctuation or unicodedata.category(c)[0] == "P"

    word = m[0][0] == "_"  # "a_b" is one word
    opens = not after.isspace() and not (before.isalnum() and (word or sign(after)))
    closes = not before.isspace() and not (after.isalnum() and (word or sign(before)))
    return opens or bool(_OPEN_PAREN.match(text, m.end())), closes


def _end_marks(text: str) -> Callable[[int, int, int], bool]:
    """Whether a client may end the bare URL text[start:stop], part of a longer one that starts
    at ``first``, at a "|", a mark (see _MARK) or, in an open <a>, a reference. Each paragraph is read once."""
    bounds = functools.cache(
        lambda: [0, *(m.start() for m in _BLANK_LINE.finditer(text)), len(text)]
    )
    escaped_table = functools.cache(
        lambda: any(map(_DELIMITER_ROW.search, _string_levels(text, lines=True)))
    )
    table = functools.cache(
        lambda i: bool(_DELIMITER_ROW.search(text, *bounds()[i : i + 2])) or escaped_table()
    )
    flat = functools.cache(lambda: _MARKED_WORDS.sub(lambda m: "." * len(m[0]), text))

    @functools.cache
    def marks(i: int) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
        """Of each mark in paragraph ``i``: the first that opens a pair with any later one, the
        first that can open one, and the last that can close one."""
        loose: dict[str, int] = {}
        opener: dict[str, int] = {}
        closer: dict[str, int] = {}
        span = bounds()[i : i + 2]
        # Inside a URL that a client links, "~" opens nothing ("https://ok.com/~jane"). An open
        # "(" may end one (marked).
        linked = [
            (m.start(), m.start() + len(m[0].partition("(")[0]))
            for m in _URL.finditer(text, *span)
            if m[0].split("/")[2][:1].isalnum()
        ]
        for m in _MARK.finditer(flat(), *span):
            c, at, end = m[0][0], m.start(), m.end()
            opens, closes = _flanks(text, m)
            if opens:
                opener.setdefault(c, at)
            if closes:
                closer[c] = at
            url = bisect.bisect(linked, (at, len(text))) - 1
            inside = url >= 0 and end < linked[url][1] and text[end].isalnum()
            if c == "$" or not (text[end : end + 1].isspace() or (c == "~" and inside)):
                loose.setdefault(c, at)
        return loose, opener, closer

    # Where the text of each <a> that may stay open starts. In one, markdown-it links the text on
    # each side of a character reference on its own.
    links = functools.cache(
        lambda: sorted(
            end
            for at, end in _closed_tags(text).items()
            if _LINK_TAG.match(text, at) and not _LINK_CLOSED.match(text, end)
        )
    )

    def ends(first: int, start: int, stop: int) -> bool:
        i = bisect.bisect_right(bounds(), start) - 1
        if _REFERENCE.search(text, start, stop):
            link = bisect.bisect_left(links(), bounds()[i])
            if link < len(links()) and links()[link] <= first:
                return True
        if text.find("|", start, stop) != -1 and table(i):
            return True
        for m in _MARK.finditer(text, start, stop):
            if text[m.start() - 1 : m.end() + 1] == "/*/":
                continue  # "https://web.archive.org/web/*/https://x"
            loose, opener, closer = marks(i)
            c, at = m[0][0], m.start()
            if c in "$^~":  # these need no flanks: remark-math's "$", marked's "~"
                if loose.get(c, first) < first:
                    return True
                if c != "~":
                    continue
            opens, closes = _flanks(text, m)
            if (closes and opener.get(c, at) < at) or (opens and closer.get(c, at) > at):
                return True
        return False

    return ends


def _references(text: str) -> str:
    return _REFERENCE.sub(lambda m: _unescape(m[0]), text)


def _joined_urls(text: str, read: Iterable[re.Match[str]]) -> list[re.Match[str]]:
    """Each URL a client may link that ``read`` (what _BARE_AUTHORITY finds) runs past: one that
    _URL finds in an earlier one's authority, and one inside what _URL or _WWW reads as one. There
    a client ends the first (_URL_END, _end_marks: "https://ok.com/a[https://evil"), or links
    no first one, after a letter ("xhttps://ok.com/https://evil") or with a host it does not
    read. A URL in another's path or query ("https://ok.com/?u=https://x") is not one.
    Linear: each match is cut into pieces, and each is read once."""
    found: list[re.Match[str]] = []
    known = {m.start() for m in read}
    end_marks = _end_marks(text)
    for m in itertools.chain(_URL.finditer(text), _WWW.finditer(text)):
        cuts = [m.start() + at.start() for at in _URL_START.finditer(m[0])]
        if len(cuts) == 1 and m.start() in known:
            continue
        starts: list[int] = []
        ended, unread = True, False
        for start, stop in itertools.pairwise([*cuts, m.end()]):
            if (ended or unread) and (url := _BARE_AUTHORITY.match(text, start, stop)):
                starts.append(start)
                ended = text[start] in "wW"  # linkify-it: a "www." link holds no "https://"
                unread = (
                    unread
                    or text[max(start - 7, 0) : start].lower().endswith(_NO_URL_AFTER)
                    or url.end(1) == stop  # the host runs into the next URL
                    or not url[1][-1:].isalnum()
                    or not _PLAIN_AUTHORITY.fullmatch(url[1])
                    or bool(_UNLINKED_AUTHORITY.match(url[1]))
                    # linkify-it reads "?" and "#" in userinfo
                    or "@" in text[url.end(1) : stop].partition("/")[0]
                )
            ended = (
                ended
                or end_marks(starts[-1] if starts else m.start(), start, stop)
                # with the first letter of the next URL, which dots may stand before
                or bool(_URL_END.search(_BRACES.sub("", _references(text[start : stop + 1]))))
            )
        for start, stop in itertools.pairwise([*starts, len(text)]):
            found += filter(None, [_BARE_AUTHORITY.match(text, start, stop)])
    return found


def _first_hosts(text: str, authorities: Iterable[re.Match[str]]) -> list[str]:
    """Each bare URL whose authority is not plain, up to the end of the name it starts with.
    cmark-gfm runs such a URL on to a space, but micromark ends it at a Unicode space, and
    linkify-it ends the host at any punctuation and reads no userinfo with a bracket or over 50
    characters: "https://evil.com\xa0@ok.com" and "https://evil.com(@ok.com" go to evil.com. A
    name with no dot ("https://{host}", "https://api.{region}.x.com") is no public host."""
    urls = []
    for m in authorities:
        if _PLAIN_AUTHORITY.fullmatch(m[1]):
            continue
        name = "".join(itertools.takewhile(_in_name, m[1]))
        # No label starts so, and what ends in "_", "-" or a code mark ends before it.
        name = re.split(r"\.(?:[._-]|\Z)", name, maxsplit=1)[0].rstrip("_-`")
        if name == m[1]:  # nothing for clients to differ on: the whole URL is read elsewhere
            continue
        if "." in name or name.isdigit() or name[:2].lower() == "0x" or (name and m[0][0] in "wW"):
            urls.append(text[m.start() : m.start(1)] + name)
    return urls


def _linked_urls(text: str, renderer: str = "python-markdown") -> list[str]:
    """URLs a click follows: markdown inline and reference links, autolinks, HTML href on any
    tag (and ping), and bare http(s) and "www." URLs. A superset (code spans and unused definitions included), so
    an extra hit fails closed; each one goes through the same _fetch_host as an image."""
    more = _inline_dests(text, renderer)
    urls = [u for t in re.finditer(r"\]", text) for u in _md_dests(text, t.end(), more)]
    urls += [u for _, dests in _definitions(text) for u in dests]
    urls += _AUTOLINK.findall(text)
    for _, name, value in _html_attrs(text):
        if name in _LINK_ATTRS:
            urls.append(value)
        elif name == "ping":  # a click POSTs to each URL in the list, split after decoding
            urls += [u for v in (_unescape(value), value) for u in _ASCII_WS_RUN.split(v) if u]
    for name, value, *_ in _list_attrs(text) if renderer == "python-markdown" else ():
        if name in ("href", "ping"):
            urls += [u for v in _md_urls(value) for u in (v, *v.split())]
    authorities = list(_BARE_AUTHORITY.finditer(text))
    # Emphasis or a code span that closes right after a host is no part of it: "__www.ok.com__".
    urls += [
        u if re.search(r"[/#]|\?.", u.partition("//")[2] or u) else u.rstrip("*_~`.,:;!?")
        for u in _URL.findall(text) + _WWW.findall(text)
    ]
    joined = _joined_urls(text, authorities)
    # As _URL ends one, and a table cell's or emphasis' end is no part of a host.
    urls += [re.split("[\"')\\]]", m[0], maxsplit=1)[0].rstrip("|*_~`") for m in joined]
    authorities += joined
    urls += [m[0] for m in authorities if "@" in m[1]]
    return list(dict.fromkeys(urls + _first_hosts(text, authorities)))


# Any URL in a mermaid diagram's source: a scheme or "www." anywhere, "//host" where a value
# starts. Mermaid writes a character reference as "#104;" or "#quot;".
_DIAGRAM_URL = re.compile(
    r"""(?:https?:|(?<![\w.@/-])www\.|(?:(?<=["'(=,])|(?<=:[ \t]))[/\\]{2})[^\x00-\x20<>"'`)\]}]+""",
    re.IGNORECASE,
)
_DIAGRAM_REF = re.compile(r"(?<!&)#(\d+|[A-Za-z]\w*);")
# What mermaid removes before it parses: directives anywhere, and comment lines.
_DIAGRAM_DIRECTIVE = re.compile(
    r"%%\{\s*+(?:\w++\s*+:|\w++)\s*+(?:\w++|(?:(?!\}%%)[\s\S])*+)\s*+(?:\}%%)?"
)
_DIAGRAM_COMMENT = re.compile(r"(?m)^[ \t]*+%%[^\r\n]*+(?:\r\n?|\n)?")
# Node data ("A@{ img: //x }") is YAML. Where a key or value of it ends, and what may stand
# before a value: a tag, an anchor, a block scalar's indicator, a comment.
_YAML_BREAK = re.compile(r""":(?=\s|\Z)|(?<=["']):|[{}\[\]]|(?<!\S)[-?](?=\s)""")
_YAML_LEAD = re.compile(r"(?:\s|!<[^>\s]*+>|[!&][^\s,]*+(?=\s)|[|>][-+\d]{0,2}(?=\s)|#[^\r\n]*+)*+")
# What a browser drops from a URL, raw or as a string escape: tabs and line ends (YAML drops the
# spaces around a line end). It strips what _VALUE_LEAD matches from the start.
_VALUE_GAP = re.compile(
    r"(?<!\\)\\++(?:[tnr]|x0[9adAD]|u000[9adAD]|U0000000[9adAD])"
    r"|(?<![ \t])[ \t]*+\\?[\r\n]\s*+|\t"
)
_VALUE_LEAD = re.compile(r"(?:[\x00-\x20\x7f-\xa0\ufeff]|\\[0abefvNLP_ ])*+")
_VALUE_URL = re.compile(
    r"(?:https?:|(?=www\.)|(?=[/\\]{2}))[/\\]*+[^/?#\\]*+[^\x00-\x20]*+", re.IGNORECASE
)


def _diagram_values(text: str) -> list[str]:
    """The URL that each quoted string of a diagram, and each plain or block value in its node
    data, starts with as YAML or JSON and then a browser read it ("ht\\ttps://x" is
    "https://x"). Quotes are not paired: the text after each one is read to the next."""
    pieces = [piece for quote in "\"'" for piece in text.split(quote)[1:]]
    for data in text.split("@{")[1:]:
        for value in _YAML_BREAK.split(data):
            pieces += (value, *re.split(r"[\r\n,]", value))
    urls: list[str] = []
    for piece in dict.fromkeys(pieces):
        flat = _VALUE_GAP.sub("", piece[_YAML_LEAD.match(piece).end() :])  # type: ignore[union-attr]
        for value in (flat, *_string_levels(flat)):
            at = _VALUE_LEAD.match(value).end()  # type: ignore[union-attr]
            if (m := _VALUE_URL.match(value, at)) and not _no_browser_host(m[0]):
                urls.append(m[0].strip())
    return urls


def _diagram_urls(text: str) -> list[str]:
    """Every URL in the mermaid diagrams of ``text``, as written and in its decoded readings, and
    with what mermaid removes first taken out."""
    from agentsec.middleware.validators.readings import _variants

    urls: list[str] = []
    bodies = _diagram_bodies(text)
    bodies += [_DIAGRAM_COMMENT.sub("", _DIAGRAM_DIRECTIVE.sub("", b)) for b in bodies if "%%" in b]
    for body in bodies:
        plain = _DIAGRAM_REF.sub(lambda m: f"&{'#' * m[1].isdigit()}{m[1]};", body)
        plain = _unescape(plain)
        for reading in dict.fromkeys((body, plain)):
            urls += _fetched_urls(reading) + _linked_urls(reading) + _diagram_values(reading)
        for reading in dict.fromkeys((body, plain, *_variants(plain))):
            urls += _DIAGRAM_URL.findall(reading)
    return list(dict.fromkeys(urls))


# A data: URL in a data: URL is read this many levels deep; deeper ones fail closed.
_DATA_URL_DEPTH = 2
_DATA_URL = _RULES.compile("data_url")
_DATA_BASE64 = _RULES.compile("data_base64")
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
