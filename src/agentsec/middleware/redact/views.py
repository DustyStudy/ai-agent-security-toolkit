"""Decoded views of a text (percent and HTML escapes, despaced runs, base64) with offset maps."""

from __future__ import annotations

import base64
import functools
import re
import string
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Any, Literal

from agentsec.middleware.redact.fragments import _AUTH_SEP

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
_TOKEN_CHARS = string.ascii_letters + string.digits + "_-+=./%"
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


# A heredoc's or here-string's opener with its << or quote escaped. The rules read the lines after
# it, which may hold no escape, so its window goes on to the text's end.
_PCT_HEREDOC = re.compile(r"(?i)(?:%(?:25)?3c){2}|@%(?:25)?2[27]")
_ESC_HEREDOC = re.compile(
    r"(?i)(?:&(?:amp;)?(?:lt|#0*+60|#x0*+3c);|\\u003c){2}"
    r"|@(?:&(?:amp;)?(?:quot|apos|#0*+3[49]|#x0*+2[27]);|\\u002[27])[ \t]*+\r?\n"
)


def _heredoc_span(text: str, opener: re.Pattern[str]) -> list[tuple[int, int]]:
    m = opener.search(text)
    return [] if m is None or not _names_label(text) else [(m.start(), len(text))]


def _pct_windows(
    text: str, origin: list[int] | None
) -> list[tuple[str, Sequence[int], Sequence[int]]]:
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
    raw += _heredoc_span(text, _PCT_HEREDOC)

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
    elif g == "ws":
        return {"n": "\n", "r": "\r", "t": "\t"}.get(t[1], t[1])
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


class _Map(Sequence[int]):
    """One of the offset lists that ``make`` returns, made when first read: most views hold no
    finding, and then nobody asks where their characters stand."""

    def __init__(
        self, make: Callable[[], tuple[str, list[int], list[int]]], which: Literal[1, 2]
    ) -> None:
        self.make, self.which = make, which

    def __getitem__(self, at: Any) -> Any:
        return self.make()[self.which][at]

    def __len__(self) -> int:
        return len(self.make()[self.which])


def _mapped(
    text: str, make: Callable[[], tuple[str, list[int], list[int]]]
) -> tuple[str, Sequence[int], Sequence[int]]:
    make = functools.cache(make)
    return text, _Map(make, 1), _Map(make, 2)


def _esc_text(text: str, esc: re.Pattern[str]) -> str:
    """The text that :func:`_esc_round` returns."""
    if (esc := _esc_in(text, esc)).groups:
        return esc.sub(lambda m: _esc_char(m) or m[0], text)
    return esc.sub(lambda m: _ESC_BS[m[0][1]], text)


_ESC_BS = {"n": "\n", "r": "\r", "t": "\t", **{c: c for c in "\"'/\\"}}


def _esc_in(text: str, esc: re.Pattern[str]) -> re.Pattern[str]:
    """``esc``, or a quicker pattern that finds the same in ``text``: a backslash and one more
    character are all there is without an "&" and a "\\u"."""
    return esc if "&" in text or "\\u" in text else _ESC_SHORT.get(esc.pattern, esc)


# An escape whose decoding may leave another: &amp;#112; or, for JSON, \\u0070 and \u0026quot;.
_ESC_TWICE = re.compile(r"(?i)&amp;|\\\\u|\\u0026")


def _esc_windows(
    text: str,
    origin: list[int] | None,
    esc: re.Pattern[str] = _ESC,
    inside: Sequence[tuple[int, int]] = (),
) -> list[tuple[str, Sequence[int], Sequence[int]]]:
    """Decoded views of the windows of ``text`` around JSON string escapes (a \\u0070 in a key,
    \\" around one) and HTML character references (&quot;, &#95;), as :func:`_pct_windows`.
    ``esc``: which escapes (_HTML_REF for HTML references alone). ``inside``: parts that
    :func:`_line_views` has read already. Empty when there is none."""
    spans = _heredoc_span(text, _ESC_HEREDOC)
    at = 0
    esc_in = _esc_in(text, esc)
    for a, b in (*inside, (len(text), 0)):
        spans += [m.span() for m in esc_in.finditer(text, at, a)]
        at = b
    return _windows(text, origin, spans, functools.partial(_esc_decoded, esc=esc))


def _esc_decoded(
    chunk: str, starts: Sequence[int], esc: re.Pattern[str]
) -> tuple[str, Sequence[int], Sequence[int]]:
    twice = _ESC_TWICE.search(chunk) is not None  # double-encoded: one more round, no more

    def view() -> tuple[str, list[int], list[int]]:
        once = _esc_round(chunk, starts, [i + 1 for i in starts], esc)
        return _esc_round(*once, esc) if twice else once

    text = _esc_text(chunk, esc)
    return _mapped(_esc_text(text, esc) if twice else text, view)


# A string that opens with one quote (a CSV cell, C#'s @"...", SQL's '...'), up to the next quote
# that is not doubled, or the text's end, with a doubled one inside. What stands before the quote
# opens a string and what follows starts one, so the text between two strings is not read.
_DOUBLED_STRING = tuple(
    re.compile(
        rf"{q}(?:(?<![\w{q}\\)\]}}.!?]{q})|(?<=(?<!\w)[NnEeRrBbFfUu]{q}))"
        rf"(?=(?:{q}{q})*+(?:\s*+[{{\[]|(?!\\\r?\n)[^\s,;:)\]}}|{q}]))([^{q}]*+(?:{q}{q}[^{q}]*+)++)"
    )
    for q in "\"'"
)


def _doubled_views(
    text: str, starts: Sequence[int] | None, ends: Sequence[int] | None
) -> list[tuple[str, Sequence[int], Sequence[int]]]:
    """The strings of ``text`` with doubled quotes inside (JSON in a CSV column) read once more
    with each pair as one quote, one string a line; up to 3 levels, for a CSV in a CSV."""
    views: list[tuple[str, Sequence[int], Sequence[int]]] = []
    for q, doubled in zip("\"'", _DOUBLED_STRING, strict=True):
        if q + q not in text:
            continue
        view: tuple[str, Sequence[int], Sequence[int]] = (
            text,
            range(len(text)) if starts is None else starts,
            range(1, len(text) + 1)
            if starts is None
            else [i + 1 for i in starts]
            if ends is None
            else ends,
        )
        for _ in range(3):
            if q + q not in view[0]:
                break
            view = _undoubled(*view, q, doubled)
            if view[0]:
                views.append(view)
    return views


# An empty string in code (password: "", or f(x="")) rather than a doubled quote: what may stand
# before it and after it. Not before a value that starts with a mark (Password=""#x"";User=al):
# the next quotes are a pair and close it.
_EMPTY_AFTER = tuple(":=(,[{>-")
_EMPTY_FLAG = re.compile(r"(?<![\w-])--?[A-Za-z][\w-]{0,31}+[ \t]++\Z")  # -Value ""
_EMPTY_BEFORE = re.compile(
    r"(?![)}\]/>#.&;,][^\"'\n]{0,256}?[^\"'\s:=(,\[{>-](?:\"\"|''))(?:[\s,;)\]}/>#.&]|\\[nrt])"
)


def _undoubled(
    text: str, starts: Sequence[int], ends: Sequence[int], q: str, doubled: re.Pattern[str]
) -> tuple[str, Sequence[int], Sequence[int]]:
    out: list[str] = []
    s: list[int] = []  # each character's first and last place in text
    e: list[int] = []
    for m in doubled.finditer(text):
        a, b = m.span(1)
        pair = False  # a doubled quote ends at a
        while (at := text.find(q + q, a, b)) >= 0:
            before = text[a:at].rstrip(" \t")
            # Right after a key in doubled quotes (""password"": "" x"") they open its value.
            opens = pair and not before[:-1].strip(" \t=<-")
            after = before[-1:] in _EMPTY_AFTER or _EMPTY_FLAG.search(text, max(a, at - 48), at)
            if after and not opens and _EMPTY_BEFORE.match(text, at + 2):
                out.append(text[a : at + 2])
                s.extend(range(a, at + 2))
                e.extend(range(a, at + 2))
                a, pair = at + 2, False
                continue
            pair = True
            out.append(text[a : at + 1])
            s.extend(range(a, at + 1))
            e.extend(range(a, at))
            e.append(at + 1)
            a = at + 2
        # A key at one string's end does not read the next string as its value.
        out.append(text[a:b] + "\n;\n")
        s.extend(range(a, b))
        e.extend(range(a, b))
        # The three that end it stand for nothing: they start where the string ends.
        s.extend([~(b - 1)] * 3)
        e.extend([b - 1] * 3)

    def view() -> tuple[str, list[int], list[int]]:
        first, last = starts[:], ends[:]
        return "", [first[i] if i >= 0 else last[~i] for i in s], [last[i] for i in e]

    return _mapped("".join(out), view)


def _windows(
    text: str,
    origin: list[int] | None,
    raw: list[tuple[int, int]],
    decode: Callable[[str, Sequence[int]], tuple[str, Sequence[int], Sequence[int]]],
) -> list[tuple[str, Sequence[int], Sequence[int]]]:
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
        merged: list[list[int]] = []
        for a, b in spans:
            # One character before the run, so the whitespace widening below keeps the word
            # in front of it (the "Bearer" of "Bearer <run>").
            if _TOKEN_RUN.match(text, a):
                a = max(0, len(text[:a].rstrip(_TOKEN_CHARS)) - 1)
            if (r := _TOKEN_RUN.match(text, b)) and _TOKEN_RUN.match(text, b - 1):
                b = r.end()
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


# A string with an escaped line break or tab (a file or a command's output in JSON or a repr) that
# names a credential, up to its end or the text's.
_LINES_STRING = re.compile(
    # b'...': what subprocess returns.
    r"(?:(?<![^\s:,\[{(=])|(?<=(?<!\w)b))(?:\"((?:[^\"\\\n]|\\.)*+)(?:\"|\\?\Z)|'((?:[^'\\\n]|\\.)*+)(?:'|\\?\Z))"
)
_LINES_BREAK = re.compile(r"\\[nt]")
_LINES_LABELS = (
    *("pass", "pw", "key", "secret", "token", "cred", "sig", "auth", "cookie"),
    *("securestring", "psk"),
    # Commands and calls whose password has no label of its own (_CLI_FLAG, _CURL_USER, smbclient).
    *("oracle", "sqlplus", "sql>", "expdp", "impdp", "sqlldr", "dgmgrl", "rman"),
    *("bind_s", "simple_bind", "rabbitmqctl"),
)
# Those that take it in an option or a call's arguments: a text that names one and holds no option,
# no "(" and no escape that may stand for one (a page on "the login of the zip file") has none.
# Here and in _LINES_PLACE each pattern starts with a literal, which re finds fast.
_LINES_COMMANDS = (
    *("curl", "login", "mysql", "redis", "mongo", "ldap", "sqlcmd", "bcp", "osql", "isql"),
    *("psexec", "freerdp", "7z", "zip", "openssl", "ipmitool", "smbclient", "sudo", "ftp"),
)
_LINES_OPTION = re.compile(r"-(?:(?<!\w-)|(?<=\\[nrt]-))")
# "pin:", not "mapping"; words that are common alone, with what follows them in a command:
# connect u/X, exp u/X, net use, Connection(server, dn, X); a .pgpass line (:5432:db:user:).
_LINES_PLACE = tuple(
    re.compile(x)
    for x in (
        "pin" + _AUTH_SEP,
        *(
            word + r"(?:\.exe)?(?:[ \t]|\\t)++[^\s/]{1,128}+/"
            for word in ("conn(?:ect)?", "exp", "imp")
        ),
        r"net(?:\.exe)?(?:[ \t]|\\t)++use",
        r"connection[ \t]*+\(",
        r":(?:\d{1,5}|\*):[^\s:\\]{1,256}+:[^\s:\\]{1,256}+:",
    )
)
_LINES_EDGE = _PCT_REACH + 256  # how far _windows reads past an escape
_LINES_ESC = re.compile(r"(?P<ws>\\[nrt'])|" + _ESC.pattern)
_ESC_SHORT = {
    _ESC.pattern: re.compile(r"\\[\"/\\]"),
    _LINES_ESC.pattern: re.compile(r"\\[nrt'\"/\\]"),
}


def _names_label(text: str) -> bool:
    low = text.lower()
    return (
        any(word in low for word in _LINES_LABELS)
        or any(p.search(low) for p in _LINES_PLACE)
        or (
            any(x in low for x in _LINES_COMMANDS)
            and (
                any(x in low for x in ("(", "&", "%", "/p:", "\\u"))
                or _LINES_OPTION.search(low) is not None
            )
        )
    )


_PCT_WORD = re.compile(r"[\w.%-]+")


def _pct_label(text: str) -> bool:
    """A word with a percent escape, or a doubled one, names a credential once decoded."""

    def once(word: str) -> str:
        return _PCT.sub(lambda m: chr(int(m[0][1:], 16)), word)

    words = {w for w in _PCT_WORD.findall(text) if "%" in w} if "%" in text else set()
    # The "(": an option may stand in the next word.
    return any(_names_label("(" + once(once(w))) for w in words)


def _line_strings(text: str) -> Iterator[tuple[int, int]]:
    """The spans in those strings' quotes, and in a '...' (curl -d '{"a": "x\\n"}') also the "..."."""
    for m in _LINES_STRING.finditer(text):
        a, b = m.span(m.lastindex or 1)
        yield a, b
        if m.lastindex == 2:
            yield from (n.span(1) for n in _LINES_STRING.finditer(text, a, b) if n.lastindex == 1)


# After each string. More lines than a table goes on over: the next string is another text.
_LINES_END = "\n;" + "\n" * 17


def _strings_map(
    text: str, starts: Sequence[int], ends: Sequence[int] | None, spans: list[tuple[int, int]]
) -> tuple[str, list[int], list[int]]:
    """The offsets of what :func:`_line_views` shows of the strings at ``spans``."""
    s: list[int] = []
    e: list[int] = []
    for a, b in spans:
        at = starts[a:b]
        to = [i + 1 for i in at] if ends is None else ends[a:b]
        _, first, last = _esc_round(text[a:b], at, to, _LINES_ESC)
        s += first + [last[-1]] * len(_LINES_END)
        e += last + [last[-1]] * len(_LINES_END)
    return "", s, e


def _line_views(
    text: str, origin: Sequence[int] | None
) -> tuple[list[tuple[str, Sequence[int], Sequence[int]]], list[tuple[int, int]]]:
    """Those strings of ``text`` decoded, so that a table's header, a YAML key or a block starts
    its line; up to 3 levels, for JSON in JSON. And the parts of ``text`` where a window around an
    escape would not reach past its string, so that it shows nothing more."""
    views: list[tuple[str, Sequence[int], Sequence[int]]] = []
    inside: list[tuple[int, int]] = []
    starts: Sequence[int] = range(len(text)) if origin is None else origin
    ends: Sequence[int] | None = None
    for level in range(3):
        if not _names_label(text) and not _pct_label(text):
            break
        out: list[str] = []
        spans: list[tuple[int, int]] = []
        lines = False
        for a, b in _line_strings(text):
            if _LINES_BREAK.search(text, a, b) is None:
                continue
            if not _names_label(text[a:b]) and not _pct_label(text[a:b]):
                continue
            shown = _esc_text(text[a:b], _LINES_ESC)
            # A window decodes a double escape (&amp;quot;) twice, this view once.
            new = level == 0 and (not inside or a > inside[-1][1])
            if new and b - a > 2 * _LINES_EDGE and not _ESC_TWICE.search(text, a, b):
                inside.append((a + _LINES_EDGE, b - _LINES_EDGE))
            lines = lines or "\n" in shown or "\t" in shown
            out.append(shown + _LINES_END)
            spans.append((a, b))
        if not out:
            break
        text, starts, ends = _mapped(
            "".join(out), functools.partial(_strings_map, text, starts, ends, spans)
        )
        if lines:  # else the breaks are a level deeper: this one reads as the text above it
            views.append((text, starts, ends))
            if _pct_label(text):  # _pct_windows reads the break's n in front of it (np%61ss...)
                view = _pct_round(text, starts, ends)
                views.append(_pct_round(*view) if "%25" in text else view)
        elif level == 0:
            inside.clear()  # no view reads them
    return views, inside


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
