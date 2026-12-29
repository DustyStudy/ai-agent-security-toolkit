"""Rule families for key/value formats: assignments, YAML, name/value pairs, line values."""

from __future__ import annotations

import functools
import re
from collections.abc import Callable
from typing import Any

from agentsec.middleware.redact.fragments import _NOT_LITERAL, _REDACTED
from agentsec.middleware.redact.rule import _Rule
from agentsec.middleware.redact.values import (
    _ESCAPE,
    _LITERAL_PREFIX,
    _NAME_LITERAL,
    _REFERENCE,
    _SCHEME_REFERENCE,
    _fstring_literal,
    _holds_value,
    _list_rule,
    _not_a_closer,
)

# A quote written inside a value in the same quotes, if one still closes it: doubled (YAML, SQL,
# PowerShell, C#), or in the shell's '\'' and '"'"'.
_DOUBLED = r"'(?:\\'|\"'\")?'(?=[^'\n]*+')"
_DOUBLED_DQ = r"\"\"(?=[^\"\n]*+\")"
# What may follow the quote that closes a value of more than one line.
_AFTER_QUOTE = r"[ \t]*+[,;)}\]]*+[ \t]*+(?:(?:#|//)[^\n]*+)?(?:\r?\n|\Z)"
_PLACEHOLDER = re.compile(r"\[REDACTED:[a-z0-9_]+\]\s*+")
# Text whose quotes all pair up. One right after a word (don't) opens nothing, unless the word
# is a string's prefix (f'x').
_PAIRED = (
    r"(?:[^\"'\r\n]|(?:(?<!\w)|(?<=(?<!\w)[bfruBFRU])|(?<=(?<!\w)[bfrBFR]{2}))"
    r"(?:\"(?:\\.|[^\"\\\r\n])*+\"|'(?:\\.|[^'\\\r\n])*+'))*+"
)
_LABEL_CLOSED = re.compile(_PAIRED + r"(?<=[\"'])")
# One of the next 16 lines holds a quote (or, before any code fence, a backtick) that closes what an
# earlier line opened. An apostrophe in a word (it's) closes nothing.
_CLOSED_LATER = re.compile(
    r"(?:\r?\n|\r)(?:[^\r\n]*+(?:\r?\n|\r)){0,15}?"
    + _PAIRED.removesuffix(")*+")
    + r"|(?<=\w)'(?=\w))*+"
    + r"(?:[\"'](?!\w)|(?<=\w)\")"
    r"|(?:(?:\r?\n|\r)[^\r\n`]*+){1,16}+`(?!``)(?:[^\r\n`]*+`[^\r\n`]*+`)*+[^\r\n`]*+(?:[\r\n]|\Z)"
)
# The next line with code on it starts with a string, maybe after an operator or a prefix: what
# print('password:', user,\n 'x') and "password=" +\n "x" go on with. A code fence is none.
_STRING_NEXT = re.compile(
    r"(?:\s++|(?:#|//|--)[^\r\n]*+|/\*[^*]*+(?:\*(?!/)[^*]*+)*+\*/){0,64}+"
    r"[^\w\s\"'`;}]*+[ \t]*+(?:[bfruBFRULN]{1,2}|u8R?)?+(?:[\"']|`(?!``))"
)
# A string or a bracket, and what ends the reading: a blank line or a code fence.
_CODE_TOKEN = re.compile(
    r"\"(?:\\.|[^\"\\\r\n])*+\"|'(?:\\.|[^'\\\r\n])*+'|`[^`]++`|[()\[\]{}]|\n[ \t]*+\r?\n|```|~~~"
)
# Before a key that starts its line, or the text in a JSON or Python string ({"stdout": "KEY=...).
_KEY_HEAD = re.compile(
    r"(?:(?m:^)|(?:(?m:^)|(?<=[:\[,{])|(?<=[:\[,{] ))[\"'])[ \t]*+(?:-[ \t]+)?(?:export[ \t]+)?"
    r"[\"']?(?:\$(?:\w{1,16}:)?|@)?[\w.-]{0,64}\Z",
)


def _quoted_rest(quote: str, unit: str) -> Callable[[re.Match[str]], re.Pattern[str]]:
    """A quoted value's rest: its line and, when the key starts its line (YAML, .env), up to 16
    more, if a quote at a line end closes it (an unclosed one does not withhold what follows)."""
    line = "(?:" + unit + ")*+"
    one = re.compile(line)
    more = re.compile(line + r"(?:(?:\n" + line + "){1,16}+(?=" + quote + _AFTER_QUOTE + "))?")
    return lambda m: more if _KEY_HEAD.search(m.string, max(0, m.start() - 128), m.start()) else one


def _call_goes_on(text: str, start: int) -> bool:
    """Whether the code after ``start`` holds a string and then closes a call or list opened
    before it: print('password:', user,\\n salt, 'x')."""
    depth, string = 0, False
    for token in _CODE_TOKEN.finditer(text, start, start + 2048):
        c = token[0][0]
        if c in "\"'`" and token[0] != "```":
            string = True
        elif c in "([{":
            depth += 1
        elif c in ")]}" and depth:
            depth -= 1
        else:
            return string and c in ")]"
    return False


# Our own placeholder up to the closing quote; in a here-string it stands on a line of its own.
_DONE_STRING = r"(?:\\{1,7}[nrt]|[ \t])*+\[REDACTED:[a-z_]+\](?:\\{1,7}[nrt]|[ \t])*+"


def _quoted_value(quote: str, unit: str) -> dict[str, Any]:
    """The check and rest of a quoted value. In print('password:'[REDACTED:x] the quote closed the
    label and the redaction took the rest of the line, so that placeholder is ours. After a
    quote that opened a value, or with a closing quote on a later line, the value goes on, as it
    may where the next lines hold a string of the same statement."""

    def check(m: re.Match[str]) -> bool:
        if _PLACEHOLDER.fullmatch(m[1]):
            text, start = m.string, m.start(1)
            line = max(text.rfind("\n", 0, start), text.rfind("\r", 0, start)) + 1
            label = _LABEL_CLOSED.fullmatch(text, line, start)
            end = start + len(m[1].rstrip())
            if label and not (
                _CLOSED_LATER.match(text, end)
                or _STRING_NEXT.match(text, end)
                or _call_goes_on(text, end)
            ):
                return False
        return _not_a_closer(m)

    return {"check": check, "rest": _quoted_rest(quote, unit)}


def _multi_line_rules(kind: str, key: str) -> tuple[_Rule, ...]:
    """A quoted value that starts on the line after its quote, for a key that starts its line: up
    to 16 lines, if a quote at a line end closes it (see _quoted_rest)."""

    def check(m: re.Match[str]) -> bool:
        head = _KEY_HEAD.search(m.string, max(0, m.start() - 128), m.start())
        whole = m.group(1).strip()
        return head is not None and _not_a_closer(m) and not _REFERENCE.fullmatch(whole)

    return tuple(
        _Rule(
            kind,
            "secret",
            re.compile(
                key
                + _LITERAL_PREFIX
                + quote
                + r"[ \t]*+(?:\r?\n[ \t]*+){1,16}+"
                + _REDACTED
                + "((?=[^\\s"
                + quote
                + "])(?:"
                + unit
                + r")*+(?:\n(?:"
                + unit
                + ")*+){0,15}+)(?="
                + quote
                + _AFTER_QUOTE
                + ")"
            ),
            check=check,
            group=1,
        )
        for quote, unit in (
            ('"', r"[^\"\\\n]|" + _ESCAPE + "|" + _DOUBLED_DQ),
            ("'", r"[^'\\\n]|" + _ESCAPE + "|" + _DOUBLED),
        )
    )


def _assignment_rules(
    kind: str, key: str, check: Callable[[re.Match[str]], bool] | None, comma: bool = False
) -> tuple[_Rule, ...]:
    """Unquoted, double-quoted and single-quoted values after ``key``. ``comma``: an unquoted one
    is a shell word, so a comma inside it is its own (but not one before the next field, name=).

    Quoted values may hold spaces and escapes, so they get their own rules. ``check`` vets
    the unquoted value only: a quoted one is a literal, unless its "quote" closed the string
    the key is in (input("Password: ") leaves ")").
    """
    more = r",++(?![\w.-]{1,64}[ \t]*[=:])[^\s\"'`<>&,;|)\]}\\]++" if comma else r"(?!)"
    # After a flag, `correct horse battery` is one value: to the mark that closes it.
    marked = r"(`{1,3}|\*{1,3}|_{1,3})(?=\S)(?:(?!\2)[^\n]){1,256}\2[^\s\"'&,;]*+|"
    return (
        _Rule(
            kind,
            "secret",
            # A shorter first part counts when a backslash continues it (KEY=ab\, KEY=\), or a
            # comma and a digit follow.
            re.compile(
                key
                + r"(?!\\{0,7}[\"'])"
                + _REDACTED
                + "("
                + (marked if kind == "cli_credential" else "")
                + r"[^\s\"'&,;]{4,}|[^\s\"'&,;\\]{0,3}\\(?=\r?\n)"
                + (r"|[^\s\"'&,;\\]{1,3}(?=,[^\s\"'&;]{0,64}\d)(?=" + more + "))" if comma else ")")
            ),
            check=check,
            group=1,
            # A trailing backslash continues the value on the next line (shell, .properties).
            rest=re.compile(r"(?:(?<=\\)\r?\n[ \t]*[^\s\"'&,;]*+|" + more + ")*+"),
        ),
        _Rule(
            kind,
            "secret",
            re.compile(
                key
                + _LITERAL_PREFIX
                + r"\"(?!\"\"|"
                + _DONE_STRING
                + r"\")((?:[^\"\\\n]|"
                + _ESCAPE
                + "|"
                + _DOUBLED_DQ
                + r"){1,4096})\"?"
            ),
            group=1,
            **_quoted_value('"', r"[^\"\\\n]|" + _ESCAPE + "|" + _DOUBLED_DQ),
        ),
        _Rule(
            kind,
            "secret",
            re.compile(
                key
                + _LITERAL_PREFIX
                # Not on Python's three quotes: they have their own rule.
                + r"'(?!''|"
                + _DONE_STRING
                + r"')((?:[^'\\\n]|"
                + _ESCAPE
                + "|"
                + _DOUBLED
                + r"){1,4096})'?"
            ),
            group=1,
            **_quoted_value("'", r"[^'\\\n]|" + _ESCAPE + "|" + _DOUBLED),
        ),
        # Python triple quotes ("""x""", '''x'''), which may span lines.
        *(
            _Rule(
                kind,
                "secret",
                re.compile(
                    key
                    + _LITERAL_PREFIX
                    + "("
                    + q
                    + r")(?!\[REDACTED:[a-z_]+\]\1)((?:(?!\1)[^\\]|\\[\s\S]){1,4096})"
                ),
                check=lambda m: _fstring_literal(m, 2),
                group=2,
                rest=re.compile("(?:(?!" + q + r")[^\\]|\\[\s\S])*+"),
            )
            for q in ('"""', "'''")
        ),
        # A value in backslash-escaped quotes (\"x\"): it ends at the next escaped quote.
        _Rule(
            kind,
            "secret",
            re.compile(
                key
                + r"\\{1,7}\"(?!\[REDACTED:[a-z_]+\]\\)"
                + r"((?:[^\"\\\n]|\\(?!\\{0,7}\")[^\n]){1,4096})"
            ),
            group=1,
            rest=re.compile(r"(?:[^\"\\\n]|\\(?!\\{0,7}\")[^\n])*+"),
        ),
        _list_rule(kind, key),
    )


_LINE_START = r"(?m:^)[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?[\w.-]{0,64}?"
# Anywhere else (ENV KEY=..., set KEY=..., -e "KEY=...", `KEY=...`), a '&', ',' or ';' in the
# value's first 4 characters fails closed: the value runs to whitespace or a quote, unless the
# separator starts the next field (Password=abc;Database=app) or no 4-character run follows
# (token: str, x: int). The lookaheads are bounded: unbounded, "pw=a;!" repeated is quadratic.
_SPLIT_VALUE = (
    r"(?!\\{0,7}[\"'])" + _REDACTED + r"(?![^\s\"'&,;]{4})"
    r"(?![^\s\"'`]{0,64}?[&,;][\w.-]{1,64}[=:])"
    r"((?=[^\s\"'`]{0,64}?[^\s\"'`&,;=:]{4})[^\s\"'`]{4,})"
)
# The password of a connection string (Server=h;Password=a,b c;Database=x) runs to the next ";":
# ODBC braces ({a;b}) whole, or up to a ";" that a field or the end follows, or up to the closing
# quote; else one word, since prose may follow.
# A character of it may be an HTML reference (web.config); &quot; before a separator is a closer.
_CONN_CHAR = (
    r"(?:&(?:(?:amp|lt|gt);|(?:quot|apos|#x?\d{2,3});(?![\s,;:}\])<&]|\Z))"
    r"|[^;\"'\r\n\\]|\\(?!\\{0,6}[\"']))"
)
_CONN_PASSWORD = (
    r"(?m)(?<![\w.-])(?i:password|pwd)[ \t]*+=[ \t]*+"
    + _REDACTED
    + r"(\{(?:[^}\"\r\n]|\}\}){1,256}+\}|"
    + _CONN_CHAR
    + r"{1,256}+(?=;[ \t]*(?:[A-Za-z][\w. -]{0,31}=|[\r\"'\\]|$)|(?<!\s)\\{0,7}[\"'])|(?:(?!\s)"
    + _CONN_CHAR
    + r"){1,256}+)"
)
_CONN_KEY = (
    r"(?i:server|data source|host|addr(?:ess)?|port|uid|user(?: ?id|name)?|database(?:name)?|dbname"
    r"|dsn|initial catalog|driver|provider|encrypt|trusted_connection"
    r"|(?:integrated|persist) security(?: info)?)[ \t]*="
)
# The value runs to a blank, so after redaction only a blank or the end follows the placeholder
# (or the brackets of the JSON it was in), or the other fields of a connection string whose password _CONN_PASSWORD cut. Each must be
# name=value up to one of _CONN_KEY: a placeholder written before a bare secret hides nothing.
_LINE_VALUE = (
    r"(?!\\{0,7}[\"'])(?!\[REDACTED:[a-z0-9_]+\](?:[)}\]]{0,8}(?:\s|$)|;(?:[ \t]*+[A-Za-z][\w. -]{0,31}="
    r"[^;\"'\r\n]{0,256}+;){0,16}?[ \t]*+" + _CONN_KEY + r"))(\S{4,})"
)
_CONN_BEFORE = re.compile(r"(?<![\w-])" + _CONN_KEY + r"[^\"'\r\n]*;[ \t]*\Z")
_CONN_AFTER = re.compile(r"[^\"'\r\n]*?;[ \t]*" + _CONN_KEY)
_HTML_REF_END = re.compile(r"&(?:amp|lt|gt|quot|apos|#\w{2,7})\Z")
_SEPARATOR = re.compile(r"[\s,&;]")
_NEXT_FIELD = re.compile(r"[\s,&;][\w.-]{1,64}[ \t]*[=:]")
_FIRST_WORD = re.compile(_NOT_LITERAL + r"([^\s,&;]*+)")


def _first_word_holds(m: re.Match[str], group: int) -> bool:
    """The value's first word is one the assignment rules redact, so a rule for the whole value
    lengthens a finding and makes none of prose ("password=None crashes the form"). A word too
    short for them counts if a digit follows."""
    first = _FIRST_WORD.match(m.string, m.start(group), m.end(group))
    if first is None:
        return False
    if len(first.group(1)) < 4:
        return re.search(r"\d", m.group(group)) is not None
    return _holds_value(first)


def _split_password(m: re.Match[str]) -> bool:
    """A connection string's password with a separator inside (the assignment rules stop there):
    another field of the same ";" list names a server, user or database."""
    value, s, end = m.group(1), m.string, m.end(1)
    if not _SEPARATOR.search(value.rstrip(" \t,&")):
        return False
    # password=x, user=y, and "&amp;" in HTML, whose decoded view has its own match.
    if value[0] != "{" and _NEXT_FIELD.search(value) or _HTML_REF_END.search(value):
        return False
    listed = _CONN_BEFORE.search(s, max(0, m.start() - 256), m.start()) or _CONN_AFTER.match(
        s, end, end + 256
    )
    return listed is not None and _first_word_holds(m, 1) and _holds_value(m)


def _split_run(stop: str, sep: str) -> tuple[str, re.Pattern[str]]:
    """A value (group 1) with a ``sep`` inside, in a format where it runs on to one of ``stop``. A
    separator before the next field (name=) or before nothing ends it. The pattern reads only its
    first 8 parts, for the check; the second one reads on once that passes. Unbounded, a text of
    values that fail the check ("pw=a;!" repeated) was read to its end from each of them."""
    unit = "[^" + stop + sep + "]"
    more = "[" + sep + r"]++(?![\w.-]{1,64}[ \t]*[=:])"
    return (
        r"(?!\\{0,7}[\"'])"
        + _REDACTED
        + "("
        + unit
        + "{0,128}+(?:"
        + more
        + unit
        + "{1,128}+){1,8}+)",
        re.compile("(?:" + unit + "++|" + more + "(?=" + unit + "))*+"),
    )


# The fields beside the password in a libpq string (host=h user=u password=a,b dbname=x) and in a
# StackExchange.Redis one (h:6379,password=a;b,ssl=True).
_DSN_FIELD = r"(?i:host(?:addr)?|port|user|dbname|sslmode|connect_timeout|application_name)="
_REDIS_FIELD = (
    r"(?i:ssl|user|name|abortConnect|allowAdmin|(?:connect|sync|async)Timeout|connectRetry"
    r"|keepAlive|defaultDatabase|sslHost|sslProtocols|serviceName|channelPrefix)="
)


def _beside(before: str, after: str) -> Callable[[re.Match[str]], bool]:
    """A check for a _split_run: ``before`` ends where the key starts or ``after`` follows."""
    head, tail = re.compile("(?:" + before + r")\Z"), re.compile(after)

    def ok(m: re.Match[str]) -> bool:
        if not (_first_word_holds(m, 1) and _holds_value(m)):  # the cheaper check first
            return False
        s, start = m.string, m.start()
        near = head.search(s, max(0, start - 256), start) or tail.match(s, m.end(1), m.end(1) + 256)
        return near is not None

    return ok


# Where a value goes on past the "," ";" or "&" that ends it elsewhere: what comes before its key,
# the value, and what must stand beside them.
_SPLIT_RUNS: tuple[
    tuple[str, tuple[str, re.Pattern[str] | None], Callable[[re.Match[str]], bool]], ...
] = (
    # A URL's query or a form body: to the "&".
    (
        "",
        _split_run(r"\s\"'`<>#&)\\", ",;"),
        _beside(r"[?&](?:amp;)?[\w.-]{0,64}", r"&(?:amp;)?[\w.-]{1,64}="),
    ),
    (
        r"(?<![\w.-])",
        _split_run(r"\s\"'`\\", ",;&"),
        _beside(
            r"(?<![\w-])" + _DSN_FIELD + r"[^\s\"']*[ \t]+",
            r"[ \t]+(?:[\w.-]{1,64}=[^\s\"']*[ \t]+){0,4}?" + _DSN_FIELD,
        ),
    ),
    (
        r"(?<![\w.-])",
        _split_run(r"\s\"'`\\,", ";&"),
        _beside(
            r"[\w.-]:\d{1,5},|(?<![\w-])" + _REDIS_FIELD + r"[^\s\"',;&]*,",
            r",(?:[\w.-]{1,64}=[^\s\"',;&]*,){0,4}?" + _REDIS_FIELD,
        ),
    ),
    # A shell word: -e NAME=a,b, -var name=a,b, --password=a,b, -Dname=a,b. Not --set and -o, which
    # take a list, where only an escaped comma is the value's.
    (
        r"(?<![\w-])-{1,2}(?!(?:set|o|opt|options?)(?![A-Za-z]))"
        r"(?:[A-Za-z][\w-]{0,32}(?:=|[ \t]+))?[\w.-]{0,64}?",
        _split_run(r"\s\"'`<>&;|)", ","),
        lambda m: _first_word_holds(m, 1) and _holds_value(m),
    ),
    (
        r"(?<![\w-])--set(?:-[a-z]{1,16})?(?:=|[ \t]+)[^\s\"']{0,256}?",
        (_REDACTED + r"([^\s\"'`&;|,\\]{0,4096}+(?:\\[^\s\"'][^\s\"'`&;|,\\]*+)++)", None),
        lambda m: _first_word_holds(m, 1),
    ),
)


def _split_argument(m: re.Match[str]) -> bool:
    """A quoted NAME=value whose value holds a separator, and is not a list of fields."""
    value = m.group(2)
    return (
        _SEPARATOR.search(value) is not None
        and not re.match(r"\\{0,7}[\"']", value)
        and not _REFERENCE.match(value)
        and not _NEXT_FIELD.search(value)
        and _first_word_holds(m, 2)
    )


# A value that is a call or a fallback expression carries its literal later on the line:
# os.environ.get("X", "lit"), getenv("X") or "lit", process.env.X || "lit", new String("lit"),
# ConvertTo-SecureString "lit". The value runs to the last literal or closing bracket before ";"
# or the line end (fail closed: a later field on the line goes too), or through a literal cut
# off at the end. A bracket closed on a later line (black wraps a long call as
# get(\n    "X", "lit"\n)) and a backslash continuation carry the value across lines.
# Also from a quoted first argument whose call the typed operator took (x: str = getenv("X", ...
_QUOTED = r"\"(?:[^\"\\\n]|\\.){0,4096}\"|'(?:[^'\\\n]|\\.){0,4096}'|`[^`\n]{0,4096}`"


def _not_scheme_reference(group: int) -> Callable[[re.Match[str]], bool]:
    # Adjacent literals (group 3) that are both names are a lookup or a rename:
    # replace("password", "token").
    return lambda m: (
        not _SCHEME_REFERENCE.fullmatch(m.group(group))
        and (group != 3 or not _NAME_LITERAL.fullmatch(m.group(group)))
    )


def _brackets(inner: str) -> str:
    return r"\((?:" + inner + r"){0,256}\)|\[(?:" + inner + r"){0,256}\]"


# Balanced brackets up to 3 deep, which may span lines. Each element starts with a different
# character, so there is one parse and a failed match backtracks linearly.
_IN_BRACKETS = r"[^()\[\]\"'`]|" + _QUOTED
_BRACKETED = _brackets(_IN_BRACKETS + "|" + _brackets(_IN_BRACKETS + "|" + _brackets(_IN_BRACKETS)))
# await getSecret(...), not getenv (...), [getenv("X"), "lit"]: keyword prefixes, a blank before
# the bracket, and a value that opens with a bracket.
_EXPR_HEAD = (
    r"(?:(?:new|await|yield|typeof|not)[ \t]+){0,2}[A-Za-z_$][\w$.:\[\]-]{0,128}"
    r"(?=[ \t]*[(\[]|[ \t]*(?:\|\||\?\?|or\b)|[ \t]+[rRbBuUfF]{0,2}[\"'`])"
)
# Atomic: a bracket closed later is never re-read as an unclosed one when the match
# backtracks. An unclosed bracket is one character and the value stays on its line.
# One element: a run of up to 64 plain characters, a closing ")" or "]", a quoted string or
# a whole bracket. Every failed start reads up to the cap, so 256 single characters cost
# seconds on 200K characters of "pw=a[[" repeated. A run holds no closer, so the value can
# still end after any ")" or "]".
_EXPR_ELEM = (
    r"[^\r\n;\"'`()\[\]\\]{1,64}+|[)\]]|\\(?:\r?\n|(?![\r\n]))|"
    + _QUOTED
    + r"|(?>"
    + _BRACKETED
    + r"|[(\[])"
)
_EXPR_VALUE = (
    # Not a[b] [c]: placeholders (a value in a JSON string takes the next line's label too:
    # password: x\napi_key: y), with no quote or bracket up to the string's or the line's end.
    r"(?!(?:\[REDACTED:[a-z0-9_]+\][^\"'`()\[\]\r\n]{0,256}+){1,16}+(?:[\"']\s*+[,}\]]|[\r\n]|\Z))"
    r"((?:(?=[(\[]\s{0,64}"
    + _EXPR_HEAD
    + ")|"
    + _EXPR_HEAD
    + r"|(?<=\()(?=(?:"
    + _QUOTED
    + r")[ \t]*(?:,|\)[ \t]*(?:\|\||\?\?|or\b))))"
    # 16 elements, then the rest of the line up to ";" (or past it once a quote opens): a
    # longer expression fails closed rather than ending at an earlier ")" with a literal after
    # it. Under 16, the value ends at its last closer or quote.
    r"(?:(?:" + _EXPR_ELEM + r"){16}[^\r\n;\"'`]*+(?:[\"'`][^\r\n]*)?"
    r"|(?:" + _EXPR_ELEM + r"){0,15}(?:(?<=[\"'`)\]])|[\"'`][^\r\n]*)))"
)


# Each node property must end at a blank, so a run of "!" has one reading (no exponential
# split). Blank lines inside the block are part of it. A line of only blanks has one reading, a
# blank line (read as a value line too, a failed match was exponential in them); one of other
# whitespace (a no-break space, a form feed) is a value line, so the lines after it stay in the
# value. Blank lines after the value are read past the group, so a name after them is still
# found. ``indicator``: the block header;
# ``indent``: what the value's indent must start with (group bi is that indent).
def _yaml_block(indicator: str, indent: str = "") -> str:
    return (
        r"[ \t]*+:(?:[ \t]*+(?:!\S{0,64}|&\S{1,64})(?=[ \t])){0,4}[ \t]*+"
        + indicator
        + r"[ \t]*+(?:#[^\n]{0,256})?\r?\n(?:[ \t]*+\r?\n)*+(?P<bi>"
        + indent
        + r"[ \t]+)"
        + _REDACTED
        + r"(\S[^\r\n]*+(?:(?:\r?\n[ \t]*+(?=\r?\n))*+\r?\n(?P=bi)(?![ \t]*+\r?\n)[^\r\n]*+){0,256})"
        + r"(?:\r?\n[ \t]*+(?=\r?\n))*+"
    )


_YAML_BLOCK = _yaml_block(r"[|>][1-9+-]{0,2}")

# A heredoc (HCL, Ruby, PHP, Perl, the shell's $(cat <<'EOF'): <<EOT, <<-EOT, <<~EOT.chomp,
# PHP's <<<'EOT' (the shell's <<< is a here-string), then up to 256 lines (group 3) to the one that
# is the word alone. With no such line (a text cut short) the value is the next 16. PowerShell's
# here-string (@" to a line that starts with "@) is read the same way. In each, group 2 is what
# ends it.
HEREDOC_OP = (
    r"[ \t]*+(?:[:?]?=>?|:)[ \t]*+"
    r"(?:\\{0,7}[\"']?(?:\$\(|`)[ \t]*+cat[ \t]*+(?:-[ \t]++)?(?!<<<))?"
)
HEREDOC_WORD = r"<<<?[-~]?[ \t]*+\\?([\"']?)([A-Za-z_]\w{0,63}+)\1"
_HEREDOC = (
    HEREDOC_WORD + r"[^\r\n]*+",
    r"[ \t]*+\2[;,)\"`\]]*+[ \t]*+(?:\r?\n|\Z)",
)
_HERE_STRING = (r"@()([\"'])[ \t]*+", r"[ \t]*+\2@")
# What stands between the name and it: =, += or = (, and a type.
HERE_STRING_OP = r"[ \t]*+\+?=[ \t]*+\(?[ \t]*+(?:\[[\w.]{1,64}\][ \t]*+)?"


def _heredoc(name: str, form: tuple[str, str]) -> re.Pattern[str]:
    start, end = form
    return re.compile(
        name
        + start
        + r"\r?\n(?:[ \t]*+\r?\n)*+[ \t]*+"
        + _REDACTED
        + "((?=\\S)(?!"
        + end
        + r")[^\r\n]*+(?:(?:\r?\n(?!"
        + end
        + r")[^\r\n]*+){0,255}+(?=\r?\n"
        + end
        + r")|(?:(?:\r?\n)++[^\r\n]++){0,15}+))"
    )


_URL_QUOTE = r"[\"'<>`](?![\s,:;}\])]|$)"
# A field list's flag word under a credential label (Password:\n- required), not a value.
_NOT_A_FLAG_WORD = r"(?!(?i:required|optional|yes|no|none|n/a)[ \t]*(?:<|\r?\n|\Z))"

# {name, value} objects: the field that names the entry and the one that holds its value
# (HAR, k8s/ECS env, SSM Name/Value, CloudFormation ParameterKey/ParameterValue, 1Password
# label/value, Beanstalk OptionName/Value).
_NV_LABEL = (
    r"(?i:name|key|label|parameter_?(?:key|name)|option_?name|variable|field(?:_?(?:name|id))?)"
)
_NV_VALUE = r"(?i:value|parameter_?value)"
# Other fields of the same object between the two, field by field (so the scan never leaves
# the object): a string, number or literal, or an object or array ("tags": {}) nested up to 3
# deep ("meta": {"a": {"b": 1}}). Group 1 is the quote. Lazily, and each field has one parse
# (runs and repeats are possessive), so a failed scan is linear.
# shortcut: deeper nesting hides the pair from the text rules (a regex cannot count brackets);
# scan_args pairs dicts structurally.
_NEST_RUN = r"[^{}\[\]]{1,1024}+"
# A string in group 1's quotes, of any length.
_NV_STR = r"\1(?:(?!\1)(?:[^\\\n]|\\.))*+\1"


def _nest(inner: str) -> str:
    return r"\{(?:" + inner + r"){0,4096}+\}|\[(?:" + inner + r"){0,4096}+\]"


def _nested(run: str) -> str:
    return _nest(run + "|" + _nest(run + "|" + _nest(run)))


_NESTED = _nested(_NEST_RUN)
_NV_FIELD = (
    # A key or string field of any length (possessive, so one parse): a long one, or one with
    # a quote or bracket in it, cannot break the pair. Strings in a nested value are read as
    # strings ({"a": "{"}); if that does not parse (an escaped quote in escaped text), as runs.
    _NV_STR
    + r"[ \t]*:\s*(?:"
    + _NV_STR
    + "|(?>"
    + _nested(r"(?:(?!\1)[^{}\[\]]){1,1024}+|" + _NV_STR)
    + "|"
    + _NESTED
    + r")|[\w.+-]{1,64})"
)
# shortcut: up to 32 fields between them (a scan per "name"/"value" key reads that many);
# raise it if real objects carry more.
_NV_GAP = r"(?:\s*+,\s*+" + _NV_FIELD + r"){0,32}?\s*"
# YAML lines between "- name: X" and "value: y": comments, blank lines, other keys of the same
# entry (any key, any value length) and block scalar lines, but not a new list item, a
# document separator (--- or ...) or a line indented less than the first key (another
# mapping). _YAML_IN is that indent: the line's own (group yi) plus one if it began "- "
# (ys: the blanks after the "- " beyond the first).
# shortcut: at most 16 lines between them; raise it if real entries carry more.
_YAML_START = r"(?m:^)(?P<yi>[ \t]*)(?P<yd>-[ \t](?P<ys>[ \t]*+))?"
_YAML_IN = r"(?P=yi)(?(yd)[ \t])"
# The other key's column: exactly the first key's, so a deeper line in the gap is a
# nested mapping's field (options:\n    value: x), not the entry's.
_YAML_KEY_IN = r"(?P=yi)(?(yd)[ \t]{2}(?P=ys))"
# Each line is atomic: a blank line reads as both branches, and retrying the other one on a
# failed scan was exponential in the gap length.
# A dash line deeper than the entry is a nested list inside it (tags:\n    - a).
_YAML_GAP = (
    r"(?>(?!(?P=yi)-[ \t])(?!(?:---|\.\.\.)(?!\S))(?:(?=[ \t]*(?:#|\r?\n))|"
    + _YAML_IN
    + r")[^\r\n]*+\r?\n){0,16}?"
)
# A key in optional quotes ("name":), and anchors and tags before a scalar (&n, !!str).
_YAML_Q = r"[\"']?"
_YAML_NODE_PROPS = r"(?:[&!]\S{0,64}+[ \t]++){0,4}+"
_YAML_NAME = (
    _YAML_Q + _NV_LABEL + _YAML_Q + r":[ \t]*" + _YAML_NODE_PROPS + r"[\"']?[^\s\"']{0,128}?"
)
# An inline value (not a block header): a quoted one runs to its closing quote, across lines,
# for up to 4096 characters (an unclosed quote does not withhold the rest of the text; past
# the cap the rest of that line is withheld).
_YAML_INLINE = (
    r":[ \t]+(?!"
    + _YAML_NODE_PROPS
    + r"[|>][1-9+-]{0,2}[ \t]*(?:#|\r?\n|\Z))"
    + _REDACTED
    + r"(\"(?:[^\"\\]|\\[\s\S]){0,4096}+\"?|'[^']{0,4096}+'?|\S[^\r\n]{0,4095}+)"
)


def _yaml_rest(m: re.Match[str]) -> re.Pattern[str]:
    """An inline value's rest: its line, then the lines deeper than the entry's keys (a plain
    scalar's continuation lines, or a quoted one's cut at the cap), at most 256."""
    key_in = re.escape(m["yi"]) + (r"[ \t]{2}" + re.escape(m["ys"]) if m["yd"] else "")
    return re.compile(r"(?:[^\r\n]*\S)?(?:\r?\n" + key_in + r"[ \t]+\S(?:[^\r\n]*\S)?){0,256}+")


# The key's column: its indent, past a list entry's "- ".
_LINE_INDENT = re.compile(r"[ \t]*+(?:-[ \t]++)?")
_NO_REST = re.compile("")


@functools.lru_cache(maxsize=1024)
def _deeper_lines(key_col: int) -> re.Pattern[str]:
    # One token per line, not a comment: a line with blanks (a stack frame under
    # "Password: expired") is not a secret's continuation. Block scalars have their own rule.
    return re.compile(
        r"(?:[ \t]*+\r?\n[ \t]{"
        + str(key_col)
        + r"}[ \t]+[^\s#]\S*+(?=[ \t]*+(?:\r?\n|\Z))){0,256}+"
    )


def _line_rest(m: re.Match[str]) -> re.Pattern[str]:
    """A YAML key's plain value (password: x) goes on over lines deeper than the key, as
    _yaml_rest reads them; KEY=x has no continuation lines."""
    ind = _LINE_INDENT.match(m.string, m.start())
    if ind is None or "=" in m.string[m.start() : m.start(1)]:
        return _NO_REST
    return _deeper_lines(ind.end() - m.start())


# A block scalar (value: |) or a plain scalar on the next lines, deeper than the entry.
_YAML_NV_BLOCK = _yaml_block(r"(?:[|>][1-9+-]{0,2})?", _YAML_IN)


def _yaml_name_first(name: str, value: str) -> re.Pattern[str]:
    return re.compile(
        _YAML_START
        + _YAML_NAME
        + name
        + r"[\"']?[ \t]*(?:#[^\r\n]*)?\r?\n"
        + _YAML_GAP
        + _YAML_KEY_IN
        + _YAML_Q
        + _NV_VALUE
        + _YAML_Q
        + value
    )


def _yaml_value_first(name: str, value: str) -> re.Pattern[str]:
    return re.compile(
        _YAML_START
        + _YAML_Q
        + _NV_VALUE
        + _YAML_Q
        + value
        + r"[^\r\n]*+\r?\n(?="
        + _YAML_GAP
        + _YAML_KEY_IN
        + _YAML_NAME
        + name
        + r"[\"']?[ \t]*(?:#|\r?\n|\Z))"
    )


# The same pair with "=" or ":" after unquoted keys: Terraform HCL (env { name = "X" ... }),
# TOML, YAML flow mappings ({name: X, value: y}), CloudFormation shorthand
# (ParameterKey=X,ParameterValue=y) and helm --set (env[0].name=X,env[0].value=y). Fields of
# the same entry may sit between, but not another entry's name.
_KEY_PATH = r"(?:[\w\[\]-]{1,32}\.){0,4}"
_NVU_SEP = r"\s*+[,;]?\s*+"
_NVU_FIELD = (
    r"(?!"
    + _KEY_PATH
    + _NV_LABEL
    + r"[ \t]*[:=])"
    + _KEY_PATH
    + r"[\w-]{1,64}+[ \t]*[:=][ \t]*(?:\"[^\"\n]{0,1024}\"|'[^'\n]{0,1024}'|"
    + _NESTED
    + r"|[^\s,;{}\[\]\"']{1,256}+)"
)


_NVU_GAP = r"(?:" + _NVU_SEP + _NVU_FIELD + r"){0,16}?" + _NVU_SEP
# The value key's path (env[0].value) only after a gap: a match that starts there would try
# the path at every word character.
_NVU_VALUE_KEY = r"(?<![\w-])" + _NV_VALUE + r"[ \t]*[:=][ \t]*" + _REDACTED


# A Python string or bytes prefix before a quote (name=b'x-api-key', value=b'...').
_STR_PREFIX = r"(?i:[rbuf]{1,2})?"


def _nvu_name(name: str) -> str:
    return (
        r"(?<![\w-])"
        + _NV_LABEL
        + r"[ \t]*[:=][ \t]*"
        + _STR_PREFIX
        + r"(?:\"[^\"\n]{0,128}?"
        + name
        + r"\"|'[^'\n]{0,128}?"
        + name
        + r"'|[^\s\"',;{}]{0,128}?"
        + name
        + r")(?=[\s,;})\]]|\Z)"
    )


# A character of a Markdown cell's value: an escaped pipe (x7\|y) does not end the cell.
_MD_CELL_CHAR = r"[^\s|\\]|\\[^\s]|\\(?=\s|$)"
# A short qualifier after a table label: | Admin password (default) | x |.
_QUALIFIER = r"(?:[ \t]*\([^()|<>\n]{0,48}\))?"
# Inline HTML tags around a table cell's text: <td><b>Password</b></td>, <td><code>x</code>.
_OPEN_TAGS = r"(?:\s{0,64}<[A-Za-z][^<>\n]{0,64}>){0,4}\s*"
# Possessive end: a "<" must follow, and a backtracking \s* split a blank run quadratically.
_CLOSE_TAGS = r"(?:\s{0,64}</[A-Za-z][A-Za-z0-9]{0,9}>){0,4}?\s*+"
