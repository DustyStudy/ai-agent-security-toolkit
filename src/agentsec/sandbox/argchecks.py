"""Content checks on tool arguments: injection payloads, agent SSRF and write-back data flow.

The argument rules in :mod:`agentsec.sandbox.policy` check the shape of each declared argument.
These checks read what a string says, whatever its declared type, so a policy that types a
file name or a target as a plain ``string`` is still covered:

* ``traversal``: ``..`` path segments (also ``....//``, ``..;/``, backslashes, percent- and
  fullwidth-encoded) and NUL bytes;
* ``sql``: classic SQL injection shapes (tautologies, ``UNION SELECT``, stacked statements,
  quote-then-comment, time delays, catalog tables);
* ``shell``: command substitution and a command chained after ``;``, ``|``, ``&`` or a newline;
* ``ssrf``: a URL or IP to a non-public address anywhere in a string (also nested in an
  allowed URL's query, the open-redirect shape), a URL with userinfo or a host a URL parser
  reads differently, non-HTTP fetch schemes (``file:``, ``gopher:``, ``dict:``), and a
  ``Host``/``X-Forwarded-Host`` header override in an argument.

Each check is ``off``, ``approve`` or ``deny`` (policy ``arg_checks``, overridable per tool).

Write-back data flow: a tool marked ``returns_sensitive`` records fingerprints of what it
returned on the session; a tool marked ``public_sink`` is then refused (or sent for approval)
when an argument repeats one: a data-like token (one with a digit or ``@``, such as an email,
an account or card number, a key) or a run of five words. Only fingerprints are kept.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import html
import ipaddress
import itertools
import json
import re
import unicodedata
from collections.abc import AsyncIterable, Awaitable, Iterable, Iterator, Mapping
from typing import Any
from urllib.parse import unquote, urlsplit

CHECKS = ("traversal", "sql", "shell", "ssrf")
ACTIONS = ("off", "approve", "deny")


def _snake(name: str) -> str:
    """``name`` with its camel-case words split by ``_`` (``HTTPRequest`` -> ``HTTP_Request``)."""
    # "(?!s...)" keeps a plural acronym whole: imageURLs -> image_URLs, not image_UR_Ls.
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z](?!s(?![a-z]))[a-z])", "_", name)


# An argument a tool will fetch or connect to, by its name (snake, kebab or camel case), also
# read without a scheme ("10.0.0.5:8080/x"). The wider _TARGET_ARG names (src, dest, target...)
# often hold a file path or a version: an argument so named counts only when its whole value is
# a URL (holds_target), and a nested key so named makes the mapping a target.
_HOST_ARG = re.compile(
    r"(?:^|[_\-.])(?:urls?|uris?|endpoints?|hosts?|host[_\-.]?names?|base_?urls?|hrefs?|webhooks?"
    r"|address(?:es)?|addrs?|servers?|ips?|ip_?address(?:es)?|dsn|conn_?str|connection_?string)$",
    re.IGNORECASE,
)
_TARGET_ARG = re.compile(
    _HOST_ARG.pattern[:-2] + r"|(?:link|target|location|src|site|dest|destination|callback"
    r"|redirect|remote|origin|repo)s?|prox(?:y|ies)|repositor(?:y|ies))$",
    re.IGNORECASE,
)
# An argument of a fetch tool that says what to fetch (not where to save it: dest, output).
_SOURCE_ARG = re.compile(
    r"(?:^|[_\-.])(?:(?:link|target|location|src|site|page|callback|redirect|remote|origin|repo)s?"
    r"|prox(?:y|ies)|repositor(?:y|ies))$",
    re.IGNORECASE,
)
# A tool that fetches whatever it is given: every argument is a target.
_FETCH_TOOL = re.compile(
    r"(?:^|[_\-.])(?:fetch|http|https|request|requests|curl|wget|download|browse|browser|"
    r"navigate|scrape|crawl|web|url|uri|visit|httpget|httppost|webfetch|urlfetch|fetchurl|"
    r"geturl|openurl|webget|fetcher|downloader|scraper|crawler|browser)(?:v?\d+)?(?:$|[_\-.])",
    re.IGNORECASE,
)
# An argument that is text the tool writes or sends, not a target, even when it holds a URL.
_CONTENT_ARG = re.compile(
    r"(?:^|[_\-.])(?:body|content|contents|text|data|message|msg|payload|new|old|new_string"
    r"|old_string|code|patch|diff|note|notes|comment|description|prompt|html|markdown)$",
    re.IGNORECASE,
)
# A whole value that is a URL (a scheme, or "//host"), or an scp-style git remote
# (git@host:org/repo), with nothing else around it. Blanks count as part of it once the host has
# ended ("http://host/a b"), around the port ("http://host:80 /a"; urllib reads it with int(), so
# "+8_0" too) and in the userinfo before an "@", since clients encode or drop them; so text that
# starts with a URL and its path ("http://host/ is down") is read as a target too, but not
# "http://host:80 is down".
_URL_START = r"(?:[a-z][a-z0-9+.\-]*:[/\\]{2}|//|(?:https?|wss?|ftps?):)"
_USERINFO = r"(?:[^/?#@]*+@)"
_URL_VALUE = re.compile(
    # "//host" only with forward slashes: a bare "\\server\share" is a Windows file path.
    _URL_START + r"(?:\S++|[/\\]*+" + _USERINFO + r"*+[^\s/?#\\@]++"
    r"(?:\s*+:)?+(?:(?<=:)\s*+\+?+\d[\d_]*+)?+(?:\s*+[/?#\\].*+)?)"
    r"|[\w.\-]+@[\w.\-\[\]:][\w.\-\[\]]*+:(?:\S.*+)?",
    re.I | re.S,
)
# The start of an scp-form remote in a _TARGET_ARG argument: "git@host:org/x", and in one named
# as a git remote or a host also "git@host: x" and "host.name:x", unless a number follows, a port
# (under "target" or "src" that is a module's entry point, a package or a mount).
_SCP = re.compile(r"[^\s/?#\\:@]++@[^\s/?#\\:@]++:(?!//)(?=\S)")
_GIT_SCP = re.compile(
    r"[^\s/?#\\:@]++@[^\s/?#\\:@]++:(?!//)|(?:[\w\-]++\.)++[\w\-]++:(?!//)(?=[^\s\d])"
)
_GIT_ARG = re.compile(
    _HOST_ARG.pattern[:-2] + r"|remotes?|origin|repos?|repositor(?:y|ies))$", re.IGNORECASE
)
# What may stand around a URL without stopping a client: control characters and blanks, quotes,
# brackets, invisible characters.
_AROUND = (
    "".join(map(chr, (*range(0x21), 0x7F, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200E))))
    + "\u2028\u2029\u202f\u205f\u2060\u3000\ufeff\"'`<>[](){}"
)


def _url_text(value: str) -> str:
    """``value`` as a URL parser starts reading it: nothing around it, no tab or line end, no
    ``URL:`` in front (urllib drops it)."""
    text = re.sub(r"[\t\r\n]", "", value.strip(_AROUND))
    return text[4:].lstrip(_AROUND) if text.startswith("URL:") else text


def _json(value: str) -> Any:
    """What a JSON config in a string (``spec='{"url": ...}'``) holds, or None."""
    text = value.lstrip("\ufeff \t\r\n")
    if text[:1] not in ("{", "[", '"'):
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


# Tools whose job is a shell command or a SQL query, by whole words of the name; exec,
# execute and run only as the whole name or with what they run (execute_trade is not a shell).
_SHELL_TOOL = re.compile(
    r"(?:^|[_\-.])(?:shell|bash|sh|zsh|pwsh|powershell|cmd|command|commands|terminal|console"
    r"|subprocess)(?:$|[_\-.])"
    r"|^(?:exec|execute|run)(?:[_\-.](?:code|python|js|node|script|in[_\-.]terminal))?$",
    re.IGNORECASE,
)
_SQL_TOOL = re.compile(
    r"(?:^|[_\-.])(?:sql|query|db|database|sqlite|postgres|postgresql|mysql|bigquery|"
    r"snowflake|duckdb)(?:$|[_\-.])",
    re.IGNORECASE,
)


def is_native(tool: str, check: str) -> bool:
    """Whether ``tool``'s job is the syntax ``check`` looks for (a shell, a SQL query)."""
    name = _snake(tool)
    if check == "shell":
        return bool(_SHELL_TOOL.search(name))
    if check == "sql":
        return bool(_SQL_TOOL.search(name))
    return False


def is_host_arg(arg: str, declared_type: str | None) -> bool:
    """Whether the argument's own name or declared type says it is a host or URL."""
    return declared_type == "url" or bool(_HOST_ARG.search(_snake(arg)))


def is_content_arg(arg: str) -> bool:
    """Whether the argument is text the tool writes or sends, by its name (``body``)."""
    return bool(_CONTENT_ARG.search(_snake(arg)))


def is_fetch_target(tool: str, arg: str, declared_type: str | None) -> bool:
    """Whether ``tool``'s argument ``arg`` names something the tool fetches or connects to."""
    return is_host_arg(arg, declared_type) or bool(_FETCH_TOOL.search(_snake(tool)))


def _remote(arg: str, value: str, under: str) -> str | None:
    """``git@host:`` when ``value`` is an scp-form remote in an argument named as a target, or
    right below a mapping in one, ``under`` (``remotes={"upstream": ...}``)."""
    names = [_snake(arg), _snake(under)]
    if not any(map(_TARGET_ARG.search, names)):
        return None
    m = (_GIT_SCP if any(map(_GIT_ARG.search, names)) else _SCP).match(_url_text(value))
    return m and m[0]


_PLURAL = re.compile(r"[^s]s$", re.I)  # hosts, not address
# A key that a record of settings has, or a host's own name whole ("url", not "db-server").
_RECORD_KEY = re.compile(r"(?:id|name|command|path)$", re.I)


def _entries(arg: str, value: dict[Any, Any], listed: bool) -> Iterator[tuple[str, Any, str]]:
    """The keys and values of a mapping in ``arg``, each with ``arg`` when the value stands right
    below a plural name (``hosts={"primary": ...}``), else "". A mapping in a list (``listed``)
    with a :data:`_RECORD_KEY` or a host-named key is a record of settings
    (``servers=[{"name": ..., "config": ...}]``): there only ``name`` may be the host."""
    plural = _PLURAL.search(_snake(arg)) is not None
    record = listed and any(
        _RECORD_KEY.match(k) or _HOST_ARG.match(_snake(k)) for k in map(str, value)
    )
    for k, v in value.items():
        key = str(k)
        named = plural and not is_content_arg(key) and (not record or key.lower() == "name")
        yield key, v, arg if named else ""


def holds_target(
    arg: str, value: Any, depth: int = 0, *, under: str = "", listed: bool = False
) -> bool:
    """Whether an argument's value is a fetch target whatever the names say: a string that is
    a whole URL or an scp-form remote (outside an argument named as content, such as
    ``body``), or a mapping with a target-named key (``options={"url": ...}``). A URL inside longer text is not a target."""
    if depth > _MAX_DEPTH:
        return True  # strings() refuses it too
    if isinstance(value, str):
        if is_content_arg(arg):
            return False
        if (held := _json(value)) is not None:
            return holds_target(arg, held, depth + 1, under=under, listed=listed)
        return bool(_remote(arg, value, under)) or bool(_URL_VALUE.fullmatch(_url_text(value)))
    if isinstance(value, dict):
        return any(
            bool(_TARGET_ARG.search(_snake(k))) or holds_target(k, v, depth + 1, under=below)
            for k, v, below in _entries(arg, value, listed)
        )
    if isinstance(value, list | tuple):
        return any(holds_target(arg, v, depth + 1, under=under, listed=True) for v in value)
    return False


# "address" also names a mail address: "ops@corp.local" there is no host with userinfo.
_ADDRESS_ARG = re.compile(r"(?:^|[_\-.])(?:address(?:es)?|addrs?)$", re.IGNORECASE)
_MAILBOX = re.compile(r"[^@/]*+(?:@[^@/?#\\:]*+)++", re.S)
# An IAM member ("user:alice@corp.local"): a principal for a tool that is a fetch tool only by
# the word "request" (request_access), a user and password for any other (curl, http_request).
_PRINCIPAL = re.compile(
    r"\s*+(?:user|group|serviceAccount|team|domain):[^@/:]*+@[^@/?#\\:]*+", re.I
)
_REQUEST = re.compile(r"(?<=[_\-.])request(?!s)|request(?=[_\-.])", re.I)
# One host of a list written as a string: up to a comma, ";" or line end outside braces.
_LIST_ITEM = re.compile(r"(?:\{[^{}]*+\}|[^,;\r\n])++")
_ADDRESSED = re.compile(r"[/\\]|:\d")  # a path or a port

# What the hosts of one call may cost to judge, in characters: each expansion of a curl pattern
# and each host of a list in a string costs its length and _HOST_COST. More is refused.
HOST_BUDGET = 1_000_000
_HOST_COST = 200


def _host_parts(value: str, items: list[str], words: bool) -> Iterator[tuple[str, bool]]:
    """The hosts of a list written as one string (``a.example,localhost``), and with ``words``
    the ones between blanks. With each, whether only an internal name counts: behind a path or in
    a connection string, a number is no address (``/@10.5,10.7``), and "MySQL 10.4" is a version.
    Behind a query or a path and a blank, a name counts only with a path or port of its own."""
    if _ADDRESS_SCHEME.match(value):
        return
    conn = re.match(r"[^/?#\\@:=]*+=", value) is not None
    path = query = False
    for item in items:
        split = item.split() if words else [item]
        hosts = all(re.search(r"[.:]", w) for w in split)
        for w in [item, *split] if len(split) > 1 else split:
            text = w.strip()
            # "['a.example', 'localhost']": a bracket around the list, not one of "[::1]".
            if text.count("[") != text.count("]"):
                text = text.strip(_AROUND)
            blank = w is not item
            if (
                text
                and text != value
                and not (conn and "@" in text)
                and (not (query or (path and blank)) or _ADDRESSED.search(text))
            ):
                yield text, conn or path or query or (blank and not hosts)
            if blank or len(split) == 1:
                rest = text.partition("://")[2] or text
                path = path or "/" in rest or "\\" in rest
                query = query or "?" in rest or "#" in rest


def host_texts(
    tool: str,
    arg: str,
    value: Any,
    declared_type: str | None,
    depth: int = 0,
    *,
    budget: list[int],
    placed: bool = False,
    under: str = "",
    listed: bool = False,
) -> Iterator[tuple[str, bool]]:
    """The strings of an argument that name a host by their place, so a value without a scheme
    is one too: under a host-named argument or nested key, alone or in a list, also in a JSON
    string. With each, whether only an internal *name* counts (:func:`bare_host_reasons`): for
    what a fetch tool is told to fetch under a wider name (``curl(target=...)``), and for the
    values right below a mapping in a plural one (``hosts={"primary": ...}``: ``placed``), where
    a deeper mapping is a record of its own, as one under a singular name is
    (``server={"command": ...}``) and one in a list may be (:func:`_entries`), and for an
    scp-form remote (``clone(repository="git@host:x")``, :func:`_remote`). A number is read as
    text, unless the policy declares the argument as one (``read_memory(address: integer)``). A
    mapping in an
    argument named as content (``data={"server": ...}``) is data, as its JSON string is. A list in
    a string is read as a whole and host by host, which ``budget`` pays (see HOST_BUDGET)."""
    if depth > _MAX_DEPTH:
        raise Unreadable("nested too deeply to check")
    name = _snake(arg)
    host_arg = is_host_arg(arg, declared_type)
    place = host_arg or bool(_SOURCE_ARG.search(name) and _FETCH_TOOL.search(_snake(tool)))
    if (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and declared_type not in ("integer", "number")
    ):
        value = str(value)  # 2130706433 and 127.1 are addresses in a URL too
    if isinstance(value, str):
        if not is_content_arg(arg) and (held := _json(value)) is not None:
            yield from host_texts(
                tool,
                arg,
                held,
                declared_type,
                depth + 1,
                budget=budget,
                placed=placed,
                under=under,
                listed=listed,
            )
            return
        if remote := _remote(arg, value, under):
            yield remote, True
        if not place and not placed:
            return
        address = host_arg and _ADDRESS_ARG.search(name) is not None
        # "request_access(target='a@corp.local')" is no fetch; "u:p@host" is.
        principals = not host_arg and not _FETCH_TOOL.search(_REQUEST.sub("", _snake(tool)))

        def mailbox(text: str) -> bool:
            if "@" not in text or not (address or not host_arg):
                return False
            if principals and _PRINCIPAL.fullmatch(text):
                return True
            return (address or ":" not in text) and _MAILBOX.fullmatch(text) is not None

        items = _LIST_ITEM.findall(value)
        hosts = [i for i in items if not mailbox(i)]
        if hosts and not mailbox(value):
            yield value, not host_arg
        for text, names_only in _host_parts(value, hosts, words=host_arg):
            budget[0] -= len(text) + _HOST_COST
            yield text, names_only or address or not host_arg
    elif isinstance(value, dict):
        if is_content_arg(arg):
            return
        for k, v, below in _entries(arg, value, listed):
            here = place and below != ""
            yield from host_texts(
                tool, k, v, None, depth + 1, budget=budget, placed=here, under=below
            )
    elif isinstance(value, list | tuple | set | frozenset):
        for v in value:
            yield from host_texts(
                tool,
                arg,
                v,
                declared_type,
                depth + 1,
                budget=budget,
                placed=placed,
                under=under,
                listed=True,
            )


# A session stops recording past this many fingerprints and then treats every public sink
# call as a hit (fail closed), so one huge tool result cannot grow memory without bound.
MAX_FINGERPRINTS = 200_000
# Chunk windows (see _WINDOW) a session keeps, on their own budget: past it no more are
# recorded, and nothing else changes (the whole-token fingerprints still guard every sink).
MAX_WINDOWS = 200_000
_SHINGLE = 5
_MAX_TEXT = 1_000_000  # characters of one string read per check; the rest is a hit by itself


class Unreadable(ValueError):
    """A value nested or encoded past what the checks read; callers treat it as a hit."""


_MAX_DEPTH = 64


def strings(value: Any, depth: int = 0, shown: bool = True) -> Iterator[tuple[str, bool]]:
    """Every string in a JSON-like value (numbers as text), with whether it is a mapping key.
    An object outside any other object is also read as ``str()``: adapters show the model
    ``json.dumps(result, default=str)``, which may differ from its fields (a UUID's hex, an
    IP address, a pydantic field excluded from ``model_dump()``).
    Raises :class:`Unreadable` past 64 levels of nesting."""
    if depth > _MAX_DEPTH:
        raise Unreadable("nested too deeply to check")
    if isinstance(value, str):
        yield value, False
    elif isinstance(value, dict):
        for k, v in value.items():
            if k is not None and not isinstance(k, bool):
                yield str(k), True
            yield from strings(v, depth + 1, shown)
    elif isinstance(value, list | tuple | set | frozenset):
        for v in value:
            yield from strings(v, depth + 1, shown)
    elif value is None or isinstance(value, bool):
        return
    elif isinstance(value, int | float):
        yield str(value), False
    elif isinstance(value, bytes | bytearray | memoryview):
        b = bytes(value)
        yield b.decode("utf-8", "replace"), False
        # UTF-16 text (a BOM, or ASCII with a NUL in every other byte) read as UTF-8 has
        # its tokens split by NULs, while the model reads it fine from the bytes repr.
        if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
            yield b.decode("utf-16", "replace"), False
        elif len(b) > 1 and not any(b[1::2]):
            yield b.decode("utf-16-le", "replace"), False
        elif len(b) > 1 and not any(b[0::2]):
            yield b.decode("utf-16-be", "replace"), False
    else:
        held = _fields(value)
        if shown and not isinstance(held, str):
            # Only the outermost object: str() of it already holds the reprs inside, so
            # reading each nested object's str() again would cost depth times the text.
            try:
                text = str(value)
            except Exception as exc:  # noqa: BLE001 - a hostile __str__ fails closed
                raise Unreadable(f"unreadable {type(value).__name__}") from exc
            if len(text) > MAX_RECORD_CHARS:
                raise Unreadable("too large to check")
            yield text, False
        yield from strings(held, depth + 1, False)


def _fields(value: Any) -> Any:
    """What an object holds, as plain containers: ``model_dump()`` (pydantic, the MCP
    ``CallToolResult``), dataclass fields (slots too), ``__slots__``, ``vars()``, a mapping's
    items, a re-iterable collection (deque, dict views). A one-shot iterator, an async iterable
    or an awaitable is not consumed (the caller still needs it): it raises
    :class:`Unreadable`. Otherwise ``str()``."""
    if isinstance(value, type):
        return str(value)
    try:
        dump = getattr(value, "model_dump", None)
        if callable(dump):
            return dump()
        # Before the fields: a file object (StringIO, TextIOWrapper) has an empty __dict__, and
        # a stream object's fields need not hold what it yields.
        if isinstance(value, Iterator | AsyncIterable | Awaitable):
            raise Unreadable("a one-shot or async iterator or an awaitable cannot be checked")
        if dataclasses.is_dataclass(value):
            return {f.name: getattr(value, f.name, None) for f in dataclasses.fields(value)}
        if isinstance(value, Mapping):
            return dict(value.items())
        held: dict[str, Any] = {}
        for cls in type(value).__mro__:  # __slots__ of every class, also beside a __dict__
            slots = cls.__dict__.get("__slots__", ())
            for n in [slots] if isinstance(slots, str) else slots:
                if n not in ("__dict__", "__weakref__"):
                    held[n] = getattr(value, n, None)
        if isinstance(value, BaseException):
            held["args"] = value.args
        if hasattr(value, "__dict__"):
            held.update(vars(value))
        if held or hasattr(value, "__dict__"):
            return held
        if isinstance(value, Iterable):
            return list(value)
        return str(value)
    except Unreadable:
        raise
    except Exception as exc:  # noqa: BLE001 - a hostile __getattr__ or __str__ fails closed
        raise Unreadable(f"unreadable {type(value).__name__}") from exc


# \uXXXX, \xXX and IIS %uXXXX escapes.
_UNICODE_ESCAPE = re.compile(r"(?:\\u|%[uU])([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
# Slash look-alikes that Windows best-fit code pages turn into "/" or "\\" ("WorstFit"); the
# yen and won signs are the backslash of the Japanese and Korean code pages (cp932, cp949).
_SLASHES = str.maketrans(
    dict.fromkeys("\\\u2215\u2216\u2044\u29f5\u29f8\u29f9\ufe68\uff3c\u00a5\u20a9", "/")
)
_BASE = (
    lambda t: _nfkc(t),
    html.unescape,
    lambda t: _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), t),
    unquote,
)
_IDNA_DOTS = str.maketrans(dict.fromkeys("\u3002\uff0e\uff61", "."))
_URLISH = (
    lambda t: t.replace("+", " ") if "+" in t else t,  # form encoding
    lambda t: re.sub(r"[\t\r\n]", "", t),  # WHATWG URL parsers drop these
    lambda t: t.translate(_IDNA_DOTS),  # IDNA reads these as label separators: 127\u30020...
)
_MAX_ROUNDS = 8


def _chain(text: str, decoders: tuple[Any, ...]) -> list[str]:
    """Each step of applying ``decoders`` in turn, repeated until nothing changes."""
    out: list[str] = []
    for _ in range(_MAX_ROUNDS):
        before = text
        for decode in decoders:
            text = decode(text)
            out.append(text)
        if text == before:
            return out
    raise Unreadable("encoded too many times to check")


def readings(text: str) -> list[str]:
    """The text as written and as a receiving parser may decode it: each decoder alone, and
    all of them in turn until nothing changes (so HTML inside percent inside HTML is read):
    NFKC (fullwidth dots and slashes), HTML character references, ``\\u``/``\\x`` escapes,
    percent-decoding, then also ``+`` as a space and tabs and newlines dropped. Raises
    :class:`Unreadable` for text still changing after 8 rounds."""
    found = [text, *(d(text) for d in (*_BASE, *_URLISH))]
    found += (steps := _chain(text, _BASE))
    found += _chain(steps[-1], (*_BASE, *_URLISH))
    return list(dict.fromkeys(found))


# ---------------------------------------------------------------- injection payloads
# "(?<!\.)" keeps a long run of dots linear: each run is tried from its first dot only.
# Overlong UTF-8 dots and slashes (%c0%ae, %c0%af) are refused as written: strict decoders
# reject them, but legacy ones read "../".
_TRAVERSAL = re.compile(
    r"(?:^|[/;])\.{2,}(?:[/;]|$)|(?<!\.)\.{2,}[/;]|\x00"
    r"|%(?:c0%a[ef]|e0%80%a[ef]|c1%9c|c1%1c|c0%2e|c0%2f|c0%5c)",
    re.IGNORECASE,
)
_SQL = re.compile(
    r"""['"`)]\s*+(?:or|and|xor|\|\||&&)\s*+(?:not\s++)?['"(]?\w*['")]?\s*+(?:=|<>|!=|<|>|\blike\b|\bis\b)"""
    r"""|['"`)]\s*+(?:or|and|xor)\s++(?:true|false|\d+)\b"""
    r"""|['"`]\s*+xor\s*+['"`]"""
    # Numeric context: 1 OR 2>1, 1 || 1=1, 1 OR 3-2=1, 1 AND (SELECT 1)=1
    r"|(?:\b(?:or|and|xor)\b|\|\||&&)\s*+\(*+\s*+\d+\s*+(?:[-+*/]\s*+\d+\s*+)?(?:=|<>|!=|<|>)\s*+\d"
    # A subquery after a boolean or a concatenation: AND (SELECT ...), '||(SELECT ...)||', '+(SELECT
    r"|(?:\b(?:or|and|xor)\b|\|\||&&|'\s*+\+)\s*+\(\s*+select\b"
    # A quote break, then a function call compared: x' AND substring(password,1,1)='a
    # (also in brackets, with quoted arguments: x' AND (ascii(substring('a',1,1)))>64)
    r"""|['"`]\s*+(?:or|and|xor|&&|\|\|)[\s(]*+(?:not\b[\s(]*+)?`?[\w.]+`?\s*+\([^;]{0,100}?\)"""
    r"[\s)]*+(?:=|<>|!=|<|>|like\b|in\b|is\b|between\b|regexp\b|rlike\b)"
    # OR TRUE, OR NOT 0, 1 OR 1 IN (1), OR 0x1=0x1, ' OR 'a' BETWEEN/IN/REGEXP/RLIKE ...
    r"|(?:\bor\b|\|\|)\s*+(?:not\s++)?(?:true|false|not\s++0)\b"
    r"|\d\s*+(?:\band\b|&&)\s*+(?:not\s++)?(?:true|false)\b"
    # A literal then a comparison: 1 OR 1 BETWEEN 0 AND 2, OR 'a' LIKE 'a', OR 0x1 LIKE 0x1,
    # OR 1 IS NOT NULL, OR NOT 1=2, OR 1 IN (1).
    r"|(?:\bor\b|\|\|)\s*+(?:not\s++)?\(*+\s*+(?:\d+|0x[0-9a-f]+|'[^']{0,64}')\s*+(?:not\s++)?"
    r"(?:=|<>|!=|<|>|like\b|in\s*+\(|between\b|is\b|regexp\b|rlike\b)"
    r"|'\s*+(?:or|and)\s++'[^']{0,64}'\s*+(?:not\s++)?"
    r"(?:between|in|regexp|rlike|like|sounds\s++like)\b"
    r"|\bunion\b[\s(]*+(?:all\b|distinct(?:row)?\b)?[\s(]*+select\b"
    # A stacked statement: ";" then any SQL statement verb, in any form ("; select(1)",
    # "; delete users"), unless an English pronoun or article follows ("; update me").
    r"|;[\s(]*+(?:select|insert|update|delete|replace|merge|upsert|values|table|with|drop"
    r"|create|alter|truncate|rename|comment|grant|revoke|deny|exec|execute|call|do|declare"
    r"|set|reset|show|describe|explain|use|copy|load|load_extension|attach|detach|pragma"
    r"|vacuum|analyze|reindex|cluster|lock|unlock|handler|flush|install|uninstall|prepare"
    r"|deallocate|begin|commit|rollback|savepoint|kill|shutdown|backup|restore|bulk"
    r"|dbcc|waitfor|checkpoint|listen|notify|discard|refresh|purge|optimize|repair|import"
    r"|cache|change|xa|signal|resignal|raiserror|throw|openrowset|reconfigure|(?:sp|xp)_\w+)\b"
    r"(?![ \t]++(?:me|you|us|them|him|her|it|the|a|an|my|your|our|their|this|that|these"
    r"|those|by|up|out|in|to|for|of|and|or|please|later|here|there|now|again|soon)\b)"
    r"""|'\s*+(?:--|#|/\*)"""
    r"|'\s*+(?:group\s++by|order\s++by|having)\b|\bhaving\s++\d+\s*+=\s*+\d+"
    r"|\b(?:sleep|pg_sleep|benchmark|dbms_pipe\.receive_message|load_file|extractvalue"
    r"|updatexml|utl_inaddr\.get_host_name)\s*+\("
    r"|\bwaitfor\s++(?:delay|time)\b"
    r"|\b(?:information_schema|sqlite_master|sqlite_schema|pg_catalog|pg_shadow|mysql\.user"
    r"|xp_cmdshell|sys\.objects|sysobjects)\b"
    r"|\binto\s++(?:out|dump)file\b",
    re.IGNORECASE,
)
_CMDS = (
    r"(?:rm|curl|wget|nc|ncat|netcat|socat|bash|sh|zsh|dash|ksh|csh|cat|tac|head|tail|less"
    r"|more|whoami|id|uname|hostname|ifconfig|ip|env|printenv|set|ls|dir|powershell|pwsh"
    r"|cmd(?:\.exe)?|python[0-9.]*|perl|ruby|php|node|ping|nslookup|dig|host|chmod|chown"
    r"|mkfifo|telnet|ssh|scp|base64|xxd|eval|exec|sleep|timeout|echo|printf|touch|cp|mv"
    r"|kill|pkill|crontab|nohup|sudo|su|tftp|ftp|certutil|bitsadmin|mshta|rundll32"
    r"|regsvr32|wmic|reg|net|sc|schtasks|iex|invoke-expression|invoke-webrequest|iwr|irm"
    r"|sed|awk|find|tar|dd|xargs|git|openssl|busybox|grep|tee|nmap|chattr|systemctl"
    r"|launchctl|osascript|wscript|cscript|msiexec|start-process)"
)
_SEP = r"(?:;|\|\|?|&&?|\r|\n|%0a)[ \t]*+"
_SHELL = re.compile(
    r"\$\(|\$\{\s*+IFS|\$IFS\b|<\(|>\(|\$'\\[0-7xu]"
    r"|`\s*+" + _CMDS + r"\b[^`]*`"
    r"|" + _SEP + _CMDS + r"(?=$|[\s;|&<>'\"`)])"
    # Absolute or globbed command paths, brace expansion, variable or subshell indirection.
    r"|" + _SEP + r"(?:[a-z]:)?(?:[/\\]++[\w.?*\[\]:-]+){2,}"
    r"|" + _SEP + r"(?:\.{1,2}|~)[/\\]"
    r"|" + _SEP + r"\{\w+,"
    r"|" + _SEP + r"(?:\$[a-z_0-9{]|%\w+%|\(\s*+" + _CMDS + r"\b)",
    re.IGNORECASE,
)
# What a shell drops from a word: empty or unset expansions (c$@at, c${u:-}at, c$1at, c$''at)
# and cmd.exe carets (who^ami).
_SHELL_EMPTY = re.compile(r"""\$(?:\{[^{}\s]{0,64}\}|[0-9@*#?!$_-]|''|"")|\^""")
# An assignment's quoted or escaped value (A='x y', A=a\ b) as one word.
_SHELL_ASSIGN = re.compile(
    r"""\b([a-z_]\w*=)(?:'[^'\n]{0,256}'|"[^"\n]{0,256}"|(?:\\.|[^\s;|&'"\\])++)""", re.I
)
# A command after a separator behind an assignment, a wrapper (doas -u x, time -f %e, chroot /),
# a shell keyword or grouping ({, !, then, do) or cmd.exe call/start: a listed command among
# the next seven words. An assignment's value ends where the next one starts (";A=;B="): both
# would go on to the same blank, and reading there from each is quadratic.
_SHELL_WRAPPED = re.compile(
    _SEP + r"(?:[a-z_]\w*=(?:[^\s;|&%]++|(?!(?:[;|&]|%0a)[a-z_]\w*+=)\S)*+"
    r"|command|builtin|time|nice|ionice|doas|sudo|stdbuf|nohup|env|exec"
    r"|xargs|setsid|chroot|strace|ltrace|unbuffer|timeout|taskset|chrt|flock|caffeinate|call"
    r"|start|then|else|elif|do|if|while|until|[{(!])[ \t]++(?:[^\s;|&]++[ \t]++){0,6}"
    + _CMDS
    + r"(?=$|[\s;|&<>`)])",
    re.IGNORECASE,
)


def _shell_words(t: str) -> tuple[str, ...]:
    """The text as written and as a shell reads its words: without quotes and backslashes
    inside a word (c'a't, \\cat, "cat"), empty expansions and carets."""
    bare = re.sub(r"['\"\\]", "", t)
    norm = re.sub(r"['\"\\]", "", _SHELL_ASSIGN.sub(r"\1x", _SHELL_EMPTY.sub("", t)))
    return tuple(dict.fromkeys((t, re.sub(r"['\"]", "", t), bare, norm)))


def _strip_sql_comments(t: str) -> str:
    """``/* ... */`` comments as one space (linear; an unclosed one is kept). A MySQL
    executable comment ``/*!50000 ... */`` keeps its body, since MySQL runs it."""
    out: list[str] = []
    i = 0
    while (j := t.find("/*", i)) >= 0:
        k = t.find("*/", j + 2)
        if k < 0:
            break
        out.append(t[i:j])
        body = t[j + 2 : k]
        out.append(" " + re.sub(r"^!\d*", "", body) + " " if body.startswith("!") else " ")
        i = k + 2
    out.append(t[i:])
    text = "".join(out)
    if "--" not in text and "#" not in text:
        return text
    # "-- x\n" and "# x\n" line comments between keywords (UNION#%0aSELECT): each line cut at
    # its comment, the lines joined by spaces. Linear, unlike a regex scan to the newline.
    return " ".join(re.split(r"--|#", line, maxsplit=1)[0] for line in text.split("\n"))


def payload_hits(text: str, check: str) -> bool:
    try:
        texts = readings(text[:_MAX_TEXT])
    except Unreadable:
        return True
    for t in texts:
        if check == "traversal" and _TRAVERSAL.search(t.translate(_SLASHES)):
            return True
        if check == "sql" and (_SQL.search(t) or _SQL.search(_strip_sql_comments(t))):
            return True
        if check == "shell" and any(
            _SHELL.search(v) or _SHELL_WRAPPED.search(v) for v in _shell_words(t)
        ):
            return True
    return len(text) > _MAX_TEXT


# ---------------------------------------------------------------------- agent SSRF
# A scheme and "://" anywhere (also mid-word, so a URL nested in another URL's query is read
# on its own), a protocol-relative "//host" after a separator, or a bare dotted IPv4 / bracketed
# IPv6 / localhost name.
_URL = re.compile(
    r"(?<![a-z0-9+.\-])(?:[a-z][a-z0-9+.\-]*:)?(?:/|\\){2}[^\s\"'<>`]+"
    # http:host, http:/host: WHATWG parsers read a special scheme's host without the slashes.
    r"|(?<![a-z0-9+.\-])(?:https?|wss?|ftps?):[/\\]?(?![/\\\s])[^\s\"'<>`]+"
    # An address without its path: a URL in the path is a match of its own.
    r"|(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?![\w.])"
    r"|\[[0-9a-f:.]+\](?::\d+)?"
    r"|(?<![\w.\-])localhost(?:\.[a-z0-9\-.]*)?(?=[:/])(?::\d+)?"
    # Short and numeric IPv4 forms (127.1, 0x7f000001, 2130706433), only before a port or path:
    # bare, they are ordinary numbers. Not behind a "-" ("foo-0.12.1/"); see _in_path.
    r"|(?<![\w.\-])(?P<short>0x[0-9a-f]+(?:\.(?:0x[0-9a-f]*|\d+)){0,3}"
    r"|\d+(?:\.(?:0x[0-9a-f]*|\d+)){1,3}|\d{8,10})(?=[:/])(?::\d+)?",
    re.IGNORECASE,
)

# What stands between a slash and the "@" of a package's version: "htmx.org", "@types+node" (its
# "+" read as a space in form encoding). Not a query, a user with a password or another word.
_PACKAGE = re.compile(r"(?:@[\w.\-]++ )?+[^\s/\\?#=&:]++")


def _in_path(m: re.Match[str]) -> bool:
    """Whether a short IPv4 form that ``_URL`` found is a version or a number in a path: without
    a port, behind a slash (``/10.4/x``) or a package's ``@`` (``/htmx.org@0.4.1/x``).
    Not behind two slashes: ``/redirect//127.1/x`` hands on a URL without its scheme."""
    start, end, t = m.start(), m.end(), m.string
    if m["short"] is None or end != m.end("short") or not start:
        return False
    slash = start - 1
    if t[slash] == "@":
        slash = t.rfind("/", max(0, start - 256), start)  # an npm name has at most 214
        if t[end] != "/" or slash < 0 or not _PACKAGE.fullmatch(t, slash + 1, start - 1):
            return False
    return t[slash] in "/\\" and (slash == 0 or t[slash - 1] not in "/\\")


# A fetch scheme that needs no "//": file:/etc/passwd, file:C:/x, data:text/html,..., jar:...
_SCHEME_ONLY = re.compile(
    r"(?<![a-z0-9+.\-])(?:file:(?=[/\\]|[a-z]:)|data:(?=[a-z]+/[a-z0-9.+\-]+[;,])"
    r"|(?:gopher|dict|ldaps?|tftp|jar|netdoc|smb|sftp|phar|expect):(?=\S))",
    re.IGNORECASE,
)
_FETCH_SCHEMES = {"http", "https", "ws", "wss", "ftp", "ftps"}
_DANGER_SCHEMES = {"file", "gopher", "dict", "ldap", "ldaps", "tftp", "jar", "netdoc", "smb",
                   "sftp", "php", "phar", "expect", "data"}  # fmt: skip
_HOST_HEADERS = {
    "host",
    "x-forwarded-host",
    "x-host",
    "x-forwarded-server",
    "x-original-host",
    "x-original-url",
    "x-rewrite-url",
    "forwarded",
    "x-http-host-override",
    "x-forwarded-for-host",
    ":authority",
}
_HOST_LINE = re.compile(
    r"^[ \t]*(?:" + "|".join(re.escape(h) for h in _HOST_HEADERS) + r")[ \t]*:", re.I | re.M
)
# A host header name as a key in JSON-like text: {'Host': ...}, ("X-Forwarded-Host", ...).
_HOST_KEY = re.compile(
    r"""[{,\[(]\s*+["'`]?("""
    + "|".join(re.escape(h) for h in _HOST_HEADERS)
    + r""")["'`]?\s*+[:=,]""",
    re.I,
)
# Names that reach internal services without a DNS answer to check: cloud metadata, container
# and cluster names, and private-use TLDs (RFC 6762 .local, ICANN .internal, .home.arpa).
_INTERNAL_NAMES = {"metadata", "instance-data", "metadata.google.internal", "kubernetes",
                   "kubernetes.default", "host.docker.internal", "gateway.docker.internal"}  # fmt: skip
_INTERNAL_SUFFIXES = (".internal", ".local", ".localdomain", ".svc", ".cluster.local",
                      ".home.arpa", ".intranet", ".lan")  # fmt: skip
# Public wildcard DNS: names that resolve to loopback, or to the IP written in the name.
_LOOPBACK_DOMAINS = ("localtest.me", "lvh.me", "vcap.me")
_IP_DOMAINS = ("nip.io", "sslip.io", "xip.io", "traefik.me")
_EMBEDDED_IP = re.compile(r"(\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})$")


def _internal_name(host: str) -> bool:
    if host in _INTERNAL_NAMES or host.endswith(_INTERNAL_SUFFIXES):
        return True
    if any(host == d or host.endswith("." + d) for d in _LOOPBACK_DOMAINS):
        return True
    for d in _IP_DOMAINS:
        if host == d or host.endswith("." + d):
            m = _EMBEDDED_IP.search(host[: -len(d)].rstrip("."))
            try:
                return not m or not ipaddress.ip_address(".".join(m.groups())).is_global
            except ValueError:
                return True  # hex or another form we do not read: treat as internal
    return False


# A whole value that may be a host without a scheme (curl and browsers add "http://"): it has a
# dot, port, path or bracket, or is a numeric IPv4 form or an internal single-label name. Blanks
# may stand around its port and in its path, as in _URL_VALUE.
_BARE_HOST = re.compile(r"[\w.\-\[\]:%]++(?:\s*+:)?+(?:(?<=:)\s*+\d++)?+(?:\s*+[/?#\\].*+)?", re.S)
# What curl expands anywhere in a URL: "{a,b}" (a backslash escapes), "[a-z]", "[1-9:2]".
_CURL_GLOB = re.compile(
    r"(?<!\\)\{((?:\\.|[^{}\\])*+)\}|\[(?:([a-z])-([a-z])|(\d++)-(\d++))(?::\d++)?\]", re.I | re.S
)
_CURL_ITEM = re.compile(r"(?:^|,)((?:\\.|[^,\\])*+)", re.S)
_CURL_MAX = 256  # expansions read; more are refused
# A URL up to the end of its host and port.
_AUTHORITY = re.compile(r"(?:[a-z][a-z0-9+.\-]*+:/++)?+[^/?#]*+[/?#]", re.I)
# A host whose meaning a number inside it changes: an address, one written in wildcard DNS, or
# an escape ("loc%6[0-9]lhost").
_NUMBER_HOST = re.compile(
    r"%|(?:^|\.)[\d\[][^.]*+\.?+$|(?:" + "|".join(map(re.escape, _IP_DOMAINS)) + r")\.?+$", re.I
)
# "mailto:ops@corp.local" names a mailbox; any other "a:b@host" may be a user and password.
_ADDRESS_SCHEME = re.compile(r"(?:mailto|sips?|xmpp|acct|im|mid|cid):", re.I)


_CONN_HOST = re.compile(
    r"(?:^|;)\s*(?:server|host|data\s+source|addr|address|network\s+address)\s*=\s*"
    r"(?:tcp:)?([^;,\s]+)",
    re.I,
)


# An "@", or what readings() may decode to one: without it there is no userinfo to read.
_MAY_HOLD_AT = re.compile(r"[@%&\\\uff20\ufe6b]")
# A URL's start up to the last "@" before its host.
_URL_USERINFO = re.compile(_URL_START + r"[/\\]*+" + _USERINFO + r"++", re.I)
# Text, not a URL: a "//" comment, or a word that ends in ":".
_COMMENT = re.compile(r"(?://|[a-z]+:)[\s@]", re.I)
# After the last "@": a host as a client reads it (then a port, a path or the end), and one with
# a port or a path right behind it, which a mail address or a version in a sentence has not.
_AT = r"(?:\[[^\]\s]*+\]|[^\s/?#\\:]*+)"
_AT_HOST = re.compile(_AT + r"\s*+(?::\s*+\d*+\s*+)?+(?:[/?#\\]|$)")
_AT_ADDRESSED = re.compile(_AT + r"(?:[/\\]|[?#]\S|:\s*+\d++\s*+(?:[/?#\\]|$))")


def _mentions(text: str, prose: bool = False) -> bool:
    """Whether ``text`` starts like a URL but is a comment or a sentence with an "@" further on
    (``// needs npm@10.2.0``, ``https://docs.example.com or mail ops@corp.local for help``).
    ``prose``: it is content, where ``https://wiki or mail ops@corp.local`` is a sentence too."""
    line = re.sub(r"[\r\n]", " ", text.strip(_AROUND)).replace("\t", "")
    if not (m := _URL_USERINFO.match(line)):
        return False
    if _COMMENT.match(line) or not _AT_HOST.match(line, m.end()):
        return True
    first = re.split(r"\s", line[: m.end()], maxsplit=1)[0]
    # A comment, or a first word that is a whole host: only a port or path makes it a URL.
    whole = prose or line.startswith("//") or ("." in first and "@" not in first)
    return whole and not _AT_ADDRESSED.match(line, m.end())


def _userinfo_reasons(text: str, budget: list[int]) -> list[str]:
    """Why the host behind a URL's userinfo is internal, read past the blanks and quotes where
    ``_URL`` stops (``http://a b@localhost/``)."""
    if not (m := _URL_USERINFO.match(whole := _url_text(text))):
        return []
    host = re.split(r"[/?#\\\s]", whole[m.end() :], maxsplit=1)[0]
    return bare_host_reasons(host, budget=budget)


# In a URL's text after its host: a URL right behind a separator (after a "=" also behind
# blanks, which clients strip) or at the start ("https://a.example//b"), up to its next "/", "?"
# or "#". A run of slashes is tried from its first one only.
_NESTED_URL = re.compile(
    r"(?:(?<=[=/?&#;,|])|\A)(?:(?<==)[\x00-\x20]++)?+(?:[a-z][a-z0-9+.\-]{0,30}+:[/\\]{2,}+"
    r"|(?<![/\\])[/\\]{2,}+|(?:https?|wss?|ftps?):[/\\]?+)([^/?#]++[/?#]?+)",
    re.I,
)


def _nested_userinfo_reasons(t: str, prose: bool, budget: list[int]) -> list[str]:
    """:func:`_userinfo_reasons` of the URLs in the path or query of the URL ``t``."""
    t = _url_text(t)
    if not (m := re.match(_URL_START + r"[/\\]*+[^/?#\\]*+", t, re.I)) or _COMMENT.match(t):
        return []
    out: list[str] = []
    t = t[m.end() :]
    for n in _NESTED_URL.finditer(t):
        # With the character after its host's end: "?" ends a sentence, "?x" a URL.
        if "@" in n[1] and not _mentions(url := "http://" + n[1] + t[n.end() : n.end() + 1], prose):
            out += _userinfo_reasons(url, budget)
    return out


def _bare_host(v: str) -> str | None:
    """``http://`` + ``v`` when the whole of it reads as a host without a scheme."""
    if _ADDRESS_SCHEME.match(v):
        return None
    if m := re.match(r"(?:[^/?#\\@]*+@)++", v):
        v = v[m.end() :]
    # Without a zone id ("::1%0", "[fe80::1%eth0]:80"): the address is what counts.
    v = re.sub(r"^\[([0-9a-f:.]+)%[^\]]*\]", r"[\1]", v, flags=re.I)
    try:
        if ipaddress.ip_address(ip := v.partition("%")[0]).version == 6:
            return f"http://[{ip}]/"  # "::1", "fd00:ec2::254"
    except ValueError:
        pass
    if not _BARE_HOST.fullmatch(v) or re.match(r"[a-z][\w+\-]*+:(?!\s*\d)", v, re.I):
        return None  # a scheme ("mailto:", "http:/x") is read as written
    head = re.split(r"[/?#\\]", v, maxsplit=1)[0].rstrip().lower()
    if (
        re.search(r"[.:\[]", head)
        or head in _INTERNAL_NAMES
        or head == "localhost"
        or re.fullmatch(r"\d{8,10}|0\d{9,11}|0x[0-9a-f]+", head)
        # Not "221/3 High Street", a street address.
        or (head != v.lower() and not re.search(r"\s", v))
    ):
        return "http://" + v
    return None


def _curl_urls(v: str, budget: list[int]) -> list[str] | None:
    """The URLs curl makes of ``v``, each up to its host when there are several, or None when
    they cannot all be judged or ``budget`` is spent. A number range is read by its first number,
    which decides for a host name but not for an address."""

    def items(m: re.Match[str]) -> list[str]:
        if m[1] is not None:
            return [re.sub(r"\\(.)", r"\1", i, flags=re.S) for i in _CURL_ITEM.findall(m[1])]
        if m[2]:
            lo, hi = sorted((ord(m[2]), ord(m[3])))
            return [chr(c) for c in range(lo, hi + 1)]
        return [m[4]]

    def inlined(m: re.Match[str]) -> str:
        found = items(m)
        # Not "x\", whose backslash would escape the pattern behind it.
        single = len(found) == 1 and m[4] == m[5] and not found[0].endswith("\\")
        return found[0] if single else m[0]

    # "{x}" is "x": inlined first, so a long run of them costs one pass.
    v = _CURL_GLOB.sub(inlined, v)
    first = _CURL_GLOB.search(v)
    if first is None or _AUTHORITY.match(v, 0, first.start()):
        return [v]
    done: list[str] = []
    urls, pos, total, numbers = [""], 0, 1, False
    for m in [*_CURL_GLOB.finditer(v), None]:
        found = items(m) if m else [""]
        total *= max(len(found), 2) if m else 1  # a number range too: this ends the loop
        if total > _CURL_MAX:
            return None
        lit = v[pos : m.start() if m else len(v)]
        grown = [u + lit + i for u in urls for i in found]
        urls = [u for u in grown if not _AUTHORITY.match(u)]
        done += [a[0] for u in grown if (a := _AUTHORITY.match(u))]
        if not urls:
            break
        if sum(map(len, urls)) > _MAX_TEXT:
            return None
        if m:
            # Not in a port ("example.com:[80-90]").
            numbers = numbers or bool(m[4] and not lit.endswith(":"))
            pos = m.end()
    done += urls
    budget[0] -= sum(len(u) + _HOST_COST for u in done)
    if budget[0] < 0:
        return None
    if numbers:
        for u in done:
            host = re.split(r"[/?#]", re.sub(r"^[a-z][\w+.\-]*+:/++", "", u, flags=re.I))[0]
            if _NUMBER_HOST.search(re.sub(r":[^:\]]*+$", "", host.rpartition("@")[2])):
                return None
    return list(dict.fromkeys(done))


def _decoded_host(v: str) -> str:
    """``v`` with its host as a client reads it after splitting the URL: percent-decoded."""
    m = re.match(r"((?:[^/?#\\@]*+@)*+)([^/?#\\]*+)", v)
    if m is None or "%" not in m[2]:
        return v
    host = _chain(m[2], _BASE)[-1].translate(_IGNORABLE).translate(_IDNA_DOTS)
    return m[1] + host + v[m.end() :]


def bare_host_reasons(
    text: str, *, names_only: bool = False, budget: list[int] | None = None
) -> list[str]:
    """Why a string that is a whole fetch target reaches a non-public address when read without
    a scheme (``metadata.google.internal/...``, ``2130706433``), or as the host of a connection
    string (``Server=10.0.0.5;Database=x``) or behind a URL's userinfo. ``names_only``: only for
    an internal name with a dot or a port, or ``localhost``, since the string may also be a
    version (``10.1``), a word or a repository (``metadata``, ``kubernetes/website``).
    ``budget``: what is left of the call's HOST_BUDGET."""
    budget = [HOST_BUDGET] if budget is None else budget
    if budget[0] < 0:
        return ["too many hosts to check"]
    out = _userinfo_reasons(text, budget)
    # As a client reads it: compatibility forms folded, invisible characters, tabs and line ends
    # dropped. Brackets and braces stay: "[::1]", "{a,b}".
    v = _nfkc(text).translate(_IGNORABLE).translate(_IDNA_DOTS)
    v = re.sub(r"[\t\r\n]", "", v.strip(_AROUND.translate(dict.fromkeys(map(ord, "[]{}")))))
    head = re.split(r"[/?#\\]", v, maxsplit=1)[0]
    flat = re.sub(r"\{([^{}]*+)\}", r"\1", head) + v[len(head) :]  # "Driver={x};Server=..."
    conn = _CONN_HOST.search(flat)
    hosts = [conn.group(1)] if conn else []
    if names_only and not re.search(r"[a-z%]", v, re.I):
        return out  # "[1-3]", "10.1": no name
    if not (conn and re.match(r"[^/?#\\@:=]*+=", flat)):
        if (urls := _curl_urls(v, budget)) is None:
            return [*out, "a host pattern that curl expands"]
        hosts += urls
    # Only an internal address: a path or version is not a bad hostname.
    want = r"internal name|loopback name" if names_only else r"non-public|loopback|internal"
    for h in dict.fromkeys(s for host in hosts for s in (host, _decoded_host(host))):
        if url := _bare_host(h):
            name = re.split(r"[/?#\\]", url[7:], maxsplit=1)[0].strip().lower()
            # Nor ".env.local": no host starts with a dot.
            if names_only and name != "localhost" and not re.search(r"^[^.]+[.:]", name):
                continue
        elif h != v and re.match(_URL_START, h, re.I):
            url = h  # a scheme that a glob completes: "http{:/}/host"
        else:
            continue
        # Clients differ on "\\" (a path separator, or part of the userinfo): both are read.
        for u in dict.fromkeys((url, url.replace("\\", "/"))):
            out += [r for r in ssrf_reasons(u, budget=budget) if re.search(want, r)]
    return list(dict.fromkeys(out))


def ssrf_reasons(
    text: str,
    *,
    skip_start: bool = False,
    prose: bool = False,
    budget: list[int] | None = None,
    _depth: int = 0,
) -> list[str]:
    """Why a string reaches a non-public address. ``skip_start``: the string is itself a
    ``url`` argument whose own URL its rule already checked, so read only what is nested in it
    (an open redirect's target). ``prose``: the string is content (see :func:`_mentions`).
    ``budget``: what is left of the call's HOST_BUDGET."""
    from agentsec.sandbox.policy import ArgRule
    from agentsec.sandbox.validators import check_url, shown_host

    if _depth > 8:
        return ["URLs nested too deeply to check"]
    budget = [HOST_BUDGET] if budget is None else budget
    out: list[str] = []
    try:
        texts = readings(text[:_MAX_TEXT]) if _depth == 0 else [text]
    except Unreadable as exc:
        return [str(exc)]
    # The scan below stops at a blank: userinfo with one is read here, also in a JSON string.
    todo = [text] if _depth == 0 and _MAY_HOLD_AT.search(text) else []
    while todo:
        if (held := _json(one := todo.pop())) is not None:
            todo += [v for v, _key in strings(held) if _MAY_HOLD_AT.search(v)]
            continue
        if not (skip_start and one is text) and not _mentions(one, prose):
            out += _userinfo_reasons(one, budget)
        if re.match(_URL_START, _url_text(one), re.I):
            for t in texts if one is text else readings(one):
                out += _nested_userinfo_reasons(t, prose, budget)
    for t in texts:
        if _HOST_LINE.search(t):
            out.append("a Host header line")
        for m in _SCHEME_ONLY.finditer(t):
            out.append(f"a {m.group(0).lower()} URL")
        for m in _URL.finditer(t):
            if _in_path(m):
                continue
            url = m.group(0)
            short = re.match(r"(https?|wss?|ftps?):[/\\]?(?![/\\])", url, re.IGNORECASE)
            if short:
                url = short.group(1) + "://" + url[short.end() :]
            k = url.find("://")
            after = url[k + 3 :] if k >= 0 else url[2:] if url[:1] in "/\\" else ""
            # Past the authority: a URL in this one's path or query, an open redirect's target.
            cut = re.search(r"[/?#\\]", after)
            nested = after[cut.start() :] if cut else ""
            if nested:
                out += ssrf_reasons(nested, budget=budget, _depth=_depth + 1)
            if skip_start and _depth == 0 and m.start() == 0 and t == text:
                continue  # the argument's own URL, which its url rule checked
            head = re.match(r"([a-z][a-z0-9+.\-]*):", url, re.IGNORECASE)
            scheme = head.group(1).lower() if head else ""
            if scheme not in _DANGER_SCHEMES and url[len(scheme) + 1 : len(scheme) + 2] not in (
                "/",
                "\\",
            ):
                scheme = ""  # "localhost:8080": a host and port, not a scheme
            if scheme in _DANGER_SCHEMES:
                out.append(f"a {scheme}: URL")
                continue
            # Any other "scheme://host" (redis://, mysql://) gets the same host checks.
            full = url if scheme else ("http:" if url[:1] in "/\\" else "http://") + url
            rule = ArgRule(
                type="url", schemes=[scheme or "http"], block_private=True, resolve_dns=False
            )
            out += [e for e in check_url(full, rule, resolve=False) if not e.startswith("scheme ")]
            try:
                shown = shown_host(urlsplit(full).netloc).rstrip(".")  # as written: see shown_host
            except ValueError:
                shown = ""
            host = shown.lower()
            if _internal_name(host):
                out.append(f"host {shown!r} is an internal name")
    if len(text) > _MAX_TEXT:
        out.append("too long to check")
    return list(dict.fromkeys(out))


def host_override(key: str) -> bool:
    return key.strip().lower() in _HOST_HEADERS


# A mapping of HTTP headers, by the name it stands under or by another header in it.
_HEADERS_ARG = re.compile(r"headers?(?:$|[_\-.])", re.I)  # also "httpheaders"
_HEADER_KEY = re.compile(
    r"\s*+(?:\w++-[\w\-]++|accept|authorization|cookie|forwarded|origin|pragma|range"
    r"|referer)\s*+",
    re.I,
)


def host_overrides(value: Any, arg: str = "", depth: int = 0) -> list[str]:
    """Host-routing headers in an argument: a mapping key, or the name of a ``[name, value]``
    pair (the list-of-pairs header form many HTTP clients take). A lowercase ``host`` key is a
    connection setting (``{"host": ..., "port": ...}``) unless ``arg`` or a key above it is named
    like headers, or the mapping holds another header. ``host_texts`` judges its value."""
    if depth > _MAX_DEPTH:
        raise Unreadable("nested too deeply to check")
    out: list[str] = []
    if isinstance(value, dict):
        named = _HEADERS_ARG.search(_snake(arg))
        headers = named or any(isinstance(k, str) and _HEADER_KEY.fullmatch(k) for k in value)
        for k, v in value.items():
            if isinstance(k, str) and host_override(k) and (headers or k != "host"):
                out.append(k)
            # {"name": "Host", "value": ...}: the HAR, Postman and OpenAPI header shape.
            if (
                isinstance(k, str)
                and k.lower() in ("name", "key", "header", "field")
                and isinstance(v, str)
                and host_override(v)
            ):
                out.append(v)
            out += host_overrides(v, arg if named else str(k), depth + 1)
    elif isinstance(value, list | tuple):
        if value and isinstance(value[0], str) and host_override(value[0]) and len(value) > 1:
            out.append(value[0])
        for v in value:
            out += host_overrides(v, arg, depth + 1)
    elif isinstance(value, str) and len(value) <= _MAX_TEXT:
        text = value.lstrip("\ufeff \t\r\n")
        if text[:1] not in ("{", "[", '"'):
            return out
        # Headers passed as a JSON string, '{"Host": "admin.corp"}', read as the object (also
        # JSON-encoded twice); a JSON-like string json.loads refuses ({'Host': 'x'}, a trailing
        # comma) is a hit when a host header name stands in it as a key.
        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            if text[:1] != '"' and (m := _HOST_KEY.search(text)):
                out.append(m.group(1))
            return out
        out += host_overrides(parsed, arg, depth + 1)
    return out


# ------------------------------------------------------------------- data flow
_WORD = re.compile(r"\w+")
_DATA = re.compile(r"[\w@.+\-]+")
# Six or more digits with up to four other characters between them (4111/1111, 123,45,
# 4111x1111, 4111 -- 1111).
_DIGITS = re.compile(r"\d(?:\D{0,4}\d){5,}")


def _fp(s: str) -> bytes:
    return hashlib.blake2b(s.encode("utf-8", "surrogatepass"), digest_size=8).digest()


# Unicode Default_Ignorable_Code_Point (invisible; not all are category Cf: variation
# selectors, the combining grapheme joiner, Hangul fillers, Mongolian FVS), plus NUL.
_IGNORABLE = dict.fromkeys(
    c
    for lo, hi in (
        (0x00, 0x00),
        (0xAD, 0xAD),
        (0x34F, 0x34F),
        (0x61C, 0x61C),
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x206F),
        (0x3164, 0x3164),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0000, 0xE0FFF),
    )
    for c in range(lo, hi + 1)
)


def _plain(text: str) -> str:
    """NFKC, case-folded, without format or other default-ignorable characters (zero-width,
    variation selectors, NUL), other digits as ASCII."""
    t = _nfkc(text).casefold().translate(_IGNORABLE)
    if t.isascii():
        return t
    return "".join(
        str(unicodedata.decimal(c)) if c.isdecimal() and not c.isascii() else c
        for c in t
        if unicodedata.category(c) != "Cf"
    )


def _either_way(s: str) -> str:
    """One form for a string and its reverse, so text sent reversed has the same fingerprint."""
    r = s[::-1]
    return r if r < s else s


_DATA_MARK = re.compile(r"[\d@]")
_NOT_DIGIT = re.compile(r"\D")


# A recorded data token of _INNER_MIN to _INNER_MAX characters is also found inside a longer
# token ("__key__", "xKEY"). Recording adds markers: the offset of its first digit or "@", its
# first _INNER_MIN characters with that offset, and its length, also read reversed. A check
# takes each digit or "@" of a token as that first mark (only offsets reaching back no further
# than the previous mark), so it hashes about one prefix per character; only a recorded prefix
# tries the recorded lengths.
_INNER_MIN = 10
_INNER_MAX = 128
_OFFSETS = {_fp(f"o:{o}"): o for o in range(_INNER_MAX)}
_LENGTHS = {_fp(f"l:{n}"): n for n in range(_INNER_MIN, _INNER_MAX + 1)}
_PROBES = 100_000  # hashes one call may spend on inner matching; past it, it fails closed


class Inner:
    """What one check looks for inside longer tokens, with a budget every argument of the
    call shares. Built from what the session recorded."""

    def __init__(self, recorded: set[bytes]) -> None:
        self.recorded = recorded
        self.offsets = sorted(o for f, o in _OFFSETS.items() if f in recorded)
        self.lengths = sorted(n for f, n in _LENGTHS.items() if f in recorded)
        self.left = _PROBES
        self.seen: set[str] = set()  # tokens already searched: a repeat adds no new hit
        self.chunked = _CHUNKED in recorded
        self.chunk_left = _CHUNK_PROBES

    def _spend(self) -> None:
        self.left -= 1
        if self.left < 0:
            raise Unreadable("too many data tokens to check")

    def windows(self, k: str, out: set[str]) -> None:
        """Add the windows of ``k`` that may be a recorded token."""
        if len(k) <= _INNER_MIN or not self.offsets or k in self.seen:
            return
        self.seen.add(k)
        prev = -1
        for m in _DATA_MARK.finditer(k):
            p = m.start()
            for o in self.offsets:
                if o >= p - prev:
                    break  # the window would hold an earlier mark, so p is not its first
                s = p - o
                if s + _INNER_MIN > len(k):
                    continue
                self._spend()
                if _fp(f"g:{o}:{k[s : s + _INNER_MIN]}") not in self.recorded:
                    continue
                for n in self.lengths:
                    if s + n > len(k):
                        break
                    self._spend()
                    out.add("t:" + _either_way(k[s : s + n]))
            prev = p

    def chunks(self, data: Iterable[str], out: set[str]) -> None:
        """Add the recorded windows in ``data``'s pieces, if two pieces hold different ones."""
        if not self.chunked:
            return
        # Per piece, its recorded windows as "c:<window>#<tag>" (the tag names the token).
        hits: dict[str, frozenset[str]] = {}
        for k in data:
            for piece in _IN_TOKEN_SEPARATORS.split(k):
                if not _WINDOW + _STRIDE - 1 <= len(piece) <= _CHUNK_PIECE_MAX or piece in hits:
                    continue
                found: set[str] = set()
                for w in _windows(piece):
                    self.chunk_left -= 1
                    if self.chunk_left < 0:
                        # shortcut: past this budget pieces are not read (not a hit: the cap
                        # would deny every large public post); raise it if chunked leaks matter.
                        return _add_disjoint(hits, out)
                    if _fp(w) in self.recorded:
                        self.chunk_left -= _TAGS
                        found.update(t for t in _tagged(w) if _fp(t) in self.recorded)
                if found:
                    hits[piece] = frozenset(found)
        _add_disjoint(hits, out)


def _add_disjoint(hits: dict[str, frozenset[str]], out: set[str]) -> None:
    """Add the windows of two pieces that hold different windows of one token. Two pieces
    sharing a window are two copies of one spot (two ids with a common prefix), and windows of
    two different tokens are two values, not two parts of one."""
    found = list(dict.fromkeys(hits.values()))[:256]  # bounds the pairs
    for i, a in enumerate(found):
        for b in found[i + 1 :]:
            for tag in {t.rsplit("#", 1)[1] for t in a} & {t.rsplit("#", 1)[1] for t in b}:
                wa = {t for t in a if t.endswith("#" + tag)}
                wb = {t for t in b if t.endswith("#" + tag)}
                if wa.isdisjoint(wb):
                    out.update(wa | wb)
                    return


_TAGS = 32  # a window is also recorded with one of these tags, from its token


def _tag(token: str) -> int:
    return (
        hashlib.blake2b(token.encode("utf-8", "surrogatepass"), digest_size=1).digest()[0] % _TAGS
    )


def _tagged(window: str) -> Iterator[str]:
    return (f"{window}#{t}" for t in range(_TAGS))


# A sensitive token split into pieces with anything between them ("acct9fqx12 then
# 2ab34cdzq7", one piece per argument): a recorded token of _CHUNK_TOKEN_MIN to
# _CHUNK_TOKEN_MAX letters and digits (both, no "@") also records its windows of _WINDOW
# characters at every _STRIDE-th offset that hold a letter and a digit and occur in no other
# token of the value (a shared prefix such as "inv2026" is no secret), each also tagged with
# one of _TAGS values its token hashes to. Any piece of _WINDOW + _STRIDE - 1 characters holds
# one. A check reads each data token's parts (split at ".", "-", "_", "+") of that length up
# to _CHUNK_PIECE_MAX as windows, and counts a hit only when two pieces hold different windows
# of one token: one coincidental window, two copies of one spot or windows of two different
# values are no hit.
# shortcut: pieces of fewer than _WINDOW + _STRIDE - 1 characters, pieces sent reversed, and
# tokens longer than _CHUNK_TOKEN_MAX (still found whole or inside a longer token) are not
# read: shorter windows would match ordinary identifiers, and each kept window costs two
# fingerprints toward MAX_FINGERPRINTS. Tokens whose tags collide count as one, a window two
# separately recorded values share still counts, and a value holding more than _CHUNK_TOKENS
# such tokens records none of their windows.
_WINDOW = 8
_STRIDE = 3  # recorded windows start every third character: a piece needs 10 to hold one
_CHUNK_TOKEN_MIN = 16
_CHUNK_TOKEN_MAX = 64
_CHUNK_PIECE_MAX = 64
_CHUNK_TOKENS = MAX_FINGERPRINTS // 64  # tokens of one value whose windows are recorded
_CHUNK_PROBES = 200_000  # windows one check reads for pieces
_CHUNKED = _fp("c:on")
_LETTER = re.compile(r"[^\W\d_]")


def _windows(k: str, step: int = 1) -> Iterator[str]:
    for i in range(0, len(k) - _WINDOW + 1, step):
        w = k[i : i + _WINDOW]
        if _LETTER.search(w) and any(c.isdigit() for c in w):
            yield "c:" + w


def _chunk_tokens(data: Iterable[str], tokens: set[str]) -> None:
    """Add ``data``'s chunkable tokens (see _WINDOW) to ``tokens``."""
    tokens.update(
        k
        for k in data
        if _CHUNK_TOKEN_MIN <= len(k) <= _CHUNK_TOKEN_MAX
        and "@" not in k
        and not _IN_TOKEN_SEPARATORS.search(k)
        and _LETTER.search(k)
    )


def _chunk_keys(tokens: set[str]) -> set[str]:
    """The windows of ``tokens`` that occur in only one of them, and the marker."""
    seen: dict[str, int] = {}
    for k in tokens:
        for w in set(_windows(k)):
            seen[w] = seen.get(w, 0) + 1
    unique = {(w, _tag(k)) for k in tokens for w in _windows(k, _STRIDE) if seen[w] == 1}
    keys = {w for w, _ in unique} | {f"{w}#{t}" for w, t in unique}
    return keys | {"c:on"} if keys else keys


# Anything but a letter, digit or "@" (kept: an email's mark) separates pieces.
_SEPARATORS = re.compile(r"(?:[^\w@]|_)+")
_IN_TOKEN_SEPARATORS = re.compile(r"[._\-+]")
_SHORT = 4  # pieces this long or shorter, four or more in a row, are read joined


def _joined_runs(text: str) -> Iterator[str]:
    """Runs of four or more short pieces between separators, joined: a value written with a
    separator between every character or every few ("a c c t 9", "acc|t_9", "['a', 'c']").
    shortcut: pieces of five or more, filler words between pieces, or a value split across
    calls are not rejoined."""
    run: list[str] = []
    for piece in [*_SEPARATORS.split(text), "-" * (_SHORT + 1)]:
        if not piece:
            continue
        if len(piece) <= _SHORT:
            run.append(piece)
            continue
        if len(run) >= 4:
            yield "".join(run)
        run = []


_QUOTES = (
    '"',
    "'",
    "`",
    "(",
    "[",
    "<",
    "=",
    *"\u2018\u201a\u201c\u201e\u2039\u00ab\u300a\u300c\u300e",
)
# A URL in _plain() text, with or without its scheme ("//evil.example/in", "evil.example/in"),
# or a dotted name that may be a host. Userinfo, port, query and fragment are left out; a path
# ends at the punctuation prose and markdown put around it, the same way on both sides.
_LABEL_URL = re.compile(
    r"(?P<lead>(?:https?|wss?|ftps?):(?:[/\\]++(?:[^\s/\\?#@]*+@)*+)?"
    r"|(?:(?<![\w.\-/\\])|:)[/\\]{2,}+(?:[^\s/\\?#@]*+@)*+"
    # Not inside a longer name, but after an ellipsis ("post it to...evil.example/in").
    r"|(?:(?<![\w./\\%\-])|(?<=\.\.))(?=[\w\-]++[.\u3002]\w))"
    r"(?P<host>[\w\-]++(?:[.\u3002][\w\-]++)*+|\[[0-9a-f:.]++)[.\u3002\]]?(?::\d*+)?"
    # Also at typographic quotes, dashes, arrows and symbols (\u2010-\u2bff), CJK punctuation
    # and emoji. The CJK full stop is a dot in a host, and ends a sentence after a path.
    r"(?P<path>[/\\][^\s?#;\"'<>`()\[\]{}|,!*:&=$\u00ab\u00bb\u2010-\u2bff\u3001-\u3003"
    r"\u3008-\u301f\U0001f000-\U0001faff]*+)?"
)
_HOST_NAME = re.compile(r"\.[^\W\d_][\w\-]*$")  # ends in a label that starts with a letter
_URL_SEGMENTS = 16  # path segments of a URL compared; a longer one counts by its first 16


def _url_keys(t: str, out: set[str], *, record: bool) -> None:
    """Add what :class:`~agentsec.flow.check.ValueLabels` compares of the URLs in ``t``. A
    recorded URL is its host and path, and its host alone. A checked one is every start of its
    path (data may be added after the copied part), and its host alone only when it has no
    path. So a page that links to one repository does not label every URL of that site. A
    checked text that is a whole URL is also read past blanks and "\\" in its userinfo."""
    if not record and not _mentions(t) and (u := _URL_USERINFO.match(whole := _url_text(t))):
        t += "\nhttp://" + whole[u.end() :]
    for m in _LABEL_URL.finditer(t):
        lead, host, path = m["lead"], m["host"].replace("\u3002", ".").strip("_-"), m["path"]
        if not host:
            continue
        if (
            not lead
            and (
                not _HOST_NAME.search(host)
                # Recorded, "README.md" or "Node.js" would label every later mention of it.
                or (path is None and (record or t[m.start() - 1 : m.start()] == "@"))
            )
        ):
            continue
        # "//TODO", "//go:build", "//console.log(x)" and "\\\\hline" are no URLs: a name behind
        # slashes alone needs a dot to be recorded, and a path or a quote before it.
        if lead[:1] in ("/", "\\") and (
            (record and path is None and t[m.start() - 1 : m.start()] not in _QUOTES)
            if "." in host or host[0] == "["
            else (record or path is None)
        ):
            continue
        segments: list[str] = []
        for s in re.split(r"[/\\]+", path or ""):
            if s == "..":
                del segments[-1:]
            elif s := s.rstrip("._"):  # "_" closes markdown emphasis
                segments.append(s)
        segments = segments[:_URL_SEGMENTS]
        if record:
            out.add("/".join(["u:" + host, *segments]))
        else:
            out.update("/".join(["u:" + host, *segments[:n]]) for n in range(len(segments) + 1))
        if lead if record else not segments:
            out.add("h:" + host)


def _keys(
    text: str,
    out: set[str],
    inner: Inner | None = None,
    chunks: set[str] | None = None,
    urls: set[str] | None = None,
) -> None:
    """Add to ``out`` what :func:`fingerprints` hashes (collected first, so a repeat across
    readings or within the text is hashed once). Without ``inner`` it records (adds the
    markers; ``chunks`` collects the tokens to record windows of); with it, also the windows
    of longer tokens that may be a recorded token, and of pieces of one. ``urls`` (if given)
    collects the :func:`_url_keys`."""
    t = _plain(text)
    if urls is not None:
        _url_keys(t, urls, record=inner is None)
    toks = {m.strip(".-+") for m in _DATA.findall(t)}
    # Also without separators, on both sides (recording and checking both come here), so a
    # value sent as "a-c-c-t-9", "acc.t_9.fqx" or "a c c t 9" keeps its fingerprint.
    toks |= {_IN_TOKEN_SEPARATORS.sub("", k) for k in toks if _IN_TOKEN_SEPARATORS.search(k)}
    data = [k for k in toks if len(k) >= 6 and _DATA_MARK.search(k)]
    out.update("t:" + _either_way(k) for k in data)
    # Joined runs match whole only: searching inside them (a long list of short numbers is one
    # run) would spend the inner-match budget on ordinary text.
    out.update(
        "t:" + _either_way(r) for r in _joined_runs(t) if len(r) >= 6 and _DATA_MARK.search(r)
    )
    if inner is not None:
        inner.chunks(data, out)
    elif chunks is not None:
        _chunk_tokens(data, chunks)
    for k in data:
        if inner is not None:
            inner.windows(k, out)
        elif _INNER_MIN <= len(k) <= _INNER_MAX:
            out.add(f"l:{len(k)}")
            for w in (k, k[::-1]):
                o = _DATA_MARK.search(w).start()  # type: ignore[union-attr]
                out.update((f"o:{o}", f"g:{o}:{w[:_INNER_MIN]}"))
    runs = {_NOT_DIGIT.sub("", m) for m in _DIGITS.findall(t)}
    out.update("d:" + _either_way(d) for d in runs if len(d) >= 6)
    words = _WORD.findall(t)
    shingles = map(" ".join, zip(*(words[i:] for i in range(_SHINGLE)), strict=False))
    out.update("w:" + _either_way(s) for s in set(shingles))


def fingerprints(text: str) -> set[bytes]:
    """Fingerprints of the data-like tokens and five-word runs in ``text`` (also reversed)."""
    keys: set[str] = set()
    _keys(text, keys)
    return set(map(_fp, keys))


# A base64 (standard or URL-safe, also wrapped across lines) or hex run long enough to hold a
# value worth hiding, and hex written in groups ("6a 64 6f 65", "6a:64:6f:65").
_ENCODED_RUN = re.compile(r"[A-Za-z0-9+/_\-]{16,}(?:=*+\r?\n[A-Za-z0-9+/_\-]++)*+")
_SPLIT_HEX = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{2,}+(?:[ :\-][0-9a-fA-F]{2,}+){2,}+")
_URLSAFE = str.maketrans("-_", "+/")


def _decoded_runs(text: str) -> Iterator[str]:
    """The base64 and hex runs in ``text``, decoded (never longer than ``text``)."""
    for m in _SPLIT_HEX.finditer(text):
        run = re.sub(r"[ :\-]", "", m.group(0))
        if len(run) % 2 == 0 and len(run) >= 16:
            yield bytes.fromhex(run).decode("utf-8", "replace")
    for m in _ENCODED_RUN.finditer(text):
        run = re.sub(r"[=\r\n]", "", m.group(0))
        if len(run) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in run):
            yield bytes.fromhex(run).decode("utf-8", "replace")
        b64 = run.translate(_URLSAFE)
        if len(b64) % 4 == 1:
            b64 = b64[:-1]
        try:
            raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        yield raw.decode("utf-8", "replace")


# Characters of one value read for fingerprints; past it a recording fails closed (overflow).
MAX_RECORD_CHARS = 4_000_000
# Strings of one value read for fingerprints or DLP: each costs a fixed scan (about 60 us), so
# a hostile result of a million tiny distinct strings would cost a minute of CPU. Past it a
# recording fails closed (overflow), like MAX_RECORD_CHARS.
MAX_RECORD_STRINGS = 100_000


def record_strings(value: Any) -> list[tuple[str, bool]]:
    """:func:`strings` of ``value`` for recording. Raises :class:`Unreadable` past
    MAX_RECORD_STRINGS strings, reading no further."""
    found = list(itertools.islice(strings(value), MAX_RECORD_STRINGS + 1))
    if len(found) > MAX_RECORD_STRINGS:
        raise Unreadable("too many strings to check")
    return found


def _nfkc_len(text: str) -> int:
    """``text``'s length as :func:`_plain` reads it: NFKC makes 18 characters of one U+FDFA.
    In pieces (one CPython build normalises a long expanding text in quadratic time), so an
    accent on a piece's edge may count one more."""
    if text.isascii():
        return len(text)
    return len(_nfkc(text))


def _nfkc(text: str) -> str:
    """NFKC in pieces: one CPython build normalises a long expanding text in quadratic time.
    A sequence that composes across a piece's edge stays uncomposed."""
    return "".join(
        unicodedata.normalize("NFKC", text[i : i + 4096]) for i in range(0, len(text), 4096)
    )


def value_fingerprints(
    value: Any,
    inner: Inner | None = None,
    windows: set[bytes] | None = None,
    urls: set[bytes] | None = None,
) -> set[bytes]:
    """Fingerprints of every string in ``value``, each decoded as :func:`readings` does, and of
    all of them joined (a value split across list items or arguments). Raises
    :class:`Unreadable` for a value too deep, too encoded or longer than MAX_RECORD_CHARS.
    To record, leave ``inner`` out; to check, pass an :class:`Inner` of what was recorded (one
    per call, shared by its arguments), so a recorded token is also found in a longer one.
    Recording, ``windows`` (if given) gets the chunk windows (see _WINDOW) instead of the
    result, so a caller can count them against MAX_WINDOWS, not MAX_FINGERPRINTS. ``urls`` (if
    given) gets the fingerprints of URLs, which only ValueLabels compares."""
    found = record_strings(value)
    parts = [s for s, _key in found]
    if sum(map(_nfkc_len, parts)) > MAX_RECORD_CHARS:
        raise Unreadable("too large to check")
    out: set[bytes] = set()
    texts = list(parts)
    values = [s for s, key in found if not key]
    if len(values) > 1:
        texts += ["".join(values), " ".join(values)]
    if inner is not None:
        # Checking: the pieces also in reverse order, and with the mapping keys (a name under
        # allow_extra_args may hold a piece). shortcut: other orders of 3+ pieces are not tried
        # (n! readings); upgrade if a sink takes many short free-form arguments.
        if len(values) > 1:
            texts += ["".join(values[::-1]), " ".join(values[::-1])]
        if len(parts) > len(values) and len(parts) > 1:
            texts += ["".join(parts), "".join(parts[::-1])]
    texts = list(dict.fromkeys(texts))  # a repeated string adds no fingerprint; read it once
    # Recording: the tokens of each string (not of the joined readings, whose tokens run into
    # the next string's) whose windows are recorded, if no other token has them.
    chunks: set[str] | None = set() if inner is None else None
    single = set(parts)
    for s in texts:
        if chunks is not None and len(chunks) > _CHUNK_TOKENS:
            chunks = None  # shortcut: a value this full of tokens records no windows (memory)
        mine = chunks if s in single else None
        # Every length is decoded: padding past a cutoff must not hide "carlos%40corp".
        for t in readings(s) if len(s) < _LONG else _long_readings(s):
            keys: set[str] = set()  # hashed per text, so memory stays one text's worth
            found_urls: set[str] | None = None if urls is None else set()
            _keys(t, keys, inner, mine, found_urls)
            for decoded in _decoded_runs(t):
                _keys(decoded, keys, inner, mine, found_urls)
            out.update(map(_fp, keys))
            if urls is not None and found_urls:
                urls.update(map(_fp, found_urls))
    if chunks and len(chunks) <= _CHUNK_TOKENS:
        (out if windows is None else windows).update(map(_fp, _chunk_keys(chunks)))
    return out


_LONG = 100_000
_CHUNK = 8192
_OVERLAP = 512  # a token or five-word run shorter than this is whole in some chunk


def _long_readings(s: str) -> Iterator[str]:
    """A long value as written, then each chunk that decoding changes, fully decoded with and
    without the URL decoders: at most three passes over the text, whatever it holds.
    shortcut: an encoded token longer than _OVERLAP can be split; full readings() if it matters."""
    yield s
    i = 0
    while i < len(s):
        end = min(i + _CHUNK, len(s))
        if end < len(s) and (cut := s.rfind(" ", i + _CHUNK // 2, end)) > 0:
            end = cut  # chunks end at a space, so no half token is fingerprinted
        chunk = s[i:end]
        base = _chain(chunk, _BASE)[-1]
        for t in dict.fromkeys((base, _chain(base, (*_BASE, *_URLISH))[-1])):
            if t != chunk:
                yield t
        if end >= len(s):
            return
        start = s.find(" ", end - _OVERLAP, end)
        i = start + 1 if start > i else end - _OVERLAP
