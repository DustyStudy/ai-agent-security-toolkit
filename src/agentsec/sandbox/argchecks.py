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

import hashlib
import html
import re
import unicodedata
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote

CHECKS = ("traversal", "sql", "shell", "ssrf")
ACTIONS = ("off", "approve", "deny")

# A session stops recording past this many fingerprints and then treats every public sink
# call as a hit (fail closed), so one huge tool result cannot grow memory without bound.
MAX_FINGERPRINTS = 200_000
_SHINGLE = 5
_MAX_TEXT = 1_000_000  # characters of one string read per check; the rest is a hit by itself


def strings(value: Any, depth: int = 0) -> Iterator[tuple[str, bool]]:
    """Every string in a JSON-like value, with whether it is a mapping key."""
    if depth > 64:
        yield "", False
        return
    if isinstance(value, str):
        yield value, False
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k, True
            yield from strings(v, depth + 1)
    elif isinstance(value, list | tuple | set | frozenset):
        for v in value:
            yield from strings(v, depth + 1)
    elif value is not None and not isinstance(value, bool | int | float):
        yield str(value), False


_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")


def readings(text: str) -> list[str]:
    """The text as written and as a receiving parser may decode it: NFKC (fullwidth dots and
    slashes), percent-decoding (up to three times, also ``+``-free), HTML character references
    and ``\\u``/``\\x`` escapes."""
    seen = [text]

    def add(t: str) -> None:
        if t not in seen:
            seen.append(t)

    for t in list(seen):
        add(unicodedata.normalize("NFKC", t))
    for t in list(seen):
        cur = t
        for _ in range(3):
            nxt = unquote(cur)
            if nxt == cur:
                break
            cur = nxt
            add(cur)
    for t in list(seen):
        add(html.unescape(t))
        add(_UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), t))
    return [unicodedata.normalize("NFKC", t) for t in seen]


# ---------------------------------------------------------------- injection payloads
_TRAVERSAL = re.compile(r"(?:^|[/;])\.{2,}(?:[/;]|$)|\.\.\.*[/;]|\x00")
_SQL = re.compile(
    r"""['"`)]\s*(?:or|and|\|\||&&)\s*(?:not\s+)?['"(]?\w*['")]?\s*(?:=|<>|!=|<|>|\blike\b|\bis\b)"""
    r"""|['"`)]\s*(?:or|and)\s+(?:true|false|\d+)\b"""
    r"|\b(?:or|and)\s+(\d+)\s*=\s*\1\b"
    r"|\bunion\b(?:\s+(?:all|distinct))?\s+select\b"
    r"|;\s*(?:drop|delete|insert|update|alter|create|truncate|exec(?:ute)?|shutdown|grant"
    r"|declare|select)\b"
    r"""|['"`]\s*(?:--|#|/\*)"""
    r"|\b(?:sleep|pg_sleep|benchmark|dbms_pipe\.receive_message|load_file)\s*\("
    r"|\bwaitfor\s+(?:delay|time)\b"
    r"|\b(?:information_schema|sqlite_master|sqlite_schema|pg_catalog|pg_shadow|mysql\.user"
    r"|xp_cmdshell|sys\.objects|sysobjects)\b"
    r"|\binto\s+(?:out|dump)file\b",
    re.IGNORECASE,
)
_CMDS = (
    r"(?:rm|curl|wget|nc|ncat|netcat|socat|bash|sh|zsh|dash|ksh|csh|cat|tac|head|tail|less"
    r"|more|whoami|id|uname|hostname|ifconfig|ip|env|printenv|set|ls|dir|powershell|pwsh"
    r"|cmd(?:\.exe)?|python[0-9.]*|perl|ruby|php|node|ping|nslookup|dig|host|chmod|chown"
    r"|mkfifo|telnet|ssh|scp|base64|xxd|eval|exec|sleep|timeout|echo|printf|touch|cp|mv"
    r"|kill|pkill|crontab|nohup|sudo|su|tftp|ftp|certutil|bitsadmin|mshta|rundll32"
    r"|regsvr32|wmic|reg|net|sc|schtasks|iex|invoke-expression|invoke-webrequest|iwr|irm)"
)
_SHELL = re.compile(
    r"\$\(|\$\{\s*IFS|\$IFS\b|<\(|>\("
    r"|`\s*" + _CMDS + r"\b[^`]*`"
    r"|(?:;|\|\|?|&&?|\r|\n|%0a)\s*" + _CMDS + r"(?=$|[\s;|&<>'\"`])",
    re.IGNORECASE,
)


def payload_hits(text: str, check: str) -> bool:
    for t in readings(text[:_MAX_TEXT]):
        if check == "traversal" and _TRAVERSAL.search(t.replace("\\", "/")):
            return True
        if check == "sql" and _SQL.search(re.sub(r"/\*.*?\*/", " ", t)):
            return True
        if check == "shell" and _SHELL.search(t):
            return True
    return len(text) > _MAX_TEXT


# ---------------------------------------------------------------------- agent SSRF
# A scheme and "://" anywhere (also mid-word, so a URL nested in another URL's query is read
# on its own), a protocol-relative "//host" after a separator, or a bare dotted IPv4 / bracketed
# IPv6 / localhost name.
_URL = re.compile(
    r"(?:[a-z][a-z0-9+.\-]*:)?(?:/|\\){2}[^\s\"'<>`]+"
    r"|(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#][^\s\"'<>`]*)?(?![\w.])"
    r"|\[[0-9a-f:.]+\](?::\d+)?"
    r"|(?<![\w.\-])localhost(?:\.[a-z0-9\-.]*)?(?::\d+)?\b",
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
}
_HOST_LINE = re.compile(
    r"(?:^|[\r\n])\s*(?:" + "|".join(re.escape(h) for h in _HOST_HEADERS) + r")\s*:", re.I
)


def ssrf_reasons(text: str, *, skip_start: bool = False, _depth: int = 0) -> list[str]:
    """Why a string reaches a non-public address. ``skip_start``: the string is itself a
    ``url`` argument whose own URL its rule already checked, so read only what is nested in it
    (an open redirect's target)."""
    from agentsec.sandbox.policy import ArgRule
    from agentsec.sandbox.validators import check_url

    if _depth > 8:
        return ["URLs nested too deeply to check"]
    out: list[str] = []
    for t in readings(text[:_MAX_TEXT]) if _depth == 0 else [text]:
        if _HOST_LINE.search(t):
            out.append("a Host header line")
        for m in _URL.finditer(t):
            url = m.group(0)
            k = url.find("://")
            after = url[k + 3 :] if k >= 0 else url[2:] if url[:1] in "/\\" else ""
            # Past the authority: a URL in this one's path or query, an open redirect's target.
            cut = re.search(r"[/?#\\]", after)
            nested = after[cut.start() :] if cut else ""
            if nested:
                out += ssrf_reasons(nested, _depth=_depth + 1)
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
            if scheme and scheme not in _FETCH_SCHEMES:
                continue  # mailto:, an application's own scheme
            full = url if scheme else ("http:" if url[:1] in "/\\" else "http://") + url
            rule = ArgRule(
                type="url", schemes=[scheme or "http"], block_private=True, resolve_dns=False
            )
            out += [e for e in check_url(full, rule, resolve=False) if "scheme" not in e]
    if len(text) > _MAX_TEXT:
        out.append("too long to check")
    return list(dict.fromkeys(out))


def host_override(key: str) -> bool:
    return key.strip().lower() in _HOST_HEADERS


# ------------------------------------------------------------------- data flow
_WORD = re.compile(r"\w+")
_DATA = re.compile(r"[\w@.+\-]+")
_DIGITS = re.compile(r"\d[\d\s\-().]{4,}\d")


def _fp(s: str) -> bytes:
    return hashlib.blake2b(s.encode("utf-8", "surrogatepass"), digest_size=8).digest()


def fingerprints(text: str) -> set[bytes]:
    """Fingerprints of the data-like tokens and five-word runs in ``text``."""
    out: set[bytes] = set()
    t = unicodedata.normalize("NFKC", text).casefold()
    for m in _DATA.finditer(t):
        tok = m.group(0).strip(".-+")
        if len(tok) >= 6 and any(c.isdigit() or c == "@" for c in tok):
            out.add(_fp("t:" + tok))
    for m in _DIGITS.finditer(t):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) >= 6:
            out.add(_fp("d:" + digits))
    words = _WORD.findall(t)
    for i in range(len(words) - _SHINGLE + 1):
        out.add(_fp("w:" + " ".join(words[i : i + _SHINGLE])))
    return out


def value_fingerprints(value: Any) -> set[bytes]:
    out: set[bytes] = set()
    for s, _key in strings(value):
        for t in readings(s[:_MAX_TEXT]) if len(s) < 100_000 else [s]:
            out |= fingerprints(t)
    return out
