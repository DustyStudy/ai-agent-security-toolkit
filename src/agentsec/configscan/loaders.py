"""JSONC and .env readers, and the secret digests that keep values out of the pins."""

from __future__ import annotations

import functools
import hashlib
import json
import re
import tomllib
from collections.abc import Mapping
from typing import Any

from agentsec.configscan._base import MAX_FILE_BYTES, _no_duplicates, _sha256

# A .env file: Aider (python-dotenv), Gemini CLI and Qwen Code (the dotenv npm package) load it
# into their environment, where any variable can steer them (OPENAI_API_BASE, HTTPS_PROXY). It
# is read as each of the two parsers reads it, and every variable either one sets is pinned.
# One whose name says it holds a secret is pinned as a slow digest of its value, which is never
# recorded or printed; a secret name can still steer (GIT_ASKPASS, GIT_CONFIG_KEY_0).
# A secret name has one of these as a whole word (split at "_" and other punctuation), or a word
# ending in one of _ENV_SECRET_ENDS (APIKEY, AUTHTOKEN, camelCase openaiKey) but not in one of
# the ordinary words of _ENV_NOT_SECRET_ENDS. Whole words, so UNAUTHORIZED is not one.
_ENV_SECRET_WORDS = frozenset(
    "KEY KEYS TOKEN TOKENS SECRET SECRETS PASS PASSWORD PASSWORDS PASSWD PASSPHRASE PWD CRED "
    "CREDS CREDENTIAL CREDENTIALS AUTH AUTHORIZATION COOKIE COOKIES SESSION PRIVATE SALT HMAC "
    "SIGN DSN PAT".split()
)
# With TOKEN or TOKENS as its only secret word, a name with one of these counts model tokens.
_TOKEN_COUNT_WORDS = frozenset("MAX MIN LIMIT BUDGET COUNT".split())
_ENV_SECRET_ENDS = ("KEY", "TOKEN", "SECRET", "PASS", "PASSWORD", "PASSWD", "PWD")
_ENV_NOT_SECRET_ENDS = tuple(
    "BYPASS COMPASS SURPASS TRESPASS OVERPASS UNDERPASS MONKEY DONKEY TURKEY HOCKEY JOCKEY "
    "WHISKEY TURNKEY".split()
)
# Each secret digest costs a key derivation (about 30 ms), so a .env with more secret-named
# variables than this is not read (it fails closed), and past this many distinct digests in one
# scan the rest of its .env files are not read either.
_MAX_ENV_SECRETS = 256
_MAX_SCAN_SECRETS = 1024
_SECRET_DIGEST_ROUNDS = 100_000
# python-dotenv's grammar, read a step at a time as it does: it does not backtrack across steps.
_PY_SPACE = re.compile(r"\s*")
_PY_EXPORT = re.compile(r"(?:export[^\S\r\n]+)?")
_PY_KEYS = {"'": re.compile(r"'([^']+)'"), "": re.compile(r"([^=#\s]+)")}
_PY_BLANK = re.compile(r"[^\S\r\n]*")
_PY_EQUALS = re.compile(r"=[^\S\r\n]*")
_PY_QUOTED = {"'": re.compile(r"'((?:\\'|[^'])*)'"), '"': re.compile(r'"((?:\\"|[^"])*)"')}
_PY_UNQUOTED = re.compile(r"[^\r\n]*")
# The escapes python-dotenv decodes in a quoted value. The dotenv npm package decodes only \n
# and \r, and only in double quotes.
_PY_ESCAPES = {"'": re.compile(r"\\[\\']"), '"': re.compile(r"\\[\\'\"abfnrtv]")}
_PY_DECODED = dict(zip("\\'\"abfnrtv", "\\'\"\a\b\f\n\r\t\v", strict=True))
_PY_COMMENT = re.compile(r"(?:[^\S\r\n]*#[^\r\n]*)?")
_PY_END = re.compile(r"[^\S\r\n]*(?:\r\n|\n|\r|$)")
_PY_REST = re.compile(r"[^\r\n]*(?:\r|\n|\r\n)?")
# The dotenv npm package's line pattern (lib/main.js, 16.x), with JavaScript's ASCII \w. Its
# leading \s* is kept off line breaks: a match from a blank line is the one from the next line
# start, and searching every line start across a run of blank lines would be quadratic.
# Its \s, and trim(), are JavaScript's: they take U+FEFF, which Python's \s does not, and not
# U+001C-U+001F or U+0085, which Python's does.
_JS_SPACE_CHARS = "".join(
    map(chr, [9, 10, 11, 12, 13, 32, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029])
) + "".join(map(chr, [0x202F, 0x205F, 0x3000, 0xFEFF]))
_NODE_LINE = re.compile(
    (
        r"^[^\S\n]*(?:export\s+)?([A-Za-z0-9_.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'"
        r'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?$'
    )
    .replace(r"[^\S\n]", "[" + _JS_SPACE_CHARS.replace("\n", "") + "]")
    .replace(r"\s", "[" + _JS_SPACE_CHARS + "]"),
    re.MULTILINE,
)
# Aider's options naming a file it reads: context, the message, another .env, the slash commands
# --load runs at launch (/run <shell> included), and the model files that can send every request
# to another api_base.
_AIDER_LOADS = (
    "read",
    "file",
    "message-file",
    "env-file",
    "load",
    "model-settings-file",
    "model-metadata-file",
)
# Aider's options holding a secret, beside set-env.
_AIDER_KEYS = ("api-key", "openai-api-key", "anthropic-api-key")
# Variables naming a file the agent reads: those options, and the system prompt Gemini CLI and
# Qwen Code load in place of their own.
_ENV_LOADS = frozenset(
    {
        "GEMINI_SYSTEM_MD",
        "QWEN_SYSTEM_MD",
        *("AIDER_" + o.upper().replace("-", "_") for o in _AIDER_LOADS),
    }
)
# Of those, the ones Aider reads as a list: a single file's name may hold a comma.
_ENV_LISTS = frozenset({"AIDER_READ", "AIDER_FILE"})


def _aider_load(key: str) -> str | None:
    """The option of :data:`_AIDER_LOADS` a ``.aider.conf.yml`` key sets, or None. ConfigArgParse
    strips the dashes around it (``read-`` is ``--read``), and argparse takes a shortened name
    (``env``) unless that is an option of its own."""
    bare = key.strip("-")
    if bare in ("", "message", "model"):
        return None
    return next((o for o in _AIDER_LOADS if o.startswith(bare)), None)


def _names_env_file(origin: str) -> bool:
    """Whether the item id ``origin`` is Aider's ``--env-file``, in a .env or .aider.conf.yml:
    the file it names is read as another .env."""
    path, _, key = origin.rpartition("#")
    if path.casefold().endswith(".aider.conf.yml"):
        return _aider_load(key) == "env-file"
    return key == "AIDER_ENV_FILE"


# A JSONC string (kept), or a comment (blanked); each always matches, so the scan stays linear.
# A line comment ends at any line break a parser might honour, so it never hides more than that.
_JSONC_STRING = r'"(?:[^"\\]|\\.)*(?:"|\Z)'
_JSONC_TOKEN = re.compile(
    _JSONC_STRING + r"|//[^\n\r\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]*|/\*[\s\S]*?(?:\*/|\Z)"
)
_JSONC_COMMA = re.compile(_JSONC_STRING + r"|,(?=\s*[}\]])")


def _load_jsonc(text: str) -> Any:
    text = _JSONC_TOKEN.sub(lambda m: m[0] if m[0][0] == '"' else " ", text)
    text = _JSONC_COMMA.sub(lambda m: m[0] if m[0][0] == '"' else "", text)
    return json.loads(text, object_pairs_hook=_no_duplicates)


# tomllib keeps every prefix of a dotted key, and walks the table header again for each key: one
# 20 KB key took 400 MB. So a key's parts are counted first, and the cost of all keys together.
_TOML_KEY_PARTS = 32
_TOML_KEY_BUDGET = 2_000_000
_TOML_PART = r"""(?:[A-Za-z0-9_-]++|"(?:[^"\\\n]|\\[^\n])*+"?|'[^'\n]*+'?)"""
# A comment or multi-line string (skipped), or a dotted name: a table header after "[", a key
# before "=", else a value. An unclosed string runs on (tomllib refuses it), so each character
# is read once. A multi-line string may end in two quotes of its own, and one right after "["
# is an array's first item, not a header's empty name.
_TOML_TOKEN = re.compile(
    r"""\#[^\n]*+"""
    r"""|"{3}(?:[^"\\]|\\[\s\S]|"(?!""))*+(?:"{3,5})?"""
    r"""|'{3}(?:[^']|'(?!''))*+(?:'{3,5})?"""
    rf"""|(\[[ \t]*+(?!"{{3}}|'{{3}}))?({_TOML_PART}(?:[ \t]*+\.[ \t]*+{_TOML_PART})*+)[ \t]*+(=)?"""
)
_TOML_PARTS = re.compile(_TOML_PART)


def _load_toml(text: str) -> dict[str, Any]:
    """``tomllib.loads``, with a ValueError for keys that would cost it quadratic memory."""
    header = cost = 0
    for token in _TOML_TOKEN.finditer(text):
        table, name, equals = token.groups()
        if not (table or equals):
            continue
        parts = len(_TOML_PARTS.findall(name))
        cost += parts * (parts + header if equals else parts)
        if parts > _TOML_KEY_PARTS or cost > _TOML_KEY_BUDGET:
            raise ValueError("too many key parts")
        if not equals:  # or an array in a value: the longest counts, so none can hide another
            header = max(header, parts)
    return tomllib.loads(text)


def _skip(pattern: re.Pattern[str], text: str, pos: int) -> int:
    """Where ``pattern``, which always matches (it may match nothing), ends at ``pos``."""
    m = pattern.match(text, pos)
    return m.end() if m else pos


def _python_dotenv(text: str) -> list[tuple[str, str | None]]:
    """(name, value) as python-dotenv reads them, None for a name declared without "=". On a
    statement it cannot read, it skips the rest of the line from where it failed and goes on: a
    quote left open hides nothing."""
    out: list[tuple[str, str | None]] = []
    pos = 0
    while (pos := _skip(_PY_SPACE, text, pos)) < len(text):
        pos = _skip(_PY_EXPORT, text, pos)
        key = value = None
        m: re.Match[str] | None = None
        ok = True
        if text[pos : pos + 1] != "#":
            m = _PY_KEYS["'" if text[pos : pos + 1] == "'" else ""].match(text, pos)
            if m:
                key, pos = m[1], m.end()
            ok = m is not None
        if ok:
            pos = _skip(_PY_BLANK, text, pos)
            if text.startswith("=", pos):
                pos = _skip(_PY_EQUALS, text, pos)
                char = text[pos : pos + 1]
                if char and char in _PY_QUOTED:
                    m = _PY_QUOTED[char].match(text, pos)
                    if m:
                        value = _PY_ESCAPES[char].sub(lambda e: _PY_DECODED[e[0][1]], m[1])
                        pos = m.end()
                    ok = m is not None
                elif char in ("", "\n"):
                    value = ""
                else:
                    end = _skip(_PY_UNQUOTED, text, pos)
                    value, pos = re.sub(r"(?<!\s)\s+#.*", "", text[pos:end]).rstrip(), end
        if ok:
            pos = _skip(_PY_COMMENT, text, pos)
            m = _PY_END.match(text, pos)
            if m:
                pos = m.end()
            ok = m is not None
        if not ok:
            pos = _skip(_PY_REST, text, pos)
        elif key is not None:
            out.append((key, value))
    return out


def _node_dotenv(text: str) -> list[tuple[str, str]]:
    """(name, value) as the dotenv npm package reads them. Its pattern is searched from line
    start to line start, so it can find a name and its "=" on different lines."""
    out: list[tuple[str, str]] = []
    for m in _NODE_LINE.finditer(text):
        value = (m[2] or "").strip(_JS_SPACE_CHARS)
        if len(value) > 1 and value[0] in "'\"`" and value[-1] == value[0]:
            if value[0] == '"':
                value = value.replace("\\n", "\n").replace("\\r", "\r")
            value = value[1:-1]
        out.append((m[1], value))
    return out


def _withheld(value: str, digests: set[str]) -> str:
    """Aider's set-env ``NAME=value`` pairs: their names, and one secret digest of the whole
    value, so a change to any member is seen: any variable may hold a secret. One digest, not one
    per member: each costs a key derivation."""
    names = ",".join(p.partition("=")[0] + "=" if "=" in p else "" for p in value.split(","))
    return f"{names}{_digest(digests, 'AIDER_SET_ENV', value)}"


def _withhold_secrets(data: Any, digests: set[str], key: str = "", *, aider: bool = False) -> Any:
    """A copy of a parsed config file with each string held by a secret-named key (an env or
    MCP server's env entry, Aider's api-key) as its secret digest, and Aider's set-env pairs
    withheld: a pin file is often committed where the config (settings.local.json) is not, and a
    fast hash of a short secret there gives it away. In a ``.aider.conf.yml`` (``aider``) a key
    counts as every option it may be short for."""
    if isinstance(data, Mapping):
        return {k: _withhold_secrets(v, digests, str(k), aider=aider) for k, v in data.items()}
    if isinstance(data, list):
        return [_withhold_secrets(v, digests, key, aider=aider) for v in data]
    if not isinstance(data, str):
        return data
    bare = key.casefold().strip("-")
    short = bare if aider else ""
    if bare == "set-env" or (short and "set-env".startswith(short)):
        return _withheld(data, digests)
    if _secret_value(key, data) or (short and any(o.startswith(short) for o in _AIDER_KEYS)):
        return _digest(digests, key, data)
    return data


def _secret_word(w: str) -> bool:
    return w in _ENV_SECRET_WORDS or (
        w.endswith(_ENV_SECRET_ENDS) and not w.endswith(_ENV_NOT_SECRET_ENDS)
    )


def _secret_name(name: str) -> bool:
    return any(map(_secret_word, re.split(r"[^A-Z0-9]+", name.upper())))


def _secret_value(name: str, value: str) -> bool:
    """Whether ``value`` under ``name`` is pinned as a digest: a secret name, unless it names a
    model token count (MAX_TOKENS, MAX_OUTPUT_TOKENS, TOKEN_LIMIT, TOKEN_BUDGET) and the value is
    all digits."""
    words = re.split(r"[^A-Z0-9]+", name.upper())
    hits = {w for w in words if _secret_word(w)}
    count = hits <= {"TOKEN", "TOKENS"} and bool({"TOKENS", *_TOKEN_COUNT_WORDS} & set(words))
    return bool(hits) and not (count and re.fullmatch(r"[0-9]+", value) is not None)


@functools.lru_cache(maxsize=1024)
def _secret_digest(name: str, value: str) -> str:
    """A secret's pinned form: a PBKDF2 digest salted with its name, so a change still shows
    and a guess at a value read from a pin file costs a key derivation, not one sha256. A short
    or guessable secret can still be found that way: pin files of such repos stay private."""
    salt = f"agentsec .env {name}".encode()
    key = hashlib.pbkdf2_hmac("sha256", value.encode(), salt, _SECRET_DIGEST_ROUNDS)
    return f"<withheld {key.hex()[:16]}>"


def _digest(digests: set[str], name: str, value: str) -> str:
    """:func:`_secret_digest`, counted in ``digests`` (one scan's): past
    :data:`_MAX_SCAN_SECRETS` distinct ones it raises ValueError, so the file fails closed."""
    seen = _sha256(json.dumps([name, value]).encode())
    if seen not in digests:
        if len(digests) >= _MAX_SCAN_SECRETS:
            raise ValueError("too many secret digests in this scan")
        digests.add(seen)
    return _secret_digest(name, value)


def _py_variables(value: str) -> list[tuple[int, int, str, str | None]]:
    """(start, end, name, default) of each match of python-dotenv's
    ``\\$\\{(?P<name>[^\\}:]*)(?::-(?P<default>[^\\}]*))?\\}``, found as its finditer finds them.
    A hand loop: that pattern takes quadratic time on "${" repeated with no "}"."""
    n, out = len(value), list[tuple[int, int, str, str | None]]()
    close = colon = -1  # the first "}" and ":" at or after the name start, n for none
    i = value.find("${")
    while i >= 0:
        start = i + 2
        if close < start:
            close = value.find("}", start) % (n + 1)  # -1, none, becomes n
        if close == n:
            break  # every match ends at a "}"
        if colon < start:
            colon = value.find(":", start) % (n + 1)
        nxt = i + 1
        if close < colon:
            out.append((i, close + 1, value[start:close], None))
            nxt = close + 1
        elif value.startswith(":-", colon):
            # The default runs to the first "}", which is close: no "}" lies before the colon.
            out.append((i, close + 1, value[start:colon], value[colon + 2 : close]))
            nxt = close + 1
        i = value.find("${", nxt)
    return out


def _interpolate(
    pairs: list[tuple[str, str | None]], digests: set[str]
) -> list[tuple[str, str, str]]:
    """python-dotenv's expansion, as (name, pinned value, loaded value). ``${NAME}`` takes the
    value of a NAME set earlier in the file; one under a secret name is pinned as a digest of it
    (salted with its name), so a change to it still shows and it is never recorded. A NAME
    declared without "=" expands to "" and is not itself set. A NAME the file does not set comes
    from the environment: pinned as written, loaded as its default.
    Expanding past twice the file size limit raises ValueError: ${A}${A}... nested grows fast."""
    pinned: dict[str, str] = {}
    loaded: dict[str, str] = {}
    budget = 2 * MAX_FILE_BYTES
    out = []
    for name, value in pairs:
        if value is None:
            pinned[name] = loaded[name] = ""
            continue
        forms = []
        for known, real in ((pinned, False), (loaded, True)):
            parts, end = [], 0
            for start, stop, ref, default in _py_variables(value):
                part = (
                    known[ref] if ref in known else (default or "") if real else value[start:stop]
                )
                budget -= len(part)
                if budget < 0:
                    raise ValueError("variables expand past the size limit")
                parts += [value[end:start], part]
                end = stop
            forms.append("".join(parts) + value[end:])
        pin, load = forms
        if _secret_value(name, load):
            pin = _digest(digests, name, load)
        pinned[name], loaded[name] = pin, load
        out.append((name, pin, load))
    return out


def _load_env(
    text: str, digests: set[str] | None = None, *, loaded: bool = False
) -> dict[str, Any]:
    """Every variable python-dotenv or the dotenv npm package sets from ``text``, by upper-cased
    name (Windows reads names without case); one named like a secret as its secret digest.
    Where the two read one name differently, or two names differing only in case (http_proxy,
    HTTP_PROXY) hold different values, every value is kept. A name one of them reads twice, or
    more than :data:`_MAX_ENV_SECRETS` assigned secret names, or a digest past the scan's
    budget in ``digests`` (see :func:`_digest`), raises ValueError. A lone CR ends a line for
    both. python-dotenv's expansions are pinned as :func:`_interpolate` says; with ``loaded``,
    the values are those it loads, to follow the paths they name."""
    if "\N{LINE SEPARATOR}" in text or "\N{PARAGRAPH SEPARATOR}" in text:
        # The dotenv npm package's ^ and $ end a line there but its unquoted value [^#\r\n]+
        # keeps them, so no line-based port reads such a file as it does.
        raise ValueError("line or paragraph separator in a .env file")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    py_pairs, node_pairs = _python_dotenv(text), _node_dotenv(text)
    # A bare NAME (python-dotenv's None) sets nothing and costs no digest. Each parser assigns a
    # name once (a second is a duplicate key), so more entries than this is a duplicate too.
    assigned = [k for k, v in [*py_pairs, *node_pairs] if v is not None and _secret_value(k, v)]
    if len(set(assigned)) > _MAX_ENV_SECRETS or len(assigned) > 2 * _MAX_ENV_SECRETS:
        raise ValueError("too many secret-named variables")
    digests = set() if digests is None else digests
    python = [(k, load if loaded else pin) for k, pin, load in _interpolate(py_pairs, digests)]
    # python-dotenv's pin of a secret name is already its digest.
    node = [
        (k, _digest(digests, k, v) if _secret_value(k, v) and not loaded else v)
        for k, v in node_pairs
    ]
    values: dict[str, list[str]] = {}
    for pairs in (python, node):
        for key, value in _no_duplicates(pairs).items():
            value = _withheld(value, digests) if key.upper() == "AIDER_SET_ENV" else value
            seen = values.setdefault(key.upper(), [])
            if value not in seen:
                seen.append(value)
    return {key: seen[0] if len(seen) == 1 else seen for key, seen in values.items()}


def _env_paths(value: str, listed: bool) -> set[str]:
    """The paths a .env value may name, read wide: quoted or not, the comment cut at "#" (the
    dotenv npm package) or at " #" (python-dotenv), and if ``listed``, each member of an Aider
    list."""
    if value[:1] in ("'", '"', "`"):
        found = {value[1:].partition(value[0])[0]}
    else:
        found = {value.partition("#")[0], re.split(r"\s#", value)[0]}
    out = set(found)
    for v in found if listed else ():
        out |= set(v.strip().strip("[]").split(","))
    return {p.strip() for p in out if p.strip()}
