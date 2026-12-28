"""What counts as a value: references, placeholders, configs, calls and f-strings are not."""

from __future__ import annotations

import re

from agentsec.middleware.redact.fragments import (
    _CMD_PATH,
    _CMD_PREFIX,
    _CREDENTIAL_WORD,
    _PW_WORD,
    _REDACTED,
)
from agentsec.middleware.redact.rule import _PATTERNS, _Rule


def _list_rule(kind: str, key: str, first: str = "") -> _Rule:
    """A value given as a JSON or JS list after ``key``: Go's json.Marshal(http.Header) writes
    {"Authorization":["Basic ..."]}, Node's res.headers 'set-cookie': [ 'sid=...' ].

    Every element is taken, from the first one's text to the last one's, so later values
    (a second Set-Cookie) go too. An element ends at the quote that opened it, plain or
    escaped the same way; a later element may switch quotes (Node and Python repr write
    "it's" in double quotes). ``first``: a lookahead the first element must pass.
    """

    def unit(quote: str, escapes: str = r"\1") -> str:
        # An escaped quote right after an escaped backslash (\\\") is one level deeper: content.
        return r"(?:(?!" + quote + r")(?!(?<!\\)" + escapes + quote + r")(?:[^\n\\]|\\.))"

    def elem(quote: str) -> str:
        return unit(quote) + "{1,4096}"

    return _Rule(
        kind,
        "secret",
        re.compile(
            key
            + r"\[\s{0,64}(\\{0,7})([\"'])"
            + _REDACTED
            + first
            + "("
            + elem(r"\2")
            + r"(?:\1[\"']\s{0,64},\s{0,64}\1([\"'])"
            + elem(r"\4")
            + "){0,64})"
        ),
        group=3,
        # The last element's quote and escapes: a long one is read on to its end.
        rest=lambda m: re.compile(
            unit(re.escape(m.group(4) or m.group(2)), re.escape(m.group(1))) + "*+"
        ),
    )


# An unquoted value that is code naming a credential, not holding one: a variable that is
# itself a credential name (password=password, self.token = token), a type (password: str),
# an attribute naming one (settings.SECRET_KEY), a call or subscript whose only literals are
# lookup keys or empty (os.getenv("DB_PASSWORD"), headers.get("Authorization", ""), getpass(),
# kwargs.pop("password", None)), a variable reference (${DB_PASSWORD}), a template that only
# interpolates one (f"Bearer {token}") or a placeholder (your-api-key-here, <password>).
# A literal anywhere else is the value: getenv("X", "lit"), getenv("X") or "lit", SecretStr("lit").
# Rust's expect("OPENAI_API_KEY must be set") is a message.
_LOOKUP_KEY = _PATTERNS.compile("named.lookup_key")
_IDENT = r"[A-Za-z_$][\w$]*+"
# Nor is a literal in a call that is a keyword argument's other than a fallback's
# (algorithm='HS256', name="X-API-Key"; a credential-named one has its own match), a separator
# (split(" ")), or a credential's or header's name (FormValue("password"), token_type="bearer").
_ARG_LITERAL = _PATTERNS.compile("named.arg_literal")
_NAME_LITERAL = _PATTERNS.compile("named.name_literal")
# The second argument of an environment lookup is its fallback: getenv("X", "lit"). Not a secret
# store's or env()'s: get_secret("prod/db", "password") names a field, django-environ's a cast.
_ENV_FALLBACK = _PATTERNS.compile("named.env_fallback")


def _not_a_value(lit: re.Match[str]) -> str:
    name = lit.group(1) or ""
    body = lit.group(2)[1:-1]
    fallback = re.search(r"(?i)default|fallback|value", name)
    if name and not fallback:
        return name
    # A fallback is the value however it looks: getenv("X", "dev-token"). Elsewhere a name in a
    # later slot is a key: config.get("db", "password"), getattr(settings, "DB_PASSWORD").
    if fallback or _ENV_FALLBACK.search(lit.string, 0, lit.start()):
        return name if re.fullmatch(r"\s*|.", body) else lit.group()
    return name if _NAME_LITERAL.fullmatch(body) else lit.group()


# A variable the shell, a .env loader, CI or Terraform fills in: $GITHUB_TOKEN, ${DB_PASSWORD},
# ${{ secrets.X }}, ${var.db_password}, $(cat /run/secrets/db). Not $uperS3cret: environment
# variables are upper case, and many passwords start with "$". ${X:-fallback} holds one.
_REFERENCE = _PATTERNS.compile("named.reference")
REFERENCE = _REFERENCE
_SCHEME_REFERENCE = re.compile(r"(?:[A-Za-z][\w-]{0,31}[ \t]+)?(?:" + _REFERENCE.pattern + ")")
_PLACEHOLDER = r"%[A-Za-z_]\w*+%|(?i:your[-_][a-z_-]*+)|<[\w -]{1,64}>"
# A name for a credential: lowercase or camelCase (db_password, apiKey), or a constant with an
# underscore before the word (OPENAI_API_KEY). A password can look like a name (SuperSecret).
_CREDENTIAL_VAR = (
    r"(?:(?=[a-z_$])[\w$]*?(?:" + _PW_WORD + "|" + _CREDENTIAL_WORD + ")"
    r"|[A-Z][A-Z0-9_]*?_(?:PASSWORD|PASSWD|PWD|PASS|SECRET|TOKEN|KEY))(?![\w$])"
)
_NO_VALUE = re.compile(
    # A call or subscript: code that computes the value. Numbers only in a function's or a
    # method's (secrets.token_hex(32)): Summer(2024) is a password. Not $(echo x): a literal.
    r"(?![ \t]*\$\([ \t]*(?:echo|printf)\b)"
    r"(?:(?:new|await)\s+)?(?=[^(\[]*[(\[])(?:(?=[a-z_$]|[^(\[]*\.)"
    + _IDENT
    + r"(?:[\s()\[\],.=?:|&!+*/%-]|"
    + _IDENT
    + r"|\d++)*+|[A-Za-z_$]++(?:[\s()\[\],.=?:|&!]|"
    + _IDENT
    + r")*+)"
    # An attribute chain naming a credential. A passphrase (Correct.Horse.Battery.Staple) or a
    # token (v1.abc123, pk.eyJ1...) names none.
    r"|(?:" + _IDENT + r"\.)+" + _CREDENTIAL_VAR + r"(?:\." + _IDENT + r")*+"
    r"|" + _CREDENTIAL_VAR + r"(?:\." + _IDENT + r")++"
    # A reference as _REFERENCE reads one (its "}" may have been stripped): $Summer2024 and
    # $uperS3cret are passwords.
    r"|" + _REFERENCE.pattern + r"|\$\{[A-Za-z_][\w.]*+|" + _PLACEHOLDER + "|"
    r"None|nil|undefined|str|bytes|string|String|object|Any|SecretStr|SecretBytes|await"
)
# Where the key is an environment variable, a CLI flag or a URL parameter (DB_PASSWORD=x,
# --password=x, ?token=x), a value is never code, whatever it looks like (Hunter(two),
# company.secret): only a reference (see _REFERENCE), a placeholder or an upper-case setting
# (process.env.API_KEY in a JS object) holds none.
_LITERAL_KEY = _PATTERNS.compile("named.literal_key")
_NAMED = re.compile(
    _REFERENCE.pattern + "|" + _PLACEHOLDER + "|(?:" + _IDENT + r"\.)+[A-Z][A-Z0-9_]*+"
)
# A config file's line (.properties, INI, my.cnf: key=value with no blanks; YAML key: value)
# that the value ends: a bare lowercase name there is the value. With blanks around "=" it is
# a Python or Ruby assignment (password = db_password), and a trailing "," a keyword argument.
_CONFIG_KEY = _PATTERNS.compile("named.config_key")
_CONFIG_END = re.compile(r"[ \t]*(?:[#;][^\n]*)?(?:\r?\n|\Z)")
_TEMPLATE = _PATTERNS.compile("named.template")


# A whole call or subscript chain: get_secret(name), config.get(name)[0], os.environ[] (its
# lookup key dropped). A value that ends a config line ends there, so every bracket closes.
_CALL_ARG = r"(?:" + _IDENT + r"(?:\." + _IDENT + r")*+|\d++|[ \t,=*])"
_CALL_ARGS = r"(?:" + _CALL_ARG + r"|\(" + _CALL_ARG + r"*+\)|\[" + _CALL_ARG + r"*+\])*+"
_CALL = re.compile(
    r"(?:(?:new|await)[ \t]+)?"
    + _IDENT
    + r"(?:\."
    + _IDENT
    + r"|\("
    + _CALL_ARGS
    + r"\)|\["
    + _CALL_ARGS
    + r"\])*+"
)


def _brackets_ok(code: str) -> bool:
    """Brackets that code could hold: every closer closes the bracket open before it, and no
    name or number is glued after one (xK9-mP2(q!)Lz and a7)Kp are not code). An opener may
    stay open: the value may end inside a call that a later line closes."""
    stack: list[str] = []
    for i, ch in enumerate(code):
        if ch in "([":
            stack.append(ch)
        elif ch in ")]":
            if not stack or stack.pop() != "(["[ch == "]"]:
                return False
            if i + 1 < len(code) and (code[i + 1].isalnum() or code[i + 1] in "_$"):
                return False
    return True


def _config_line(m: re.Match[str], start: int) -> bool:
    """Whether the value at ``start`` is a config file line's (see _CONFIG_KEY): the key
    opens the line and the value ends it."""
    return bool(
        _CONFIG_KEY.search(m.string, max(start - 200, 0), start)
        and _CONFIG_END.match(m.string, m.end(1))
    )


def _own_name(m: re.Match[str], code: str) -> bool:
    """The value names its own numbered or license key, or the same name with another number:
    password1=password1, password1 = form.password1, password2 = password1. "value" is a
    variable's or a DOM event's: { password1: value }, event.target.value."""
    key = _OWN_KEY.search(m.string, max(m.start(1) - 80, 0), m.start(1))
    if key is None:
        return False
    name = re.escape(key[1].rstrip("0123456789")) + r"\d*"
    return re.fullmatch(r"(?:[A-Za-z_$][\w$]*\.)*(?:" + name + "|value)", code) is not None


_OWN_KEY = re.compile(
    r"(?<![\w$])([A-Za-z_$][\w$]{0,64}(?:\d|(?i:icen[sc]e_?key)))[\"']?\]?[ \t]*[:=][ \t]*\Z"
)
# Under "credential" (not credentials, always read as a key) words are a name or prose, not a
# secret: credential=azure_cred, credential: managed-identity, Credential: Certified Nurse.
_CREDENTIAL_KEY = re.compile(r"(?i:credential(?:s(?=[_-]{0,2}\d))?(?:[_-]{0,2}\d{1,4})?)\W{0,64}\Z")
_WORDS = re.compile(r"[A-Za-z_$.-]{1,40}")
# An SPDX id says which license, whole: a key may start with one (MIT-7Q2F-...).
_LICENSE_ID_KEY = re.compile(r"(?i:licen[sc]e[_.-]?key(?:[_-]{0,2}\d{1,4})?)\W{0,64}\Z")
_SPDX = re.compile(
    r"(?i:apache-[12]\.[01]|[al]?gpl-[1-3](?:\.\d)?(?:-only|-or-later|\+)?|bsd-[0-4]-clause"
    r"|[me]pl-\d\.\d|cc0-1\.0|cc-by(?:-(?:sa|nc|nd)){0,2}-\d\.\d|zlib|unlicense"
    r"|(?:mit|apache|bsd|isc)-license)"
)
# if password1 != password2:<newline>raise ...: the ":" ends the condition, no key's value.
_CONDITION = re.compile(r"(?m:^)[ \t]*+(?:el)?if\b[^\n]{0,200}:\s*\Z")
_STATEMENT = re.compile(r"raise|return|pass|continue|break|yield|assert")


def _names_nothing(m: re.Match[str], code: str) -> bool:
    """The value is a word that the text before it says is no secret (see above)."""
    start = m.start(1)
    key = m.string[max(m.start(), start - 160) : start]
    return (
        (_WORDS.fullmatch(code) and _CREDENTIAL_KEY.search(key))
        or (_SPDX.fullmatch(code) and _LICENSE_ID_KEY.search(key))
        or (_STATEMENT.fullmatch(code) and _CONDITION.search(m.string, max(start - 240, 0), start))
    ) is not None


def _holds_value(m: re.Match[str]) -> bool:
    """Whether the value in group 1 of an assignment match holds a value (see _NO_VALUE)."""
    value = m.group(1)
    # KEY=\ (or KEY=ab\) at a line end: a continuation, the value is on the next line.
    if re.fullmatch(r"[^\\]{0,3}\\", value) and re.match(r"\r?\n", m.string[m.end(1) :][:2]):
        return True
    # A prompt that ends a JSON string in a JSON string ("Password:\\n\"): no value.
    if re.fullmatch(r"(?:\\+[nrt])+\\+", value) and m.string[m.end(1) :][:1] in ('"', "'"):
        return False
    # One mark repeated is a rule line or a mask: "token" ending a line, then a setext
    # underline or pytest's "=====" banner (two texts joined), or password=********.
    if re.fullmatch(r"([^\w\s])\1*", value):
        return False
    # A closing tag after the label (<dt>Password:</dt>, the value on the next line) is markup.
    if re.fullmatch(r"</[A-Za-z][A-Za-z0-9]{0,9}>", value):
        return False
    # In escaped text (a file in a JSON string) the line ends at an escaped line break, if no
    # bracket or quote is open there; else the value runs on, as the brackets do (fail closed).
    head = re.split(r"\\[rn]", value, maxsplit=1)[0]
    shut = all(head.count(a) == head.count(b) for a, b in ("()", "[]"))
    if head != value and shut and not (head.count('"') % 2 or head.count("'") % 2):
        value = head
    if value.count('"') % 2 or value.count("'") % 2:
        # Cut at a blank inside a literal (password = input("Password: ")): read to the line end.
        end = m.string.find("\n", m.end(1))
        value += m.string[m.end(1) : end if end >= 0 else len(m.string)].rstrip()
    # A rejected match is retried from the next character, so only a short value may be
    # cleared: a long one is kept (fail closed), or a long line would be rescanned per key.
    if len(value) > 256:
        return True
    if _TEMPLATE.fullmatch(value.rstrip(")]};,")):
        return False
    # Escaped quotes are code inside a JSON string; a trailing quote closes that string.
    code = _LOOKUP_KEY.sub(r"\1", re.sub(r"\\+(?=[\"'`]|$)", "", value))
    start = m.start(1)
    if _LITERAL_KEY.search(m.string, max(start - 80, 0), start):
        return not _NAMED.fullmatch(code.rstrip(",;!"))
    if _names_nothing(m, code.rstrip(")]};,:!")):
        return False
    called = _ARG_LITERAL.sub(_not_a_value, code)
    code = called.rstrip(")]};,:!\"'")  # "!": TypeScript's non-null
    if _NO_VALUE.fullmatch(code) and _brackets_ok(code):
        # On a config file's line (password: x, password=x) brackets make a value code only in
        # the shape of a whole call or subscript: a7)Kp[2x9Qm and r8[Tq.9!zW] are passwords.
        bracketed = "(" in code or "[" in code
        return bracketed and _config_line(m, start) and not _CALL.fullmatch(called.rstrip(";,!"))
    if not re.fullmatch(_CREDENTIAL_VAR, code) and not _own_name(m, code):
        return True
    return bool(
        re.fullmatch(r"[a-z0-9_]+", code)
        and _CONFIG_KEY.search(m.string, max(start - 200, 0), start)
        and _CONFIG_END.match(m.string, start + len(code))
    )


def _not_a_closer(m: re.Match[str]) -> bool:
    """A quoted value holds one, unless its "quote" closed the key's string, or it is a
    reference (see _REFERENCE: "$GITHUB_TOKEN", "${var.db_password}")."""
    value = m.group(1)
    return (
        re.fullmatch(r"[\s()\[\]{};,]*", value) is None
        and not _REFERENCE.fullmatch(value)
        and _fstring_literal(m, 1)
    )


# An f prefix right before the opening quote(s), and an f-string's replacement field (one
# nested level, {x:{w}}; one cut off by the 4096 cap runs to the end) or its {{ and }}.
_F_PREFIX = _PATTERNS.compile("named.f_prefix")
_F_FIELD = re.compile(r"\{\{|\}\}|\{(?:[^{}]|\{[^{}]*+\})*+\}?")


def _fstring_literal(m: re.Match[str], group: int) -> bool:
    """A non-f literal holds a value, as does an f-string with no replacement field. With
    fields ({x} is code), its literal text (fields removed, {{ and }} literal) must still hold
    a secret-looking run of 8 non-blank characters: f"Bearer {tok}" and f'{u}:{pw}' hold none,
    f'Zq9vTmx4{x}' and f'{""}Zq9vTmx4' do."""
    start = m.start(group)
    if not _F_PREFIX.search(m.string, max(start - 5, 0), start):
        return True
    fields = False

    def literal(f: re.Match[str]) -> str:
        nonlocal fields
        if f.group() in ("{{", "}}"):
            return f.group()[0]
        fields = True
        return ""

    text = _F_FIELD.sub(literal, m.group(group))
    return not fields or re.search(r"\S{8}", text) is not None


# A mysql-family client in command position: a prompt, bracket or quote ($ , [", sh -c "), then
# wrappers and a path. "deploy --db mysql" names mysql as an argument, not the command.
_MYSQL_CLIENT = re.compile(
    r"[ \t]*(?:[$(\[{`\"'][ \t]*){0,4}"
    + _CMD_PREFIX
    + _CMD_PATH
    + r"(?i:mysql(?:admin|dump|import|show|check|slap|binlog)?|mariadb[a-z-]{0,16})"
    r"(?i:\.exe)?(?![\w-])"
)


def _not_mysql_client(m: re.Match[str]) -> bool:
    """This command is not a mysql-family client: the command starts after the last newline,
    ";", "|" or "&" (so && and || too), at most 512 characters back."""
    floor = max(0, m.start() - 512)
    start = max(m.string.rfind(sep, floor, m.start()) + 1 for sep in "\n;|&")
    return _MYSQL_CLIENT.match(m.string, max(start, floor), m.start()) is None


def _not_a_reference(m: re.Match[str]) -> bool:
    return not _REFERENCE.fullmatch(m.group(1))


# A literal's prefix before its quote: Python (password=b'x', rb"x", f'x', whose {x} code
# _fstring_literal vets), Rust raw strings (r#"x"#, br##"x"##, up to 255 #), C# verbatim
# (@"x"), C/C++ (L"x", u8"x") and Swift raw strings (#"x"#). And the shell's $'x' and $"x"
# (C#'s too, whose {x} is vetted as an f-string's), if a quote closes it: not a regex that ends in
# "$" (r'password=$', line).
_LITERAL_PREFIX = (
    r"(?>(?i:fr|rf|f)(?=[\"'])"
    r"|\$(?=[\"'](?![\s,;:)\]}|&]|\.[a-z_]++\()"
    r"(?:(?<=')(?:[^'\\\n]|\\.)++(?:'|\Z)|(?<=\")(?:[^\"\\\n]|\\.)++(?:\"|\Z)))"
    r"|(?i:b?r#{1,255}+|rb|br|u8|[rbul@]|#{1,255}+))?"
)
# An escape in a quoted value; a backslash line continuation keeps the value going.
_ESCAPE = r"\\(?:\r?\n|.)"
