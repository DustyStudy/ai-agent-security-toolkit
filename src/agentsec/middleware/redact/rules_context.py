"""The first part of the rule table: AWS and URL credentials, assignments, CLI and file formats."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable

from agentsec.middleware.redact.formats import (
    _CLOSE_TAGS,
    _CONN_PASSWORD,
    _EXPR_VALUE,
    _HERE_STRING,
    _HEREDOC,
    _KEY_PATH,
    _LINE_START,
    _LINE_VALUE,
    _MD_CELL_CHAR,
    _NOT_A_FLAG_WORD,
    _NV_FIELD,
    _NV_GAP,
    _NV_LABEL,
    _NV_VALUE,
    _NVU_GAP,
    _NVU_VALUE_KEY,
    _OPEN_TAGS,
    _QUALIFIER,
    _SPLIT_RUNS,
    _SPLIT_VALUE,
    _STR_PREFIX,
    _URL_QUOTE,
    _YAML_BLOCK,
    _YAML_INLINE,
    _YAML_NV_BLOCK,
    HERE_STRING_OP,
    HEREDOC_OP,
    _assignment_rules,
    _heredoc,
    _line_rest,
    _multi_line_rules,
    _not_scheme_reference,
    _nvu_name,
    _split_argument,
    _split_password,
    _yaml_name_first,
    _yaml_rest,
    _yaml_value_first,
)
from agentsec.middleware.redact.fragments import (
    _ARGV_END,
    _ASSIGN_OP,
    _AUTH_SEP,
    _CDATA_REST,
    _CLI_FLAG,
    _CREDENTIAL_FIELD,
    _CREDENTIAL_NAME,
    _CURL_PROXY,
    _CURL_USER,
    _EDGE_END,
    _EDGE_START,
    _ESC_QUOTE,
    _FETCH_MODE,
    _FLAG_GAP,
    _KEY_START,
    _LINE_ON,
    _LINE_OP,
    _LINE_REST,
    _MARKUP,
    _NOT_LITERAL,
    _NOT_NUMBER,
    _PS_GAP,
    _PS_PARAM,
    _PS_SECURE,
    _PW_KEY,
    _PW_NAME,
    _REDACTED,
    _RMAN_CLAUSE,
    _TAG_REST,
    _ps_literal,
    _ps_set_literal,
    _rman_context,
)
from agentsec.middleware.redact.rule import (
    _PATTERNS,
    _call_unit,
    _capped,
    _json_unit,
    _rest_to,
    _Rule,
    _sql_unit,
)
from agentsec.middleware.redact.values import (
    _REFERENCE,
    _fstring_literal,
    _holds_value,
    _not_a_reference,
    _not_mysql_client,
)

# A <value> element, on one line or more, and its text (the group). Cut at the cap, the text
# runs on to the next tag or line end.
# What may stand between two tags: blanks, a line break also escaped (the file in a JSON string),
# comments.
_XML_BREAK = r"(?:\s|\\{1,7}[nrt]|<!--(?:[^-]|-(?!->)){0,2048}+-->)*+"
_XML_OPEN = r"(?i:<(?:param-)?value(?:\s[^<>]{0,128})?>)" + _XML_BREAK
_CDATA = r"<!\[CDATA\[(?:[^\]]|\](?!\]>)){1,4096}+\]\]>"
_XML_VALUE = (
    "(" + _CDATA + "|"
    r"[^<\s](?:(?:[^<\n]{0,4094}[^<\s])?(?=\s*+(?i:</(?:param-)?value>))|[^<\n]{4095}+(?=[^<\n])))"
)
# The same with no <value> around it: up to the end tag of the element that names it.
_XML_TEXT = _XML_VALUE.replace("(?:param-)?value", "(?:property|prop|setting)")
# One word with a digit, in the formats that hold a program's labels too (.resx and Java's
# properties XML: <data name="Password"><value>Kennwort</value>; plist).
_XML_WORD = (
    r"((?:<!\[CDATA\[)?(?=[^\s<\]]{6})[^\s<\d]*+\d[^\s<]*+)"
    r"(?=\s*+(?i:</(?:value|entry|data|string)>))"
)


def _xml_named(tags: str, name: str, value: str) -> re.Pattern[str]:
    """An element whose name= or key= attribute names a credential, and its text (group 2)."""
    return re.compile(
        "(?i:<(?:"
        + tags
        + r"))\s(?:[^<>]{0,256}?\s)??(?i:name|key)=(\\{0,7}[\"'])[^\"'<>\s]{0,128}?"
        + name
        + r"\1[^<>]{0,256}(?<!/)>"
        + _XML_BREAK
        + value
    )


# A tag with name="password" (or id=, key=) or type="password", and its value= before or after
# that, whatever attributes and line breaks (also escaped) stand between. Not a button or a
# checkbox, whose value is a label. A ">" ends the tag unless it is an arrow's (onChange={() => x}).
# A quoted or braced attribute value is one unit (x-show="step > 1", id="<%= id %>"). It holds no
# "<" and a letter: a scan from one "<a" ends at the next, which keeps many open tags linear.
# An ERB, JSP or PHP tag (<%= x ? "a" : "b" %>) is a unit too, in a value or on its own.
# It ends at its first %>: with a choice of ends, n tags have 2^n readings.
_TEMPLATE_TAG = r"<[%?](?:[^<%?]|[%?](?!>)){0,1024}+[%?]>"
_BRACES = r"\{[^<{}]{0,1024}+\}"
for _ in range(2):  # braces in it: onChange={(e) => { if (n > 3) { go(e) } }}
    _BRACES = r"\{(?:[^<{}]|" + _BRACES + r"){0,1024}+\}"
_ATTR_VALUE = (
    r"=[ \t]{0,8}+(?:\\{0,7}(?:\"(?:"
    + _TEMPLATE_TAG
    + r"|[^<\"]|<(?![A-Za-z])){0,1024}+\"|'(?:"
    + _TEMPLATE_TAG
    + r"|[^<']|<(?![A-Za-z])){0,1024}+')|"
    + _BRACES
    + ")"
)
_IN_TAG = (
    r"(?:"
    + _ATTR_VALUE
    + "|"
    + _TEMPLATE_TAG
    + r"|(?!"
    + _ATTR_VALUE
    + r")(?:[^<>]|(?<==)>)){0,2048}?(?:\s|\\{1,7}[nrt])"
)


def _field_tag(name: str, value: str) -> re.Pattern[str]:
    return re.compile(
        r"<[A-Za-z][\w:.-]{0,64}+(?="
        + _IN_TAG
        + r"(?:(?i:name|id|key)=\\{0,7}[\"']?[^\s\"'<>]{0,128}?"
        + name
        + r"|(?i:type)=\\{0,7}[\"']?(?i:password))(?:\\{0,7}[\"']|[\s/>]))(?!"
        + _IN_TAG
        + r"(?i:type)=\\{0,7}[\"']?(?i:submit|button|reset|checkbox|radio)\b)"
        + _IN_TAG
        + r"(?i:(?:default)?value)=\{?"
        + value
    )


# print("password:", "x"), "password=" + user + salt + "x", log.info("password: %s", "x"): the end of
# the label's string, up to 3 names, then a string of one word (group 3). Strings are joined with
# "+", "." (PHP), "&" (VB), "<<" (C++), "%" (Python) or a blank (password:"" is an empty value). It may
# stand in a JSON string, its quotes and line breaks escaped.
_CODE_GAP = r"(?:\\{1,7}(?:\r?\n|[nrt])|\s)*+"
_CODE_JOIN = _CODE_GAP + "(?:[,+.&%]|<<)" + _CODE_GAP
_LABEL_THEN_STRING = (
    r"[ \t]*+[:=][ \t]*+(?:%[sdqv]|\{\w{0,32}+\})?(?:\\{1,7}n)?(\\{0,7}[\"'`])(?:"
    + _CODE_JOIN
    + r"(?:\$?\w{1,64}+(?:(?:\.|->)\w{1,64}+){0,8}+(?:\(\))?"
    + _CODE_JOIN
    + "){0,3}+|"
    + _CODE_GAP
    + r"(?<![\"'`]))(?:[bfruBFRU]{1,2}(?=\\{0,7}[\"']))?(\\{0,7}[\"'`])"
    + _REDACTED
    + r"((?:(?!\2)[^\s\"'\\]){8,256}+)(?=\2)"
)
# Words with a number (api_key2, col-md-12, loginForm1, https://example.org/a1, #login-1>input,
# @db1.example.org:5432/app), and what follows the value in a URL or connection string (&page=1,
# ;Port=5432, /v1/items?x=1), a date, a tag, pattern, selector (input[name=pw1]) or format.
_NOT_A_SECRET_WORD = re.compile(
    r"[#.@]?L*+\d{0,4}+L*+(?:[._/:>-]L*+\d{0,4}+L*+)*+(?:[,;?&](?:amp;)?[\w.-]++=.*)?"
    r"|\d{4}-\d\d-\d\d[\dTZ:.+-]*+"
    r"|(?:<[^<>]*+>)++|(?:[\w:-]+-)?\[[^\]]*+\].*|(?://)?[a-z]++\[(?:\d++|[\w-]++[*^$~|]?=[^\]]*+)\].*"
    r"|(?:%[-\d.]*+[a-z][^\w%]*+)++".replace("L", r"[^\W\d_]"),
    re.I,
)
# {{user1.pw}}, ${user1.pw}, {0}: what is left of the string without them may still be a secret.
_TEMPLATE_FIELD = re.compile(r"\{\{[^{}]*+\}\}|\$\{[\w.]*+\}|\{\d*+\}")

# "a": "password:", "customfield_10021": "x": after a comma, a string before a ":" is the next key.
_KEY_END = re.compile(_CODE_GAP + "(?::|=>)")


def _secret_word(m: re.Match[str]) -> bool:
    """The string after a label's looks like a secret: it has a letter and a digit, and is none
    of _NOT_A_SECRET_WORD, nor an object's next key."""
    if "," in m.string[m.end(1) : m.start(2)] and _KEY_END.match(m.string, m.end(3) + len(m[2])):
        return False
    value = _TEMPLATE_FIELD.sub("", m[3])
    return (
        re.search(r"\d", value) is not None
        and re.search(r"[A-Za-z]", value) is not None
        and _NOT_A_SECRET_WORD.fullmatch(value) is None
        and _fstring_literal(m, 3)
    )


# The shell's read, up to the name of the variable it sets.
_READ = r"(?<![\w-])(?:read|mapfile|readarray)[ \t](?:[^\n;|&<>]{0,128}?[^\w\n;|&<>])??\w{0,64}?"
_READ_MORE = r"(?:[ \t]++[A-Za-z_]\w{0,63}+){0,8}+"  # the names after it
_READ_HEREDOC = _READ_MORE + r"[ \t]*+(?!<<<)"
# Not a here-string of variables only, in small letters too: "$x", "$@", "$user:$pw",
# "${line#*=}", "${creds[0]}", `pass show db`, "$(echo "$x" | base64 -d)", "${x:-$y}". ${x:-y},
# `echo y` and $(cat <<< y) hold a literal.
_BRACED = r"\$\{!?\w++(?:\[[^\]\n]{0,64}\])?"
_PARAMETER = r"(?:\$(?:\w++|[@*])|" + _BRACED + r"(?:(?::[\d?]|[#%/^,])[^}\n]{0,64})?\})"
# What echo, printf or <<< passes on, to the end of its command: options, a format, parameters.
_NO_LITERAL = (
    r"(?:" + _PARAMETER + r"|(?<=[ \t])-[neE]{1,3}(?=[ \t])|%[-\d.]*+[sbqd]|\\{1,8}[nrt0]"
    r"|\\{0,7}(?:\"|'(?!\$))|[ \t:,/@-])*+(?:2?>|[|;&)`<\n]|\Z)"
)
_COMMAND_CHAR = r"(?!(?:\b(?:echo|printf)\b|<<<?)(?!" + _NO_LITERAL + "))[^()]"
_COMMAND = f"(?:{_COMMAND_CHAR}){{0,1024}}+"
for _ in range(2):  # parentheses in it: awk '{print($1)}', jq 'map(select(.a))'
    _COMMAND = rf"(?:{_COMMAND_CHAR}|\({_COMMAND}\)){{0,1024}}+"
# A command's text up to its closing bracket, with brackets in it.
_ANY_COMMAND = r"[^()\n]{0,1024}+"
for _ in range(2):
    _ANY_COMMAND = rf"(?:[^()\n]|\({_ANY_COMMAND}\)){{0,1024}}+"
_VARIABLE = rf"(?:{_PARAMETER}|`(?:(?!`){_COMMAND_CHAR}){{1,256}}+`|\$\({_COMMAND}\))"
_VARIABLES = rf"(?:{_VARIABLE}|{_BRACED}:?[-=+](?:{_VARIABLE})?\}}|[ \t:;,/@|-](?=[$`]))++"
_NOT_VARIABLES = (
    rf"(?!\\{{0,7}}\"{_VARIABLES}(?:\\{{0,7}}\"|\Z)|{_VARIABLES}(?:[\s)]|\\{{1,7}}[nr]|\Z))"
)
_NOT_DONE = r"(?!\[REDACTED:[a-z0-9_]+\][\"'])"  # a string that is our own placeholder, whole
_NVU_UNIT = r"[^\s,;}\]\"']"  # one character of an unquoted name=value value


def _run_then(
    unit: str, after: str, check: Callable[[re.Match[str]], bool]
) -> Callable[[re.Match[str]], bool]:
    """A check: the run of ``unit`` that group 1 starts runs on to ``after``, then ``check``.

    Every start inside one run shares the run's end, so the answer for a run is kept: each
    character is read once however many value keys the run holds."""
    run, then = re.compile("(?:" + unit + ")*+"), re.compile(after)
    kept: list[tuple[str | None, int, int, bool]] = [(None, 0, -1, False)]

    def ok(m: re.Match[str]) -> bool:
        s, at = m.string, m.end(1)
        text, lo, end, answer = kept[0]  # one read: another thread may replace it
        if text is not s or not lo <= at <= end:
            end = run.match(s, at).end()  # type: ignore[union-attr]
            answer = then.match(s, end) is not None
            kept[0] = (s, at, end, answer)
        return answer and check(m)

    return ok


# A call's quoted first argument: setHeader("...
_CALL_QUOTE = r"[\w$]\(\s*(\\{0,7}[\"'])(?!-)"

# PowerShell's Set-Variable, New-Variable or Set-Item Env: with a credential's name, up to the value:
# -Name and -Value may be left out, other parameters stand on either side of the name.
_PS_TO = r"(?::[ \t]*+|" + _PS_GAP + ")"  # -Name x, -Name:x
_PS_WORD = r"(?:\"[^\"\n]{0,256}+\"|'[^'\n]{0,256}+'|\$?\w{1,32}+)"
_PS_OPTIONS = (
    r"(?:-(?!(?i:name|value|(?:literal)?path)(?![A-Za-z]))[A-Za-z]{1,16}+"
    + _PS_TO
    + "(?:"
    + _PS_WORD
    + r"(?:[ \t]*+,[ \t]*+"
    + _PS_WORD
    + "){0,4}+"
    + _PS_GAP
    + r"|(?=-))){0,3}+"
)
_PS_SET = (
    r"(?<![\w-])(?i:(?:set|new)-(?:variable|item))"
    + _PS_GAP
    + _PS_OPTIONS
    + r"(?:-(?i:name|(?:literal)?path)"
    + _PS_TO
    + r")?[\"']?(?:(?i:env|variable):[\\/]?)?[\w.]{0,64}?(?:"
    + _PW_NAME
    + "|"
    + _CREDENTIAL_NAME
    + r")[\"']?"
    + _PS_GAP
    + _PS_OPTIONS
    + r"(?:-(?i:value)"
    + _PS_TO
    + "|(?!-))"
)

_CONTEXT_RULES: tuple[_Rule, ...] = (
    _Rule(
        "aws_access_key_id",
        "secret",
        # Access key ids (AKIA, ASIA) have no edges: the prefix and the fixed length bound them.
        # LiteLLM joins Converse text blocks with no separator, so any letter or digit can sit
        # on either side ("...KEY" + "AND ...", "Access key ID" + "KEY ..."). The other
        # prefixes start IAM unique ids, 21 characters long: edges keep those out.
        re.compile(
            r"(?:AKIA|ASIA)[A-Z0-9]{16}|"
            + _EDGE_START
            + r"(?:AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}"
            + _EDGE_END
        ),
    ),
    _Rule(
        "aws_secret_access_key",
        "secret",
        # Also keyed on the STS/boto field names, which have no "aws" before them. The end
        # is a lookahead, not \b: a key ending in "/" or "+" has no word boundary after it.
        # A word glued on (Converse text blocks joined) may follow; a longer run with "/", "+"
        # or "=" in it (a file path) is not a key. The lookahead stops at the first of those:
        # scanning the whole run made each key prefix in one long run rescan it (quadratic).
        _PATTERNS.compile("rule.aws_secret_access_key"),
        group=1,
    ),
    _Rule(
        "url_credentials",
        "secret",
        # postgres://user:PASSWORD@host and redis://:PASSWORD@host - redact the password,
        # keep the rest for context. The scheme is bounded: unbounded, "a.a.a.a..." retries
        # from every "." (quadratic). Skipping our own placeholder keeps redaction idempotent,
        # so OutputGuard's recheck does not mistake a redacted value for a leftover secret.
        # URL parsers end the userinfo at the last "@" before the path (P@ssw0rd@db), so the
        # password runs on through later "@"s. A quote, "<", ">" or "`" is part of it unless it
        # ends the URL (a JSON string close: '","email":"a@b'), so the match stays in its field.
        re.compile(
            _EDGE_START
            + r"[a-z][a-z0-9+.-]{0,31}://[^\s:/@]*:"
            + _REDACTED
            + r"((?:[^\s/@\"'<>`]|"
            + _URL_QUOTE
            + r")+"
            r"(?:@(?:[^\s/?#@\"'<>`]|" + _URL_QUOTE + r")+)*)@",
            re.IGNORECASE,
        ),
        check=_not_a_reference,  # postgresql://app:${DB_PASSWORD}@db
        group=1,
    ),
    # Azure storage connection strings. Before the assignment rules, which match the same span
    # as a generic secret_assignment: the named kind wins a tie.
    _Rule(
        "azure_storage_key",
        "secret",
        re.compile(r"(?i)" + _EDGE_START + r"AccountKey\s*=\s*([A-Za-z0-9+/]{86}==)"),
        group=1,
    ),
    # password=..., DB_PASSWORD=..., PWD: ..., "password": "..." (JSON/YAML/env/connection
    # strings). A lookbehind, not \b: "_" before PASSWORD is a word character.
    *_assignment_rules("password_assignment", _PW_KEY, _holds_value),
    *_assignment_rules("secret_assignment", _CREDENTIAL_FIELD, _holds_value),
    *_multi_line_rules("password_assignment", _PW_KEY),
    *_multi_line_rules("secret_assignment", _CREDENTIAL_FIELD),
    *(
        _Rule(
            kind, "secret", re.compile(before + name + "=" + value), check=check, group=1, rest=rest
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
        for before, (value, rest), check in _SPLIT_RUNS
    ),
    _Rule(
        "password_assignment",
        "secret",
        re.compile(_CONN_PASSWORD),
        check=_split_password,
        group=1,
    ),
    # A NAME=value argument is one word: kubectl's --from-literal=password=a,b runs to a blank,
    # a quoted one (-var 'db_password=a b') to its closing quote. So does a quoted environment
    # entry, whose name is in capitals ("Env": ["DB_PASSWORD=a b"], - "DB_PASSWORD=a b").
    *(
        _Rule(kind, "secret", re.compile(pattern), check=check, group=group, rest=rest)
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
        for pattern, check, group, rest in (
            (
                r"--from-literal(?:=|[ \t]+)[\w.-]{0,64}?"
                + name
                + "="
                + _REDACTED
                + r"([^\s\"'\\]{4,}+)",
                _holds_value,
                1,
                None,
            ),
            *(
                (
                    start + name + "=" + _REDACTED + _capped(_json_unit(r"\1"), r"\1"),
                    _split_argument,
                    2,
                    _rest_to(_json_unit, 1),
                )
                for start in (
                    r"(?<![\w-])--?[A-Za-z][\w-]{0,32}"
                    + _FLAG_GAP
                    + r"\$?(\\{0,7}[\"'])[\w.-]{0,64}?",
                    r"(?<![\w\\])(\\{0,7}[\"'])(?=[A-Z][A-Z0-9_]{0,64}=)[A-Z0-9_]{0,64}?",
                )
            ),
        )
    ),
    # credentials: include, S / include<TAB>S: the rule above takes the mode word only; what
    # follows a blank or a comma is the rest of the value when it is secret-shaped (a digit, a
    # capital after a small letter, or 12+ characters) and not another mode word, so prose
    # (include, which sends cookies) and code (include, headers) keep their words.
    _Rule(
        "secret_assignment",
        "secret",
        re.compile(
            _KEY_START
            + r"(?i:credentials)"
            + _AUTH_SEP
            + _FETCH_MODE
            + r"[ \t]*+,?[ \t]*+(?<=[ \t,])"
            + _REDACTED
            + r"(?!"
            + _FETCH_MODE
            + r"(?![^\s\"',;)\]}]))"
            + r"(?=[^\s\"',;)\]}]{12}|[^\s\"',;)\]}]{0,4095}?(?:\d|[a-z][A-Z]))"
            + r"([^\s\"',;)\]}]{1,4096}+)"
        ),
        group=1,
    ),
    *_assignment_rules("cli_credential", _CLI_FLAG, None, comma=True),
    # Value read 128 at most before the context check, the rest only once it passes: a long
    # line of clauses with no rman on it would otherwise read to its end for every clause.
    _Rule(
        "cli_credential",
        "secret",
        re.compile(_RMAN_CLAUSE + r"(?!\\{0,7}[\"'])" + _REDACTED + r"([^\s\"'&,;]{4,128}+)"),
        check=_rman_context,
        group=1,
        rest=_PATTERNS.compile("rest.cli_credential"),
    ),
    # ssh-keygen -p -P OLD -N NEW: the flag rule takes the first passphrase, this the last.
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            _EDGE_START
            # From the last on its line: one read per line.
            + r"ssh-keygen\b(?![^\n]*?[^A-Za-z0-9\n]ssh-keygen\b)(?:[^\n;&|]{0,200}"
            + _LINE_ON
            + r"){0,8}[^\n;&|]{0,200}[\s\"']-[NP][*_`]{0,3}+[ \t]++[*_`]{0,3}+[\"']?"
            + _REDACTED
            + r"((?<=[\"'])[^\"'\n]{1,256}|(?<![\"'])[^\s\"';&|]{1,256})"
        ),
        group=1,
    ),
    # The rules above read a short dash word (-abc, -sBN, -abcdef db) as the next flag. Outside
    # mysql-family clients (whose --password never takes a value after a blank) any one-dash
    # word of 2+ letters is the value: tool --password -sBN. A single letter (-v) stays a flag,
    # as do --verbose and negated flags (--no-password).
    _Rule(
        "cli_credential",
        "secret",
        re.compile(
            r"(?<![\w-])--(?!(?i:no|ask|prompt|skip|without|read)[-_])"
            r"(?i:(?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|pass|pw|token|secret"
            r"|(?:secret|access)[-_]key|api[-_]?key))"
            r"(?:[ \t]+|" + _ARGV_END + r"\s*|\\{0,7}[\"'][ \t]+)"
            # Quoted, the word must close the quote: "-abc def" is the value rules' whole span.
            r"(?:\\{0,7}[\"'](?=-[A-Za-z][A-Za-z-]{0,22}[A-Za-z]\\{0,7}[\"'])|(?!\\{0,7}[\"']))"
            r"(-[A-Za-z][A-Za-z-]{0,22}[A-Za-z])"
            r"(?![^\s\"',;|&)\]])"
        ),
        check=_not_mysql_client,
        group=1,
    ),
    *_assignment_rules("cli_credential", _PS_PARAM, _ps_literal),
    *_assignment_rules("cli_credential", _PS_SECURE, _ps_literal),
    *(
        _Rule(
            "cli_credential",
            "secret",
            _heredoc(before + r"\(?[ \t]*+", _HERE_STRING),
            check=lambda m: not _REFERENCE.fullmatch(m.group(3).strip()),
            group=3,
        )
        for before in (_PS_PARAM, _PS_SECURE, _PS_SET)
    ),
    *_assignment_rules("cli_credential", _PS_SET, _ps_set_literal),
    # "x" | ConvertTo-SecureString -AsPlainText
    *(
        _Rule(
            "cli_credential",
            "secret",
            re.compile(
                q
                + r"([^"
                + q
                + r"\n]{1,4096}+)(?=[^"
                + q
                + r"\n]*+"
                + q
                + r"[ \t]*\|[ \t]*(?i:ConvertTo-SecureString))"
            ),
            group=1,
            rest=re.compile("[^" + q + r"\n]*+"),
        )
        for q in "\"'"
    ),
    # A key that starts a line (.env, export, compose "- KEY=...", YAML) has no fields after it:
    # the value runs to whitespace, '&', ',' and ';' included (DB_PASSWORD=xY;9kQ2...).
    *(
        _Rule(
            kind,
            "secret",
            re.compile(start + name + _ESC_QUOTE + op + tail + value),
            check=_holds_value,
            group=1,
            rest=_line_rest if start == _LINE_START else None,
        )
        for kind, name, tail in (
            ("password_assignment", _PW_NAME, _NOT_LITERAL),
            ("secret_assignment", _CREDENTIAL_NAME, _NOT_LITERAL + _NOT_NUMBER),
        )
        for start, op, value in (
            (_LINE_START, _LINE_OP, _LINE_VALUE),
            ("", _ASSIGN_OP, _SPLIT_VALUE),
            ("", _ASSIGN_OP, _EXPR_VALUE),
        )
    ),
    # A Markdown table row: | DB password | x |. A one-word cell only, and not a field table's
    # type or flag column (| password | string | required |).
    *(
        _Rule(
            kind,
            "secret",
            re.compile(
                # A row starts its line: "grep password | head" is a pipe.
                r"^[ \t]*(?:\|[^|\n]{0,256}){0,8}?\|[^|\n]{0,64}?"
                + name
                + _MARKUP
                + r"?"
                + _QUALIFIER
                + r"[ \t]*+:?[ \t]*+\|[ \t]*"
                r"(?:[*_`]{1,3})?"
                + _REDACTED
                + r"(?!(?i:required|optional|yes|no|none|n/a)(?:[*_`]{1,3})?[ \t]*(?:\||$))"
                # An escaped pipe (\|) is part of the cell.
                r"(?=(?:" + _MD_CELL_CHAR + r"){4})((?:" + _MD_CELL_CHAR + r")+?)"
                r"(?:[*_`]{1,3})?[ \t]*(?:\||$)",
                re.MULTILINE,
            ),
            check=_holds_value,
            group=1,
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
    ),
    # {"name": "Authorization", "value": "..."} in JSON (escaped too) or a Python repr, and
    # "- name: DB_PASSWORD\n  value: x" in YAML: HAR and Postman headers, k8s and ECS env
    # entries, SSM parameters (other fields may sit in between, in either order); a credential
    # key holding an object with a "value" (terraform output -json); <name>/<value> XML; and a
    # name and value as adjacent call arguments.
    *(
        _Rule(
            kind,
            "secret",
            pattern,
            # A reference, or one after a scheme ("Bearer $TOKEN"), or a name literal (above).
            check=_not_scheme_reference(group),
            group=group,
            rest=rest,
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
            ("authorization_header", r"(?i:(?:proxy-)?authorization)"),
            ("cookie_header", r"(?i:(?:set-)?cookie)"),
        )
        for pattern, group, rest in (
            (
                re.compile(
                    r"(\\{0,7}[\"'])"
                    + _NV_LABEL
                    + r"\1[ \t]*:\s*\1[^\"'\n]{0,128}?"
                    + name
                    + r"\1"
                    + _NV_GAP
                    + r",\s*\1"
                    + _NV_VALUE
                    + r"\1[ \t]*:\s*\1"
                    + _REDACTED
                    + _capped(_json_unit(r"\1"), r"\1")
                ),
                2,
                _rest_to(_json_unit, 1),
            ),
            (  # The value first: JSON key order means nothing.
                re.compile(
                    r"(\\{0,7}[\"'])"
                    + _NV_VALUE
                    + r"\1[ \t]*:\s*\1"
                    + _REDACTED
                    + "((?:"
                    + _json_unit(r"\1")
                    + "){1,4096}+)(?=(?:"
                    + _json_unit(r"\1")
                    + r")*+\1"
                    + _NV_GAP
                    + r",\s*\1"
                    + _NV_LABEL
                    + r"\1[ \t]*:\s*\1[^\"'\n]{0,128}?"
                    + name
                    + r"\1)"
                ),
                2,
                _rest_to(_json_unit, 1),
            ),
            (  # terraform output -json, Azure DevOps variables: "db_password": {..., "value": x}
                re.compile(
                    r"(\\{0,7}[\"'])[\w.-]{0,64}?"
                    + name
                    + r"\1[ \t]*:\s*\{\s*(?:"
                    + _NV_FIELD
                    + _NV_GAP
                    + r",\s*)?\1"
                    + _NV_VALUE
                    + r"\1[ \t]*:\s*\1"
                    + _REDACTED
                    + _capped(_json_unit(r"\1"), r"\1")
                ),
                2,
                _rest_to(_json_unit, 1),
            ),
            # Group: after yi, yd and ys (and bi for a block).
            (_yaml_name_first(name, _YAML_INLINE), 4, _yaml_rest),
            (_yaml_name_first(name, _YAML_NV_BLOCK), 5, _LINE_REST),
            (_yaml_value_first(name, _YAML_INLINE), 4, _yaml_rest),
            (_yaml_value_first(name, _YAML_NV_BLOCK), 5, _LINE_REST),
            (  # Hadoop/Hive *-site.xml: <property><name>x.password</name><value>v</value>
                re.compile(
                    r"(?i:<(?:param-)?name>)[ \t]*[^<\s]{0,128}?"
                    + name
                    + r"[ \t]*(?i:</(?:param-)?name>)"
                    + _XML_BREAK
                    + r"(?:(?i:<description>)[^<]{0,1024}(?i:</description>)"
                    + _XML_BREAK
                    + ")?"
                    + _XML_OPEN
                    + _REDACTED
                    + _XML_VALUE
                ),
                1,
                _TAG_REST,
            ),
            # .NET applicationSettings: <setting name="Password" serializeAs="String"><value>, and
            # Spring's <property name="password"><value>.
            (
                _xml_named("setting|property|prop", name, _XML_OPEN + _REDACTED + _XML_VALUE),
                2,
                _TAG_REST,
            ),
            # Spring's <prop key="password"> and Hibernate's <property name="connection.password">.
            (_xml_named("setting|property|prop", name, _REDACTED + _XML_TEXT), 2, _TAG_REST),
            # Java's <entry key="password"> and .resx <data name="Password"><value>.
            (
                _xml_named("entry|data", name, f"(?:{_XML_OPEN})?" + _REDACTED + _XML_WORD),
                2,
                _TAG_REST,
            ),
            (  # Apple's plist: <key>password</key><string>x</string>
                re.compile(
                    r"(?i:<key>)\s*+[^<\s]{0,128}?"
                    + name
                    + r"\s*+(?i:</key>)"
                    + _XML_BREAK
                    + "(?i:<string>)"
                    + _XML_BREAK
                    + _REDACTED
                    + _XML_WORD
                ),
                1,
                _TAG_REST,
            ),
            (  # The same with the value first: <value>v</value><name>x.password</name>
                re.compile(
                    _XML_OPEN
                    + _REDACTED
                    + "("
                    + _CDATA
                    + r"|[^<\s](?:[^<\n]{0,4094}[^<\s])?)(?="
                    + _XML_BREAK
                    + "(?i:</(?:param-)?value>)"
                    + _XML_BREAK
                    + r"(?:(?i:<description>)[^<]{0,1024}(?i:</description>)"
                    + _XML_BREAK
                    + r")?(?i:<(?:param-)?name>)[ \t]*[^<\s]{0,128}?"
                    + name
                    + r"[ \t]*(?i:</(?:param-)?name>))"
                ),
                1,
                _TAG_REST,
            ),
            (  # Adjacent literals in a call: define('DB_PASSWORD', 'x'), Header.Set("Authorization", "x")
                re.compile(
                    _CALL_QUOTE
                    + r"[\w.:/-]{0,64}?"
                    + name
                    + r"\1\s*,\s*(\\{0,7}[\"'])"
                    + _REDACTED
                    # No blanks but after an auth scheme: logger.info('token', 'refreshed ok')
                    # and _('Password', 'Mot de passe') are not credentials.
                    + r"((?:(?i:basic|bearer|token|digest|negotiate)[ \t]+)?"
                    + "(?:"
                    + _call_unit(r"\2")
                    + r"){1,4096}+)(?:\2|(?="
                    + _call_unit(r"\2")
                    + "))"
                ),
                3,
                _rest_to(_call_unit, 2),
            ),
        )
    ),
    *(
        _Rule(kind, "secret", _field_tag(name, value), check=check, group=group, rest=rest)
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
        for value, check, group, rest in (
            (
                r"(\\{0,7}[\"'`])(?!\[REDACTED:[a-z0-9_]+\]\1)" + _capped(_json_unit(r"\1"), r"\1"),
                _not_scheme_reference(2),
                2,
                _rest_to(_json_unit, 1),
            ),
            (_REDACTED + r"([^\s\"'`<>{}\\]{4,4096}+)", _holds_value, 1, None),
        )
    ),
    # The same pairs with unquoted keys and "=" (see _NVU_FIELD), in either order.
    *(
        _Rule(
            kind,
            "secret",
            re.compile(pattern),
            check=rule_check,
            group=1,
            rest=re.compile("(?:" + unit + ")*+"),
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
            ("authorization_header", r"(?i:(?:proxy-)?authorization)"),
            ("cookie_header", r"(?i:(?:set-)?cookie)"),
        )
        # Opening quote, one character, closing quote. The first 4096 characters are the group;
        # the lookahead reads the rest to the closer (one parse each, so linear).
        for start, unit, close, check in (
            (_STR_PREFIX + '"' + _NOT_DONE, r"[^\"\\\n]|\\.", '"', _not_scheme_reference(1)),
            (_STR_PREFIX + "'" + _NOT_DONE, r"[^'\\\n]|\\.", "'", _not_scheme_reference(1)),
            # Not JSX's value={pw}.
            (
                r"(?!" + _STR_PREFIX + r"[\"']|\{[A-Za-z_.]{1,64}\}[\s/>])",
                _NVU_UNIT,
                "",
                _holds_value,
            ),
        )
        for group in (start + "((?:" + unit + "){1,4096}+)",)
        for value in (group + "(?=(?:" + unit + ")*+" + close,)
        for after in (_NVU_GAP + _KEY_PATH + _nvu_name(name),)
        for pattern, rule_check in (
            (_nvu_name(name) + _NVU_GAP + _KEY_PATH + _NVU_VALUE_KEY + value + ")", check),
            # Unquoted value first: the name after the run is checked in code, once per run.
            # In the pattern each value key in one long run ("value=value=...") reread it.
            (_NVU_VALUE_KEY + value + after + ")", check)
            if close
            else (_NVU_VALUE_KEY + group, _run_then(unit, after, check)),
        )
    ),
    # A YAML block scalar (password: |, >-, |2) holds the value on the indented lines after it;
    # the value runs while lines keep the first line's indent.
    *(
        rule
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
        for rule in (
            _Rule(kind, "secret", re.compile(name + _ESC_QUOTE + _YAML_BLOCK), group=2),
            _Rule(
                kind,
                "secret",
                re.compile(name + _LABEL_THEN_STRING),
                check=_secret_word,
                group=3,
            ),
            # A command with a literal in it: read NAME <<< $(echo x), "$(cat <<< "x")".
            *(
                _Rule(
                    kind,
                    "secret",
                    re.compile(
                        _READ
                        + name
                        + _READ_MORE
                        + r"[ \t]*+<<<[ \t]*+"
                        + _NOT_VARIABLES
                        + r"\\{0,7}\"?"
                        + command
                    ),
                    group=1,
                )
                for command in (r"\$\((" + _ANY_COMMAND + r")\)", r"`([^`\n]{1,1024}+)`")
            ),
            # The shell's here-string: read NAME <<< x, NAME=$(base64 -d <<< x).
            *_assignment_rules(
                kind,
                f"(?:{_READ}{name}{_READ_MORE}|{name}={_ESC_QUOTE}"
                r"(?:\$\(|`)[^()`<\n]{0,128}+"
                # Not <<< `grep x f` as rendered, without its marks: a command and its argument.
                r"(?!<<<[ \t]*+[a-z-]{2,16}+[ \t]+[A-Za-z$/.]))[ \t]*+<<<[ \t]*+"
                + _NOT_VARIABLES
                # The rule above reads a command, whole.
                + r"(?!\$\(|`)",
                _holds_value,
                comma=True,
            ),
            *(
                _Rule(
                    kind,
                    "secret",
                    _heredoc(before, form),
                    check=lambda m: not _REFERENCE.fullmatch(m.group(3).strip()),
                    group=3,
                )
                for before, form in (
                    (name + _ESC_QUOTE + HEREDOC_OP, _HEREDOC),
                    (name + _ESC_QUOTE + HERE_STRING_OP, _HERE_STRING),
                    # The shell's read NAME <<EOF, mapfile NAME <<EOF.
                    (_READ + name + _READ_HEREDOC, _HEREDOC),
                )
            ),
        )
    ),
    # Plain on-disk credential formats with no "=" or ":" after the key: a YAML list under the
    # key, an XML element (Maven settings.xml <password>x</password>), a .netrc entry. The list
    # and table forms take a one-token value only: "Password:\n- at least 12 characters" is prose.
    *(
        _Rule(kind, "secret", pattern, check=check, group=group, rest=rest)
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
        for pattern, group, check, rest in (
            (
                re.compile(
                    # Comments are bounded: an unbounded one rescans the line per key (quadratic).
                    name + _ESC_QUOTE + r"[ \t]*:[ \t]*(?:#[^\n]{0,256})?\r?\n(?:[ \t]*\r?\n)*"
                    r"[ \t]*-[ \t]+"
                    + _REDACTED
                    + _NOT_A_FLAG_WORD
                    + r"(\"[^\"\r\n]{4,256}\"|'[^'\r\n]{4,256}'|\S{4,256})"
                    r"(?:[ \t]+#[^\n]{0,256})?[ \t]*(?=\r?\n|\Z)"
                ),
                1,
                _holds_value,
                None,
            ),
            (
                re.compile(
                    r"<([\w.:-]{0,64}?"
                    + name
                    + r")(?:[ \t][^<>\n]{0,256})?>"
                    + _XML_BREAK
                    + _NOT_LITERAL
                    + _REDACTED
                    # A one-token value may have line breaks around it. Cut at the cap, a value
                    # runs on to the end of its CDATA, or to the next tag or line end.
                    + r"((?:<!\[CDATA\[[^\]]{1,4096}+\]\]>|[^\s<]{4,4096}+)(?=\s*+</\1>)"
                    r"|[^<\s][^<\n]{3,4095}?(?=[ \t]*</\1>)"
                    r"|<!\[CDATA\[[^\]]{4096}+(?=[^\]])|[^<\s][^<\n]{4095}+(?=[^<\n]))"
                ),
                2,
                lambda m: not _REFERENCE.fullmatch(m.group(2)),
                lambda m: _CDATA_REST if m.group(2).startswith("<![CDATA[") else _TAG_REST,
            ),
            (  # An HTML table: <td>Password</td><td>x</td>, any case, tags or line breaks.
                re.compile(
                    name
                    + _QUALIFIER
                    + r"[ \t]*+:?"
                    + _CLOSE_TAGS
                    # A definition list (<dt>Password</dt><dd>x</dd>) renders the same pair.
                    + r"(?i:</t[dh]>\s*<td|</dt>\s*<dd)(?:\s[^<>]{0,256})?>"
                    + _OPEN_TAGS
                    + _REDACTED
                    + _NOT_A_FLAG_WORD
                    # One token only: "<td>Must be 12 chars</td>" is prose, not a value. Cut at
                    # the cap, the token runs on (rest) to a blank or the next tag.
                    + r"([^\s<]{4,4095}+)(?:"
                    + _CLOSE_TAGS
                    + r"(?i:</td>|</dd>)|(?=[^\s<]))"
                ),
                1,
                _holds_value,
                _PATTERNS.compile("rest.assignment_html_cell"),
            ),
        )
    ),
    _Rule(
        "password_assignment",
        "secret",
        re.compile(
            r"(?<![\w-])(?:machine[ \t]+\S{1,256}|default)"
            r"(?:\s+(?:login|account|port)[ \t]+\S{1,256}){0,4}\s+password[ \t]+"
            + _REDACTED
            + r"(\S+)"
        ),
        group=1,
    ),
    # A .pgpass line: host:port:database:user:password. Not a MAC address, a fingerprint or an
    # IPv6 address, told by its own shape: a host, database and user may be hex letters (db).
    # A line of openssl's hex ends in a colon, and the last one may hold 5 pairs.
    _Rule(
        "password_assignment",
        "secret",
        re.compile(
            r"(?m:^)[ \t]*+(?!\[?(?:(?:[0-9A-Fa-f]{2}:){4,63}[0-9A-Fa-f]{2}"
            r"|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
            r"|(?:[0-9A-Fa-f]{1,4}:){3,6}[0-9A-Fa-f]{1,4}::[0-9A-Fa-f:]{0,20}+):?+(?![0-9A-Za-z:]))"
            r"[^\s:#]{1,256}:(?:\d{1,5}|\*):[^\s:]{1,256}:[^\s:]{1,256}:"
            + _REDACTED
            + r"(\S[^\r\n]{0,4095})"
        ),
        group=1,
        rest=_LINE_REST,
    ),
    # SQL: CREATE USER u IDENTIFIED BY 'x' (MySQL, Oracle), IDENTIFIED WITH plugin BY 'x',
    # CREATE ROLE u WITH LOGIN PASSWORD 'x' and ALTER USER u PASSWORD 'x' (PostgreSQL).
    *(
        _Rule(
            "password_assignment",
            "secret",
            re.compile(head + r"(['\"])" + _REDACTED + _capped(_sql_unit(r"\1"), r"\1")),
            check=lambda m: not _REFERENCE.fullmatch(m.group(2)),
            group=2,
            rest=_rest_to(_sql_unit, 1),
        )
        for head in (
            r"(?i:identified[ \t]+(?:with[ \t]+\S{1,64}[ \t]+)?by[ \t]+(?:password[ \t]+)?)",
            r"(?i:(?<![\w-])(?:create|alter)[ \t]+(?:user|role|login)[ \t][^;\n]{0,256}?"
            r"(?<![\w-])password[ \t]+)",
            # MySQL SET PASSWORD FOR 'u'@'%' = 'x' (or = PASSWORD('x')).
            r"(?i:(?<![\w-])set[ \t]+password[ \t]+for[ \t][^=;\n]{0,256}=[ \t]*"
            r"(?:password[ \t]*\([ \t]*)?)",
        )
    ),
    # Key and value split by blanks only: vault kv get's table (password    x), a TSV line,
    # Dockerfile ENV NAME value, setx NAME value, redis.conf requirepass/masterauth. Line
    # anchored, and two blanks or a tab unless a keyword leads, so prose is not read as one.
    # Without a keyword the value is one token or a quoted string, and a leading "-" is a CLI
    # help listing (--password    Password for the admin user), not a key.
    *(
        _Rule(
            kind,
            "secret",
            re.compile(
                r"(?m:^)[ \t]*+(?:(?i:ENV|setx)[ \t]+[\w.-]{0,64}?"
                + name
                + r"[ \t]+|(?!-)[\w.-]{0,64}?"
                + name
                # Possessive: the blanks before a "=" otherwise split quadratically.
                + r"(?:\t|[ \t]{2})[ \t]*+(?=[\"']|[^\s\"']++[ \t]*+(?:\r?\n|\Z|#))"
                + (r"|(?i:requirepass|masterauth)[ \t]+" if kind == "password_assignment" else "")
                + r")"
                + _REDACTED
                # Not an aligned operator (password    = x): the assignment rules take that.
                # The value runs to the line end, blanks inside included (ENV takes it so).
                + r"(?![=:]|<-)"
                # Cut at the cap (the quoted form checked to close at the line end), the rest of
                # the line goes too.
                r"((?:\"[^\"\n]{1,4096}\"|'[^'\n]{1,4096}'|[^\s\"'][^\r\n]{2,4093}\S)"
                r"(?=[ \t]*(?:\r?\n|\Z))"
                r"|\"[^\"\n]{4096}+(?=[^\"\n]*+\"[ \t]*(?:\r?\n|\Z))"
                r"|'[^'\n]{4096}+(?=[^'\n]*+'[ \t]*(?:\r?\n|\Z))"
                r"|[^\s\"'][^\r\n]{4094}+(?=[^\r\n]))"
            ),
            check=_holds_value,
            group=1,
            rest=_LINE_REST,
        )
        for kind, name in (
            ("password_assignment", _PW_NAME),
            ("secret_assignment", _CREDENTIAL_NAME),
        )
    ),
)


def _alternatives(source: str) -> list[str]:
    """The patterns of which one matches wherever ``source`` does: for ``(?:a|b)c``, ac and bc.
    Each has literals of its own, so on most texts the search for most of them is skipped."""
    out = [""]
    depth = 1
    for m in re.finditer(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|.", source[3:], re.S):
        depth += (m[0] == "(") - (m[0] == ")")
        if not depth:
            rest = source[3 + m.end() :]
            break
        if m[0] == "|" and depth == 1:
            out.append("")
        else:
            out[-1] += m[0]
    if not source.startswith("(?:") or rest[:1] in tuple("?*+{|"):
        return [source]
    return [y for x in out for y in (_alternatives(x + rest) if len(out) > 1 else [x + rest])]


# The starts that many rules share, the longer first: found once per text (see _Rule.lead).
_LEADS = tuple(
    (x, tuple(map(re.compile, _alternatives(x) if x is _CLI_FLAG else [x])))
    for x in (
        _CLI_FLAG,
        _CURL_PROXY,
        _CURL_USER,
        _PS_SET,
        _CALL_QUOTE,
        _PW_KEY,
        _CREDENTIAL_FIELD,
        _PW_NAME,
        _CREDENTIAL_NAME,
    )
)


def _with_lead(rule: _Rule) -> _Rule:
    source = rule.pattern.pattern
    for start, lead in _LEADS:
        rest = source[len(start) :]
        # A repeat or "|" next would make the start optional.
        if source.startswith(start) and rest[:1] not in tuple("?*+{|"):
            return dataclasses.replace(rule, lead=lead)
    return rule


_CONTEXT_RULES = tuple(map(_with_lead, _CONTEXT_RULES))
