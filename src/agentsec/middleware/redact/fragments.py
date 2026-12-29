"""Regex fragments the rules are built from: key names, assignment operators, CLI flags."""

from __future__ import annotations

import functools
import re

from agentsec.middleware.redact.rule import _PATTERNS

# A value cut at its cap on a line-based format: the rest of the line, trailing blanks left.
_LINE_REST = re.compile(r"(?:[^\r\n]*\S)?")
# The same in an XML element: to the next tag, or through the end of a CDATA section.
_TAG_REST = re.compile(r"(?:[^<\n]*[^<\s])?")
_CDATA_REST = re.compile(r"(?<!\]\]>)(?:[^\]]|\](?!\]>))*+(?:\]\]>)?|")


# The key starts a word or a camelCase part of one (adminPassword, DBPassword, apiToken), not
# the middle of a word (bypass, compass). Case-sensitive, so the case change can be seen.
_KEY_START = r"(?:(?<![A-Za-z])|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z]))"
# An unquoted true/false/null is a flag about the credential (hasPassword: false), not one.
_NOT_LITERAL = r"(?!(?i:true|false|null)(?:[\s,;&}\])]|$))"
# Paging cursors (NextToken, nextPageToken, ContinuationToken, next_token) are not credentials,
# nor are a tokenizer's special tokens (tok.pad_token = "<|endoftext|>", "eos_token": "</s>").
_NOT_PAGING = "".join(
    f"(?<!(?i:{p}{sep}))"
    for p in (
        "next",
        "page",
        "pagination",
        "continuation",
        "pad",
        "eos",
        "bos",
        "unk",
        "sep",
        "cls",
    )
    for sep in "_-"
) + "".join(f"(?<!(?i:{p}))" for p in ("next", "page", "pagination", "continuation"))
# The key's closing quote, plain or backslash-escaped: JSON text inside a string or a shell
# command (curl -d "{\"password\": ...}") writes it as \", or \\\" one level deeper. A "]"
# after it is a subscript: ENV['DB_PASSWORD'] ||= ..., config["password"] = ...
# Markdown emphasis or a code span, or a closing inline HTML tag, around the key or after the
# separator: **Password:** x, `DB_PASSWORD` = `x`, <b>Password:</b> x render as "Password: x".
_MARKUP = r"(?:[*_`]{1,3}|</[A-Za-z][A-Za-z0-9]{0,9}>)"
_ESC_QUOTE = r"(?:\\{0,7}[\"']\]?|" + _MARKUP + ")?"
# Not our own placeholder (redaction stays idempotent), but only a whole one: the value
# "[REDACTED:x]Sup3rS3cretPw" still holds the password after it. A label's rule may leave the
# marks before the placeholder to the value.
_REDACTED = (
    r"(?![*_`]{0,3}\[REDACTED:[a-z0-9_]+\][*_`]{0,3}(?:[\s\"'`&,;@)\]}\\|<>]|[.!?:]*(?:\s|$)))"
)
# A type annotation before a string literal (password: str = "x", let pw: &'static str = "x",
# TypeScript password?: string = `x`) belongs to the operator, so the value after "=" is the one
# taken. Commas only inside brackets (Dict[str, str]), so def f(token: str, x="y") is not one.
_TYPE = r"(?=[\w&*\[])(?:[\w.&*|?'\]> \t]|\[[^\]\n]{0,64}\]|<[^>\n]{0,64}>){1,64}?"
# The literal may have a string prefix (b"x", r"x", f"x") or be a backtick template, and may be
# passed to a wrapper (SecretStr("x")): the prefix and wrapper stay with the operator.
_TYPED_VALUE = r"(?:[\w.]{1,64}\()?[rRbBuUfF]{0,2}(?=\\{0,7}[\"'`])"
_TYPED_TAIL = _TYPE + r"[ \t]*:?=[ \t]*" + _TYPED_VALUE
# Go's var password string = "x" takes a single type word: with more words it is SQL or prose
# (WHERE token IS NOT NULL AND status = 'active').
# Behind a quoted key (<param name="password" default="x">) not an attribute that holds no value;
# rules_context._field_tag reads value= wherever it stands in the tag.
_GO_TAIL = (
    r"(?!(?<=[\"'])[ \t]+(?i:name|id|class(?:name)?|type|title|style|label|placeholder|size|tabindex"
    r"|required|readonly|disabled|hidden|(?:min|max)length|pattern|role|form|spellcheck|inputmode"
    r"|(?:auto|on)[a-z]{1,32})=)[ \t]+[\w.*\[\]]{1,64}[ \t]*=[ \t]*" + _TYPED_VALUE
)
# YAML node properties before the scalar: a tag (!!str, !secret) or an anchor (&pw). Only when
# a value follows on the same line, or on an indented next line that is not a key or list item,
# so a value that itself starts with "!" or "&" still counts. Each one ends at a blank and is
# bounded, and there are at most 4: unbounded, "pw: !" repeated is quadratic.
_YAML_PROPS = (
    r"(?:[ \t]*(?:!\S{0,64}|&\S{1,64})(?=[ \t]+[^\s#]"
    r"|[ \t]*\r?\n[ \t]+(?![-?][ \t]|[^\s:#]{1,64}:(?!\S))[^\s#])){0,4}"
)
# "=" and ":", plus Go/Makefile ":=", "::=", "?=", "+=", Ruby/JS "||=" and "&&=", PHP ".=",
# PHP/Ruby/Perl "=>" and R "<-"/"<<-". "=>" and "<-" count only before a quoted value: unquoted,
# they are an arrow function (token => token.trim()) or a Haskell bind (password <- getLine).
# TypeScript optional and definite properties write password?: and password!: before the type.
_ASSIGN_OP = (
    r"(?:[?!]?[ \t]*:[ \t]*"
    + _TYPED_TAIL
    + "|"
    + _GO_TAIL
    + r"|\s*(?:(?:=>|<<?-)(?=\s*\\{0,7}[\"'])|::?=|[?+.]=|\|\|=|&&=|=(?!>)"
    + r"|:(?![ \t]*"
    + _TYPED_TAIL
    + ")"
    + _YAML_PROPS
    + r")\s*)(?:"
    + _MARKUP
    + r"[ \t]*(?:\r?\n[ \t]*)?)?"
)
# At the start of a line, KEY=>value (no space before the "=") is a value that starts with ">".
_LINE_OP = r"(?:=(?=>)|" + _ASSIGN_OP + ")"
# A number may follow an unambiguous name (password2, DB_PASSWORD_1, apiKey2), as the audit
# log's key rule reads it. Not pass, pw, a bare token or sig: "pass1: ok" is test output.
_NUM = r"(?:[_-]{0,2}\d{1,4})?"
# A token with a word before it (session_token2, githubToken_2), not a bare token1.
_TOKEN_NUM = r"(?:(?:(?<=[A-Za-z0-9][_-]token)|(?<=[A-Za-z0-9]token))[_-]{0,2}\d{1,4})?"  # noqa: S105
# A lookbehind, not a second group of names: the parser would factor their "p" out, which
# leaves the prefilter "p" to look for instead of "pass" and "pw".
_PW_NUM = r"(?:(?<!pass)(?<!pw)[_-]{0,2}\d{1,4})?"
# PGPASSWORD / SSHPASS / MYSQL_PWD: the tool-specific prefix is part of the word, so the
# lookbehind alone would skip them.
_PW_NAME = (
    _KEY_START
    + r"(?i:(?:pg|ssh|mysql_?)?(?:password|pass[ \t]?phrase|passcode|passwd|pwd|pass|pw)"
    + _PW_NUM
    + ")"
)
_PW_KEY = _PW_NAME + _ESC_QUOTE + _ASSIGN_OP + _NOT_LITERAL
# The separator after auth/psk up to the value, for the value-shape lookaheads below.
_AUTH_SEP = r"\\{0,7}[\"']?\]?[ \t]*[:=][ \t]*\\{0,7}[\"']?"
_PIN_VALUE = _AUTH_SEP + r"\d{4,12}(?![\w.-])"
_FETCH_MODE = r"(?i:same-origin|include|omit)"
# api_key=..., client_secret: ..., "access_token": "...", AccountKey=... (Azure). The key must
# sit right before the separator, so max_tokens: 1024 or secretary=x do not match. A "key"
# name may be written as words (API Key, the AWS console's "Secret access key").
# "credential" is not a SigV4 scope (Credential=AKIA.../20260101/us-east-1/...), whose key id
# has its own rule, nor an annotation's type (credential: TokenCredential).
_LICENSE_KEY = r"licen[sc]e[_.-]?key"
_CREDENTIAL_ALT = (
    r"|credential"
    + _NUM
    + r"(?!=[^\s/&,;]{1,128}?(?:/|%2f)\d{8}(?:/|%2f))(?!"
    + _AUTH_SEP
    + r"(?-i:[A-Z])[A-Za-z.]{0,64}credentials?(?![^\s\"',;)\]}|=]))"
)
_CREDENTIAL_NAME = (
    _KEY_START
    + r"(?i:(?:api[ \t_.-]?key|(?:app|client)[_-]?secret|secret|"
    + _LICENSE_KEY
    + ")"
    + _NUM
    + r"|(?:access|auth|refresh|identity)?[_-]?"
    + _NOT_PAGING
    + "token"
    + _TOKEN_NUM
    + _CREDENTIAL_ALT
    + r"|(?:account[ \t_.-]?key|shared[ \t_-]?access[ \t_-]?key)"
    + _NUM
    + r"|sig"  # sig=: Azure SAS
    # Ocp-Apim-Subscription-Key, x-functions-key; X-Amz-/X-Goog-Signature and a query
    # string's Signature= (CloudFront) sign a URL that works until it expires.
    r"|ocp-apim-subscription-key|subscription[ \t-]key|x-functions-key"
    r"|x-(?:amz|goog)-signature|(?<=[?&])signature(?![ \t]*=[ \t]*(?:\{|(?i:rsa|sha|hmac)))"
    # A PIN is 4-12 digits (pin = "GPIO17" names a pin); fetch's credentials: "include",
    # "same-origin" and "omit" are a request mode (the word alone: include.x is a value).
    r"|pin(?=" + _PIN_VALUE + ")"
    # Quoted, the word is the whole string; unquoted, only closers follow it to the line end
    # (credentials: "include x" and include, x hold more than the mode).
    r"|credentials"
    + _NUM
    + r"(?!\\{0,7}[\"']?\]?[ \t]*[:=][ \t]*(?:\\{0,7}\""
    + _FETCH_MODE
    + r"\\{0,7}\"|\\{0,7}'"
    + _FETCH_MODE
    + r"\\{0,7}'|"
    + _FETCH_MODE
    + r"(?=[,;})\]]*[ \t]*(?:\r?\n|\Z))))"
    # SECRET_KEY (Django), private_key, signing_key, aws_secret_access_key, access_key,
    # WordPress AUTH_KEY ...
    # Dotted too, as Java .properties and Hadoop write them (jwt.secret.key, fs.s3a.secret.key).
    r"|(?:private|secret|signing|encryption|master|auth|(?:secret[ \t_.-]?)?access)[ \t_.-]?key"
    + _NUM
    +
    # fs.azure.account.key.<account>.blob.core.windows.net
    # (only a storage host, so a URL path holding "account.key.x=" is not one)
    r"|account\.key\.[\w-]{1,63}\.(?:blob|dfs|file|queue|table)\.core\.[\w.-]{1,48}"
    # Secrets Manager's SecretString/SecretBinary hold the secret itself.
    r"|secret[_-]?(?:string|binary)"
    # A Docker config.json "auth" and npm's _auth hold padded base64 user:password, so only
    # such a value counts (auth: basic, auth: required, auth: authenticate are settings): a
    # length that is a multiple of 4, at least 12, and not one lowercase or Capitalized word.
    # wpa_supplicant's psk is 8-63 characters, so a short word or a flag (psk: none) is not one.
    r"|_?auth(?=" + _AUTH_SEP + r"(?![A-Z]?[a-z]*+(?![\w+/=]))"
    r"(?:[A-Za-z0-9+/]{4}){3,}+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![\w+/=]))"
    r"|psk(?=" + _AUTH_SEP + r"(?!(?i:none|true|false|enabled|disabled|required|optional)\b)"
    r"[^\s\"',;]{8})"
    r")"
)
# The names for a value that names a credential (password = db_password is code). Fewer than the
# key names, since each one here clears a value: "password1" is a password people use, and
# "x9qLicenseKey" or "tr0ubl3Credential" may be one.
_PW_WORD = _PW_NAME.replace(_PW_NUM, "")
_CREDENTIAL_WORD = functools.reduce(
    lambda name, new: name.replace(*new),
    (
        (_CREDENTIAL_ALT, ""),
        ("|" + _LICENSE_KEY, ""),
        (r"api[ \t_.-]?key", r"api[ \t_-]?key"),
        (r"(?:app|client)[_-]?secret", r"client[_-]?secret"),
        (_TOKEN_NUM, ""),
        (_NUM, ""),
    ),
    _CREDENTIAL_NAME,
)
# A JSON number ({"maxToken": 1024}); a bare number ending a line (PIN=1234) still counts.
_NOT_NUMBER = r"(?!-?\d+(?:\.\d+)?[,}\]])"
# A PIN is a number in JSON too ({"pin": 4821}): its name takes only 4-12 digits.
_CREDENTIAL_FIELD = (
    "(?:"
    + _KEY_START
    + r"(?i:pin)(?="
    + _PIN_VALUE
    + r")\\{0,7}[\"']?\]?[ \t]*[:=][ \t]*|"
    + _CREDENTIAL_NAME
    + _ESC_QUOTE
    + _ASSIGN_OP
    + _NOT_LITERAL
    + _NOT_NUMBER
    + ")"
)

# Edges for tokens, SSNs, cards and header/command names: not \b, which counts "_" as a word
# character, so Markdown _KEY_ / __KEY__ (rendered as the bare key), MY_ghp_..., _123-45-6789_
# and __Cookie: ...__ had no boundary and those rules missed them.
_EDGE_START = r"(?<![A-Za-z0-9])"
_EDGE_END = r"(?![A-Za-z0-9])"


def _mixed(chars: str) -> str:
    """Lookaheads: the next run of ``chars`` (first 256) holds a digit, an upper and a lower
    case letter, as a random token body does and a code identifier (getOrgMembers) does not."""
    return "".join(rf"(?=[{chars}]{{0,256}}?[{c}])" for c in ("0-9", "A-Z", "a-z"))


# Lines that go on end at the command's end: a ";", "&" or "|" after a blank (a URL and a header hold
# them too) or at a line's end (Dockerfile's "; \"). A backslash, a backtick (PowerShell, after a
# blank: `x` ends Markdown's code) or a caret (cmd) ends each.
# shortcut: " | " in a quoted argument ends it too; follow the quotes if such a command turns up.
_LINE_ON = r"(?:(?<=[\\^])|(?<=[\\^]\r)|(?<=[ \t]`)|(?<=[ \t]`\r))\n"
_CMD_CHAR = r"(?:[^\n;&|]|(?<!\s)[;&|](?![ \t]*[\\`^]?\r?\n))"
_CMD_LINES = "(?:" + _CMD_CHAR + "++" + _LINE_ON + ")"
_CMD_LINE = _CMD_CHAR + "{0,200}?"
_ONE_COMMAND = r"[^\n;&|]{0,200}?"  # not past any of the three


def _client(name: str, line: str = r"[^\n]{0,200}?") -> str:
    """The command ``name`` and what stands before its password's option: ``line``, or up to 8 lines
    that go on and 200 characters. Those only after a word of its own (not mysql.yml), and the last
    such on its line: one read per line, however often the line names it."""
    word = name + r"(?=(?:\.exe)?[\"']?[ \t\\])"
    last = word + r"(?![^\n]*?" + _EDGE_START + word + ")"
    return "(?:" + name + r"\b" + line + "|" + last + _CMD_LINES + "{1,8}?" + _CMD_LINE + ")"


_ARG_GAP = r"[ \t]+(?:[\\`^]\r?\n[ \t]*+)?"  # between two words, also over such a line end

# Command lines give the secret after a space, with no "=" or ":" for the rules above to key
# on: --password X, sshpass -p X, mysql -pX, docker login -p X. "-p" stays case-sensitive
# (mysql -P is the port), and a following "-" is the next flag, not a value. The gap after
# the command name is bounded so a long run of command names cannot go quadratic.
# The same command as a JSON array in a string ("--password", "X") or a Python list repr
# ('--password', 'X') has a quote and a comma between its words. _ARGV_GAP takes both quotes.
# _ARGV_SEP leaves the value's opening quote to the value rules: a quoted value, not the next
# flag (an unquoted one is code: ["--password", pw]). Pretty-printed JSON breaks lines there.
_ARGV_END = r"\\{0,7}[\"']\s*,"
_ARGV_GAP = "(?:" + _ARG_GAP + "|" + _ARGV_END + r"\s*\\{0,7}[\"'])"
# The next flag: a dash word with no digits (-v, --verbose). Any other dash token (-Xq7v...)
# is the value itself. Markdown marks may stand around it (`-p`), and the end of a sentence after it.
_FLAG_MARKS = r"[*_`]{0,3}+"
_FLAG_TAIL = _FLAG_MARKS + r"[.:)]{0,3}+"
_NEXT_FLAG = r"-{1,2}[A-Za-z][A-Za-z-]{0,23}" + _FLAG_TAIL + r"(?![^\s\"',=])"
# A dash word that does not look like a flag is the value after all: at the end of the command
# line, an uppercase letter or one dash and 4+ letters (--Hunter-two, -abcd, -Xyz); with more
# words after it, one dash and 8+ letters or 6+ with a capital after a small letter (-abcdefgh
# db, -abCdef db). A flag cluster is a flag wherever it is: one dash and up to 5 letters, either
# 1-3 small letters (-v, -abc) or small letters then 1-3 capitals (-sBN, -vvvB, -X).
_DASH_VALUE = (
    r"(?!-(?=[A-Za-z]{1,5}(?![A-Za-z-]))(?:[a-z]{1,3}|[a-z]{0,4}[A-Z]{1,3})(?![A-Za-z-]))"
    r"(?:(?:-[A-Za-z]{4,24}|-{1,2}[A-Za-z-]{0,24}[A-Z][A-Za-z-]{0,24})"
    + _FLAG_TAIL
    + r"[ \t]*(?:[\"'\r\n;|&]|\Z)"
    r"|-(?:[A-Za-z]{8,24}|(?=[A-Za-z]{0,22}[a-z][A-Z])[A-Za-z]{6,24})"
    + _FLAG_TAIL
    + r"(?![^\s\"',=]))"
)
# The next flag rather than the value: bare, or quoted alone ('-v'; "-abc def" is a value).
_QUOTED_ALONE = r"(?:\\{0,7}[\"'](?=-{1,2}[A-Za-z][A-Za-z-]{0,23}\\{0,7}[\"'])|(?!\\{0,7}[\"']))"
_FLAG_NOT_VALUE = _FLAG_MARKS + _QUOTED_ALONE + "(?=" + _NEXT_FLAG + ")(?!" + _DASH_VALUE + ")"
_ARGV_SEP = _ARGV_END + r"\s*(?=\\{0,7}[\"'])(?!" + _FLAG_NOT_VALUE + ")"
# A --flag's quoted value counts only as an array item: "]" or another quoted item follows it.
# Code that names a flag has a parameter or env var name there: @click.option("--password",
# "password", hide_input=True), ("--client-secret", "CLIENT_SECRET").
# shortcut: a value holding a quote ("it's") is missed here; match the value's own quote if
# such secrets turn up.
_ARGV_ITEM = (
    r"(?=\\{0,7}[\"'](?:[^\"'\\\n]|\\(?!\\{0,6}[\"']))*+\\{0,7}[\"']"
    r"\s*(?:\]|,\s*\\{0,7}[\"']))"
)
# The blanks after a flag, also over a line end (plain, or as a JSON string writes it: \\\n), and
# before them the marks that close Markdown around it: `--password` x.
_FLAG_END = _FLAG_MARKS + r"[ \t]++(?:[\\`^](?:\r?\n|\\{1,14}(?:r\\{1,7})?n)[ \t]*+)?+"
# docker run -p 127.0.0.1:3306:3306 is a port map, not the password of a client named before it.
_VAR = r"\$(?:[A-Z_][A-Z0-9_]{0,63}|[a-z_]{1,64})\b|\$\{\w{1,64}(?::-[\d.]{1,15})?\}|\$\(\w{1,64}\)|%\w{1,64}%"
_PORT = r"(?:\d{1,5}(?:-\d{1,5})?|" + _VAR + ")"
_NOT_PORTS = (
    r"(?!\\{0,7}[\"']?(?:(?:(?:\d{1,3}\.){3}\d{1,3}|localhost|\[[\da-fA-F:.]{2,45}\]|"
    + _VAR
    + "):)?"
    + _PORT
    + ":"
    + _PORT
    + r"(?:/(?i:tcp|udp))?(?![^\s\"'`\\,;)\]]))"
)
# -p then the value: a JSON item after it, or attached or after blanks (but not the item's end).
_P_VALUE = (
    "-p(?:"
    + _ARGV_SEP
    + _NOT_PORTS
    + "|"
    + _FLAG_END
    + _NOT_PORTS
    + r"|(?!"
    + _FLAG_END
    + "|"
    + _ARGV_END
    + "))"
)
# A blank, or "=" (--value=x), before a value.
_FLAG_GAP = "(?:=|" + _FLAG_END + "|" + _ARGV_SEP + ")"
# A secret store's entry named like a credential, then its value, in either order: aws ssm
# put-parameter --name /prod/db/password --value x, az keyvault secret set --name db-password.
# The lookahead is implied by the rest (the first blank or quote comes within 128 + a name's
# length): it fails a long token in one pass instead of trying the names at 128 offsets.
_CRED_ENTRY = (
    r"(?=[\"']?[^\s\"']{0,192}+(?:[\s\"']|\Z))"
    r"[\"']?[^\s\"']{0,128}?(?:" + _PW_NAME + "|" + _CREDENTIAL_NAME + r")[\"']?(?=\s|\Z)"
)
_VALUE_FLAG = r"--(?:value|body|secret-string)"
_OTHER_ARGS = r"(?:" + _ARG_GAP + r"\S{1,256}+){0,8}?" + _ARG_GAP
# mysqladmin password, then the gap before NEW (a blank, or the next argv item).
_MYSQLADMIN_BARE = r"mysqladmin(?:\.exe)?" + _ARGV_GAP + r"password(?:[ \t]+|" + _ARGV_END + r"\s*)"
# NEW's optional quote, and not a placeholder (<new>, NEW_PASSWORD) or a word ending a sentence.
_MYSQLADMIN_NEW = (
    r"\\{0,7}[\"']?(?!<|[A-Z][A-Z0-9]{0,63}(?:_[A-Z0-9]{1,64}){1,8}(?![^\s\"';|&])"
    r"|[A-Za-z]{1,64}[.!?:,][ \t]*(?:[\"'\r\n]|\Z))"
)
# Up to 4 wrappers between a command's start and the command itself: sudo -u root --, env -i,
# nice -n 5, timeout 5, nohup, time, exec, xargs, a VAR=x assignment, ssh [-p 22] host,
# kubectl/docker exec ... (up to 8 words). Their arguments are options, numbers or VAR=x, so
# prose ("time to run mysqladmin") is not one. Each argument has one reading (a second one made
# a failed match exponential): "-a 5" is one item, "-i A=1" and "-i env" two, and "--a" a dash
# and the rest.
_WRAPPER = r"(?:sudo|doas|env|nice|ionice|time|exec|command|xargs|nohup|timeout|stdbuf|taskset)"
_WRAPPER_ARGS = (
    r"(?:[ \t]+(?:-[A-Za-z][ \t]+(?!(?:\w{1,64}=[^\s\"';&|]{0,256}+|"
    + _WRAPPER
    + r")[ \t])[^\s;&|<>=-][^\s;&|<>]{0,63}"
    r"|-(?![A-Za-z][ \t]+\d)[^\s;&|<>]{0,33}"
    r"|\d[\w.]{0,15}|\w{1,64}=[^\s\"';&|]{0,256}+)){0,8}"
)
_CMD_PREFIX = (
    r"(?:(?:" + _WRAPPER + _WRAPPER_ARGS + r"|\w{1,64}=[^\s\"';&|]{0,256}+"
    r"|ssh(?:[ \t]+-[A-Za-z](?:[ \t]+[^\s;&|<>-][^\s;&|<>]{0,63})?){0,8}[ \t]+[^\s;&|<>-][^\s;&|<>]{0,128}"
    r"|(?:kubectl|oc|docker|podman)[ \t]+exec(?:[ \t]+[^\s;&|<>]{1,64}){1,8}?"
    r")[ \t]+){0,4}"
)
# A path before a command, quoted ("C:\Program Files\...\") or bare (/usr/bin/).
_CMD_PATH = r"(?:[\"'][^\"'\n]{0,256}[/\\]|[^\s\"'`;&|()$<>]{0,256}[/\\])?"
# A one-line Python string literal (a call's positional argument).
_PY_LIT = r"(?:\"[^\"\n]{1,256}\"|'[^'\n]{1,256}')"
# A positional argument before a password: a literal, a name or attribute chain, or a number.
_PY_ARG = r"(?:" + _PY_LIT + r"|[A-Za-z_][\w.]{0,128}+|\d{1,10}+)"
# Also a name called or subscripted once (os.environ["H"], cfg.get("h")), or a negative number:
# only for the DB, FTP and Redis calls, whose name alone says what they are (a bare
# Connection(...) or .bind_s(...) is often not LDAP's).
_PY_ARG_X = (
    r"(?:" + _PY_LIT + r"|[A-Za-z_][\w.]{0,128}+(?:\([^()\n]{0,128}+\)|\[[^\[\]\n]{0,128}+\])?"
    r"|-?\d{1,10}+)"
)
# What may come between a command's start and mysqladmin password: wrappers, then a path.
_MYSQLADMIN_CMD = (
    _CMD_PREFIX + r"(?:[\"'][^\"'\n]{0,256}[/\\]mysqladmin(?:\.exe)?[\"'][ \t]+password[ \t]+"
    r"|(?:[^\s\"'`;&|()$<>]{0,256}[/\\])?" + _MYSQLADMIN_BARE + ")"
)
_FLAG_NAME = (
    r"--(?i:(?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|pass|pw|token|secret"
    r"|secret[-_]string|(?:secret|access)[-_]key|api[-_]?key))"
)
_CLI_FLAG = (
    r"(?:(?:(?<![\w-])"
    + _FLAG_NAME
    # A blank, an argv item, or a shell-quoted flag and value ('--password' 'x').
    + r"(?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    + _ARGV_ITEM
    + r"|\\{0,7}[\"'][ \t]+(?=\\{0,7}[\"']))"
    # Two items of a YAML list (- --password, then - X): X is one word, or quoted, and not a
    # variable ($(DB_PASSWORD)) or a template.
    + r"|(?:(?<=- )|(?<=- [\"']))"
    + _FLAG_NAME
    + r"[\"']?[ \t]*+\r?\n[ \t]*+-[ \t]++(?![\"']?(?:"
    + _VAR
    + r"|\{\{[^\n]{0,256}\}\})[\"']?[ \t]*+(?:\r?\n|\Z))"
    r"(?=(?:\"[^\"\n]{1,4096}\"|'[^'\n]{1,4096}'|[^\s\"']{1,4096}+)[ \t]*+(?:\r?\n|\Z|(?<=[ \t])#))"
    + r"|(?<![\w-])--name(?:=|[ \t]+)"
    + _CRED_ENTRY
    + _OTHER_ARGS
    + _VALUE_FLAG
    + _FLAG_GAP
    + r"|(?<![\w-])"
    + _VALUE_FLAG
    + r"(?:=|[ \t]+)(?=(?:\"[^\"\n]{0,4096}\"|'[^'\n]{0,4096}'|\S{1,4096}+)"
    + _OTHER_ARGS
    + r"--name(?:=|[ \t]+)"
    + _CRED_ENTRY
    + r")"
    # gh secret set NAME --body x and az keyvault secret set ... --value x hold a secret
    # whatever it is named.
    + r"|"
    + _EDGE_START
    + "(?:"
    + _client(r"gh[ \t]+secret[ \t]+set")
    + r"\s(?:--body|-b)|"
    + _client(r"az[ \t]+keyvault[ \t]+secret[ \t]+set")
    + r"\s--value)"
    + _FLAG_GAP
    # sqlcmd, bcp: -P is the password.
    + r"|"
    + _EDGE_START
    + _client("(?:sqlcmd|bcp|osql|isql)", _ONE_COMMAND)
    + r"[\s\"']-P(?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    + r")"
    + r"|"
    + _EDGE_START
    + _client("ssh-keygen", _ONE_COMMAND)
    + r"[\s\"']-[NP](?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    + r")"
    + r"|"
    + _EDGE_START
    + r"sshpass"
    + _ARGV_GAP
    + _P_VALUE
    + r"|"
    + _EDGE_START
    + _client("mysql(?:dump|admin)?")
    + r"[\s\"']"
    + _P_VALUE
    # A bare -p then a blank prompts: "password" after it is mysqladmin's command (or a
    # database name), so the mysqladmin password NEW branch below reads NEW.
    + r"(?![ \t]*password(?:[ \t]|\Z))"
    + r"|"
    + _EDGE_START
    + _client(
        "(?:docker|podman|buildah|nerdctl|skopeo|oc|az|helm"
        + _ARGV_GAP
        + "registry)"
        + _ARGV_GAP
        + "login"
    )
    + r"[\s\"']-p(?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    + r")"
    + _NOT_PORTS
    # keytool -storepass/-keypass (and -srcstorepass, -destkeypass ...), redis-cli -a.
    + r"|(?<![\w-])-(?:src|dest|new)?(?:store|key)pass(?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    + r")|"
    + _EDGE_START
    + _client("redis-cli")
    + r"[\s\"']-a(?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    + r")"
    # Each tool's own password option: mongosh -p, ldapsearch -w, ipmitool -P, psexec -p,
    # openssl enc -k, zip/unzip -P, xfreerdp /p:, 7z -pX.
    + r"|"
    + _EDGE_START
    + "(?:"
    + _client("(?:mongosh|mongo|psexec(?:64)?)")
    + r"[\s\"']-p|"
    + _client(r"(?<!\.)(?:un)?zip")  # not a.zip
    + r"[\s\"']-P|"
    + _client("openssl")
    + r"[\s\"']-k)(?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    + r")"
    + _NOT_PORTS
    + "|"
    # ldapsearch -w and ipmitool -P also take the value attached (-wX, -PX).
    + _EDGE_START
    + "(?:"
    + _client("ldap(?:search|modify|add|delete|whoami|passwd|compare|modrdn|exop)")
    + r"[\s\"']-[A-Za-z]{0,8}?w|"
    + _client("ipmitool")
    + r"[\s\"']-P)(?:"
    + _FLAG_END
    + r"|"
    + _ARGV_SEP
    # Attached, also quoted: -wX, -xwX, -w"X", -P'X'.
    + r"|(?=[^\s\"']|\\{0,7}[\"'][^\s\"',]))|"
    + _EDGE_START
    + "(?:"
    + _client("(?:xfreerdp|wlfreerdp|sdl-freerdp)")
    + r"[\s\"']/p:|"
    + _client("7z[ar]?")
    + r"[\s\"']-p(?=[^\s\"']))"
    # Positional: sqlplus user/X@db, net use \\srv\share X, rabbitmqctl add_user u X,
    # htpasswd -b FILE USER X (-nb USER X), echo X | sudo -S, echo user:X | chpasswd.
    + r"|"
    + _EDGE_START
    + r"(?:(?i:sqlplus|expdp|impdp|sqlldr|dgmgrl)(?:\.exe)?(?:[ \t]++-[A-Za-z]{1,8})*+[ \t]++"
    r"(?i:userid=)?\\{0,7}[\"']?[^\s/@\"']{1,128}+/"
    # userid= after other arguments: sqlldr control=x.ctl userid=u/X.
    "|"
    + _client(r"(?i:sqlplus|expdp|impdp|sqlldr)(?=(?:\.exe)?[ \t])")
    + r"[ \t](?i:userid)=\\{0,7}[\"']?"
    r"[^\s/@\"']{1,128}+/"
    # exp/imp u/X only as a command (line start or after ; & | ( or a $ prompt), not prose.
    r"|(?:(?m:^)|(?<=[;&|(]))[ \t]*+(?:\$[ \t]++)?(?i:exp|imp)(?:\.exe)?[ \t]++[^\s/@\"'-][^\s/@\"']{0,127}+/"
    r"(?=[^\s/@\"'])"
    # Oracle: rman target|auxiliary|catalog u/X@db, and SQL*Plus CONNECT u/X as a statement.
    "|" + _client("(?i:rman)") + r"[ \t](?i:target|auxiliary|catalog)(?:[ \t]*+=[ \t]*+|[ \t]++)"
    r"\\{0,7}[\"']?[^\s/@\"']{1,128}+/"
    # After SQL> any u/X counts; elsewhere (line start, echo '...' | sqlplus) only u/X@db or
    # u/X as sysdba, so "connect input/output" stays prose. "connect a/b@c" still counts.
    r"|(?m:^)[ \t]*+SQL>[ \t]*+(?i:conn(?:ect)?)[ \t]++[A-Za-z_][\w$#]{0,127}+/"
    r"(?=(?:\"[^\"\n]{1,128}\"|[^\s/@\"']{1,128}+)(?:@|[ \t]++(?i:as)[ \t]|[ \t]*+(?:;|\r?\n|\Z)))"
    r"|(?:(?m:^)[ \t]*+|(?:echo|printf)[ \t]++(?:-[neE]{1,3}[ \t]++)?\\{0,7}[\"'])"
    r"(?i:conn(?:ect)?)[ \t]++[A-Za-z_][\w$#]{0,127}+/"
    r"(?=(?:\"[^\"\n]{1,128}\"|[^\s/@\"']{1,128}+)(?:@[^\s\"';]"
    r"|[ \t]++(?i:as[ \t]++sys(?:dba|oper|dg|km|backup|asm))(?!\w)))"
    # net use [Z:|*] \\srv\share [/user:u] X; net user u X [/add]. "*" prompts for it.
    # The target may be quoted or a WebDAV URL; options (/savecred, /u:bob) may come first.
    r"|(?i:net(?:\.exe)?[ \t]++use)(?:[ \t]++(?:[A-Za-z]:|\*))?[ \t]++"
    r"(?:\"\\\\[^\"\n]{1,256}\"|\\\\[^\s]{1,256}+|(?i:https?://)[^\s]{1,256}+)"
    r"(?:[ \t]++/(?!(?i:d(?:elete)?)(?![^\s]))[A-Za-z][^\s]{0,256}+){0,4}[ \t]++(?=[^\s/*])"
    r"|(?i:net(?:\.exe)?[ \t]++user)(?:[ \t]++/(?i:add|domain))?[ \t]++"
    r"(?:\"[^\"\n]{1,256}\"|[^\s/\"]{1,256}+)[ \t]++"
    r"(?=[^\s/*][^\s]{0,255}+(?:[ \t]++/|[ \t]*+(?:\r?\n|\Z|[;&|\"'])))"
    "|" + _client("rabbitmqctl") + r"[ \t](?:change_password|add_user)[ \t]++[^\s]{1,256}+[ \t]++"
    r"|htpasswd(?:[ \t]++-[A-Za-z]{1,8}+){0,6}?[ \t]++-(?![A-Za-z]{0,8}n)[A-Za-z]{0,8}b[A-Za-z]{0,8}+"
    r"(?:[ \t]++-[A-Za-z]{1,8}+)*+(?:[ \t]++[^\s-][^\s]{0,255}+){2}[ \t]++"
    r"|htpasswd(?:[ \t]++-[A-Za-z]{1,8}+){0,6}?[ \t]++-(?=[A-Za-z]{0,8}n)[A-Za-z]{0,8}b[A-Za-z]{0,8}+"
    r"(?:[ \t]++-[A-Za-z]{1,8}+)*+[ \t]++[^\s-][^\s]{0,255}+[ \t]++"
    # printf may take a format first: printf '%s\n' X | sudo -S (the format is not X).
    r"|(?:echo[ \t]++(?:-[neE]{1,3}[ \t]++)?|printf[ \t]++"
    r"(?:'[^'\n%]{0,64}%[^'\n]{0,64}'[ \t]++|\"[^\"\n%]{0,64}%[^\"\n]{0,64}\"[ \t]++)?)"
    r"(?=(?:\"[^\"\n]{1,256}\"|'[^'\n]{1,256}'|[^\s\"'|]{1,256}+)"
    r"[ \t]*+\|[ \t]*+sudo[ \t][^\n|]{0,64}?(?:-[A-Za-z]{0,4}S|--stdin))"
    # Here-strings: sudo -S cmd <<< X, chpasswd <<< user:X.
    r"|sudo(?:[ \t]++-[A-Za-z]{1,8}+(?:[ \t]++[^\s-]\S{0,63}+)?){0,4}?[ \t]++"
    r"(?:-[A-Za-z]{0,4}S[A-Za-z]{0,4}+|--stdin)(?![\w-])[^\n|<]{0,200}+<<<[ \t]*+"
    r"|chpasswd[^\n|<]{0,64}+<<<[ \t]*+\\{0,7}[\"']?[^\s:\"']{1,64}+:"
    r"|echo[ \t]++(?:-[neE]{1,3}[ \t]++)?\\{0,7}[\"']?[^\s:\"'|]{1,64}+:"
    r"(?=[^\s\"'|]{1,256}+\\{0,7}[\"']?[ \t]*+\|[ \t]*+(?:sudo[ \t]++)?chpasswd))"
    # Code: smtp.login("u", "x"), requests auth=("u", "x"): both string literals.
    # The user may be a variable (login(sender_email, "x")), and HTTPBasicAuth("u", "x"),
    # aiohttp/httpx BasicAuth and DigestAuth take the same pair; only a literal X counts.
     + r"|(?:\.login|(?<![\w-])auth[ \t]*=[ \t]*"
    r"|(?<![\w-])(?:HTTPBasicAuth|HTTPDigestAuth|HTTPProxyAuth|BasicAuth|DigestAuth))"
    # The user may also be one call or subscript (get_user(), cfg['user']); either side of
    # the comma may break the line; X may be an r/b/u literal or an f-string (_fstring_literal).
    r"\(\s{0,64}+(?:\"[^\"\n]{1,256}\"|'[^'\n]{1,256}'"
    r"|[A-Za-z_][\w.]{0,128}+(?:\([^()\n]{0,128}\)|\[[^\[\]\n]{0,128}\])?)\s{0,64}+,\s{0,64}+"
    r"(?:password[ \t]*=[ \t]*)?(?:(?i:fr|rf|f)(?=[\"']))?(?=(?i:rb|br|[rbu])?[\"'])"
    # Positional DB passwords, literals only: cx_Oracle/oracledb.connect("u", X, dsn),
    # connect("u/X@dsn"); pymysql/MySQLdb/mysql.connector.connect(host, "u", X, db), the host
    # a literal or a variable (so may the user be). Blanks may come before "(".
    # shortcut: aliased imports (import cx_Oracle as ora) are not followed; needs import tracking.
    r"|(?:(?<![\w-])|(?=\.))(?:(?:cx_Oracle|oracledb)\.connect[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+"
    r"(?=(?i:fr|rf|rb|br|[rbuf])?[\"'])|[\"'][^\s/@\"']{1,128}+/(?=[^\s/@\"']))"
    r"|(?:pymysql|MySQLdb|mysql\.connector)\.connect[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+){2}(?=(?i:fr|rf|rb|br|[rbuf])?[\"'])"
    # Other positional passwords: ldap .simple_bind_s(dn, X), .bind_s(dn, X); ldap3
    # Connection(server, dn, X); ftplib.FTP(host, user, X), FTP_TLS; redis.Redis(host, port,
    # db, X), StrictRedis. Only a literal X counts.
    r"|(?:\.(?:simple_bind_s|simple_bind|bind_s)[ \t]*+\(\s{0,64}+"
    + _PY_ARG
    + r"|(?<![\w-])(?:ldap3\.Connection|(?:ftplib\.)?FTP(?:_TLS)?)[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+)"
    + _PY_ARG_X
    # A bare Connection is ldap3's when its user is a DN ('cn=...') or named for one (bind_dn).
    + r"|(?<![\w.-])Connection[ \t]*+\(\s{0,64}+"
    + _PY_ARG
    + r"\s{0,64}+,\s{0,64}+(?:[\"'][^\"'\n]{0,128}=[^\"'\n]{0,128}[\"']"
    r"|[A-Za-z_][\w.]{0,64}(?i:dn|user)\w{0,32}+)"
    + r"|(?<![\w-])(?:redis\.)?(?:Strict)?Redis[ \t]*+\(\s{0,64}+(?:"
    + _PY_ARG_X
    + r"\s{0,64}+,\s{0,64}+){2}"
    + _PY_ARG_X
    # .NET NetworkCredential(u, X): New-Object, new, or [System.Net.NetworkCredential]::new.
    + r"|\.?(?i:NetworkCredential)\]?(?:::(?i:new))?[ \t]*+\(\s{0,64}+\$?"
    + _PY_ARG
    + r")\s{0,64}+,\s{0,64}+(?=(?i:fr|rf|rb|br|[rbuf])?[\"']))"
    r")(?!"
    + _FLAG_NOT_VALUE
    + ")"
    # mysqladmin ... password NEW sets the new password, which may start with "-". An option
    # (or an argv array) must come first: prose naming mysqladmin and a password is not read.
    + r"|"
    + _EDGE_START
    + _client(r"mysqladmin(?=(?:\.exe)?(?:[ \t]+-|" + _ARGV_END + "))")
    + r"[\s\"']password(?:[ \t]+|"
    + _ARGV_END
    + r"\s*(?=\\{0,7}[\"']))"
    # Bare mysqladmin password NEW (see _MYSQLADMIN_NEW): the last word only where mysqladmin
    # starts a command (line start, $ prompt, ; & | ( or a quote before it, then the prefixes
    # and path of _MYSQLADMIN_CMD), so "Run mysqladmin password first" stays prose; anywhere
    # when NEW is secret-shaped or a mysqladmin command follows it. A line may lead with a
    # quote or list marker, Dockerfile RUN or a shell prompt (root@db:~#, PS C:\>); NEW may be
    # followed by a redirection, an option, a comment or a line continuation.
    + r"|(?:(?m:^)[ \t]*+(?:>[ \t]*+){0,8}(?:(?:[-*+]|\d{1,9}[.)]|RUN"
    r"|(?:PS[ \t]++)?[^\s#$>]{0,128}+[#$>])[ \t]++)?|[;&|(`\"'$])[ \t]*+"
    + _MYSQLADMIN_CMD
    + r"(?="
    + _MYSQLADMIN_NEW
    + r"[^\s\"';|&]{1,256}+(?:[ \t]*+(?:[\"'\r\n;|&]|\Z)"
    r"|[ \t]++(?:#|\d?>|<|-{1,2}[A-Za-z]|\\[ \t]*+(?:\r?\n|\Z))))"
    + r"|"
    + _EDGE_START
    + _MYSQLADMIN_BARE
    + r"(?="
    + _MYSQLADMIN_NEW
    + r"(?:[^\s\"']{0,255}?(?:\d|[a-z][A-Z]|\w[^\w\s\"']++\w)"
    r"|[^\s\"']{1,256}+[ \t]+(?:status|extended-status|flush-[a-z-]{1,32}|reload|refresh"
    r"|shutdown|ping|version|processlist|variables|kill|create|drop|debug|old-password|password"
    r"|(?:start|stop)-(?:slave|replica))(?![^\s\"';|&])))" + r")"
)
# A later rman clause (rman target u/X@a auxiliary u/Y): the scan resumes past X, so the rman
# above is behind it; _rman_context finds it (or a CONNECT) on the line, and u/Y needs no @db.
_RMAN_CLAUSE = (
    r"(?<![\w-])(?i:auxiliary|catalog)(?:[ \t]*+=[ \t]*+|[ \t]++)\\{0,7}[\"']?"
    r"[^\s/@\"']{1,128}+/(?=[^\s/@\"'])"
)
_RMAN_LINE = _PATTERNS.compile("named.rman_line")


def _rman_context(m: re.Match[str]) -> bool:
    """The clause is RMAN's: its line (backslash or backtick continuations joined, at most
    512 characters back) names rman or an RMAN> prompt, or CONNECT comes right before it."""
    floor = max(0, m.start() - 512)
    head = re.split(r"(?<![\\`^])(?<![\\`^]\r)\n", m.string[floor : m.start()])[-1]
    return _RMAN_LINE.search(head) is not None


# PowerShell's (and Go flag's) single-dash parameters, any case: -Password x, -AccountPassword
# (...), -NuGetApiKey x, -Token:x; and the plain text ConvertTo-SecureString turns into one.
_PS_PARAM = (
    r"(?<![\w-])-(?i:\w{0,32}?(?:password|passphrase|api[-_]?key|token|secret))(?::|"
    + _FLAG_END
    + ")(?!"
    + _FLAG_MARKS
    + _NEXT_FLAG
    + ")"
)
# -AsPlainText, -Force and -String in any order and number (up to 8) before the value, as any
# unique prefix PowerShell accepts (-AsP, -Fo, -Str), a switch maybe given :$true or :$false,
# separated by blanks or a backtick line continuation; never a flag as the value.
_PS_GAP = r"(?:[ \t]*+`\r?\n[ \t]*+|[ \t]++)"
_PS_SECURE = (
    r"(?<![\w-])(?i:ConvertTo-SecureString)(?:"
    + _PS_GAP
    # Called like a method: ConvertTo-SecureString('x') -AsPlainText -Force.
    + r"|[ \t]*+\([ \t]*+)(?:-(?i:A(?:s(?:P(?:l(?:a(?:i(?:n(?:T(?:e(?:xt?)?)?)?)?)?)?)?)?)?"
    r"|F(?:o(?:r(?:ce?)?)?)?|St(?:r(?:i(?:ng?)?)?)?)(?![\w-])"
    r"(?::\$(?i:true|false)(?![\w-])" + _PS_GAP + r"|:|" + _PS_GAP + r")){0,8}+(?!-)"
)


def _ps_literal(m: re.Match[str]) -> bool:
    """An unquoted PowerShell argument is a literal unless it is a variable, a splat or a
    subexpression: $cred, @args, (ConvertTo-SecureString ...) (whose literal has its rule).
    A flag that opens a line, then a tab or two blanks, is a help listing (  -password    x)."""
    line_start = m.string.rfind("\n", 0, m.start()) + 1
    gap = m.string[m.start(1) - 2 : m.start(1)]
    if not m.string[line_start : m.start()].strip(" \t") and ("\t" in gap or gap == "  "):
        return False
    # Help and prose name the value's type or the flag itself: -Password <SecureString>,
    # -token string, the -secret option, -Password Required.
    value = _ESC_LINE_END.sub("", m.group(1))
    return not (_PS_NOT_A_VALUE.fullmatch(value) or re.match(r"[$@(]", value))


_ESC_LINE_END = re.compile(r"(?:\\{1,7}[nr])++\Z")
_PS_VALUE_NAMED = re.compile(r"-(?i:value)\b\W*+\Z")


def _ps_set_literal(m: re.Match[str]) -> bool:
    """The output guard also reads an escaped line break as a blank, where the next line's command
    follows the name (New-Variable password Write-Host ok). So a value without -Value needs a
    digit."""
    named = _PS_VALUE_NAMED.search(m.string, m.start(), m.start(1)) is not None
    return _ps_literal(m) and (named or re.search(r"\d", m.group(1)) is not None)


_PS_NOT_A_VALUE = _PATTERNS.compile("named.ps_not_a_value")


# -u user:PASSWORD of curl, and -U for its proxy: the user name stays for context. -u may end a cluster
# of flags that take no value (-sSu); after one that takes a value (-o, -H) the u is that value's.
# Not a variable or a placeholder that DLP's check of a reference does not know ("${!U}:${!P}",
# ${U:-al}:${P:-}, $env:U:$env:P, <user>:<pw>, {user}:{self.pw}), nor the URL of -sU http://h.
# $user:$pass, $1:$2, ${C[0]}:${C[1]} only as a pair: a password may start with "$".
_CURL_FLAGS = r"[\s\"'](?:-[aBfGgIijJkLlMNnOpqRSsvZ#0-46]{0,16}+"
_CURL_DEFAULT = r"\$\{\w{1,64}:[^}\"'\n]{0,64}\}"
_CURL_VAR = r"\\?\$(?:[A-Za-z_]{1,64}|\d|\{\w{1,64}(?:\[\w{1,16}\])?\})"
_CURL_VALUE = (
    "(?:" + _ARGV_SEP + r"|[ \t]*)(?!\\{0,7}[\"']?(?:https?://"
    r"|(?:(?:" + _CURL_DEFAULT + "|" + _CURL_VAR + "):" + _CURL_VAR + "|"
    r"(?:" + _CURL_DEFAULT + r"|\$env:\w{1,64}|[^\s:\"']{1,128}+):"
    r"(?:\$\{!\w{1,64}\}|\$\{\w{1,64}:?(?:-|\?[^}\"'\n]{0,64})\}|\$env:\w{1,64}"
    r"|<[A-Za-z_ -]{1,64}>|\{[a-z_.]{1,64}\}))"
    r"(?:[\s\"'\\]|\Z)))"
)
_CURL_USER = (
    _EDGE_START
    + "(?:"
    + _client("curl", _CMD_LINE)
    + _CURL_FLAGS
    + r"u|--user)|curl\b[^\n]{0,200}?[\s\"'](?:-u|--user))"
    + _CURL_VALUE
)
_CURL_PROXY = (
    _EDGE_START + _client("curl", _CMD_LINE) + _CURL_FLAGS + "U|--proxy-user)" + _CURL_VALUE
)
# An Authorization credential written as auth-params (Digest, OAuth 1.0): name=value or
# name="value", comma separated on one line, with optional blanks around "=" (RFC 7235 BWS).
# A quoted value may be in backslash-escaped quotes (JSON inside a JSON string). A cut-off quoted
# value runs to the line end. A closing quote followed by a word character is the enclosing
# string's (Bearer abc=", "Host"), so the param does not match there. An unquoted value never
# takes a backslash before a quote: that closes the enclosing escaped string.
_AUTH_PARAM = (
    r"[A-Za-z0-9_-]+[ \t]*=[ \t]*(?:"
    r"\"(?:[^\"\\\n]|\\.)*(?:\"(?!\w)|(?=\n|\Z))"
    r"|\\{1,7}\"(?:[^\"\\\n]|\\(?!\\{0,6}\")[^\n])*(?:\\{1,7}\"(?!\w)|(?=\n|\Z))"
    r"|(?:[^\s,\"'\\]|\\(?!\\{0,6}[\"']))+)"
)
_AUTH_PARAMS = _AUTH_PARAM + r"(?:[ \t]*,[ \t]*" + _AUTH_PARAM + r")*"
# A header name's separator and the value's opening quote, either plain or backslash-escaped
# (\"Authorization\":\"Basic ...\" is JSON inside a JSON string), or Go's "[" before an unquoted
# list (fmt.Println(http.Header) writes map[Authorization:[Basic ...]]).
_HDR_SEP = _ESC_QUOTE + r"\s*[=:][*_`]{0,3}+\s*[*`]{0,3}+(?:\[(?!REDACTED:|[\\\"'])|\\{0,7}[\"'])?"
