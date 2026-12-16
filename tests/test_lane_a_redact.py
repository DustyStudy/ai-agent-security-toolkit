"""Regressions for the lane-A redaction review: a quadratic htpasswd flag run, escaped-newline
base64 PEMs, Oracle/net use/code/stdin password forms, unquoted JWK members and percent-escaped
tokens."""

from __future__ import annotations

import base64
import json
import time

import pytest

from agentsec.middleware.redact import find_sensitive, redact_text
from tests.timing import cpu_budget

# A 200k-char scan runs every rule: ~1.0-1.7 s CPU alone, up to ~7 s under pytest -n auto (24
# workers); 8 s (x BUDGET_SCALE) keeps a 2x margin and a quadratic blowup still takes minutes.
_LINEAR = 8
# The htpasswd flag run and the percent-decoded pass: ~1.5-2 s alone, up to ~10.4 s under load.
_LINEAR_SLOW = 12

# Built at runtime so no secret-shaped literal sits in the repo.
_PW = "Zq7x" + "Wv3Lm9Rt"


def _red(text: str) -> str:
    return redact_text(text, raw=True)[0]


# --- R1: htpasswd flag run is linear -------------------------------------------------------


@pytest.mark.parametrize("flag", [" -b", " -nb"])
def test_htpasswd_flag_run_is_linear(flag: str) -> None:
    text = "htpasswd" + flag * (190_000 // len(flag))
    with cpu_budget(_LINEAR_SLOW):
        redact_text(text, raw=True)


@pytest.mark.parametrize(
    "text",
    [
        "htpasswd -b /etc/.htpasswd bob " + _PW,
        "htpasswd -nbB bob " + _PW,
        "htpasswd -cb users bob " + _PW,
        "htpasswd -c -B -b users bob " + _PW,
    ],
)
def test_htpasswd_still_redacted(text: str) -> None:
    assert _PW not in _red(text)


# --- R2: base64 PEM private key wrapped with escaped newlines -------------------------------


def _b64_pem(label: str) -> str:
    body = base64.b64encode(bytes(range(256)) * 3).decode()
    lines = "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    pem = "-----BEGIN " + label + "-----\n" + lines + "\n-----END " + label + "-----\n"
    return base64.encodebytes(pem.encode()).decode()


_PK = "RSA PRIV" + "ATE KEY"


@pytest.mark.parametrize(
    "wrap",
    [
        lambda enc: json.dumps({"stdout": enc}),
        lambda enc: repr(enc.encode()),
        lambda enc: json.dumps({"stdout": enc.replace("\n", "\r\n")}),
        lambda enc: json.dumps({"stdout": enc.rstrip("\n")}),
        lambda enc: json.dumps({"stdout": "key follows\n" + enc}),
    ],
)
def test_b64_pem_with_escaped_newlines(wrap) -> None:  # type: ignore[no-untyped-def]
    enc = _b64_pem(_PK)
    out = _red(wrap(enc))
    for line in enc.splitlines()[1:-1]:
        assert line not in out, out


def test_b64_certificate_with_escaped_newlines_stays() -> None:
    enc = _b64_pem("CERTIFICATE")
    out = _red(json.dumps({"stdout": enc}))
    assert enc.splitlines()[5] in out


@pytest.mark.parametrize("unit", ["\\nQUFB", "LS0tLS1CRUdJTiBDRVJU\\n", "\\r\\nQUFB="])
def test_b64_pem_escaped_runs_stay_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])


# --- R3: Oracle connect strings ------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "sqlplus 'sys/" + _PW + "@orcl as sysdba'",
        'sqlplus -s "scott/' + _PW + '@//db:1521/orcl"',
        "sqlplus -s /nolog <<EOF\nconnect scott/" + _PW + "@orcl\nEOF",
        "SQL> CONN scott/" + _PW + "\n",
        "expdp system/" + _PW + "@orcl directory=DP dumpfile=x.dmp",
        "impdp userid=system/" + _PW + "@orcl full=y",
        "rman target sys/" + _PW + "@orcl",
        "rman target / catalog rcat/" + _PW + "@rcdb",
        "rman auxiliary=sys/" + _PW + "@dup",
    ],
)
def test_oracle_connect_strings(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "See docs/guide@v2 for setup and src/main@head.",
        "connect to/from the server over TLS",
        "rman target /",
        "sqlplus /nolog",
    ],
)
def test_oracle_prose_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize("unit", ["rman target ", "connect a/", "sqlplus 'a/"])
def test_oracle_rules_stay_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])


# --- R4: net use / net user ----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "net use Z: \\\\srv\\share /user:CORP\\bob " + _PW,
        "NET USE Z: \\\\srv\\share " + _PW + " /USER:CORP\\bob",
        "net use * \\\\srv\\share " + _PW,
        "net user bob " + _PW + " /add",
        "net user bob " + _PW,
    ],
)
def test_net_use_and_net_user(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "net use Z: \\\\srv\\share /user:CORP\\bob *",
        "net use Z: \\\\srv\\share /delete",
        "net user bob /delete",
        "net user bob *",
        "The net user command lists accounts",
    ],
)
def test_net_use_prompt_and_delete_stay(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize("unit", ["net use \\\\a /user:b ", "net user a "])
def test_net_rules_stay_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])


# --- R5: code auth pairs with a variable user or an auth class -----------------------------


@pytest.mark.parametrize(
    "text",
    [
        'server.login(sender_email, "' + _PW + '")',
        "smtp.login(self.user, '" + _PW + "')",
        'requests.get(url, auth=(user, "' + _PW + '"))',
        'requests.get(url, auth=HTTPBasicAuth("bob", "' + _PW + '"))',
        'HTTPDigestAuth("bob", "' + _PW + '")',
        'aiohttp.BasicAuth("bob", "' + _PW + '")',
        'httpx.BasicAuth(user, password="' + _PW + '")',
    ],
)
def test_code_auth_literal_password(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "server.login(sender_email, password)",
        "auth=(user, pw)",
        'HTTPBasicAuth("bob", os.environ["PW"])',
    ],
)
def test_code_auth_variable_password_stays(text: str) -> None:
    assert _red(text) == text


def test_code_auth_stays_linear() -> None:
    unit = "BasicAuth(a.b, "
    with cpu_budget(_LINEAR):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])


# --- R6: sudo/chpasswd here-strings, sudo --stdin, attached ldapsearch -w / ipmitool -P -----


@pytest.mark.parametrize(
    "text",
    [
        "sudo -S apt-get update <<< '" + _PW + "'",
        "sudo -k -S whoami <<< " + _PW,
        "echo '" + _PW + "' | sudo --stdin apt-get update",
        "printf '" + _PW + "\\n' | sudo -S apt-get update",
        "chpasswd <<< 'bob:" + _PW + "'",
        'ldapsearch -x -D "cn=admin,dc=ex" -w' + _PW + " -b dc=ex",
        "ipmitool -I lanplus -H 10.0.0.5 -U admin -P" + _PW + " power status",
    ],
)
def test_stdin_and_attached_passwords(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "sudo -S apt-get update",
        "sudo -s",
        "cat <<< hello",
        "pseudo -S x <<< hello",
        "echo hello | sudo tee /etc/motd",
        "ldapsearch -x -W -b dc=ex",
        "ipmitool -I lanplus -H host -E power status",
    ],
)
def test_stdin_forms_without_password_stay(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "sudo -S a ",
        "sudo -a b ",
        "<<< ",
        "chpasswd ",
        "printf a | sudo ",
        "ldapsearch -w",
        "ipmitool -P",
    ],
)
def test_stdin_rules_stay_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])


# --- R7: JWK private members with unquoted keys or the value on the next line ---------------

_D = base64.urlsafe_b64encode(bytes(range(7, 71))).decode().rstrip("=")


@pytest.mark.parametrize(
    "text",
    [
        "const key = {kty: 'RSA', n: 'abc', e: 'AQAB', d: '" + _D + "'};",
        "{kty: RSA, n: abc, e: AQAB, d: " + _D + "}",
        "{kty: 'RSA', n: 'abc', qi: '" + _D + "'}",
        "{kty: oct,\n  k: " + _D + "}",
        '{\n  "kty": "EC",\n  "d":\n    "' + _D + '"\n}',
    ],
)
def test_jwk_unquoted_and_next_line(text: str) -> None:
    assert _D not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "{n: abc, d: " + _D + "}",
        "opts = {mode: fast, d: " + _D + "}",
        '{\n  "d":\n    "' + _D + '"\n}',
    ],
)
def test_jwk_member_without_kty_stays(text: str) -> None:
    assert _D in _red(text)


@pytest.mark.parametrize("unit", ["{d:", ",\n d:\n ", "kty: RSA, d: ", ", k:"])
def test_jwk_rule_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000], raw=True)


# --- P1: tokens hidden by percent-escapes ---------------------------------------------------

_GH_BODY = "a1B2c3D4e5F6g7H8" + "i9J0k1L2m3N4o5P6q7R8"


@pytest.mark.parametrize(
    "text",
    [
        "token gh%70_" + _GH_BODY,
        "ghp%5F" + _GH_BODY,
        "x gh%70%5f" + _GH_BODY + " y",
        "[open](https://corp.example/s?q=gh%70_" + _GH_BODY + ")",
        "gh" + "p_" + _GH_BODY + " and gh%70_" + _GH_BODY,
    ],
)
def test_percent_escaped_token(text: str) -> None:
    out = _red(text)
    assert _GH_BODY not in out and "%70" not in out and "%5" not in out, out
    assert out.count("[REDACTED:github_token]") == text.count(_GH_BODY)


@pytest.mark.parametrize(
    "text", ["100% done", "https://ex.com/a%20b?q=%41%42", "50%2 off", "%%%", "a %zz b"]
)
def test_percent_text_without_secret_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize("unit", ["%41", "%", "%2", "gh%70_"])
def test_percent_view_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR_SLOW):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000], raw=True)


def test_fully_encoded_token_far_into_text() -> None:
    hidden = "".join(f"%{ord(c):02x}" for c in "gh" + "p_") + _GH_BODY
    text = "x = 1\n" * 10_000 + "url " + hidden + " end\n" + "y = 2\n" * 10_000
    out = _red(text)
    assert _GH_BODY not in out and out.count("[REDACTED:github_token]") == 1


def _cpu(text: str) -> float:
    best = float("inf")
    for _ in range(3):
        start = time.thread_time()
        find_sensitive(text, max_scan_chars=len(text))
        best = min(best, time.thread_time() - start)
    return best


def test_ordinary_url_escapes_cost_no_second_scan() -> None:
    code = "def f(a, b):\n    return a.get('k') or b  # see docs\n" * 600
    third = len(code) // 3
    escaped = code[:third] + " /a%20b " + code[third : 2 * third] + " c%2Fd%3A " + code[2 * third :]
    plain_cost, escaped_cost = _cpu(code), _cpu(escaped)
    assert escaped_cost < 1.5 * plain_cost + 0.02, (plain_cost, escaped_cost)


def test_many_suspicious_escapes_stay_linear() -> None:
    with cpu_budget(_LINEAR):
        redact_text("%41" * (190_000 // 3), raw=True)


@pytest.mark.parametrize("text", ["gh%2570_" + _GH_BODY, "x gh%2570%255F" + _GH_BODY + " y"])
def test_double_encoded_token(text: str) -> None:
    out = _red(text)
    assert _GH_BODY not in out and "%25" not in out, out
    assert out.count("[REDACTED:github_token]") == 1


@pytest.mark.parametrize("text", ["100%25 done", "rate 100%25, q=%2541%2542", "50%2525 off"])
def test_double_encoded_text_without_secret_stays(text: str) -> None:
    assert _red(text) == text


def test_double_encoded_escapes_stay_linear() -> None:
    with cpu_budget(_LINEAR):
        redact_text("%2541" * (190_000 // 5), raw=True)


def _adversarial(unit: str) -> str:
    return (unit * (190_000 // len(unit) + 1))[:190_000]


# --- X3: Oracle CONNECT needs @db, "as sysdba" or a SQL> prompt ------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "connect scott/" + _PW + "@orcl",
        "SQL> connect scott/" + _PW,
        'SQL> connect scott/"' + _PW + '"@orcl',
        "echo 'connect scott/" + _PW + "@orcl' | sqlplus /nolog",
        "connect sys/" + _PW + " as sysdba",
        # Same shape as "Connect users/groups@corp easily", which therefore stays redacted.
        "connect scott/" + _PW + "@orcl easily",
    ],
)
def test_x3_connect_redacted(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "connect input/output",
        "Connect client/server",
        "CONNECT read/write;",
        "connect input/output as needed",
    ],
)
def test_x3_connect_prose_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    ["connect a/b ", "\nconnect a/b", "SQL> connect a/", "echo 'connect a/b as ", 'connect a/"b" '],
)
def test_x3_connect_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- X2 R3: Oracle tool variants ------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "SQLPLUS scott/" + _PW + "@db",
        "RMAN TARGET sys/" + _PW + "@orcl",
        "rman TARGET=sys/" + _PW,
        'rman target "sys/' + _PW + '@orcl"',
        "sqlldr control=x.ctl userid=scott/" + _PW,
        "exp scott/" + _PW + "@db file=x.dmp",
        "imp scott/" + _PW + "@db full=y",
        "cd /tmp; exp scott/" + _PW + "@db",
        "$ imp scott/" + _PW,
        "dgmgrl sys/" + _PW + "@prim",
        "DGMGRL -silent sys/" + _PW + "@prim",
    ],
)
def test_x2_r3_oracle_tools_redacted(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "The exp tool/utility is legacy and imp in/out too.",
        "we use exp and/or imp",
        "rman TARGET /",
        "sqlldr control=x.ctl log=a/b",
    ],
)
def test_x2_r3_oracle_prose_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    ["sqlldr userid", "sqlldr a userid=", "\nexp a/", ";imp ", 'RMAN TARGET "', "DGMGRL -s "],
)
def test_x2_r3_oracle_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- X2 R4: net use / net user variants -----------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        'net use Z: "\\\\srv\\share" /user:bob ' + _PW,
        "net.exe use Z: \\\\srv\\share /user:bob " + _PW,
        "net use Z: \\\\srv\\share /savecred /user:bob " + _PW,
        "net use Z: \\\\srv\\share /persistent:yes /user:bob " + _PW,
        "net use Z: \\\\srv\\share /u:bob " + _PW,
        "net use Z: https://srv/dav /user:bob " + _PW,
        'net user "bob smith" ' + _PW + " /add",
        "net user /add bob " + _PW,
        "net.exe user bob " + _PW,
    ],
)
def test_x2_r4_net_variants_redacted(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        'net use Z: "\\\\srv\\share" /user:bob *',
        "net use Z: \\\\srv\\share /savecred /user:bob *",
        "net use Z: https://srv/dav /delete",
        "net.exe use Z: \\\\srv\\share /d",
        'net user "bob smith" *',
        "net user /add bob *",
        "net.exe user bob /delete",
    ],
)
def test_x2_r4_net_prompt_and_delete_stay(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "net use \\\\a /b ",
        'net use "\\\\a" ',
        "net use https://a ",
        'net user "a" ',
        "net user /add a ",
    ],
)
def test_x2_r4_net_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- X2 R5: code auth literal prefixes, line breaks, call/subscript users -------------------


@pytest.mark.parametrize(
    "text",
    [
        "HTTPBasicAuth(u, f'" + _PW + "')",
        "HTTPBasicAuth(u, r'" + _PW + "')",
        "HTTPBasicAuth(u, b'" + _PW + "')",
        "HTTPBasicAuth(u, rb'" + _PW + "')",
        "auth=('bob',\n '" + _PW + "')",
        "auth=(\n    'bob',\n    '" + _PW + "',\n)",
        "smtp.login(get_user(), '" + _PW + "')",
        "smtp.login( cfg['user'], \"" + _PW + '" )',
    ],
)
def test_x2_r5_code_auth_redacted(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "HTTPBasicAuth(u, f'{pw}')",
        "smtp.login(get_user(), pw)",
        "smtp.login( cfg['user'], cfg['pw'] )",
        "auth=('bob',\n pw)",
    ],
)
def test_x2_r5_code_auth_variable_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "BasicAuth(a(",
        "BasicAuth(a[",
        ".login(\n",
        "auth=(a,\n",
        "BasicAuth(a, f",
        "BasicAuth(a(b), ",
    ],
)
def test_x2_r5_code_auth_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- X2 R6: sudo -S clusters, printf formats, ldapsearch/ipmitool clusters and quotes --------


@pytest.mark.parametrize(
    "text",
    [
        "sudo -Sk id <<< " + _PW,
        "sudo -kS id <<< '" + _PW + "'",
        "printf '%s\\n' '" + _PW + "' | sudo -S id",
        "ldapsearch -xw" + _PW + " -b dc=ex",
        'ldapsearch -x -w"' + _PW + '" -b dc=ex',
        "ipmitool -H h -U admin -P'" + _PW + "' power status",
    ],
)
def test_x2_r6_stdin_and_cluster_redacted(text: str) -> None:
    assert _PW not in _red(text)


def test_x2_r6_printf_format_kept() -> None:
    out = _red("printf '%s\\n' '" + _PW + "' | sudo -S id")
    assert "printf '%s\\n' " in out and _PW not in out


@pytest.mark.parametrize(
    "text",
    [
        "sudo -sk id <<< hello",
        "printf '%s\\n' | sudo tee /etc/motd",
        "ldapsearch -xW -b dc=ex",
        "ldapsearch -x -W -b dc=www",
        "ipmitool -I lanplus -H host -E power status",
    ],
)
def test_x2_r6_without_password_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "sudo -Sk a ",
        "printf '%s' ",
        "printf '%' | sudo ",
        "ldapsearch -xx",
        'ldapsearch -w"',
        "ipmitool -P'",
    ],
)
def test_x2_r6_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- Y1/Y2: percent-escaped long tokens crossing the decoded window's edge ------------------


def _b64url(n: int) -> str:
    raw = bytes((i * 37 + 11) % 256 for i in range(n))
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(total: int) -> str:
    head = "ey" + "J" + "hbGciOiJIUzI1NiJ9"
    sig = _b64url(32)
    body = "ey" + "J" + _b64url(total)[: total - len(head) - len(sig) - 5]
    return head + "." + body + "." + sig


def _no_chunk(secret: str, out: str) -> None:
    for i in range(0, len(secret) - 8, 8):
        assert secret[i : i + 8] not in out, out


@pytest.mark.parametrize("n", [1443, 2109])
def test_pct_long_jwt_first_char_escaped(n: int) -> None:
    payload = _jwt(n)[4:]
    out = _red("token ey" + "J%68" + payload + " ok")
    assert out.endswith(" ok") and "%68" not in out, out
    _no_chunk(payload, out)


def test_pct_escape_near_jwt_end() -> None:
    jwt = _jwt(1443)
    k = len(jwt) - 3
    out = _red("token " + jwt[:k] + "%" + format(ord(jwt[k]), "02X") + jwt[k + 1 :] + " ok")
    assert "%" not in out and not out.endswith(jwt[-2:] + " ok"), out
    _no_chunk(jwt, out)


def test_pct_long_bearer_split_by_escape() -> None:
    out = _red("Authorization: " + "Bea" + "rer " + "a" * 1300 + "%41" + "b" * 1300)
    assert "%41" not in out and "b" * 8 not in out and "a" * 8 not in out, out


def test_pct_long_token_run_is_linear() -> None:
    with cpu_budget(_LINEAR_SLOW):
        redact_text(("A" * 500 + "%41") * (190_000 // 503), raw=True)
