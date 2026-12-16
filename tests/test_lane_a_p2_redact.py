"""Regressions for the lane-A pass-2 redaction review: URL-encoded credentials, f-string call
keywords, ConvertTo-SecureString flag order, positional DB passwords and multi-credential rman."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware.redact import find_sensitive, redact_text
from tests.timing import cpu_budget

# A 190k-char scan runs every rule: see _LINEAR in tests/test_lane_a_redact.py.
_LINEAR = 8
# The percent-decoded pass on top of the plain one.
_LINEAR_SLOW = 12

# Built at runtime so no secret-shaped literal sits in the repo.
_V = "Zq" + "9vT" + "mx4" + "Lp"
_OPQ = "Zq8" + "x" + "Kp2LmN7vRt4WsY9bHc3Jd6Fg"
_VAL = "Hun" + "ter2Sec" + "retPw9"
_AK = "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCY" + "EXAMPLEKEY12"
_PWK = "pass" + "word"
_AKK = "aws_" + "secret_access" + "_key"
_APK = "api" + "_key"
_AUTH = "Author" + "ization"
_BEA = "Bea" + "rer"
_PEM_BODY = "MIIEowIBAAKCAQEA" + "q" * 48 + "\n" + ("Ab3dEf/h" * 8 + "\n") * 6
_PEM = "-----BEGIN RSA PRIV" + "ATE KEY-----\n" + _PEM_BODY + "-----END RSA PRIV" + "ATE KEY-----"


def _red(text: str) -> str:
    return redact_text(text, raw=True)[0]


def _enc(s: str, chars: str) -> str:
    return "".join(f"%{ord(c):02X}" if c in chars else c for c in s)


def _adversarial(unit: str) -> str:
    return (unit * (190_000 // len(unit) + 1))[:190_000]


# --- P2-1: ordinary URL encoding next to a credential keyword --------------------------------


def _lower_hex(s: str) -> str:
    return s.replace("%7B", "%7b").replace("%7D", "%7d").replace("%3A", "%3a")


@pytest.mark.parametrize(
    ("text", "value"),
    [
        (_AUTH + ":%20" + _BEA + "%20" + _OPQ, _OPQ),
        (_AUTH + "%3A%20" + _BEA + "%20" + _OPQ, _OPQ),
        ("https://x/p?h=" + _AUTH + "%3A%20" + _BEA + "%20" + _OPQ + "&a=1", _OPQ),
        ("X-Api-Key%3A%20" + _OPQ, _OPQ),
        ("body=%7B%22" + _PWK + "%22%3A%22" + _VAL + "%22%7D", _VAL),
        ("body=" + _lower_hex("%7B%22" + _PWK + "%22%3A%22" + _VAL + "%22%7D"), _VAL),
        ("%7B%22" + _PWK + "%22%3A%20%22" + _VAL + "%22%7D", _VAL),
        ("%7B%22" + _APK + "%22%3A%22" + _OPQ + "%22%7D", _OPQ),
        (_AKK + "=" + _AK.replace("/", "%2F"), _AK.split("/")[1]),
        (_AKK + "%3D" + _AK.replace("/", "%2F"), _AK.split("/")[1]),
        ("%7B%22" + _AKK + "%22%3A%22" + _AK.replace("/", "%2F") + "%22%7D", _AK.split("/")[1]),
        ("cfg=db%3A%0A%20%20" + _PWK + "%3A%20" + _VAL, _VAL),
        ("k=" + _enc(_PEM, " \n/"), "Ab3dEf"),
    ],
)
def test_p2_1_url_encoded_credential_redacted(text: str, value: str) -> None:
    assert value not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "see https://example.com/a%20b/c%2Fd?q=hello%20world",
        "the token%20bucket algorithm limits rate",
        "path=%2Fhome%2Fuser%2Fsecrets%20dir",
    ],
)
def test_p2_1_ordinary_encoded_text_stays(text: str) -> None:
    assert _red(text) == text


def _cpu(text: str) -> float:
    best = float("inf")
    for _ in range(3):
        start = time.thread_time()
        find_sensitive(text, max_scan_chars=len(text))
        best = min(best, time.thread_time() - start)
    return best


def test_p2_1_ordinary_url_escapes_cost_no_second_scan() -> None:
    code = "def f(a, b):\n    return a.get('k') or b  # see docs\n" * 600
    third = len(code) // 3
    escaped = code[:third] + " /a%20b " + code[third : 2 * third] + " c%2Fd%3A " + code[2 * third :]
    plain_cost, escaped_cost = _cpu(code), _cpu(escaped)
    assert escaped_cost < 1.5 * plain_cost + 0.02, (plain_cost, escaped_cost)


@pytest.mark.parametrize(
    "unit",
    [
        _PWK + "%3D",
        "token%20",
        _BEA + "%20x ",
        "%7B%22" + _APK + "%22%3A%22",
        "-----BEGIN%20",
        "%20" * 30 + "secret",
    ],
)
def test_p2_1_keyword_escapes_stay_linear(unit: str) -> None:
    with cpu_budget(_LINEAR_SLOW):
        redact_text(_adversarial(unit), raw=True)


# --- P2-R1: an f-string as a call keyword's value ---------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "psycopg2.connect(host='h', user='u', password=f'" + _V + "')",
        "psycopg2.connect(host='h', user='u', password=f\"" + _V + '")',
        "(password=f'" + _V + "')",
        "connect(password=F'" + _V + "')",
        "connect(password=fr'" + _V + "')",
        "connect(password=Rf'" + _V + "')",
        "connect(password=rb'" + _V + "')",
        "password=f'" + _V + "'",
    ],
)
def test_p2_r1_fstring_keyword_redacted(text: str) -> None:
    assert _V not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "connect(password=f'{pw}')",
        'connect(password=f"{pw}")',
        "password=f'{pw}'",
        "f(password=f'{a}{b}')",
        "x = f'{password}'",
        'token = f"Bearer {access_token}"',
        "connect(password=f'pre{pw}')",
    ],
)
def test_p2_r1_interpolation_only_stays(text: str) -> None:
    assert _red(text) == text


# A replacement field anywhere no longer hides the literal text around it.
@pytest.mark.parametrize(
    "text",
    [
        "connect(password=f'" + _V + "Q7r{x}')",
        'connect(password=f"' + _V + 'Q7r{sfx}")',
        "connect(password=rf'" + _V + "Q7r{x}')",
        'connect(password=f\'{""}' + _V + "Q7r')",
        "connect(password=f'" + _V + "Q7r{{')",
        "connect(password=f'{a:{w}}" + _V + "Q7r')",
        'connect(password=f"""' + _V + 'Q7r""")',
        "connect(password=f'''" + _V + "Q7r''')",
        "password = f'''" + _V + "Q7r{x}'''",
        "psycopg2.connect(host='h', password=f'" + _V + "Q7r{suffix}')",
        "smtp.login('u', f'{\"\"}" + _V + "Q7r')",
        "connect(password=f'" + _V + "Q7r" + "x" * 5000 + "')",
    ],
)
def test_p2_r1_fstring_literal_text_redacted(text: str) -> None:
    assert _V not in _red(text), _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "connect(password=f'{user}:{pw}')",
        "connect(password=f'{host}:{port}/{db}')",
        "connect(password=f'pw-{n}')",
        "smtp.login('u', f'{pw}')",
        "connect(password=f'''{pw}''')",
        "connect(password=f'{{{pw}}}')",
    ],
)
def test_p2_r1_fstring_short_literal_text_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "password=f'",
        "(password=f",
        "password=fr'{",
        "password=f'a",
        "password=f'" + "a" * 5000,
        "password=f'{x}",
        "password=f'a{",
        "password=f'''{",
        "password=f'{{a",
    ],
)
def test_p2_r1_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- P2-R3: ConvertTo-SecureString flags in any order before the value ------------------------

_CTS = "ConvertTo-" + "SecureString"


@pytest.mark.parametrize(
    "text",
    [
        _CTS + " -AsPlainText '" + _V + "' -Force",
        _CTS + " -AsPlainText -Force '" + _V + "'",
        _CTS + " -AsPlainText -Force -String '" + _V + "'",
        _CTS + " -AsPlainText -Force -String " + _V,
        _CTS + " -Force -AsPlainText " + _V,
        _CTS + ' -AsPlainText -String "' + _V + '" -Force',
        _CTS + " '" + _V + "' -AsPlainText -Force",
        _CTS + " -String " + _V + " -AsPlainText -Force",
        "$c = New-Object System.Management.Automation.PSCredential('bob', ("
        + _CTS
        + " -AsPlainText '"
        + _V
        + "' -Force))",
        "New-Object PSCredential 'bob', (" + _CTS + " -AsPlainText -Force '" + _V + "')",
    ],
)
def test_p2_r3_secure_string_value_redacted(text: str) -> None:
    out = _red(text)
    assert _V not in out and "-AsPlainText" in out, out


@pytest.mark.parametrize(
    "text",
    [
        _CTS + " -AsPlainText -Force $p",
        _CTS + " $env:V -AsPlainText -Force",
        _CTS + " -Force -AsPlainText -String $p",
        "$s = $p | " + _CTS + " -AsPlainText -Force",
        "Use " + _CTS + " -AsPlainText -Force",
    ],
)
def test_p2_r3_secure_string_variable_stays(text: str) -> None:
    assert _red(text) == text


_D = chr(36)


@pytest.mark.parametrize(
    "text",
    [
        _CTS + " -AsPlainText `\n -Force '" + _V + "'",
        _CTS + " `\r\n  -AsPlainText -Force '" + _V + "'",
        _CTS + " -AsPlainText -Force:" + _D + "true '" + _V + "'",
        _CTS + " -AsPlainText:" + _D + "true -Force:" + _D + "false '" + _V + "'",
        _CTS + " -AsP -Fo '" + _V + "'",
        _CTS + " -AsPlain -Force -Str '" + _V + "'",
        _CTS + " -A -F " + _V,
        _CTS + " -Force -Force -Force -AsPlainText '" + _V + "'",
        _CTS + " -AsPlainText -Force -String -Force '" + _V + "'",
        _CTS + "\t-AsPlainText\t-Force\t'" + _V + "'",
    ],
)
def test_p2_r3_secure_string_flag_forms_redacted(text: str) -> None:
    out = _red(text)
    assert _V not in out, out


@pytest.mark.parametrize(
    "text",
    [
        _CTS + " -AsP -Fo " + _D + "p",
        _CTS + " -AsPlainText `\n -Force " + _D + "p",
        _CTS + " -AsPlainText -Force:" + _D + "true " + _D + "p",
        _CTS + " -AsPlainText -Force:" + _D + "true",
        _CTS + " -Key " + _D + "k -AsPlainText",
        _CTS + " -SecureKey " + _D + "k",
    ],
)
def test_p2_r3_secure_string_flag_forms_variable_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        _CTS + " -Force ",
        _CTS + " -AsPlainText -Force -String ",
        " -Force" * 3 + " '",
        _CTS + " -Fo:" + _D + "true `\n",
        _CTS + " -A -F -St -A -F -St -A -F -St ",
    ],
)
def test_p2_r3_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- P2-R4: positional DB passwords ---------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "conn = cx_Oracle.connect('scott', '" + _V + "', 'orcl')",
        "oracledb.connect('scott', '" + _V + "', 'db:1521/orcl')",
        'oracledb.connect("scott", "' + _V + '", "orcl")',
        "cx_Oracle.connect('scott/" + _V + "@orcl')",
        "pymysql.connect('h','root','" + _V + "','db')",
        "pymysql.connect('h', 'root', '" + _V + "', 'db')",
        "MySQLdb.connect('h', 'root', '" + _V + "', 'db')",
        "mysql.connector.connect('h', 'root', '" + _V + "', 'db')",
    ],
)
def test_p2_r4_positional_db_password_redacted(text: str) -> None:
    assert _V not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "cx_Oracle.connect(user, pw, dsn)",
        "cx_Oracle.connect('scott', pw, 'orcl')",
        "oracledb.connect(dsn)",
        "cx_Oracle.connect('scott/' + pw + '@orcl')",
        "pymysql.connect('h', 'root', pw, 'db')",
        "pymysql.connect(host, user, pw, db)",
        "pymysql.connect('h', user, pw)",
    ],
)
def test_p2_r4_variables_stay(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "cx_Oracle.connect ('scott', '" + _V + "', 'orcl')",
        "oracledb.connect\t('scott/" + _V + "@orcl')",
        "pymysql.connect (host, 'root', '" + _V + "', 'db')",
        "pymysql.connect(host, 'root', '" + _V + "', 'db')",
        "MySQLdb.connect(cfg.host, 'root', '" + _V + "')",
        "mysql.connector.connect(\n    HOST,\n    'root',\n    '" + _V + "')",
    ],
)
def test_p2_r4_spaced_call_and_variable_host_redacted(text: str) -> None:
    assert _V not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "cx_Oracle.connect ('scott', pw, 'orcl')",
        "pymysql.connect (host, 'root', pw, 'db')",
        "pymysql.connect(host, 'root')",
        "pymysql.connect(get_host(), 'root', pw)",
    ],
)
def test_p2_r4_spaced_call_and_variable_host_variables_stay(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "cx_Oracle.connect('a', ",
        "cx_Oracle.connect('a/",
        "pymysql.connect('a', 'b', ",
        "pymysql.connect('a', ",
        "oracledb.connect(" + " " * 60,
        "pymysql.connect" + " " * 40 + "(",
        "pymysql.connect(a" + "b" * 60 + ", ",
        "pymysql.connect(h, 'b', ",
        "cx_Oracle.connect ('a', ",
    ],
)
def test_p2_r4_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- P2-R2: every rman credential on the line --------------------------------------------------

_V2 = "Yw" + "4kQ" + "rp7" + "Nc"


@pytest.mark.parametrize(
    "text",
    [
        "rman target sys/" + _V + "@prim auxiliary sys/" + _V2 + "@stby",
        "rman target sys/" + _V + "@prim catalog rcat/" + _V2 + "@cat",
        "RMAN TARGET sys/" + _V + " CATALOG rcat/" + _V2 + "@cat",
        "rman target sys/" + _V + "@p auxiliary sys/" + _V2 + "@s catalog r/" + _V2 + "@c",
        "rman target / auxiliary sys/" + _V2 + "@stby",
    ],
)
def test_p2_r2_every_rman_credential_redacted(text: str) -> None:
    out = _red(text)
    assert _V not in out and _V2 not in out, out


@pytest.mark.parametrize(
    "text",
    [
        "rman target / auxiliary /",
        "rman target / nocatalog",
        "the catalog items/products page",
        "auxiliary input/output lines",
    ],
)
def test_p2_r2_prose_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "rman target sys/" + _V + "@p auxiliary sys/" + _V2,
        "rman target sys/" + _V + "@p auxiliary=sys/" + _V2,
        "RMAN> connect catalog rcat/" + _V2,
        "connect auxiliary sys/" + _V2,
        "rman target sys/" + _V + "@p \\\n  auxiliary sys/" + _V2,
        "rman target sys/" + _V + "@p catalog rcat/" + _V2 + " nocatalog",
    ],
)
def test_p2_r2_rman_clause_without_db_redacted(text: str) -> None:
    out = _red(text)
    assert _V not in out and _V2 not in out, out


@pytest.mark.parametrize(
    "text",
    [
        "see catalog items/abc@v2 for detail",
        "Browse the product catalog page at /catalog/items/123@v2",
        "Use the catalog/control file metadata; auxiliary instance/database dup",
        "rman notes\nsee catalog items/abc@v2",
        "the auxiliary input/output@x lines",
    ],
)
def test_p2_r2_clause_without_rman_context_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "catalog a/",
        " auxiliary a/b",
        "catalog a/b@",
        "auxiliary=a/",
        "rman catalog a/bcde ",
        "connect auxiliary a/bcdef ",
        "catalog a/bcdef \\\n",
    ],
)
def test_p2_r2_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


@pytest.mark.parametrize("head", ["", "rman\n", "connect\n"])
def test_p2_r2_rejected_clauses_cost_their_cap_not_their_line(head: str) -> None:
    # Every clause on a long line without RMAN context was read to the line's end: quadratic.
    text = head + _adversarial("auxiliary=a/")

    def cost(t: str) -> float:
        best = float("inf")
        for _ in range(3):  # best of 3: one slow run under a parallel suite is not quadratic
            start = time.thread_time()
            redact_text(t, raw=True)
            best = min(best, time.thread_time() - start)
        return max(best, 0.05)

    small, large = cost(text[:95_000]), cost(text)
    assert large < 2.8 * small, (small, large)
