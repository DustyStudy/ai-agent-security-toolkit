"""Regressions for the lane-A pass-3 redaction review: JSON and HTML escapes, positional
passwords in DB, LDAP, FTP, mail and Redis calls, PowerShell credentials, and base64 values in a
Kubernetes Secret."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware.redact import find_sensitive, redact_text
from tests.timing import cpu_budget

# CPU budgets for a 190k-char adversarial scan, ~2x the measured time.
_LINEAR = 3
# The escape-decoded pass: ~3s measured at most.
_ESC_BUDGET = 4

# Built at runtime so no secret-shaped literal sits in the repo.
_S = "Zq9v" + "Tmx4" + "Kp7w" + "Rb2N"
_GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6" + "QrSt"
_PWK = "pass" + "word"
_AMP = chr(38)
_Q = _AMP + "quot;"


def _plain(text: str) -> str:
    return redact_text(text)[0]


def _red(text: str) -> str:
    return redact_text(text, raw=True)[0]


def _adversarial(unit: str) -> str:
    return (unit * (190_000 // len(unit) + 1))[:190_000]


def _cpu(text: str) -> float:
    # Per-scan thread CPU, best of 3. Windows' thread clock ticks every 15.6 ms, so repeat
    # until the total reads >= 100 ms: a lone scan read 0 and 2 ticks and failed the ratio.
    def took(times: int) -> float:
        start = time.thread_time()
        for _ in range(times):
            find_sensitive(text, max_scan_chars=len(text))
        return time.thread_time() - start

    times = 1
    while took(times) < 0.1 and times < 1 << 10:
        times *= 2
    return min(took(times) for _ in range(3)) / times


# --- P3-1: JSON string escapes and HTML character references ---------------------------------


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ('{"\\u0070assword":"' + _S + '"}', _S),
        ('{"\\u0070\\u0061ssword": "' + _S + '"}', _S),
        ("{" + _Q + _PWK + _Q + ":" + _Q + _S + _Q + "}", _S),
        ("{" + _AMP + "#34;" + _PWK + _AMP + "#x22;: " + _AMP + "#34;" + _S + _AMP + "#34;}", _S),
        ('{\\"' + _PWK + '\\":\\"' + _S + '\\"}', _S),
        ('"x": "' + _GH.replace("_", "\\u005f") + '"', _GH[4:]),
        ('"x": "' + _GH.replace("_", "\\u005F") + '"', _GH[4:]),
        (_GH.replace("_", _AMP + "#95;"), _GH[4:]),
        (_GH.replace("_", _AMP + "#x5f;"), _GH[4:]),
        ('\\ud83d\\ude00 {"\\u0070assword":"' + _S + '"}', _S),
    ],
)
def test_p3_1_escaped_credential_redacted(text: str, value: str) -> None:
    assert value not in _red(text)
    assert value not in _plain(text)  # the default call decodes escapes too


@pytest.mark.parametrize(
    "text",
    [
        '{"msg": "caf\\u00e9 \\"ok\\" a\\/b c\\\\d"}',
        "Tom "
        + _AMP
        + "amp; Jerry "
        + _AMP
        + "lt;3 "
        + _AMP
        + "#169; 2024 "
        + _AMP
        + "quot;hi"
        + _Q,
        '{"name": "\\ud83d\\ude00", "lone": "\\ud800x"}',
        "C:\\\\Users\\\\bob\\\\" + _PWK + "s.txt",
    ],
)
def test_p3_1_ordinary_escapes_stay(text: str) -> None:
    assert _red(text) == text


def test_p3_1_plain_text_costs_no_second_scan() -> None:
    code = "def f(a, b):\n    return a.get('k') or b  # see docs\n" * 600
    plain_cost = _cpu(code)
    assert _cpu(code + " ok") < 1.5 * plain_cost + 0.02


@pytest.mark.parametrize(
    "unit",
    [
        "\\u0070",
        '\\"' + _PWK + '\\":\\"',
        _Q + _PWK + _Q + ":",
        _AMP + "#95;token ",
        "\\ud83d\\ude00x",
        "\\\\\\\\" * 20 + " ",
    ],
)
def test_p3_1_escapes_stay_linear(unit: str) -> None:
    with cpu_budget(_ESC_BUDGET):
        redact_text(_adversarial(unit), raw=True)


# --- P3-2/3: positional passwords after variable arguments, LDAP, FTP and Redis --------------


@pytest.mark.parametrize(
    "text",
    [
        "pymysql.connect(HOST, USER, '" + _S + "', 'db')",
        'MySQLdb.connect(cfg.host, cfg.user, "' + _S + '")',
        "oracledb.connect(user, '" + _S + "', dsn)",
        "cx_Oracle.connect(settings.DB_USER, '" + _S + "', dsn)",
        "conn.simple_bind_s('cn=admin,dc=x', '" + _S + "')",
        "l.bind_s(dn, '" + _S + "', ldap.AUTH_SIMPLE)",
        "Connection(server, 'cn=admin,dc=x', '" + _S + "', auto_bind=True)",
        "Connection(server, bind_dn, '" + _S + "')",
        "ldap3.Connection(s, u, '" + _S + "')",
        "Connection(server, user=dn, " + _PWK + "='" + _S + "')",
        "ftp = ftplib.FTP('h', 'user', '" + _S + "')",
        "ftplib.FTP_TLS(host, user, '" + _S + "')",
        "ftp.login(user, '" + _S + "')",
        "r = redis.Redis('h', 6379, 0, '" + _S + "')",
        "redis.StrictRedis(host, port, 0, '" + _S + "')",
    ],
)
def test_p3_2_positional_password_redacted(text: str) -> None:
    assert _S not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "pymysql.connect(HOST, USER, PASSWORD, 'db')",
        "oracledb.connect(user, pw, dsn)",
        "conn.bind_s(dn, pw)",
        "Connection(host, port, 'label')",
        "db.Connection(a, 'cn=x', 'label')",
        "redis.Redis(host, port, 0, pw)",
        "ftplib.FTP(host)",
    ],
)
def test_p3_2_non_literal_password_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "pymysql.connect(a, ",
        "x.simple_bind_s(a, ",
        "Connection(s, 'cn=",
        "redis.Redis(a, 1, 2, ",
        "ftplib.FTP(" + "a" * 120 + ", ",
    ],
)
def test_p3_2_positional_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- P3-4: PowerShell ConvertTo-SecureString('x') and NetworkCredential('u', 'x') -----------


@pytest.mark.parametrize(
    "text",
    [
        "ConvertTo-SecureString('" + _S + "') -AsPlainText -Force",
        "ConvertTo-SecureString(-AsPlainText '" + _S + "')",
        'ConvertTo-SecureString ("' + _S + '")',
        "(New-Object System.Net.NetworkCredential('u', '" + _S + "')).SecurePassword",
        "[System.Net.NetworkCredential]::new('u','" + _S + "')",
        'new NetworkCredential($user, "' + _S + '")',
    ],
)
def test_p3_4_powershell_credential_redacted(text: str) -> None:
    assert _S not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "ConvertTo-SecureString($pw) -AsPlainText -Force",
        "ConvertTo-SecureString (Get-Content f)",
        "New-Object System.Net.NetworkCredential($u, $p)",
        "[System.Net.NetworkCredential]::new()",
    ],
)
def test_p3_4_powershell_variable_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    ["ConvertTo-SecureString(", "ConvertTo-SecureString( -AsP ", "NetworkCredential]::new(a, "],
)
def test_p3_4_powershell_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)


# --- P3-1 scope: the gateway still blocks an escaped secret rather than redacting it -----------


@pytest.mark.parametrize(
    "content",
    [
        '{"\\u0070assword":"' + _S + '"}',
        "{" + _Q + _PWK + _Q + ":" + _Q + _S + _Q + "}",
    ],
    ids=["u_escaped_key", "html_quot_json"],
)
def test_p3_1_gateway_blocks_or_redacts_escaped_secret(tmp_path, content: str) -> None:
    """A \\u-escaped secret still blocks (the gateway decodes JSON escapes itself); an
    HTML-escaped one, which the gateway reads as written, is redacted before it leaves."""
    import copy
    import json

    from .test_gateway import call
    from .test_gateway_outbound import _tool_call, app_for

    app, up, _ = app_for(tmp_path, "redact")
    body = {
        "model": "local",
        "messages": [
            {"role": "user", "content": "check the config"},
            {"role": "assistant", "content": None, "tool_calls": [_tool_call('{"q": "cfg"}')]},
            {"role": "tool", "tool_call_id": "c1", "content": content},
        ],
    }
    status, _ = call(app, body=copy.deepcopy(body))
    if "\\u" in content:
        assert status == 400 and up.requests == []
    else:
        assert status == 200 and _S not in json.dumps(up.requests)


# --- Review 2, item 1: HTML references as a browser decodes them -------------------------------


def _first_p(ref: str) -> str:
    """_GH with its "p" written as ``ref``."""
    return _GH.replace("p", ref, 1)


@pytest.mark.parametrize(
    "text",
    [
        _first_p(_AMP + "#112"),  # no ";" before a non-digit
        _first_p(_AMP + "#x70"),
        _first_p(_AMP + "#00000112;"),  # leading zeros past 7 digits
        _first_p(_AMP + "#x0000070;"),
        _GH.replace("_", _AMP + "lowbar;"),
        _GH.replace("_", _AMP + "UnderBar;"),
        _first_p(_AMP + "amp;#112;"),  # double-encoded
        _first_p(_AMP + "AMP;#x70;"),
    ],
)
def test_r2_1_html_forms_decoded(text: str) -> None:
    out = _red(text)
    assert _GH[6:] not in out
    assert _GH[6:] not in _plain(text)
    assert "[REDACTED:" in out and out.endswith("]")  # the whole encoded span, nothing left


@pytest.mark.parametrize(
    "text",
    [
        "AT" + _AMP + "T and a" + _AMP + "b",
        "a" + _AMP + "nbsp;b " + _AMP + "nbsp " + _AMP + "period; " + _AMP + "colon;",
        "https://x.example/?a=1" + _AMP + "id=12" + _AMP + "#12",
        "x" + _AMP + "#1234567890 " + _AMP + "#00000000000000 " + _AMP + "#x",
        _AMP + "amp;amp; " + _AMP + "amp;lt;b" + _AMP + "amp;gt; " + _AMP + "amp;#169;",
        "Ben" + _AMP + "amp;Jerry" + _AMP + "#39;s " + _AMP + "commat;home " + _AMP + "num;1",
    ],
)
def test_r2_1_ordinary_html_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        _AMP + "#112",
        _AMP + "#" + "0" * 40 + "112;",
        _AMP + "amp;#112;",
        _AMP + "amp;" * 3,
        _AMP + "lowbar;x",
    ],
)
def test_r2_1_html_forms_stay_linear(unit: str) -> None:
    with cpu_budget(_ESC_BUDGET):
        redact_text(_adversarial(unit), raw=True)


# --- Review 2, item 2: a JSON escape whose backslash is escaped too -----------------------------


@pytest.mark.parametrize(
    "text",
    [
        _first_p("\\\\u0070"),
        '{"x": "' + _GH.replace("_", "\\\\u005f") + '"}',
        '{\\"\\\\u0070assword\\": \\"' + _S + '\\"}',
    ],
)
def test_r2_2_double_json_escape_decoded(text: str) -> None:
    assert _GH[6:] not in _red(text) and _S not in _red(text)
    assert _GH[6:] not in _plain(text) and _S not in _plain(text)


@pytest.mark.parametrize(
    "text",
    [
        "C:\\\\\\\\Users\\\\\\\\bob\\\\\\\\new " + _PWK + "s.txt",
        '{"msg": "caf\\\\u00e9 a\\\\\\\\ub \\\\uZZZZ"}',
    ],
)
def test_r2_2_double_escaped_text_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize("unit", ["\\\\u0070", "x\\\\u0070", "\\\\u005c"])
def test_r2_2_double_escape_stays_linear(unit: str) -> None:
    with cpu_budget(_ESC_BUDGET):
        redact_text(_adversarial(unit), raw=True)


# --- Review 2, item 3: positional passwords as f-strings, after calls and subscripts -----------


@pytest.mark.parametrize(
    "text",
    [
        'FTP("h","u",f"' + _S + '")',
        'conn.simple_bind_s(dn, f"' + _S + '")',
        "pymysql.connect(h, u, f'" + _S + "')",
        'oracledb.connect(u, rf"' + _S + '", dsn)',
        'FTP(os.environ["H"],"u","' + _S + '")',
        'pymysql.connect(cfg["h"],cfg["u"],"' + _S + '")',
        'pymysql.connect(cfg.get("h"), get_user(), "' + _S + '")',
        'Redis("h",6379,-1,"' + _S + '")',
        'ldap3.Connection(Server("h"), u, "' + _S + '")',
    ],
)
def test_r2_3_positional_password_redacted(text: str) -> None:
    assert _S not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        'FTP("h","u",f"{pw}")',
        'conn.simple_bind_s(dn, f"{secret}")',
        'pymysql.connect(cfg["h"], cfg["u"], cfg["p"])',
        'FTP(os.environ["H"], user, os.environ["P"])',
        'Redis("h", 6379, -1, pw)',
        # Calls as arguments do not widen the bare Connection / .bind_s rules (whose plain
        # forms, Connection(widget,"role=admin","Label"), are known false positives).
        'Connection(get_widget(), "role=admin", "Label")',
        'sock.bind_s(addrs[0], "eth0-backup-link")',
        'new NetworkCredential(get_user(), "Display Name")',
    ],
)
def test_r2_3_non_literal_password_stays(text: str) -> None:
    assert _red(text) == text


@pytest.mark.parametrize(
    "unit",
    [
        "FTP(a[",
        "FTP(a(" + "b" * 130,
        "pymysql.connect(a[x], ",
        "Redis(-1, -",
        'FTP(os.environ["H"], f',
    ],
)
def test_r2_3_positional_stays_linear(unit: str) -> None:
    with cpu_budget(_LINEAR):
        redact_text(_adversarial(unit), raw=True)
