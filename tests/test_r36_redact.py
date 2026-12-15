"""Regressions for the round-36 redaction review: two quadratic blank runs (YAML block header,
mysql -p), CLI and code password forms, JWTs glued to a word, private-key armors and token
formats the DLP did not know."""

from __future__ import annotations

import pytest

from agentsec.middleware.redact import redact_text
from tests.timing import cpu_budget


def _red(text: str) -> str:
    return redact_text(text, raw=True)[0]


# --- ReDoS -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "value: " + " " * 40_000,
        "password: !x &y " + "\t" * 40_000,
        "mysql -p" + "\t" * 40_000,
        "mysqldump -p" + " " * 40_000,
        "sshpass -p" + " " * 40_000,
    ],
)
def test_long_blank_run_is_linear(text: str) -> None:
    with cpu_budget(2):
        redact_text(text, raw=True)


# --- mysqladmin password NEW after a command-start context (A3) ---------------------------

_NEW = "letmein"


@pytest.mark.parametrize(
    "text",
    [
        "RUN mysqladmin password " + _NEW,
        "    - mysqladmin password " + _NEW,
        "1. mysqladmin password " + _NEW,
        "> mysqladmin password " + _NEW,
        "root@db:~# mysqladmin password " + _NEW,
        "PS C:\\> mysqladmin password " + _NEW,
        "mysqladmin password " + _NEW + " 2>&1",
        "mysqladmin password " + _NEW + " > /dev/null",
        "mysqladmin password " + _NEW + " -u root",
        "mysqladmin password " + _NEW + " # set root pw",
        "\tmysqladmin password " + _NEW + " \\",
    ],
)
def test_mysqladmin_new_in_command_contexts(text: str) -> None:
    assert _NEW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "Run mysqladmin password first",
        "- Run mysqladmin password first",
        "- mysqladmin password NEW_PASSWORD",
        "1. mysqladmin password <new>",
        "> Use mysqladmin password first.",
    ],
)
def test_mysqladmin_prose_untouched(text: str) -> None:
    assert redact_text(text)[1] == []


# --- JWT glued to a word (A4) ---------------------------------------------------------------

_SIG = "Qm9ndXNTaWduYXR1cmVGb3JUZXN0aW5nT25seTEyMw"
_JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + _SIG


@pytest.mark.parametrize("prefix", ["", "MY_", "SESSION_", "token", "x-"])
def test_jwt_with_glued_prefix(prefix: str) -> None:
    out = _red(prefix + _JWT)
    assert _SIG not in out and out.startswith(prefix), out


def test_jwt_run_without_dots_is_linear_and_clean() -> None:
    text = ("xeyJ" * 50_000)[:200_000]
    with cpu_budget(2):
        assert redact_text(text)[1] == []


# --- private key formats (A5, H1) -----------------------------------------------------------

_B64 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0"
_D4 = "-" * 4
_PK = "PRIV" + "ATE KEY"
_BEGIN5 = "-" * 5 + "BEG" + "IN RSA " + _PK + "-" * 5
_END5 = "-" * 5 + "EN" + "D RSA " + _PK + "-" * 5


@pytest.mark.parametrize(
    "text",
    [
        _D4 + " BEG" + "IN SSH2 ENCRYPTED " + _PK + " " + _D4 + "\nComment: \"k\"\n" + _B64
        + "\n" + _D4 + " EN" + "D SSH2 ENCRYPTED " + _PK + " " + _D4,
        _D4 + " BEG" + "IN SSH2 ENCRYPTED " + _PK + " " + _D4 + "\n" + _B64,
        "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPublic-Lines: 1\nAAAA\n"
        "Private-Lines: 1\n" + _B64 + "\nPrivate-MAC: " + "ab" * 32,
        "# created: 2026-12-15\nAGE-SECRET-" + "KEY-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2,
        "    client-key-data: "
        + __import__("base64").b64encode((_BEGIN5 + "\n" + _B64 + "\n" + _END5 + "\n").encode()).decode(),
    ],
)
def test_private_key_formats(text: str) -> None:
    out = _red(text)
    assert _B64 not in out and "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY" not in out, out
    assert "client-key-data: " not in text or "LS0tLS1CRUdJTi" not in out, out


def test_kubeconfig_certificate_data_is_public() -> None:
    cert = "-" * 5 + "BEGIN CERTIFICATE" + "-" * 5 + "\n" + _B64 + "\n"
    data = __import__("base64").b64encode(cert.encode()).decode()
    assert data in _red("    client-certificate-data: " + data)


@pytest.mark.parametrize(
    "unit", ["Private-Lines: 1\n", "LS0tLS1CRUdJTi", "---- BEGIN X " + _PK + " ----"]
)
def test_key_rules_stay_linear(unit: str) -> None:
    with cpu_budget(2):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])


# --- token formats (H2) ---------------------------------------------------------------------

_R = "Xk3Lm9Qp2Rt7Vw4Yz8Ab5Cd1Ef6Gh0Ij"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("pypi-" + "AgEIcHlwaS5vcmc" + _R + _R, _R),
        ("tskey-" + "auth-" + "kAbc12CNTRL-" + _R, _R),
        ('{"kty":"RSA","e":"AQAB","n":"abc","d":"' + _R + _R + '"}', _R),
        ('{"d":"' + _R + '","crv":"Ed25519","kty":"OKP"}', _R),
        ("admin:$apr1$" + "abcdefgh$" + _R[:22], _R[:22]),
        ("root:$6$" + "saltsalt$" + (_R * 3)[:86] + ":19000:0:99999:7:::", _R[:30]),
        ("$2b$12$" + (_R * 2)[:53], _R[:30]),
        ("u:$y$j9T$" + "abcdefgh$" + (_R * 2)[:43], _R[:30]),
    ],
)
def test_token_formats(text: str, secret: str) -> None:
    assert secret not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "Upload with a pypi- token from your account settings.",
        "tskey-auth- keys expire after 90 days",
        '{"d": "' + _R + '", "name": "not a jwk"}',
        "shadow hashes look like $6$salt$hash",
    ],
)
def test_token_format_lookalikes_untouched(text: str) -> None:
    assert redact_text(text)[1] == []


# --- CLI and code password forms (A6, d-f4) -------------------------------------------------

_PW = "Tr0ub4dor9"


@pytest.mark.parametrize(
    "text",
    [
        "mongosh -u admin -p " + _PW + " mongodb://db/admin",
        "mongo -u admin -p " + _PW,
        "ldapsearch -x -D cn=admin,dc=corp -w " + _PW + " -H ldap://dc",
        "ipmitool -I lanplus -H bmc -U admin -P " + _PW + " power status",
        "psexec \\\\host -u admin -p " + _PW + " cmd",
        "openssl enc -aes-256-cbc -k " + _PW + " -in f",
        "sqlplus scott/" + _PW + "@orcl",
        "xfreerdp /v:host /u:admin /p:" + _PW,
        "zip -P " + _PW + " out.zip f",
        "unzip -P " + _PW + " out.zip",
        "7z a -p" + _PW + " out.7z f",
        "net use Z: \\\\srv\\share " + _PW + " /user:admin",
        "rabbitmqctl change_password admin " + _PW,
        "rabbitmqctl add_user admin " + _PW,
        "htpasswd -b /etc/nginx/.htpasswd bob " + _PW,
        "htpasswd -bc users bob " + _PW,
        "htpasswd -nb bob " + _PW,
        "echo " + _PW + " | sudo -S true",
        "echo bob:" + _PW + " | chpasswd",
        "smtp.login('a@corp.com', '" + _PW + "')",
        'requests.get(url, auth=("admin", "' + _PW + '"))',
        '["mongosh", "-u", "admin", "-p", "' + _PW + '"]',
        '["zip", "-P", "' + _PW + '", "out.zip"]',
    ],
)
def test_cli_password_forms(text: str) -> None:
    assert _PW not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        "docker run -p 8080:8080 nginx",
        "ssh -p 2222 host",
        "gzip -P 4 file.txt",
        "grep -w pattern file.txt",
        "htpasswd -c users bob",
        "echo hello | grep -S x",
        "requests.get(url, auth=auth)",
        "mysql --password -sBN db",
    ],
)
def test_cli_lookalikes_untouched(text: str) -> None:
    assert redact_text(text)[1] == []


def test_cli_password_argv_in_audit() -> None:
    import json

    from agentsec.middleware.audit import AuditLogger, MemorySink

    for argv in (["htpasswd", "-b", "/etc/.htpasswd", "bob", _PW], ["mongosh", "-p", _PW]):
        out = json.dumps(AuditLogger(MemorySink()).log("tool_request", command=argv)["data"])
        assert _PW not in out, out


# --- bytes-literal labels (d-f1 text form) --------------------------------------------------


def test_bytes_literal_cookie_value() -> None:
    out = _red("{b'host': b'api', b'cookie': b'session=" + _PW + "'}")
    assert _PW not in out and "b'api'" in out, out


@pytest.mark.parametrize(
    "unit",
    [
        "echo x | ",
        "htpasswd -b -b ",
        "rabbitmqctl add_user ",
        "sqlplus -s ",
        '"d":"' + _R + '",',
        "$6$saltsalt$",
        "net use \\\\a ",
        "Cookie: b'",
    ],
)
def test_new_rules_stay_linear(unit: str) -> None:
    with cpu_budget(2):
        redact_text((unit * (200_000 // len(unit) + 1))[:200_000])
