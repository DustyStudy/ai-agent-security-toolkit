"""r33: (name, value) pairs the audit log still let through: bytes names in structured data
(ASGI scope headers), and repr pairs wrapped by pprint, with a b'' prefix, a third item, a
trailing comma or a comment."""

from __future__ import annotations

import json
import pprint

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from tests.timing import cpu_budget

S = "Zq" + "u4mBlorp" + "Vexx9"
PW = "pass" + "word"
KEY = "x-api-" + "key"
SSN = "2190" + "99999"


def logged(**data):
    return json.dumps(AuditLogger(MemorySink(), log_content=True).log("tool_result", **data))


@pytest.mark.parametrize(
    "headers",
    [
        ((b"host", b"a"), (KEY.encode(), S.encode())),
        [(bytearray(KEY.encode()), bytearray(S.encode()))],
        [(PW.encode(), S)],
        [(KEY, S.encode())],
    ],
)
def test_bytes_pair_redacted(headers):
    out = logged(headers=headers)
    assert S not in out and "[REDACTED:" in out


def test_bytes_ssn_pair_redacted():
    out = logged(headers=[(b"ssn", SSN.encode())])
    assert SSN not in out and "[REDACTED:us_ssn]" in out


@pytest.mark.parametrize(
    "text",
    [
        pprint.pformat((PW, S * 6)),
        pprint.pformat([(PW, S * 6), ("user", "bob")]),
        "[(\n  '" + PW + "',\n  '" + S + "'\n)]",
        repr([(b"host", b"a"), (KEY.encode(), S.encode())]),
        repr({"type": "http", "headers": ((b"host", b"a"), (KEY.encode(), S.encode()))}),
        "[(b'" + PW + "', b'" + S + "')]",
        "[('" + PW + "', '" + S + "', 'x')]",
        "('" + PW + "', '" + S + "', 1)",
        "[('" + PW + "', '" + S + "',)]",
        "('" + PW + "', '" + S + "' ,)",
        "[('" + PW + "', '" + S + "'  # c\n)]",
    ],
)
def test_wrapped_and_prefixed_pairs_redacted(text):
    out = logged(text=text)
    assert S not in out and "[REDACTED:" in out


def test_argv_flag_is_not_a_pair_value():
    # 'sshpass' names a credential, but in its argv '-p' is a flag: the argv rule redacts
    # the password after it.
    out = logged(text="['sshpass', '-p', '" + S + "', 'ssh', 'host']")
    assert S not in out and "'-p'" in out


def test_plain_tuples_unchanged():
    text = "[(b'host', b'a'), ('accept', '*/*',), ('user', 'bob', 1)]"
    assert json.loads(logged(text=text))["data"]["text"] == text


def test_relaxed_pairs_stay_linear():
    text = "[(\n b'a',\n " * 25_000
    with cpu_budget(5, "audit wrapped pair labels"):
        logged(text=text)
    text = "[('" + PW + "', 'x' " + " " * 150_000
    with cpu_budget(5, "audit pair end whitespace"):
        logged(text=text)
