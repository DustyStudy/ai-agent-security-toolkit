"""r31: labelled values in repr text with a literal prefix (b'...', rb'...') and quoted values
past the 4096-character cap (audit log, redact_text)."""

from __future__ import annotations

import json
from collections import UserDict
from types import SimpleNamespace

import pytest

from agentsec.middleware import redact
from agentsec.middleware.audit import AuditLogger, MemorySink
from tests.timing import cpu_budget

S = "Tr0ub4dor" + "Xq7Zk"
K = "db_pass" + "word"
SSN = "219099999"
LONG = ("A9f" + S) * 400  # 6800 characters, past the cap


def logged(**data):
    return json.dumps(AuditLogger(MemorySink()).log("tool_result", **data))


@pytest.mark.parametrize(
    "text",
    [
        "{'" + K + "': b'" + S + "'}",
        "{'" + K + "': rb'" + S + "'}",
        "{'" + K + "': B\"" + S + '"}',
        "{'" + K + "': u'" + S + "'}",
        "Cfg(" + K + "=b'" + S + "')",
        "Client(client_secret=br'" + S + "')",
    ],
)
def test_literal_prefix_under_label_redacted(text):
    assert S not in logged(text=text)


def test_literal_prefix_under_ssn_label_redacted():
    out = logged(text="{'tax_id': b'" + SSN + "'}")
    assert SSN not in out and "[REDACTED:us_ssn]" in out


@pytest.mark.parametrize(
    "value",
    [
        SimpleNamespace(**{K: S.encode()}),
        UserDict({K: S.encode()}),
        SimpleNamespace(**{K: LONG}),
    ],
)
def test_objects_logged_as_repr_redacted(value):
    assert S not in logged(v=value)


@pytest.mark.parametrize(
    "text",
    [
        "{'" + K + "': '" + LONG + "'}",
        "{'" + K + "': '" + LONG,  # cut off: withheld to the end
        "Client(client_secret='" + "Zq81" * 1100 + "')",
        "Cfg(" + K + "=b'" + LONG + "', user='bob')",
    ],
)
def test_long_quoted_value_under_label_withheld_whole(text):
    out = logged(text=text)
    assert S not in out and "Zq81" * 4 not in out


def test_long_value_keeps_text_after_it():
    out = logged(text="Cfg(" + K + "='" + LONG + "', user='bob')")
    assert S not in out and "bob" in out


def test_label_inside_long_unlabelled_value_still_read():
    text = "{'note': '" + "x" * 5000 + " " + K + "=" + S + "'}"
    assert S not in logged(text=text)


@pytest.mark.parametrize(
    "text",
    [
        'password="' + LONG + '"',
        "password='" + LONG + "'",
        "client_secret: '" + LONG + "'",
        'token = "' + LONG,
        'password = """' + LONG + '"""',
        "password = '''" + LONG + "'''",
        'cfg = "{\\"password\\": \\"' + LONG + '\\"}"',
        "password = b'" + S + "'",
        'password = rb"' + S + '"',
    ],
)
def test_redact_text_long_or_prefixed_value_whole(text):
    out, findings = redact.redact_text(text)
    assert findings and S not in out


def test_redact_fstring_not_a_literal():
    assert not redact.find_sensitive('password = f"{prefix}{value}"')


def test_long_values_stay_linear():
    text = ("{'" + K + "': '" + "a" * 5000 + "', ") * 39  # under the 200k scan limit
    with cpu_budget(5, "audit long labelled values"):
        logged(text=text)
    # Labels inside a value past the cap: the search resumes in it after each one.
    text = "{'n': '" + '"m": "' * 33_000
    with cpu_budget(5, "audit labels inside long values"):
        logged(text=text)
    text = ("password='" + "a" * 5000 + "' ") * 39
    with cpu_budget(5, "redact long labelled values"):
        redact.redact_text(text)
