"""r32: labelled values in repr text the audit log still let through: (name, value) pairs,
SSN-labelled values past the cap, triple-quoted and Rust raw strings, and values with a raw
newline."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from tests.timing import cpu_budget

S = "Zq" + "u4mBlorp" + "Vexx9"
PW = "pass" + "word"
SSN = "2190" + "99999"


def logged(**data):
    return json.dumps(AuditLogger(MemorySink(), log_content=True).log("tool_result", **data))


@pytest.mark.parametrize(
    "text",
    [
        "[('x-api-" + "key', '" + S + "'), ('accept', '*/*')]",
        "[('X-Auth-Token', '" + S + "')]",
        "dict_items([('api_" + "key', '" + S + "')])",
        "ValueError(('" + PW + "', '" + S + "'))",
        "('" + PW + "', '" + S + "')",
        "['" + PW + "', '" + S + "']",
        '[ ( "' + PW + "\" , b'" + S + "' ) ]",
    ],
)
def test_name_value_pair_in_text_redacted(text):
    out = logged(text=text)
    assert S not in out and "[REDACTED:" in out


@pytest.mark.parametrize(
    "text",
    [
        "('tax_id', '" + SSN + "')",
        "[('ssn', " + SSN + ")]",
    ],
)
def test_ssn_pair_in_text_redacted(text):
    out = logged(text=text)
    assert SSN not in out and "[REDACTED:us_ssn]" in out


def test_pair_leaves_plain_tuples_alone():
    text = "[('accept', '*/*'), ('user', 'bob')]"
    assert json.loads(logged(text=text))["data"]["text"] == text


@pytest.mark.parametrize(
    "text",
    [
        "{'tax_id': '" + SSN + " " * 4100 + "'}",
        "P(x=1, tax_id='" + SSN + " " * 4100 + "')",
        "{'ssn': 'x" + SSN + "y" * 4100 + "'}",
        "[('tax_id', '" + SSN + " " * 4100 + "')]",
    ],
)
def test_ssn_label_over_cap_redacted(text):
    out = logged(text=text)
    assert SSN not in out and "[REDACTED:us_ssn]" in out


@pytest.mark.parametrize(
    "text",
    [
        "x = {'" + PW + "': b'''" + S + "'''}",
        "x = {'" + PW + "': '''ab'" + S + "'''}",
        "cfg(user='u', " + PW + '="""' + S + '""")',
        "cfg(" + PW + '="""a\n"b' + S + '""")',
        "Cfg(" + PW + '=r#"' + S + '"#)',
        "Cfg(" + PW + '=r##"a"' + S + '"##)',
        "{'" + PW + "': 'ab\n" + S + "'}",
        "{'" + PW + "': '\n" + S + "'}",
        "[('" + PW + "', 'ab\n" + S + "')]",
    ],
)
def test_triple_raw_and_multiline_values_redacted(text):
    assert S not in logged(text=text)


def test_multiline_value_keeps_text_after_it():
    out = logged(text="{'" + PW + "': 'ab\n" + S + "', 'user': 'bob'}")
    assert S not in out and "bob" in out


def test_unclosed_unlabelled_value_on_one_line_keeps_next_line_labels():
    out = logged(text="{'note': 'it\n'" + PW + "': '" + S + "'}")
    assert S not in out


def test_pairs_and_newlines_stay_linear():
    text = "[('a', '" * 25_000  # under the 200k scan limit
    with cpu_budget(5, "audit pair labels"):
        logged(text=text)
    text = "{'" + PW + "': 'x\n" * 18_000
    with cpu_budget(5, "audit multiline labelled values"):
        logged(text=text)
    text = "{'n': '''" * 22_000
    with cpu_budget(5, "audit triple quotes"):
        logged(text=text)
