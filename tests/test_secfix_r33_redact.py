"""r33: name/value gaps, YAML gaps, Rust raw strings, long HTML cells, line continuations
and more credential labels."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware import redact
from agentsec.middleware.dlp import DlpPolicy
from tests.timing import cpu_budget

PW = "pass" + "word"
S = "Hunt" + "er2Correct" + "Horse9"
TAIL = "Horse9"
N = '{"name": "DB_' + PW.upper() + '", '
V = '"value": "' + S + '"}'

NV_TEXTS = {
    "brace_in_nested_string": N + '"meta": {"a": "{"}, ' + V,
    "bracket_in_nested_string": N + '"meta": {"a": "]}"}, ' + V,
    "apostrophe_key": N + '"it\'s": 1, ' + V,
    "long_key": N + '"' + "k" * 70 + '": 1, ' + V,
    "array_of_40_objects": N + '"t": [' + ",".join(["{}"] * 40) + "], " + V,
    "array_of_100_numbers": N + '"t": [' + ",".join(["1"] * 100) + "], " + V,
    "value_first_long_key": '{"value": "'
    + S
    + '", "'
    + "k" * 70
    + '": 1, "name": "DB_'
    + PW.upper()
    + '"}',
    "escaped": json.dumps({"x": N + '"meta": {"a": "{"}, "' + "k" * 70 + '": 1, ' + V}),
}

YAML_TEXTS = {
    "block_scalar": "- name: DB_"
    + PW.upper()
    + "\n  description: |\n    the db one\n  value: "
    + S
    + "\n",
    "folded_scalar": "- name: DB_"
    + PW.upper()
    + "\n  note: >-\n    a\n    b\n  value: "
    + S
    + "\n",
    "dotted_key": "- name: DB_" + PW.upper() + "\n  app.kubernetes.io/x: y\n  value: " + S + "\n",
    "quoted_key": "- name: DB_" + PW.upper() + '\n  "x": y\n  value: ' + S + "\n",
    "long_value": "- name: DB_" + PW.upper() + "\n  note: " + "n" * 300 + "\n  value: " + S + "\n",
    "value_first_block": "- value: "
    + S
    + "\n  description: |\n    the db one\n  name: DB_"
    + PW.upper()
    + "\n",
}

OTHER_TEXTS = {
    "rust_raw": "let " + PW + ' = r#"' + S + '"#;',
    "rust_raw_2": "let " + PW + ' = r##"' + S + '"##;',
    "rust_raw_bytes": "let " + PW + ' = br#"' + S + '"#;',
    "html_long": "<td>" + PW + "</td><td>" + "A" * 3000 + S + "A" * 2000 + "</td>",
    "html_long_dd": "<dt>" + PW + "</dt><dd>" + "A" * 5000 + S + "</dd>",
    "continuation_dq": PW + ' = "abc\\\n' + S + '"',
    "continuation_sq": PW + " = 'abc\\\n" + S + "'",
    "continuation_crlf": PW + ' = "abc\\\r\n' + S + '"',
    "continuation_shell": "export DB_" + PW.upper() + "=" + S[:6] + "\\\n" + S[6:],
    "continuation_ini": PW + " = " + S[:6] + "\\\n  " + S[6:],
    "continuation_twice": PW + "=" + S[:4] + "\\\n" + S[4:8] + "\\\n" + S[8:],
    "passcode": "passcode=" + S,
    "passcode_json": '{"passcode": "' + S + '"}',
    "credentials": "credentials: " + S,
    "credentials_json": '{"credentials": "' + S + '"}',
}

ALL = {**NV_TEXTS, **YAML_TEXTS, **OTHER_TEXTS}


@pytest.mark.parametrize("name", sorted(ALL))
def test_redacted(name):
    out, findings = redact.redact_text(ALL[name])
    assert findings and TAIL not in out and "A" * 100 not in out, out[:200]


@pytest.mark.parametrize("name", sorted(ALL))
def test_dlp_blocks_or_redacts(name):
    text = ALL[name]
    p = DlpPolicy()
    assert TAIL not in p.scan(text, "output").text
    assert "block" in {m.action for m in p.scan_args({"cmd": text}, "t").matches}


NEGATIVE = [
    '{"name": "DB_HOST", "meta": {"a": "{"}, "value": "db.internal"}',
    "- name: DB_HOST\n  description: |\n    the host\n  value: db.internal\n",
    "- name: DB_" + PW.upper() + "\n- name: other\n  value: plainvalue\n",
    "spin=abcdefgh",
    "pin: 17",
    'let x = r#"plain"#;',
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


ADVERSARIAL = [
    (N + '"t": [' + "{" * 3 + '"' * 2) * 2000,
    (N + '"t": ' + "[{" * 50 + "1" + "}]" * 49) * 400,
    (N + '"' + "k" * 5000 + '": 1, ') * 40,
    (N + '"m": {"a": "' + "{" * 3000 + '"}, ') * 20,
    ("- name: DB_" + PW.upper() + "\n" + ("  x: " + "n" * 3000 + "\n") * 20) * 20,
    ("- value: v\n" + ("  x: |\n" + "    n\n" * 20)) * 2000,
    ("let " + PW + ' = r#"' + "a" * 5000 + "\\\n") * 40,
    ("<td>" + PW + "</td><td>" + "A" * 5000) * 40,
    ("pin=" + "a\\\n" * 5000),
]


@pytest.mark.parametrize("i", range(len(ADVERSARIAL)))
def test_adversarial_stays_linear(i):
    with cpu_budget(10, f"r33 adversarial {i}"):
        redact.redact_text(ADVERSARIAL[i])


# r33 review: a PIN is 4-12 digits; other pin values are not one.
DIGITS = "48" + "213906"
PIN_TEXTS = ["pin=" + DIGITS, "PIN: " + DIGITS, 'pin = "' + DIGITS + '"']


@pytest.mark.parametrize("text", PIN_TEXTS)
def test_pin_digits_redacted(text):
    out, findings = redact.redact_text(text)
    assert findings and DIGITS not in out, out
    p = DlpPolicy()
    assert DIGITS not in p.scan(text, "output").text
    assert "block" in {m.action for m in p.scan_args({"cmd": text}, "t").matches}


REVIEW_NEGATIVE = [
    # A YAML gap stops at a document separator and at a less-indented line.
    "auth:\n  name: " + PW.upper() + "\n---\nchart:\n  value: oceanblue\n",
    "auth:\n  name: " + PW.upper() + "\n...\nchart:\n  value: oceanblue\n",
    "auth:\n  name: " + PW.upper() + "\nchart:\n  value: oceanblue\n",
    "chart:\n  value: oceanblue\nauth:\n  name: " + PW.upper() + "\n",
    "env:\n- name: DB_" + PW.upper() + "\nchart:\n  value: oceanblue\n",
    # fetch/CORS request modes and a GPIO pin name.
    'fetch(url, { credentials: "same-origin" })',
    'credentials: "include"',
    'credentials: "omit"',
    'pin = "GPIO17"',
]


@pytest.mark.parametrize("text", REVIEW_NEGATIVE)
def test_review_no_false_positive(text):
    assert redact.redact_text(text)[1] == []
    p = DlpPolicy()
    assert p.scan(text, "output").text == text
    assert not p.scan_args({"cmd": text}, "t").matches


YAML_REVIEW_POSITIVE = [
    # Comments at any indent, a blank line and a deeper key stay inside the entry.
    "env:\n- name: DB_" + PW.upper() + "\n# note\n\n  value: " + S + "\n",
    "auth:\n  name: " + PW.upper() + "\n  extra:\n    x: 1\n  value: " + S + "\n",
]


@pytest.mark.parametrize("text", YAML_REVIEW_POSITIVE)
def test_yaml_gap_still_reaches_the_value(text):
    out, findings = redact.redact_text(text)
    assert findings and TAIL not in out, out


# r33 review: a whitespace-only line in a YAML gap read as both a blank line and an indented
# one, so a failed scan was exponential in the gap length.
_NAME_LINE = "- name: DB_" + PW.upper() + "\n"
_GAP_BLOCKS = [
    _NAME_LINE + " \n" * 17,
    _NAME_LINE + "        \n" * 17,
    _NAME_LINE + " \n  # c\n" * 9,
    "- value: v\n" + " \n" * 17 + "  # c\n",
]
YAML_GAP_ADVERSARIAL = [b * (199_000 // len(b)) for b in _GAP_BLOCKS]


@pytest.mark.parametrize("i", range(len(YAML_GAP_ADVERSARIAL)))
def test_yaml_gap_blank_lines_stay_linear(i):
    text = YAML_GAP_ADVERSARIAL[i]
    with cpu_budget(10, f"r33 yaml gap {i} redact_text"):
        redact.redact_text(text)
    p = DlpPolicy()
    with cpu_budget(10, f"r33 yaml gap {i} dlp"):
        p.scan(text[:40_000], "tool_results")
        p.scan_args({"manifest": text[:40_000]}, "kubectl_apply")
