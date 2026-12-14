"""r34: YAML name/value pairs (block and next-line values, nested lists, anchors, quoted
keys, multi-line quoted values), short line continuations, more string-literal prefixes and
fetch credentials modes with a value glued on."""

from __future__ import annotations

import pytest

from agentsec.middleware import redact
from agentsec.middleware.dlp import DlpPolicy
from tests.timing import cpu_budget

PW = "pass" + "word"
UP = "DB_" + PW.upper()
S = "Zq7" + "vXk2" + "LmP9" + "wRt4"
TAIL = S[3:]

POSITIVE = {
    # RD-2: the value as a block scalar or a plain scalar on the next line.
    "yaml_value_block": "env:\n- name: " + UP + "\n  value: |\n    " + S + "\n",
    "yaml_value_folded": "env:\n- name: " + UP + "\n  value: >-\n    " + S + "\n",
    "yaml_value_next_line": "env:\n- name: " + UP + "\n  value:\n    " + S + "\n",
    "yaml_value_block_two_lines": "env:\n- name: " + UP + "\n  value: |\n    x\n    " + S + "\n",
    "yaml_value_first_block": "env:\n- value: |\n    " + S + "\n  name: " + UP + "\n",
    "yaml_value_first_next_line": "env:\n- value:\n    " + S + "\n  name: " + UP + "\n",
    # RD-4: a nested list, anchors and tags on the name, quoted keys.
    "yaml_nested_list_same_indent": "env:\n- name: "
    + UP
    + "\n  tags:\n  - a\n  value: "
    + S
    + "\n",
    "yaml_nested_list_deeper": "env:\n- name: " + UP + "\n  tags:\n    - a\n  value: " + S + "\n",
    "yaml_value_first_nested": "env:\n- value: " + S + "\n  tags:\n    - a\n  name: " + UP + "\n",
    "yaml_anchor": "env:\n- name: &n " + UP + "\n  value: " + S + "\n",
    "yaml_tag": "env:\n- name: !!str " + UP + "\n  value: " + S + "\n",
    "yaml_quoted_keys": 'env:\n- "name": ' + UP + '\n  "value": ' + S + "\n",
    "yaml_single_quoted_keys": "env:\n- 'name': " + UP + "\n  'value': " + S + "\n",
    # RD-5: a double-quoted value running onto the next line.
    "yaml_value_dq_multiline": "env:\n- name: "
    + UP
    + '\n  value: "'
    + S[:3]
    + "\n    "
    + S[3:]
    + '"\n',
    # RD-6: a backslash continuation after a short first part or none.
    "continuation_short": "export " + UP + "=ab\\\n" + S,
    "continuation_empty": "export " + UP + "=\\\n" + S,
    "continuation_bare": PW + "=ab\\\n" + S,
    # RD-7: more string-literal prefixes.
    "csharp_verbatim": "var " + PW + ' = @"' + S + '";',
    "c_wide": "const wchar_t* " + PW + ' = L"' + S + '";',
    "cpp_u8": "auto " + PW + ' = u8"' + S + '";',
    "swift_raw": "let " + PW + ' = #"' + S + '"#',
    "rust_raw_9": "let " + PW + ' = r#########"' + S + '"#########;',
    "rust_raw_255": "let " + PW + " = r" + "#" * 255 + '"' + S + '"' + "#" * 255 + ";",
    # RD-8: a credentials mode word with a value glued on.
    "cred_include_dotted": 'credentials: "include.' + S + '"',
    "cred_include_colon": "credentials = 'include:" + S + "'",
    "cred_omit_plus": "credentials: omit+" + S,
    "cred_same_origin_slash": "credentials: same-origin/" + S,
    # AM-4: bytes and raw-string prefixes in a {name, value} keyword pair (a dataclass repr).
    "nv_kw_bytes": "Header(name=b'x-api" + "-key', value=b'" + S + "')",
    "nv_kw_rb_dq": 'Header(name=rb"x-api' + '-key", value=rb"' + S + '")',
    "nv_kw_value_bytes_only": "Header(name='x-api" + "-key', value=b'" + S + "')",
}


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_redacted(name):
    out, findings = redact.redact_text(POSITIVE[name])
    assert findings and TAIL not in out, out


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_dlp_redacts(name):
    assert TAIL not in DlpPolicy().scan(POSITIVE[name], "output").text


NEGATIVE = [
    "env:\n- name: DB_HOST\n  value: |\n    db.internal\n",
    "env:\n- name: DB_HOST\n  value:\n    db.internal\n",
    "env:\n- name: " + UP + "\n  tags:\n  - a\n- name: other\n  value: plainvalue\n",
    "env:\n- name: " + UP + "\n- name: other\n  value: |\n    plainvalue\n",
    'fetch(url, { credentials: "include" })',
    "fetch(url, {credentials: 'same-origin'})",
    "credentials: omit\n",
    'credentials = "include";',
    # r34 review: a value key inside a nested structure is another mapping's field.
    "- name: " + PW + "\n  options:\n    - name: color\n      value: blue\n",
    "- name: " + PW + "\n  options:\n    color: x\n    value: blue\n",
    "- value: blue\n  options:\n    name: " + PW + "\n",
    # r34 review: a request mode before ")" or "]".
    'Request(url, credentials="include")',
    "opts = [credentials='omit']",
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


ADVERSARIAL = [
    ("- name: " + UP + "\n  value:\n" + " \n" * 50) * 2000,
    ("- name: " + UP + "\n  value: |\n" + "\n" * 50) * 2000,
    ("- name: " + UP + "\n  tags:\n" + "  - a\n" * 17) * 1000,
    ("- name: " + "&a " * 20 + UP + "\n") * 5000,
    ("- name: " + UP + '\n  value: "' + "a\\\n" * 20) * 1000,
    ("- value: '" + "a\n" * 20 + "  x: |\n") * 2000,
    ("- value:\n" + " \n" * 17 + "  # c\n") * 4000,
    (PW + " = r" + "#" * 300 + '"') * 600,
    (PW + " = " + "@" * 300 + '"') * 600,
    ("credentials: 'include" * 20 + "\n") * 1000,
    (PW + "=\\\n") * 40000,
    # r34 review: unclosed quotes, each read to the cap at most.
    ("- name: " + UP + '\n  value: "' + "x" * 40 + "\n") * 3000,
    ("- name: " + UP + "\n  value: '" + "x" * 40 + "\n") * 3000,
]


@pytest.mark.parametrize("quote", ['"', "'"])
def test_yaml_unclosed_quote_stops_at_cap(quote):
    # r34 review: an unclosed quote is not read to EOF; the logs after it stay readable.
    logs = "".join(f"log line {i} ok\n" for i in range(4000))
    out, findings = redact.redact_text("- name: " + UP + "\n  value: " + quote + S + "\n" + logs)
    assert findings and TAIL not in out
    assert "log line 3999 ok" in out


@pytest.mark.parametrize("i", range(len(ADVERSARIAL)))
def test_adversarial_stays_linear(i):
    with cpu_budget(10, f"r34 adversarial {i}"):
        redact.redact_text(ADVERSARIAL[i])
