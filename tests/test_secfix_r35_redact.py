"""r35: {name, value} pairs before ")" and under a helm key path, a credential flag's value
that starts with "-", mysqladmin password, YAML continuation lines, fetch credentials modes
with more after the word, and curly-quoted labels."""

from __future__ import annotations

import pytest

from agentsec.middleware import redact
from agentsec.middleware.dlp import DlpPolicy
from tests.timing import cpu_budget

PW = "pass" + "word"
UP = "DB_" + PW.upper()
KEY = "x-api" + "-key"
S = "Zq7" + "vXk2" + "LmP9" + "wRt4"
TAIL = S[-6:]
Q1, Q2, D1, D2 = "\u2018", "\u2019", "\u201c", "\u201d"

POSITIVE = {
    # RD-1: the value first, the pair closed by ")".
    "kw_value_first_paren": "F(value='" + S + "', name='" + UP + "')",
    "kw_v1envvar_value_first": "V1EnvVar(value='" + S + "', name='" + UP + "')",
    "kw_bytes_value_first": "Header(value=b'" + S + "', name=b'" + KEY + "')",
    "kw_unquoted_value_first": "F(value=" + S + ", name=" + UP + ")",
    # RD-2: helm --set with the value first.
    "helm_value_first": "--set e[0].value=" + S + ",e[0].name=" + UP,
    # RD-3: a value that starts with "-" but is not flag-shaped.
    "mysql_dash_value": "mysql --" + PW + " -X" + S + " db",
    "api_key_dash_value": "tool --api-key -" + S,
    "ps_dash_value": "Set-Thing -Password -" + S,
    "go_flag_dash_value": "./svc -" + PW + " -" + S,
    "json_argv_dash_value": '["tool", "--' + PW + '", "-' + S + '"]',
    # RD-4: mysqladmin password NEW.
    "mysqladmin": "mysqladmin -u root " + PW + " " + S,
    "mysqladmin_old_p": "mysqladmin -u root -pold " + PW + " " + S,
    # RD-5: a double-quoted value past the cap, on indented lines.
    "yaml_dq_multiline_past_cap": "items:\n- name: "
    + UP
    + '\n  value: "'
    + ("a" * 60 + "\n    ") * 70
    + S
    + '"\n',
    # RD-6: plain scalar continuation lines, both orders.
    "yaml_plain_continuation": "items:\n- name: " + UP + "\n  value: x\n    " + S + "\n",
    "yaml_plain_continuation_split": "x:\n- name: "
    + UP
    + "\n  value: "
    + S[:6]
    + "\n    "
    + S[6:]
    + "\n",
    "yaml_value_first_continuation": "items:\n- value: x\n    " + S + "\n  name: " + UP + "\n",
    "yaml_no_dash_continuation": "name: " + UP + "\nvalue: x\n  " + S + "\n",
    # RD-7: more than the mode word.
    "cred_include_space_quoted": 'credentials: "include ' + S + '"',
    "cred_include_paren": "credentials: include)" + S,
    "cred_omit_escaped_newline": 'credentials = "omit\\n' + S + '"',
    # AM-1: curly quotes.
    "curly_json": "{" + D1 + PW + D2 + ": " + D1 + S + D2 + "}",
    "curly_header": D1 + KEY + D2 + ": " + D1 + S + D2,
    "curly_single": Q1 + PW + Q2 + ": " + Q1 + S + Q2,
    "fullwidth_json": "{\uff02" + PW + "\uff02: \uff02" + S + "\uff02}",
}


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_redacted(name):
    out, findings = redact.redact_text(POSITIVE[name])
    assert findings and TAIL not in out, out


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_dlp_redacts(name):
    assert TAIL not in DlpPolicy().scan(POSITIVE[name], "output").text


@pytest.mark.parametrize(
    "argv",
    [
        ["tool", "--" + PW, "-" + S],
        ["tool", "--token", "-" + S],
        ["mysql", "--" + PW, "-X" + S],
        ["mysqladmin", "-u", "root", PW, S],
    ],
)
def test_scan_args_flags_value(argv):
    assert DlpPolicy().scan_args(argv, "shell").matches


@pytest.mark.parametrize(
    "text",
    [
        # RD-7: the mode word and more is not a mode (the word itself is reported).
        "credentials: include\t" + S,
        "credentials: include, " + S,
    ],
)
def test_mode_word_with_more_is_reported(text):
    assert redact.redact_text(text)[1]


NEGATIVE = [
    'Request(url, credentials="include")',
    'fetch(u, {credentials: "include"})',
    "fetch(url, {credentials: 'same-origin'})",
    "credentials: omit\n",
    "credentials: include,\n",
    "opts = [credentials='omit']",
    # The next flag, not a value.
    "tool --" + PW + " --verbose",
    "tool --" + PW + " -v",
    "Set-Thing -Password -Force",
    '["tool", "--' + PW + '", "--verbose"]',
    # A YAML entry's next key is not a continuation line.
    "items:\n- name: DB_HOST\n  value: x\n    more\n",
    'fetch(u, {credentials: "include"});\n',
    "mysqladmin -u root status",
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


def test_argv_next_flag_not_a_value():
    assert not DlpPolicy().scan_args(["tool", "--" + PW, "--verbose"], "shell").matches


def test_yaml_next_key_is_not_continuation():
    out, findings = redact.redact_text("items:\n- name: " + UP + "\n  value: x\n  other: y\n")
    assert findings and out.endswith("\n  other: y\n"), out


def test_yaml_continuation_stops_at_shallower_line():
    logs = "".join(f"log line {i} ok\n" for i in range(50))
    text = "items:\n- name: " + UP + "\n  value: x\n    " + S + "\n" + logs
    out, findings = redact.redact_text(text)
    assert findings and TAIL not in out and "log line 0 ok" in out


N = 200_000


def _fill(unit: str) -> str:
    return (unit * (N // len(unit) + 1))[:N]


ADVERSARIAL = [
    "tool --" + PW + " " + "-a" * 40 + " ",
    "tool --" + PW + " -" + "a" * 30 + "\n",
    "mysqladmin " + "x " * 120 + "\n",
    "mysqladmin " + PW + " " * 50,
    "credentials: include" + ")" * 100 + " x\n",
    'credentials: "include' * 20 + "\n",
    "- name: " + UP + "\n  value: x\n" + "    y\n" * 300,
    "- value: x\n" + "    y\n" * 300 + "  name: " + UP + "\n",
    "- name: " + UP + '\n  value: "' + "a\n    " * 1000,
    "value='x', name='" + "a)" * 60 + "\n",
    "--set " + "a." * 120 + "value=x," + "b." * 120 + "name=y\n",
    "--set e.value=x," + "e[0]." * 60 + "\n",
    D1 * 1000 + "\n",
    D1 + PW + D2 + ": " + D1 + "x" * 50 + "\n",
    Q1 + "(" + Q1 + PW + Q2 + ", " * 30,
]


@pytest.mark.parametrize("i", range(len(ADVERSARIAL)))
def test_adversarial_stays_linear(i):
    text = _fill(ADVERSARIAL[i])
    with cpu_budget(10, f"r35 adversarial {i}"):
        redact.redact_text(text)


# r35 review
SL = "Kq" + "vXmLwRtZ"  # letters only


@pytest.mark.parametrize(
    "text",
    [
        "tool --" + PW + " --" + SL,
        "tool --" + PW + " -" + SL.lower(),
        "mysql -u root --" + PW + " -" + SL + "; echo ok",
        'sh -c "tool --' + PW + " -" + SL + '"',
        "mysqladmin -u root " + PW + " -" + SL,
        "mysqladmin -u root " + PW + " -" + SL + " extra",
        '["mysqladmin", "-u", "root", "' + PW + '", "-' + SL + '"]',
    ],
)
def test_dash_letters_value_redacted(text):
    out, findings = redact.redact_text(text)
    assert findings and SL not in out and SL.lower() not in out, out


@pytest.mark.parametrize(
    "text",
    [
        "mysqladmin " + PW + " changes require approval",
        "Use mysqladmin to change the root " + PW + " first.",
        "tool --" + PW + " --verbose db",
        "tool --" + PW + " -v\n",
    ],
)
def test_review_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


@pytest.mark.parametrize(
    "text",
    [
        PW + ": hunter2\n  " + S + "\nname: ok\n",
        "db:\n  " + PW + ": hunter2\n    " + S + "\n  host: ok\n",
        "- " + PW + ": hunter2\n    " + S + "\n- name: ok\n",
        "api_" + "key: hunter2abc\n  " + S + "\nname: ok\n",
    ],
)
def test_yaml_plain_value_continuation(text):
    out, findings = redact.redact_text(text)
    assert findings and TAIL not in out and out.endswith(": ok\n"), out


def test_env_value_has_no_continuation():
    out = redact.redact_text(UP + "=hunter2abc\n  keep this line\n")[0]
    assert "keep this line" in out


@pytest.mark.parametrize(
    "unit",
    [
        PW + ": a\n" + "  x\n" * 300,
        "\n".join(" " * i + PW + ": abcd" for i in range(200)) + "\n",
        "tool --" + PW + " -" + "a" * 20 + " ",
        "mysqladmin -u " + PW + " ",
    ],
)
def test_review_adversarial_stays_linear(unit):
    with cpu_budget(10, "r35 review"):
        redact.redact_text(_fill(unit))
