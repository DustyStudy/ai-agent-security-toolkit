"""Gaps after r35 in redact's command-line and assignment rules: bare mysqladmin password,
a credential flag's dash-led value with more words after it, fetch credentials modes with a
comma or tab, YAML continuation onto non-scalar lines, and short flag clusters."""

from __future__ import annotations

import pytest

from agentsec.middleware import redact
from agentsec.middleware.dlp import DlpPolicy
from tests.timing import cpu_budget

PW = "pass" + "word"
S = "Zq7" + "vXk2" + "LmP9" + "wRt4"
TAIL = S[-6:]
DL = "abcd" + "efgh"  # 8 letters, all lowercase
DD = "Ab3" + "defgh"


@pytest.mark.parametrize(
    "text, secret",
    [
        # Gap 1: bare mysqladmin password NEW.
        ("mysqladmin " + PW + " NewS3cret", "NewS3cret"),
        ("mysqladmin " + PW + " hunter", "hunter"),
        ("mysqladmin " + PW + " hunter; echo ok", "hunter"),
        ('sh -c "mysqladmin ' + PW + ' hunter"', "hunter"),
        ("mysqladmin " + PW + " " + S + " && echo ok", TAIL),
        ("mysqladmin " + PW + " p@ss!x more words", "p@ss!x"),
        # Gap 2: a dash-led value with more words after it.
        ("tool --" + PW + " -" + DL + " db", DL),
        ("tool --" + PW + " -" + DD + " db", DD),
        ("tool --" + PW + " -abCdef db", "abCdef"),
        ('["tool", "--' + PW + '", "-' + DD + '", "db"]', DD),
        ('["tool", "--' + PW + '", "-' + DL + '", "db"]', DL),
        ("tool '--" + PW + "' '-" + DL + "' db", DL),
        ("tool '--" + PW + "' '-" + DD + "' db", DD),
        # Gap 3: fetch mode word, then a comma or a tab, then more.
        ("credentials: include, " + S, TAIL),
        ("credentials: include," + S, TAIL),
        ("credentials: include\t" + S, TAIL),
        ('credentials: "include, ' + S + '"', TAIL),
        ('credentials: "include\t' + S + '"', TAIL),
    ],
)
def test_redacted(text, secret):
    out, findings = redact.redact_text(text)
    assert findings and secret not in out, out
    assert secret not in DlpPolicy().scan(text, "output").text


@pytest.mark.parametrize(
    "argv, secret",
    [
        (["mysqladmin", PW, "NewS3cret"], "NewS3cret"),
        (["tool", "--" + PW, "-" + DL, "db"], DL),
    ],
)
def test_scan_args(argv, secret):
    assert DlpPolicy().scan_args(argv, "shell").matches


NEGATIVE = [
    # Gap 1: prose.
    "mysqladmin " + PW + " changes require approval",
    "use mysqladmin " + PW + " to reset it",
    "Run mysqladmin " + PW + " reset.",
    # Gap 2 and 5: flags.
    "tool --" + PW + " -v db",
    "tool --" + PW + " --verbose db",
    "tool --" + PW + " -p 3306",
    "mysql --" + PW + " -sBN db",
    "mysql --" + PW + " -sBN",
    "mysql --" + PW + " -vvvB",
    "mysql --" + PW + " -vvvB\n",
    '["mysql", "--' + PW + '", "-sBN"]',
    # Gap 3: the mode alone.
    "credentials: include,\n",
    'fetch(u, {credentials: "include"})',
]


@pytest.mark.parametrize("text", NEGATIVE)
def test_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


# Gap 4: lines that cannot continue a plain scalar stay.
@pytest.mark.parametrize(
    "text, kept",
    [
        (
            "Password: expired\n  at Auth.login(Auth.java:42)\n  at Main.run(Main.java:20)\n",
            "  at Auth.login(Auth.java:42)\n  at Main.run(Main.java:20)\n",
        ),
        (
            "db:\n  " + PW + ": hunter2\n    # rotate monthly\n  host: ok\n",
            "    # rotate monthly\n",
        ),
    ],
)
def test_continuation_keeps_other_lines(text, kept):
    out, findings = redact.redact_text(text)
    assert findings and kept in out and "hunter2" not in out and "expired" not in out, out


@pytest.mark.parametrize("indicator", ["|", ">", "|-", ">-"])
def test_block_scalar_value_continues(indicator):
    text = PW + ": " + indicator + "\n  first line " + S + "\n  more\nname: ok\n"
    out, findings = redact.redact_text(text)
    assert findings and TAIL not in out and out.endswith("name: ok\n"), out


N = 200_000


def _fill(unit: str) -> str:
    return (unit * (N // len(unit) + 1))[:N]


@pytest.mark.parametrize(
    "unit",
    [
        "mysqladmin " + PW + " " + "a" * 300 + " ",
        "mysqladmin " + PW + " " + "aB" * 200 + "\n",
        "mysqladmin " + PW + " x ",
        "tool --" + PW + " -" + "aB" * 20 + " ",
        "tool --" + PW + " -abcde ",
        "credentials: include," * 30 + "\n",
        "credentials: include\t" * 30 + "\n",
        PW + ": a\n" + "  x y\n" * 300,
        PW + ": |\n" + "  x y\n" * 300,
    ],
)
def test_adversarial_stays_linear(unit):
    with cpu_budget(10, "gaps redact"):
        redact.redact_text(_fill(unit))


def test_mode_then_next_key_keeps_key():
    assert "mode: cors" in redact.redact_text("credentials: include, mode: cors")[0]
