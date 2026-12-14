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


# Review of the gap fixes.
LM = "let" + "mein"


@pytest.mark.parametrize(
    "text, secret",
    [
        # 1: short dash words that are not flag clusters, at the end of a command.
        ("mysql --" + PW + " -Abcde", "Abcde"),
        ("mysql --" + PW + " -Abcd", "Abcd"),
        ("mysql --" + PW + " -hunte", "hunte"),
        ("mysql --" + PW + " -abcd", "abcd"),
        ("mysql --" + PW + " -Xyz", "Xyz"),
        ('["tool", "--' + PW + '", "-Abcd"]', "Abcd"),
        # 3: a secret-shaped value, a trailing ":" included.
        ("credentials: include, " + S + ":", TAIL),
        # 4: a mysqladmin command after the new password, and mysqladmin.exe.
        ("mysqladmin " + PW + " " + LM + " status", LM),
        ("mysqladmin " + PW + " " + LM + " flush-privileges", LM),
        ("mysqladmin.exe " + PW + " " + LM, LM),
        ("$ mysqladmin " + PW + " " + LM, LM),
        ("cd /tmp && mysqladmin " + PW + " " + LM, LM),
    ],
)
def test_review_redacted(text, secret):
    out, findings = redact.redact_text(text)
    assert findings and secret not in out, out


@pytest.mark.parametrize(
    "text",
    [
        # 1: flag clusters stay flags.
        "mysql --" + PW + " -v",
        "mysql --" + PW + " -abc",
        '["mysqldump", "--' + PW + '", "-sBN"]',
        # 2: prose and placeholders.
        "Run mysqladmin " + PW + " first",
        "the mysqladmin " + PW + " command",
        "mysqladmin " + PW + " <new>",
        "mysqladmin " + PW + " NEW_" + PW.upper(),
    ],
)
def test_review_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


@pytest.mark.parametrize(
    "text, kept",
    [
        # 3: ordinary words after the mode word are not the value.
        ("credentials: include, which sends cookies", "which sends cookies"),
        ("fetch(u, {credentials: include, headers})", "headers})"),
        ("credentials: include, same-origin, or omit", "same-origin, or omit"),
    ],
)
def test_review_mode_words_kept(text, kept):
    assert redact.redact_text(text)[0].endswith(kept)


@pytest.mark.parametrize(
    "unit",
    [
        "mysqladmin " + PW + " a status ",
        "; mysqladmin " + PW + " ",
        "credentials: include, " + "a" * 30 + " ",
        "tool --" + PW + " -Ab ",
    ],
)
def test_review_adversarial_stays_linear(unit):
    with cpu_budget(10, "gaps review redact"):
        redact.redact_text(_fill(unit))


# Small gaps: a prefix or a path before mysqladmin; short dash secrets outside mysql clients.
@pytest.mark.parametrize(
    "text, secret",
    [
        ("sudo mysqladmin " + PW + " " + LM, LM),
        ("sudo -u root mysqladmin " + PW + " " + LM, LM),
        ("doas mysqladmin " + PW + " " + LM, LM),
        ("env MYSQL_HOST=db mysqladmin " + PW + " " + LM, LM),
        ("C:\\bin\\mysqladmin.exe " + PW + " " + LM, LM),
        ("/usr/bin/mysqladmin " + PW + " " + LM, LM),
        ('"C:\\Program Files\\MySQL\\bin\\mysqladmin.exe" ' + PW + " " + LM, LM),
        ("tool --" + PW + " -abc", "-abc"),
        ("tool --" + PW + " -sBN", "-sBN"),
        ("tool --" + PW + " -abc db", "-abc"),
        ('["tool", "--' + PW + '", "-sBN"]', "-sBN"),
    ],
)
def test_small_redacted(text, secret):
    out, findings = redact.redact_text(text)
    assert findings and secret not in out, out


@pytest.mark.parametrize(
    "text",
    [
        "Run sudo mysqladmin " + PW + " first",
        "sudo mysqladmin " + PW + " <new>",
        "/usr/bin/mysqladmin " + PW + " NEW_" + PW.upper(),
        "mysql --" + PW + " -sBN",
        "/usr/bin/mysql --" + PW + " -sBN db",
        "mariadb --" + PW + " -abc",
        "mysqldump.exe --" + PW + " -sBN",
        '["mysql", "--' + PW + '", "-sBN"]',
        "tool --" + PW + " -v db",
        "tool --" + PW + " -q",
        "tool --" + PW + " --verbose",
        "tool --no-" + PW + " -it db",
    ],
)
def test_small_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


@pytest.mark.parametrize(
    "unit",
    [
        "(" * 50,
        "; " + "a/" * 200 + "mysqladmin " + PW + " ",
        'sudo "' + "a\\" * 200 + "\n",
        "env " + "A=b " * 20 + "\n",
        "x" * 600 + " --" + PW + " -ab ",
        "mysql " + "--" + PW + " -ab " * 50,
    ],
)
def test_small_adversarial_stays_linear(unit):
    with cpu_budget(10, "gaps small redact"):
        redact.redact_text(_fill(unit))


# The mysql client check covers its own command only; any dash word outside mysql clients.
@pytest.mark.parametrize(
    "text, secret",
    [
        ("mysql -e x; tool --" + PW + " -abc", "-abc"),
        ("mysql -e x && tool --" + PW + " -sBN db", "-sBN"),
        ("mysql -e x || tool --" + PW + " -abc", "-abc"),
        ("mysql -e x | tool --" + PW + " -abc", "-abc"),
        ("mysql -e x\ntool --" + PW + " -abc", "-abc"),
        ("tool --" + PW + " -abcdef db", "-abcdef"),
        ("tool --" + PW + " -abcdefg db", "-abcdefg"),
        ("tool --token -Abcdef db", "-Abcdef"),
        ('["tool", "--' + PW + '", "-abcdef", "db"]', "-abcdef"),
    ],
)
def test_segment_redacted(text, secret):
    out, findings = redact.redact_text(text)
    assert findings and secret not in out, out


@pytest.mark.parametrize(
    "text",
    [
        "mysql --" + PW + " -sBN",
        "mysql --" + PW + " -abcdef db",
        "tool --" + PW + " -v db",
        "tool --" + PW + " --verbose db",
        "tool --no-" + PW + " -abcdef db",
    ],
)
def test_segment_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


@pytest.mark.parametrize(
    "unit",
    [
        ";" * 50,
        "mysql " + "a" * 500 + " --" + PW + " -abcdefghij ",
        "tool --" + PW + " -" + "a-" * 30 + " ",
    ],
)
def test_segment_adversarial_stays_linear(unit):
    with cpu_budget(10, "gaps segment redact"):
        redact.redact_text(_fill(unit))


# Review 2: command prefixes before mysqladmin, the classic -p password form, a quoted dash
# value with blanks, and mysql only in command position.
HU = "hun" + "ter"
MA = "mysqladmin " + PW + " " + HU


@pytest.mark.parametrize(
    "text, secret",
    [
        ("sudo -- " + MA, HU),
        ("sudo -u root -- " + MA, HU),
        ("sudo --user=root " + MA, HU),
        ("env -i " + MA, HU),
        ("MYSQL_PWD=x " + MA, HU),
        ("nice -n 5 " + MA, HU),
        ("time " + MA, HU),
        ("exec " + MA, HU),
        ("command " + MA, HU),
        ("xargs " + MA, HU),
        ("nohup " + MA, HU),
        ("timeout 5 " + MA, HU),
        ("ssh db " + MA, HU),
        ("ssh -p 2222 admin@db " + MA, HU),
        ("kubectl exec db -- " + MA, HU),
        ("docker exec -it db " + MA, HU),
        # 2: mysqladmin's bare -p takes no value.
        ("mysqladmin -u root -p " + PW + " " + HU, HU),
        ("sudo mysqladmin -uroot -p " + PW + " " + HU, HU),
        ("mysqladmin -u root -p " + PW + " " + S, TAIL),
        # 3: a quoted dash value with a blank inside.
        ("tool --" + PW + ' "-abc def"', "def"),
        ("tool --" + PW + " '-sBN x y'", "x y"),
        # 4: mysql as an argument, not the command.
        ("deploy --db mysql --api-key -sBN", "-sBN"),
        ("tool mysql --" + PW + " -abc", "-abc"),
    ],
)
def test_review2_redacted(text, secret):
    out, findings = redact.redact_text(text)
    assert findings and secret not in out, out


@pytest.mark.parametrize(
    "text",
    [
        "Run mysqladmin " + PW + " first",
        "Run sudo mysqladmin " + PW + " first",
        "time to run mysqladmin " + PW + " first",
        "sudo mysqladmin " + PW + " <new>",
        "mysql --" + PW + " -sBN",
        "sudo mysql --" + PW + " -sBN db",
        "MYSQL_HOST=db mysql --" + PW + " -sBN",
        "$ /usr/bin/mysqldump --" + PW + " -sBN",
        '["mysql", "--' + PW + '", "-sBN"]',
        "tool --" + PW + " '-v'",
    ],
)
def test_review2_no_false_positive(text):
    assert redact.redact_text(text)[1] == []


@pytest.mark.parametrize(
    "unit",
    [
        "sudo " * 40 + "\n",
        "nice -n 5 " * 40 + "\n",
        "sudo -u root " * 30 + "\n",
        "kubectl exec " + "a " * 120 + "\n",
        "ssh " + "-p 1 " * 40 + "\n",
        "A=b " * 60 + "\n",
        "mysqladmin -u root -p " * 30 + "\n",
        "tool --" + PW + ' "-abc ' + "x " * 100 + "\n",
    ],
)
def test_review2_adversarial_stays_linear(unit):
    with cpu_budget(10, "gaps review 2 redact"):
        redact.redact_text(_fill(unit))
