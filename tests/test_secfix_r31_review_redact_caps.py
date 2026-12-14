"""r31 review: every credential rule capped at 4096 characters takes a longer value whole
(it used to drop it, or redact only its head), in redact_text and DLP."""

from __future__ import annotations

import random
import string

import pytest

from agentsec.middleware import redact
from agentsec.middleware.dlp import DlpPolicy
from tests.timing import cpu_budget

PW = "pass" + "word"
TAIL = "TAILSECRET" + "Zq9x"
_rng = random.Random(1)
LONG = "".join(_rng.choice(string.ascii_letters + string.digits) for _ in range(4186)) + TAIL
SHORT = "Xk9pQ2vLm7Rt" + TAIL

CASES = [
    '{"name": "db_' + PW + '", "value": "{V}"}',
    '{"value": "{V}", "name": "db_' + PW + '"}',
    '{"db_' + PW + '": {"sensitive": true, "value": "{V}"}}',
    "- name: DB_" + PW.upper() + "\n  value: {V}\n",
    "- value: {V}\n  name: DB_" + PW.upper() + "\n",
    "<name>db." + PW + "</name><value>{V}</value>",
    "define('DB_" + PW.upper() + "', '{V}');",
    'h.Set("Cookie", "{V}")',
    "name=db_" + PW + ' value="{V}"',
    "name=db_" + PW + " value={V}",
    'value="{V}" name=db_' + PW,
    "value={V} name=db_" + PW,
    "CREATE USER u IDENTIFIED BY '{V}';",
    "ALTER ROLE u WITH LOGIN PASSWORD '{V}';",
    "ALTER USER app PASSWORD '{V}'",
    "SET PASSWORD FOR 'u'@'%' = '{V}';",
    "host:5432:db:user:{V}\n",
    '$p = "{V}" | ConvertTo-SecureString -AsPlainText',
    "<" + PW + ">{V}</" + PW + ">",
    "<" + PW + "><![CDATA[{V}]]></" + PW + ">",
    "requirepass {V}\n",
    "db_" + PW + "\t{V}\n",
    "db_" + PW + '\t"{V}"\n',
    "Cookie: sid={V}",
    '["mysql", "--' + PW + '", "{V}"]',
    '{"Authorization": ["Basic {V}"]}',
]


@pytest.mark.parametrize("value", [SHORT, LONG], ids=["short", "long"])
@pytest.mark.parametrize("text", CASES)
def test_capped_rules_take_long_values_whole(text, value):
    out, findings = redact.redact_text(text.replace("{V}", value))
    assert findings and TAIL not in out, out[-200:]


@pytest.mark.parametrize(
    "arg",
    [
        {"sql": "CREATE USER app IDENTIFIED BY '" + LONG + "';"},
        {"sql": "ALTER USER app PASSWORD '" + LONG + "'"},
        {"cmd": "redis-cli CONFIG SET requirepass x\nrequirepass " + LONG},
        {"env": '{"name": "DB_' + PW.upper() + '", "value": "' + LONG + '"}'},
    ],
)
def test_dlp_blocks_long_values(arg):
    r = DlpPolicy().scan_args(arg, "t")
    assert "block" in {m.action for m in r.matches}


def test_dlp_output_redacts_long_nv_value():
    r = DlpPolicy().scan('{"name": "DB_' + PW.upper() + '", "value": "' + LONG + '"}', "output")
    assert TAIL not in r.text


def test_short_value_followed_by_text_unchanged():
    # A closed value keeps its old span: the text after it stays.
    out, _ = redact.redact_text('{"name": "db_' + PW + '", "value": "' + SHORT + '", "x": "keep"}')
    assert '"keep"' in out and SHORT not in out


@pytest.mark.parametrize(
    "text",
    [
        '{"name": "db_' + PW + '", "value": "' + "a" * 5000,
        "define('DB_" + PW.upper() + "', '" + "a" * 5000,
        "CREATE USER u IDENTIFIED BY '" + "a" * 5000,
        '{"value": "' + "a" * 5000 + '", "name": "x"}',
    ],
)
def test_unclosed_long_values_fail_closed_or_skip(text):
    redact.redact_text(text)  # no crash; any finding withholds to the line end


def test_capped_rules_stay_linear():
    n = 200_000
    with cpu_budget(10, "nv"):
        redact.redact_text(
            ('{"name": "db_' + PW + '", "value": "' + "a" * 5000 + '"} ') * (n // 5040)
        )
    with cpu_budget(10, "value-first"):
        redact.redact_text(('{"value": "' + "a" * 5000 + '", "x": 1} ') * (n // 5020))
    with cpu_budget(10, "sql"):
        redact.redact_text(("IDENTIFIED BY '" + "a" * 5000 + " ") * (n // 5016))
    with cpu_budget(10, "quotes"):
        redact.redact_text(("'" + "a" * 50 + " ") * (n // 52))
    with cpu_budget(10, "xml"):
        redact.redact_text(("<" + PW + ">" + "a" * 5000 + "<x>") * (n // 5013))
