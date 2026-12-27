"""Clashes between two fixes of the Dec 26 review, found once they were merged: rules that read a
value only with its closing quote on a text the audit log cut, and a connection string's redacted
password read as a new one."""

from __future__ import annotations

import json

import pytest

from agentsec.gateway.holdback import Holdback
from agentsec.gateway.policyset import group_policy
from agentsec.middleware import AuditLogger, MemorySink
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard
from agentsec.sandbox.policy import Policy

PW = "pass" + "word"
MARK = f"[REDACTED:{PW}_assignment]"
PAD = "ordinary log line\n" * 160
WORDS = [f"zq{i:04d}x7" for i in range(900)]  # fake, 8,100 characters


def _lines(per: int, sep: str = "\n", blank: str = " ") -> str:
    return sep.join(blank.join(WORDS[i : i + per]) for i in range(0, len(WORDS), per))


QUOTED = {
    "yaml": f'{PW}: "{_lines(100, chr(10) + "  ")}"\nafter: 1\n',
    "env": f"SECRET_KEY='{_lines(100)}'\nafter=1\n",
    "env_shell_quote": "SECRET_KEY='ab 1'\\''" + " ".join(WORDS) + "'\nafter=1\n",
    "csv": f'user,{PW},note,url\nbob,"{_lines(10)}",x,y\n',
    "csv_doubled": f'user,{PW},note\nbob,"{_lines(10, blank=chr(34) * 2)}",x\n',
    "tsv": f'user\t{PW}\tnote\nbob\t"{_lines(10)}"\tx\n',
    "psv": f'user|{PW}|note\nbob|"{_lines(10)}"|x\n',
    "cookie": '"Cookie: sid="' + "|".join(WORDS) + '"; b=2"\n',
    "sql": f"ALTER USER u {PW.upper()} '" + "''".join(WORDS) + "';\n",
    "two_columns": f'db_{PW}  "{" ".join(WORDS)}"\n',
}


def _preview(text: str) -> str:
    sink = MemorySink()
    AuditLogger(sink, chain_key=None).log("tool_result", out=text)
    return sink.records[0]["data"]["out"]["truncated"]


@pytest.mark.parametrize("form", QUOTED)
def test_a_quoted_secret_across_the_audit_cut_leaves_nothing(form):
    for shift in range(4):  # the cut on each side of a doubled or escaped quote
        text = PAD + "." * shift + "\n" + QUOTED[form]
        assert "zq" not in redact_text(text)[0]
        kept = _preview(text)
        assert "zq" not in kept
        # What comes before the secret stays, unless the cut text shrank to the lookahead.
        assert kept.startswith(PAD) or (form == "sql" and kept == "")
    assert "zq" not in _preview(json.dumps({"out": PAD + QUOTED[form]}))


@pytest.mark.parametrize(
    "text",
    [
        'the "key" idea of the author. ' + "It is a pass over the log. " * 400,
        "the author's key idea. " + "It is a pass over the log. " * 400,
        'name,note\nbob,"a key\nnote"\n' + "ann,x\n" * 2000,
        json.dumps([{"key": i, "note": "it's ok"} for i in range(800)]),
    ],
    ids=["double", "apostrophe", "csv", "json"],
)
def test_ordinary_text_with_quotes_keeps_its_audit_preview(text):
    assert _preview(text) == text[:4000]


@pytest.mark.parametrize(
    "rest",
    [
        ";Server=db1;Database=app",
        ";Data Source=db1;Initial Catalog=app",
        ";Application Name=my app;Server=db1",
        ";UID=sa",
    ],
)
def test_a_redacted_connection_password_is_not_read_again(rest):
    for end in ("", "\n", "\nDone."):
        done = OutputGuard.default().process(f"Use this:\nPassword=my 2nd Passw0rd!{rest}{end}")
        assert done.allowed
        assert done.text == f"Use this:\nPassword={MARK}{rest}{end}"


@pytest.mark.parametrize(
    "rest",
    [
        ";Zq9vTmx4Lp7R",
        ";Zq9vTmx4Lp7R;Server=db1",
        ";App=x;Zq9vTmx4Lp7R;Server=db1",
        ";Password=Zq9vTmx4Lp7R;Server=db1",
        ";note=Zq9vTmx4Lp7R",
        "Zq9vTmx4Lp7R;Server=db1",
    ],
)
def test_a_written_marker_does_not_hide_the_secret_after_it(rest):
    assert "Zq9vTmx4Lp7R" not in redact_text(f"Password={MARK}{rest}\n")[0]


# Under 256 letters and digits: the window holds the value and what marks it.
SHORT = " ".join(f"zq{i:03d}x7" for i in range(31))
MORE = " and more plain words" * 80


@pytest.mark.parametrize(
    "text",
    [
        f"<name>db.{PW}</name>\n<value>{SHORT}</value>\n",
        f"<value>{SHORT}</value>\n<name>db.{PW}</name>\n",
        f"terraform apply -var 'db_{PW}=ab {SHORT}' -auto\n",
        f"key,value\ndb_{PW}," + "a" * 240 + "1\n",
        f"Use this:\nPwd=ab 1 {SHORT};Server=db1\n",
    ],
    ids=["xml", "xml_value_first", "argument", "pair_row", "connection"],
)
def test_holdback_releases_no_part_of_a_secret_shorter_than_its_window(text):
    text += MORE
    gp = group_policy("g", Policy(), stream_mode="holdback", holdback_chars=256)
    final = gp.output_guard.process(text)
    assert final.allowed and final.text != text
    for size in (1, 7, 64):
        held = Holdback(gp.output_guard, 256)
        out = "".join(held.feed(text[i : i + size]) for i in range(0, len(text), size))
        assert final.text.startswith(out)
