"""Redaction after round 3 of the Dec 27 review: empty strings in code, files in JSON strings,
PowerShell here-strings, escaped heredocs and the shell's <<< with a command."""

from __future__ import annotations

import html
import json

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from agentsec.middleware.validators import OutputGuard
from tests.timing import cpu_budget

# Fake secrets, joined at runtime.
S = "Zq9v" + "Tmx4" + "Lp7R" + "w2Kd"
T = "Hj3n" + "Xc8b" + "Vf5g" + "Ys1m"
PW = "pass" + "word"
SECRET = "client_" + "secret"
GUARD = OutputGuard.default()


def _hidden(text: str, *, args: bool = True) -> None:
    """No reader shows a secret of ``text``, and a tool call that carries it is blocked."""
    guard = GUARD.process(text)
    shown = redact_text(text)[0], DEFAULT_DLP.scan(text, "output").text, guard.text
    for reader in shown if guard.allowed else shown[:2]:
        assert S not in reader, reader
        assert T not in reader, reader
    if args:
        assert DEFAULT_DLP.scan_args({"x": text}, "http").action == "block"


def _kept(text: str) -> None:
    assert redact_text(text)[0] == text
    assert DEFAULT_DLP.scan(text, "output").text == text
    guard = GUARD.process(text)
    assert guard.allowed
    assert guard.text == text
    assert DEFAULT_DLP.scan_args({"x": text}, "http").action is None


# --- An empty string in code ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        f'useState({{ email: "", {PW}: "", remember: false }});\nreturn <Login title="Sign in" />;\n',
        f'def login(user="", {PW}="", host="db1"):\n    return connect(user, host)\n',
        f'{PW} = ""\nhost = "db1"\nprint("ready")\n',
        'setToken(""); state.token = ""; localStorage.removeItem("session"); go("/login");\n',
        f'x={{{PW}:"",name:"al",address:"12 High St"}};go()',
    ],
)
def test_an_empty_credential_in_code_is_kept(code: str) -> None:
    for text in (code, json.dumps({"o": code}), json.dumps({"o": json.dumps({"i": code})})):
        _kept(text)


@pytest.mark.parametrize("lead", ["", " ", ",", ";", ")", "}"])
def test_a_doubled_quote_still_opens_a_value(lead: str) -> None:
    for text in (
        f'id,data\n1,"{{""user"": """", ""{PW}"": ""{lead}{S}""}}"\n',
        f'var s = @"{{""{PW}"":""{lead}{S}""}}";\n',
        f"INSERT INTO t VALUES ('{{''{PW}'': ''{lead}{S}''}}');\n",
    ):
        _hidden(text)
        _hidden(json.dumps({"o": text}))


def test_a_value_after_an_empty_one_is_hidden() -> None:
    _hidden(json.dumps({"o": f'x={{{PW}:"",{PW}2:"{S}"}}'}))
    _hidden(json.dumps({"o": f'{PW} = ""; api_key = "{S}"; go()'}))
