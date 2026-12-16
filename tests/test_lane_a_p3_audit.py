"""Lane A pass 3: a credential named in an argv or command line, int-keyed and tuple-keyed
dicts, long keys, and ints too long for text in the audit log."""

from __future__ import annotations

import json
from typing import Any

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.cef import format_cef
from tests.timing import cpu_budget

S = "Zq" + "8vW3kLm9" + "Tx"
PW = "pass" + "word"
SAK = "aws_" + "secret_" + "access_" + "key"
AK = "API_" + "K" + "EY"
TOK = "TOK" + "EN"


def _log(value: object, **kw: object) -> str:
    rec = AuditLogger(MemorySink(), **kw).log("tool_request", tool="shell", args=value)  # type: ignore[arg-type]
    return json.dumps(rec) + format_cef(rec)


LEAKS = {
    "aws_set": ["aws", "configure", "set", SAK, S],
    "aws_set_text": "aws configure set " + SAK + " " + S,
    "git_cfg": ["git", "config", "--global", "user." + PW, S],
    "git_cfg_text": "git config --global user." + PW + " '" + S + "'",
    "npm_cfg": ["npm", "config", "set", "_auth" + TOK.title(), S],
    "npm_registry": ["npm", "config", "set", "//registry.example/:_auth" + TOK.title(), S],
    "dotenv_set": ["dotenv", "set", AK, S],
    "set_verb_bare_name": ["tool", "config", "set", PW, S],
    "rclone": ["rclone", "config", "create", "r", "s3", "secret_access_key", S],
    "security_w": ["security", "add-generic-" + PW, "-a", "u", "-s", "svc", "-w", S],
    "security_w_text": "security add-internet-" + PW + " -a u -s host -w " + S,
    "vault_login": ["vault", "login", S],
    "redis_auth": ["redis-cli", "AUTH", S],
    "redis_auth_user": ["redis-cli", "-h", "h", "AUTH", "default", S],
    "redis_auth_txt": "AUTH default " + S,
    "intkey_argv_dict": {0: "mysql", 1: "--" + PW, 2: S},
    "intkey_values": {0: "mysql", 1: "--" + PW, 2: S}.values(),
    "argv_none_between": ["mysql", "--" + PW, None, S],
    "tuple_key": {("authorization",): S},
    "tuple_key_pair": {("svc", PW): S},
    "key_long_suffix": {PW + "_" * 250: S},
}


@pytest.mark.parametrize("name", list(LEAKS))
def test_credential_value_is_redacted(name: str) -> None:
    out = _log(LEAKS[name])
    assert S not in out and "[REDACTED:" in out


KEPT = [
    ["grep", PW, "file.txt"],
    "grep " + PW + " file.txt",
    ["ls", "token_dir"],
    ["echo", "secret"],
    ["git", "config", "user.name", "alice"],
    "git config user.name alice",
    ["kubectl", "get", "secret", "mysecret"],
    ["kubectl", "create", "secret", "generic", "mysecret"],
    ["find", ".", "-name", PW],
    ["git", "config", "user." + PW, "$GIT_PW"],
    ["git", "config", "user." + PW, "${GIT_PW}"],
    ["npm", "config", "set", "_auth" + TOK.title(), "--location=project"],
    ["security", "add-generic-" + PW, "-a", "u", "-w"],
    ["vault", "login", "-method=userpass"],
    ["redis-cli", "GET", "auth"],
    [PW, "api_key", "email"],
]


@pytest.mark.parametrize("value", KEPT, ids=str)
def test_no_credential_value_is_kept(value: object) -> None:
    rec = AuditLogger(MemorySink()).log("tool_request", args=value)
    assert rec["data"]["args"] == value


@pytest.mark.parametrize("redact", [True, False])
def test_int_too_long_for_text_is_logged_as_a_placeholder(redact: bool) -> None:
    big = 10**5000
    rec = AuditLogger(MemorySink(), redact=redact).log(
        "tool_result", result=big, argv=["x", big], items={"pin": big}
    )
    assert rec["data"]["result"].startswith("<int: ~5001 digits")
    json.dumps(rec)


def test_named_value_scan_is_linear() -> None:
    # Measured ~4s and ~3s thread CPU on a quiet dev machine (doubling the size doubles it).
    with cpu_budget(8, "argv of 25k --password"):
        _log(["--" + PW] * 25_000)
    with cpu_budget(7, "100k backslashes"):
        _log("\\" * 100_000)


@pytest.mark.parametrize(
    "text",
    [
        "&quot;" + PW + "&quot;:&quot;" + S + "&quot;",  # HTML-escaped JSON in a page attribute
        '{"\\u0070assword": "' + S + '"}',  # a JSON escape in the key's name
    ],
)
def test_escaped_credentials_in_a_tool_result_are_redacted(text: str) -> None:
    rec = AuditLogger(MemorySink()).log("tool_result", tool="fetch", result=text)
    assert S not in json.dumps(rec) + format_cef(rec)


@pytest.mark.parametrize("make", [lambda: 10**4400, lambda: (10**5000,), lambda: -(10**4400)])
def test_huge_int_keys_do_not_lose_the_record(make: Any) -> None:
    key = make()
    for redact in (True, False):
        rec = AuditLogger(MemorySink(), redact=redact).log("tool_result", result={key: "a"})
        assert "digits>" in json.dumps(rec)
