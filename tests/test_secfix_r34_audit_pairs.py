"""r34: (name, value) pairs with a third item, a '-' value that is no argv flag, bytearray()
wrapped repr pairs, and PIN keys, which the audit log and DLP let through."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DlpPolicy
from tests.timing import cpu_budget

S = "Zq" + "8vW3kLm9" + "Tx"
PW = "pass" + "word"
KEY = "x-api-" + "key"
SSN = "2190" + "99999"
PIN = "4829" + "13"


def logged(**data):
    record = AuditLogger(MemorySink(), log_content=True).log("tool_result", **data)
    # Leave out the random hex fields: a digits-only secret (a PIN) can occur in a hash by chance.
    for random_field in ("hash", "prev_hash", "session_id", "ts"):
        record.pop(random_field, None)
    return json.dumps(record)


@pytest.mark.parametrize(
    "value",
    [
        (PW, S, "x"),
        [[PW, S, None]],
        (PW, "-" + S, "x"),
        [(PW, "-" + S, None)],
        [PW, "-" + S, "--verbose"],
        (PW.encode(), b"-" + S.encode(), b"x"),
        (KEY, "-" + S, "x"),
    ],
)
def test_object_pair_with_more_items_redacted(value):
    out = logged(v=value)
    assert S not in out and "[REDACTED:" in out


def test_object_ssn_pair_with_more_items_redacted():
    out = logged(v=("ssn", "-" + SSN, "x"))
    assert SSN not in out


@pytest.mark.parametrize(
    "text",
    [
        f"[('{PW}', '-{S}',)]",
        f"[('{PW}', '-{S}', 'x')]",
        f"('{PW}', '-{S}' # c\n)",
        f"[('{KEY}', '-{S}',)]",
        f"[('authorization', '-Bearer{S}', 'x')]",
        f"[(bytearray(b'{KEY}'), bytearray(b'{S}'))]",
        f"[(bytes(b'{PW}'), bytes(b'{S}'))]",
    ],
)
def test_text_pairs_redacted(text):
    out = logged(text=text)
    assert S not in out and "[REDACTED:" in out


@pytest.mark.parametrize(
    "value",
    [["sshpass", "-p", S, "ssh", "host"], "['sshpass', '-p', '" + S + "', 'ssh', 'host']"],
)
def test_argv_flag_still_redacts_the_value_after_it(value):
    out = logged(v=value)
    assert S not in out and "cli_credential" in out and "-p" in out


@pytest.mark.parametrize("args", [{"pin": PIN}, {"PIN": PIN}, {"user_pin": PIN}])
def test_pin_keys_are_credential_keys(args):
    assert DlpPolicy.from_dict({}).scan_args(args, "submit").action is not None
    out = logged(v=args)
    assert PIN not in out
    assert PIN not in logged(v=[(next(iter(args)), PIN)])


def test_wrapped_pair_stays_linear():
    text = "[(bytearray(b'a', " * 20_000
    with cpu_budget(5, "audit wrapped bytearray pairs"):
        logged(text=text)


@pytest.mark.parametrize(
    "args", [{"pin": "GPIO17"}, {"user_pin": "unassigned"}, {"pin": 17}, {"pin": "4829ab"}]
)
def test_pin_key_without_a_pin_value_is_logged(args):
    # r34 review: a structured pin key follows the text rule (pin=... takes 4-12 digits only).
    assert json.loads(logged(v=args))["data"]["v"] == args


@pytest.mark.parametrize("args", [{"pin": PIN}, {"pin": int(PIN)}, {"pin": [PIN]}])
def test_pin_key_with_a_pin_value_is_redacted(args):
    assert PIN not in logged(v=args)
    assert DlpPolicy.from_dict({}).scan_args({"pin": PIN}, "submit").action is not None


@pytest.mark.parametrize(
    "value",
    [(PW, "let" + "me" + "in", "admin"), ("--" + PW, "-X" + S)],
)
def test_pair_value_that_is_no_field_name_or_flag_redacted(value):
    out = logged(v=value)
    assert value[1] not in out and "[REDACTED:" in out


@pytest.mark.parametrize(
    "value",
    [[PW, "email", "name"], [PW, "user_name", "id"], ["--" + PW, "--verbose"], ["--" + PW, "-v"]],
)
def test_field_name_lists_and_flags_unchanged(value):
    assert json.loads(logged(v=value))["data"]["v"] == value
