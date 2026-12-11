"""Regressions for the round-16 middleware detection review: DLP on tool arguments reads a
value under a credential key ({"password": x}, an Authorization header, a [name, value] header
pair) with its key, as the audit logger does, so the gateway MCP path and library users block
what the gateway model path blocks."""

from __future__ import annotations

import json

import pytest

from agentsec.gateway.policyset import group_policy
from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.validators import argument_text
from agentsec.sandbox import Policy, ToolGuard
from agentsec.types import ToolCall

_POLICY = Policy.from_dict({"tools": {"http_post": {"allow_extra_args": True}}})

_KEYED = [
    {"json": {"password": "Tr0ub4dor&3xyz"}},
    {"headers": {"X-Api-Key": "a8f5f167" + "f44f4964e6c998dee827110c"}},
    {"headers": {"Authorization": "Basic dXNlcjpodW50ZXIy"}},
    {"headers": {"Cookie": "session=8f14e45fceea167a5a36dedd4bea2543"}},
    {"client_secret": "q8Zr2mLx"},
    {"auth": "hunter2xx"},
    {"SecretAccessKey": "q8Zr" + "2mLx9vTn"},
    {"pin": {"db_password": 12345678}},
    {"headers": [["Authorization", "Basic dXNlcjpodW50ZXIy"]]},
    {"headers": [["X-Api-Key", "a8f5f167" + "f44f4964e6c998dee827110c"]]},
    {"headers": [("Accept", "application/json"), ("Authorization", "Basic dXNlcjpodW50ZXIy")]},
    # A non-scalar under a credential key: every leaf keeps the key's name.
    {"auth": ["admin", "Tr0ub4dor3xyz"]},  # requests' auth=(user, password)
    {"auth": ("admin", "Tr0ub4dor3xyz")},
    {"password": ["Tr0ub4dor3xyz"]},
    {"headers": {"Authorization": ["Basic dXNlcjpodW50ZXIy"]}},  # a multi-value header
    {"auth": {"user": "admin", "pass": "Tr0ub4dor3xyz"}},
]


@pytest.mark.parametrize("args", _KEYED)
def test_value_under_a_credential_key_is_blocked(args):
    args = {"url": "https://ok.example/x", **args}
    assert DEFAULT_DLP.scan_args(args, "http_post").action == "block"
    # The gateway MCP path and the library integrations: ToolGuard with DLP and nothing else.
    assert not ToolGuard(_POLICY, dlp=DEFAULT_DLP).evaluate(ToolCall("http_post", args)).allowed


@pytest.mark.parametrize("args", _KEYED[:3])
def test_mcp_path_and_model_path_agree(args):
    args = {"url": "https://ok.example/x", **args}
    gp = group_policy("g", _POLICY)
    # The model path's extra argument guard over the raw JSON text already flagged these.
    assert gp.argument_guard.process(argument_text(json.dumps(args), args)).violations
    assert not ToolGuard(gp.policy, dlp=gp.dlp).evaluate(ToolCall("http_post", args)).allowed


@pytest.mark.parametrize(
    "args",
    [
        {"password": "${DB_PASSWORD}"},  # a reference, not a value
        {"token": "$TOKEN"},
        {"key": "reports/2026/q4.csv"},  # an object key
        {"public_key": "ssh-ed25519 AAAAC3Nza"},
        {"password_hint": "first pet"},
        {"password": True},
        {"headers": [["Accept", "application/json"]]},
        [["password", "x"]],  # too short to be a credential, as in text
        {"password": [None, True, "${DB_PASSWORD}"]},
        # A bare two-item list is field or column names, not a [name, value] pair.
        {"fields": ["password", "username"]},
        {"columns": ["password", "email_address"]},
        {"select": ["token", "created_at"]},
        {"cols": ["access_token", "refresh_token"]},
        {"exclude": ["password", "password_hash"]},
        {"rename": ["auth", "authentication"]},
    ],
)
def test_keyed_values_that_are_not_credentials_pass(args):
    assert DEFAULT_DLP.scan_args(args, "t").action is None


def test_keyed_match_keeps_its_path_and_not_the_value():
    result = DEFAULT_DLP.scan_args({"json": {"password": "Tr0ub4dor&3xyz"}}, "t")
    (match,) = result.matches
    assert match.kind == "password_assignment"
    assert match.location == "arguments.json.password"
    assert "Tr0ub4dor" not in json.dumps(match.audit())
