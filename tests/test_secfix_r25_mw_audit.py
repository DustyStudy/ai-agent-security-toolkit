"""Regressions for the round-25 middleware audit review: a CLI credential flag and its value
as separate argv elements (["mysql", "--password", pw]) or as items of a JSON array in a
string were logged in clear and not blocked, while the same command as one string was."""

from __future__ import annotations

import json
import subprocess  # noqa: S404 - only its error type
import time

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.dlp import DlpPolicy
from agentsec.middleware.redact import redact_text
from agentsec.sandbox.guard import ToolGuard
from agentsec.sandbox.policy import Policy
from agentsec.types import ToolCall

_PW = "Hunter" + "2Secret9"  # built at runtime: a literal trips secret scanners

ARGV = [
    ["-u", "root", "--password", _PW],
    ["mysql", "--password", _PW],
    ["git", "clone", "--token", _PW],
    ["--api-key", _PW, "--x"],
    ["sshpass", "-p", _PW, "ssh", "host"],
    ["docker", "login", "-u", "me", "-p", _PW],
    ["mysql", "-u", "root", "-p", _PW],
    ["curl", "-u", "me:" + _PW, "https://x.example"],
]


def _logged(value: object) -> str:
    sink = MemorySink()
    AuditLogger(sink).log("tool_request", arguments={"args": value})
    return json.dumps(sink.records[-1]["data"])


@pytest.mark.parametrize("argv", ARGV)
def test_argv_credential_is_redacted_in_audit(argv: list[str]) -> None:
    out = _logged(argv)
    assert _PW not in out and "[REDACTED:" in out, out


@pytest.mark.parametrize("argv", ARGV)
def test_argv_tuple_credential_is_redacted_in_audit(argv: list[str]) -> None:
    assert _PW not in _logged(tuple(argv))


@pytest.mark.parametrize("argv", ARGV)
def test_json_array_credential_is_redacted(argv: list[str]) -> None:
    texts = (
        json.dumps({"args": argv}),
        json.dumps(json.dumps({"args": argv})),
        str(argv),  # a Python list repr, as in a CalledProcessError message
        str(subprocess.CalledProcessError(1, argv)),
    )
    for text in texts:
        assert _PW not in redact_text(text, raw=True)[0], text
        assert _PW not in _logged(text)


@pytest.mark.parametrize(
    "text",
    [
        'subprocess.run(["mysql", "--password", password])',
        "cmd = ['sshpass', '-p', secret, 'ssh', host]",
        '["--password", "--verbose"]',
    ],
)
def test_code_argv_without_a_quoted_value_is_unchanged(text: str) -> None:
    assert redact_text(text, raw=True)[0] == text


@pytest.mark.parametrize("argv", ARGV)
def test_argv_credential_is_blocked_by_dlp(argv: list[str]) -> None:
    dlp = DlpPolicy()
    for args in ({"args": argv}, {"args": json.dumps({"args": argv})}):
        result = dlp.scan_args(args, "run")
        assert result.action == "block", (args, result)


def test_argv_redacts_only_the_value() -> None:
    sink = MemorySink()
    AuditLogger(sink).log("x", args=["-u", "root", "--password", _PW, "db"])
    assert sink.records[-1]["data"]["args"] == [
        "-u",
        "root",
        "--password",
        "[REDACTED:cli_credential]",
        "db",
    ]


def test_argv_reports_one_match_per_secret() -> None:
    # An element's own finding is not reported again from the joined command line.
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    result = DlpPolicy().scan_args({"args": ["aws", "--key", key]}, "run")
    assert [m.location for m in result.matches] == ["arguments.args[2]"]
    result = DlpPolicy().scan_args({"args": ["mysql", "--password", _PW]}, "run")
    assert [(m.kind, m.location) for m in result.matches] == [
        ("cli_credential", "arguments.args.(joined)")
    ]


@pytest.mark.parametrize(
    "argv",
    [
        ["--password", "--verbose", "x"],
        ["ls", "-la", "/tmp"],
        ["password", "email", "name"],
        ["sshpass", "-p", "-x"],
    ],
)
def test_argv_without_a_credential_is_unchanged(argv: list[str]) -> None:
    sink = MemorySink()
    AuditLogger(sink).log("x", args=argv)
    assert sink.records[-1]["data"]["args"] == argv
    assert DlpPolicy().scan_args({"args": argv}, "run").action is None
    assert "REDACTED" not in redact_text(json.dumps(argv), raw=True)[0]


def test_tool_guard_blocks_and_redacts_argv() -> None:
    pol = Policy.from_dict(
        {"tools": {"run": {"args": {"alias": {"type": "string"}, "args": {"type": "any"}}}}}
    )
    sink = MemorySink()
    guard = ToolGuard(pol, audit=AuditLogger(sink))
    call = ToolCall(
        name="run", arguments={"alias": "mysql", "args": ["-u", "root", "--password", _PW]}
    )
    decision = guard.authorize(call)
    assert decision.verdict == "deny", decision
    assert _PW not in json.dumps(sink.records)


def test_long_argv_is_scanned_in_windows() -> None:
    # The joined command line past the scan limit is still read, in overlapping windows.
    argv = ["x" * 1000] * 300 + ["--password", _PW]
    assert _PW not in _logged(argv)
    assert DlpPolicy().scan_args({"args": argv}, "run").action == "block"


@pytest.mark.parametrize(
    "text",
    [
        '"--password", ' * 20_000,
        '"sshpass", ' * 20_000,
        '"mysql", "-p", ' * 15_000,
        '"docker", "login", ' * 15_000,
        '"curl", "-u", ' * 15_000,
    ],
)
def test_json_argv_rules_stay_linear(text: str) -> None:
    start = time.perf_counter()
    redact_text(text[:200_000], raw=True)
    assert time.perf_counter() - start < 5


# Review of the fix: code naming a flag is no argv, a non-string element must not hide the rest
# of the list, the LiteLLM keyed scan reads argv too, and pretty-printed JSON is still an array.


@pytest.mark.parametrize(
    "code",
    [
        '@click.option("--password", "password", hide_input=True)',
        "@click.option('--token', 'auth_token')",
        '@click.option("--api-key", "api_key", envvar="API_KEY")',
        'opts = ("--client-secret", "CLIENT_SECRET")',
        '{"flag": "--password", "value": "x"}',
    ],
)
def test_code_naming_a_credential_flag_is_unchanged(code: str) -> None:
    assert redact_text(code, raw=True)[0] == code
    assert DlpPolicy().scan_args({"content": code}, "write_file").action is None


@pytest.mark.parametrize(
    "argv",
    [
        ["-h", "db", "-P", 3306, "--password", _PW],
        ["mysql", None, "--password", _PW],
        [{"a": 1}, "--password", _PW],
        ["mysql", "--password", _PW, 2.5, True],
    ],
)
def test_argv_with_non_string_elements(argv: list[object]) -> None:
    assert _PW not in _logged(argv)
    assert DlpPolicy().scan_args({"args": argv}, "run").action == "block"


def test_argv_keeps_untouched_numbers() -> None:
    sink = MemorySink()
    AuditLogger(sink).log("x", args=["-P", 3306, "--password", _PW])
    assert sink.records[-1]["data"]["args"] == [
        "-P",
        3306,
        "--password",
        "[REDACTED:cli_credential]",
    ]


def test_tool_guard_blocks_argv_with_a_port_number() -> None:
    pol = Policy.from_dict(
        {"tools": {"run": {"args": {"alias": {"type": "string"}, "args": {"type": "any"}}}}}
    )
    sink = MemorySink()
    guard = ToolGuard(pol, audit=AuditLogger(sink))
    args = ["-h", "db", "-P", 3306, "--password", _PW]
    decision = guard.authorize(ToolCall(name="run", arguments={"alias": "mysql", "args": args}))
    assert decision.verdict == "deny", decision
    assert _PW not in json.dumps(sink.records)


def test_keyed_texts_read_argv_without_the_parts_own_matches() -> None:
    from agentsec.integrations.litellm_policy import _keyed

    dlp = DlpPolicy()
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    body = {"content": [{"type": "tool_use", "input": {"args": ["-u", "root", "--password", _PW]}}]}
    keyed = _keyed(dlp, body)
    assert keyed is not None
    assert [m.kind for t in keyed for m in dlp.scan(t, "upstream").matches] == ["cli_credential"]
    # A part's own finding is scanned in place, not again from the line.
    assert dlp.keyed_texts({"args": ["aws", "--key", key]}) == ["args", "aws", "--key", key]


def test_pretty_printed_json_argv_is_redacted() -> None:
    text = json.dumps({"args": ["-u", "root", "--password", _PW]}, indent=2)
    assert _PW not in redact_text(text, raw=True)[0]
    assert _PW not in _logged(text)
    assert DlpPolicy().scan_args({"a": text}, "run").action == "block"


@pytest.mark.parametrize(
    "text",
    [
        '"--password",\n ' * 20_000,
        ('"--password", "' + "a" * 50) * 4_000,
        '"--password", "\\\\' * 15_000,
        '\\"--password\\", \\"a\\\\' * 10_000,
    ],
)
def test_argv_item_check_stays_linear(text: str) -> None:
    start = time.perf_counter()
    redact_text(text[:200_000], raw=True)
    assert time.perf_counter() - start < 5
