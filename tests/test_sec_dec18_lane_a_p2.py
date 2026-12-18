"""Dec 18 Lane A pass 2: terminal escapes and control characters inside a secret; the audit
reasons list read as a (name, value) pair; str subclasses in audit data."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from agentsec.middleware.audit import AuditLogger, FileSink
from agentsec.middleware.dlp import DlpPolicy
from agentsec.middleware.redact import find_sensitive, redact_text

ESC = "\x1b"
RED, OFF = ESC + "[01;31m" + ESC + "[K", ESC + "[m" + ESC + "[K"
AK = "AK" + "IA" + "QZ7RT2XW4VB6NM8P"
GH = "gh" + "p_" + "aB3xQ9" * 6
PW = "Zq9" + "xW4" + "vT7pL2"


def _hidden(text: str) -> bool:
    return not find_sensitive(text)


@pytest.mark.parametrize(
    "text,secret",
    [
        # grep --color=always AKIA: the match is coloured, the key runs on after it.
        ("aws_access_key_id = " + RED + AK[:4] + OFF + AK[4:], AK[4:]),
        # rg --color: the key name coloured apart from its value.
        (ESC + "[0m" + ESC + "[1m" + "pass" + "word" + ESC + "[0m=" + PW, PW),
        # jq -C: key and value in separate colours.
        (
            "{"
            + ESC
            + '[1;34m"pass'
            + 'word"'
            + ESC
            + "[0m:"
            + ESC
            + '[0;32m"'
            + PW
            + '"'
            + ESC
            + "[0m}",
            PW,
        ),
        # NUL, DEL, SO, a lone ESC, C1 controls and an OSC title inside a token.
        ("id " + AK[:8] + "\x01" + AK[8:], AK[8:]),
        ("tok " + GH[:10] + ESC + "Pq#0;2" + ESC + "\\" + GH[10:], GH[10:]),
        ("tok " + GH[:10] + "\x9d0;t\x9c" + GH[10:], GH[10:]),
        ("id " + AK[:8] + "\x7f" + AK[8:], AK[8:]),
        ("tok " + GH[:10] + "\x0e" + GH[10:], GH[10:]),
        ("tok " + GH[:10] + "\x9b" + GH[10:], GH[10:]),
        ("id " + AK[:8] + "\x9b31m" + AK[8:], AK[8:]),
        ("tok " + GH[:10] + ESC + "]0;x\x07" + GH[10:], GH[10:]),
        ("pass" + "\x7f" + "word=" + PW, PW),
    ],
)
def test_control_characters_do_not_hide_a_secret(text: str, secret: str) -> None:
    assert not _hidden(text), repr(text)
    assert secret not in redact_text(text)[0]
    action = DlpPolicy().scan_args("tool", {"x": text})
    assert action is not None


def test_coloured_secret_redacted_in_audit(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    AuditLogger(FileSink(path)).log(
        "tool_result", output="aws_access_key_id = " + RED + AK[:4] + OFF + AK[4:]
    )
    assert AK[4:] not in path.read_text()


@pytest.mark.parametrize(
    "text",
    [
        "plain " + ESC + "[1mbold" + ESC + "[0m text with no secret",
        "tab\tand\nlines\r\n kept",
        "log line\x1c\x1d\x1e\x1f separators",
    ],
)
def test_ordinary_coloured_text_not_flagged(text: str) -> None:
    assert _hidden(text)


@pytest.mark.parametrize(
    "probe",
    [
        ESC * 200_000,
        (ESC + "[") * 100_000,
        (ESC + "]") * 100_000,
        ("\x00a") * 100_000,
        (ESC + "[" + "1;" * 40) * 2_000,
    ],
)
def test_control_fold_linear(probe: str) -> None:
    start = time.process_time()
    find_sensitive(probe)
    assert time.process_time() - start < 5


def test_reasons_keep_every_reason(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    reasons = [
        "sensitive data in arguments (github_token)",
        "argument 'url': host '10.0.0.5' is a non-public address",
        "missing required argument 'password'",
        "per-session limit of 3 calls reached",
    ]
    AuditLogger(FileSink(path)).log("tool_decision", tool="t", verdict="deny", reasons=reasons)
    assert json.loads(path.read_text())["data"]["reasons"] == reasons


def test_reasons_still_redact_an_echoed_secret(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    AuditLogger(FileSink(path)).log("tool_decision", reasons=["unexpected argument " + GH])
    assert GH not in path.read_text()


class _LyingStr(str):
    def isascii(self) -> bool:
        return True

    def __len__(self) -> int:
        return 1

    def lower(self) -> str:
        return "x"


def test_str_subclass_methods_not_trusted(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    hidden = "token " + GH[:10] + "\u200b" + GH[10:]
    AuditLogger(FileSink(path)).log("tool_request", arguments={"x": _LyingStr(hidden)})
    assert GH[10:] not in path.read_text()


@pytest.mark.parametrize("lead", [ESC + " ", ESC + "[", ESC + "(", ESC])
def test_escape_before_a_token_does_not_take_its_first_letter(lead: str) -> None:
    text = "x " + lead + AK + " y"
    assert AK not in redact_text(text)[0]


def test_nul_separated_fields_are_not_joined_to_a_token() -> None:
    out = redact_text("X=" + GH + "\x00HOME=/root\x00README.md")[0]
    assert GH not in out
    assert out.endswith("\x00HOME=/root\x00README.md")
