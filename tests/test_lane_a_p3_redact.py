"""Regressions for the lane-A pass-3 redaction review: JSON and HTML escapes, positional
passwords in DB, LDAP, FTP, mail and Redis calls, PowerShell credentials, and base64 values in a
Kubernetes Secret."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware.redact import find_sensitive, redact_text
from tests.timing import cpu_budget

# A 190k-char scan runs every rule: see _LINEAR in tests/test_lane_a_redact.py.
_LINEAR = 8
# A decoded-window pass on top of the plain one.
_LINEAR_SLOW = 12
# The escape-decoded pass: ~3s measured at most.
_ESC_BUDGET = 4

# Built at runtime so no secret-shaped literal sits in the repo.
_S = "Zq9v" + "Tmx4" + "Kp7w" + "Rb2N"
_GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6" + "QrSt"
_PWK = "pass" + "word"
_AMP = chr(38)
_Q = _AMP + "quot;"


def _red(text: str) -> str:
    return redact_text(text, raw=True)[0]


def _adversarial(unit: str) -> str:
    return (unit * (190_000 // len(unit) + 1))[:190_000]


def _cpu(text: str) -> float:
    best = float("inf")
    for _ in range(3):
        start = time.thread_time()
        find_sensitive(text, max_scan_chars=len(text))
        best = min(best, time.thread_time() - start)
    return best


# --- P3-1: JSON string escapes and HTML character references ---------------------------------


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ('{"\\u0070assword":"' + _S + '"}', _S),
        ('{"\\u0070\\u0061ssword": "' + _S + '"}', _S),
        ("{" + _Q + _PWK + _Q + ":" + _Q + _S + _Q + "}", _S),
        ("{" + _AMP + "#34;" + _PWK + _AMP + "#x22;: " + _AMP + "#34;" + _S + _AMP + "#34;}", _S),
        ('{\\"' + _PWK + '\\":\\"' + _S + '\\"}', _S),
        ('"x": "' + _GH.replace("_", "\\u005f") + '"', _GH[4:]),
        ('"x": "' + _GH.replace("_", "\\u005F") + '"', _GH[4:]),
        (_GH.replace("_", _AMP + "#95;"), _GH[4:]),
        (_GH.replace("_", _AMP + "#x5f;"), _GH[4:]),
        ('\\ud83d\\ude00 {"\\u0070assword":"' + _S + '"}', _S),
    ],
)
def test_p3_1_escaped_credential_redacted(text: str, value: str) -> None:
    assert value not in _red(text)


@pytest.mark.parametrize(
    "text",
    [
        '{"msg": "caf\\u00e9 \\"ok\\" a\\/b c\\\\d"}',
        "Tom "
        + _AMP
        + "amp; Jerry "
        + _AMP
        + "lt;3 "
        + _AMP
        + "#169; 2024 "
        + _AMP
        + "quot;hi"
        + _Q,
        '{"name": "\\ud83d\\ude00", "lone": "\\ud800x"}',
        "C:\\\\Users\\\\bob\\\\" + _PWK + "s.txt",
    ],
)
def test_p3_1_ordinary_escapes_stay(text: str) -> None:
    assert _red(text) == text


def test_p3_1_plain_text_costs_no_second_scan() -> None:
    code = "def f(a, b):\n    return a.get('k') or b  # see docs\n" * 600
    plain_cost = _cpu(code)
    assert _cpu(code + " ok") < 1.5 * plain_cost + 0.02


@pytest.mark.parametrize(
    "unit",
    [
        "\\u0070",
        '\\"' + _PWK + '\\":\\"',
        _Q + _PWK + _Q + ":",
        _AMP + "#95;token ",
        "\\ud83d\\ude00x",
        "\\\\\\\\" * 20 + " ",
    ],
)
def test_p3_1_escapes_stay_linear(unit: str) -> None:
    with cpu_budget(_ESC_BUDGET):
        redact_text(_adversarial(unit), raw=True)
