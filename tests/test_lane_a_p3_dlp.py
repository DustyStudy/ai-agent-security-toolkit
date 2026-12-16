"""Lane A P3: a JSON-escaped token in a string that is not strict whole-document JSON."""

from __future__ import annotations

import json
import os
import subprocess  # noqa: S404 - busy children for the loaded-host test
import sys

import pytest

from agentsec.middleware.dlp import DlpConfigError, DlpPolicy, ssn_labelled
from tests.timing import cpu_budget

TOKEN = "gh" + "p_" + "aB3x" * 9
ESC = f"\\u{ord(TOKEN[0]):04x}" + TOKEN[1:]  # the token's first char as a JSON escape
INNER = '{"msg":"' + ESC + '"}'
NINE = "234" + "56" + "7891"


def _act(args: object) -> str | None:
    return DlpPolicy().scan_args(args, "http_post").action


def test_control_strict_json_blocks() -> None:
    assert json.loads(INNER)["msg"] == TOKEN
    assert _act({"body": INNER}) == "block"


@pytest.mark.parametrize(
    "body",
    [
        '{"index":{}}\n' + INNER + "\n",  # NDJSON bulk body
        json.dumps(INNER),  # a JSON string holding JSON
        "\ufeff" + INNER,  # BOM prefix
        INNER[:-1] + ',"n":"a\tb"}',  # raw tab in another field
        INNER + " trailing garbage",  # trailing data
        INNER[:-2],  # cut off: not JSON at all
        "msg=" + ESC,  # plain text with the escape
    ],
)
def test_escaped_token_blocks(body: str) -> None:
    assert _act({"url": "https://logs.example/_bulk", "body": body}) == "block"


def test_surrogate_pair_and_short_escapes_decode() -> None:
    body = "x\\ud83d\\ude00 \\/" + ESC
    assert _act({"body": body}) == "block"


def test_ndjson_keeps_keys() -> None:
    body = '{"index":{}}\n{"password":"hunter2-correct-horse"}\n'
    assert _act({"body": body}) == "block"


@pytest.mark.parametrize(
    "text",
    [
        "C:\\\\users\\\\x\\\\new",  # escaped Windows path
        "C:\\users\\x\\new",
        r"^\d+\.\w{3}\s*$",  # a regex
        r"\frac{a}{b} \textbf{x} \nabla \u",  # LaTeX
        '"quoted plain text"',
        "[INFO] started",
    ],
)
def test_backslash_text_still_allowed(text: str) -> None:
    assert _act({"body": text}) is None


def test_ssn_labelled_reads_lenient_json() -> None:
    for body in (
        '{"a":1}\n{"ssn":"' + NINE + '"}\n',
        "\ufeff" + '{"ssn":"' + NINE + '"}',
        json.dumps('{"ssn":"' + NINE + '"}'),
        '{"ssn":"' + NINE + '","n":"a\tb"}',
    ):
        assert [t for _, t in ssn_labelled({"b": body})] == ["ssn: " + NINE]


@pytest.mark.parametrize(
    ("unit", "budget"),
    [("\\u0041", 4.0), ("\\u0041\\n\\/\\\\x\\ud83d\\ude00\\q", 8.0)],  # ~2x measured CPU
)
def test_escape_view_is_linear(unit: str, budget: float) -> None:
    text = (unit * (190_000 // len(unit)))[:190_000]
    with cpu_budget(budget, unit):
        assert _act({"body": text}) is None


ESC2 = "\\" + ESC  # the escape's backslash escaped too: two rounds to the token


@pytest.mark.parametrize("body", ["msg=" + ESC2, '{"msg":"' + ESC2 + '"}'])
def test_double_escaped_token_blocks(body: str) -> None:
    assert _act({"body": body}) == "block"


@pytest.mark.parametrize(
    "text",
    ["C:\\\\\\\\users\\\\\\\\new", "\\\\u0041\\\\u00e9 \\\\n", "a\\\\\\\\ub b\\\\\\\\uZZZZ"],
)
def test_double_escaped_plain_text_allowed(text: str) -> None:
    assert _act({"body": text}) is None


@pytest.mark.parametrize("unit", ["\\\\u0041", "x\\\\u0041", "\\\\u005c"])
def test_double_escape_view_is_linear(unit: str) -> None:
    text = (unit * (190_000 // len(unit)))[:190_000]
    with cpu_budget(4.0, unit):
        assert _act({"body": text}) is None


def test_argv_join_counts_against_the_unit_cap() -> None:
    items = ["word " * 19 for _ in range(9_999)]  # ~950k chars: with the join, past the cap
    with cpu_budget(10.0):  # ~5 s measured on a loaded machine (was ~14 s, then allowed)
        result = DlpPolicy().scan_args({"b": items}, "t")
    assert result.matches[0].kind == "scan_limit"
    size = sum(map(len, items))
    assert size <= result.matches[0].length < 1.01 * size  # the arguments' size, not twice it
    small = ["mysql", "--password", "hunter2-correct-horse"]
    assert DlpPolicy().scan_args({"b": small}, "t").action == "block"  # the line still scans


def _detector(pattern: str, example: str) -> dict[str, object]:
    return {"kind": "acme_id", "category": "nhi", "pattern": pattern, "examples": [example]}


def test_redos_guard_refuses_a_catastrophic_pattern() -> None:
    with pytest.raises(DlpConfigError, match="adversarial"):
        DlpPolicy.from_dict({"detectors": [_detector(r"(a+)+$", "aaa")]})


def test_redos_guard_loads_a_valid_detector_on_a_loaded_host() -> None:
    # Busy processes stretch wall time; the guard measures the probe's own CPU time.
    burn = [sys.executable, "-c", "while True: pass"]
    busy = [subprocess.Popen(burn) for _ in range(2 * (os.cpu_count() or 2))]  # noqa: S603
    try:
        p = DlpPolicy.from_dict(
            {"detectors": [_detector(r"acme_[a-z0-9]{32}", "acme_" + "a" * 32)]}
        )
    finally:
        for proc in busy:
            proc.kill()
            proc.wait()
    assert p.detectors
