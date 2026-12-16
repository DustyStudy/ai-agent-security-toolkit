"""Lane A P2: DLP duplicate JSON keys, fail-closed walks, hidden attributes; audit views."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware.dlp import DlpPolicy, ssn_labelled

REST = "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z" + "Ab"
VAL = "gh" + REST
ESC = "\\u0067h" + REST  # JSON escape of the leading g
PK = "pass" + "word"
PKESC = "pass\\u0077ord"


def _act(args: object) -> str:
    return DlpPolicy().scan_args(args, "t").action


@pytest.mark.parametrize(
    "body",
    [
        '{"note": "' + ESC + '", "note": "ok"}',
        '{"a": {"note": "' + ESC + '", "note": "ok"}}',
        '[{"note": "ok", "note": "' + ESC + '", "note": "ok"}]',
        '{"' + PKESC + '": "red fox ate pie", "' + PKESC + '": "$HOME"}',
    ],
)
def test_duplicate_json_keys_every_value_scanned(body: str) -> None:
    assert _act({"body": body}) == "block"


def test_ordinary_json_unchanged() -> None:
    assert _act({"body": json.dumps({"note": "ok", "n": [1, 2], "a": {"b": "c"}})}) is None
    assert _act({"body": '{"note": "ok", "note": "fine"}'}) is None


def test_ssn_labelled_reads_duplicate_keys() -> None:
    nine = "1234" + "56789"
    texts = [t for _, t in ssn_labelled({"b": '{"ssn": "' + nine + '", "ssn": "x"}'})]
    assert f"ssn: {nine}" in texts
