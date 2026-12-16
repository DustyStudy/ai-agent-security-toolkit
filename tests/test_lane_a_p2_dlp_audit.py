"""Lane A P2: DLP duplicate JSON keys, fail-closed walks, hidden attributes; audit views."""

from __future__ import annotations

import collections.abc as cabc
import enum
import json
from collections.abc import Iterator
from dataclasses import dataclass, field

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


class _BadKey:
    def __str__(self) -> str:
        raise RuntimeError("no str")

    def __hash__(self) -> int:
        return 1


class _Strict:
    def __getattribute__(self, n: str) -> object:
        raise RuntimeError("locked " + n)


class _BadMap(cabc.Mapping[str, object]):
    def __getitem__(self, k: str) -> object:
        raise RuntimeError("x")

    def __iter__(self) -> Iterator[str]:
        return iter(["a"])

    def __len__(self) -> int:
        return 1


class _BadColl(cabc.Collection[object]):
    def __contains__(self, x: object) -> bool:
        return False

    def __iter__(self) -> Iterator[object]:
        raise RuntimeError("iter")

    def __len__(self) -> int:
        return 1


@pytest.mark.parametrize(
    "args",
    [
        {"n": 10**5000},
        {PK: 10**5000},
        {"argv": ["--port", 10**5000]},
        {_BadKey(): "v"},
        {"c": _Strict()},
        {"c": _BadMap()},
        {"c": _BadColl()},
    ],
)
def test_unreadable_arguments_block_not_raise(args: object) -> None:
    r = DlpPolicy().scan_args(args, "t")
    assert r.action == "block"
    assert {m.kind for m in r.matches} == {"scan_limit"}
    assert DlpPolicy().keyed_texts(args) is None


@dataclass
class _Box:
    user: str
    val: str = field(repr=False)


class _Named:
    def __init__(self) -> None:
        self.val = VAL

    def __str__(self) -> str:
        return "Named()"


class _Prop:
    def __init__(self) -> None:
        self._t = VAL[::-1]

    @property
    def val(self) -> str:
        return self._t[::-1]


class _E(enum.Enum):
    K = VAL


@pytest.mark.parametrize("obj", [_Box("bob", VAL), _Named(), _Prop(), _E.K])
def test_hidden_attributes_scanned(obj: object) -> None:
    assert _act({"c": obj}) == "block"
    assert VAL in " ".join(DlpPolicy().keyed_texts({"c": obj}) or [])


def test_plain_objects_still_read_as_text() -> None:
    import datetime
    import pathlib

    assert _act({"p": pathlib.Path("/tmp/x"), "d": datetime.date(2026, 1, 1), "t": int}) is None
    assert _act({"c": _Box("bob", "fine")}) is None
