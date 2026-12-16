"""Lane A P2: DLP duplicate JSON keys, fail-closed walks, hidden attributes; audit views."""

from __future__ import annotations

import collections
import collections.abc as cabc
import enum
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from agentsec.middleware.audit import AuditLogger, FileSink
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


class _Slot:
    __slots__ = ("__val", "unset")

    def __init__(self) -> None:
        self.__val = VAL

    def __str__(self) -> str:
        return "Slot()"


class _Prop:
    calls = 0

    def __str__(self) -> str:
        return "Prop()"

    @property
    def val(self) -> str:
        _Prop.calls += 1
        raise AttributeError("lazy")

    @property
    def me(self) -> _Prop:
        return self


class _E(enum.Enum):
    K = VAL


@pytest.mark.parametrize("obj", [_Box("bob", VAL), _Named(), _Slot(), _E.K])
def test_hidden_attributes_scanned(obj: object) -> None:
    assert _act({"c": obj}) == "block"
    assert VAL in " ".join(DlpPolicy().keyed_texts({"c": obj}) or [])


def test_plain_objects_still_read_as_text() -> None:
    import datetime
    import pathlib

    assert _act({"p": pathlib.Path("/tmp/x"), "d": datetime.date(2026, 1, 1), "t": int}) is None
    assert _act({"c": _Box("bob", "fine")}) is None


def test_attribute_walk_is_best_effort() -> None:
    import logging
    import threading

    class _Cyc:
        def __str__(self) -> str:
            return "c"

    c = _Cyc()
    c.me = c  # type: ignore[attr-defined]
    deep: dict[str, object] = {"v": "fine"}
    for _ in range(6):
        deep = {"d": deep}
    big = _Named()
    big.val = deep  # type: ignore[assignment]  # past the walk's depth: scan the text, not block
    for obj in (logging.getLogger("z"), threading.Thread(), c, _Prop(), big):
        assert _act({"x": obj}) is None
    assert _Prop.calls == 0  # properties are never read: they run code


AV = "Zq" + "9vT" + "mx4" + "Lp"


class _Env(cabc.Mapping[str, str]):
    def __init__(self, d: dict[str, str]) -> None:
        self._d = d

    def __getitem__(self, k: str) -> str:
        return self._d[k]

    def __iter__(self) -> Iterator[str]:
        return iter(self._d)

    def __len__(self) -> int:
        return len(self._d)


def _logged(tmp_path: Path, args: object) -> str:
    rec = AuditLogger(FileSink(tmp_path / "a.jsonl")).log("tool_request", tool="t", args=args)
    return json.dumps(rec) + (tmp_path / "a.jsonl").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "make",
    [
        lambda d: _Env(d).values(),
        lambda d: collections.ChainMap(d).values(),
        lambda d: {"outer": _Env(d).values()},
    ],
)
def test_abc_mapping_values_redacted_under_keys(tmp_path: Path, make: Any) -> None:
    d = {"DB_" + PK.upper(): AV, "HOME": "/h"}
    out = _logged(tmp_path, make(d))
    assert AV not in out
    assert "/h" in out


def test_int_keyed_values_read_as_argv(tmp_path: Path) -> None:
    out = _logged(tmp_path, {0: "mysql", 1: "--" + PK, 2: AV}.values())
    assert AV not in out
    assert "mysql" in out


class _OddMap:
    @property
    def _mapping(self) -> object:
        raise RuntimeError("no")


def test_odd_mapping_attr_does_not_break_logging(tmp_path: Path) -> None:
    assert "_OddMap" in _logged(tmp_path, {"x": _OddMap()})


def test_str_keyed_values_not_read_as_argv(tmp_path: Path) -> None:
    out = _logged(tmp_path, {"action": "mysql", "example": "--" + PK, "label": "ordinary"}.values())
    assert "ordinary" in out


class _Bag:
    def __init__(self, **kw: object) -> None:
        self.__dict__.update(kw)


@pytest.mark.parametrize(
    "arg",
    [
        _Bag(a=_Bag(b=_Bag(t=VAL))),
        _Bag(cfg={"db": {"creds": _Bag(t=VAL)}}),
        _Bag(l=[_Bag(l=[_Bag(t=VAL)])]),
        _Bag(**{f"k{i}": "ok" for i in range(3000)}, t=VAL),  # past the walk's node bound
    ],
)
def test_nested_or_oversized_plain_objects_fail_closed(arg: object) -> None:
    # Each object level once took two units of the walk's depth, so three levels overflowed
    # and the "<_Bag object at 0x...>" text was scanned instead: allowed.
    assert _act({"x": arg}) == "block"
