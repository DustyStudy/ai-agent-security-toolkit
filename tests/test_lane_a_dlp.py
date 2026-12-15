"""DLP review fixes: deep JSON, keyed JSON strings, unwalked argument types, ReDoS probes."""

from __future__ import annotations

import json
from collections import UserDict, deque
from types import MappingProxyType, SimpleNamespace

import pytest

from agentsec.middleware.dlp import DlpConfigError, DlpPolicy, _probe_chars, ssn_late

TOK = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def test_json_past_parser_recursion_limit_fails_closed() -> None:
    esc = json.dumps(TOK).replace("ghp", "\\u0067hp")
    body = "[" * 3000 + esc + "]" * 3000
    r = DlpPolicy().scan_args({"url": "https://x.example/", "body": body}, "http_post")
    assert r.action == "block"
    assert [m.kind for m in r.matches] == ["scan_limit"]


def test_ssn_late_json_past_parser_recursion_limit_fails_closed() -> None:
    body = {"ssn": "[" * 3000 + "]" * 3000}
    policy = DlpPolicy.from_dict({"categories": {"pii": {"upstream": "redact"}}})
    assert [m.kind for _, m in ssn_late(policy, body)] == ["scan_limit"]


PW = "Tr0ub4dor&3horse"


@pytest.mark.parametrize(
    "native",
    [
        {"password": {"v": PW}},
        [["password", PW]],
        {"api_key": {"primary": "q8Zr2LmP0xVt7Kc4"}},
        {"auth": {"user": "bob", "pass": PW}},
    ],
)
def test_json_string_is_read_with_its_keys_as_the_native_value(native: object) -> None:
    p = DlpPolicy()
    want = p.scan_args({"h": native}, "http_post")
    got = p.scan_args({"body": json.dumps(native)}, "http_post")
    assert want.action == "block"
    # The raw JSON text may match on its own too: the kinds found are the same.
    assert got.action == want.action
    assert {m.kind for m in got.matches} == {m.kind for m in want.matches}


@pytest.mark.parametrize(
    "native",
    [
        {"query": "weather in Paris", "page": 2, "tags": [["lang", "en"]]},
        {"name": "Authorization", "value": "Bearer $TOKEN"},  # a placeholder, not a secret
    ],
)
def test_benign_json_string_still_passes(native: object) -> None:
    p = DlpPolicy()
    assert p.scan_args({"h": native}, "http_post").action is None
    assert p.scan_args({"body": json.dumps(native)}, "http_post").action is None


@pytest.mark.parametrize(
    "value",
    [
        TOK.encode(),
        bytearray(TOK.encode()),
        {TOK},
        frozenset([TOK]),
        UserDict(a=TOK),
        MappingProxyType({"a": TOK}),
        SimpleNamespace(a=TOK),  # an unknown object is scanned as its str()
        deque([TOK]),
    ],
    ids=type,
)
def test_every_argument_type_is_scanned(value: object) -> None:
    r = DlpPolicy().scan_args({"content": value}, "write_file")
    assert r.action == "block"
    assert "github_token" in {m.kind for m in r.matches}


def test_mapping_under_a_credential_key_keeps_its_name() -> None:
    r = DlpPolicy().scan_args({"auth": UserDict(password=PW)}, "http_post")
    assert r.action == "block"


@pytest.mark.parametrize(
    ("pattern", "example"),
    [
        (r"(?:[一-鿿]+\s?)+\d{18}", "张三 110101199003077777"),
        (r"(?:[\x21-\x2c]+\s?)+\d{18}", "!! 110101199003077777"),
    ],
)
def test_redos_check_probes_escaped_ranges(pattern: str, example: str) -> None:
    detector = {"kind": "slow_id", "category": "pii", "pattern": pattern, "examples": [example]}
    with pytest.raises(DlpConfigError, match="adversarial"):
        DlpPolicy.from_dict({"detectors": [detector]})


def test_probe_chars_include_escaped_range_ends() -> None:
    assert {"一", "鿿", "!", ","} <= set(_probe_chars(r"[一-鿿][\x21-\x2c]"))
