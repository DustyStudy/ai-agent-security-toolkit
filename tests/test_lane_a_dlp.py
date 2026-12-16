"""DLP review fixes: deep JSON, keyed JSON strings, unwalked argument types, ReDoS probes."""

from __future__ import annotations

import base64
import json
from collections import UserDict, deque
from collections.abc import Callable, Iterator
from types import MappingProxyType, SimpleNamespace

import pytest

from agentsec.middleware.dlp import DlpConfigError, DlpPolicy, _probe_chars, ssn_late
from tests.timing import cpu_budget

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


_B64 = base64.b64encode(b"admin:" + PW.encode()).decode()


@pytest.mark.parametrize(
    "value",
    [
        f"Basic $({_B64})",
        "Bearer $(Tr0ub4dor&3horse)",
        "Bearer $(Tr0ub4dor&3horse",
        "Token $(q8Zr2LmP0xVt7Kc4wq)",
        "Bearer {{q8Zr2LmP0xVt7Kc4wqXX}}",
        "Bearer ${{ q8Zr2LmP0xVt7Kc4 }}",
        f"Bearer %{TOK.upper()}%",
        "Bearer $TR0UB4DOR_3HORSE_Q8ZR2LMP0XVT7KC4",
        f"Bearer $(base64 -d <<< {_B64})",
    ],
)
@pytest.mark.parametrize("as_json", [False, True])
def test_scheme_then_wrapped_secret_is_not_a_placeholder(value: str, as_json: bool) -> None:
    header = {"Authorization": value}
    args = {"body": json.dumps(header)} if as_json else {"headers": header}
    assert DlpPolicy().scan_args(args, "http_post").action == "block"


@pytest.mark.parametrize("value", ["Bearer $TOKEN", "Bearer ${API_TOKEN}", "Bearer $OAUTH2_TOKEN"])
@pytest.mark.parametrize("as_json", [False, True])
def test_scheme_then_variable_is_a_placeholder(value: str, as_json: bool) -> None:
    header = {"Authorization": value}
    args = {"body": json.dumps(header)} if as_json else {"headers": header}
    assert DlpPolicy().scan_args(args, "http_post").action is None


@pytest.mark.parametrize(
    "value",
    [
        {"password_policy": {"min_length": 12}},
        {"token_type": "Bearer"},
        {"auth": {"type": "oauth2"}},
    ],
)
def test_benign_auth_settings_pass(value: dict) -> None:
    assert DlpPolicy().scan_args(value, "x").action is None
    assert DlpPolicy().scan_args({"body": json.dumps(value)}, "x").action is None


class _Unprintable:
    def __str__(self) -> str:
        raise RuntimeError("no text")

    __repr__ = __str__


def test_json_string_near_scan_cap_stays_linear() -> None:
    item = {"Authorization": "Bearer $(" + "q8Zr2" * 20, "password_policy": {"min_length": 12}}
    body = json.dumps([item] * 1150)
    assert 190_000 < len(body) < 200_000
    # Linear, ~2.8 ms per item (find_sensitive per leaf, capped by MAX_UNIT_STRINGS): 3.2 s idle,
    # 11.3 s under pytest -n auto (a plain 197k string: 1.1 s); 12 s x BUDGET_SCALE is 2x that.
    with cpu_budget(12.0, "200k JSON argument"):
        r = DlpPolicy().scan_args({"body": body}, "http_post")
    assert r.action == "block"


def test_object_whose_str_raises_fails_closed() -> None:
    r = DlpPolicy().scan_args({"content": _Unprintable()}, "write_file")
    assert r.action == "block"
    assert [m.kind for m in r.matches] == ["scan_limit"]


@pytest.mark.parametrize("key", ["password", "api_key", "secret", "token", "authorization"])
@pytest.mark.parametrize("word", ["oauth2", "apikey", "api_key", "oauth"])  # 3 chars: min length
@pytest.mark.parametrize("as_json", [False, True])
def test_auth_type_word_under_a_credential_key_blocks(key: str, word: str, as_json: bool) -> None:
    value = {key: word}
    args = {"body": json.dumps(value)} if as_json else value
    assert DlpPolicy().scan_args(args, "http_post").action == "block"


@pytest.mark.parametrize(
    "value", [{"auth": {"type": "oauth2"}}, {"auth": {"grant_type": "jwt"}}, {"token_type": "jwt"}]
)
def test_auth_type_word_under_a_type_field_passes(value: dict) -> None:
    assert DlpPolicy().scan_args(value, "x").action is None
    assert DlpPolicy().scan_args({"body": json.dumps(value)}, "x").action is None


@pytest.mark.parametrize(
    "value",
    [
        "apikey $hunter2",
        "jwt $hunter22",
        "Basic $dXNlcjpwYXNz",
        "Basic $TOKEN",
        "Bearer $PaSsWoRdXyZ",
        "Bearer $correcthorsebatterystaple",
        "Bearer  $hunter2xyz",
        "Bearer \t$hunter2xyz",
    ],
)
@pytest.mark.parametrize("key", ["Authorization", "password", "api_key"])
@pytest.mark.parametrize("as_json", [False, True])
def test_scheme_then_lowercase_or_other_scheme_variable_blocks(
    value: str, key: str, as_json: bool
) -> None:
    args = {"body": json.dumps({key: value})} if as_json else {"headers": {key: value}}
    assert DlpPolicy().scan_args(args, "http_post").action == "block"


@pytest.mark.parametrize("value", ["Bearer  $TOKEN", "token ${api_token}"])
@pytest.mark.parametrize("as_json", [False, True])
def test_scheme_placeholder_variants_pass(value: str, as_json: bool) -> None:
    header = {"Authorization": value}
    args = {"body": json.dumps(header)} if as_json else {"headers": header}
    assert DlpPolicy().scan_args(args, "http_post").action is None


def _gen() -> Iterator[str]:
    yield "x"


@pytest.mark.parametrize("make", [lambda: iter([TOK]), _gen, lambda: (s for s in ["x"])])
def test_iterator_argument_fails_closed(make: Callable[[], object]) -> None:
    r = DlpPolicy().scan_args({"content": make()}, "write_file")
    assert r.action == "block"
    assert [m.kind for m in r.matches] == ["scan_limit"]


def test_plain_object_attributes_are_scanned() -> None:
    class Holder:
        def __init__(self, value: str) -> None:
            self.value = value

    class Slotted:
        __slots__ = ("value",)

        def __init__(self, value: str) -> None:
            self.value = value

    token = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    policy = DlpPolicy()
    assert policy.scan_args({"a": Holder(token)}, "t").action == "block"
    assert policy.scan_args({"a": Slotted(token)}, "t").action == "block"
    assert policy.scan_args({"a": Holder("hello")}, "t").action is None
