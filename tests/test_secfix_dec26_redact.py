"""Redaction that stopped inside a credential, or missed it, after the Dec 26 review: quoted
cookies, bearer tokens with a separator, CSV cells over two lines, connection strings."""

from __future__ import annotations

import json
from http.cookies import SimpleCookie

import pytest

from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import redact_text
from tests.timing import cpu_budget

# Fake secrets, joined at runtime.
S1, S2 = "Zq9v" + "Tmx4", "Lp7R" + "w2Kd"
S = S1 + S2
T = "Hj3n" + "Xc8b" + "Vf5g" + "Ys1m"
PW = "pass" + "word"
COOKIE = "[REDACTED:cookie_header]"
MARK = f"[REDACTED:{PW}_assignment]"


def _hidden(text: str) -> str:
    """The redacted text: no part of either secret is left in it, the default DLP policy cuts
    it too, and a second pass changes nothing."""
    out = redact_text(text)[0]
    for reader in (out, DEFAULT_DLP.scan(text, "output").text):
        assert not [p for p in (S1, S2, T) if p in reader], reader
    assert redact_text(out)[0] == out
    return out


def _slow(unit: str, head: str = "") -> None:
    for size in (50_000, 200_000):
        with cpu_budget(3.0, unit[:40]):
            redact_text((head + unit * (size // len(unit) + 1))[:size])


# --- Cookie values in quotes ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "out"),
    [
        (f'Set-Cookie: sid="{S}"; HttpOnly; Path=/', f"Set-Cookie: {COOKIE}"),
        (f'Cookie: theme=dark; sid="{S}"; csrf={T}', f"Cookie: {COOKIE}"),
        (f"Cookie: theme=dark; sid='{S}'; csrf={T}", f"Cookie: {COOKIE}"),
        (f'Cookie: a=""; sid="{S}\\"x"\nHost: x', f"Cookie: {COOKIE}\nHost: x"),
        (f"Cookie: lang=en; note=it's; sid={S}", f"Cookie: {COOKIE}"),
        (f"curl -H 'Cookie: sid=\"{S}\"' https://x", f"curl -H 'Cookie: {COOKIE}' https://x"),
        (f'<code>Cookie: sid="{S}"</code>', f"<code>Cookie: {COOKIE}"),
        (f"Cookie: {COOKIE}; sid={S}", f"Cookie: {COOKIE}; {COOKIE}"),
    ],
)
def test_a_quoted_cookie_value_is_cut_whole(text: str, out: str) -> None:
    assert _hidden(text) == out


def test_a_quoted_cookie_in_json_and_from_the_standard_library() -> None:
    header = f'sid="{S}"; x={T}'
    for value in ({"Cookie": header, "Host": "x"}, {"m": json.dumps({"Cookie": header, "b": "c"})}):
        assert json.loads(_hidden(json.dumps(value))).keys() == value.keys()
    jar = SimpleCookie()
    jar["sid"] = f"{S1}/{S2}, =="
    assert '"' in jar.output()
    _hidden(jar.output())


@pytest.mark.parametrize(
    ("text", "out"),
    [
        ('{"Cookie": "a=", "b": "c"}', f'{{"Cookie": "{COOKIE}", "b": "c"}}'),
        ('{"Cookie":"a=","b":"","c":1}', f'{{"Cookie":"{COOKIE}","b":"","c":1}}'),
        ('curl -H "Cookie: a=b1"; next "x"', f'curl -H "Cookie: {COOKIE}"; next "x"'),
        ('x = "Cookie: a="; y = "z"', f'x = "Cookie: {COOKIE}"; y = "z"'),
        ('<a title="Cookie: a=">x</a> <b id="y">', f'<a title="Cookie: {COOKIE}">x</a> <b id="y">'),
        ("Cookie: oatmeal", "Cookie: oatmeal"),
    ],
)
def test_a_quote_that_closes_the_string_still_ends_the_cookie(text: str, out: str) -> None:
    assert redact_text(text)[0] == out


@pytest.mark.parametrize(
    "unit", ['cookie:a="', 'cookie:a="b\\"', 'a="b"', "a'", "cookie:a='b'c", "[REDACTED:x];"]
)
def test_cookies_stay_linear(unit: str) -> None:
    _slow(unit, "Cookie: ")


# --- Authorization values with a separator inside -------------------------------------------------

AUTH = "[REDACTED:authorization_header]"


@pytest.mark.parametrize(
    ("text", "out"),
    [
        (f"Authorization: Bearer 7|{S}", f"Authorization: Bearer {AUTH}"),
        (f"Authorization: Custom {S}!{T}, next", f"Authorization: Custom {AUTH}, next"),
        *(
            (f"Authorization: Bearer {S}{c}{T}{c}", f"Authorization: Bearer {AUTH}{c}")
            for c in "|!$*@#,;()&^?%"
        ),
        (
            f'{{"Authorization": "Bearer 7|{S}", "Host": "x"}}',
            f'{{"Authorization": "Bearer {AUTH}", "Host": "x"}}',
        ),
        (
            f"map[Authorization:[Bearer 7|{S}] Accept:[*/*]]",
            f"map[Authorization:[Bearer {AUTH}] Accept:[*/*]]",
        ),
        (f"Bearer 7|{S}{T} x", "[REDACTED:bearer_token] x"),
    ],
)
def test_a_token_with_a_separator_is_cut_whole(text: str, out: str) -> None:
    assert _hidden(text) == out


@pytest.mark.parametrize(
    "after",
    ["&user=bob", ",host: x", ", x", ";", ").", "</code>", "&quot;,&quot;Host&quot;: x", "** x"],
)
def test_text_after_a_token_stays(after: str) -> None:
    out = f"Authorization: Bearer {AUTH}{after}"
    assert redact_text(f"Authorization: Bearer {S1}{after}")[0] == out


@pytest.mark.parametrize("value", ["$NAME", "${NAME}", "{name}", "<name>"])
def test_a_token_reference_stays(value: str) -> None:
    text = f"Authorization: Bearer {value}"
    assert redact_text(text)[0] == text


@pytest.mark.parametrize("unit", ["a|", "|", ",aaaaaaaa=", "authorization:bearer a|", "bearer 7|"])
def test_tokens_stay_linear(unit: str) -> None:
    _slow(unit, "Authorization: Bearer ")
