"""Regressions for the round-27 middleware detection review: the DLP overlap merge re-ranked
the growing merged span for every overlapping finding (quadratic), the password expression
rule read up to 256 elements from every failed start, and a "_" next to a token (Markdown
_italic_ / __bold__, MY_ghp_...) hid it from every \\b-anchored rule."""

from __future__ import annotations

import time

import pytest

from agentsec.middleware.dlp import DEFAULT_DLP
from agentsec.middleware.redact import find_sensitive, redact_text
from agentsec.middleware.validators import OutputGuard


def test_overlap_merge_ranks_each_finding_once():
    # One line-start finding runs to the end; a short finding per "pw=" sits inside it.
    text = ("pw=abcd&é" * 2000)[:10_000]
    ranked: list[int] = []
    found = find_sensitive(
        text, include_email=True, raw=True, rank=lambda f: ranked.append(f.end - f.start) or 0
    )
    assert [f.kind for f in found] == ["password_assignment"]
    assert sum(ranked) < 20 * len(text)


@pytest.mark.parametrize("surface", ["output", "upstream", "tool_results"])
def test_dlp_overlap_merge_is_not_quadratic(surface):
    text = ("pw=abcd&é" * 3000)[:20_000]
    start = time.perf_counter()
    result = DEFAULT_DLP.scan(text, surface)
    assert time.perf_counter() - start < 5
    assert [m.kind for m in result.matches] == ["password_assignment"]


def test_overlap_still_keeps_the_strictest_kind():
    # The SSN inside a (monitor-only) email-shaped span still decides the kind.
    matches = DEFAULT_DLP.scan("id 123-45-6789@corp.io", "output").matches
    assert [m.kind for m in matches] == ["us_ssn"]


def test_password_expression_rule_unclosed_brackets_is_fast():
    text = ("pw=a[[²" * 30_000)[:200_000]
    start = time.perf_counter()
    find_sensitive(text, raw=True)
    assert time.perf_counter() - start < 6


_KEYS = {
    "aws_access_key_id": "AKIA" + "Z7QW3RTY5UIO8PLK",
    "github_token": "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5",
    "gitlab_token": "glpat-" + "aB3dE5gH7jK9mN1pQ3sT",
    "digitalocean_token": "dop_v1_" + "ab12" * 16,
    "shopify_token": "shpat_" + "ab12" * 8,
    "databricks_token": "dapi" + "ab12" * 8,
    "npm_token": "npm_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5",
    "huggingface_token": "hf_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1",
    "github_fine_grained_pat": "github_pat_" + "aB3dE5gH7jK9mN1pQ3sT5v",
    "slack_token": "xoxb-" + "1234567890-abcdefghij",
    "anthropic_api_key": "sk-ant-" + "aB3dE5gH7jK9mN1pQ3sT5v",
    "google_oauth_token": "ya29." + "aB3dE5gH7jK9mN1pQ3sT5v",
    "openai_style_api_key": "sk-proj-" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3",
    "google_api_key": "AIza" + "SyB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3h",
    "stripe_api_key": "sk_live_" + "aB3dE5gH7jK9mN1pQ3",
}
_WRAPS = ["_{}_", "__{}__", "MY_{}", "x_{} done"]


def _cases():
    return [(kind, wrap.format(key)) for kind, key in _KEYS.items() for wrap in _WRAPS]


@pytest.mark.parametrize(("kind", "text"), _cases())
def test_underscore_next_to_token_is_redacted(kind, text):
    key = _KEYS[kind]
    out, findings = redact_text("Key: " + text)
    assert key not in out, out
    assert kind in {f.kind for f in findings}


@pytest.mark.parametrize(("kind", "text"), _cases())
def test_underscore_next_to_token_is_caught_by_output_guard(kind, text):
    assert _KEYS[kind] not in OutputGuard.default().process("Here: " + text + " ok").text


@pytest.mark.parametrize("surface", ["tool_args", "upstream", "output"])
@pytest.mark.parametrize(("kind", "text"), _cases())
def test_underscore_next_to_token_is_caught_by_dlp(kind, text, surface):
    result = DEFAULT_DLP.scan(text, surface)
    assert kind in {m.kind for m in result.matches}
    # The same action as the bare key (upstream is monitor-only by default).
    assert result.action == DEFAULT_DLP.scan(_KEYS[kind], surface).action


def test_underscore_next_to_url_password_is_redacted():
    out, _ = redact_text("__postgres://app:Sup3rS3cret@db.internal/x__")
    assert "Sup3rS3cret" not in out


def test_token_boundary_still_needs_a_non_alphanumeric_neighbour():
    # IAM unique ids (21 characters) keep both edges: a longer run is not an id. Access key
    # ids and prefixed tokens match glued to a word instead (Converse text blocks joined):
    # test_prefixed_token_glued_to_the_previous_word_is_redacted.
    assert redact_text("xAIDA" + "Z7QW3RTY5UIO8PLK")[1] == []
    assert redact_text("AIDA" + "Z7QW3RTY5UIO8PLK9")[1] == []


# Labelled values: the SSN, card, cookie and Authorization rules were \b-anchored too.
_VALUES = {
    "ssn": ("SSN: {}", "123-45-6789"),
    "card": ("card: {}", "4111 1111 1111 1111"),
    "cookie": ("{}", "Cookie: session=Zq8vNw3kLp0aXy"),
    "basic": ("{}", "Authorization: Basic dXNlcjpTdXAzclMzY3JldA=="),
}


def _value_cases():
    return [
        (name, line.format(wrap.format(value)), value.split()[-1])
        for name, (line, value) in _VALUES.items()
        for wrap in _WRAPS
    ]


@pytest.mark.parametrize(("name", "text", "secret"), _value_cases())
def test_underscore_next_to_labelled_value_is_redacted(name, text, secret):
    out, findings = redact_text(text)
    assert secret not in out, out
    assert findings
    # The same as the bare value (the default OutputGuard leaves a card alone).
    guard = OutputGuard.default()
    bare = _VALUES[name][0].format(_VALUES[name][1])
    leaked = secret in guard.process("Here: " + text + " ok").text
    assert leaked == (secret in guard.process("Here: " + bare + " ok").text)


@pytest.mark.parametrize("surface", ["tool_args", "output"])
@pytest.mark.parametrize(("name", "text", "secret"), _value_cases())
def test_underscore_next_to_labelled_value_is_caught_by_dlp(name, text, secret, surface):
    bare = DEFAULT_DLP.scan(_VALUES[name][0].format(_VALUES[name][1]), surface)
    result = DEFAULT_DLP.scan(text, surface)
    assert result.matches
    assert result.action == bare.action


def test_underscore_next_to_ssn_label():
    assert "123456789" not in redact_text("__SSN__ 123456789")[0]


@pytest.mark.parametrize(
    "text",
    [
        'password = a(b) + c(d) + e(f) + g(h) + i(j) + k(l) + m(n) + o(p) + q(r) + "lit"',
        "password = f" + "".join(f"({i})" for i in range(1, 19)) + ' or "lit"',
        "password = f(a) " + ")" * 30 + ' "lit"',
        "password = f" + "(x) + " * 40 + '"lit;more"',
    ],
)
def test_long_password_expression_fails_closed(text):
    out, _ = redact_text(text)
    assert "lit" not in out, out


def test_long_password_expression_stops_at_semicolon():
    text = "password = f" + "(x)" * 20 + "; user = bob"
    assert redact_text(text)[0].endswith(" user = bob")


@pytest.mark.parametrize("unit", ["pw=a(b)", "pw=f(", "_123-45-6789", "Cookie: _", "SSN _"])
def test_new_anchors_and_cap_stay_linear(unit):
    text = (unit * (200_000 // len(unit) + 1))[:200_000]
    start = time.perf_counter()
    OutputGuard.default().process(text)
    assert time.perf_counter() - start < 15
