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
    # A longer alphanumeric run is not the key: the anchors still reject letters and digits.
    assert redact_text("xAKIA" + "Z7QW3RTY5UIO8PLK")[1] == []
    assert redact_text("AKIA" + "Z7QW3RTY5UIO8PLK9")[1] == []
