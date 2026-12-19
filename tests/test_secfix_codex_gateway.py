"""Regressions for the Dec 10 Codex review: gateway group (holdback, outbound)."""

from __future__ import annotations

import pytest

from agentsec.gateway.holdback import unclosed
from agentsec.gateway.outbound import screen, upstream_policy
from agentsec.middleware.dlp import DlpPolicy
from tests.test_gateway_outbound import SECRET
from tests.timing import cpu_budget

# 1. unclosed() looks up the ")" once per "](", not once per "[" before it.


def test_unclosed_many_openers_on_one_long_link_is_linear():
    text = "[" * 150_000 + "](" + "a" * 150_000 + ")"
    with cpu_budget(0.5):
        assert unclosed(text, False) == len(text)


@pytest.mark.parametrize(
    "text",
    ["[] " * 200_000, "[]x " * 200_000],
    ids=["empty-brackets", "brackets-then-text"],
)
def test_unclosed_many_closers_without_a_paren_is_linear(text):
    with cpu_budget(0.5):
        unclosed(text, False)


# 2. on_secret beats a group's per-kind upstream override, as on_pii already does.


def test_on_secret_overrides_a_kind_level_upstream_mode():
    group = DlpPolicy.from_dict(
        {"categories": {"nhi": {"kinds": {"aws_access_key_id": {"upstream": "monitor"}}}}}
    )
    assert group.mode("aws_access_key_id", "upstream") == "monitor"
    policy = upstream_policy(group, "block", "off")
    assert policy.mode("aws_access_key_id", "upstream") == "block"
    hits = []
    screen({"content": f"key {SECRET}"}, "request", policy, hits)
    assert hits and {h.action for h in hits} == {"block"}
    # "off" keeps the group's own override.
    assert upstream_policy(group, "off", "off").mode("aws_access_key_id", "upstream") == "monitor"
