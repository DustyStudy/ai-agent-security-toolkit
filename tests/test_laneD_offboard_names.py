"""Offboarding strips IdP names; the per-user token cap counts every letter case."""

from __future__ import annotations

import json

import pytest

from agentsec.gateway import offboard
from agentsec.gateway.tokens import TokenError, TokenStore


def test_a_name_with_spaces_around_it_still_offboards_the_owner(tmp_path):
    store = TokenStore(tmp_path / "tokens.db")
    secret = store.issue("alice@corp.example", ("eng",), "x", 3600, 5)[1]
    events = offboard.parse_events(json.dumps({"disabled_users": [" alice@corp.example\n"]}))
    out = offboard.run(tmp_path / "ledger.db", [str(tmp_path / "tokens.db")], events)
    assert out.revoked == 1 and not out.unmatched
    with pytest.raises(TokenError):
        store.verify(secret)


@pytest.mark.parametrize(
    "doc",
    [{"disabled_users": ["  "]}, {"removed_groups": [{"user": "alice", "group": " "}]}],
)
def test_blank_names_are_refused(doc):
    with pytest.raises(offboard.OffboardError):
        offboard.parse_events(json.dumps(doc))


def test_max_per_user_counts_every_letter_case(tmp_path):
    store = TokenStore(tmp_path / "tokens.db")
    store.issue("alice", ("eng",), "x", 3600, max_per_user=2)
    store.issue("Alice", ("eng",), "x", 3600, max_per_user=2)
    with pytest.raises(TokenError, match="at most 2"):
        store.issue("ALICE", ("eng",), "x", 3600, max_per_user=2)
