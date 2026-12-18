"""max_per_user counts every letter case of a name, and the owner can revoke in any case."""

from __future__ import annotations

import pytest

from agentsec.gateway.tokens import TokenError, TokenStore


def test_max_per_user_counts_every_letter_case(tmp_path):
    store = TokenStore(tmp_path / "tokens.db")
    store.issue("alice", ("eng",), "x", 3600, 2)
    store.issue("Alice", ("eng",), "x", 3600, 2)
    with pytest.raises(TokenError, match="at most 2"):
        store.issue("ALICE", ("eng",), "x", 3600, 2)


def test_the_owner_revokes_in_any_case_only_when_asked(tmp_path):
    store = TokenStore(tmp_path / "tokens.db")
    info = store.issue("alice", ("eng",), "x", 3600, 2)[0]
    assert not store.revoke(info.id, user="Alice")  # exact case by default
    assert not store.revoke(info.id, user="bob", any_case=True)
    assert store.revoke(info.id, user="Alice", any_case=True)
    # Freed: the user can mint again under another spelling.
    store.issue("ALICE", ("eng",), "x", 3600, 1)


def test_dead_rows_are_pruned_across_letter_case(tmp_path):
    store = TokenStore(tmp_path / "tokens.db")
    for name in ("alice", "Alice", "aLice", "alIce"):
        info = store.issue(name, ("eng",), "x", 3600, 1)[0]
        store.revoke(info.id)
    store.issue("ALICE", ("eng",), "x", 3600, 1)
    # One live token plus at most max_per_user dead ones for the folded name.
    assert len(store.list(user="alice", any_case=True)) <= 2
