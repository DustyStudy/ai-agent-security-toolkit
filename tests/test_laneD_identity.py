"""A SCIM rename keeps an admin disable; a malformed fuzz report never breaks /dashboard."""

from __future__ import annotations

import pytest

from agentsec.gateway import dashboard
from agentsec.gateway.tokens import TokenStore
from tests.test_gateway import gateway
from tests.test_gateway_dashboard import admin, report


@pytest.fixture
def store(tmp_path):
    return TokenStore(tmp_path / "tokens.db")


@pytest.mark.parametrize("old", ["alice@corp.example", "Alice@Corp.Example"])
def test_an_admin_disable_follows_a_rename(store, old):
    store.disable_user("alice@corp.example", any_case=True, source="admin")
    store.issue("alice.new@corp.example", (), "x", 3600, 5)
    assert store.carry_disable(old, "alice.new@corp.example")
    assert store.is_user_disabled("alice.new@corp.example")
    assert store.is_user_disabled("ALICE.NEW@corp.example")
    tokens = store.list(user="alice.new@corp.example")
    assert tokens and all(t.revoked is not None for t in tokens)
    assert not store.enable_user("alice.new@corp.example", source="scim")
    assert store.is_user_disabled("alice.new@corp.example")


def test_an_exact_admin_disable_is_carried(store):
    store.disable_user("bob", source="admin")
    assert store.carry_disable("bob", "robert")
    assert store.is_user_disabled("robert")


def test_a_scim_disable_is_not_carried(store):
    store.disable_user("alice", any_case=True, source="scim")
    assert not store.carry_disable("alice", "alice2")
    assert not store.is_user_disabled("alice2")


def test_no_disable_carries_nothing(store):
    assert not store.carry_disable("alice", "alice2")
    assert not store.is_user_disabled("alice2")


@pytest.mark.parametrize("admin_disabled", [True, False])
def test_disable_old_disables_the_old_name_in_the_same_call(store, admin_disabled):
    if admin_disabled:
        store.disable_user("alice", any_case=True, source="admin")
    assert store.carry_disable("alice", "alice2", disable_old=True) is admin_disabled
    assert store.is_user_disabled("ALICE")
    assert not store.enable_user("alice", source="scim")  # an admin disable: SCIM cannot lift it
    assert store.is_user_disabled("alice2") is admin_disabled


def test_a_deeply_nested_report_is_unreadable_not_a_crash(tmp_path):
    path = tmp_path / "fuzz.json"
    path.write_text("[" * 100000)
    assert dashboard.load_fuzz_summary(str(path)) == {"error": "report unreadable"}


@pytest.mark.parametrize(
    "over",
    [
        {"total": 10**4300 - 1, "errors": -1},  # total - errors has 4301 digits
        {"asr": 10**400},  # too big for a float
        {"by_category": {"x": {"cases": 1, "successes": 0, "asr": 10**400}}},
    ],
)
def test_huge_counts_are_treated_as_malformed(tmp_path, over):
    app, _ = gateway(tmp_path, extra=report(tmp_path, **over))
    status, _, html = admin(app)
    assert status == 200
    assert "Containment" in html
