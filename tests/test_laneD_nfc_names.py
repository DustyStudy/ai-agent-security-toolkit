"""A name in composed and decomposed Unicode form is one user everywhere names are compared."""

from __future__ import annotations

import json
import sqlite3
import unicodedata

import pytest

from agentsec.gateway import offboard
from agentsec.gateway.oidc import OidcSettings, OidcVerifier
from agentsec.gateway.scim import ScimDirectory
from agentsec.gateway.tokens import TokenError, TokenStore, name_key

NFC = unicodedata.normalize("NFC", "jos\u00e9@corp.example")
NFD = unicodedata.normalize("NFD", NFC)
assert NFC != NFD


def test_name_key_joins_forms_and_case():
    assert name_key(NFD) == name_key(NFC) == name_key(NFC.upper())


@pytest.mark.parametrize("any_case", [False, True])
def test_a_disable_in_one_form_stops_the_other(tmp_path, any_case):
    store = TokenStore(tmp_path / "t.db")
    secret = store.issue(NFD, ("eng",), "x", 3600, 5)[1]
    assert store.disable_user(NFC, any_case=any_case) == 1
    with pytest.raises(TokenError):
        store.verify(secret)
    with pytest.raises(TokenError, match="disabled"):
        store.issue(NFD, ("eng",), "x", 3600, 5)


def test_owner_revoke_and_list_match_either_form(tmp_path):
    store = TokenStore(tmp_path / "t.db")
    info = store.issue(NFD, ("eng",), "x", 3600, 5)[0]
    assert [t.id for t in store.list(user=NFC)] == [info.id]
    assert store.revoke(info.id, user=NFC)


def test_an_old_store_saved_decomposed_is_migrated(tmp_path):
    path = tmp_path / "t.db"
    TokenStore(path).issue("seed", ("eng",), "x", 3600, 5)
    with sqlite3.connect(path) as db:  # as a store from before NFC matching wrote it
        db.execute("INSERT INTO disabled_users (user, disabled_at) VALUES (?, 1)", (NFD,))
        db.execute("INSERT INTO disabled_any_case (user_key, disabled_at) VALUES (?, 1)", (NFD,))
    store = TokenStore(path)
    assert store.is_user_disabled(NFC)
    assert store.enable_user(NFC, any_case=True)
    assert not store.is_user_disabled(NFD)


def test_scim_finds_a_user_in_either_form(tmp_path):
    d = ScimDirectory(tmp_path / "s.db")
    d.create({"userName": NFD, "active": False}, "/scim/v2")
    assert d.status(NFC) is False
    with pytest.raises(Exception, match="already exists"):
        d.create({"userName": NFC}, "/scim/v2")


def test_scim_rekeys_an_old_directory(tmp_path):
    path = tmp_path / "s.db"
    ScimDirectory(path).create({"userName": NFD, "active": False}, "/scim/v2")
    with sqlite3.connect(path) as db:  # a key written by casefold alone
        db.execute("UPDATE scim_users SET user_key = ?", (NFD.casefold(),))
    assert ScimDirectory(path).status(NFC) is False


def test_oidc_revoke_cutoff_matches_either_form():
    v = OidcVerifier(OidcSettings(issuer="i", audience="a", jwks_url="https://x/j"), fetch=None)
    v.revoked_before[NFD.casefold()] = 5.0  # how the gateway writes it
    assert v.revoked_before.get(NFC) == 5.0


def test_offboarding_a_composed_name_ends_a_decomposed_owner(tmp_path):
    store = TokenStore(tmp_path / "t.db")
    secret = store.issue(NFD, ("eng",), "x", 3600, 5)[1]
    events = offboard.parse_events(json.dumps({"disabled_users": [NFC]}))
    out = offboard.run(tmp_path / "l.db", [str(tmp_path / "t.db")], events)
    assert out.revoked == 1
    with pytest.raises(TokenError):
        store.verify(secret)


def _old_store(path, *rows):
    TokenStore(path).issue("seed", ("eng",), "x", 3600, 5)
    with sqlite3.connect(path) as db:  # rows as a store from before NFC matching wrote them
        for sql, args in rows:
            db.execute(sql, args)


def test_migration_keeps_the_later_revoke_of_both_forms(tmp_path):
    path = tmp_path / "t.db"
    ins = "INSERT INTO revoked_users (user_key, revoked_at) VALUES (?, ?)"
    _old_store(path, (ins, (NFC, 100.0)), (ins, (NFD, 200.0)))
    with pytest.raises(TokenError):
        TokenStore(path, clock=lambda: 300.0).issue(NFC, (), "x", 3600, 5, identified_at=150.0)


def test_migration_keeps_an_admin_disable_over_a_scim_one(tmp_path):
    path = tmp_path / "t.db"
    ins = "INSERT INTO disabled_any_case (user_key, disabled_at, source) VALUES (?, 1, ?)"
    _old_store(path, (ins, (NFC, "scim")), (ins, (NFD, "admin")))
    store = TokenStore(path)
    store.enable_user(NFC, any_case=True, source="scim")
    assert store.is_user_disabled(NFD)


def test_scim_migration_keeps_a_deactivation_of_either_form(tmp_path):
    path = tmp_path / "s.db"
    d = ScimDirectory(path)
    d.create({"userName": NFC}, "/scim/v2")
    d.create({"userName": "placeholder", "active": False}, "/scim/v2")
    with sqlite3.connect(path) as db:  # the old directory held both forms under casefold keys
        db.execute(
            "UPDATE scim_users SET user_name = ?, user_key = ? WHERE user_name = 'placeholder'",
            (NFD, NFD.casefold()),
        )
    assert ScimDirectory(path).status(NFC) is False


SHARP = "stra\u00dfe@corp.example"  # casefold() gives "strasse": a different user's name
PLAIN = "strasse@corp.example"


def test_case_matching_does_not_join_sharp_s_and_ss(tmp_path):
    store = TokenStore(tmp_path / "t.db")
    theirs = store.issue(SHARP, ("eng",), "x", 3600, 5)[0]
    assert store.list(user=PLAIN, any_case=True) == []
    assert not store.revoke(theirs.id, user=PLAIN, any_case=True)
    store.disable_user(PLAIN, any_case=True)
    assert not store.is_user_disabled(SHARP)
    assert name_key("STRA\u00dfE@CORP.example") == name_key(SHARP)  # still any letter case
    assert name_key("\u212a") == name_key("k")  # Kelvin sign: NFC maps it to K


def test_a_disable_or_revoke_keyed_by_casefold_before_the_upgrade_still_holds(tmp_path):
    path = tmp_path / "t.db"
    _old_store(
        path,
        (
            "INSERT INTO disabled_any_case (user_key, disabled_at) VALUES (?, 1)",
            (SHARP.casefold(),),
        ),
        ("INSERT INTO revoked_users (user_key, revoked_at) VALUES (?, 200)", (SHARP.casefold(),)),
    )
    store = TokenStore(path, clock=lambda: 300.0)
    assert store.is_user_disabled(SHARP)
    store.enable_user(PLAIN, any_case=True)  # the legacy row is the shared one
    with pytest.raises(TokenError, match="revoked"):
        store.issue(SHARP, (), "x", 3600, 5, identified_at=150.0)


def test_oidc_cutoff_written_casefolded_reaches_the_name_and_is_not_a_dict():
    v = OidcVerifier(OidcSettings(issuer="i", audience="a", jwks_url="https://x/j"), fetch=None)
    v.revoked_before[SHARP.casefold()] = 7.0  # app.py writes user.casefold()
    assert v.revoked_before.get(SHARP) == 7.0
    assert not hasattr(v.revoked_before, "update")
