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


def test_owner_actions_do_not_join_sharp_s_and_ss(tmp_path):
    store = TokenStore(tmp_path / "t.db")
    theirs = store.issue(SHARP, ("eng",), "x", 3600, 1)[0]
    assert store.list(user=PLAIN, as_owner=True) == []
    assert not store.revoke(theirs.id, user=PLAIN, any_case=True)
    store.issue(PLAIN, ("eng",), "x", 3600, 1)  # the cap of 1 counts only their own
    upper = "STRA\u00dfE@CORP.example"
    assert [t.id for t in store.list(user=upper, as_owner=True)] == [theirs.id]


def test_a_disable_still_covers_the_casefolded_name(tmp_path):
    # Fails closed: disables match by name_key (casefold), as before this release.
    store = TokenStore(tmp_path / "t.db")
    store.disable_user(PLAIN, any_case=True)
    assert store.is_user_disabled(SHARP)


def test_oidc_cutoff_map_is_not_a_dict():
    v = OidcVerifier(OidcSettings(issuer="i", audience="a", jwks_url="https://x/j"), fetch=None)
    v.revoked_before[SHARP.casefold()] = 7.0  # app.py writes user.casefold()
    assert v.revoked_before.get(SHARP) == 7.0
    assert not hasattr(v.revoked_before, "update")


IOTA = "\u03b1\u0345\u0301@corp.example"  # decomposed alpha, iota subscript, acute


def test_name_key_is_canonical_caseless():
    assert name_key(IOTA) == name_key(unicodedata.normalize("NFC", IOTA))
    from agentsec.gateway.tokens import owner_key

    assert name_key(owner_key("\u1fbc\u0342")) == name_key("\u1fbc\u0342")


def test_an_old_casefold_key_of_an_iota_name_still_disables_and_revokes(tmp_path):
    path = tmp_path / "t.db"
    _old_store(  # an older release keyed casefold() of the name as sent
        path,
        ("INSERT INTO disabled_any_case (user_key, disabled_at) VALUES (?, 1)", (IOTA.casefold(),)),
        ("INSERT INTO revoked_users (user_key, revoked_at) VALUES (?, 200)", (IOTA.casefold(),)),
    )
    store = TokenStore(path, clock=lambda: 300.0)
    assert store.is_user_disabled(IOTA)
    store.enable_user(IOTA, any_case=True, source="scim")  # SCIM lifts no admin disable
    with pytest.raises(TokenError, match="revoked|disabled"):
        store.issue(IOTA, (), "x", 3600, 5, identified_at=150.0)


def test_oidc_cutoff_of_a_casefolded_iota_name_holds():
    v = OidcVerifier(OidcSettings(issuer="i", audience="a", jwks_url="https://x/j"), fetch=None)
    v.revoked_before[IOTA.casefold()] = 9.0  # app.py writes user.casefold()
    assert v.revoked_before.get(IOTA) == 9.0
