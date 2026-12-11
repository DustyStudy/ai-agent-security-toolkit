"""A SCIM reactivation lifts only disables SCIM set, never /sessions/revoke or offboarding."""

from __future__ import annotations

import sqlite3

import pytest

from agentsec.gateway.tokens import TokenStore
from tests.test_gateway import call, chat
from tests.test_gateway_revoke import revoke
from tests.test_gateway_scim import PATCH, as_user, create, scim
from tests.test_release_identity_review import (  # noqa: F401 - _secrets is an autouse fixture
    _secrets,
    scim_admin_gateway,
)

OFF = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": "False"}}]}
ON = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": "True"}}]}


def _disabled(app, user="alice"):
    status, body = call(app, body=chat(), headers=as_user(user))
    return status == 403 and body["error"]["code"] == "user_disabled"


def test_inactive_create_then_activate_does_not_lift_an_admin_disable(tmp_path):
    app = scim_admin_gateway(tmp_path)
    assert revoke(app, {"user": "alice", "disable": True}, secret="r" * 40)[0] == 200
    rid = create(app, "alice", active=False)[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", ON)[1]["active"] is True
    assert _disabled(app)
    assert app._tokens.enable_user("alice", any_case=True)  # `agentsec token enable`
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 200


def test_deactivate_then_admin_disable_then_reactivate_stays_disabled(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    assert revoke(app, {"user": "Alice", "disable": True}, secret="r" * 40)[0] == 200
    assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    assert _disabled(app)


def test_offboarding_disable_survives_a_scim_reactivation(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    app._tokens.disable_user("alice", any_case=True)  # offboarding's default source
    assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    assert _disabled(app)


def test_scim_deactivate_and_reactivate_still_restores_sign_in(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 403
    assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 200


def test_a_scim_disable_does_not_downgrade_an_admin_one(tmp_path):
    store = TokenStore(tmp_path / "t.db")
    try:
        store.disable_user("alice", any_case=True)
        store.disable_user("Alice", any_case=True, source="scim")
        store.enable_user("alice", any_case=True, source="scim")
        assert store.is_user_disabled("alice") and store.is_user_disabled("Alice")
        assert store.enable_user("alice", any_case=True)
        assert not store.is_user_disabled("alice")
    finally:
        store.close()


def test_unknown_disable_source_is_refused(tmp_path):
    store = TokenStore(tmp_path / "t.db")
    try:
        with pytest.raises(ValueError, match="source"):
            store.disable_user("alice", source="idp")
    finally:
        store.close()


def test_disables_in_an_older_store_count_as_admin(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as db:
        db.executescript(
            "CREATE TABLE disabled_users (user TEXT PRIMARY KEY, disabled_at REAL NOT NULL);"
            "CREATE TABLE disabled_any_case (user_key TEXT PRIMARY KEY, disabled_at REAL NOT NULL);"
            "INSERT INTO disabled_any_case VALUES ('alice', 0);"
            "INSERT INTO disabled_users VALUES ('bob', 0);"
        )
    db.close()
    store = TokenStore(path)
    try:
        assert not store.enable_user("alice", any_case=True, source="scim")
        assert not store.enable_user("bob", source="scim")
        assert store.is_user_disabled("alice") and store.is_user_disabled("bob")
    finally:
        store.close()


def test_reactivation_rechecks_the_directory_after_enabling(tmp_path):
    # Another gateway process renames the user between this one's directory write and its
    # enable: the per-process lock cannot see it, the directory re-read must.
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    store, enable = app._tokens, app._tokens.enable_user

    def enable_then_other_process_renames(user, **kw):
        lifted = enable(user, **kw)
        app._scim._db.execute("UPDATE scim_users SET user_key = 'bob', user_name = 'bob'")
        app._scim._db.commit()
        return lifted

    store.enable_user = enable_then_other_process_renames
    try:
        assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    finally:
        store.enable_user = enable
    assert _disabled(app)


def test_reactivation_is_undone_when_the_directory_no_longer_has_it_active(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    status = app._scim.status
    app._scim.status = lambda user: False  # the directory changed meanwhile
    try:
        assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    finally:
        app._scim.status = status
    assert _disabled(app)


# -- review: delete and rename disables, the directory re-check, the directory transaction


def test_delete_then_inactive_create_then_activate_stays_disabled(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "DELETE", f"/Users/{rid}")[0] == 204
    rid = create(app, "alice", active=False)[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    assert _disabled(app)
    assert app._tokens.enable_user("alice", any_case=True)
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 200


def test_rename_away_then_inactive_rename_back_then_activate_stays_disabled(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    away = {
        "schemas": [PATCH],
        "Operations": [{"op": "replace", "path": "userName", "value": "bob"}],
    }
    assert scim(app, "PATCH", f"/Users/{rid}", away)[0] == 200
    back = {
        "schemas": [PATCH],
        "Operations": [{"op": "replace", "value": {"userName": "alice", "active": "False"}}],
    }
    assert scim(app, "PATCH", f"/Users/{rid}", back)[0] == 200
    assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    assert _disabled(app)


def test_reactivation_racing_a_rename_and_a_new_user_of_that_name_stays_disabled(tmp_path):
    # Other gateway processes rename this record away and create another active "alice"
    # between this process's directory write and its enable.
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    store, enable = app._tokens, app._tokens.enable_user

    def others_write_first(user, **kw):
        db = app._scim._db
        db.execute("UPDATE scim_users SET user_name = 'bob', user_key = 'bob' WHERE id = ?", (rid,))
        db.commit()
        store.disable_user("alice", any_case=True, source="admin")  # the rename's effect
        db.execute(
            "INSERT INTO scim_users SELECT 'other', 'alice', 'alice', 1, doc, created, modified "
            "FROM scim_users WHERE id = ?",
            (rid,),
        )
        db.commit()
        return enable(user, **kw)

    store.enable_user = others_write_first
    try:
        assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    finally:
        store.enable_user = enable
    assert _disabled(app)


def test_a_failed_recheck_leaves_the_user_disabled(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    status = app._scim.status

    def broken(user):
        raise sqlite3.OperationalError("database is locked")

    app._scim.status = broken
    try:
        assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] >= 500
    finally:
        app._scim.status = status
    assert _disabled(app)
    records = app._audit.sink.records
    assert any(r.get("data", {}).get("change") == "recheck_failed" for r in records)
    # The IdP recovers by itself: a deactivate and reactivate lifts it.
    assert scim(app, "PATCH", f"/Users/{rid}", OFF)[0] == 200
    assert scim(app, "PATCH", f"/Users/{rid}", ON)[0] == 200
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 200


def test_scim_patch_holds_the_directory_write_lock_from_read_to_write(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    directory, clean = app._scim, app._scim._clean
    path = directory._db.execute("PRAGMA database_list").fetchone()[2]
    blocked = []

    def other_process_deactivates_meanwhile(data):
        other = sqlite3.connect(path, timeout=0)
        try:
            other.execute("UPDATE scim_users SET active = 0 WHERE id = ?", (rid,))
            other.commit()
        except sqlite3.OperationalError:
            blocked.append(True)
        finally:
            other.close()
        return clean(data)

    directory._clean = other_process_deactivates_meanwhile
    try:
        name = {
            "schemas": [PATCH],
            "Operations": [{"op": "replace", "path": "displayName", "value": "A"}],
        }
        assert scim(app, "PATCH", f"/Users/{rid}", name)[0] == 200
    finally:
        directory._clean = clean
    assert blocked == [True]
