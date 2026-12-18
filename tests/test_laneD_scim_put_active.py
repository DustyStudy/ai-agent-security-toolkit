"""A SCIM PUT that leaves out ``active`` keeps the stored value: it never reactivates a user."""

from __future__ import annotations

from tests.test_gateway import call, chat
from tests.test_gateway_scim import as_user, create, scim
from tests.test_release_identity_review import (  # noqa: F401 - _secrets is an autouse fixture
    _secrets,
    scim_admin_gateway,
)


def test_put_without_active_keeps_a_deactivated_user_out(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice", active=False)[1]["id"]
    status, body = scim(app, "PUT", f"/Users/{rid}", {"userName": "alice", "displayName": "A"})
    assert status == 200 and body["active"] is False
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 403


def test_put_without_active_keeps_an_active_user_in(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    status, body = scim(app, "PUT", f"/Users/{rid}", {"userName": "alice", "displayName": "A"})
    assert status == 200 and body["active"] is True
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 200


def test_create_without_active_is_active(tmp_path):
    app = scim_admin_gateway(tmp_path)
    assert scim(app, "POST", "/Users", {"userName": "bob"})[1]["active"] is True


def test_put_reads_attribute_names_in_any_case(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    status, body = scim(app, "PUT", f"/Users/{rid}", {"UserName": "alice", "Active": False})
    assert status == 200 and body["active"] is False
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 403


def test_an_attribute_given_twice_is_refused(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    put = {"userName": "alice", "active": True, "ACTIVE": False}
    assert scim(app, "PUT", f"/Users/{rid}", put)[0] == 400
    assert scim(app, "GET", f"/Users/{rid}")[1]["active"] is True
