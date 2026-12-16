"""Lane B: a SCIM rename carries an admin disable (offboarding, /sessions/revoke) to the new name."""

from __future__ import annotations

import pytest

from agentsec.gateway import offboard
from tests.test_gateway import call, chat
from tests.test_gateway_scim import PATCH, as_user, create, scim, scim_gateway

OLD, NEW = "alice@corp.example", "alice.smith@corp.example"


def _rename(app, rid: str) -> None:
    ops = [{"op": "replace", "path": "userName", "value": NEW}]
    status, doc = scim(app, "PATCH", f"/Users/{rid}", {"schemas": [PATCH], "Operations": ops})
    assert status == 200 and doc["userName"] == NEW and doc["active"] is True


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("SCIM_TOKEN", "s" * 40)
    gateway, _ = scim_gateway(tmp_path)
    gateway.ledger = tmp_path / "ledger.db"
    return gateway


def test_a_rename_keeps_an_offboarded_person_disabled(app):
    rid = create(app, OLD)[1]["id"]
    offboard.run(str(app.ledger), [app.config.tokens.store], [("user", OLD, "")])
    _rename(app, rid)
    status, body = call(app, body=chat(), headers=as_user(NEW))
    assert status == 403 and "user_disabled" in str(body)
    assert app._tokens.is_user_disabled(NEW)


def test_a_rename_of_an_enabled_person_leaves_the_new_name_enabled(app):
    rid = create(app, OLD)[1]["id"]
    _rename(app, rid)
    assert call(app, body=chat(), headers=as_user(NEW))[0] == 200
    assert not app._tokens.is_user_disabled(NEW)


def test_the_scim_and_token_stores_must_be_different_files(tmp_path, monkeypatch):
    # A rename writes the token store inside the directory's own write lock.
    from agentsec.gateway import ConfigError, Gateway
    from tests.test_gateway import FakeUpstream, write_config
    from tests.test_gateway_scim import SCIM, TOKENS

    monkeypatch.setenv("SCIM_TOKEN", "s" * 40)
    shared = SCIM + "  store: ./tokens.db\n" + TOKENS
    with pytest.raises(ConfigError, match="different files"):
        Gateway(write_config(tmp_path, shared), transport=FakeUpstream())


def test_a_failed_carry_leaves_the_rename_unstored_so_a_retry_carries_it(app, monkeypatch):
    rid = create(app, OLD)[1]["id"]
    offboard.run(str(app.ledger), [app.config.tokens.store], [("user", OLD, "")])
    real = app._tokens.carry_disable
    calls = []

    def flaky(old, new, **kw):
        calls.append(old)
        if len(calls) == 1:
            raise RuntimeError("token store busy")
        return real(old, new, **kw)

    monkeypatch.setattr(app._tokens, "carry_disable", flaky)
    ops = [{"op": "replace", "path": "userName", "value": NEW}]
    body = {"schemas": [PATCH], "Operations": ops}
    assert scim(app, "PATCH", f"/Users/{rid}", body)[0] >= 500
    assert scim(app, "GET", f"/Users/{rid}")[1]["userName"] == OLD
    _rename(app, rid)
    assert app._tokens.is_user_disabled(NEW) and app._tokens.is_user_disabled(OLD)
    assert call(app, body=chat(), headers=as_user(NEW))[0] == 403


def test_a_hardlink_counts_as_the_same_store(tmp_path, monkeypatch):
    import os

    from agentsec.gateway import ConfigError, Gateway
    from tests.test_gateway import FakeUpstream, write_config
    from tests.test_gateway_scim import SCIM, TOKENS

    monkeypatch.setenv("SCIM_TOKEN", "s" * 40)
    (tmp_path / "tokens.db").write_bytes(b"")
    os.link(tmp_path / "tokens.db", tmp_path / "scim-link.db")
    shared = SCIM + "  store: ./scim-link.db\n" + TOKENS
    with pytest.raises(ConfigError, match="different files"):
        Gateway(write_config(tmp_path, shared), transport=FakeUpstream())
