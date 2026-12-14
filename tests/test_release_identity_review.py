"""Release review of the 0.14.0 identity features: SCIM, session revocation, account rules.

Each test here failed before its fix: a way a deprovisioned, revoked or disabled user kept or
regained access, or an account rule that matched what it documents it refuses.
"""

from __future__ import annotations

import sqlite3
import time

import pytest

from agentsec.gateway import Gateway
from agentsec.gateway.accounts import account_refusal
from agentsec.gateway.tokens import TokenError, TokenStore
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import FakeUpstream, call, chat, write_config
from tests.test_gateway_revoke import revoke
from tests.test_gateway_scim import PATCH, SCIM, TOKENS, USER_SCHEMA, as_user, create, scim

JSON = [(b"content-type", b"application/json")]
ADMIN = "admin:\n  port: 9100\n  revoke_token: env:REVOKE\n"


@pytest.fixture(autouse=True)
def _secrets(monkeypatch):
    # Built at runtime, not secret-shaped: the gateway only needs 32 or more characters.
    monkeypatch.setenv("SCIM_TOKEN", "s" * 40)
    monkeypatch.setenv("REVOKE", "r" * 40)


def scim_admin_gateway(tmp_path, extra=""):
    cfg = write_config(tmp_path, SCIM + TOKENS + ADMIN + extra)
    return Gateway(cfg, transport=FakeUpstream(), sink=MemorySink())


def mint(app, name):
    status, body = call(app, "/tokens", body={"name": "ide"}, headers=[*as_user(name), *JSON])
    assert status == 201, body
    return [(b"authorization", f"Bearer {body['token']}".encode())]


# ---------------------------------------------------------------- letter case of the user name


def test_scim_delete_ends_access_for_the_sign_in_name_in_another_case(tmp_path):
    # Okta pushes userName as typed in the profile ("Alice@corp.example"); the proxy or the
    # OIDC email claim gives "alice@corp.example". The delete must still end that user.
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "Alice@corp.example")[1]["id"]
    ide = mint(app, "alice@corp.example")
    assert call(app, body=chat(), headers=ide)[0] == 200
    assert scim(app, "DELETE", f"/Users/{rid}") == (204, None)
    assert call(app, body=chat(), headers=ide)[0] == 401  # its token was revoked
    status, body = call(app, body=chat(), headers=as_user("alice@corp.example"))
    assert status == 403 and body["error"]["code"] == "user_disabled"


def test_a_deleted_user_cannot_sign_in_or_mint_in_another_letter_case(tmp_path):
    # The path SAML takes too: _admit, then tokens.issue (which checks the disabled list).
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "bob@corp.example")[1]["id"]
    assert scim(app, "DELETE", f"/Users/{rid}") == (204, None)
    for name in ("bob@corp.example", "BOB@corp.example", "Bob@Corp.Example"):
        status, body = call(app, body=chat(), headers=as_user(name))
        assert status == 403 and body["error"]["code"] == "user_disabled", name
        status, _ = call(app, "/tokens", body={"name": "ide"}, headers=[*as_user(name), *JSON])
        assert status == 403, name
    store = TokenStore(tmp_path / "tokens.db")
    with pytest.raises(TokenError, match="disabled"):
        store.issue("BOB@corp.example", (), "saml", 60, 5)
    store.close()


def test_tokens_stored_in_mixed_case_are_revoked_by_a_disable_in_any_case(tmp_path):
    # Rows written by an older version keep the case they were minted under.
    store = TokenStore(tmp_path / "t.db")
    _, mixed = store.issue("Bob@Corp.example", (), "old", 3600, 5)
    _, upper = store.issue("BOB@CORP.EXAMPLE", (), "old", 3600, 5)
    assert store.disable_user("bob@corp.example", any_case=True) == 2
    for plain in (mixed, upper):
        with pytest.raises(TokenError, match="revoked"):
            store.verify(plain)
    store.close()


def test_scim_deactivation_revokes_tokens_of_the_name_in_another_case(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "Alice")[1]["id"]
    ide = mint(app, "alice")
    off = {"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}
    assert scim(app, "PATCH", f"/Users/{rid}", off)[0] == 200
    on = {"schemas": [PATCH], "Operations": [{"op": "replace", "path": "active", "value": True}]}
    assert scim(app, "PATCH", f"/Users/{rid}", on)[0] == 200
    # Revoked tokens stay revoked after reactivation, whatever case they were minted under.
    assert call(app, body=chat(), headers=ide)[0] == 401


def test_the_token_store_can_disable_a_name_in_any_letter_case(tmp_path):
    store = TokenStore(tmp_path / "t.db")
    _, plain = store.issue("alice", ("eng",), "ide", 3600, 5)
    assert store.disable_user("ALICE", any_case=True) == 1
    assert store.is_user_disabled("alice") and store.is_user_disabled("Alice")
    with pytest.raises(TokenError, match="revoked|disabled"):
        store.verify(plain)
    with pytest.raises(TokenError, match="disabled"):
        store.issue("Alice", ("eng",), "ide", 3600, 5)
    assert store.enable_user("alice")  # `token enable` of any case it covers lifts it
    assert not store.is_user_disabled("ALICE")
    _, again = store.issue("alice", ("eng",), "ide", 3600, 5)
    assert store.revoke_user("Alice", any_case=True) == 1
    with pytest.raises(TokenError, match="revoked"):
        store.verify(again)
    # The store's default is still exact; every toolkit caller passes any_case=True.
    assert store.disable_user("Bob") == 0
    assert store.is_user_disabled("Bob") and not store.is_user_disabled("bob")
    store.close()


def test_a_store_from_before_keeps_its_disabled_users(tmp_path):
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    # The 0.14.0 layout: no disabled_any_case table.
    db.executescript(
        "CREATE TABLE disabled_users (user TEXT PRIMARY KEY, disabled_at REAL NOT NULL);"
        "INSERT INTO disabled_users VALUES ('carol', 1.0);"
    )
    db.commit()
    db.close()
    store = TokenStore(path)
    assert store.is_user_disabled("carol") and not store.is_user_disabled("Carol")
    store.disable_user("Carol", any_case=True)
    assert store.is_user_disabled("CAROL")
    store.close()
    assert TokenStore(path).is_user_disabled("cArOl")  # persists across a restart


def test_oidc_session_revocation_applies_to_the_name_in_another_case(tmp_path, monkeypatch):
    from tests.test_gateway_oidc import AUD, ISS, Fetcher, token

    monkeypatch.setenv("REVOKE", "r" * 40)
    cfg = write_config(tmp_path, ADMIN)
    # write_config is trusted-header mode; switch the loaded config to OIDC for this one test.
    from dataclasses import replace

    from agentsec.gateway.oidc import OidcSettings

    oidc = OidcSettings(issuer=ISS, audience=AUD, jwks_url="https://idp.corp.example/jwks")
    app = Gateway(
        replace(cfg, oidc=oidc), transport=FakeUpstream(), sink=MemorySink(), jwks_fetch=Fetcher()
    )
    old = [(b"authorization", f"Bearer {token(iat=int(time.time()) - 10)}".encode())]
    assert call(app, body=chat(), headers=old)[0] == 200
    assert revoke(app, {"user": "Alice"}, secret="r" * 40)[0] == 200
    assert call(app, body=chat(), headers=old)[0] == 401


# ---------------------------------------------------------------- SCIM must not undo a disable


def test_a_routine_scim_update_does_not_lift_an_admin_disable(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    status, answer = revoke(app, {"user": "alice", "disable": True}, secret="r" * 40)
    assert status == 200 and answer["disabled"]
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 403
    # The IdP pushes a profile change for a user who is still active there.
    put = {"schemas": [USER_SCHEMA], "userName": "alice", "active": True, "displayName": "A"}
    assert scim(app, "PUT", f"/Users/{rid}", put)[0] == 200
    patch = {
        "schemas": [PATCH],
        "Operations": [{"op": "replace", "path": "displayName", "value": "Alice A"}],
    }
    assert scim(app, "PATCH", f"/Users/{rid}", patch)[0] == 200
    status, body = call(app, body=chat(), headers=as_user("alice"))
    assert status == 403 and body["error"]["code"] == "user_disabled"


def test_scim_reprovision_does_not_re_enable_sign_in(tmp_path):
    app = scim_admin_gateway(tmp_path)
    rid = create(app, "alice")[1]["id"]
    off = {"schemas": [PATCH], "Operations": [{"op": "replace", "value": {"active": "False"}}]}
    assert scim(app, "PATCH", f"/Users/{rid}", off)[1]["active"] is False
    assert scim(app, "DELETE", f"/Users/{rid}")[0] == 204
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 403
    assert create(app, "alice")[0] == 201  # a create is not a reactivation
    status, body = call(app, body=chat(), headers=as_user("alice"))
    assert status == 403 and body["error"]["code"] == "user_disabled"
    assert app._tokens.enable_user("alice", any_case=True)
    assert call(app, body=chat(), headers=as_user("alice"))[0] == 200


# ---------------------------------------------------------------- account rules


@pytest.mark.parametrize(
    "user",
    [
        "bob@Korp.example",  # KELVIN SIGN, which lower() turns into an ASCII "k"
        "bob@corp.exaİmple",  # dotted capital I
        "bob@corp.example@evil.example",
        "bob@evil-corp.example",
        "bob@corp.example.evil.example",
    ],
)
def test_look_alike_and_confusable_domains_are_refused(user):
    assert account_refusal(user, ("korp.example", "corp.example", "*.corp.example"), False)


def test_wildcards_match_subdomains_only_on_a_label_boundary():
    allowed = ("*.corp.example",)
    assert account_refusal("a@eu.corp.example", allowed, False) is None
    # A trailing dot is refused (r31): the disabled-user list matches the raw name.
    assert account_refusal("a@EU.Corp.Example.", allowed, False)
    assert account_refusal("a@evilcorp.example", allowed, False)
    assert account_refusal("a@corp.example.evil.org", allowed, False)


# ---------------------------------------------------------------- SCIM request parsing


@pytest.mark.parametrize("query", [b"count=%C2%B2", b"startIndex=%C2%B2", b"count=%E2%91%A0"])
def test_non_ascii_digits_in_paging_are_a_400_not_a_500(tmp_path, query):
    # str.isdigit() accepts "²" and "①", which int() then refuses.
    app = scim_admin_gateway(tmp_path)
    status, err = scim(app, "GET", "/Users", query=query)
    assert status == 400 and err["scimType"] == "invalidValue"
