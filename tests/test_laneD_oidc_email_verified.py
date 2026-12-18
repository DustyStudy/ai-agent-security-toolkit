"""With ``user_claim: email``, a token whose IdP says the address is unverified is refused."""

from __future__ import annotations

import pytest

pytest.importorskip("jwt")

from agentsec.gateway.oidc import TokenRejected  # noqa: E402
from tests.test_gateway_oidc import token, verifier  # noqa: E402

EMAIL = "alice@corp.example"


@pytest.mark.parametrize("flag", [False, "false", "False", 0, 1, "", "yes", []])
def test_an_email_the_idp_has_not_verified_is_not_an_identity(flag):
    v = verifier(user_claim="email")
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email=EMAIL, email_verified=flag))


def test_a_verified_or_unstated_email_is_accepted():
    v = verifier(user_claim="email")
    assert v.verify(token(email=EMAIL, email_verified=True))[0] == EMAIL
    assert v.verify(token(email=EMAIL, email_verified="true"))[0] == EMAIL  # Cognito's string
    # Some IdPs (Entra access tokens) never send the claim: they must verify addresses.
    assert v.verify(token(email=EMAIL))[0] == EMAIL


def test_require_email_verified_refuses_a_missing_claim():
    v = verifier(user_claim="email", require_email_verified=True)
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email=EMAIL))
    assert v.verify(token(email=EMAIL, email_verified=True))[0] == EMAIL
    # A user claim that is not an address does not need it.
    assert verifier(require_email_verified=True).verify(token())[0] == "alice"


def test_require_email_verified_is_read_from_config(tmp_path):
    from agentsec.gateway import ConfigError, load_config
    from tests.test_gateway_oidc import AUD, ISS

    def cfg(value):
        (tmp_path / "policy.yaml").write_text("tools: {}\n")
        (tmp_path / "gateway.yaml").write_text(
            "identity:\n  mode: oidc\n"
            f"  oidc: {{issuer: '{ISS}', audience: {AUD}, jwks_url: 'https://idp.example/jwks',"
            f" user_claim: email, require_email_verified: {value}}}\n"
            "policy: policy.yaml\n"
            "upstreams: {local: {url: 'http://127.0.0.1:11434/v1', model: m}}\n"
            "audit: {file: audit.jsonl}\n"
        )
        return load_config(tmp_path / "gateway.yaml")

    assert cfg("true").oidc.require_email_verified is True
    with pytest.raises(ConfigError, match="require_email_verified"):
        cfg("'yes'")


def test_other_user_claims_ignore_email_verified():
    assert verifier().verify(token(email=EMAIL, email_verified=False))[0] == "alice"


def test_another_claim_carrying_the_unverified_email_is_refused():
    v = verifier(user_claim="preferred_username")
    tok = token(email=EMAIL, preferred_username="Alice@Corp.Example", email_verified=False)
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(tok)
    with pytest.raises(TokenRejected, match="email_verified"):  # no email claim at all
        v.verify(token(preferred_username=EMAIL, email_verified=False))
    with pytest.raises(TokenRejected, match="email_verified"):
        verifier(user_claim="Email").verify(token(Email=EMAIL, email_verified=False))
