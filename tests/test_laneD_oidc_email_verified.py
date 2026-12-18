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


def test_other_user_claims_ignore_email_verified():
    assert verifier().verify(token(email=EMAIL, email_verified=False))[0] == "alice"
