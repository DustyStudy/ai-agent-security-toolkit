"""Stage 3 security review fixes: gateway group (X1, X2, A1, A3, A6, B3, B4)."""

from __future__ import annotations

import pytest

from agentsec.gateway import ConfigError, Gateway
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import FakeUpstream, write_config


def test_gateway_built_in_code_refuses_header_mode_without_secret(tmp_path):
    """X1: Gateway(config) enforces check_identity like `agentsec serve`."""
    sink = MemorySink()
    with pytest.raises(ConfigError, match="header_secret"):
        Gateway(write_config(tmp_path), transport=FakeUpstream(), sink=sink)
    assert sink.records == []  # refused before anything is written


def test_gateway_opt_out_keyword_still_builds(tmp_path):
    """X1: the explicit opt-out for embedders that check the peer themselves."""
    Gateway(
        write_config(tmp_path),
        transport=FakeUpstream(),
        sink=MemorySink(),
        allow_unprotected_header_identity=True,
    )


def test_missing_email_verified_is_refused_when_email_is_the_identity():
    """X2: no email_verified claim is not a verified address."""
    from agentsec.gateway.proxy_jwt import TokenRejected
    from tests.test_l1_proxy_jwt import token, verifier

    v = verifier(user_claim="email")
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email="alice@corp.example"))  # Google IAP: email, no email_verified
    with pytest.raises(TokenRejected, match="email_verified"):
        verifier().verify(token(sub="alice@corp.example"))  # an address in another claim
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email="alice@corp.example", email_verified=1))  # 1 == True in Python
    assert v.verify(token(email="alice@corp.example", email_verified=True))[0] == (
        "alice@corp.example"
    )


def test_issuer_verified_email_setting_accepts_a_missing_claim_only():
    """X2: email_verified_by_issuer for proxies that only pass verified addresses (IAP,
    Cloudflare Access); an explicit false is still refused."""
    from agentsec.gateway.proxy_jwt import TokenRejected
    from tests.test_l1_proxy_jwt import token, verifier

    v = verifier(user_claim="email", email_verified_by_issuer=True)
    assert v.verify(token(email="alice@corp.example"))[0] == "alice@corp.example"
    with pytest.raises(TokenRejected, match="email_verified"):
        v.verify(token(email="alice@corp.example", email_verified=False))
    # sub as the identity (IAP's accounts.google.com:123) never needed the claim
    assert verifier().verify(token(sub="accounts.google.com:123"))[0] == "accounts.google.com:123"
