"""Adversarial review of SAML sign-in (0.14.0): regressions for what the review found.

Each test names the attack. The helpers that build signed responses are the ones in
test_gateway_saml.py, so these answers are what a real IdP (or an attacker holding a real
answer) would send.
"""

from __future__ import annotations

import asyncio
import base64
import time

import pytest

pytest.importorskip("signxml")
from lxml import etree  # noqa: E402

from agentsec.gateway.saml import SamlRejected, SamlServiceProvider, SamlSettings  # noqa: E402
from tests.test_gateway_saml import (  # noqa: E402
    ACS,
    IDP,
    IDP_CERT,
    SP,
    SSO,
    A,
    P,
    acs,
    assertion_xml,
    login,
    raw_call,
    response,
    saml_gateway,
    sign,
    stamp,
)


def _wrap(assertion, rid):
    root = etree.fromstring(
        f'<samlp:Response xmlns:samlp="{P}" xmlns:saml="{A}" ID="_r1" Version="2.0"'
        f' IssueInstant="{stamp()}" Destination="{ACS}" InResponseTo="{rid}">'
        f"<saml:Issuer>{IDP}</saml:Issuer><samlp:Status>"
        '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
        "</samlp:Status></samlp:Response>"
    )
    root.append(assertion)
    return base64.b64encode(etree.tostring(root)).decode()


def _issued(sink):
    return [r for r in sink.records if r["event"] == "gateway_token_issued"]


def _provider(**kw):
    settings = SamlSettings(
        idp_entity_id=IDP,
        idp_sso_url=SSO,
        idp_cert_pem=IDP_CERT.decode(),
        sp_entity_id=SP,
        acs_url=ACS,
    )
    return SamlServiceProvider(settings, **kw)


# ------------------------------------------------------------------ confirmed findings


def test_an_anonymous_login_flood_does_not_lock_everyone_out(tmp_path):
    """GET /saml/login needs no credentials. It used to store each request id in a table capped
    at 10,000 for five minutes, so one client could make every sign-in answer 503."""
    app, _ = saml_gateway(tmp_path)
    for _ in range(10_001):
        app._saml.login_redirect()  # what 10,001 anonymous GET /saml/login leave behind
    status, _, _ = raw_call(app, "/saml/login")
    assert status == 302
    rid, cookie = login(app)
    assert acs(app, response(rid), cookie)[0] == 200


def test_a_non_ascii_cookie_is_a_refusal_not_a_server_error(tmp_path):
    """secrets.compare_digest raises TypeError on non-ASCII str: a crafted cookie gave a 500."""
    app, sink = saml_gateway(tmp_path)
    rid, _ = login(app)
    status, _, _ = acs(app, response(rid), "agentsec_saml=é" + rid)
    assert status == 401
    assert not any(r["event"] == "gateway_error" for r in sink.records)
    assert not _issued(sink)


def test_every_audience_restriction_must_name_this_gateway(tmp_path):
    """SAML core 2.5.1.4: audiences within one restriction are OR, restrictions are AND. An
    assertion also restricted to another SP was accepted because the lists were flattened."""
    app, sink = saml_gateway(tmp_path)
    rid, cookie = login(app)
    xml = assertion_xml(rid).replace(
        "</saml:AudienceRestriction>",
        "</saml:AudienceRestriction><saml:AudienceRestriction>"
        "<saml:Audience>https://other-sp.example</saml:Audience></saml:AudienceRestriction>",
        1,
    )
    status, _, _ = acs(app, _wrap(sign(etree.fromstring(xml)), rid), cookie)
    assert status == 401
    assert not _issued(sink)


def test_the_acs_is_bounded_like_other_unauthenticated_verification(tmp_path):
    """Anyone may POST /saml/acs, and each answer costs an XML parse, a schema check and an RSA
    verification on the control pool. Like OIDC verification, it must answer 503 when the
    unauthenticated-work slots are full instead of queueing on the shared pool."""
    app, _ = saml_gateway(tmp_path)
    rid, cookie = login(app)
    app._auth_slots = asyncio.Semaphore(0)  # every slot taken
    assert acs(app, response(rid), cookie)[0] == 503


# ------------------------------------------------------------------ guards for the new design


def test_a_forged_request_id_is_refused_before_the_xml_is_read():
    """The cookie and InResponseTo are the attacker's to choose; only ids this gateway made
    count, and a malformed cookie is refused without parsing the answer."""
    sp = _provider()
    _, rid = sp.login_redirect()
    forged = rid[:-2] + ("00" if rid[-2:] != "00" else "11")
    for cookie in (forged, "_" + "0" * 80, "_short", "", None):
        with pytest.raises(SamlRejected):
            sp.consume(response(cookie or "_x"), cookie)
    other = SamlServiceProvider(sp.settings)  # another process: another key
    with pytest.raises(SamlRejected):
        other.consume(response(rid), rid)
    assert sp.consume(response(rid), rid)["user"] == "alice@corp.example"


def test_a_sign_in_request_expires_after_five_minutes():
    now = [time.time()]
    sp = _provider(clock=lambda: now[0])
    _, rid = sp.login_redirect()
    now[0] += 301
    with pytest.raises(SamlRejected):
        sp.consume(response(rid, expires=900), rid)


def test_a_request_id_answers_one_sign_in_only(tmp_path):
    """A second, differently identified assertion for the same request is a replay."""
    app, sink = saml_gateway(tmp_path)
    rid, cookie = login(app)
    assert acs(app, response(rid), cookie)[0] == 200
    assert acs(app, response(rid, aid="_another"), cookie)[0] == 401
    assert len(_issued(sink)) == 1


# ------------------------------------------------------------------ checked and sound


def test_a_comment_in_the_name_id_does_not_truncate_the_user(tmp_path):
    """CVE-2017-11427 style: exc-c14n drops comments, so a comment keeps the signature valid.
    The identity is read from the canonical signed copy, which holds the whole name."""
    app, sink = saml_gateway(tmp_path)
    rid, cookie = login(app)
    a = sign(etree.fromstring(assertion_xml(rid, user="alice@corp.example.evil.example")))
    name_id = a.find(f"{{{A}}}Subject/{{{A}}}NameID")
    name_id.text = "alice@corp.example"
    comment = etree.Comment("x")
    comment.tail = ".evil.example"
    name_id.append(comment)
    acs(app, _wrap(a, rid), cookie)
    assert [r["actor"] for r in _issued(sink)] in ([], ["alice@corp.example.evil.example"])


def test_a_sha1_digest_under_a_sha256_signature_is_refused(tmp_path):
    app, _ = saml_gateway(tmp_path)
    rid, cookie = login(app)
    assert acs(app, response(rid, digest="sha1"), cookie)[0] == 401


def test_entity_expansion_is_refused(tmp_path):
    app, _ = saml_gateway(tmp_path)
    rid, cookie = login(app)
    entities = '<!ENTITY a "aaaaaaaaaa">' + "".join(
        f'<!ENTITY {chr(98 + i)} "' + f"&{chr(97 + i)};" * 10 + '">' for i in range(8)
    )
    xml = (
        f'<?xml version="1.0"?><!DOCTYPE r [{entities}]>'
        f'<samlp:Response xmlns:samlp="{P}">&i;</samlp:Response>'
    )
    assert acs(app, base64.b64encode(xml.encode()).decode(), cookie)[0] == 401


def test_the_token_page_is_not_cached_or_framed(tmp_path):
    app, _ = saml_gateway(tmp_path)
    rid, cookie = login(app)
    status, headers, _ = acs(app, response(rid), cookie)
    assert status == 200
    assert headers[b"cache-control"] == b"no-store"
    assert headers[b"x-frame-options"] == b"DENY"
    assert b"default-src 'none'" in headers[b"content-security-policy"]


# ------------------------------------------------------------------ outside this review's files


@pytest.mark.xfail(
    strict=True,
    reason="disabled_users is matched case-sensitively in tokens.py: a SCIM-deleted user signs "
    "in again under another letter case (docs promise any case); fix belongs to the token store",
)
def test_a_deleted_user_cannot_sign_in_in_another_letter_case(tmp_path, monkeypatch):
    from tests.test_gateway_scim import SCIM_BEARER, create, scim

    monkeypatch.setenv("SCIM_TOKEN", SCIM_BEARER)
    app, _ = saml_gateway(tmp_path, "scim:\n  token: env:SCIM_TOKEN\n")
    bob = create(app, "bob@corp.example")[1]
    assert scim(app, "DELETE", f"/Users/{bob['id']}") == (204, None)
    rid, cookie = login(app)
    assert acs(app, response(rid, user="BOB@corp.example"), cookie)[0] == 403
