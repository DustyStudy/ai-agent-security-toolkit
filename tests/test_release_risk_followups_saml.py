"""Residual risk 5 from the 0.14.1 review, fixed for 0.15.0: the SAML replay caches were
uncapped, and the bearer NotBefore and the IdP sign-in age were not checked."""

from __future__ import annotations

import base64
import time
import zlib
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("signxml")
from lxml import etree  # noqa: E402

from agentsec.gateway import ConfigError  # noqa: E402
from agentsec.gateway import saml as saml_mod  # noqa: E402
from agentsec.gateway.saml import SamlRejected, SamlServiceProvider, SamlSettings  # noqa: E402
from tests.test_gateway import write_config  # noqa: E402
from tests.test_gateway_saml import (  # noqa: E402
    ACS,
    IDP,
    IDP_CERT,
    SP,
    SSO,
    A,
    assertion_xml,
    response,
    sign,
    stamp,
)
from tests.test_release_saml_review import _wrap  # noqa: E402


def _provider(clock=time.time, **kw):
    settings = SamlSettings(
        idp_entity_id=IDP,
        idp_sso_url=SSO,
        idp_cert_pem=IDP_CERT.decode(),
        sp_entity_id=SP,
        acs_url=ACS,
        **kw,
    )
    return SamlServiceProvider(settings, clock=clock)


def _answer(rid, *, authn_offset=0, scd_not_before=None, aid="_a1"):
    a = etree.fromstring(assertion_xml(rid, aid=aid))
    a.find(f"{{{A}}}AuthnStatement").set("AuthnInstant", stamp(authn_offset))
    if scd_not_before is not None:
        scd = a.find(f"{{{A}}}Subject/{{{A}}}SubjectConfirmation/{{{A}}}SubjectConfirmationData")
        scd.set("NotBefore", stamp(scd_not_before))
    return _wrap(sign(a), rid)


def test_a_future_bearer_not_before_is_refused():
    sp = _provider()
    _, rid = sp.login_redirect()
    with pytest.raises(SamlRejected, match="bearer"):
        sp.consume(_answer(rid, scd_not_before=600), rid)
    _, rid = sp.login_redirect()
    assert sp.consume(_answer(rid, scd_not_before=-5, aid="_a2"), rid)["user"]


def test_max_authn_age_refuses_an_old_idp_sign_in_and_asks_for_a_fresh_one():
    sp = _provider(max_authn_age_s=600.0)
    url, rid = sp.login_redirect()
    xml = zlib.decompress(base64.b64decode(parse_qs(urlsplit(url).query)["SAMLRequest"][0]), -15)
    assert etree.fromstring(xml).get("ForceAuthn") == "true"
    with pytest.raises(SamlRejected, match="older"):
        sp.consume(_answer(rid, authn_offset=-3600), rid)
    _, rid = sp.login_redirect()
    assert sp.consume(_answer(rid, authn_offset=-60, aid="_a2"), rid)["user"]


def test_without_max_authn_age_the_request_and_old_sessions_are_unchanged():
    sp = _provider()
    url, rid = sp.login_redirect()
    xml = zlib.decompress(base64.b64decode(parse_qs(urlsplit(url).query)["SAMLRequest"][0]), -15)
    assert etree.fromstring(xml).get("ForceAuthn") is None
    assert sp.consume(_answer(rid, authn_offset=-86400), rid)["user"]


def test_replay_entries_expire_with_their_request():
    now = [time.time()]
    sp = _provider(clock=lambda: now[0])
    _, rid = sp.login_redirect()
    sp.consume(response(rid, expires=86400), rid)  # the IdP lets the assertion live a day
    assert max(sp._seen.values()) <= now[0] + saml_mod.REQUEST_TTL_S + 1
    now[0] += saml_mod.REQUEST_TTL_S + 2
    _, rid2 = sp.login_redirect()
    sp.consume(response(rid2, aid="_a2", expires=86400), rid2)  # sweeps the expired ones
    assert set(sp._seen) == {"_a2"} and set(sp._used) == {rid2}
    with pytest.raises(SamlRejected):  # the first answer stays refused: its request expired
        sp.consume(response(rid, expires=86400), rid)


def test_a_full_replay_cache_refuses_rather_than_forgetting(monkeypatch):
    monkeypatch.setattr(saml_mod, "MAX_REPLAY_ENTRIES", 2)
    sp = _provider()
    for i in range(2):
        _, rid = sp.login_redirect()
        sp.consume(response(rid, aid=f"_a{i}"), rid)
    _, rid = sp.login_redirect()
    with pytest.raises(SamlRejected, match="too many"):
        sp.consume(response(rid, aid="_a9"), rid)
    assert len(sp._seen) == 2


def test_saml_max_authn_age_config(tmp_path):
    (tmp_path / "idp.pem").write_bytes(IDP_CERT)
    base = (
        f"saml:\n  idp_entity_id: {IDP}\n  idp_sso_url: {SSO}\n  idp_cert: idp.pem\n"
        f"  sp_entity_id: {SP}\n  acs_url: {ACS}\n"
    )
    tokens = "tokens:\n  store: tokens.db\nlisten:\n  allowed_hosts: [gw.corp.example]\n"
    cfg = write_config(tmp_path, base + "  max_authn_age_s: 3600\n" + tokens)
    assert cfg.saml.max_authn_age_s == 3600.0
    assert write_config(tmp_path, base + tokens).saml.max_authn_age_s is None
    for bad in ("0", "-5", ".inf", "soon"):
        with pytest.raises(ConfigError):
            write_config(tmp_path, base + f"  max_authn_age_s: {bad}\n" + tokens)
