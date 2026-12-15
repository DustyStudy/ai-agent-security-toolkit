"""A pre-auth SAMLResponse must not buy seconds of CPU in signxml's C14N of SignedInfo."""

from __future__ import annotations

import base64
import time

import pytest

pytest.importorskip("signxml")
from lxml import etree  # noqa: E402
from signxml.signer import SignatureReference  # noqa: E402

from agentsec.gateway.saml import NS, SamlRejected, SamlServiceProvider, SamlSettings  # noqa: E402
from tests.test_gateway_saml import (  # noqa: E402
    ACS,
    IDP,
    IDP_CERT,
    IDP_KEY,
    SP,
    SSO,
    A,
    P,
    _AnySigner,
    assertion_xml,
    response,
)

EC = "http://www.w3.org/2001/10/xml-exc-c14n#"


def provider():
    sp = SamlServiceProvider(SamlSettings(IDP, SSO, IDP_CERT.decode(), SP, ACS))
    return sp, sp.login_redirect()[1]


def attack(n_ns, n_elems, method_kids=None):
    """The finder's PoC: dummy namespaces in scope, junk inside CanonicalizationMethod."""
    ns = "".join(f' xmlns:a{i}="urn:x:{i}"' for i in range(n_ns))
    kids = "<ds:KeyName/>" * n_elems if method_kids is None else method_kids
    sig = (
        f'<ds:Signature xmlns:ds="{NS["ds"]}"><ds:SignedInfo><ds:CanonicalizationMethod'
        f' Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315">{kids}'
        "</ds:CanonicalizationMethod><ds:SignatureMethod"
        ' Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        '<ds:Reference URI="#_a"><ds:DigestMethod'
        ' Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        "<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        "<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>"
    )
    xml = (
        f'<samlp:Response xmlns:samlp="{P}" xmlns:saml="{A}"{ns} ID="_r" Version="2.0"'
        ' IssueInstant="2026-01-01T00:00:00Z"><samlp:Status><samlp:StatusCode'
        ' Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
        '<saml:Assertion ID="_a" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">'
        f"<saml:Issuer>x</saml:Issuer>{sig}</saml:Assertion></samlp:Response>"
    )
    return base64.b64encode(xml.encode()).decode()


@pytest.mark.parametrize(
    "n_ns, n_elems, kids, reason",
    [
        (2000, 2000, None, "response has an element with too many attributes"),  # 24 s before
        (3500, 8000, None, "response has an element with too many attributes"),
        (60, 2000, None, "response declares too many XML namespaces"),
        (0, 20000, None, "response has too many XML nodes"),
        (0, 40, None, "signature SignedInfo is too large"),
        (0, 1, None, "signature method has unexpected content"),
        (0, 0, f'<ec:InclusiveNamespaces xmlns:ec="{EC}"/>' * 2,
         "signature method has unexpected content"),
    ],
)  # fmt: skip
def test_costly_shapes_are_refused_before_the_signature_check(n_ns, n_elems, kids, reason):
    sp, rid = provider()
    t = time.perf_counter()
    with pytest.raises(SamlRejected) as e:
        sp.consume(attack(n_ns, n_elems, kids), rid)
    assert time.perf_counter() - t < 2.0
    assert str(e.value) == reason


def test_a_normal_signed_response_still_passes():
    sp, rid = provider()
    assert sp.consume(response(rid), rid)["user"] == "alice@corp.example"


class _PrefixListSigner(_AnySigner):
    """Okta and ADFS put an ec:InclusiveNamespaces PrefixList on the Reference's exclusive C14N
    Transform; signxml leaves it off enveloped signatures, so add it (it digests with it)."""

    def _build_transforms_for_reference(self, *, transforms_node, reference, **kw):
        super()._build_transforms_for_reference(
            transforms_node=transforms_node, reference=reference, **kw
        )
        etree.SubElement(transforms_node[-1], f"{{{EC}}}InclusiveNamespaces", PrefixList="saml")


def test_exclusive_c14n_with_an_inclusive_namespaces_prefix_list_still_passes():
    sp, rid = provider()
    signer = _PrefixListSigner(
        signature_algorithm="rsa-sha256", digest_algorithm="sha256", c14n_algorithm=EC
    )
    ref = SignatureReference(URI="_a1", inclusive_ns_prefixes=["saml"])
    assertion = signer.sign(
        etree.fromstring(assertion_xml(rid)), key=IDP_KEY, cert=IDP_CERT, reference_uri=[ref]
    )
    prefixes = assertion.find(f".//{{{NS['ds']}}}Transform/{{{EC}}}InclusiveNamespaces")
    assert prefixes.get("PrefixList") == "saml"
    root = etree.fromstring(base64.b64decode(response(rid, sign_assertion=False)))
    root.remove(root.find(f"{{{A}}}Assertion"))
    root.append(assertion)
    assert sp.consume(base64.b64encode(etree.tostring(root)).decode(), rid)["user"]


def _raw(xml: bytes) -> str:
    return base64.b64encode(xml).decode()


@pytest.mark.parametrize(
    "body, reason",
    [
        # 26k-36k attributes on one tag cost 1.5-7.7 s in libxml2 2.11's duplicate check, before any
        # parse-based cap could see them.
        (b"<samlp:Response" + b"".join(b' a%d=""' % i for i in range(20000)) + b"/>",
         "response has an element with too many attributes"),
        ("<a/>".encode("utf-16"), "response is not UTF-8"),
        ("<a/>".encode("utf-16-le"), "response is not UTF-8"),
        (b'<?xml version="1.0" encoding="UTF-16"?><a/>', "response is not UTF-8"),
        (b"\xff<a/>", "response is not UTF-8"),
    ],
)  # fmt: skip
def test_costly_or_hidden_bytes_are_refused_before_the_parse(body, reason):
    sp, rid = provider()
    t = time.perf_counter()
    with pytest.raises(SamlRejected) as e:
        sp.consume(_raw(body), rid)
    assert time.perf_counter() - t < 2.0
    assert str(e.value) == reason


def test_a_utf8_declaration_still_parses():
    sp, rid = provider()
    with pytest.raises(SamlRejected) as e:
        sp.consume(_raw(b'<?xml version="1.0" encoding="utf-8"?><a/>'), rid)
    assert str(e.value) == "not a SAML Response"
