"""SAML 2.0 sign-in for the gateway: SP-initiated, HTTP-Redirect out, HTTP-POST back.

A browser visits ``/saml/login``, signs in at the IdP and comes back to ``/saml/acs`` with a
signed ``SAMLResponse``. The gateway checks it and mints an access token for IDEs and scripts,
shown once. XML signature checking is ``signxml``'s (the ``saml`` extra); this module decides
which key, which element and which rules apply. Fail closed: any doubt refuses the sign-in.

Defences, each with a test:

* only the IdP certificate from the config verifies, with SHA-2 RSA/ECDSA signatures only;
* every value is read from the element the signature covers, never from the unverified tree,
  and the document may hold exactly one assertion (signature wrapping);
* the NameID must have the configured Format (sent as NameIDPolicy): the user could edit the
  unsigned request to get a transient or pairwise name the per-user controls never saw;
* no DTDs, entities or network access in the parser (XXE), and a size cap;
* encrypted assertions are refused (not supported) rather than half-handled;
* issuer, audience, recipient, destination, time window and ``InResponseTo`` must all match,
  the request must be one this gateway started for this browser (a cookie), and a request
  and an assertion are each accepted once (replay);
* request ids carry their own expiry under an HMAC, so starting a sign-in stores nothing and
  anonymous ``/saml/login`` traffic cannot fill a table and lock everyone out.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode
from xml.sax.saxutils import escape, quoteattr

MAX_RESPONSE_BYTES = 256 * 1024
REQUEST_TTL_S = 300.0  # a sign-in must finish within five minutes
# Replay entries live at most REQUEST_TTL_S, so this is sign-ins per five minutes. Past it,
# sign-ins are refused (fail closed) rather than forgetting an entry and allowing a replay.
MAX_REPLAY_ENTRIES = 50_000
# Shape limits checked before signxml canonicalizes anything: inclusive C14N costs (namespaces
# in scope) x (nodes), so an unsigned response could burn seconds of CPU per POST. Okta, Entra,
# ADFS and Google answers have under ~10 namespaces in scope and a few hundred nodes (a
# thousand-group attribute stays well under the node cap); a SignedInfo holds about 10 elements.
MAX_NODES = 5000
MAX_NAMESPACES_IN_SCOPE = 50
MAX_SIGNED_INFO_ELEMENTS = 30
# libxml2 (2.11, bundled by lxml on Windows) checks duplicate attributes in quadratic time, so
# the raw bytes are checked before any parse: a start tag holds at most this many "=".
MAX_ATTRIBUTES_PER_TAG = 256
_XML_ENCODING = re.compile(rb"""\s*<\?xml[^>]*?encoding\s*=\s*["']([^"']*)""")
_NONCE, _STAMP, _MAC = 16, 8, 16  # request id bytes: random, expiry (seconds), HMAC-SHA256
_REQUEST_ID = re.compile(rf"_[0-9a-f]{{{2 * (_NONCE + _STAMP + _MAC)}}}")
NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}
_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
_BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
NAMEID_EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
NAMEID_TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
_NAMEID_UNSPECIFIED = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"


class SamlRejected(Exception):
    """The reason is for the audit log; the browser gets a plain refusal."""


@dataclass(frozen=True)
class SamlSettings:
    idp_entity_id: str
    idp_sso_url: str
    idp_cert_pem: str
    sp_entity_id: str
    acs_url: str
    user_attribute: str | None = None  # None: the NameID
    # With the NameID as the user: requested as NameIDPolicy and required in the answer. The
    # request goes through the user's browser unsigned, so the user can ask for another format
    # (a transient or pairwise name the disabled list and budgets have never seen).
    name_id_format: str = NAMEID_EMAIL
    groups_attribute: str | None = None
    require_mfa: bool = False
    mfa_contexts: tuple[str, ...] = ()  # AuthnContextClassRef values that mean MFA
    leeway_s: float = 60.0
    token_ttl_s: float | None = None  # None: the tokens section's default
    # None: any age. Otherwise the IdP sign-in (AuthnInstant) must be at most this old, and
    # the request asks the IdP for a fresh sign-in (ForceAuthn).
    max_authn_age_s: float | None = None


def _q(tag: str) -> str:
    prefix, _, name = tag.partition(":")
    return f"{{{NS[prefix]}}}{name}"


_INCLUSIVE_NAMESPACES = "{http://www.w3.org/2001/10/xml-exc-c14n#}InclusiveNamespaces"


def _check_raw(raw: bytes) -> None:
    """Refuse bytes whose parse alone would be costly, before lxml sees them."""
    # UTF-8 only (no NUL, no other declared encoding), so the byte scan below sees what the
    # parser sees: UTF-16/32 or EBCDIC would hide "<" and "=" from it.
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SamlRejected("response is not UTF-8") from None
    declared = _XML_ENCODING.match(raw)
    if b"\x00" in raw or (declared and declared[1].lower() not in (b"utf-8", b"utf8")):
        raise SamlRejected("response is not UTF-8")
    # "<" cannot appear inside an attribute value, so each piece holds at most one start tag.
    if any(piece.count(b"=") > MAX_ATTRIBUTES_PER_TAG for piece in raw.split(b"<")):
        raise SamlRejected("response has an element with too many attributes")


def _check_shape(root: Any) -> None:
    """Refuse a document whose canonicalization would be costly, before any is done."""
    for i, node in enumerate(root.iter()):
        if i >= MAX_NODES:
            raise SamlRejected("response has too many XML nodes")
        # In-scope namespaces only grow down the tree (prefixes cannot be undeclared), so the
        # walk stops at the first element over the cap and each nsmap built stays small.
        if isinstance(node.tag, str) and len(node.nsmap) > MAX_NAMESPACES_IN_SCOPE:
            raise SamlRejected("response declares too many XML namespaces")
    for signed_info in root.iter(_q("ds:SignedInfo")):
        if sum(1 for _ in signed_info.iter()) > MAX_SIGNED_INFO_ELEMENTS:
            raise SamlRejected("signature SignedInfo is too large")
        for method in signed_info.iter(_q("ds:CanonicalizationMethod"), _q("ds:Transform")):
            children = list(method)
            # Exclusive C14N's one ec:InclusiveNamespaces is the only child a method needs.
            if len(children) > 1 or any(c.tag != _INCLUSIVE_NAMESPACES for c in children):
                raise SamlRejected("signature method has unexpected content")


def _instant(text: str | None) -> float:
    if not text:
        raise SamlRejected("missing timestamp")
    try:
        value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise SamlRejected("malformed timestamp") from None
    if value.tzinfo is None:
        raise SamlRejected("timestamp without a time zone")
    return value.timestamp()


class SamlServiceProvider:
    def __init__(self, settings: SamlSettings, *, clock: Callable[[], float] = time.time) -> None:
        from cryptography import x509
        from signxml import SignatureConfiguration, SignatureMethod

        self.settings = settings
        self._clock = clock
        self._cert = x509.load_pem_x509_certificate(settings.idp_cert_pem.encode())
        m = SignatureMethod
        self._expect = SignatureConfiguration(
            require_x509=True,
            expect_references=1,
            signature_methods=frozenset(
                {
                    m.RSA_SHA256,
                    m.RSA_SHA384,
                    m.RSA_SHA512,
                    m.ECDSA_SHA256,
                    m.ECDSA_SHA384,
                    m.ECDSA_SHA512,
                    m.SHA256_RSA_MGF1,
                    m.SHA384_RSA_MGF1,
                    m.SHA512_RSA_MGF1,
                }
            ),  # fmt: skip
        )
        self._lock = threading.Lock()
        self._key = secrets.token_bytes(32)  # per process, like the old in-memory table
        # Both grow only with answers the IdP signed for a request this gateway made, and each
        # entry is dropped when its request expires (MAX_REPLAY_ENTRIES caps them besides).
        self._used: dict[str, float] = {}  # request id -> its expiry
        self._seen: dict[str, float] = {}  # assertion id -> keep until

    # ------------------------------------------------------------------ outbound
    def login_redirect(self) -> tuple[str, str]:
        """``(IdP URL to redirect to, request id for the browser's cookie)``."""
        s, now = self.settings, self._clock()
        # Nothing is stored: the id proves itself (HMAC) and says when it expires.
        body = secrets.token_bytes(_NONCE) + int(now + REQUEST_TTL_S).to_bytes(_STAMP, "big")
        request_id = "_" + (body + self._mac(body)).hex()
        issued = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        xml = (
            f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}"'
            f' ID="{request_id}" Version="2.0" IssueInstant="{issued}"'
            f" Destination={quoteattr(s.idp_sso_url)} AssertionConsumerServiceURL="
            f"{quoteattr(s.acs_url)}"
            ' ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"'
            + (' ForceAuthn="true"' if s.max_authn_age_s is not None else "")
            + ">"
            f"<saml:Issuer>{escape(s.sp_entity_id)}</saml:Issuer>"
            + (
                ""
                if s.user_attribute
                else f"<samlp:NameIDPolicy Format={quoteattr(s.name_id_format)}/>"
            )
            + "</samlp:AuthnRequest>"
        )
        deflated = zlib.compressobj(wbits=-15)
        raw = deflated.compress(xml.encode()) + deflated.flush()
        sep = "&" if "?" in s.idp_sso_url else "?"
        query = urlencode({"SAMLRequest": base64.b64encode(raw).decode()})
        return f"{s.idp_sso_url}{sep}{query}", request_id

    def _mac(self, body: bytes) -> bytes:
        return hmac.new(self._key, body, hashlib.sha256).digest()[:_MAC]

    def _request_expiry(self, request_id: str | None) -> float | None:
        """When a request id this process made expires, or None if it is not one."""
        if not request_id or not _REQUEST_ID.fullmatch(request_id):
            return None
        raw = bytes.fromhex(request_id[1:])
        body, mac = raw[: _NONCE + _STAMP], raw[_NONCE + _STAMP :]
        if not hmac.compare_digest(mac, self._mac(body)):
            return None
        return float(int.from_bytes(body[_NONCE:], "big"))

    def _sweep(self, now: float) -> None:
        for table in (self._used, self._seen):
            for key in [k for k, until in table.items() if until <= now]:
                del table[key]

    # ------------------------------------------------------------------ inbound
    def consume(self, saml_response: str, browser_request_id: str | None) -> dict[str, Any]:
        """Check a POSTed ``SAMLResponse``; ``{"user", "groups", "mfa", "issued_at"}`` or
        SamlRejected."""
        from lxml import etree
        from signxml import XMLVerifier

        s, now = self.settings, self._clock()
        # Cheap checks first: an answer to no sign-in of this browser is not parsed at all.
        expiry = self._request_expiry(browser_request_id)
        if browser_request_id is None or expiry is None or now >= expiry:
            raise SamlRejected("the browser has no sign-in in progress")
        if len(saml_response) > MAX_RESPONSE_BYTES * 4 // 3 + 4:
            raise SamlRejected("response too large")
        try:
            raw = base64.b64decode(saml_response, validate=True)
        except ValueError:
            raise SamlRejected("response is not base64") from None
        _check_raw(raw)
        parser = etree.XMLParser(
            resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False
        )
        try:
            root = etree.fromstring(raw, parser=parser)
        except etree.XMLSyntaxError:
            raise SamlRejected("response is not XML") from None
        if root.getroottree().docinfo.doctype:
            raise SamlRejected("a DOCTYPE is not allowed")
        _check_shape(root)
        if root.tag != _q("samlp:Response"):
            raise SamlRejected("not a SAML Response")
        if root.findall(".//" + _q("saml:EncryptedAssertion")):
            raise SamlRejected("encrypted assertions are not supported")
        if len(root.findall(".//" + _q("saml:Assertion"))) != 1:
            raise SamlRejected("the response must hold exactly one assertion")
        status = root.find(f"{_q('samlp:Status')}/{_q('samlp:StatusCode')}")
        if status is None or status.get("Value") != _SUCCESS:
            raise SamlRejected("the IdP did not report success")
        destination = root.get("Destination")
        if destination is not None and destination != s.acs_url:
            raise SamlRejected("response Destination is not this gateway")

        try:
            result = XMLVerifier().verify(
                root, x509_cert=self._cert, expect_config=self._expect, validate_schema=True
            )
        except Exception as e:  # noqa: BLE001 - every signxml failure refuses
            raise SamlRejected(f"signature check failed: {type(e).__name__}") from None
        signed = result.signed_xml if not isinstance(result, list) else None
        if signed is None:
            raise SamlRejected("signature check failed")
        if signed.tag == _q("saml:Assertion"):
            assertion = signed
        elif signed.tag == _q("samlp:Response"):
            found = signed.findall(_q("saml:Assertion"))
            if len(found) != 1:
                raise SamlRejected("the signed response must hold exactly one assertion")
            assertion = found[0]
        else:
            raise SamlRejected("the signature covers neither the response nor the assertion")
        return self._check_assertion(assertion, browser_request_id, expiry, now)

    def _check_assertion(
        self, a: Any, browser_request_id: str, request_expiry: float, now: float
    ) -> dict[str, Any]:
        s, leeway = self.settings, self.settings.leeway_s
        issuer = a.find(_q("saml:Issuer"))
        if issuer is None or (issuer.text or "").strip() != s.idp_entity_id:
            raise SamlRejected("assertion issuer is not the configured IdP")
        # Required by SAML core 2.3.3; when the IdP vouched for the user (like an OIDC iat).
        issued_at = _instant(a.get("IssueInstant"))
        conditions = a.find(_q("saml:Conditions"))
        if conditions is None:
            raise SamlRejected("assertion has no Conditions")
        if conditions.get("NotBefore") and now + leeway < _instant(conditions.get("NotBefore")):
            raise SamlRejected("assertion is not valid yet")
        not_after = _instant(conditions.get("NotOnOrAfter"))
        if now - leeway >= not_after:
            raise SamlRejected("assertion has expired")
        # SAML core 2.5.1.4: audiences in one restriction are alternatives, and every
        # restriction must hold. Flattening them accepts an assertion also limited to another SP.
        restrictions = conditions.findall(_q("saml:AudienceRestriction"))
        if not restrictions or any(
            s.sp_entity_id not in [(e.text or "").strip() for e in r.iterfind(_q("saml:Audience"))]
            for r in restrictions
        ):
            raise SamlRejected("assertion audience is not this gateway")

        subject = a.find(_q("saml:Subject"))
        if subject is None:
            raise SamlRejected("assertion has no Subject")
        request_id = None
        for sc in subject.iterfind(_q("saml:SubjectConfirmation")):
            data = sc.find(_q("saml:SubjectConfirmationData"))
            if sc.get("Method") != _BEARER or data is None:
                continue
            if data.get("Recipient") != s.acs_url:
                continue
            if now - leeway >= _instant(data.get("NotOnOrAfter")):
                continue
            if data.get("NotBefore") and now + leeway < _instant(data.get("NotBefore")):
                continue
            request_id = data.get("InResponseTo")
            break
        if request_id is None:
            raise SamlRejected("no valid bearer SubjectConfirmation for this gateway")
        # Bytes: compare_digest raises TypeError on a non-ASCII str (a 500, not a refusal).
        if not hmac.compare_digest(request_id.encode(), browser_request_id.encode()):
            raise SamlRejected("the response answers a sign-in this browser did not start")

        authn = a.find(_q("saml:AuthnStatement"))
        if authn is None:
            raise SamlRejected("assertion has no AuthnStatement")
        if s.max_authn_age_s is not None:
            # An IdP may ignore ForceAuthn and answer from an old session: check the age here.
            if now - leeway - s.max_authn_age_s > _instant(authn.get("AuthnInstant")):
                raise SamlRejected("the IdP sign-in is older than saml.max_authn_age_s")
        ref = authn.find(f"{_q('saml:AuthnContext')}/{_q('saml:AuthnContextClassRef')}")
        mfa = ref is not None and (ref.text or "").strip() in s.mfa_contexts

        user = self._user(a, subject)
        groups = tuple(self._values(a, s.groups_attribute)) if s.groups_attribute else ()

        assertion_id = a.get("ID")
        if not assertion_id:
            raise SamlRejected("assertion has no ID")
        with self._lock:
            self._sweep(now)
            if assertion_id in self._seen:
                raise SamlRejected("assertion was already used")
            if request_id in self._used:
                raise SamlRejected("the sign-in request was already answered")
            if max(len(self._used), len(self._seen)) >= MAX_REPLAY_ENTRIES:
                raise SamlRejected("too many sign-ins in progress; try again in a few minutes")
            self._used[request_id] = request_expiry
            # Past the request's expiry a replay is refused before the XML is read (the
            # browser's request id has expired), so the assertion id need not outlive it.
            self._seen[assertion_id] = min(not_after + leeway, request_expiry)
        if s.require_mfa and not mfa:
            raise SamlMfaRequired(user)
        return {"user": user, "groups": groups, "mfa": mfa, "issued_at": issued_at}

    def _user(self, a: Any, subject: Any) -> str:
        s = self.settings
        if s.user_attribute:
            values = self._values(a, s.user_attribute)
            user = values[0] if len(values) == 1 else ""
        else:
            name_id = subject.find(_q("saml:NameID"))
            if name_id is None:
                raise SamlRejected("the assertion names no usable user")
            # SAML core 2.2.2: an omitted Format means unspecified.
            fmt = name_id.get("Format", _NAMEID_UNSPECIFIED)
            if fmt != s.name_id_format or fmt == NAMEID_TRANSIENT:
                raise SamlRejected("the NameID Format is not saml.name_id_format")
            user = (name_id.text or "").strip()
        if not user or len(user) > 256 or not user.isprintable():
            raise SamlRejected("the assertion names no usable user")
        return user

    @staticmethod
    def _values(a: Any, name: str) -> list[str]:
        out = []
        for attr in a.iterfind(f"{_q('saml:AttributeStatement')}/{_q('saml:Attribute')}"):
            if attr.get("Name") == name:
                for v in attr.iterfind(_q("saml:AttributeValue")):
                    text = (v.text or "").strip()
                    if text and text.isprintable():
                        out.append(text)
        return out


class SamlMfaRequired(SamlRejected):
    def __init__(self, user: str) -> None:
        super().__init__("sign-in did not use multi-factor authentication")
        self.user = user


__all__ = ["SamlMfaRequired", "SamlRejected", "SamlServiceProvider", "SamlSettings"]
