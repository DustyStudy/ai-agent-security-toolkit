"""Review round 26, gateway app auth: a cross-site page must not start SAML sign-ins on its own.

A page could open a popup and re-navigate it to /saml/login over and over. With a live IdP
session each round came back to /saml/acs and minted a token the user never saw, until
tokens.max_per_user was full and the user's own sign-in got 409.
"""

from __future__ import annotations

import asyncio

from agentsec.gateway import Gateway
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import FakeUpstream, write_config


class _FakeSp:
    """Stands in for SamlServiceProvider (which needs signxml): /saml/login only asks it for a
    redirect."""

    def __init__(self):
        self.started = 0

    def login_redirect(self):
        self.started += 1
        return "https://idp.corp.example/sso?SAMLRequest=x", f"rid{self.started}"


def _gateway(tmp_path):
    cfg = write_config(tmp_path, "tokens:\n  store: tokens.db\n")
    app = Gateway(cfg, transport=FakeUpstream(), sink=MemorySink())
    app._saml = _FakeSp()
    return app


def _get(app, path, headers=()):
    scope = {"type": "http", "method": "GET", "path": path, "headers": list(headers),
             "client": ("127.0.0.1", 5555)}  # fmt: skip
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    body = b"".join(m.get("body", b"") for m in sent[1:])
    return sent[0]["status"], dict(sent[0]["headers"]), body


def _site(value):
    return [(b"sec-fetch-site", value), (b"sec-fetch-mode", b"navigate")]


def test_a_cross_site_navigation_gets_a_page_to_confirm_not_a_sign_in(tmp_path):
    app = _gateway(tmp_path)
    for site in (b"cross-site", b"same-site"):
        status, headers, body = _get(app, "/saml/login", _site(site))
        assert status == 200
        assert b"set-cookie" not in headers and b"location" not in headers
        assert b'href="/saml/login"' in body
        # The page cannot be framed, so the cross-site page cannot click it for the user.
        assert b"frame-ancestors 'none'" in headers[b"content-security-policy"]
    assert app._saml.started == 0  # nothing went to the IdP


def test_the_user_clicking_through_or_opening_the_url_starts_the_sign_in(tmp_path):
    app = _gateway(tmp_path)
    # same-origin: the link on the confirmation page; none: typed, bookmarked or opened by an
    # app; no header: a client that sends no fetch metadata.
    for headers in (_site(b"same-origin"), _site(b"none"), []):
        status, sent, _ = _get(app, "/saml/login", headers)
        assert status == 302
        assert sent[b"location"].startswith(b"https://idp.corp.example/sso?")
        assert sent[b"set-cookie"].startswith(b"agentsec_saml=rid")
    assert app._saml.started == 3
