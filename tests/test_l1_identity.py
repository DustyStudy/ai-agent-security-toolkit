"""Identity only from an identity-aware proxy: plain headers from loopback, or from a proxy
that proved itself with a client certificate. The removed sign-in features stay removed."""

from __future__ import annotations

import asyncio
import json

import pytest

from agentsec.gateway import ConfigError, Gateway, client_cert_cn
from agentsec.middleware.audit import MemorySink
from tests.test_gateway import USER, FakeUpstream, call, chat, write_config


def app_for(tmp_path, extra=""):
    sink = MemorySink()
    return Gateway(
        write_config(tmp_path, extra=extra),
        transport=FakeUpstream(),
        sink=sink,
        allow_unprotected_header_identity=True,
    ), sink


@pytest.mark.parametrize("peer", ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"])
def test_header_mode_accepts_loopback_peers(tmp_path, peer):
    app, _ = app_for(tmp_path)
    assert call(app, body=chat(), peer=peer)[0] == 200


@pytest.mark.parametrize("peer", ["10.0.0.5", "192.168.1.2", "::ffff:10.0.0.5", "not-an-ip"])
def test_header_mode_refuses_identity_headers_from_any_other_peer(tmp_path, peer):
    app, sink = app_for(tmp_path)
    status, body = call(app, body=chat(), peer=peer)
    assert status == 401 and body["error"]["message"] == "unauthenticated"
    assert any(r["event"] == "gateway_auth_failed" for r in sink.records)


MTLS = (
    "listen:\n  host: 0.0.0.0\n  allowed_hosts: [gw.corp.example]\n"
    "  tls: {cert_file: c.pem, key_file: k.pem}\n"
    "identity:\n  mode: mtls\n  mtls: {ca_file: ca.pem, allowed_cns: [oauth2-proxy]}\n"
)


def call_tls(app, cn, headers=USER, peer="10.1.2.3"):
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/chat/completions",
        "headers": [(b"host", b"gw.corp.example"), *headers],
        "client": (peer, 1),
        "extensions": {"tls": {"client_cert_cn": cn}},
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": json.dumps(chat()).encode()}

    async def send(m):
        sent.append(m)

    asyncio.run(app(scope, receive, send))
    return sent[0]["status"]


def test_mtls_mode_takes_headers_only_from_the_named_proxy_certificate(tmp_path):
    app, _ = app_for(tmp_path, MTLS)
    assert call_tls(app, "oauth2-proxy") == 200
    assert call_tls(app, "some-other-service") == 401  # same CA, not the proxy
    assert call_tls(app, None) == 401  # no or ambiguous certificate subject


def test_mtls_mode_ignores_a_spoofed_extension_free_request(tmp_path):
    app, _ = app_for(tmp_path, MTLS)
    # Loopback does not stand in for the certificate in mtls mode.
    status, _ = call(app, body=chat(), headers=[(b"host", b"gw.corp.example"), *USER])
    assert status == 401


@pytest.mark.parametrize(
    ("extra", "match"),
    [
        ("identity:\n  mode: mtls\n  mtls: {ca_file: ca.pem, allowed_cns: [p]}\n", "listen.tls"),
        (MTLS.replace("allowed_cns: [oauth2-proxy]", "allowed_cns: []"), "allowed_cns"),
        ("identity:\n  mode: oidc\n", "header', 'proxy_jwt' or 'mtls"),
        ("identity:\n  mode: header\n  trusted_proxies: [10.0.0.0/24]\n", "unknown"),
        ("identity:\n  mode: header\n  mtls: {ca_file: x}\n", "only read with mode: mtls"),
        ("tokens:\n  store: t.db\n", "unknown top-level"),
        ("scim:\n  token: env:X\n", "unknown top-level"),
        ("saml:\n  idp_entity_id: x\n", "unknown top-level"),
        ("admin:\n  port: 9100\n  revoke_token: env:X\n", "unknown"),
        ("admin:\n  port: 9100\n  fuzz_report: f.json\n", "unknown"),
        ("identity:\n  mode: header\n  allowed_domains: [corp.example]\n", "unknown"),
    ],
)
def test_removed_and_unsafe_identity_settings_are_refused(tmp_path, extra, match):
    with pytest.raises(ConfigError, match=match):
        write_config(tmp_path, extra=extra)


@pytest.mark.parametrize(
    "path", ["/tokens", "/saml/login", "/saml/acs", "/scim/v2/Users", "/dashboard"]
)
def test_removed_routes_are_gone(tmp_path, path):
    app, _ = app_for(tmp_path)
    assert call(app, path=path, method="GET")[0] == 404


@pytest.mark.parametrize("path", ["/dashboard", "/evidence/x.png", "/sessions/revoke"])
def test_removed_admin_routes_are_gone(tmp_path, path):
    app, _ = app_for(tmp_path, "admin:\n  port: 9100\n")
    method = "POST" if path == "/sessions/revoke" else "GET"
    status, _ = call(app.admin, path=path, method=method, headers=[(b"host", b"127.0.0.1")])
    assert status == 404


@pytest.mark.parametrize(
    ("cert", "cn"),
    [
        ({"subject": ((("commonName", "oauth2-proxy"),),)}, "oauth2-proxy"),
        ({"subject": ((("organizationName", "corp"),), (("commonName", "p"),))}, "p"),
        ({"subject": ((("commonName", "a"),), (("commonName", "b"),))}, None),  # ambiguous
        ({"subject": ((("organizationName", "corp"),),)}, None),
        ({}, None),
        (None, None),
    ],
)
def test_client_cert_cn(cert, cn):
    assert client_cert_cn(cert) == cn
