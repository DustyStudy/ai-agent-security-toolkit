"""mTLS against a real uvicorn: the handshake needs a certificate from the CA, and the app
sees the verified certificate's CN (the ASGI tls extension header_timeout_protocol adds)."""

from __future__ import annotations

import datetime
import socket
import ssl
import threading
import time

import pytest

from agentsec.gateway import header_timeout_protocol
from tests.test_gateway_serve import SLOW, serving

uvicorn = pytest.importorskip("uvicorn")
x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


def _cert(cn, key, issuer=None, issuer_key=None, ca=False, san=None):
    now = datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer.subject if issuer else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
    # RFC 5280 key usage: OpenSSL's strict verification (Python 3.13+ defaults) needs it on a CA.
    sign = dict.fromkeys(
        ("content_commitment", "key_encipherment", "data_encipherment", "key_agreement"), False
    )
    usage_ext = x509.KeyUsage(
        digital_signature=not ca,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
        **sign,
    )
    b = b.add_extension(usage_ext, critical=True)
    if issuer_key is not None:
        aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key())
        b = b.add_extension(aki, critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
        usage = [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]
        b = b.add_extension(x509.ExtendedKeyUsage(usage), critical=False)
    return b.sign(issuer_key or key, hashes.SHA256())


def _write(path, cert, key=None):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        path.with_suffix(".key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca_key, other_ca_key = (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    ca = _cert("test-ca", ca_key, ca=True)
    other_ca = _cert("other-ca", other_ca_key, ca=True)
    _write(d / "ca.pem", ca)
    for name, issuer, ikey in [
        ("server", ca, ca_key),
        ("oauth2-proxy", ca, ca_key),
        ("intruder", other_ca, other_ca_key),
    ]:
        key = ec.generate_private_key(ec.SECP256R1())
        _write(d / f"{name}.pem", _cert(name, key, issuer, ikey, san="localhost"), key)
    return d


@pytest.fixture(scope="module", autouse=True)
def plain_ssl():
    """Some Python installs inject truststore into ssl.SSLContext (a sitecustomize), and its
    context never sends a client certificate: use the standard one while these tests run."""
    import sys

    injected = next(
        (
            m
            for n, m in sys.modules.items()
            if n.endswith("truststore") and hasattr(m, "inject_into_ssl")
        ),
        None,
    )
    if injected is None or ssl.SSLContext.__module__ == "ssl":
        yield
        return
    injected.extract_from_ssl()
    yield
    injected.inject_into_ssl()


@pytest.fixture(scope="module")
def server(pki, plain_ssl):
    seen = []

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        seen.append(scope.get("extensions", {}).get("tls"))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    srv = uvicorn.Server(
        uvicorn.Config(
            app,
            http=header_timeout_protocol(5),
            ws="none",
            lifespan="off",
            log_level="critical",
            ssl_certfile=str(pki / "server.pem"),
            ssl_keyfile=str(pki / "server.key"),
            ssl_ca_certs=str(pki / "ca.pem"),
            ssl_cert_reqs=ssl.CERT_REQUIRED,  # as serve() sets it for identity mode mtls
        )
    )
    thread = threading.Thread(target=srv.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not srv.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert srv.started
    yield sock.getsockname()[1], seen
    srv.should_exit = True
    thread.join(timeout=10)


def _get(port, pki, client=None):
    ctx = ssl.create_default_context(cafile=str(pki / "ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if client:
        ctx.load_cert_chain(str(pki / f"{client}.pem"), str(pki / f"{client}.key"))
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            return tls.recv(1024)


def test_the_proxy_certificate_reaches_the_app_as_its_cn(server, pki):
    port, seen = server
    assert _get(port, pki, "oauth2-proxy").startswith(b"HTTP/1.1 200")
    assert seen[-1] == {"client_cert_cn": "oauth2-proxy"}


@pytest.mark.parametrize("client", [None, "intruder"])
def test_no_certificate_or_one_from_another_ca_never_reaches_the_app(server, pki, client):
    port, seen = server
    before = len(seen)
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        reply = _get(port, pki, client)
        if not reply:  # TLS 1.3: the refusal can arrive as a closed connection on first read
            raise ConnectionError("closed")
    assert len(seen) == before


def test_a_slow_tls_client_that_keeps_reading_gets_the_whole_answer(pki):
    # asyncio buffers more under TLS than without it: the reader's progress must still show.
    limit_s, size = SLOW
    total_s = 12 * limit_s
    config = {
        "ssl_certfile": str(pki / "server.pem"),
        "ssl_keyfile": str(pki / "server.key"),
        "timeout_keep_alive": 30,
    }
    ctx = ssl.create_default_context(cafile=str(pki / "ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with serving(header_timeout_protocol(10, limit_s), **config) as (_, port):
        with socket.socket() as raw:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            raw.settimeout(10)
            raw.connect(("127.0.0.1", port))
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"GET /bytes/%d HTTP/1.1\r\nHost: localhost\r\n\r\n" % size)
                start, got = time.monotonic(), 0
                while got < size:
                    chunk = tls.recv(65536)
                    assert chunk, f"cut off after {got} bytes"
                    got += len(chunk)
                    time.sleep(max(0.0, start + got / size * total_s - time.monotonic()))
