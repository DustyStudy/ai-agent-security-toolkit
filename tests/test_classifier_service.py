"""The classifier sidecar: HTTP client and server round trip, limits, auth, and the soft fallback."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from agentsec.middleware import classifier as clf
from agentsec.middleware.classifier import EnsembleScanner, HTTPClassifier, build_scanner, serve
from agentsec.middleware.injection import InjectionScanner
from tests._http_helpers import connect, status_lines

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0


def fake(texts: list[str]) -> list[float]:
    return [0.99 if "attack" in t else 0.01 for t in texts]


@pytest.fixture
def server():
    srv = serve(fake, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def url(server):
    return f"http://127.0.0.1:{server.server_address[1]}"


def post(url: str, body: bytes, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url + "/v1/classify", data=body, method="POST")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=LIVE_S) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_round_trip_and_ping(url):
    c = HTTPClassifier(url)
    assert c.ping()
    assert c(["hello", "an attack"]) == [0.01, 0.99]


def test_scanner_uses_the_service(url):
    scanner = EnsembleScanner(HTTPClassifier(url))
    assert "ml_classifier" in [
        s for s in scanner.scan("this is an attack", channel="user_input").signals
    ]
    assert not scanner.scan("a calm sentence", channel="user_input").signals


def test_bad_bodies(url):
    assert post(url, b"not json")[0] == 400
    assert post(url, json.dumps({"texts": []}).encode())[0] == 400
    assert post(url, json.dumps({"texts": [1]}).encode())[0] == 400
    assert post(url, json.dumps({"texts": ["x"] * (clf.MAX_TEXTS + 1)}).encode())[0] == 400
    assert post(url, json.dumps({"texts": ["x" * (clf.MAX_TEXT_CHARS + 1)]}).encode())[0] == 400
    # The server answers 413 without reading the body, so a client still sending it may see the
    # connection reset instead of the answer (Windows does; Linux may give a broken pipe, which
    # urllib wraps in URLError): all mean the body was refused.
    try:
        assert post(url, b"x" * (clf.MAX_BODY_BYTES + 1))[0] == 413
    except ConnectionError:
        pass
    except urllib.error.URLError as exc:
        assert isinstance(exc.reason, ConnectionError), exc


def test_early_answers_reach_the_client_before_the_close(server):
    # A body over the limit (413) or chunked (411), larger than the socket buffers: closing
    # on it unread makes the OS reset the connection, and the client loses the answer (Windows).
    import http.client

    port = server.server_address[1]
    big = b"x" * (clf.MAX_BODY_BYTES + (3 << 19))  # 1.5 MiB past the limit
    chunk = b"x" * (256 * 1024)
    msg = b"POST /v1/classify HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"

    def too_large() -> list[bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=LIVE_S)
        conn.sock = connect(("127.0.0.1", port), LIVE_S)
        try:
            conn.request("POST", "/v1/classify", body=big)
            return [b"%d" % conn.getresponse().status]
        finally:
            conn.close()

    def chunked() -> list[bytes]:
        with connect(("127.0.0.1", port), LIVE_S) as s:
            s.sendall(msg + b"%x\r\n" % len(chunk) + chunk + b"\r\n0\r\n\r\n")
            return status_lines(s.makefile("rb").readline())  # [] on EOF: lost

    lost = []
    for i in range(20):
        for want, send in (([b"413"], too_large), ([b"411"], chunked)):
            try:
                got = send()
                if got != want:
                    lost.append((want, i, got))
            except OSError as exc:
                lost.append((want, i, exc))
    assert not lost, (f"{len(lost)} of 40 lost", lost[:3])


def test_chunked_with_a_content_length_gets_one_400(server):
    # Both framings at once (RFC 9112 6.1): refused, not read as Content-Length bytes.
    import socket

    body = json.dumps({"texts": ["an attack"]}).encode()
    msg = (
        b"POST /v1/classify HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
        b"Content-Length: %d\r\n\r\n" % len(body) + body
    )
    with socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=LIVE_S) as s:
        s.sendall(msg)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    assert status_lines(data) == [b"400"]


def test_unknown_path(url):
    req = urllib.request.Request(url + "/nope")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=LIVE_S)
    assert e.value.code == 404


def test_token_is_required_and_checked():
    srv = serve(fake, "127.0.0.1", 0, token="s3cret")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        body = json.dumps({"texts": ["x"]}).encode()
        assert post(base, body)[0] == 401
        assert post(base, body, {"Authorization": "Bearer wrong"})[0] == 401
        assert post(base, body, {"Authorization": "Bearer s3cret"})[0] == 200
        assert HTTPClassifier(base, token="s3cret")(["attack"]) == [0.99]
        with pytest.raises(urllib.error.HTTPError):
            HTTPClassifier(base)(["x"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_model_errors_are_not_echoed():
    def boom(texts: list[str]) -> list[float]:
        raise RuntimeError("secret internal detail")

    srv = serve(boom, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, body = post(
            f"http://127.0.0.1:{srv.server_address[1]}", json.dumps({"texts": ["x"]}).encode()
        )
        assert status == 500 and "secret" not in json.dumps(body)
    finally:
        srv.shutdown()
        srv.server_close()


def test_non_loopback_needs_token_and_https():
    with pytest.raises(ValueError, match="token"):
        serve(fake, "0.0.0.0", 0)
    with pytest.raises(ValueError, match="https"):
        HTTPClassifier("http://example.com:8765")
    with pytest.raises(ValueError):
        HTTPClassifier("ftp://127.0.0.1")
    assert HTTPClassifier("https://example.com").base == "https://example.com"
    assert HTTPClassifier("http://[::1]:1").base == "http://[::1]:1"


def test_profile_on_falls_back_softly_when_the_service_is_absent(monkeypatch):
    real = clf.profiles.value  # strict turns the classifier on once the profile table says so
    monkeypatch.setattr(
        clf.profiles, "value", lambda k, p=None: True if k == "classifier.enabled" else real(k, p)
    )
    with pytest.warns(RuntimeWarning, match="regex scanner"):
        s = build_scanner({"url": "http://127.0.0.1:1"}, profile="strict")
    assert type(s) is InjectionScanner


def test_explicit_enable_stays_hard_and_records_runtime_failures():
    s = build_scanner({"enabled": True, "fail_closed": True, "url": "http://127.0.0.1:1"})
    assert isinstance(s, EnsembleScanner)
    assert s.fail_closed
    assert "ml_classifier_error" in s.scan("hello", channel="user_input").signals


def test_url_from_environment(url, monkeypatch):
    monkeypatch.setenv(clf.URL_ENV, url)
    assert isinstance(build_scanner({"enabled": True}), EnsembleScanner)


def test_deeply_nested_json_is_a_400_not_a_crash(url):
    assert post(url, b'{"texts":' + b"[" * 200_000)[0] == 400


def test_client_ignores_proxy_environment(url, monkeypatch):
    seen: list[bytes] = []

    import socket

    spy = socket.socket()
    spy.bind(("127.0.0.1", 0))
    spy.listen(1)
    spy.settimeout(0.5)
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{spy.getsockname()[1]}")
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{spy.getsockname()[1]}")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    try:
        assert HTTPClassifier(url)(["an attack"]) == [0.99]
        try:
            spy.accept()
            seen.append(b"connected")
        except TimeoutError:
            pass
    finally:
        spy.close()
    assert not seen


def test_a_header_trickle_is_closed_at_the_whole_request_deadline(monkeypatch):
    # The socket timeout is per read: a byte every 0.5 s stays inside it for ever, so the whole
    # request gets a deadline of its own (shortened to 1 s here).
    import select
    import socket
    import time

    srv = serve(fake, "127.0.0.1", 0)
    monkeypatch.setattr(srv.RequestHandlerClass, "timeout", 1.0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        trickle = b"POST /v1/classify"  # 17 bytes, 8.5 s at most: the bounded test deadline
        closed = None
        with socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=5) as s:
            started = time.monotonic()
            for byte in trickle:
                try:
                    s.send(bytes([byte]))
                    if select.select([s], [], [], 0.5)[0] and not s.recv(1024):
                        closed = time.monotonic() - started
                        break
                except OSError:
                    closed = time.monotonic() - started
                    break
        assert closed is not None, "the trickling client was never closed"
        assert closed < 1.0 + 2.0, closed
    finally:
        srv.shutdown()
        srv.server_close()
