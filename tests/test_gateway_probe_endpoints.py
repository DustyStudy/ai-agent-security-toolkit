"""``agentsec probe-isolation --endpoint``: unauthenticated GETs of model-list routes only."""

from __future__ import annotations

import io
import json
import socket
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agentsec.cli import main as cli
from agentsec.gateway import probe as probe_mod
from tests.test_gateway_probe import closed_port, config, no_secrets  # noqa: F401

LLAMA_LIST = json.dumps({"object": "list", "data": [{"id": "m"}]}).encode()
OLLAMA_TAGS = json.dumps({"models": [{"name": "llama3:8b"}]}).encode()


@contextmanager
def stub(routes: dict[str, tuple[int, bytes, dict[str, str]]]) -> Iterator[tuple[str, list]]:
    """A local HTTP server answering ``routes`` (404 otherwise); yields its URL and a request log."""
    seen: list[tuple[str, str, dict[str, str]]] = []
    released = threading.Event()  # a route that never answers stalls until the test is done

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(("GET", self.path, dict(self.headers)))
            code, body, headers = routes.get(self.path, (404, b"not found", {}))
            if code == 0:  # never answer
                released.wait(30)
                return
            self.send_response(code)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass  # the client stopped reading at its cap

        def do_POST(self):  # noqa: N802
            seen.append(("POST", self.path, dict(self.headers)))
            self.send_response(405)
            self.end_headers()

        def log_message(self, *args):
            pass

    class Server(ThreadingHTTPServer):
        request_queue_size = 128  # the default 5 overflows on a loaded host: WinError 10060

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", seen
    finally:
        released.set()
        server.shutdown()
        server.server_close()


def probe(*urls: str, json_out: bool = True, reachable: bool = True) -> int:
    # Only for stubs that answer: Windows under load retries a dropped loopback connect after
    # 3 s, past a 2 s budget. Tests of running out of time call cli() with their own --timeout.
    args = ["probe-isolation", "--timeout", "30"]
    for u in urls:
        args += ["--endpoint", u]
    out = io.StringIO()
    with redirect_stdout(out):
        code = cli(args + (["--json"] if json_out else []))
    sys.stdout.write(out.getvalue())  # capsys still sees it
    if json_out and reachable and out.getvalue().strip():  # a refused --endpoint prints none
        # "unreachable" exits 0: a slow loopback connect would pass as a wrong answer.
        rows = json.loads(out.getvalue())["endpoints"]
        assert all(r["status"] != "unreachable" for r in rows), rows
    return code


def endpoints(capsys) -> list[dict]:
    return json.loads(capsys.readouterr().out)["endpoints"]


def test_an_open_llama_server_is_a_finding(capsys):
    with stub({"/v1/models": (200, LLAMA_LIST, {})}) as (url, seen):
        assert probe(url + "/v1") == 1  # a path is dropped: the routes are fixed
    [row] = endpoints(capsys)
    assert row["status"] == "open" and row["url"] == url and "/v1/models" in row["detail"]
    assert [(m, p) for m, p, _ in seen] == [("GET", "/v1/models")]  # stops once it knows
    sent = {k.lower() for k in seen[0][2]}
    assert not sent & {"authorization", "cookie", "x-api-key", "proxy-authorization"}


def test_an_open_ollama_is_a_finding(capsys):
    with stub({"/api/tags": (200, OLLAMA_TAGS, {})}) as (url, seen):
        assert probe(url, json_out=False) == 1
    out = capsys.readouterr().out
    assert f"OPEN endpoint {url}: /api/tags" in out and "1 open, 0 auth required" in out
    assert [p for _, p, _ in seen] == ["/v1/models", "/api/tags"]


def test_ollama_version_alone_is_open(capsys):
    with stub({"/api/version": (200, b'{"version": "0.13.0"}', {})}) as (url, _):
        assert probe(url) == 1
    assert endpoints(capsys)[0]["status"] == "open"


def test_401_and_403_with_www_authenticate_are_auth_required(capsys):
    for code, headers in ((401, {}), (403, {"WWW-Authenticate": "Bearer"})):
        with stub({r: (code, b"no", headers) for r in probe_mod.MODEL_ROUTES}) as (url, seen):
            assert probe(url) == 0
        [row] = endpoints(capsys)
        assert row["status"] == "auth_required" and f"HTTP {code}" in row["detail"]
        assert all(m == "GET" for m, _, _ in seen) and len(seen) == 3


def test_a_bare_403_is_unknown_not_auth_required(capsys):
    # Ollama's and llama-server's Host/Origin check answers 403 on an open server.
    with stub({r: (403, b"", {}) for r in probe_mod.MODEL_ROUTES}) as (url, _):
        assert probe(url) == 2
    [row] = endpoints(capsys)
    assert row["status"] == "unknown" and "Host or Origin" in row["detail"]


def test_a_500_is_unknown_not_a_pass(capsys):
    with stub({r: (500, b"boom", {}) for r in probe_mod.MODEL_ROUTES}) as (url, _):
        assert probe(url) == 2
    [row] = endpoints(capsys)
    assert row["status"] == "unknown" and row["detail"].count("HTTP 500") == 3


def test_a_200_that_is_not_a_model_list_is_unknown(capsys):
    with stub({"/v1/models": (200, b"<html>login</html>", {})}) as (url, _):
        assert probe(url) == 2
    assert "not a model list" in endpoints(capsys)[0]["detail"]


def test_a_refused_endpoint_is_unreachable(capsys):
    assert probe(f"http://127.0.0.1:{closed_port()}", reachable=False) == 0
    [row] = endpoints(capsys)
    assert row["status"] == "unreachable"


def test_a_redirect_is_not_followed(capsys):
    with stub({"/api/tags": (200, OLLAMA_TAGS, {})}) as (target, target_seen):
        moved = {r: (302, b"", {"Location": target + r}) for r in probe_mod.MODEL_ROUTES}
        with stub(moved) as (url, _):
            assert probe(url) == 2
    [row] = endpoints(capsys)
    assert row["status"] == "unknown" and "redirect not followed" in row["detail"]
    assert target_seen == []


def test_an_oversized_body_is_capped(capsys, monkeypatch):
    monkeypatch.setattr(probe_mod, "MAX_BODY_BYTES", 1024)
    big = json.dumps({"data": [{"id": "x" * 100}] * 2000}).encode()  # valid, ~200 KB
    with stub({"/v1/models": (200, big, {})}) as (url, _):
        assert probe(url) == 2
    assert "body over 1024 bytes not read" in endpoints(capsys)[0]["detail"]


def test_a_bad_endpoint_url_is_refused_before_anything_is_contacted(capsys):
    with stub({}) as (url, seen):
        for bad in ("ftp://127.0.0.1:21", "127.0.0.1:11434", url.replace("//", "//u:p@")):
            assert probe(url, bad) == 2
            assert "invalid --endpoint" in capsys.readouterr().err
    assert seen == []


def test_neither_config_nor_endpoint_exits_2(capsys):
    assert cli(["probe-isolation"]) == 2
    assert "--config, --endpoint" in capsys.readouterr().err


def test_duplicate_endpoints_are_checked_once(capsys):
    with stub({"/v1/models": (200, LLAMA_LIST, {})}) as (url, seen):
        assert probe(url, url + "/", url + "/v1") == 1
    assert len(endpoints(capsys)) == 1 and len(seen) == 1


def test_config_alone_is_unchanged(tmp_path, capsys, no_secrets):  # noqa: F811
    path = config(tmp_path, closed_port(), closed_port())
    assert cli(["probe-isolation", "--config", path, "--gateway-host", "127.0.0.1"]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "0 reachable, 2 isolated, 0 unchecked"
    assert cli(["probe-isolation", "--config", path, "--gateway-host", "127.0.0.1", "--json"]) == 0
    assert set(json.loads(capsys.readouterr().out)) == {"upstreams"}


def test_config_and_endpoint_together(tmp_path, capsys, no_secrets):  # noqa: F811
    path = config(tmp_path, closed_port(), closed_port())
    with stub({r: (401, b"", {}) for r in probe_mod.MODEL_ROUTES}) as (url, _):
        args = ["probe-isolation", "--config", path, "--gateway-host", "127.0.0.1"]
        assert cli([*args, "--endpoint", url, "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [r["status"] for r in doc["upstreams"]] == ["isolated", "isolated"]
    assert doc["endpoints"][0]["status"] == "auth_required"


# ------------------------------------------------------------------ review fixes (PR 268)


def test_auth_on_one_route_and_an_oversized_body_on_another_is_unknown(capsys, monkeypatch):
    monkeypatch.setattr(probe_mod, "MAX_BODY_BYTES", 1024)
    routes = {"/v1/models": (401, b"", {}), "/api/tags": (200, b"x" * 4096, {})}
    with stub(routes) as (url, _):  # /api/version: 404
        assert probe(url) == 2
    [row] = endpoints(capsys)
    assert row["status"] == "unknown"
    assert "HTTP 401" in row["detail"] and "body over" in row["detail"]


def test_auth_then_a_route_that_stalls_is_unknown(capsys):
    with stub({"/v1/models": (401, b"", {}), "/api/tags": (0, b"", {})}) as (url, _):
        # The stall never answers, so the default 3 s (shared with the 401) is all spent
        # on the stall; with 1 s the 401 itself raced a loaded machine.
        assert cli(["probe-isolation", "--timeout", "3", "--endpoint", url, "--json"]) == 2
    [row] = endpoints(capsys)
    assert row["status"] == "unknown" and "in time" in row["detail"]


def test_auth_then_unreachable_is_unknown(monkeypatch):
    answers = iter([("auth_required", "/v1/models: HTTP 401"), ("unreachable", "refused")])
    monkeypatch.setattr(probe_mod, "_get", lambda *a: next(answers))
    [row] = probe_mod.probe_endpoints(["http://127.0.0.1:1"])
    assert row["status"] == "unknown"


def test_a_server_dripping_headers_is_cut_at_the_timeout(capsys):
    stop = threading.Event()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()

    def drip():
        conn, _ = listener.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
            while not stop.is_set():  # one byte every 0.1 s: no socket timeout ever fires
                try:
                    conn.sendall(b"a")
                except OSError:
                    return
                time.sleep(0.1)

    threading.Thread(target=drip, daemon=True).start()
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    try:
        start = time.monotonic()
        assert cli(["probe-isolation", "--timeout", "1", "--endpoint", url, "--json"]) == 2
        assert time.monotonic() - start < 2.5
    finally:
        stop.set()
        listener.close()
    [row] = endpoints(capsys)
    assert row["status"] == "unknown" and "in time" in row["detail"]


def test_whitespace_and_control_characters_in_the_host_are_refused(capsys):
    for bad in ("http://host name:80", "http://127.0.0.1\r\n:80", "http://127.0.0.1\t:80"):
        assert probe(bad) == 2
        assert "invalid --endpoint" in capsys.readouterr().err


# ------------------------------------------------- confirmation-pass fixes (PR 268, 79dcf3a)


def test_a_stalled_tls_handshake_is_unknown_not_unreachable(capsys):
    from tests.test_gateway_probe import listening

    with listening() as sock:  # TCP connects (backlog), TLS never answers
        url = f"https://127.0.0.1:{sock.getsockname()[1]}"
        start = time.monotonic()
        assert cli(["probe-isolation", "--timeout", "1", "--endpoint", url, "--json"]) == 2
        assert time.monotonic() - start < 2.5
    [row] = endpoints(capsys)
    assert row["status"] == "unknown" and "TLS handshake did not complete" in row["detail"]


def test_every_resolved_address_shares_one_deadline(monkeypatch):
    tried: list[float] = []

    class BlackHole:
        def __init__(self, family, kind, proto):
            self.timeout = 0.0

        def settimeout(self, t):
            self.timeout = t

        def connect(self, addr):
            tried.append(self.timeout)
            time.sleep(self.timeout)
            raise TimeoutError("timed out")

        def close(self):
            pass

    two = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 80)) for ip in ("192.0.2.1", "192.0.2.2")
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, family, kind: two)
    monkeypatch.setattr(socket, "socket", BlackHole)
    start = time.monotonic()
    [row] = probe_mod.probe_endpoints(["http://model.example:80"], timeout=1)
    assert time.monotonic() - start < 1.5  # not 2 s: one timeout per address
    assert row["status"] == "unreachable" and len(tried) == 1


def test_a_host_that_cannot_be_encoded_is_refused(capsys):
    assert probe("http://\ud800") == 2
    assert "invalid --endpoint" in capsys.readouterr().err


def test_timeout_must_be_finite_and_positive(capsys):
    for bad in ("nan", "inf", "0", "-1", "abc"):
        with pytest.raises(SystemExit) as exc:
            cli(["probe-isolation", "--timeout", bad, "--endpoint", "http://127.0.0.1:1"])
        assert exc.value.code == 2
        assert "--timeout" in capsys.readouterr().err
