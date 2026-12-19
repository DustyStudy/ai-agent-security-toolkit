"""A loopback endpoint never goes through HTTP(S)_PROXY; a remote one still does."""

from __future__ import annotations

import http.server
import json
import threading
import urllib.request

import pytest

from agentsec.fuzzer import targets
from agentsec.fuzzer.adaptive import check_endpoint
from agentsec.types import AttackInput

UNROUTABLE = "http://192.0.2.1:9"  # TEST-NET-1: nothing answers there


class _Ok(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps({"message": {"content": "direct"}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def local_port():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ok)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def unroutable_proxy(monkeypatch):
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, UNROUTABLE)
    # The shared opener reads the proxy settings when it is built: rebuild it under this env.
    proxied = urllib.request.build_opener(
        targets._NoRedirect, targets._TrackedHTTP, targets._TrackedHTTPS
    )
    monkeypatch.setattr(targets, "_OPENER", proxied)
    return proxied


def test_the_remote_opener_does_use_the_proxy(unroutable_proxy):
    """The premise of the next test: without the fix, this opener is what loopback would use."""
    handler = next(
        h for h in unroutable_proxy.handlers if isinstance(h, urllib.request.ProxyHandler)
    )
    assert handler.proxies.get("http") == UNROUTABLE


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_loopback_endpoint_connects_directly_despite_http_proxy(unroutable_proxy, local_port, host):
    target = targets.OllamaTarget("m", base_url=f"http://{host}:{local_port}", timeout=10)
    assert target(AttackInput(user_message="x")).text == "direct"


@pytest.mark.parametrize(
    ("url", "local"),
    [
        ("http://127.0.0.1:11434", True),
        ("http://127.8.9.10", True),
        ("http://localhost:1", True),
        ("http://LOCALHOST.:1", True),
        ("http://api.localhost", True),
        ("http://[::1]:11434", True),
        ("http://[::ffff:127.0.0.1]:1", True),
        ("http://10.0.0.5:11434", False),
        ("http://0.0.0.0:11434", False),
        ("http://localhost.evil.example", False),
        ("http://example.com", False),
        ("https://[::]:1", False),
    ],
)
def test_is_loopback(url, local):
    assert targets.is_loopback(url) is local
    if local:
        check_endpoint(url)
    else:
        with pytest.raises(ValueError, match="not loopback"):
            check_endpoint(url)
