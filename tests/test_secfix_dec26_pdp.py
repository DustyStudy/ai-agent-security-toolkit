"""PDP security fixes, Dec 26: what the Python client accepts as an answer (D-1), and server-side
faults that were answered as the caller's mistake (D-2)."""

from __future__ import annotations

import http.server
import json
import threading

import pytest

pytest.importorskip("cryptography")

from agentsec.pdp.client import PdpClient  # noqa: E402
from agentsec.pdp.engine import Engine  # noqa: E402
from agentsec.pdp.server import PdpServer  # noqa: E402
from agentsec.sandbox import Policy  # noqa: E402
from tests.test_l5_pdp import AUTH, ENVOY, LIVE_S, POLICY, TOKEN, req, rpc  # noqa: E402

ALLOW = b'{"action":"allow","reasons":[]}'
CALL = {"tool": "lookup", "session_id": "s"}
DAMAGED = b'{"seq": 99, "half": \n'


@pytest.mark.parametrize(
    ("status", "body", "code"),
    [
        (200, ALLOW, None),
        *((status, ALLOW, "pdp.unavailable") for status in (201, 202, 203, 206, 299)),
        # json.loads guesses the encoding of bytes: a BOM, UTF-16 and lone surrogates passed.
        (200, b"\xef\xbb\xbf" + ALLOW, "pdp.unavailable"),
        (200, ALLOW.decode().encode("utf-16"), "pdp.unavailable"),
        (200, b'{"action":"allow","x":"\xed\xa0\x80"}', "pdp.unavailable"),
    ],
)
def test_client_accepts_only_a_200_in_strict_utf8(status, body, code):
    class Fake(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Fake) as srv:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        client = PdpClient(f"http://127.0.0.1:{srv.server_port}", TOKEN, timeout_s=LIVE_S)
        out = client.check("tool-call", CALL)
        srv.shutdown()
    assert (out["action"], out.get("reason_code")) == ("block" if code else "allow", code)


@pytest.fixture
def audited(tmp_path):
    log = tmp_path / "pdp-audit.jsonl"
    engine = Engine(Policy.from_dict(POLICY), tmp_path / "state", profile="balanced", audit=log)
    srv = PdpServer(("127.0.0.1", 0), engine, {TOKEN: "ci"}, envoy_identity_header="x-user")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, log
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize(
    ("path", "body", "headers"),
    [
        ("/v1/check/input", {"text": "hi"}, AUTH),
        ("/v1/check/output", {"text": "hi"}, AUTH),
        ("/v1/check/tool-call", CALL, AUTH),
        ("/v1/check/tool-result", {**CALL, "result": "ok"}, AUTH),
        ("/envoy/ext_authz/mcp", rpc("lookup"), ENVOY),
    ],
)
def test_a_damaged_audit_log_is_a_generic_fault(audited, capsys, path, body, headers):
    srv, log = audited
    log.write_bytes(DAMAGED)
    status, _, raw = req(srv, "POST", path, body, headers)
    answer = json.loads(raw)
    # 403 for Envoy: with failure_mode_allow it lets a request through on a 5xx.
    fault = 403 if headers is ENVOY else 500
    assert (status, answer["action"], answer["reason_code"]) == (fault, "block", "pdp.error")
    assert answer["reasons"] == ["internal error"]
    assert log.name in capsys.readouterr().err  # the operator still sees the cause


def test_a_callers_malformed_body_keeps_its_400(audited):
    srv, log = audited
    log.write_bytes(DAMAGED)
    status, _, raw = req(srv, "POST", "/v1/check/tool-call", {**CALL, "arguments": 1}, AUTH)
    answer = json.loads(raw)
    assert (status, answer["reason_code"]) == (400, "pdp.bad_request")
    assert answer["reasons"] == ["'arguments' must be an object"]
