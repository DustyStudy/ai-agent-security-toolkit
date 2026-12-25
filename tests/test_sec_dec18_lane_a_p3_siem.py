"""Dec 18 Lane A pass 3: SIEM delivery. A record the collector refuses for its content no longer
holds up the feed, and a syslog stream the collector closed no longer loses the next record."""

from __future__ import annotations

import socket
import threading
import time
import urllib.error
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agentsec.middleware.cef import record_severity
from agentsec.middleware.siem import HttpSink, SyslogSink, _stub

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0  # also the sink connect timeout: loopback connects can stall under -n auto

REC = {
    "seq": 7,
    "ts": "2026-12-18T00:00:00+00:00",
    "event": "tool_decision",
    "data": {"tool": "t", "verdict": "deny", "reasons": ["<script>x</script>"]},
}


def _http_server(status_for: Callable[[bytes], int]) -> tuple[HTTPServer, list[bytes]]:
    bodies: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            bodies.append(body)
            self.send_response(status_for(body))
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, bodies


@pytest.mark.parametrize("status", [403, 406])
@pytest.mark.parametrize(
    "rec",
    [
        REC,
        # Codex review: text the ordinary stub keeps (action, actor, event) is left out.
        {**REC, "actor": "<script>", "data": {"action": "<script>", "<script>": 1}},
        {**REC, "event": "<script>"},
    ],
)
def test_http_content_refusal_sends_a_bare_stub(status: int, rec: dict) -> None:
    srv, bodies = _http_server(lambda b: status if b"<script>" in b else 200)
    sink = HttpSink(f"http://127.0.0.1:{srv.server_port}/")
    try:
        sink.write(rec)
        sink.write({**REC, "seq": 8, "data": {}})
    finally:
        srv.shutdown()
    assert len(bodies) == 3 and b"<script>" not in bodies[1]
    assert b"siem_stub" in bodies[1] and b'"seq":7' in bodies[1]
    assert b"siem_stub" not in bodies[2]


@pytest.mark.parametrize("text", [True, False])
def test_a_stub_keeps_the_stage_that_ranks_a_check_timeout(text: bool) -> None:
    record = {**REC, "event": "gateway_check_timeout", "data": {"stage": "delivered"}}
    stub = _stub(record, 1, text=text)
    assert record_severity(stub, stub["event"], stub["data"]) == 8


@pytest.mark.parametrize("status", [500, 503, 429])
def test_http_outage_retries_the_record_whole(status: int) -> None:
    # Codex review: 503, 503, 200 must not swap a deliverable record for its stub.
    answers = [status, status]
    srv, bodies = _http_server(lambda b: answers.pop(0) if answers else 200)
    sink = HttpSink(f"http://127.0.0.1:{srv.server_port}/")
    try:
        for _ in range(2):
            with pytest.raises(urllib.error.HTTPError):
                sink.write(REC)
        sink.write(REC)
    finally:
        srv.shutdown()
    assert len(bodies) == 3 and all(b"<script>" in b for b in bodies)


def test_http_endpoint_down_still_raises() -> None:
    srv, _ = _http_server(lambda b: 503)
    try:
        with pytest.raises(urllib.error.HTTPError):
            HttpSink(f"http://127.0.0.1:{srv.server_port}/").write(REC)
    finally:
        srv.shutdown()


def test_syslog_tcp_reconnects_after_the_collector_closes() -> None:
    lsn = socket.socket()
    lsn.bind(("127.0.0.1", 0))
    lsn.listen(4)
    got: list[bytes] = []

    def serve() -> None:
        for _ in range(2):
            conn, _ = lsn.accept()
            conn.settimeout(LIVE_S)
            got.append(conn.recv(65536))
            conn.close()  # an idle timeout after one record

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    sink = SyslogSink(f"tcp://127.0.0.1:{lsn.getsockname()[1]}", timeout_s=LIVE_S)
    sink.write(REC)
    time.sleep(0.3)  # the collector has closed by now
    sink.write({**REC, "seq": 8})
    t.join(LIVE_S)
    sink.close()
    lsn.close()
    assert len(got) == 2 and b"externalId=8" in got[1]


def test_syslog_tcp_keeps_an_open_connection() -> None:
    lsn = socket.socket()
    lsn.bind(("127.0.0.1", 0))
    lsn.listen(1)
    accepted: list[socket.socket] = []
    t = threading.Thread(target=lambda: accepted.append(lsn.accept()[0]), daemon=True)
    t.start()
    sink = SyslogSink(f"tcp://127.0.0.1:{lsn.getsockname()[1]}", timeout_s=LIVE_S)
    sink.write(REC)
    first = sink._sock
    sink.write({**REC, "seq": 8})
    assert sink._sock is first
    sink.close()
    t.join(LIVE_S)
    for c in accepted:
        c.close()
    lsn.close()
