"""Dec 27 round 2, lane H: records that cannot be rendered do not stop a SIEM feed."""

from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

from agentsec.middleware.cef import format_cef
from agentsec.middleware.siem import (
    MAX_CONSECUTIVE_REJECTS,
    BackgroundSink,
    CefFileSink,
    HttpSink,
    RecordRejected,
    _stub,
)

HUGE = 10**5000  # past the digit limit of str(): no format can render it


def _record(seq, **data):
    return {"seq": seq, "event": "tool_decision", "data": {"verdict": "deny", **data}}


class Endpoint:
    """Renders to a real CEF file, then answers like a collector."""

    def __init__(self, path, answer=None):
        self.file, self.answer, self.seen = CefFileSink(path), answer, []

    def write(self, record):
        self.file.write(record)
        if self.answer:
            raise self.answer
        self.seen.append(record["seq"])


@pytest.fixture
def feed(tmp_path):
    made = []

    def start(answer=None):
        endpoint = Endpoint(tmp_path / "out.cef", answer)
        made.append(BackgroundSink(endpoint, sleep=lambda s: time.sleep(0.005)))
        return endpoint, made[-1]

    yield start
    for sink in made:
        sink.close(0.2)


@pytest.mark.parametrize(
    ("reasons", "shown"),
    [
        (5, "cs2=5 "),
        (True, "cs2=True "),
        (-1.5, "cs2=-1.5 "),
        ("no", "cs2=no "),
        ({"a": 1}, "cs2={"),
        (["a", 2], "cs2=a; 2 "),
        (("a", "b"), "cs2=a; b "),
    ],
)
def test_cef_shows_reasons_that_are_not_a_list(reasons, shown):
    line = format_cef(_record(1, reasons=reasons))
    assert shown in line and "cs2Label=reasons" in line


def test_a_long_run_of_records_that_cannot_be_rendered_does_not_stop_the_feed(feed):
    endpoint, sink = feed()
    bad = MAX_CONSECUTIVE_REJECTS * 3
    for seq in range(bad):
        sink.write(_record(seq, n=HUGE))
    sink.write(_record(bad))
    assert sink.drain(10)
    assert endpoint.seen == [bad] and sink.dropped == bad


def test_records_that_cannot_be_rendered_do_not_hide_a_misconfigured_collector(feed):
    """They neither count as its refusals nor reset the count."""
    endpoint, sink = feed(RecordRejected("400"))
    for seq in range(MAX_CONSECUTIVE_REJECTS + 5):
        sink.write(_record(2 * seq, n=HUGE))
        sink.write(_record(2 * seq + 1))
    assert not sink.drain(1)
    # The 10 it refused, and the 11 unreadable ones up to the record it now keeps.
    assert sink.dropped == 2 * MAX_CONSECUTIVE_REJECTS + 1
    assert sink.backlog == 9 and endpoint.seen == []


def _not_json(constant):
    raise ValueError(constant)


@pytest.fixture(scope="module")
def collector():
    """Takes what strict JSON parsers do, up to 1 MiB."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            code = 413 if len(body) > 1 << 20 else 200
            if code == 200:
                try:
                    server.taken.append(json.loads(body, parse_constant=_not_json))
                except ValueError:
                    code = 400
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


NAN, INF = float("nan"), float("inf")
BIG = "x" * (1 << 20)
EDITS = [
    {"data": {"verdict": "deny", "x": NAN}},
    {"data": {"verdict": "deny", "x": [{"y": -INF}]}},
    {"data": {"verdict": "deny", "x": NAN, "pad": BIG}},
    {"ts": NAN},
    {"ts": [BIG]},
    {"event": {BIG: 1}},
    {"hash": [[INF]], "prev_hash": {"a": BIG}},
]


@pytest.mark.parametrize("fmt", ["json", "ocsf"])
def test_edited_values_always_have_a_form_a_strict_json_collector_takes(collector, fmt):
    collector.taken = []
    sink = BackgroundSink(
        HttpSink(f"http://127.0.0.1:{collector.server_port}/", format=fmt),
        sleep=lambda s: time.sleep(0.005),
    )
    records = [{**_record(seq), **EDITS[seq % len(EDITS)]} for seq in range(2 * len(EDITS))]
    for record in records:
        sink.write(record)
    drained = sink.drain(8)
    sink.close(0.2)
    assert drained and sink.dropped == 0
    taken = [r if fmt == "json" else r["unmapped"] for r in collector.taken]
    assert [r["seq"] for r in taken] == list(range(len(records)))
    assert all(r["data"]["verdict"] == "deny" for r in taken)
    assert taken[0]["data"]["x"] == "NaN"  # whole, not a stub


def test_a_stub_keeps_only_short_values():
    record = {"seq": 7, "session_id": None, "risk": 0.5, "agent_id": ["a"], "ts": 10**400}
    for text in (True, False):
        stub = _stub({**record, "data": {"n": INF, "ok": 1.5}}, 9, text=text)
        assert stub["seq"] == 7 and not {"agent_id", "ts"} & set(stub)
        assert stub["data"] == {"ok": 1.5, "siem_stub": True, "record_bytes": 9}
    whole = _stub({**record, "data": {}}, 9)
    assert whole["session_id"] is None and whole["risk"] == 0.5
