"""Dec 18 Lane A pass 4: a big JSON record over UDP keeps its chain fields; BackgroundSink
counts the records it could not send before close."""

from __future__ import annotations

import json
import socket

from agentsec.middleware.siem import MAX_UDP_BYTES, BackgroundSink, SyslogSink

REC = {
    "seq": 9,
    "ts": "2026-12-18T00:00:00+00:00",
    "event": "tool_decision",
    "data": {"arguments": {"a": "x" * 3900, "b": "y" * 3900, "c": "z" * 3900}, "verdict": "deny"},
    "prev_hash": "0" * 64,
    "hash": "f" * 64,
}


def test_big_json_record_over_udp_goes_as_its_stub() -> None:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(5)
    try:
        SyslogSink(f"udp://127.0.0.1:{rx.getsockname()[1]}", format="json").write(REC)
        got = rx.recv(65536)
    finally:
        rx.close()
    assert len(got) <= MAX_UDP_BYTES
    body = json.loads(got[got.index(b"{") :])
    assert body["seq"] == 9 and body["hash"] == "f" * 64 and body["prev_hash"] == "0" * 64
    assert body["data"]["verdict"] == "deny" and body["data"]["siem_stub"] is True


class _Down:
    def write(self, record: dict) -> None:
        raise OSError("collector down")


def test_close_counts_unsent_and_late_records() -> None:
    sink = BackgroundSink(_Down(), sleep=lambda s: None)
    for i in range(5):
        sink.write({"seq": i})
    sink.close(timeout_s=0.2)
    assert sink.backlog == 0 and sink.dropped == 5
    sink.write({"seq": 5})
    assert sink.backlog == 0 and sink.dropped == 6
