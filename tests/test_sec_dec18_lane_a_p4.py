"""Dec 18 Lane A pass 4: a big JSON record over UDP keeps its chain fields; BackgroundSink
counts the records it could not send before close."""

from __future__ import annotations

import json
import socket
import time

from agentsec.middleware.siem import MAX_UDP_BYTES, BackgroundSink, SyslogSink

# Live loopback sockets: Windows retries a dropped SYN after 3 s, so loaded runners need room.
LIVE_S = 30.0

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
    rx.settimeout(LIVE_S)
    try:
        SyslogSink(f"udp://127.0.0.1:{rx.getsockname()[1]}", format="json").write(REC)
        got = rx.recv(65536)
    finally:
        rx.close()
    assert len(got) <= MAX_UDP_BYTES
    body = json.loads(got[got.index(b"{") :])
    assert body["seq"] == 9 and body["hash"] == "f" * 64 and body["prev_hash"] == "0" * 64
    assert body["data"]["verdict"] == "deny" and body["data"]["siem_stub"] is True


def test_huge_ints_do_not_push_the_udp_stub_past_the_limit() -> None:
    # Opus re-attack: a 4000-digit int in data filled the stub and the datagram was cut.
    rec = {**REC, "data": {"verdict": "deny", **{f"n{i}": 10**4000 for i in range(32)}}}
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(LIVE_S)
    try:
        SyslogSink(f"udp://127.0.0.1:{rx.getsockname()[1]}", format="json").write(rec)
        got = rx.recv(65536)
    finally:
        rx.close()
    body = json.loads(got[got.index(b"{") :])
    assert body["hash"] == "f" * 64 and body["data"]["verdict"] == "deny"


class _Slow:
    def __init__(self) -> None:
        self.sent: list[int] = []

    def write(self, record: dict) -> None:
        time.sleep(1.5)
        self.sent.append(record["seq"])


def test_close_mid_send_does_not_count_the_record_in_flight() -> None:
    slow = _Slow()
    sink = BackgroundSink(slow)
    for i in range(3):
        sink.write({"seq": i})
    time.sleep(0.1)  # seq 0 is in flight
    sink.close(timeout_s=0.2)
    time.sleep(2.0)
    assert slow.sent == [0] and sink.dropped == 2


# Codex review (pass 4).
def _udp(rec: dict, fmt: str = "json") -> dict:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(LIVE_S)
    try:
        SyslogSink(f"udp://127.0.0.1:{rx.getsockname()[1]}", format=fmt).write(rec)
        got = rx.recv(65536)
    finally:
        rx.close()
    assert len(got) <= MAX_UDP_BYTES
    return json.loads(got[got.index(b"{") :])


def test_many_top_level_fields_still_fit_udp() -> None:
    rec = {**REC, **{f"a{i:03}": "s" * 300 for i in range(40)}}
    body = _udp(rec)
    assert body["hash"] == "f" * 64 and body["data"]["verdict"] == "deny"
    assert "a000" not in body


def test_bare_stub_keeps_a_clean_verdict() -> None:
    from agentsec.middleware.siem import _stub

    stub = _stub({**REC, "data": {"verdict": "deny", "action": "<script>x"}}, 1, text=False)
    assert stub["data"]["verdict"] == "deny" and "<" not in stub["data"]["action"]


class _Collect:
    def __init__(self) -> None:
        self.sent: list[int] = []

    def write(self, record: dict) -> None:
        from agentsec.middleware.siem import _render

        _render(record, "json")
        self.sent.append(record["seq"])


def test_unrenderable_record_is_dropped_not_retried_forever() -> None:
    sink = BackgroundSink(_Collect(), sleep=lambda s: None)
    sink.write({"seq": 0, "n": 10**5000})  # past the int-to-str digit limit
    sink.write({"seq": 1})
    assert sink.drain(5)
    assert sink._sink.sent == [1] and sink.dropped == 1


def test_full_backlog_does_not_drop_the_record_in_flight() -> None:
    slow = _Slow()
    sink = BackgroundSink(slow, max_backlog=1)
    sink.write({"seq": 0})
    time.sleep(0.2)  # seq 0 is in flight
    sink.write({"seq": 1})
    assert sink.dropped == 0
    sink.write({"seq": 2})  # backlog full: seq 1 goes, not seq 0
    assert sink.dropped == 1
    assert sink.drain(5)
    assert slow.sent == [0, 2]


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
