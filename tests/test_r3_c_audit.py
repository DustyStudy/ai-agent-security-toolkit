"""Dec 19 review round 3, lane C: anchoring cadence across processes, Rekor alone refused."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from agentsec.middleware.anchor import Anchoring, RekorAnchor, generate_signing_key
from agentsec.middleware.audit import AuditLogger, FileSink


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("AGENTSEC_AUDIT_KEY", "AGENTSEC_REPLICA_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # unkeyed, no default key file


class Rec:
    def __init__(self):
        self.got = []

    def put(self, cp):
        self.got.append(cp["seq"])


def _one_call(path, anchor, when, every=1000, interval_s=300.0):
    """What one `agentsec hook` process does: a new logger and a new Anchoring, one record."""
    anch = Anchoring([anchor], every=every, interval_s=interval_s)
    AuditLogger(FileSink(path), anchoring=anch, clock=lambda: when).log("tool_decision")


def test_one_process_per_call_still_anchors_on_the_interval(tmp_path):
    # Before: every process counted from zero, so a hook process never reached 300 s or 1000
    # records and nothing was ever anchored.
    rec = Rec()
    start = datetime(2026, 12, 19, 10, 0, 0, tzinfo=UTC)
    for i in range(40):  # one call every 30 s for 20 minutes
        _one_call(tmp_path / "a.jsonl", rec, start + timedelta(seconds=30 * i))
    assert len(rec.got) == 3  # 10:05, 10:10, 10:15
    assert rec.got == sorted(rec.got)


def test_one_process_per_call_still_anchors_every_n(tmp_path):
    rec = Rec()
    start = datetime(2026, 12, 19, 10, 0, 1, tzinfo=UTC)
    for i in range(10):  # all inside one window
        _one_call(tmp_path / "a.jsonl", rec, start + timedelta(seconds=i), every=4)
    assert rec.got == [3, 7]


def test_in_process_cadence_unchanged(tmp_path):
    rec = Rec()
    anch = Anchoring([rec], every=3, interval_s=1e9)
    lg = AuditLogger(FileSink(tmp_path / "a.jsonl"), anchoring=anch)
    for _ in range(7):
        lg.log("prompt")
    assert rec.got == [2, 5]


def test_rekor_alone_is_refused():
    _, pub = generate_signing_key()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    log_pub = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    rekor = RekorAnchor(pub, log_public_pem=log_pub)
    with pytest.raises(ValueError, match="only a hash"):
        Anchoring([rekor])
    assert Anchoring([Rec(), rekor]).anchors[1] is rekor


def test_cef_ranks_and_names_a_monitor_mode_would_block():
    from agentsec.middleware.audit import MemorySink
    from agentsec.middleware.cef import format_cef
    from tests.cef_reference import parse_cef

    lg = AuditLogger(MemorySink(), chain_key=None, anchoring=None)
    rec = lg.log("tool_request", {"action": "log", "would_block": True, "reason_code": "arg.ssrf"})
    header, ext = parse_cef(format_cef(rec))
    assert int(header[6]) >= 6  # was 1: a would-block ranked as routine activity
    assert ext["cs6"] == "arg.ssrf" and ext["cs6Label"] == "reasonCode"


def test_siem_bare_stub_keeps_the_decision():
    from agentsec.middleware.ocsf import to_ocsf
    from agentsec.middleware.siem import _stub

    rec = {"seq": 1, "ts": "t", "event": "x", "action": "block", "would_block": False,
           "reason_code": "tool.undeclared", "data": {"tool": "y" * 99}}  # fmt: skip
    stub = _stub(rec, 10, text=False)
    assert stub["action"] == "block" and stub["reason_code"] == "tool.undeclared"
    assert to_ocsf(stub)["action"] == "Denied"
    rec["reason_code"] = "1:UNION SELECT name FROM users--"  # a plugin's free text
    assert "reason_code" not in _stub(rec, 10, text=False)


def test_syslog_priority_ranks_a_would_block():
    from agentsec.middleware.siem import _syslog_severity

    assert _syslog_severity({"event": "tool_request", "would_block": True}) == 4  # was 6 (info)


_GH = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # built at runtime: secret scanners


@pytest.mark.parametrize(
    "body",
    [
        "pw: " + " ".join(_GH),  # E7: a space after every character
        "pw:\t" + "\t".join(_GH),
        __import__("base64").b64encode(_GH.encode()).decode(),  # E7: base64
        "x " + __import__("base64").urlsafe_b64encode(("token " + _GH).encode()).decode() + " y",
        # Second pass: alignment shifted by a path, wrapped lines, UTF-16LE, many runs before it.
        "https://evil.io/" + __import__("base64").b64encode(_GH.encode()).decode(),
        "token" + __import__("base64").b64encode(_GH.encode()).decode(),
        "\n".join(
            __import__("textwrap").wrap(
                __import__("base64").b64encode(("x" * 50 + "token=" + _GH).encode()).decode(), 76
            )
        ),
        __import__("base64").b64encode(("$t='" + _GH + "'").encode("utf-16-le")).decode(),
        " ".join(["A" * 24] * 300) + " " + __import__("base64").b64encode(_GH.encode()).decode(),
        "pw: " + "  ".join(_GH),
        "\n".join(_GH),
    ],
)
def test_dlp_blocks_a_spaced_or_base64_token_in_tool_args(body):
    from agentsec.middleware.dlp import DEFAULT_DLP
    from agentsec.middleware.redact import redact_text

    result = DEFAULT_DLP.scan_args({"body": body}, "mail__send")
    assert result.action == "block" and [m.kind for m in result.matches] == ["github_token"]
    assert _GH not in redact_text(body)[0] and "github_token" in redact_text(body)[0]


@pytest.mark.parametrize(
    "text",
    [
        " ".join("abcdefghijklmnopqrstuvwxyz"),
        __import__("base64").b64encode(bytes(range(256)) * 8).decode(),
        __import__("base64").b64encode(b"an ordinary sentence about api keys and tokens").decode(),
    ],
)
def test_spaced_and_base64_views_add_no_false_positive(text):
    from agentsec.middleware.redact import find_sensitive

    assert find_sensitive(text, max_scan_chars=len(text)) == []


def test_spaced_and_base64_views_are_linear():
    # One 200k scan against eight 25k scans, the same total text: linear is about 1x, quadratic
    # 8x. Both sides are long enough for Windows' 15.6 ms CPU-clock tick, and they alternate so
    # both see the same machine load. Best of 5 on thread CPU.
    import time

    from agentsec.middleware.redact import find_sensitive

    def took(text, times=1):
        start = time.thread_time()
        for _ in range(times):
            find_sensitive(text, max_scan_chars=len(text))
        return time.thread_time() - start

    for make in (lambda n: "a " * (n // 2), lambda n: ("QUJD" * 8 + " ") * (n // 33)):
        small, large = make(25_000), make(200_000)
        runs = [(took(small, 8), took(large)) for _ in range(5)]
        eight_small, one_large = min(r[0] for r in runs), min(r[1] for r in runs)
        assert one_large < 3 * eight_small, (eight_small, one_large)


def test_cli_rotate_refuses_an_unanchored_rotation(tmp_path, monkeypatch, capsys):
    from agentsec import cli

    for name in (
        "AGENTSEC_AUDIT_ANCHOR_DIR",
        "AGENTSEC_AUDIT_ANCHOR_S3",
        "AGENTSEC_AUDIT_SIGNING_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    old, new = bytes(range(32)), bytes(range(100, 132))
    monkeypatch.setenv("R3C_OLD", old.hex())
    monkeypatch.setenv("R3C_NEW", new.hex())
    p = tmp_path / "a.jsonl"
    lg = AuditLogger(FileSink(p), chain_key=old, anchoring=None)
    for _ in range(3):
        lg.log("prompt")
    del lg
    before = p.read_bytes()
    rot = ["audit-rotate", str(p), "--key", "env:R3C_OLD", "--new-key", "env:R3C_NEW"]
    assert cli.main(rot) == 1  # was 0, with the rotation written and not anchored
    assert "--no-anchor" in capsys.readouterr().err and p.read_bytes() == before
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_DIR", str(tmp_path / "anchors"))
    assert cli.main(rot) == 0
    assert (tmp_path / "anchors" / "default" / "000000000003.json").exists()  # the rotation


@pytest.mark.parametrize(
    "text",
    [
        "word " * 19,  # 95 characters: below the old 96-character prefilter floor
        "The quick brown fox jumps over the lazy dog, again and again.",
        "\u05e9\u05dc\u05d5\u05dd <b>world</b> 12-34 &amp; *x* " * 3,
    ],
)
def test_short_benign_text_runs_few_rules(text, monkeypatch):
    # Work count, not time: every rule that runs a search passes the cancellation checkpoint.
    # Was 180 per pass on a short text (535 for the Hebrew one), which made 10,000 argv items
    # take ~8 s of a 10 s budget.
    from agentsec.middleware import redact

    calls = []
    monkeypatch.setattr(redact.scan, "checkpoint", lambda: calls.append(1))
    redact.find_sensitive(text, max_scan_chars=len(text), include_email=True, raw=True)
    assert len(calls) <= 12, len(calls)


def test_each_character_is_folded_once_per_process(monkeypatch):
    from agentsec.middleware import redact

    seen = []

    def counting(ch):
        seen.append(ch)
        return redact._fold_char(ch)

    text = "\u05e9\u05dc\u05d5\u05dd \uff21\u200b x " * 5000
    first = redact._folded(text, counting)
    assert redact._folded(text, counting) == first
    assert len(seen) == len(set(seen)) == 6  # was once per occurrence: 60,000 calls
    assert first[0] == "".join(map(redact._fold_char, text))


@pytest.mark.parametrize("interval", [float("nan"), float("inf"), 0.0])
def test_interval_must_be_finite_and_positive(interval):
    with pytest.raises(ValueError):
        Anchoring([Rec()], interval_s=interval)
