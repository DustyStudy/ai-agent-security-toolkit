from __future__ import annotations

import json
import re
from datetime import UTC, datetime

import pytest

from agentsec.cli import main
from agentsec.middleware import AuditLogger, FileSink, MemorySink, verify_file, verify_records
from agentsec.middleware.audit import compute_hash
from agentsec.middleware.redact import _Rule
from tests.conftest import fake_aws_key


def _clock():
    return datetime(2026, 1, 1, tzinfo=UTC)


def test_chain_links_and_verifies():
    sink = MemorySink()
    log = AuditLogger(sink, session_id="s1", clock=_clock)
    for i in range(3):
        log.log("prompt", n=i)
    assert [r["seq"] for r in sink.records] == [0, 1, 2]
    assert sink.records[1]["prev_hash"] == sink.records[0]["hash"]
    assert verify_records(sink.records).ok


def test_tampering_detected():
    sink = MemorySink()
    log = AuditLogger(sink)
    for i in range(4):
        log.log("tool_request", n=i)
    sink.records[2]["data"]["n"] = 999
    res = verify_records(sink.records)
    assert not res.ok and res.first_bad_seq == 2 and res.records_checked == 2


def test_deleted_record_detected():
    sink = MemorySink()
    log = AuditLogger(sink)
    for i in range(4):
        log.log("x", n=i)
    del sink.records[1]
    assert not verify_records(sink.records).ok


def test_secrets_are_redacted_before_hashing_and_writing():
    sink = MemorySink()
    AuditLogger(sink).log(
        "model_output", text=f"key {fake_aws_key()}", nested={"k": [fake_aws_key()]}
    )
    blob = json.dumps(sink.records[0])
    assert fake_aws_key() not in blob and "REDACTED" in blob
    assert verify_records(sink.records).ok


def test_log_content_false_stores_hash_only():
    sink = MemorySink()
    AuditLogger(sink, log_content=False).log("prompt", text="x" * 500)
    field = sink.records[0]["data"]["text"]
    assert set(field) == {"sha256", "length"} and field["length"] == 500


def test_keep_fields_stay_readable_but_redacted_and_truncated():
    sink = MemorySink()
    log = AuditLogger(sink, log_content=False, keep_fields=["reasons"], max_field_chars=200)
    secret = "AKIA" + "ABCDEFGHIJKLMNOP"
    log.log("deny", reasons=["r" * 100 + " " + secret, "z" * 300], text="x" * 500)
    data = sink.records[0]["data"]
    assert data["reasons"][0].startswith("r" * 100) and secret not in data["reasons"][0]
    assert data["reasons"][1]["length"] == 300 and "truncated" in data["reasons"][1]
    assert set(data["text"]) == {"sha256", "length"}  # other fields are still hashed
    assert verify_records(sink.records).ok


def test_long_fields_truncated_with_full_hash():
    sink = MemorySink()
    AuditLogger(sink, max_field_chars=10).log("prompt", text="y" * 50)
    f = sink.records[0]["data"]["text"]
    assert f["truncated"] == "y" * 10 and f["length"] == 50 and len(f["sha256"]) == 64


def test_file_sink_resumes_chain_across_restarts(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLogger(FileSink(path)).log("a")
    AuditLogger(FileSink(path)).log("b")
    res = verify_file(path)
    assert res.ok and res.records_checked == 2


def test_verify_file_flags_edited_line_and_garbage(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(FileSink(path))
    log.log("a", v=1)
    log.log("b", v=2)
    lines = path.read_text().splitlines()
    path.write_text(lines[0].replace('"v":1', '"v":7') + "\n" + lines[1] + "\n")
    assert not verify_file(path).ok
    path.write_text("not json\n")
    assert "not valid JSON" in verify_file(path).reason


def test_verify_rejects_forged_duplicate_keys(tmp_path):
    # json.loads keeps the last duplicate, so forged copies ahead of the real keys hashed to the
    # original record, while grep and first-match JSON readers saw the forgery.
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(FileSink(path))
    log.log("tool_decision", tool="shell", verdict="deny")
    log.log("b")
    cp = log.checkpoint()
    lines = path.read_text().splitlines()
    forged = '{"actor":"mallory","data":{"tool":"shell","verdict":"allow"},' + lines[0][1:]
    path.write_text(forged + "\n" + lines[1] + "\n")
    for res in (verify_file(path), verify_file(path, checkpoint=cp)):
        assert not res.ok and "line 1 is not in the form" in res.reason
    path.write_text(lines[0] + "\n" + '{"seq":0,' + lines[1][1:] + "\n")
    with pytest.raises(ValueError):
        AuditLogger(FileSink(path)).log("c")  # the chain will not resume onto a forged line


@pytest.mark.parametrize("eol", [b"\n", b"\r\n"])
def test_verify_rejects_a_lone_cr_as_a_record_terminator(tmp_path, eol):
    # Universal newlines read a bare CR as a line end, so records merged onto one line (one
    # unparseable JSON line to a reader that splits on LF) still verified, checkpoint and all.
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(FileSink(path))
    for event in ("a", "tool_decision", "c"):
        log.log(event)
    cp = log.checkpoint()
    recs = path.read_bytes().splitlines()
    path.write_bytes(eol.join(recs) + eol)  # what FileSink writes, on POSIX or Windows
    assert verify_file(path, checkpoint=cp).ok
    path.write_bytes(recs[0] + b"\r" + recs[1] + b"\r" + recs[2] + eol)
    for res in (verify_file(path), verify_file(path, checkpoint=cp)):
        assert not res.ok and "line 1 is not in the form" in res.reason


@pytest.mark.parametrize(
    ("old", "new"),
    [('"verdict":"deny"', '"verdict":"d\\u0065ny"'), (',"verdict"', ', "verdict"')],
)
def test_verify_rejects_lines_not_written_by_the_logger(tmp_path, capsys, old, new):
    # The hash covers the parsed record, so an escape or extra whitespace hashed the same while
    # a grep of the file for the deny missed the record.
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(FileSink(path))
    log.log("tool_decision", tool="shell", verdict="deny")
    log.log("b")
    lines = path.read_text().splitlines()
    path.write_text(lines[0].replace(old, new) + "\n" + lines[1] + "\n")
    res = verify_file(path)
    assert not res.ok and "line 1 is not in the form" in res.reason
    code, out, err = _summary(capsys, str(path), "--no-verify")
    assert code == 0 and "UNVERIFIED" in out and err == ""  # still reads the edited line


def test_checkpoint_reports_head():
    log = AuditLogger(MemorySink())
    rec = log.log("a")
    assert log.checkpoint()["hash"] == rec["hash"]


# ---- agentsec audit summary


def _summary_log(path):
    """Six records, one per hour from 2026-01-01T00:00Z, by two actors."""
    hours = iter(range(24))
    log = AuditLogger(
        FileSink(path), actor="alice", clock=lambda: datetime(2026, 1, 1, next(hours), tzinfo=UTC)
    )
    bob = log.bind(actor="bob")
    log.log("tool_request", tool="read_file", arguments={})
    log.log("tool_decision", tool="read_file", verdict="allow", reasons=[])
    bob.log("tool_decision", tool="shell", verdict="deny", reasons=["not allowed"])
    bob.log("tool_decision", tool="shell", verdict="deny", reasons=["not allowed"])
    bob.log("gateway_mcp_call", tool="search", allowed=False, reason="no such tool")
    log.log("gateway_mcp_call", tool="search", allowed=True)
    return str(path)


def _summary(capsys, *argv):
    code = main(["audit", "summary", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_summary_counts_events_decisions_and_denials(tmp_path, capsys):
    path = _summary_log(tmp_path / "audit.jsonl")
    code, out, _ = _summary(capsys, path, "--json")
    assert code == 0
    assert json.loads(out) == {
        "verified": True,
        "chain": "unkeyed",
        "records": 6,
        "matched": 6,
        "events": {"tool_decision": 3, "gateway_mcp_call": 2, "tool_request": 1},
        "decisions": {"deny": 3, "allow": 2},
        "denied_tools": {"shell": 2, "search": 1},
        "denied_actors": {"bob": 3},
    }
    code, out, _ = _summary(capsys, path)
    assert code == 0
    assert out.startswith("OK: chain intact (unkeyed), 6 record(s), 6 matched")
    assert "By decision:\n  deny   3\n  allow  2\n" in out
    assert "Top 10 denied tools:\n  shell   2\n  search  1\n" in out


def _pdp_log(path, *records):
    """("guard" or "pdp", caller, tool, verdict or action) records, as the PDP writes them."""
    for who, caller, tool, decided in records:
        actor = "claude-code" if who == "guard" else caller
        log = AuditLogger(FileSink(path), actor=actor)
        call = {"tool": tool, "tool_session": f"session-of-{caller}"}
        if who == "guard":
            log.log("tool_decision", verdict=decided, reasons=[], **call)
        else:
            log.log("pdp_decision", check="tool-call", action=decided, **call)
    return str(path)


def _pdp_summary(capsys, *argv):
    code, out, _ = _summary(capsys, *argv, "--json")
    assert code == 0
    got = json.loads(out)
    return got["decisions"], got["denied_tools"], got["denied_actors"]


@pytest.mark.parametrize("other", ["good", "bad"])  # two callers, or one with parallel calls
@pytest.mark.parametrize("pdp_order", [(0, 1), (1, 0)])
def test_summary_names_the_denied_tool_when_pdp_calls_overlap(tmp_path, capsys, other, pdp_order):
    pdp = [("pdp", "bad", "delete_db", "block"), ("pdp", other, "search", "allow")]
    path = _pdp_log(
        tmp_path / "audit.jsonl",
        ("guard", "bad", "delete_db", "deny"),
        ("guard", other, "search", "allow"),
        *(pdp[i] for i in pdp_order),
    )
    expected = ({"deny": 1, "allow": 1}, {"delete_db": 1}, {"bad": 1})
    assert _pdp_summary(capsys, path) == expected


def test_summary_takes_the_tool_from_the_pdps_own_record(tmp_path, capsys):
    path = _pdp_log(
        tmp_path / "audit.jsonl",
        ("guard", "bad", "deploy", "needs_approval"),
        ("guard", "good", "search", "allow"),
        ("pdp", "bad", "deploy", "block"),  # the profile blocks what needs approval
        ("pdp", "good", "search", "allow"),
        ("guard", "bad", "rm", "deny"),
        ("pdp", "bad", "rm", "log"),  # monitor lets it go on
    )
    assert _pdp_summary(capsys, path) == ({"allow": 2, "deny": 1}, {"deploy": 1}, {"bad": 1})
    denied = ({"deny": 1, "allow": 1}, {"deploy": 1}, {"bad": 1})
    assert _pdp_summary(capsys, path, "--actor", "bad") == denied


def test_summary_counts_a_pdp_record_alone_when_its_guards_is_missing(tmp_path, capsys):
    """Its guard's record is outside --since, say: no other call's entry makes way for it."""
    path = _pdp_log(
        tmp_path / "audit.jsonl",
        ("guard", "bad", "delete_db", "deny"),
        ("pdp", "good", "search", "allow"),
    )
    expected = ({"deny": 1, "allow": 1}, {"delete_db": 1}, {"claude-code": 1})
    assert _pdp_summary(capsys, path) == expected


def test_summary_pairs_older_pdp_records_by_position(tmp_path, capsys):
    """Until 1.5.0 a pdp_decision named no tool and no session."""
    path = tmp_path / "audit.jsonl"
    _pdp_log(path, ("guard", "bad", "delete_db", "needs_approval"))
    AuditLogger(FileSink(path), actor="bad").log("pdp_decision", check="tool-call", action="block")
    assert _pdp_summary(capsys, str(path)) == ({"deny": 1}, {"delete_db": 1}, {"bad": 1})


def test_summary_filters(tmp_path, capsys):
    path = _summary_log(tmp_path / "audit.jsonl")

    def events(*flags):
        code, out, _ = _summary(capsys, path, "--json", *flags)
        assert code == 0
        return json.loads(out)["events"]

    assert events("--actor", "alice") == {
        "tool_request": 1,
        "tool_decision": 1,
        "gateway_mcp_call": 1,
    }
    assert events("--event", "tool_decision") == {"tool_decision": 3}
    # --since is inclusive, --until exclusive; a timestamp without an offset is UTC.
    assert events("--since", "2026-01-01T04:00:00") == {"gateway_mcp_call": 2}
    assert events("--until", "2026-01-01T01:00:00+00:00") == {"tool_request": 1}
    assert events("--since", "2026-01-01T03:00:00+02:00", "--until", "2026-01-01T02:00") == {
        "tool_decision": 1
    }
    assert events("--actor", "nobody") == {}


def test_summary_refuses_a_tampered_log_unless_no_verify(tmp_path, capsys):
    path = _summary_log(tmp_path / "audit.jsonl")
    text = (tmp_path / "audit.jsonl").read_text()
    (tmp_path / "audit.jsonl").write_text(text.replace('"verdict":"deny"', '"verdict":"allow"', 1))
    code, out, err = _summary(capsys, path)
    assert code == 1 and out == ""
    assert "TAMPERED" in err and "No summary" in err
    code, out, _ = _summary(capsys, path, "--no-verify", "--json")
    assert code == 0
    got = json.loads(out)
    assert got["verified"] is False and got["decisions"] == {"allow": 3, "deny": 2}
    code, out, _ = _summary(capsys, path, "--no-verify")
    assert out.startswith("UNVERIFIED (--no-verify), 6 record(s)")
    # A torn last line fails verification too, and --no-verify says where it stopped.
    (tmp_path / "audit.jsonl").write_text(text + '{"seq":')
    assert _summary(capsys, path)[0] == 1
    code, out, err = _summary(capsys, path, "--no-verify")
    assert code == 0 and "6 record(s)" in out and "line 7 is not valid JSON" in err
    # An integer too long for Python to convert is a bad line, not a crash.
    (tmp_path / "audit.jsonl").write_text('{"seq":' + "9" * 5000 + "}")
    code, out, err = _summary(capsys, path)
    assert code == 1 and out == "" and "line 1 is not valid JSON" in err
    assert main(["audit", "verify", path]) == 1


def test_summary_bounds_the_verification_reason(tmp_path, capsys):
    # A correctly hashed record with a huge seq puts that number in the next record's reason.
    path = tmp_path / "audit.jsonl"
    first = {"seq": 10**1000, "prev_hash": "0" * 64}
    first["hash"] = compute_hash(first)
    compact = {"sort_keys": True, "separators": (",", ":")}
    path.write_text(json.dumps(first, **compact) + "\n" + json.dumps({"seq": 0}, **compact) + "\n")
    code, out, err = _summary(capsys, str(path))
    assert code == 1 and out == "" and "sequence gap" in err
    assert max(map(len, err.splitlines())) < 400


def test_summary_of_empty_and_missing_logs(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    path.write_text("")
    # As `audit verify`: an emptied log is not "intact" unless empty is expected.
    assert _summary(capsys, str(path))[0] == 2
    expected = (0, "OK: chain intact (unkeyed), 0 record(s), 0 matched\n", "")
    assert _summary(capsys, str(path), "--allow-empty") == expected
    code, _, err = _summary(capsys, str(tmp_path / "missing.jsonl"))
    assert code == 2 and err.startswith("error:")


def test_summary_strips_control_characters_and_bounds_values(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(FileSink(path), actor="eve\x1b[31m\nOK: forged", redact=False)
    rlo = chr(0x202E)  # right-to-left override
    log.log("tool_decision", tool="t\x07" + rlo + "x" * 5000, verdict="deny", reasons=[])
    log.log("ev\rent", verdict="de\x00ny")
    code, out, _ = _summary(capsys, str(path))
    assert code == 0
    assert not any(ch in out for ch in "\x1b\x07\x00\r" + rlo)
    assert "\nOK: forged" not in out  # the actor's newline cannot start a line of its own
    assert max(map(len, out.splitlines())) < 400
    code, out, _ = _summary(capsys, str(path), "--json")
    got = json.loads(out)
    assert code == 0 and list(got["denied_actors"]) == ["eve [31m OK: forged"]
    # Filters match the value in the log, not its cleaned form.
    assert (
        json.loads(_summary(capsys, str(path), "--json", "--actor", log.actor)[1])["matched"] == 2
    )
    assert json.loads(_summary(capsys, str(path), "--json", "--event", "ev ent")[1])["matched"] == 0
    assert all(len(key) <= 300 for key in got["denied_tools"])


def test_credentials_are_removed_from_metadata_and_structured_fields():
    sink = MemorySink()
    token = "agt_" + "x" * 43
    logger = AuditLogger(sink, actor=token, session_id=token)
    logger.log(token, password=["sample-private-value"], headers={"Cookie": "sid=private"})
    serialized = json.dumps([sink.records, logger.checkpoint()])
    for private in (token, "sample-private-value", "sid=private"):
        assert private not in serialized
    assert verify_records(sink.records).ok


def test_non_finite_floats_are_written_as_strings_standard_json_parsers_accept(tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLogger(FileSink(path)).log("score", nan=float("nan"), vals=[float("inf"), 1.5])
    line = path.read_text(encoding="utf-8")

    def refuse(name):
        raise ValueError(name)

    data = json.loads(line, parse_constant=refuse)["data"]  # strict parsers reject NaN
    assert data == {"nan": "nan", "vals": ["inf", 1.5]}
    assert verify_file(path).ok


# ---------------------------------------------- checkpoint anchoring (tail truncation, rebuild)


def _anchored_log(tmp_path):
    log = tmp_path / "audit.jsonl"
    logger = AuditLogger(FileSink(str(log)))
    for i in range(5):
        logger.log("tool_call", n=i)
    cp = tmp_path / "checkpoint.json"
    cp.write_text(json.dumps(logger.checkpoint()))
    logger.log("tool_call", n=5)  # records after the checkpoint are fine
    return log, cp


def test_verify_with_checkpoint_passes_on_an_intact_log(tmp_path):
    log, cp = _anchored_log(tmp_path)
    assert main(["audit", "verify", str(log), "--checkpoint", str(cp)]) == 0


def test_verify_with_checkpoint_catches_tail_truncation(tmp_path, capsys):
    log, cp = _anchored_log(tmp_path)
    lines = log.read_text().splitlines(keepends=True)
    log.write_text("".join(lines[:3]))  # a valid chain, just shorter: undetectable without it
    assert main(["audit", "verify", str(log)]) == 0
    assert main(["audit", "verify", str(log), "--checkpoint", str(cp)]) == 1
    assert "truncated" in capsys.readouterr().err


def test_verify_with_checkpoint_catches_a_rebuilt_log(tmp_path):
    log, cp = _anchored_log(tmp_path)
    log.unlink()
    forged = AuditLogger(FileSink(str(log)))
    for i in range(6):
        forged.log("tool_call", n=i, note="nothing to see")
    assert main(["audit", "verify", str(log)]) == 0
    assert main(["audit", "verify", str(log), "--checkpoint", str(cp)]) == 1


@pytest.mark.parametrize("bad", ["[]", "{}", '{"seq": "1", "hash": "x"}', "not json"])
def test_verify_rejects_a_malformed_checkpoint(tmp_path, bad):
    log, cp = _anchored_log(tmp_path)
    cp.write_text(bad)
    assert main(["audit", "verify", str(log), "--checkpoint", str(cp)]) in (1, 2)


@pytest.mark.parametrize("variant", ["EMP\u200b-123456", "\uff25MP-123456", "EMP\xad-123456"])
def test_custom_detector_redacts_folded_variants_in_values_and_keys(variant: str) -> None:
    # DLP folds text before its detectors run; the audit log must redact what DLP flags.
    rule = _Rule("employee_id", "pii", re.compile(r"EMP-\d{6}"))
    sink = MemorySink()
    AuditLogger(sink, detectors=(rule,)).log("x", text=f"id {variant}", data={variant: 1})
    out = json.dumps(sink.records[0]["data"], ensure_ascii=False)
    assert "123456" not in out
    assert out.count("[REDACTED:employee_id]") == 2


def test_email_redaction_folds_invisible_and_fullwidth_characters() -> None:
    sink = MemorySink()
    log = AuditLogger(sink, email_key=b"k" * 32)
    log.log("x", a="alice@corp.com", b="alice\u200b@corp.com", c="\uff41lice@corp.com")
    data = sink.records[0]["data"]
    assert data["a"].startswith("[EMAIL:hmac-sha256:")
    # The fingerprint covers the whole address and matches the plain form, so repeats correlate.
    assert data["b"] == data["a"]
    assert data["c"] == data["a"]
    log.log("x", **{"bob\u200b@corp.com": 1})
    assert "bob" not in json.dumps(sink.records[1]["data"], ensure_ascii=False)


@pytest.mark.parametrize("tail", ["\xb2", "\u2460", "\uff11", "\uff0d"])
def test_redaction_is_never_laxer_than_the_raw_pattern(tail: str) -> None:
    # Folding turns the trailing character into a digit or hyphen that breaks the end guard.
    rule = _Rule("employee_id", "pii", re.compile(r"EMP-\d{6}(?![0-9])"))
    sink = MemorySink()
    log = AuditLogger(sink, email_key=b"k" * 32, detectors=(rule,), keep_fields=("a",))
    email, emp = f"alice@corp.com{tail}", f"EMP-123456{tail}"
    log.log("x", a=email, b=emp, data={email: 1, emp: 2})
    out = json.dumps(sink.records[0]["data"], ensure_ascii=False)
    assert "alice" not in out and "123456" not in out


@pytest.mark.parametrize("tail", ["\xb9", "\uff11", "\u2460", "\u200bABC"])
@pytest.mark.parametrize(
    ("secret", "kind"),
    [
        (fake_aws_key(), "aws_access_key_id"),
        ("AI" + "za" + "B" * 35, "google_api_key"),
        ("SSN 123-45-6789", "us_ssn"),
        ("card 4111111111111111", "payment_card"),
    ],
)
def test_builtin_redaction_is_never_laxer_than_the_raw_text(secret, kind, tail) -> None:
    # Folding turns the trailing character into a digit, or drops the zero-width one so the
    # value runs into the next letter; either broke the built-in rules' end guards.
    sink = MemorySink()
    value = f"{secret}{tail} (see note)"
    AuditLogger(sink).log("x", v=value, data={value: 1})
    out = json.dumps(sink.records[0]["data"], ensure_ascii=False)
    assert secret.split()[-1] not in out
    assert out.count(f"[REDACTED:{kind}]") == 2


_KEY = fake_aws_key()


@pytest.mark.parametrize(
    ("label", "value", "kind"),
    [
        ("", _KEY[:4] + "\u200b" + _KEY[4:], "aws_access_key_id"),
        ("", _KEY[:8] + "\xad" + _KEY[8:], "aws_access_key_id"),  # soft hyphen
        ("", _KEY[:12] + "\uff17" + _KEY[13:], "aws_access_key_id"),
        ("SSN ", "\uff11\uff12\uff13-45-6789", "us_ssn"),
        ("card ", "4111\u200b111111111111", "payment_card"),
        ("", "AI" + "za" + "B" * 10 + "\u200b" + "B" * 25, "google_api_key"),
    ],
)
def test_builtin_redaction_survives_a_trick_inside_and_a_superscript_after(label, value, kind):
    # Full folding breaks the end guard on the footnote mark; the raw text keeps the trick
    # inside the value. Neither of those passes alone finds these.
    sink = MemorySink()
    AuditLogger(sink).log("x", v=f"{label}{value}\xb9 x")
    assert sink.records[0]["data"]["v"] == f"{label}[REDACTED:{kind}]\xb9 x"
