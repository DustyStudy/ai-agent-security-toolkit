"""L3: HMAC-keyed audit chain, verify statuses, record fields (interface 5)."""

from __future__ import annotations

import argparse
import json
import os

import pytest

from agentsec.commands.audit_keys import add_verify_args, run_verify
from agentsec.middleware.audit import (
    AuditLogger,
    FileSink,
    MemorySink,
    compute_hash,
    key_id,
    verify_file,
    verify_records,
)

KEY = bytes(range(32))
OTHER = bytes(range(1, 33))


def _log(path, key=None, n=3, **kw):
    lg = AuditLogger(FileSink(path), chain_key=key, **kw)
    for i in range(n):
        lg.log("tool_decision", tool=f"t{i}", verdict="allow")
    return lg


def _rows(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _write(path, rows):
    path.write_text(
        "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows),
        encoding="utf-8",
    )


def _rehash(rows, key=None):
    prev = "0" * 64
    for r in rows:
        r["prev_hash"] = prev
        r.pop("hash", None)
        r["hash"] = compute_hash(r, key)
        prev = r["hash"]
    return rows


def test_old_unkeyed_log_still_verifies_as_unkeyed(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p)
    assert "alg" not in _rows(p)[0]
    r = verify_file(p)
    assert (r.ok, r.status, r.records_checked) == (True, "unkeyed", 3)


def test_keyed_log_verifies_only_with_its_key(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p, KEY)
    rec = _rows(p)[0]
    assert rec["alg"] == "hmac-sha256" and rec["key_id"] == key_id(KEY)
    assert verify_file(p, keys=KEY).status == "keyed"
    assert verify_file(p, keys=[OTHER, KEY]).ok  # keyring after a rotation
    r = verify_file(p)
    assert (r.ok, r.status) == (False, "key_required")
    r = verify_file(p, keys=OTHER)  # keys given, none matches: tampered, not a usage error
    assert (r.ok, r.status) == (False, "unknown_key")


def test_rebuild_without_key_is_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p, KEY)
    rows = _rows(p)
    rows[1]["data"]["verdict"] = "deny"
    # Attacker keeps alg/key_id but cannot compute the HMAC: plain SHA-256 fails.
    _write(p, _rehash([dict(r) for r in rows]))
    assert verify_file(p, keys=KEY).status == "broken"
    # Own key under the stolen key_id: HMAC mismatch.
    _write(p, _rehash([dict(r) for r in rows], OTHER))
    assert verify_file(p, keys=KEY).status == "broken"
    # Strip the keyed fields and rebuild unkeyed: fails as "unkeyed" once a key is given,
    # verifies (as "unkeyed") only when no key is.
    stripped = [{k: v for k, v in r.items() if k not in ("alg", "key_id")} for r in rows]
    _write(p, _rehash(stripped))
    r = verify_file(p, keys=KEY)
    assert (r.ok, r.status, r.first_bad_seq) == (False, "unkeyed", 0)
    assert verify_file(p).status == "unkeyed" and verify_file(p).ok


def test_unkeyed_record_after_keyed_is_a_downgrade(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p, KEY)
    rows = _rows(p)
    tail = {k: v for k, v in rows[-1].items() if k not in ("alg", "key_id", "hash")}
    rows[-1] = {**tail, "hash": compute_hash(tail)}
    _write(p, rows)
    r = verify_file(p, keys=KEY)
    assert (r.status, r.first_bad_seq) == ("broken", 2)
    assert "downgrade" in r.reason


def test_keying_an_unkeyed_file_in_place_is_refused(tmp_path):
    # Keying in place let someone without the key rewrite the unkeyed history before the next
    # start and have the keyed tail vouch for it: a new file is needed.
    p = tmp_path / "a.jsonl"
    _log(p, None, n=2)
    with pytest.raises(ValueError, match="unkeyed"):
        AuditLogger(FileSink(p), chain_key=KEY)
    assert len(_rows(p)) == 2


def test_resuming_keyed_log_needs_the_right_key(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p, KEY)
    with pytest.raises(ValueError, match="HMAC-keyed"):
        AuditLogger(FileSink(tmp_path / "a.jsonl"))
    with pytest.raises(ValueError, match="does not verify"):
        AuditLogger(FileSink(p), chain_key=OTHER)
    _log(p, KEY, n=1)
    assert verify_file(p, keys=KEY).records_checked == 4


def test_short_chain_key_rejected():
    with pytest.raises(ValueError, match="32 bytes"):
        AuditLogger(MemorySink(), chain_key=b"short")


def test_checkpoint_truncation_status(tmp_path):
    p = tmp_path / "a.jsonl"
    lg = _log(p, KEY)
    cp = lg.checkpoint()
    assert cp["key_id"] == key_id(KEY)
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
    p.write_text("".join(lines[:-1]), encoding="utf-8")
    r = verify_file(p, checkpoint=cp, keys=KEY)
    assert (r.ok, r.status) == (False, "truncated")


def test_record_fields_are_top_level_and_hashed(monkeypatch):
    monkeypatch.setenv("AGENTSEC_REPLICA_ID", "pod-7")
    sink = MemorySink()
    lg = AuditLogger(sink, agent_id="billing-agent", chain_key=KEY)
    rec = lg.log(
        "tool_decision",
        {"reason_code": "tool.undeclared", "action": "block", "risk": 0.91, "would_block": True},
        tool="x",
    )
    assert rec["replica_id"] == "pod-7" and rec["agent_id"] == "billing-agent"
    assert (rec["reason_code"], rec["action"], rec["risk"], rec["would_block"]) == (
        "tool.undeclared",
        "block",
        0.91,
        True,
    )
    assert "action" not in rec["data"]
    assert lg.checkpoint()["replica_id"] == "pod-7"
    assert verify_records(sink.records, keys=KEY).ok
    forged = [dict(sink.records[0], action="allow")]
    assert not verify_records(forged, keys=KEY).ok


def test_log_data_named_action_stays_in_data():
    rec = AuditLogger(MemorySink()).log("dlp_match", action="redact")
    assert rec["data"]["action"] == "redact" and "action" not in {k for k in rec if k != "data"}


@pytest.mark.parametrize(
    "fields",
    [
        {"action": "deny"},
        {"risk": 1.5},
        {"risk": float("nan")},
        {"risk": True},
        {"would_block": "yes"},
        {"colour": "red"},
    ],
)
def test_bad_record_fields_rejected(fields):
    with pytest.raises(ValueError):
        AuditLogger(MemorySink()).log("x", fields)


def _verify_cli(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--allow-empty", action="store_true")
    ap.add_argument("--checkpoint")
    add_verify_args(ap)
    return run_verify(ap.parse_args(argv))


def test_cli_verify_statuses(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # unkeyed, no default key file
    p = tmp_path / "a.jsonl"
    lg = _log(p, KEY)
    kf = tmp_path / "k"
    kf.write_text(KEY.hex(), encoding="utf-8")
    if os.name == "posix":
        kf.chmod(0o600)
    assert _verify_cli([str(p)]) == 2  # keyed, no key
    assert _verify_cli([str(p), "--key", f"file:{kf}"]) == 0
    assert "(keyed)" in capsys.readouterr().out
    cpf = tmp_path / "cp.json"
    cpf.write_text(json.dumps(lg.checkpoint()), encoding="utf-8")
    # Strip-and-rebuild verifies unkeyed, but a keyed checkpoint or --require-keyed fails it.
    stripped = [{k: v for k, v in r.items() if k not in ("alg", "key_id")} for r in _rows(p)]
    _write(p, _rehash(stripped))
    assert _verify_cli([str(p), "--checkpoint", str(cpf)]) == 1
    assert _verify_cli([str(p), "--require-keyed"]) == 1
    assert _verify_cli([str(p)]) == 0


def test_data_key_named_fields_cannot_set_record_fields():
    # A splatted dict (tool args, say) with a "fields" key must stay data, never a decision.
    payload = {"fields": {"action": "allow"}, "event": "x"}
    rec = AuditLogger(MemorySink()).log("tool_request", **payload)
    assert "action" not in rec and rec["data"]["fields"] == {"action": "allow"}


@pytest.mark.parametrize("rid", ["../x", "-a", "a" * 64, "a b"])
def test_replica_id_format_enforced(rid):
    with pytest.raises(ValueError, match="replica_id"):
        AuditLogger(MemorySink(), replica_id=rid)


def test_bind_keeps_replica_id():
    lg = AuditLogger(MemorySink(), replica_id="pod-1").bind(actor="bob")
    assert lg.log("x")["replica_id"] == "pod-1"


def test_outcome_to_dict_shape_is_accepted():
    from enum import StrEnum

    class Action(StrEnum):  # stand-in for agentsec.types.Action (L2)
        BLOCK = "block"

    outcome = {
        "action": Action.BLOCK,
        "reason_code": "output.secret",
        "risk": 0.97,
        "remediation": "Remove the key from the reply.",
        "would_block": False,
    }
    rec = AuditLogger(MemorySink()).log("validation", outcome)
    assert rec["action"] == "block" and type(rec["action"]) is str
    assert rec["remediation"] == "Remove the key from the reply."


def test_export_prints_only_verified_records(tmp_path, capsys, monkeypatch):
    from agentsec.commands.audit_keys import cmd_export

    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # unkeyed, no default key file
    p = tmp_path / "a.jsonl"
    _log(p, None, n=3)
    ns = argparse.Namespace(file=str(p), key=[])
    assert cmd_export(ns) == 0
    assert len(capsys.readouterr().out.splitlines()) == 3
    rows = _rows(p)
    rows[2]["data"]["tool"] = "evil"
    _write(p, rows)
    assert cmd_export(ns) == 1
    out = capsys.readouterr().out
    assert len(out.splitlines()) == 2 and "evil" not in out


def test_verify_reports_anchor_position(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # unkeyed, no default key file
    p = tmp_path / "a.jsonl"
    lg = _log(p, None, n=2)
    cpf = tmp_path / "cp.json"
    cpf.write_text(json.dumps({**lg.checkpoint(), "ts": "T"}), encoding="utf-8")
    del lg
    _log(p, None, n=3)
    assert _verify_cli([str(p), "--checkpoint", str(cpf)]) == 0
    assert "anchored through seq 1 (T); 3 record(s) after it" in capsys.readouterr().out
