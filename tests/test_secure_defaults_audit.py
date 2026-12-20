"""1.0 secure defaults: keyed audit chain by default, unanchored warning, fsync, anchor on
block (lane A)."""

from __future__ import annotations

import json
import logging
import os
import stat

import pytest

from agentsec.middleware import audit
from agentsec.middleware.audit import AuditLogger, FileSink, key_id


@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)  # conftest opts the suite out
    for name in list(os.environ):
        if name.startswith("AGENTSEC_AUDIT_ANCHOR_"):
            monkeypatch.delenv(name)
    d = tmp_path / "state"
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(d))
    return d


def _records(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


def test_file_logger_is_keyed_by_default(tmp_path, state_dir):
    log = tmp_path / "a.jsonl"
    AuditLogger(FileSink(log)).log("x")
    keyfile = state_dir / "audit-chain.key"
    assert keyfile.exists()
    key = bytes.fromhex(keyfile.read_text().strip())
    assert len(key) >= audit.MIN_CHAIN_KEY_BYTES
    rec = _records(log)[0]
    assert rec["alg"] == audit.HMAC_ALG and rec["key_id"] == key_id(key)
    if os.name == "posix":
        assert stat.S_IMODE(keyfile.stat().st_mode) == 0o600


def test_second_logger_reuses_the_key(tmp_path, state_dir):
    AuditLogger(FileSink(tmp_path / "a.jsonl")).log("x")
    first = (state_dir / "audit-chain.key").read_text()
    AuditLogger(FileSink(tmp_path / "b.jsonl")).log("y")
    assert (state_dir / "audit-chain.key").read_text() == first
    assert (
        _records(tmp_path / "a.jsonl")[0]["key_id"] == _records(tmp_path / "b.jsonl")[0]["key_id"]
    )


def test_none_opts_out(tmp_path, state_dir, monkeypatch):
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    AuditLogger(FileSink(tmp_path / "a.jsonl")).log("x")
    assert "alg" not in _records(tmp_path / "a.jsonl")[0]
    assert not (state_dir / "audit-chain.key").exists()


def test_existing_unkeyed_log_keeps_appending_unkeyed(tmp_path, state_dir, monkeypatch, caplog):
    log = tmp_path / "old.jsonl"
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    AuditLogger(FileSink(log)).log("from 0.26")
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY")
    audit._HEADS.clear()  # a new process
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        AuditLogger(FileSink(log)).log("after upgrade")
    assert [("alg" in r) for r in _records(log)] == [False, False]
    assert any("unkeyed" in r.getMessage() for r in caplog.records)


def test_memory_sinks_stay_unkeyed(state_dir):
    sink = audit.MemorySink()
    AuditLogger(sink).log("x")
    assert "alg" not in sink.records[0]
    assert not state_dir.exists()


def test_windows_acl_failure_warns_not_crashes(tmp_path, state_dir, monkeypatch, caplog):
    def boom(path):
        raise OSError("icacls missing")

    monkeypatch.setattr(audit, "_restrict_windows_acl", boom)
    monkeypatch.setattr(audit, "_WINDOWS_ACL", True)  # not os.name: pathlib would break
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        key = audit.default_chain_key()
    assert key is not None and len(key) >= audit.MIN_CHAIN_KEY_BYTES
    assert any("owner-only" in r.getMessage() for r in caplog.records)


def test_no_anchor_warns_loudly(tmp_path, state_dir, caplog):
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        AuditLogger(FileSink(tmp_path / "a.jsonl")).log("x")
    assert any("AGENTSEC_AUDIT_ANCHOR" in r.getMessage() for r in caplog.records)


def test_anchor_none_silences_the_warning(tmp_path, state_dir, monkeypatch, caplog):
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR", "none")
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        AuditLogger(FileSink(tmp_path / "a.jsonl")).log("x")
    assert not any("AGENTSEC_AUDIT_ANCHOR" in r.getMessage() for r in caplog.records)


def test_fsync_env(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(audit.os, "fsync", lambda fd: calls.append(fd))
    monkeypatch.setenv("AGENTSEC_AUDIT_FSYNC", "1")
    FileSink(tmp_path / "a.jsonl").write({"seq": 0})
    assert calls
    calls.clear()
    monkeypatch.delenv("AGENTSEC_AUDIT_FSYNC")
    FileSink(tmp_path / "b.jsonl").write({"seq": 0})
    assert not calls


class CountingAnchoring:
    def __init__(self):
        self.now = 0

    def observe(self, logger, record, prev_ts=None):
        pass

    def anchor(self, logger, *, wait=False):
        self.now += 1
        return None


@pytest.mark.parametrize(
    "event, fields, data, anchored",
    [
        ("tool_decision", {"action": "block"}, {}, True),
        ("tool_decision", {}, {"verdict": "deny"}, True),
        ("gateway_input_blocked", {}, {"enforced": True}, True),
        ("gateway_input_blocked", {}, {"enforced": False}, False),  # monitor: would block
        ("tool_decision", {"action": "allow"}, {"verdict": "allow"}, False),
        ("gateway_request", {}, {}, False),
    ],
)
def test_block_and_deny_anchor_immediately(event, fields, data, anchored):
    a = CountingAnchoring()
    AuditLogger(audit.MemorySink(), anchoring=a, chain_key=None).log(event, fields, **data)
    assert a.now == (1 if anchored else 0)


def test_unwritable_key_dir_names_the_settings(tmp_path, state_dir, monkeypatch):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x")
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(blocker / "agentsec"))
    with pytest.raises(ValueError) as e:
        AuditLogger(FileSink(tmp_path / "a.jsonl"))
    assert "AGENTSEC_AUDIT_KEY" in str(e.value) and "AGENTSEC_STATE_DIR" in str(e.value)


def test_opt_out_warns_and_servers_audit_it(tmp_path, state_dir, monkeypatch, caplog):
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        log = AuditLogger(FileSink(tmp_path / "a.jsonl"))
    assert any("UNKEYED" in r.getMessage() for r in caplog.records)
    audit.log_unkeyed_start(log, "gateway")
    (rec,) = _records(tmp_path / "a.jsonl")
    assert rec["event"] == "audit_chain_unkeyed" and rec["data"]["component"] == "gateway"


def test_keyed_logger_writes_no_unkeyed_event(tmp_path, state_dir):
    log = AuditLogger(FileSink(tmp_path / "a.jsonl"))
    audit.log_unkeyed_start(log, "gateway")
    assert not (tmp_path / "a.jsonl").exists() or _records(tmp_path / "a.jsonl") == []


def test_gateway_start_with_opt_out_records_it_first(tmp_path, state_dir, monkeypatch):
    from agentsec.gateway import Gateway
    from tests.test_gateway import FakeUpstream, write_config

    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    Gateway(
        write_config(tmp_path), transport=FakeUpstream(), allow_unprotected_header_identity=True
    )
    assert _records(tmp_path / "audit.jsonl")[0]["event"] == "audit_chain_unkeyed"


def test_0_26_unkeyed_log_verifies_with_a_default_key_present(tmp_path, state_dir, monkeypatch):
    log = tmp_path / "old.jsonl"
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    AuditLogger(FileSink(log)).log("written by 0.26")
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY")
    key = audit.default_chain_key()  # the 1.0 install made its key
    result = audit.verify_file(log, keys=[key], require_keyed=False)
    assert result.ok and result.status == "unkeyed"  # the CLI prints the warning (lane C)
