"""Dec 19 review, lane C: keyed-chain downgrade, explicit keys, every anchor checked."""

from __future__ import annotations

import json

import pytest

from agentsec import cli
from agentsec.middleware.anchor import Anchoring, WormDirAnchor, generate_signing_key
from agentsec.middleware.audit import (
    AuditLogger,
    FileSink,
    MemorySink,
    compute_hash,
    verify_file,
)

KEY = bytes(range(32))


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # unkeyed, no default key file
    monkeypatch.setenv("REV_C_KEY", KEY.hex())


def _rows(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _rebuild_unkeyed(path):
    """What someone with write access but no key can do: strip, edit, rehash."""
    prev, out = "0" * 64, []
    for r in _rows(path):
        r = {k: v for k, v in r.items() if k not in ("alg", "key_id", "hash")}
        r["data"]["tool"] = r["data"]["tool"].replace("exfil", "read_docs")
        r["prev_hash"] = prev
        r["hash"] = prev = compute_hash(r)
        out.append(r)
    path.write_text(
        "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in out),
        encoding="utf-8",
    )


def _keyed_log(path):
    lg = AuditLogger(FileSink(path), chain_key=KEY)
    lg.log("tool_decision", tool="rm_rf", verdict="deny")
    lg.log("tool_decision", tool="exfil", verdict="allow")


def test_rewritten_unkeyed_log_is_not_resumed_with_a_key(tmp_path, capsys):
    p = tmp_path / "a.jsonl"
    _keyed_log(p)
    _rebuild_unkeyed(p)
    with pytest.raises(ValueError, match="unkeyed"):
        AuditLogger(FileSink(p), chain_key=KEY)
    argv = ["audit", "verify", str(p), "--key", "env:REV_C_KEY", "--require-keyed"]
    assert cli.main(argv) == 1
    assert "TAMPERED (unkeyed)" in capsys.readouterr().err


@pytest.mark.parametrize("via_env", [False, True])
def test_a_given_key_requires_a_keyed_log(tmp_path, capsys, monkeypatch, via_env):
    p = tmp_path / "a.jsonl"
    _keyed_log(p)
    _rebuild_unkeyed(p)
    key = [] if via_env else ["--key", "env:REV_C_KEY"]
    if via_env:
        monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "env:REV_C_KEY")
    assert cli.main(["audit", "verify", str(p), *key]) == 1
    capsys.readouterr()
    assert cli.main(["audit-export", str(p), *key]) == 1
    assert "read_docs" not in capsys.readouterr().out  # no forged record exported
    assert cli.main(["audit", "summary", str(p), *key]) == 1


def test_unkeyed_log_still_verifies_without_a_key(tmp_path):
    p = tmp_path / "a.jsonl"
    AuditLogger(FileSink(p)).log("tool_decision", tool="x", verdict="allow")
    assert cli.main(["audit", "verify", str(p)]) == 0
    assert cli.main(["audit-export", str(p)]) == 0


def _anchored(log, worm, signing):
    anc = Anchoring([WormDirAnchor(worm)], signing_key=signing, every=5, interval_s=1e9)
    return AuditLogger(FileSink(log), chain_key=KEY, anchoring=anc, replica_id="r1")


@pytest.mark.parametrize("cut", ["delete", "truncate"])
def test_every_anchor_is_checked_after_a_cut_and_restart(tmp_path, cut):
    priv, pub = generate_signing_key()
    (tmp_path / "cp.pub").write_bytes(pub)
    log, worm = tmp_path / "a.jsonl", tmp_path / "worm"
    lg = _anchored(log, worm, priv)
    for i in range(12):
        lg.log("tool_decision", tool=f"old{i}", verdict="allow")
    if cut == "delete":
        log.unlink()
    else:
        lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
        log.write_text("".join(lines[:2]), encoding="utf-8")
    lg = _anchored(log, worm, priv)
    for i in range(16):
        lg.log("tool_decision", tool=f"new{i}", verdict="allow")
    anchors = worm / "r1"
    newest = max(anchors.glob("*.json"))
    base = ["audit", "verify", str(log), "--key", "env:REV_C_KEY", "--pubkey"]
    # The newest anchor alone belongs to the new chain and passes; the directory does not.
    assert cli.main([*base, str(tmp_path / "cp.pub"), "--checkpoint", str(newest)]) == 0
    assert cli.main([*base, str(tmp_path / "cp.pub"), "--checkpoint", str(anchors)]) == 1
    export = ["audit-export", str(log), "--key", "env:REV_C_KEY", "--checkpoint", str(anchors)]
    assert cli.main(export) == 1


def test_anchor_directory_passes_an_intact_log_and_checks_each_signature(tmp_path, capsys):
    priv, pub = generate_signing_key()
    (tmp_path / "cp.pub").write_bytes(pub)
    log, worm = tmp_path / "a.jsonl", tmp_path / "worm"
    lg = _anchored(log, worm, priv)
    for i in range(12):
        lg.log("tool_decision", tool=f"t{i}", verdict="allow")
    anchors = worm / "r1"
    argv = ["audit", "verify", str(log), "--key", "env:REV_C_KEY", "--checkpoint", str(anchors)]
    assert cli.main([*argv, "--pubkey", str(tmp_path / "cp.pub")]) == 0
    assert "2 anchor(s) checked" in capsys.readouterr().out
    # One unsigned (or forged) anchor among valid ones fails the signature check.
    first = min(anchors.glob("*.json"))
    cp = json.loads(first.read_text(encoding="utf-8"))
    first.chmod(0o644)
    first.write_text(json.dumps({k: cp[k] for k in ("seq", "hash")}), encoding="utf-8")
    assert cli.main([*argv, "--pubkey", str(tmp_path / "cp.pub")]) == 1


def test_disagreeing_checkpoints_fail(tmp_path):
    p = tmp_path / "a.jsonl"
    _keyed_log(p)
    rec = _rows(p)[1]
    cps = [{"seq": 1, "hash": rec["hash"]}, {"seq": 1, "hash": "0" * 64}]
    assert not verify_file(p, checkpoint=cps, keys=KEY).ok
    assert verify_file(p, checkpoint=cps[:1], keys=KEY).ok


def test_components_honour_the_audit_key_and_anchor_env(tmp_path, monkeypatch):
    # Built-in components (gateway, hooks, PDP, LiteLLM) build AuditLogger(FileSink(path))
    # without a key: AGENTSEC_AUDIT_KEY and AGENTSEC_AUDIT_ANCHOR_* must still apply.
    from agentsec.middleware import audit

    audit._load_key.cache_clear()
    audit._ENV_ANCHORING.clear()
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "env:REV_C_KEY")
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_DIR", str(tmp_path / "worm"))
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_EVERY", "2")
    p = tmp_path / "a.jsonl"
    for i in range(4):  # one logger per call, as the PDP and the hook do
        AuditLogger(FileSink(p), actor="x").log("tool_decision", tool=f"t{i}", verdict="allow")
    assert all(r["alg"] == "hmac-sha256" for r in _rows(p))
    assert sorted(f.name for f in (tmp_path / "worm" / "default").glob("*.json")) == [
        "000000000001.json",
        "000000000003.json",
    ]
    argv = ["audit", "verify", str(p), "--checkpoint", str(tmp_path / "worm" / "default")]
    assert cli.main(argv) == 0
    # Opting out, and sinks with no file, stay unkeyed.
    assert "alg" not in AuditLogger(MemorySink()).log("x")
    assert "alg" not in AuditLogger(FileSink(tmp_path / "b.jsonl"), chain_key=None).log("x")
    audit._load_key.cache_clear()
    audit._ENV_ANCHORING.clear()


def test_export_prints_nothing_before_every_anchor_matched(tmp_path, capsys):
    p = tmp_path / "a.jsonl"
    lg = AuditLogger(FileSink(p), chain_key=None)
    for tool in ("rm_rf", "exfil", "ls"):
        lg.log("tool_decision", tool=tool, verdict="allow")
    cpf = tmp_path / "cp.json"
    cpf.write_text(json.dumps(lg.checkpoint()), encoding="utf-8")
    _rebuild_unkeyed(p)  # unkeyed: rebuildable, so only the anchor at seq 2 catches it
    assert cli.main(["audit-export", str(p), "--checkpoint", str(cpf)]) == 1
    assert capsys.readouterr().out == ""
    lg2 = tmp_path / "b.jsonl"
    AuditLogger(FileSink(lg2), chain_key=None).log("tool_decision", tool="x", verdict="allow")
    cpf.write_text(json.dumps({"seq": 0, "hash": _rows(lg2)[0]["hash"]}), encoding="utf-8")
    assert cli.main(["audit-export", str(lg2), "--checkpoint", str(cpf)]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 1


def test_a_rotated_env_key_is_picked_up(tmp_path, monkeypatch):
    from agentsec.middleware import audit
    from agentsec.middleware.audit import key_id

    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "env:REV_C_KEY")
    a = AuditLogger(FileSink(tmp_path / "a.jsonl")).log("x")
    other = bytes(range(1, 33))
    monkeypatch.setenv("REV_C_KEY", other.hex())
    b = AuditLogger(FileSink(tmp_path / "b.jsonl")).log("x")
    assert (a["key_id"], b["key_id"]) == (key_id(KEY), key_id(other))
    audit._load_key.cache_clear()


def test_deeply_nested_line_is_reported_not_raised(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text("[" * 100_000 + "]" * 100_000 + "\n", encoding="utf-8")
    r = verify_file(p)
    assert not r.ok and r.status == "broken"
    with pytest.raises(ValueError, match="not a valid record"):
        AuditLogger(FileSink(p))
