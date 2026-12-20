"""Dec 19 review round 2, lane C: unknown key_id is tampering, summary takes the verify options,
top-level fields fully redacted, Rekor answers verified, signed key rotation."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import NamedTuple

import pytest

from agentsec import cli
from agentsec.middleware.anchor import (
    RekorAnchor,
    WormDirAnchor,
    anchoring_from_env,
    generate_signing_key,
    merkle_root_from_proof,
    sign_checkpoint,
)
from agentsec.middleware.audit import (
    TOP_FIELD_CHARS,
    AuditLogger,
    FileSink,
    MemorySink,
    compute_hash,
    key_id,
    verify_file,
    verify_records,
)
from agentsec.middleware.redact import _Rule

KEY = bytes(range(32))
NEW = bytes(range(100, 132))


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # unkeyed, no default key file
    monkeypatch.setenv("R2C_KEY", KEY.hex())
    monkeypatch.setenv("R2C_NEW", NEW.hex())


def _rows(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _write(path, rows):
    path.write_text(
        "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in rows),
        encoding="utf-8",
    )


def _log(path, key=KEY, n=3):
    lg = AuditLogger(FileSink(path), chain_key=key)
    for i in range(n):
        lg.log("tool_decision", tool=f"t{i}", verdict="allow")
    return lg


# -- C8: a forged key_id is tampering --------------------------------------------------------
def test_forged_unknown_key_id_exits_1_not_2(tmp_path, capsys):
    p = tmp_path / "a.jsonl"
    _log(p)
    rows = _rows(p)
    # Without the key: append a record under a made-up key and key_id.
    forged = {**rows[-1], "seq": 3, "prev_hash": rows[-1]["hash"], "key_id": "f" * 16}
    forged.pop("hash")
    forged["hash"] = compute_hash(forged, bytes(32))
    _write(p, [*rows, forged])
    assert cli.main(["audit", "verify", str(p), "--key", "env:R2C_KEY"]) == 1
    assert "TAMPERED (unknown_key)" in capsys.readouterr().err
    assert cli.main(["audit", "verify", str(p)]) == 2  # no key at all: still a usage error
    assert cli.main(["audit-export", str(p), "--key", "env:R2C_KEY"]) == 1
    assert cli.main(["audit", "summary", str(p), "--key", "env:R2C_KEY"]) == 1


# -- C9: summary takes --checkpoint, --pubkey, --require-keyed ---------------------------------
def test_summary_checks_checkpoints_signature_and_keyed(tmp_path, capsys):
    p = tmp_path / "a.jsonl"
    lg = _log(p)
    priv, pub = generate_signing_key()
    cp = sign_checkpoint(lg.checkpoint(), priv)
    (tmp_path / "cp.json").write_text(json.dumps(cp), encoding="utf-8")
    (tmp_path / "pub.pem").write_bytes(pub)
    base = ["audit", "summary", str(p), "--key", "env:R2C_KEY"]
    good = [*base, "--checkpoint", str(tmp_path / "cp.json"), "--pubkey", str(tmp_path / "pub.pem")]
    assert cli.main(good) == 0
    # Cut the tail: the anchor no longer matches.
    _write(p, _rows(p)[:-1])
    assert cli.main(good) == 1
    assert "truncated" in capsys.readouterr().err
    # Forged anchor signature.
    _log(p := tmp_path / "b.jsonl")
    bad = {**cp, "sig": base64.b64encode(b"\0" * 64).decode()}
    (tmp_path / "bad.json").write_text(json.dumps(bad), encoding="utf-8")
    argv = ["audit", "summary", str(p), "--key", "env:R2C_KEY", "--checkpoint"]
    assert cli.main([*argv, str(tmp_path / "bad.json"), "--pubkey", str(tmp_path / "pub.pem")]) == 1
    assert cli.main(["audit", "summary", str(p), "--pubkey", str(tmp_path / "pub.pem")]) == 2
    # --require-keyed on an unkeyed log.
    _log(u := tmp_path / "u.jsonl", key=None)
    assert cli.main(["audit", "summary", str(u)]) == 0
    assert cli.main(["audit", "summary", str(u), "--require-keyed"]) == 1


# -- C10: top-level fields get the full redaction and a cap ------------------------------------
def test_top_level_fields_fully_redacted_and_capped():
    rule = _Rule("employee_id", "pii", re.compile(r"EMP-\d{6}"))
    sink = MemorySink()
    lg = AuditLogger(sink, detectors=(rule,), agent_id="ops+bot@example.com")
    pw = "hunter" + "2pass"
    lg.log(
        "tool_decision",
        {
            "reason_code": "custom.EMP-123456",
            "remediation": f"ask alice@example.com; mysql --password {pw}",
        },
    )
    rec = sink.records[0]
    assert "EMP-123456" not in rec["reason_code"] and "[REDACTED:employee_id]" in rec["reason_code"]
    assert "alice@example.com" not in rec["remediation"] and pw not in rec["remediation"]
    assert "example.com" not in rec["agent_id"]
    lg.log("x", {"remediation": "a" * 10_000})
    long = sink.records[1]["remediation"]
    assert len(long) < TOP_FIELD_CHARS + 80 and "...sha256:" in long
    with pytest.raises(ValueError, match="replica_id"):
        lg.log("x", {"replica_id": "bad id@example.com"})
    assert verify_records(sink.records).ok


# -- Rekor: verify the answer ------------------------------------------------------------------
def _mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + _mth(leaves[:k]) + _mth(leaves[k:])).digest()


def _path(m, leaves):
    if len(leaves) == 1:
        return []
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    if m < k:
        return [*_path(m, leaves[:k]), _mth(leaves[k:])]
    return [*_path(m - k, leaves[k:]), _mth(leaves[:k])]


def test_merkle_proof_matches_reference_tree():
    for n in range(1, 18):
        leaves = [hashlib.sha256(bytes([i])).digest() for i in range(n)]
        for m in range(n):
            assert merkle_root_from_proof(leaves[m], m, n, _path(m, leaves)) == _mth(leaves)
            if n > 1:
                assert merkle_root_from_proof(leaves[m], m, n, _path(m, leaves)[:-1]) is None


class FakeRekor:
    """Answers like Rekor v1: the entry stored with its data hashed, an SET and a proof."""

    def __init__(self, n=7, index=5):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub_pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.log_id = hashlib.sha256(der).hexdigest()
        self.hint = hashlib.sha256(der).digest()[:4]
        self.n, self.index = n, index
        self.tamper = lambda answer: answer

    def _sign(self, data):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        return self.key.sign(data, ec.ECDSA(hashes.SHA256()))

    def answer(self, sent):
        spec = json.loads(json.dumps(sent["spec"]))
        raw = base64.b64decode(spec["data"]["content"])
        spec["data"] = {"hash": {"algorithm": "sha256", "value": hashlib.sha256(raw).hexdigest()}}
        stored = {"apiVersion": sent["apiVersion"], "kind": sent["kind"], "spec": spec}
        body = json.dumps(stored, sort_keys=True, separators=(",", ":")).encode()
        leaves = [hashlib.sha256(b"\x00" + bytes([i])).digest() for i in range(self.n)]
        leaves[self.index] = hashlib.sha256(b"\x00" + body).digest()
        root = _mth(leaves)
        text = f"rekor.test - 1193050959916656506\n{self.n}\n{base64.b64encode(root).decode()}"
        note_sig = base64.b64encode(self.hint + self._sign((text + "\n").encode())).decode()
        e = {
            "body": base64.b64encode(body).decode(),
            "integratedTime": 1766160000,
            "logID": self.log_id,
            "logIndex": 1000 + self.index,
        }
        set_body = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
        e["verification"] = {
            "signedEntryTimestamp": base64.b64encode(self._sign(set_body)).decode(),
            "inclusionProof": {
                "checkpoint": f"{text}\n\n\u2014 rekor.test {note_sig}\n",
                "hashes": [h.hex() for h in _path(self.index, leaves)],
                "logIndex": self.index,
                "rootHash": root.hex(),
                "treeSize": self.n,
            },
        }
        return self.tamper({"24296fb2" * 2 + leaves[self.index].hex(): e})

    def opener(self, req, timeout):
        payload = json.dumps(self.answer(json.loads(req.data))).encode()

        class Resp:
            status = 201

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return payload[:n] if n >= 0 else payload

        return Resp()


def _entry(answer):
    return next(iter(answer.values()))


def _set(path, value):
    def tamper(answer):
        node = _entry(answer)
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = value(node[path[-1]]) if callable(value) else value
        return answer

    return tamper


def _body_swap(answer):
    e = _entry(answer)
    body = json.loads(base64.b64decode(e["body"]))
    body["spec"]["data"]["hash"]["value"] = "0" * 64
    e["body"] = base64.b64encode(json.dumps(body).encode()).decode()
    return answer


@pytest.mark.parametrize(
    "tamper",
    [
        _body_swap,
        _set(["logID"], "a" * 64),
        _set(["integratedTime"], 1),
        _set(["verification", "inclusionProof", "rootHash"], "00" * 32),
        _set(["verification", "inclusionProof", "logIndex"], 4),
        _set(["verification", "inclusionProof", "hashes"], lambda h: h[:-1]),
        _set(
            ["verification", "inclusionProof", "checkpoint"], lambda c: c.replace("\n7\n", "\n8\n")
        ),
        _set(
            ["verification", "inclusionProof", "checkpoint"], lambda c: c.split("\n\n")[0] + "\n\n"
        ),
        _set(["verification", "signedEntryTimestamp"], base64.b64encode(b"x" * 70).decode()),
        _set(["verification"], "nope"),
        lambda a: {},
    ],
)
def test_rekor_answer_must_verify(tamper):
    priv, pub = generate_signing_key()
    cp = sign_checkpoint({"seq": 2, "hash": "h"}, priv)
    fake = FakeRekor()
    RekorAnchor(pub, log_public_pem=fake.pub_pem, opener=fake.opener).put(cp)  # the honest answer
    fake.tamper = tamper
    with pytest.raises(OSError, match="Rekor entry not verified"):
        RekorAnchor(pub, log_public_pem=fake.pub_pem, opener=fake.opener).put(cp)


def test_rekor_answer_signed_by_another_log_fails():
    priv, pub = generate_signing_key()
    cp = sign_checkpoint({"seq": 2, "hash": "h"}, priv)
    honest, other = FakeRekor(), FakeRekor()
    with pytest.raises(OSError, match="not verified"):
        RekorAnchor(pub, log_public_pem=honest.pub_pem, opener=other.opener).put(cp)
    for n, i in ((1, 0), (2, 1), (16, 15), (17, 16)):
        fake = FakeRekor(n=n, index=i)
        RekorAnchor(pub, log_public_pem=fake.pub_pem, opener=fake.opener).put(cp)


def test_rekor_env_needs_pinned_key(tmp_path):
    priv, _ = generate_signing_key()
    kf = tmp_path / "sign.pem"
    kf.write_bytes(priv)
    kf.chmod(0o600)
    env = {"AGENTSEC_AUDIT_SIGNING_KEY": str(kf), "AGENTSEC_AUDIT_ANCHOR_REKOR": "https://r.test"}
    with pytest.raises(ValueError, match="REKOR_PUBKEY"):
        anchoring_from_env(env)
    (tmp_path / "rekor.pub").write_bytes(FakeRekor().pub_pem)
    env["AGENTSEC_AUDIT_ANCHOR_REKOR_PUBKEY"] = str(tmp_path / "rekor.pub")
    with pytest.raises(ValueError, match="only a hash"):  # Rekor alone: nothing to verify against
        anchoring_from_env(env)
    a = anchoring_from_env({**env, "AGENTSEC_AUDIT_ANCHOR_DIR": str(tmp_path / "a")})
    assert a is not None and isinstance(a.anchors[-1], RekorAnchor)


# -- key rotation ----------------------------------------------------------------------------
def test_rotation_verifies_with_both_keys_and_resumes_under_new(tmp_path):
    p = tmp_path / "a.jsonl"
    lg = _log(p)
    other = lg.bind(actor="someone-else")  # shares the chain: must follow the rotation
    rec = lg.rotate_key(NEW)
    assert rec["key_id"] == key_id(NEW) and rec["rotation"]["from"] == key_id(KEY)
    other.log("after", n=1)
    assert lg.checkpoint()["key_id"] == key_id(NEW)
    assert verify_file(p, keys=[KEY, NEW]).status == "keyed"
    assert verify_file(p, keys=NEW).status == "unknown_key"  # old records need the old key
    with pytest.raises(ValueError, match="does not verify|different"):
        AuditLogger(FileSink(p), chain_key=KEY)
    AuditLogger(FileSink(p), chain_key=NEW).log("resumed")
    assert verify_file(p, keys=[NEW, KEY]).records_checked == 6


def test_key_change_without_valid_rotation_fails(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p)
    rows = _rows(p)

    def chain(rows, key_for):
        prev = rows[0]["prev_hash"]
        for i, r in enumerate(rows):
            r["prev_hash"] = prev
            k = key_for(i)
            r["key_id"] = key_id(k)
            r.pop("hash", None)
            r["hash"] = prev = compute_hash(r, k)
        return rows

    # Both keys known to the writer, but no rotation record: the key just switches.
    switched = chain([dict(r) for r in rows], lambda i: KEY if i < 2 else NEW)
    _write(p, switched)
    r = verify_file(p, keys=[KEY, NEW])
    assert (r.ok, r.first_bad_seq) == (False, 2) and "rotation" in r.reason
    # A rotation record whose sig is not the old key's (someone holding only the new key).
    forged = [dict(x) for x in rows]
    forged[2]["rotation"] = {"from": key_id(KEY), "to": key_id(NEW), "sig": "0" * 64}
    _write(p, chain(forged, lambda i: KEY if i < 2 else NEW))
    assert not verify_file(p, keys=[KEY, NEW]).ok
    # A valid rotation sig replayed at another seq.
    q = tmp_path / "b.jsonl"
    _log(q).rotate_key(NEW)
    good = _rows(q)
    moved = [dict(x) for x in rows[:1]] + [dict(good[3], seq=1)]
    _write(q, chain(moved, lambda i: KEY if i < 1 else NEW))
    assert not verify_file(q, keys=[KEY, NEW]).ok


def test_rotation_refused_without_old_key(tmp_path, capsys):
    p = tmp_path / "a.jsonl"
    _log(p, key=None)
    with pytest.raises(ValueError, match="unkeyed"):
        AuditLogger(FileSink(p), chain_key=None).rotate_key(NEW)
    with pytest.raises(ValueError, match="empty"):
        AuditLogger(MemorySink(), chain_key=KEY).rotate_key(NEW)
    k = tmp_path / "k.jsonl"
    _log(k)
    # The wrong "old" key: the log does not verify under it (unknown_key, exit 1).
    assert (
        cli.main(["audit-rotate", str(k), "--key", "env:R2C_NEW", "--new-key", "env:R2C_NEW"]) == 1
    )
    assert (
        cli.main(
            [
                "audit-rotate",
                str(k),
                "--key",
                "env:R2C_KEY",
                "--new-key",
                "env:R2C_KEY",
                "--no-anchor",
            ]
        )
        == 2
    )
    rot = ["audit-rotate", str(k), "--key", "env:R2C_KEY", "--new-key", "env:R2C_NEW"]
    assert cli.main([*rot, "--no-anchor"]) == 0  # no anchoring set: refused without it
    argv = ["audit", "verify", str(k), "--key", "env:R2C_KEY", "--key", "env:R2C_NEW"]
    assert cli.main(argv) == 0
    assert "(keyed)" in capsys.readouterr().out


def test_rotation_anchored_checkpoint_carries_new_key_id(tmp_path):
    priv, _ = generate_signing_key()
    from agentsec.middleware.anchor import Anchoring

    anch = Anchoring([WormDirAnchor(tmp_path / "a")], signing_key=priv, every=1)
    lg = AuditLogger(MemorySink(), chain_key=KEY, anchoring=anch)
    lg.log("x")
    lg.rotate_key(NEW)
    assert anch.last is not None and anch.last["key_id"] == key_id(NEW)
    assert verify_records(lg.sink.records, anch.last, keys=[KEY, NEW]).ok


# -- follow-ups from the bypass review ----------------------------------------------------------
def test_second_logger_cannot_rekey_a_live_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    first = AuditLogger(FileSink(p), chain_key=KEY)
    for other in (None, NEW):
        with pytest.raises(ValueError, match="different"):
            AuditLogger(FileSink(p), chain_key=other)
    AuditLogger(FileSink(p), chain_key=KEY).log("same key is fine")
    first.log("x")
    assert verify_file(p, keys=KEY).status == "keyed"


class _Cred(NamedTuple):
    user: str
    password: str


def test_structured_top_field_values_keep_their_labels():
    pw = "hunter" + "2pass"
    sink = MemorySink()
    lg = AuditLogger(sink)
    for value in ({0: "mysql", 1: "--password", 2: pw}, _Cred("bob", pw), {"password": pw}):
        lg.log("x", {"remediation": value})
        assert pw not in sink.records[-1]["remediation"]


def test_rotation_is_anchored_at_once(tmp_path):
    priv, _ = generate_signing_key()
    from agentsec.middleware.anchor import Anchoring

    anch = Anchoring([WormDirAnchor(tmp_path / "a")], signing_key=priv, every=1000)
    lg = AuditLogger(MemorySink(), chain_key=KEY, anchoring=anch)
    lg.log("x")
    rec = lg.rotate_key(NEW)
    assert anch.last is not None and anch.last["seq"] == rec["seq"]


def test_resume_after_rotation_is_fail_closed(tmp_path):
    p = tmp_path / "a.jsonl"
    _log(p).rotate_key(NEW)
    rows = _rows(p)
    rows[-1]["rotation"]["to"] = "0" * 16  # edited rotation record, the log's last line
    _write(p, rows)
    for key in (None, KEY, NEW):
        with pytest.raises(ValueError):
            AuditLogger(FileSink(p), chain_key=key)


def test_key_change_must_be_a_rotation_event(tmp_path):
    from agentsec.middleware.audit import rotation_sig

    sink = MemorySink()
    AuditLogger(sink, chain_key=KEY).log("x")
    recs = [dict(r) for r in sink.records]
    prev = recs[0]["hash"]
    r = {"seq": 1, "ts": "t", "session_id": "s", "actor": "a", "event": "tool_decision"}
    r |= {"data": {}, "prev_hash": prev, "alg": "hmac-sha256", "key_id": key_id(NEW)}
    r["rotation"] = {
        "from": key_id(KEY),
        "to": key_id(NEW),
        "sig": rotation_sig(KEY, 1, prev, key_id(KEY), key_id(NEW)),
    }
    r["hash"] = compute_hash(r, NEW)
    assert not verify_records([*recs, r], keys=[KEY, NEW]).ok
    r["event"] = "audit_key_rotation"
    r.pop("hash")
    r["hash"] = compute_hash(r, NEW)
    assert verify_records([*recs, r], keys=[KEY, NEW]).ok


def test_cli_rotate_verifies_the_whole_log_first(tmp_path, monkeypatch):
    p = tmp_path / "a.jsonl"
    _log(p)
    rows = _rows(p)
    rows[0]["data"]["tool"] = "edited"  # a broken middle; the last record still verifies
    _write(p, rows)
    rot = ["audit-rotate", str(p), "--key", "env:R2C_KEY", "--new-key", "env:R2C_NEW"]
    assert cli.main(rot) == 1
    # A second rotation needs every earlier key to verify the log.
    q = tmp_path / "b.jsonl"
    _log(q).rotate_key(NEW)
    monkeypatch.setenv("R2C_THIRD", bytes(range(200, 232)).hex())
    base = ["audit-rotate", str(q), "--new-key", "env:R2C_THIRD"]
    assert cli.main([*base, "--key", "env:R2C_NEW"]) == 1  # old records: unknown_key
    assert cli.main([*base, "--key", "env:R2C_KEY", "--key", "env:R2C_NEW", "--no-anchor"]) == 0
    third = bytes(range(200, 232))
    assert verify_file(q, keys=[KEY, NEW, third]).ok


def test_summary_empty_log_and_no_verify_options(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text("", encoding="utf-8")
    assert cli.main(["audit", "summary", str(p), "--key", "env:R2C_KEY"]) == 2
    assert cli.main(["audit", "summary", str(p), "--allow-empty"]) == 0
    argv = ["audit", "summary", str(p), "--no-verify", "--checkpoint", str(tmp_path)]
    assert cli.main(argv) == 2
