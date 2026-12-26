"""L3: chain-key loading, Ed25519 checkpoints, anchoring sinks."""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
import types
from datetime import UTC, datetime, timedelta

import pytest

from agentsec.gateway import Gateway
from agentsec.integrations.litellm_policy import AgentsecConfigError, PluginConfig
from agentsec.middleware.anchor import (
    Anchoring,
    RekorAnchor,
    S3ObjectLockAnchor,
    WormDirAnchor,
    anchoring_from_env,
    checkpoint_body,
    load_chain_key,
)
from agentsec.middleware.audit import AuditLogger, MemorySink, verify_records
from tests.test_gateway import write_config
from tests.test_r2_c_audit import FakeRekor

KEY = bytes(range(32))


def _secret_file(path, data):
    path.write_bytes(data)
    if os.name == "posix":
        path.chmod(0o600)
    return path


# -- chain keys --------------------------------------------------------------------------------
def test_load_chain_key_env_file_kms(tmp_path, monkeypatch):
    monkeypatch.setenv("K", KEY.hex())
    assert load_chain_key("env:K") == KEY
    f = _secret_file(tmp_path / "k", (KEY.hex() + "\n").encode())
    assert load_chain_key(f"file:{f}") == KEY
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", f"file:{f}")
    assert load_chain_key() == KEY
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY")
    assert load_chain_key("") is None

    class FakeKms:
        def decrypt(self, CiphertextBlob, EncryptionContext):  # noqa: N803 - boto3 names
            assert CiphertextBlob == b"blob"
            assert EncryptionContext == {"agentsec:purpose": "audit-chain"}
            return {"Plaintext": KEY}

    c = tmp_path / "ct"
    c.write_text(base64.b64encode(b"blob").decode(), encoding="ascii")
    assert load_chain_key(f"kms:{c}", kms_client=FakeKms()) == KEY


@pytest.mark.parametrize("spec", ["raw:abc", "env:MISSING_VAR_L3"])
def test_load_chain_key_bad_spec(spec):
    with pytest.raises(ValueError):
        load_chain_key(spec)


def test_load_chain_key_short_or_not_hex(monkeypatch):
    monkeypatch.setenv("K", "ab" * 8)
    with pytest.raises(ValueError, match="shorter"):
        load_chain_key("env:K")
    monkeypatch.setenv("K", "zz" * 32)
    with pytest.raises(ValueError, match="hex"):
        load_chain_key("env:K")


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_world_readable_key_file_refused(tmp_path):
    f = tmp_path / "k"
    f.write_text(KEY.hex())
    f.chmod(0o644)
    with pytest.raises(ValueError, match="chmod 600"):
        load_chain_key(f"file:{f}")


# -- signed checkpoints ------------------------------------------------------------------------
crypto = pytest.importorskip("cryptography")
from agentsec.middleware.anchor import (  # noqa: E402
    generate_signing_key,
    sign_checkpoint,
    verify_checkpoint,
)


def test_sign_and_verify_checkpoint():
    priv, pub = generate_signing_key()
    cp = sign_checkpoint({"seq": 4, "hash": "ab" * 32, "replica_id": "r1"}, priv)
    assert cp["sig_alg"] == "ed25519" and verify_checkpoint(cp, pub)
    assert not verify_checkpoint({**cp, "seq": 5}, pub)
    assert not verify_checkpoint({**cp, "sig": "!!"}, pub)
    assert not verify_checkpoint({"seq": 4, "hash": "x"}, pub)
    _, other = generate_signing_key()
    assert not verify_checkpoint(cp, other)


def test_non_ed25519_key_refused():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    k = ec.generate_private_key(ec.SECP256R1())
    pem = k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(ValueError, match="Ed25519"):
        sign_checkpoint({"seq": 0, "hash": ""}, pem)


# -- anchors -----------------------------------------------------------------------------------
def test_worm_dir_writes_once_read_only(tmp_path):
    a = WormDirAnchor(tmp_path)
    cp = {"seq": 7, "hash": "h", "replica_id": "../../etc"}
    a.put(cp)
    files = list(tmp_path.rglob("*.json"))
    assert len(files) == 1 and files[0].is_relative_to(tmp_path)
    assert files[0].name == "000000000007.json"
    assert not files[0].stat().st_mode & stat.S_IWUSR
    with pytest.raises(FileExistsError):
        a.put(cp)


def test_s3_object_lock_params():
    calls = []

    class FakeS3:
        def put_object(self, **kw):
            calls.append(kw)

    a = S3ObjectLockAnchor("b", prefix="p/", retain_days=30, client=FakeS3())
    a.put({"seq": 1, "hash": "h", "replica_id": "r"})
    kw = calls[0]
    assert kw["Bucket"] == "b" and kw["Key"] == "p/r/000000000001.json"
    assert kw["ObjectLockMode"] == "COMPLIANCE" and kw["ChecksumAlgorithm"] == "SHA256"
    with pytest.raises(ValueError):
        S3ObjectLockAnchor("b", mode="NONE", client=FakeS3())


def test_rekor_entry_signature_covers_data():
    from cryptography.hazmat.primitives import serialization

    priv, pub = generate_signing_key()
    cp = sign_checkpoint({"seq": 2, "hash": "h"}, priv)
    sent = []
    fake = FakeRekor()
    log_pub = fake.pub_pem

    def opener(req, timeout):
        sent.append(json.loads(req.data))
        return fake.opener(req, timeout)

    RekorAnchor(pub, log_public_pem=log_pub, opener=opener).put(cp)
    spec = sent[0]["spec"]
    assert sent[0]["kind"] == "rekord"
    data = base64.b64decode(spec["data"]["content"])
    assert data == checkpoint_body(cp)
    key = serialization.load_pem_public_key(
        base64.b64decode(spec["signature"]["publicKey"]["content"])
    )
    key.verify(base64.b64decode(spec["signature"]["content"]), data)  # raises if wrong
    with pytest.raises(ValueError, match="https"):
        RekorAnchor(pub, log_public_pem=log_pub, url="http://rekor.example")
    with pytest.raises(ValueError, match="signed"):
        RekorAnchor(pub, log_public_pem=log_pub, opener=opener).put({"seq": 1, "hash": "h"})


def test_anchoring_every_n_signed_and_failure_isolated(tmp_path, caplog):
    priv, pub = generate_signing_key()

    class Down:
        def put(self, cp):
            raise OSError("down")

    worm = WormDirAnchor(tmp_path)
    anch = Anchoring([Down(), worm], signing_key=priv, every=3, interval_s=1e9)
    sink = MemorySink()
    lg = AuditLogger(sink, anchoring=anch, replica_id="r1")
    for i in range(7):
        lg.log("prompt", n=i)
    files = sorted(p.name for p in (tmp_path / "r1").iterdir())
    assert files == ["000000000002.json", "000000000005.json"]
    assert anch.failures == 2
    cp = json.loads((tmp_path / "r1" / "000000000005.json").read_text())
    assert "session_id" not in cp and verify_checkpoint(cp, pub)
    assert verify_records(sink.records, cp).ok
    assert verify_records(sink.records[:5], cp).status == "truncated"
    lg.anchoring.anchor(lg)  # shutdown anchor picks up seq 6
    assert (tmp_path / "r1" / "000000000006.json").exists()


def test_anchoring_interval():
    now = [0.0]
    got = []

    class Rec:
        def put(self, cp):
            got.append(cp["seq"])

    anch = Anchoring([Rec()], every=10**6, interval_s=60, monotonic=lambda: now[0])
    lg = AuditLogger(MemorySink(), anchoring=anch)
    lg.log("a")
    now[0] = 61
    lg.log("b")
    assert got == [1]


def test_anchoring_from_env(tmp_path):
    assert anchoring_from_env({}) is None
    priv, _ = generate_signing_key()
    kf = _secret_file(tmp_path / "sign.pem", priv)
    a = anchoring_from_env(
        {
            "AGENTSEC_AUDIT_SIGNING_KEY": str(kf),
            "AGENTSEC_AUDIT_ANCHOR_DIR": str(tmp_path / "a"),
            "AGENTSEC_AUDIT_ANCHOR_EVERY": "5",
        }
    )
    from agentsec.keys import kid_for, load_private_key

    assert a is not None and a.every == 5
    assert a.signing_key.kid == kid_for(load_private_key(priv))
    with pytest.raises(ValueError, match="SIGNING_KEY"):
        anchoring_from_env({"AGENTSEC_AUDIT_ANCHOR_REKOR": "https://rekor.example"})


@pytest.fixture
def s3_env(tmp_path, monkeypatch):
    """The variables for an S3 anchor, with a stand-in for boto3 that keeps every put."""
    puts, made = [], []
    meta = types.SimpleNamespace(region_name="us-east-1")
    client = types.SimpleNamespace(put_object=lambda **kw: puts.append(kw), meta=meta)
    boto3 = types.SimpleNamespace(client=lambda name, config: made.append(config) or client)
    config = types.SimpleNamespace(Config=lambda **kw: kw)
    monkeypatch.setitem(sys.modules, "boto3", boto3)
    monkeypatch.setitem(sys.modules, "botocore", types.SimpleNamespace(config=config))
    monkeypatch.setitem(sys.modules, "botocore.config", config)
    priv, _ = generate_signing_key()
    env = {
        "AGENTSEC_AUDIT_SIGNING_KEY": str(_secret_file(tmp_path / "sign.pem", priv)),
        "AGENTSEC_AUDIT_ANCHOR_S3": "bucket",
    }
    return env, puts, made


RETAIN = "AGENTSEC_AUDIT_ANCHOR_S3_RETAIN_DAYS"


@pytest.mark.parametrize(
    ("value", "days"), [(None, 400), ("1", 1), ("1095", 1095), ("36500", 36500)]
)
def test_s3_retention_days_come_from_the_environment(s3_env, value, days):
    env, puts, _ = s3_env
    anchoring = anchoring_from_env(env | ({} if value is None else {RETAIN: value}))
    before = datetime.now(UTC)
    anchoring.anchors[0].put({"seq": 1, "hash": "h"})
    until = puts[0]["ObjectLockRetainUntilDate"]
    assert timedelta(0) <= until - before - timedelta(days=days) < timedelta(minutes=5)


def test_the_s3_client_gives_up_within_seconds(s3_env):
    """boto3's own defaults hold the request that anchors for minutes when S3 is unreachable."""
    env, _, made = s3_env
    anchoring_from_env(env)
    (config,) = made
    tries = config["retries"]["total_max_attempts"]
    assert 0 < tries * (config["connect_timeout"] + config["read_timeout"]) <= 20


@pytest.mark.parametrize(
    "value", ["", "0", "36501", "-1", "1.5", "3y", " 400", "４００", "9" * 5000]
)
def test_a_bad_s3_retention_stops_the_start(s3_env, tmp_path, monkeypatch, value):
    env, puts, _ = s3_env
    with pytest.raises(ValueError, match=f"{RETAIN} must be .* 1 to 36500") as info:
        anchoring_from_env(env | {RETAIN: value})
    assert len(str(info.value)) < 200
    for name, setting in (env | {RETAIN: value}).items():
        monkeypatch.setenv(name, setting)
    with pytest.raises(ValueError, match=RETAIN):  # the gateway, as it starts
        Gateway(write_config(tmp_path), allow_unprotected_header_identity=True)
    (tmp_path / "p.yaml").write_text("version: 1\ntools: {}\n", encoding="utf-8")
    params = {
        "agentsec_policy": str(tmp_path / "p.yaml"),
        "agentsec_audit_log": str(tmp_path / "audit.jsonl"),
        "agentsec_single_worker": True,
    }
    with pytest.raises(AgentsecConfigError, match=RETAIN):  # the LiteLLM plugin
        PluginConfig.from_params(params)
    assert puts == []


@pytest.mark.parametrize("days", [0, 36501])
def test_s3_retention_bounds_hold_for_code_too(days):
    with pytest.raises(ValueError, match="1 to 36500"):
        S3ObjectLockAnchor("b", retain_days=days, client=object())


def test_s3_put_is_write_once():
    calls = []

    class FakeS3:
        def put_object(self, **kw):
            calls.append(kw)

    S3ObjectLockAnchor("b", client=FakeS3()).put({"seq": 1, "hash": "h"})
    assert calls[0]["IfNoneMatch"] == "*"


def test_total_anchor_failure_is_not_recorded_as_done():
    state = {"down": True}
    got = []

    class Flaky:
        def put(self, cp):
            if state["down"]:
                raise OSError("down")
            got.append(cp["seq"])

    anch = Anchoring([Flaky()], every=2, interval_s=1e9)
    lg = AuditLogger(MemorySink(), anchoring=anch)
    lg.log("a")
    lg.log("b")  # due: fails
    assert anch.last is None and anch.failures == 1
    state["down"] = False
    assert anch.anchor(lg)["seq"] == 1  # the shutdown retry anchors the same head
    assert got == [1]
