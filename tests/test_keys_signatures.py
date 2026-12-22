"""kid and rotation for policy bundles and audit checkpoints."""

from __future__ import annotations

import base64
import json

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agentsec import keys  # noqa: E402
from agentsec.gateway.bundle import (  # noqa: E402
    SIGNATURE,
    BundleError,
    _payload,
    _sha,
    load_public_key,
    sign_bundle,
    verify_bundle,
)
from agentsec.middleware.anchor import (  # noqa: E402
    anchoring_from_env,
    checkpoint_body,
    sign_checkpoint,
    verify_checkpoint,
)


def _bundle(tmp_path):
    (tmp_path / "manifest.yaml").write_text("revision: 1\ngroup_policies: []\n")
    return tmp_path


def test_bundle_sig_has_kid_and_rotates(tmp_path) -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    root = _bundle(tmp_path)
    sign_bundle(root, keys.private_pem(new))
    sig = json.loads((root / SIGNATURE).read_text())
    assert sig["kid"] == keys.kid_for(new)
    ring = load_public_key(keys.public_pem(old) + keys.public_pem(new))  # the rotation file
    verify_bundle(root, ring)
    with pytest.raises(BundleError, match="does not verify"):
        verify_bundle(root, load_public_key(keys.public_pem(old)))


def test_bundle_without_kid_verifies_with_warning(tmp_path) -> None:
    key = Ed25519PrivateKey.generate()
    root = _bundle(tmp_path)
    manifest = (root / "manifest.yaml").read_bytes()
    payload = _payload(_sha(manifest), {})
    legacy = {  # manifest.sig as agentsec 0.26 wrote it
        "format": "agentsec-bundle-v1",
        "manifest_sha256": _sha(manifest),
        "files": {},
        "signature": base64.b64encode(key.sign(payload)).decode(),
    }
    (root / SIGNATURE).write_text(json.dumps(legacy))
    with pytest.warns(DeprecationWarning, match="no kid"):
        verify_bundle(root, key.public_key())
    legacy["kid"] = 5
    (root / SIGNATURE).write_text(json.dumps(legacy))
    with pytest.raises(BundleError, match="malformed"):
        verify_bundle(root, key.public_key())


def test_bundle_signs_with_encrypted_pem(tmp_path, monkeypatch) -> None:
    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(keys.PASSPHRASE_ENV, "pw")
    sign_bundle(_bundle(tmp_path), keys.private_pem(key, b"pw"))
    verify_bundle(tmp_path, key.public_key())


def test_checkpoint_kid_is_signed_and_rotation_verifies() -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    cp = sign_checkpoint({"seq": 3, "hash": "ab"}, keys.private_pem(new))
    assert cp["kid"] == keys.kid_for(new) and "pub_id" in cp
    both = keys.public_pem(old) + keys.public_pem(new)
    assert verify_checkpoint(cp, both)
    assert not verify_checkpoint(cp, keys.public_pem(old))
    assert not verify_checkpoint({**cp, "kid": keys.kid_for(old)}, both)  # kid is signed
    assert not verify_checkpoint({**cp, "kid": 1}, both)
    # Re-signing a checkpoint replaces its kid rather than signing the stale one.
    again = sign_checkpoint(cp, keys.private_pem(old))
    assert again["kid"] == keys.kid_for(old) and verify_checkpoint(again, both)


def test_checkpoint_without_kid_verifies_with_warning() -> None:
    key = Ed25519PrivateKey.generate()
    body = {"seq": 1, "hash": "x"}
    legacy = {
        **body,
        "sig_alg": "ed25519",
        "pub_id": "0" * 16,
        "sig": base64.b64encode(key.sign(checkpoint_body(body))).decode(),
    }
    with pytest.warns(DeprecationWarning, match="no kid"):
        assert verify_checkpoint(legacy, keys.public_pem(key))


def test_anchoring_reads_an_encrypted_signing_key(tmp_path) -> None:
    key = Ed25519PrivateKey.generate()
    f = tmp_path / "sign.pem"
    f.write_bytes(keys.private_pem(key, b"pw"))
    f.chmod(0o600)
    a = anchoring_from_env(
        {
            "AGENTSEC_AUDIT_SIGNING_KEY": str(f),
            "AGENTSEC_AUDIT_ANCHOR_DIR": str(tmp_path / "anchors"),
            keys.PASSPHRASE_ENV: "pw",
        }
    )
    assert a is not None and a.signing_key.kid == keys.kid_for(key)


def test_chain_key_none_is_an_explicit_opt_out(monkeypatch) -> None:
    from agentsec.middleware.anchor import load_chain_key

    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    assert load_chain_key() is None
    assert load_chain_key(" NONE ") is None


def test_verify_falls_back_to_the_first_run_key_file(tmp_path, monkeypatch) -> None:
    import argparse

    from agentsec.commands import audit_keys
    from agentsec.middleware import audit

    key = "ab" * 32
    f = tmp_path / "audit-chain.key"
    f.write_text(key + "\n")
    f.chmod(0o600)
    monkeypatch.setattr(audit, "default_chain_key_path", lambda: f, raising=False)
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    assert audit_keys.keys_from_args(argparse.Namespace(key=None)) == [bytes.fromhex(key)]
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # opt-out wins over the file
    assert audit_keys.keys_from_args(argparse.Namespace(key=None)) == []
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY")
    f.unlink()
    assert audit_keys.keys_from_args(argparse.Namespace(key=None)) == []


def test_unkeyed_log_verifies_with_only_the_fallback_key_and_warns(
    tmp_path, monkeypatch, capsys
) -> None:
    from agentsec.cli import main
    from agentsec.middleware import audit
    from agentsec.middleware.audit import AuditLogger, FileSink

    log = tmp_path / "audit.jsonl"
    lg = AuditLogger(FileSink(str(log)), chain_key=None)
    lg.log("tool_decision", tool="read", verdict="allow")
    f = tmp_path / "audit-chain.key"
    f.write_text("cd" * 32)
    f.chmod(0o600)
    monkeypatch.setattr(audit, "default_chain_key_path", lambda: f, raising=False)
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    # N4: this host keys its logs, so a wholly unkeyed one needs --allow-unkeyed.
    assert main(["audit", "verify", str(log)]) == 1
    assert main(["audit", "verify", str(log), "--allow-unkeyed"]) == 0
    assert "is unkeyed" in capsys.readouterr().err
    # An explicit key still means "this log must be keyed".
    assert main(["audit", "verify", str(log), "--key", f"file:{f}"]) != 0
