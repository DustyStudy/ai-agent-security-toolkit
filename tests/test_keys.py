"""agentsec.keys: kids, key rings, encrypted PEMs and KMS-wrapped keys (KMS stubbed)."""

from __future__ import annotations

import base64
import hashlib
import os

import pytest

pytest.importorskip("cryptography")
boto3 = pytest.importorskip("boto3")
from botocore.stub import Stubber  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agentsec import keys  # noqa: E402
from agentsec.keys import kms  # noqa: E402

SEED = bytes(range(32))


def _key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(SEED)


def test_kid_is_sha256_of_raw_public_bytes_and_of_hmac_bytes() -> None:
    raw = (
        _key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    assert keys.kid_for(_key()) == hashlib.sha256(raw).hexdigest()[:16]
    assert keys.kid_for(_key().public_key()) == keys.kid_for(_key())
    assert keys.kid_for(b"k" * 32) == hashlib.sha256(b"k" * 32).hexdigest()[:16]
    assert keys.kid_for(_key()) == "56475aa75463474c"  # known answer: SEED's key


def test_ring_rotation_old_key_verifies_unknown_kid_fails() -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ring = keys.KeyRing(signing=new, verify=[keys.public_pem(old)])
    old_sig = old.sign(b"data")
    assert ring.verify(old_sig, b"data", keys.kid_for(old)) == keys.kid_for(old)
    assert ring.verify(ring.sign(b"data"), b"data", ring.kid) == keys.kid_for(new)
    assert ring.verify(old_sig, b"data") == keys.kid_for(old)  # no kid: every key tried
    with pytest.raises(InvalidSignature, match="no verify key"):
        ring.verify(old_sig, b"data", "0" * 16)
    with pytest.raises(InvalidSignature):
        ring.verify(old_sig, b"tampered", keys.kid_for(old))
    verify_only = keys.KeyRing(verify=[old.public_key()])
    with pytest.raises(ValueError, match="no signing key"):
        verify_only.sign(b"x")


def test_multi_block_pem_file_is_a_ring() -> None:
    a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ring = keys.KeyRing.of(keys.public_pem(a) + b"\n" + keys.public_pem(b))
    assert set(ring.keys) == {keys.kid_for(a), keys.kid_for(b)}
    with pytest.raises(ValueError, match="no PEM key"):
        keys.load_public_keys(b"nothing here")


def test_encrypted_pem_passphrase_from_env_or_file(tmp_path) -> None:
    pem = keys.private_pem(_key(), b"correct horse")
    assert b"ENCRYPTED" in pem
    with pytest.raises(ValueError, match="AGENTSEC_KEY_PASSPHRASE"):
        keys.load_private_key(pem, env={})
    with pytest.raises(ValueError, match="cannot decrypt") as err:
        keys.load_private_key(pem, env={keys.PASSPHRASE_ENV: "wrong"})
    assert "wrong" not in str(err.value)
    got = keys.load_private_key(pem, env={keys.PASSPHRASE_ENV: "correct horse"})
    assert keys.kid_for(got) == keys.kid_for(_key())
    pw = tmp_path / "pw"
    pw.write_bytes(b"correct horse\n")
    pw.chmod(0o600)
    path = tmp_path / "k.pem"
    path.write_bytes(pem)
    got = keys.load_private_key(f"file:{path}", env={keys.PASSPHRASE_FILE_ENV: str(pw)})
    assert keys.kid_for(got) == keys.kid_for(_key())


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_passphrase_file_readable_by_others_is_refused(tmp_path) -> None:
    pw = tmp_path / "pw"
    pw.write_bytes(b"x")
    pw.chmod(0o644)
    pem = keys.private_pem(_key(), b"x")
    with pytest.raises(ValueError, match="chmod 600"):
        keys.load_private_key(pem, env={keys.PASSPHRASE_FILE_ENV: str(pw)})


def test_env_spec_and_non_ed25519_refused(monkeypatch) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    got = keys.load_private_key("env:K", env={"K": keys.private_pem(_key()).decode()})
    assert keys.kid_for(got) == keys.kid_for(_key())
    with pytest.raises(ValueError, match="not set"):
        keys.load_private_key("env:MISSING", env={})
    other = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ValueError, match="Ed25519"):
        keys.load_private_key(other, env={})


def _kms():
    client = boto3.client(
        "kms",
        region_name="us-gov-west-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",  # noqa: S106 - stub, no network
    )
    return client, Stubber(client)


def test_kms_wrapped_key_unwraps_with_encryption_context(tmp_path) -> None:
    client, stub = _kms()
    ctx = {"agentsec:purpose": "signing-key"}
    stub.add_response(
        "encrypt",
        {"CiphertextBlob": b"CT", "KeyId": "alias/agentsec"},
        {"KeyId": "alias/agentsec", "Plaintext": SEED, "EncryptionContext": ctx},
    )
    stub.add_response(
        "decrypt", {"Plaintext": SEED}, {"CiphertextBlob": b"CT", "EncryptionContext": ctx}
    )
    with stub:
        wrapped = kms.wrap("alias/agentsec", SEED, "signing-key", kms_client=client)
        f = tmp_path / "k.kms"
        f.write_text(wrapped)
        got = keys.load_private_key(f"kms:{f}", kms_client=client)
    stub.assert_no_pending_responses()
    assert keys.kid_for(got) == keys.kid_for(_key())


def test_kms_wrong_context_is_refused_and_legacy_fallback_warns() -> None:
    client, stub = _kms()
    blob = base64.b64encode(b"CT").decode()
    stub.add_client_error("decrypt", "InvalidCiphertextException")
    with stub, pytest.raises(Exception, match="InvalidCiphertext"):
        kms.unwrap(blob, "signing-key", kms_client=client)
    stub.add_client_error("decrypt", "InvalidCiphertextException")
    stub.add_response("decrypt", {"Plaintext": b"k" * 32}, {"CiphertextBlob": b"CT"})
    with stub, pytest.warns(DeprecationWarning, match="EncryptionContext"):
        assert (
            kms.unwrap(blob, "audit-chain", kms_client=client, legacy_no_context=True) == b"k" * 32
        )
    with pytest.raises(ValueError, match="base64"):
        kms.unwrap("not base64!", "x", kms_client=client)


def test_kms_without_boto3_names_the_extra(monkeypatch) -> None:
    import builtins

    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "boto3":
            raise ImportError("no boto3")
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(RuntimeError, match=r"ai-agent-security-toolkit\[aws-kms\]"):
        kms.client()


def test_keygen_encrypt_help_names_the_passphrase_variables() -> None:
    # Written out in the message (so no passphrase-named value reaches a print); kept in step here.
    from agentsec.commands.pdp import KEYGEN_ENCRYPT_HELP

    assert f"{keys.PASSPHRASE_FILE_ENV} or {keys.PASSPHRASE_ENV}" in KEYGEN_ENCRYPT_HELP
