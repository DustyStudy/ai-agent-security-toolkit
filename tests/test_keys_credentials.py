"""Scoped credentials: kid, rotation through a KeyRing, legacy kid-less tokens, shared replay."""

from __future__ import annotations

import base64
import json
import threading

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from agentsec import keys  # noqa: E402
from agentsec.pdp.credentials import (  # noqa: E402
    CredentialError,
    _b64,
    mint_credential,
    verify_credential,
)
from agentsec.state import open_store  # noqa: E402

ARGS = {"path": "/tmp/x"}


def _header(token: str) -> dict:
    head = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))


def test_minted_header_carries_the_signing_kid() -> None:
    key = Ed25519PrivateKey.generate()
    token = mint_credential(key, "read", ARGS)
    assert _header(token) == {"alg": "EdDSA", "typ": "JWT", "kid": keys.kid_for(key)}


def test_rotation_old_and_new_verify_then_old_retired() -> None:
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ring = keys.KeyRing(verify=[keys.public_pem(new), keys.public_pem(old)])
    for signer in (old, new):
        claims = verify_credential(mint_credential(signer, "read", ARGS), ring, "read", ARGS)
        assert claims["tool"] == "read"
    # The PEM file form of a ring: both blocks in one file.
    both = keys.public_pem(new) + keys.public_pem(old)
    verify_credential(mint_credential(old, "read", ARGS), both, "read", ARGS)
    with pytest.raises(CredentialError, match="signature"):
        verify_credential(mint_credential(old, "read", ARGS), new.public_key(), "read", ARGS)


def _legacy(key: Ed25519PrivateKey, kid: object = None) -> str:
    """A token as agentsec 0.26 minted it: header without kid (or with a given one)."""
    token = mint_credential(key, "read", ARGS)
    head: dict = {"alg": "EdDSA", "typ": "JWT"}
    if kid is not None:
        head["kid"] = kid
    signing = _b64(json.dumps(head, separators=(",", ":")).encode()) + "." + token.split(".")[1]
    return signing + "." + _b64(key.sign(signing.encode()))


def test_kidless_token_verifies_with_deprecation_warning() -> None:
    key = Ed25519PrivateKey.generate()
    with pytest.warns(DeprecationWarning, match="no kid"):
        verify_credential(_legacy(key), key.public_key(), "read", ARGS)


def test_wrong_or_malformed_kid_is_refused() -> None:
    key = Ed25519PrivateKey.generate()
    with pytest.raises(CredentialError, match="signature"):
        verify_credential(_legacy(key, "0" * 16), key.public_key(), "read", ARGS)
    with pytest.raises(CredentialError, match="kid is not a string"):
        verify_credential(_legacy(key, 7), key.public_key(), "read", ARGS)


def test_encrypted_signing_key_mints(monkeypatch) -> None:
    from agentsec.pdp.credentials import load_private_key

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv(keys.PASSPHRASE_ENV, "pw")
    loaded = load_private_key(keys.private_pem(key, b"pw"))
    verify_credential(mint_credential(loaded, "read", ARGS), key.public_key(), "read", ARGS)


def test_shared_store_stops_replay_across_hosts() -> None:
    key = Ed25519PrivateKey.generate()
    store = open_store("memory://", "credentials")  # one store, as every host would share
    token = mint_credential(key, "read", ARGS)
    verify_credential(token, key.public_key(), "read", ARGS, replay=store)
    with pytest.raises(CredentialError, match="already used"):
        verify_credential(token, key.public_key(), "read", ARGS, replay=store)


def test_shared_store_concurrent_use_admits_exactly_one() -> None:
    key = Ed25519PrivateKey.generate()
    store = open_store("memory://", "credentials")
    token = mint_credential(key, "read", ARGS)
    ok: list[bool] = []

    def use() -> None:
        try:
            verify_credential(token, key.public_key(), "read", ARGS, replay=store)
            ok.append(True)
        except CredentialError:
            ok.append(False)

    threads = [threading.Thread(target=use) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert ok.count(True) == 1


def test_shared_store_failure_fails_closed() -> None:
    class Down:
        def set_if_absent(self, *a: object, **k: object) -> bool:
            raise ConnectionError("redis down")

    key = Ed25519PrivateKey.generate()
    token = mint_credential(key, "read", ARGS)
    with pytest.raises(CredentialError, match="replay store unavailable"):
        verify_credential(token, key.public_key(), "read", ARGS, replay=Down())


def test_shared_store_ttl_covers_the_acceptance_window() -> None:
    seen: dict = {}

    class Spy:
        def set_if_absent(self, key: str, value: bytes, ttl: float | None = None) -> bool:
            seen[key] = ttl
            return True

    key = Ed25519PrivateKey.generate()
    token = mint_credential(key, "read", ARGS, ttl_s=60, now=1000)
    claims = verify_credential(token, key.public_key(), "read", ARGS, replay=Spy(), now=1010)
    assert seen == {"jti:" + claims["jti"]: 60 + 5 - 10}
