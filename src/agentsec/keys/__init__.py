"""Signing keys: key ids, key rings for rotation, and loading keys from PEM, env or KMS.

Every agentsec signature (scoped credentials, policy bundles, audit checkpoints) carries a
``kid``: the first 16 hex characters of SHA-256 over the raw Ed25519 public key (or over the
HMAC key bytes). A verifier holds a :class:`KeyRing` (one signing key, any number of verify
keys) and picks the key by ``kid``, so a new key can sign while the old one still verifies:
rotation without downtime (see docs/KEYS.md).

A public-key PEM file may hold several keys, one PEM block each: that file is a key ring.

Private keys load from a PEM (encrypted or not), ``file:PATH``, ``env:NAME`` or
``kms:PATH`` (an Ed25519 key wrapped by AWS KMS; ``pip install
"ai-agent-security-toolkit[aws-kms]"``). The passphrase of an encrypted PEM comes from
``AGENTSEC_KEY_PASSPHRASE_FILE`` (a file only its owner can read) or
``AGENTSEC_KEY_PASSPHRASE``, never from a command line, where other users can read it.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

__all__ = [
    "PASSPHRASE_ENV",
    "PASSPHRASE_FILE_ENV",
    "KeyRing",
    "generate_private_key",
    "kid_for",
    "load_private_key",
    "load_public_keys",
    "passphrase",
    "private_pem",
    "public_pem",
    "raw_private",
]

PASSPHRASE_ENV = "AGENTSEC_KEY_PASSPHRASE"  # noqa: S105 - a variable name
PASSPHRASE_FILE_ENV = "AGENTSEC_KEY_PASSPHRASE_FILE"  # noqa: S105 - a variable name
KMS_PURPOSE = "signing-key"  # EncryptionContext agentsec:purpose of a KMS-wrapped key
_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z ]+)-----.+?-----END \1-----", re.DOTALL)


def _ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError(
            "signing keys need the 'cryptography' package "
            '(pip install "ai-agent-security-toolkit[pdp]")'
        ) from exc
    return ed25519


def _raw_public(key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    ed = _ed25519()
    if isinstance(key, ed.Ed25519PrivateKey):
        key = key.public_key()
    if not isinstance(key, ed.Ed25519PublicKey):
        raise ValueError("expected an Ed25519 key")
    return bytes(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def kid_for(key: Any) -> str:
    """The key id of an Ed25519 key (private or public) or of HMAC key bytes."""
    raw = bytes(key) if isinstance(key, bytes | bytearray) else _raw_public(key)
    return hashlib.sha256(raw).hexdigest()[:16]


_POSIX = os.name == "posix"  # its own flag: tests cover the POSIX checks on any OS


def _owner_only(path: Path) -> bytes:
    """A secret file's bytes, refused (on POSIX) unless only its owner can read it and that
    owner is this user or root. Checked on the opened file, so a swapped path cannot pass."""
    with open(path, "rb") as fh:
        st = os.fstat(fh.fileno())
        if _POSIX and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ValueError(f"{path} is readable by other users: chmod 600 it")
        if _POSIX and st.st_uid not in (0, getattr(os, "geteuid", lambda: 0)()):
            raise ValueError(f"{path} is owned by uid {st.st_uid}, not this user: chown it")
        return fh.read()


def passphrase(env: Mapping[str, str] | None = None) -> bytes | None:
    """The passphrase for encrypted PEMs from the file or variable named above, or None."""
    env = os.environ if env is None else env
    if env.get(PASSPHRASE_FILE_ENV):
        return _owner_only(Path(env[PASSPHRASE_FILE_ENV])).rstrip(b"\r\n")
    value = env.get(PASSPHRASE_ENV)
    return value.encode() if value else None


def _from_pem(pem: bytes, env: Mapping[str, str]) -> Any:
    from cryptography.hazmat.primitives import serialization

    password = passphrase(env) if b"ENCRYPTED" in pem else None
    if b"ENCRYPTED" in pem and password is None:
        raise ValueError(
            f"the private key is encrypted: set {PASSPHRASE_FILE_ENV} (a file only you can "
            f"read) or {PASSPHRASE_ENV}"
        )
    try:
        key = serialization.load_pem_private_key(pem, password=password)
    except (TypeError, ValueError) as exc:
        if password is not None:
            raise ValueError(
                f"cannot decrypt the private key: check {PASSPHRASE_FILE_ENV} / {PASSPHRASE_ENV}"
            ) from None
        raise ValueError(f"not a PEM private key: {exc}") from None
    if not isinstance(key, _ed25519().Ed25519PrivateKey):
        raise ValueError("the signing key must be an Ed25519 private key")
    return key


def load_private_key(
    source: Any, *, env: Mapping[str, str] | None = None, kms_client: Any = None
) -> Any:
    """An Ed25519 private key from a key object, PEM bytes, or a spec string: ``file:PATH``,
    ``env:NAME`` (PEM text in that variable), ``kms:PATH`` (base64 KMS ciphertext, see
    :func:`agentsec.keys.kms.wrap`) or a bare path."""
    env = os.environ if env is None else env
    if isinstance(source, _ed25519().Ed25519PrivateKey):
        return source
    if isinstance(source, bytes | bytearray):
        return _from_pem(bytes(source), env)
    if not isinstance(source, str | os.PathLike):
        raise TypeError(f"cannot load a private key from {type(source).__name__}")
    spec = os.fspath(source)
    kind, sep, ref = spec.partition(":")
    if sep and kind == "env":
        value = env.get(ref)
        if not value:
            raise ValueError(f"environment variable {ref!r} is not set")
        return _from_pem(value.encode(), env)
    if sep and kind == "kms":
        from agentsec.keys.kms import unwrap

        seed = unwrap(Path(ref).read_text(encoding="ascii"), KMS_PURPOSE, kms_client=kms_client)
        return _ed25519().Ed25519PrivateKey.from_private_bytes(seed)
    path = Path(ref if sep and kind == "file" else spec)
    return _from_pem(path.read_bytes(), env)


def load_public_keys(pem: bytes | str) -> list[Any]:
    """Every Ed25519 public key in ``pem`` (one or more PEM blocks; a private key block
    counts as its public key)."""
    from cryptography.hazmat.primitives import serialization

    data = pem.encode() if isinstance(pem, str) else bytes(pem)
    keys = []
    for block in _PEM_BLOCK.finditer(data):
        if b"PRIVATE" in block.group(1):
            keys.append(_from_pem(block.group(0), os.environ).public_key())
            continue
        key = serialization.load_pem_public_key(block.group(0))
        if not isinstance(key, _ed25519().Ed25519PublicKey):
            raise ValueError("verify keys must be Ed25519 public keys")
        keys.append(key)
    if not keys:
        raise ValueError("no PEM key found")
    return keys


def generate_private_key() -> Any:
    return _ed25519().Ed25519PrivateKey.generate()


def private_pem(key: Any, passphrase: bytes | None = None) -> bytes:
    """PKCS8 PEM of ``key``, encrypted with ``passphrase`` when one is given."""
    from cryptography.hazmat.primitives import serialization

    enc: Any = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    return bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
    )


def raw_private(key: Any) -> bytes:
    """The 32-byte Ed25519 seed of ``key`` (what a ``kms:`` file wraps)."""
    from cryptography.hazmat.primitives import serialization

    return bytes(
        key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )


def public_pem(key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    if isinstance(key, _ed25519().Ed25519PrivateKey):
        key = key.public_key()
    return bytes(
        key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


class KeyRing:
    """One optional signing key and every key that may verify, by ``kid``.

    ``verify(signature, data, kid=None)`` has the argument order of
    ``Ed25519PublicKey.verify``, so a ring stands in for a single public key; it raises
    ``cryptography.exceptions.InvalidSignature`` the same way.
    """

    def __init__(self, signing: Any = None, verify: Iterable[Any] = ()) -> None:
        self.signing = None if signing is None else load_private_key(signing)
        self.keys: dict[str, Any] = {}
        for key in verify:
            for pub in load_public_keys(key) if isinstance(key, bytes | str) else [key]:
                if isinstance(pub, _ed25519().Ed25519PrivateKey):
                    pub = pub.public_key()
                self.keys[kid_for(pub)] = pub
        if self.signing is not None:
            self.keys.setdefault(kid_for(self.signing), self.signing.public_key())
        if not self.keys:
            raise ValueError("a key ring needs at least one key")

    @classmethod
    def of(cls, keys: Any) -> KeyRing:
        """``keys`` as a ring: a ring, a public or private key, PEM bytes, or a list of them."""
        if isinstance(keys, KeyRing):
            return keys
        if isinstance(keys, _ed25519().Ed25519PrivateKey):
            return cls(signing=keys)
        if isinstance(keys, list | tuple):
            return cls(verify=keys)
        return cls(verify=[keys])

    @property
    def kid(self) -> str:
        """The signing key's id."""
        if self.signing is None:
            raise ValueError("this key ring has no signing key")
        return kid_for(self.signing)

    def sign(self, data: bytes) -> bytes:
        if self.signing is None:
            raise ValueError("this key ring has no signing key")
        return bytes(self.signing.sign(data))

    def public_key(self) -> Any:
        """The signing key's public key (``Ed25519PrivateKey`` has the same method)."""
        if self.signing is None:
            raise ValueError("this key ring has no signing key")
        return self.signing.public_key()

    def verify(self, signature: bytes, data: bytes, kid: str | None = None) -> str:
        """The ``kid`` of the key that signed ``data``. ``kid`` None (a signature from before
        key ids) tries every key; callers warn about that."""
        from cryptography.exceptions import InvalidSignature

        if kid is not None:
            candidates = [self.keys[kid]] if kid in self.keys else []
        else:
            candidates = list(self.keys.values())
        for key in candidates:
            try:
                key.verify(signature, data)
            except InvalidSignature:
                continue
            return kid_for(key)
        raise InvalidSignature(
            "signature does not verify" if candidates else f"no verify key has kid {kid!r}"
        )
