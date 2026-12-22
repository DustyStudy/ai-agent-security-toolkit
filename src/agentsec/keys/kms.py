"""AWS KMS key wrapping: a secret (an Ed25519 seed, an audit chain key) stored as KMS
ciphertext, unwrapped with ``Decrypt`` at start-up. ``pip install
"ai-agent-security-toolkit[aws-kms]"``.

Every wrap and unwrap passes ``EncryptionContext={"agentsec:purpose": <purpose>}``: KMS
refuses to unwrap a ciphertext under another purpose, and CloudTrail logs the purpose of
each ``Decrypt``, so a signing key cannot be unwrapped as an audit key or the reverse. The
KMS key id never appears in code: give an ARN or alias (any partition, GovCloud included).
"""

from __future__ import annotations

import base64
import binascii
import warnings
from typing import Any

CONTEXT_KEY = "agentsec:purpose"


def client(kms_client: Any = None) -> Any:
    if kms_client is not None:
        return kms_client
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError(
            'KMS keys need boto3: pip install "ai-agent-security-toolkit[aws-kms]"'
        ) from exc
    return boto3.client("kms")


def wrap(key_id: str, secret: bytes, purpose: str, *, kms_client: Any = None) -> str:
    """Base64 KMS ciphertext of ``secret`` under ``key_id``, bound to ``purpose``."""
    out = client(kms_client).encrypt(
        KeyId=key_id, Plaintext=secret, EncryptionContext={CONTEXT_KEY: purpose}
    )
    return base64.b64encode(out["CiphertextBlob"]).decode("ascii")


def unwrap(
    text: str,
    purpose: str,
    *,
    kms_client: Any = None,
    legacy_no_context: bool = False,
    key_id: str | None = None,
) -> bytes:
    """The secret in base64 KMS ciphertext ``text``, unwrapped under ``purpose``.

    ``key_id``: the KMS key (ARN or alias) the ciphertext must be under, when known: KMS
    then refuses a ciphertext made under any other key.

    ``legacy_no_context``: if KMS refuses the context, try once without it and warn: for
    ciphertexts made before agentsec 1.0 (re-wrap them; the fallback goes in 2.0).
    """
    try:
        blob = base64.b64decode(text.strip(), validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("a kms: key file must hold base64 KMS ciphertext") from None
    kms = client(kms_client)
    pin: dict[str, Any] = {"KeyId": key_id} if key_id else {}
    try:
        out = kms.decrypt(CiphertextBlob=blob, EncryptionContext={CONTEXT_KEY: purpose}, **pin)
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        if not (legacy_no_context and code == "InvalidCiphertextException"):
            raise
        out = kms.decrypt(CiphertextBlob=blob, **pin)
        warnings.warn(
            f"KMS ciphertext was made without EncryptionContext {CONTEXT_KEY}={purpose}; "
            "re-wrap it (docs/KEYS.md): agentsec 2.0 will refuse it",
            DeprecationWarning,
            stacklevel=2,
        )
    return bytes(out["Plaintext"])
