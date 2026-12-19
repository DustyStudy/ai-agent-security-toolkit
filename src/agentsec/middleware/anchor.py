"""Chain keys, Ed25519-signed checkpoints and automatic anchoring for the audit log.

A keyed chain (``AuditLogger(chain_key=...)``) stops someone who can write the log file but
not read the key from rebuilding it. Two gaps remain: the host that holds the key can still
rewrite history, and anyone can cut off the tail. Anchoring closes both. Every ``every``
records or ``interval_s`` seconds the logger's chain head is signed with an Ed25519 key and
written where the agent host cannot change it: an S3 bucket with Object Lock, a local WORM
directory, or a Sigstore Rekor transparency log. ``agentsec audit verify --checkpoint`` with
the replica's anchor directory (every anchor is checked) then detects a rewritten or truncated log.

Optional dependencies, imported only when used: ``cryptography`` (Ed25519) and ``boto3``
(S3 and KMS).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import os
import re
import stat
import threading
import time
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from agentsec.middleware.audit import MIN_CHAIN_KEY_BYTES, _canonical

_LOG = logging.getLogger("agentsec.audit")

ENV_CHAIN_KEY = "AGENTSEC_AUDIT_KEY"
SIG_ALG = "ed25519"
_SIG_FIELDS = ("sig", "sig_alg", "pub_id")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")


# -- chain keys ------------------------------------------------------------------------------
def generate_chain_key() -> str:
    """A new random chain key, hex-encoded, for ``file:`` or ``env:`` storage."""
    return os.urandom(32).hex()


def _decode_key(text: str, where: str) -> bytes:
    try:
        key = bytes.fromhex(text.strip())
    except ValueError:
        raise ValueError(f"chain key in {where} must be hex (agentsec audit-keygen)") from None
    if len(key) < MIN_CHAIN_KEY_BYTES:
        raise ValueError(f"chain key in {where} is shorter than {MIN_CHAIN_KEY_BYTES} bytes")
    return key


def _private_file(path: Path) -> bytes:
    data = path.read_bytes()
    if os.name == "posix" and path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        # Like ssh: a key others can read is not a secret.
        raise ValueError(f"{path} is readable by group or others; chmod 600 it")
    return data


def load_chain_key(spec: str | None = None, *, kms_client: Any = None) -> bytes | None:
    """Load the HMAC chain key named by ``spec`` (default: the ``AGENTSEC_AUDIT_KEY`` env var).

    - ``env:NAME``: hex key in environment variable NAME.
    - ``file:PATH``: hex key in a file only its owner can read.
    - ``kms:PATH``: base64 KMS ciphertext in PATH (``aws kms generate-data-key`` /
      ``encrypt``), decrypted with KMS at startup; the plaintext never touches disk.

    Returns None when no spec is set (an unkeyed chain).
    """
    spec = spec if spec is not None else os.environ.get(ENV_CHAIN_KEY)
    if not spec:
        return None
    kind, _, ref = spec.partition(":")
    if kind == "env":
        value = os.environ.get(ref)
        if not value:
            raise ValueError(f"environment variable {ref!r} is not set")
        return _decode_key(value, f"${ref}")
    if kind == "file":
        return _decode_key(_private_file(Path(ref)).decode("ascii", "replace"), ref)
    if kind == "kms":
        try:
            blob = base64.b64decode(Path(ref).read_text(encoding="ascii").strip(), validate=True)
        except (ValueError, binascii.Error):
            raise ValueError(f"{ref} must hold base64 KMS ciphertext") from None
        if kms_client is None:
            import boto3  # optional: pip install boto3

            kms_client = boto3.client("kms")
        key = bytes(kms_client.decrypt(CiphertextBlob=blob)["Plaintext"])
        if len(key) < MIN_CHAIN_KEY_BYTES:
            raise ValueError(f"KMS data key is shorter than {MIN_CHAIN_KEY_BYTES} bytes")
        return key
    raise ValueError("chain key spec must start with env:, file: or kms:")


# -- Ed25519 checkpoints -----------------------------------------------------------------
def generate_signing_key() -> tuple[bytes, bytes]:
    """A new Ed25519 key pair as (private PKCS8 PEM, public PEM)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return private, _public_pem(key.public_key())


def _public_pem(public: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return bytes(
        public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def _pub_id(public_pem: bytes) -> str:
    return hashlib.sha256(public_pem.strip()).hexdigest()[:16]


def checkpoint_body(checkpoint: Mapping[str, Any]) -> bytes:
    """The bytes a checkpoint signature covers: every field but the signature's own."""
    return _canonical({k: v for k, v in checkpoint.items() if k not in _SIG_FIELDS})


def sign_checkpoint(checkpoint: Mapping[str, Any], private_pem: bytes) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("checkpoint signing key must be Ed25519")
    unsigned = {k: v for k, v in checkpoint.items() if k not in _SIG_FIELDS}
    sig = key.sign(checkpoint_body(unsigned))
    return {
        **unsigned,
        "sig_alg": SIG_ALG,
        "pub_id": _pub_id(_public_pem(key.public_key())),
        "sig": base64.b64encode(sig).decode(),
    }


def verify_checkpoint(checkpoint: Mapping[str, Any], public_pem: bytes) -> bool:
    """True when ``checkpoint`` carries a valid Ed25519 signature by ``public_pem``."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    public = serialization.load_pem_public_key(public_pem)
    if not isinstance(public, Ed25519PublicKey):
        raise ValueError("checkpoint public key must be Ed25519")
    if checkpoint.get("sig_alg") != SIG_ALG or not isinstance(checkpoint.get("sig"), str):
        return False
    try:
        public.verify(
            base64.b64decode(checkpoint["sig"], validate=True), checkpoint_body(checkpoint)
        )
    except (InvalidSignature, ValueError, binascii.Error):
        return False
    return True


# -- anchors ---------------------------------------------------------------------------------
class Anchor(Protocol):
    def put(self, checkpoint: dict[str, Any]) -> None: ...


def _name(checkpoint: Mapping[str, Any]) -> str:
    replica = _SAFE_NAME.sub("_", str(checkpoint.get("replica_id") or "default"))[:64]
    return f"{replica.lstrip('.') or 'default'}/{int(checkpoint['seq']):012d}.json"


def _blob(checkpoint: Mapping[str, Any]) -> bytes:
    return json.dumps(checkpoint, sort_keys=True, indent=1).encode() + b"\n"


class WormDirAnchor:
    """Writes each checkpoint once, read-only, under ``root/<replica>/<seq>.json``.

    Never overwrites. Point ``root`` at storage the agent's own account cannot modify: a
    WORM/SnapLock mount, or a directory synced off-host as soon as a file appears. The files
    are the agent account's own, so permissions (a read-only mode, another user's sticky
    directory) stop accidents, not an attacker with that account.
    """

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def put(self, checkpoint: dict[str, Any]) -> None:
        path = self.root / _name(checkpoint)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as fh:  # exclusive: an existing anchor is never replaced
            fh.write(_blob(checkpoint))
            fh.flush()
            os.fsync(fh.fileno())
        path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


class S3ObjectLockAnchor:
    """Puts each checkpoint in an S3 bucket with Object Lock, retained ``retain_days``.

    The bucket must have Object Lock enabled. ``COMPLIANCE`` mode: nobody, root included,
    can delete or shorten retention until it expires. Grant the agent role only
    ``s3:PutObject`` and ``s3:PutObjectRetention`` on the prefix.
    """

    def __init__(
        self,
        bucket: str,
        *,
        prefix: str = "agentsec-anchors/",
        retain_days: int = 400,
        mode: str = "COMPLIANCE",
        client: Any = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("mode must be COMPLIANCE or GOVERNANCE")
        if retain_days < 1:
            raise ValueError("retain_days must be at least 1")
        if client is None:
            import boto3  # optional: pip install boto3

            client = boto3.client("s3")
        self.bucket, self.prefix, self.retain_days, self.mode = bucket, prefix, retain_days, mode
        self._client = client
        self._clock = clock or (lambda: datetime.now(UTC))

    def put(self, checkpoint: dict[str, Any]) -> None:
        self._client.put_object(
            Bucket=self.bucket,
            Key=self.prefix + _name(checkpoint),
            Body=_blob(checkpoint),
            ContentType="application/json",
            # Write-once per key: Object Lock keeps old versions, but a newer version under
            # the same key would be what a verifier fetches. S3 refuses this put if the key exists.
            IfNoneMatch="*",
            ObjectLockMode=self.mode,
            ObjectLockRetainUntilDate=self._clock() + timedelta(days=self.retain_days),
            ChecksumAlgorithm="SHA256",  # Object Lock puts must carry an integrity checksum
        )


class RekorAnchor:
    """Logs each signed checkpoint in a Sigstore Rekor transparency log (``rekord`` entry).

    The public instance is public: a checkpoint holds only a sequence number, a hash, the
    replica id and key ids, no record content. Needs signed checkpoints (``signing_key``).
    """

    def __init__(
        self,
        public_pem: bytes,
        *,
        url: str = "https://rekor.sigstore.dev",
        timeout_s: float = 10.0,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        if not url.startswith("https://"):
            raise ValueError("Rekor url must be https")
        self.url = url.rstrip("/") + "/api/v1/log/entries"
        self.public_pem = public_pem
        self.timeout_s = timeout_s
        self._open = opener or urllib.request.urlopen

    def entry(self, checkpoint: Mapping[str, Any]) -> dict[str, Any]:
        if checkpoint.get("sig_alg") != SIG_ALG:
            raise ValueError("RekorAnchor needs signed checkpoints (Anchoring signing_key)")
        return {
            "kind": "rekord",
            "apiVersion": "0.0.1",
            "spec": {
                "signature": {
                    "format": "x509",
                    "content": checkpoint["sig"],
                    "publicKey": {"content": base64.b64encode(self.public_pem).decode()},
                },
                "data": {"content": base64.b64encode(checkpoint_body(checkpoint)).decode()},
            },
        }

    def put(self, checkpoint: dict[str, Any]) -> None:
        req = urllib.request.Request(  # noqa: S310 - https enforced in __init__
            self.url,
            data=json.dumps(self.entry(checkpoint)).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with self._open(req, timeout=self.timeout_s) as resp:
            if resp.status not in (200, 201):
                raise OSError(f"Rekor answered {resp.status}")


# -- automatic anchoring ---------------------------------------------------------------------
class Anchoring:
    """Anchors the chain head every ``every`` records or ``interval_s`` seconds.

    Pass as ``AuditLogger(anchoring=...)``. Anchoring runs on the logging thread after the
    record is written; a failed anchor is logged and counted (``failures``), never raised:
    the record is already on disk and the agent goes on.
    shortcut: synchronous upload on the request path once per ``every`` records; move to a
    background thread if anchor latency shows up in p99.
    """

    def __init__(
        self,
        anchors: Iterable[Anchor],
        *,
        signing_key: bytes | None = None,
        every: int = 1000,
        interval_s: float = 300.0,
        monotonic: Callable[[], float] = time.monotonic,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.anchors = list(anchors)
        if not self.anchors:
            raise ValueError("Anchoring needs at least one anchor")
        if every < 1 or interval_s <= 0:
            raise ValueError("every and interval_s must be positive")
        if signing_key is not None:
            sign_checkpoint({"seq": -1, "hash": ""}, signing_key)  # fail now on a bad key
        self.signing_key = signing_key
        self.every, self.interval_s = every, interval_s
        self._monotonic = monotonic
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._since = 0
        self._last_at = monotonic()
        self.failures = 0
        self.last: dict[str, Any] | None = None

    def observe(self, logger: Any, record: Mapping[str, Any]) -> None:
        with self._lock:
            self._since += 1
            due = self._since >= self.every or self._monotonic() - self._last_at >= self.interval_s
        if due:
            self.anchor(logger)

    def anchor(self, logger: Any) -> dict[str, Any] | None:
        """Sign and anchor ``logger``'s chain head now (also call it at shutdown)."""
        if not self._lock.acquire(blocking=False):
            return None  # another thread is anchoring this head
        try:
            cp = logger.checkpoint()
            cp.pop("session_id", None)  # the chain is per replica, not per session
            if cp["seq"] < 0 or (self.last and self.last.get("seq") == cp["seq"]):
                return self.last
            cp["ts"] = self._clock().isoformat()
            if self.signing_key is not None:
                cp = sign_checkpoint(cp, self.signing_key)
            stored = 0
            for a in self.anchors:
                try:
                    a.put(cp)
                    stored += 1
                except Exception:  # noqa: BLE001 - one anchor down must not stop the others
                    self.failures += 1
                    _LOG.error("audit anchor %s failed", type(a).__name__, exc_info=True)
            # Wait a full cadence before trying again either way (no retry storm on the
            # request path), but only an anchored checkpoint counts as done: after a total
            # failure the same head is anchored again, by the next cadence or at shutdown.
            self._since = 0
            self._last_at = self._monotonic()
            if not stored:
                return None
            self.last = cp
            return cp
        finally:
            self._lock.release()


ENV_SIGNING_KEY = "AGENTSEC_AUDIT_SIGNING_KEY"  # path to the Ed25519 private PEM
ENV_ANCHOR_DIR = "AGENTSEC_AUDIT_ANCHOR_DIR"
ENV_ANCHOR_S3 = "AGENTSEC_AUDIT_ANCHOR_S3"  # bucket or bucket/prefix/
ENV_ANCHOR_REKOR = "AGENTSEC_AUDIT_ANCHOR_REKOR"  # Rekor base URL
ENV_ANCHOR_EVERY = "AGENTSEC_AUDIT_ANCHOR_EVERY"
ENV_ANCHOR_INTERVAL = "AGENTSEC_AUDIT_ANCHOR_INTERVAL_S"


def anchoring_from_env(env: Mapping[str, str] | None = None) -> Anchoring | None:
    """The :class:`Anchoring` the ``AGENTSEC_AUDIT_ANCHOR_*`` variables describe, or None.

    One line for any component that builds an ``AuditLogger``:
    ``AuditLogger(sink, chain_key=load_chain_key(), anchoring=anchoring_from_env())``.
    """
    env = os.environ if env is None else env
    signing = public = None
    if env.get(ENV_SIGNING_KEY):
        signing = _private_file(Path(env[ENV_SIGNING_KEY]))
        from cryptography.hazmat.primitives import serialization

        public = _public_pem(serialization.load_pem_private_key(signing, None).public_key())
    anchors: list[Anchor] = []
    if env.get(ENV_ANCHOR_DIR):
        anchors.append(WormDirAnchor(env[ENV_ANCHOR_DIR]))
    if env.get(ENV_ANCHOR_S3):
        bucket, _, prefix = env[ENV_ANCHOR_S3].partition("/")
        anchors.append(S3ObjectLockAnchor(bucket, prefix=prefix or "agentsec-anchors/"))
    if env.get(ENV_ANCHOR_REKOR):
        if public is None:
            raise ValueError(f"{ENV_ANCHOR_REKOR} needs {ENV_SIGNING_KEY}")
        anchors.append(RekorAnchor(public, url=env[ENV_ANCHOR_REKOR]))
    if not anchors:
        return None
    return Anchoring(
        anchors,
        signing_key=signing,
        every=int(env.get(ENV_ANCHOR_EVERY, "1000")),
        interval_s=float(env.get(ENV_ANCHOR_INTERVAL, "300")),
    )
