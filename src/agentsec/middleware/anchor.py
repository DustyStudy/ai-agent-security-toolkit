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
import contextlib
import hashlib
import json
import logging
import math
import os
import re
import stat
import sys
import threading
import time
import urllib.request
import warnings
import weakref
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Protocol

from agentsec import _aws, _files, metrics
from agentsec.middleware.audit import MIN_CHAIN_KEY_BYTES
from agentsec.middleware.audit import canonical as _canonical

_LOG = logging.getLogger("agentsec.audit")

ENV_CHAIN_KEY = "AGENTSEC_AUDIT_KEY"
CHAIN_KEY_PURPOSE = "audit-chain"  # KMS EncryptionContext agentsec:purpose of a kms: chain key
SIG_ALG = "ed25519"
# kid is not here: it is signed, so a pre-1.0 verifier (which knows only these) still verifies.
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
    from agentsec.keys import _owner_only

    # Like ssh: a key others can read, or another user owns, is not a secret.
    return _owner_only(path)


def load_chain_key(spec: str | None = None, *, kms_client: Any = None) -> bytes | None:
    """Load the HMAC chain key named by ``spec`` (default: the ``AGENTSEC_AUDIT_KEY`` env var).

    - ``env:NAME``: hex key in environment variable NAME.
    - ``file:PATH``: hex key in a file only its owner can read.
    - ``kms:PATH``: base64 KMS ciphertext in PATH, decrypted with KMS at startup under
      EncryptionContext ``agentsec:purpose=audit-chain``; the plaintext never touches disk.
      Make it with ``aws kms encrypt --encryption-context agentsec:purpose=audit-chain`` (or
      :func:`agentsec.keys.kms.wrap`). A ciphertext made without that context still loads,
      with a ``DeprecationWarning``, until agentsec 2.0.

    With no ``spec`` and ``AGENTSEC_AUDIT_KEY`` unset, the default key (made on first run),
    as :class:`~agentsec.middleware.audit.AuditLogger` uses when ``chain_key`` is left out: so
    ``AuditLogger(sink, chain_key=load_chain_key())`` stays keyed. An empty ``spec`` or
    ``none`` returns None (an unkeyed chain).
    """
    if spec is None:
        spec = os.environ.get(ENV_CHAIN_KEY)
        if not spec:
            from agentsec.middleware.audit import default_chain_key

            return default_chain_key()
    if not spec:
        return None
    if spec.strip().lower() == "none":
        return None  # AGENTSEC_AUDIT_KEY=none: unkeyed on purpose (1.0)
    kind, _, ref = spec.partition(":")
    if kind == "env":
        value = os.environ.get(ref)
        if not value:
            raise ValueError(f"environment variable {ref!r} is not set")
        return _decode_key(value, f"${ref}")
    if kind == "file":
        return _decode_key(_private_file(Path(ref)).decode("ascii", "replace"), ref)
    if kind == "kms":
        from agentsec.keys.kms import unwrap

        key = unwrap(
            Path(ref).read_text(encoding="ascii"),
            CHAIN_KEY_PURPOSE,
            kms_client=kms_client,
            legacy_no_context=True,
        )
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


def sign_checkpoint(checkpoint: Mapping[str, Any], private_pem: Any) -> dict[str, Any]:
    """``checkpoint`` signed, with the signing key's ``kid`` (signed too) and the legacy
    ``pub_id``. ``private_pem``: PEM bytes (encrypted: see :mod:`agentsec.keys`), a key spec,
    a key or a :class:`agentsec.keys.KeyRing`."""
    from agentsec.keys import KeyRing

    try:
        ring = private_pem if isinstance(private_pem, KeyRing) else KeyRing(signing=private_pem)
        kid = ring.kid
    except ValueError as e:
        raise ValueError(f"checkpoint signing key must be Ed25519: {e}") from None
    unsigned = {k: v for k, v in checkpoint.items() if k not in _SIG_FIELDS}
    unsigned["kid"] = kid
    sig = ring.sign(checkpoint_body(unsigned))
    return {
        **unsigned,
        "sig_alg": SIG_ALG,
        "pub_id": _pub_id(_public_pem(ring.public_key())),  # pre-1.0 readers; drop in 2.0
        "sig": base64.b64encode(sig).decode(),
    }


def verify_checkpoint(checkpoint: Mapping[str, Any], public_pem: Any) -> bool:
    """True when ``checkpoint`` carries a valid Ed25519 signature by a key in ``public_pem``
    (PEM bytes with one or more keys, a key, or a :class:`agentsec.keys.KeyRing`), picked by
    its ``kid``. A checkpoint without a ``kid`` (signed before agentsec 1.0) is checked against
    every key, with a ``DeprecationWarning``."""
    from cryptography.exceptions import InvalidSignature

    from agentsec.keys import KeyRing

    try:
        ring = KeyRing.of(public_pem)
    except ValueError as e:
        raise ValueError(f"checkpoint public key must be Ed25519: {e}") from None
    kid = checkpoint.get("kid")
    if (
        checkpoint.get("sig_alg") != SIG_ALG
        or not isinstance(checkpoint.get("sig"), str)
        or not isinstance(kid, str | None)
    ):
        return False
    try:
        ring.verify(
            base64.b64decode(checkpoint["sig"], validate=True), checkpoint_body(checkpoint), kid
        )
    except (InvalidSignature, ValueError, binascii.Error):
        return False
    if kid is None:
        warnings.warn(
            "audit checkpoint has no kid (signed before agentsec 1.0): accepted until 2.0",
            DeprecationWarning,
            stacklevel=2,
        )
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
        _files.make_dirs(path.parent, _files.PUBLIC_DIR)
        # Exclusive: an existing anchor is never replaced. Read-only from the start.
        fh = _files.open_write(path, 0o444, exclusive=True, binary=True)
        try:
            with fh:
                fh.write(_blob(checkpoint))
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            # Our own partial file: left there, it failed every retry of this head, and
            # `audit verify --checkpoint DIR` could not read the directory.
            with contextlib.suppress(OSError):
                path.chmod(stat.S_IWUSR)  # Windows does not delete a read-only file
                path.unlink()
            raise
        path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


MAX_RETAIN_DAYS = 36500  # S3 Object Lock's own limit, 100 years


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
        if not 1 <= retain_days <= MAX_RETAIN_DAYS:
            raise ValueError(f"retain_days must be 1 to {MAX_RETAIN_DAYS}")
        if client is None:
            # boto3's defaults (60 s to connect, 60 s to read, several tries) would hold the
            # request that anchors for minutes while S3 cannot be reached. Not a hard limit (the
            # name can have several addresses): that is STALLED_S.
            client = _aws.client(
                "s3", connect_timeout=3, read_timeout=5, retries={"total_max_attempts": 2}
            )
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


_MAX_REKOR_ANSWER = 1 << 20


def _log_key(pem: bytes) -> tuple[Any, bytes]:
    """A transparency log's public key (ECDSA, as Rekor's, or Ed25519) and its DER bytes."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey):
        raise ValueError("Rekor public key must be ECDSA or Ed25519")
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return key, der


def _log_signed(key: Any, sig: bytes, data: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(sig, data)
    except (InvalidSignature, ValueError):
        return False
    return True


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root_from_proof(leaf: bytes, index: int, size: int, proof: list[bytes]) -> bytes | None:
    """The tree root an RFC 9162 (2.1.3.2) inclusion proof implies, or None if it is malformed."""
    if not 0 <= index < size:
        return None
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = _node(p, r)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = _node(r, p)
        fn, sn = fn >> 1, sn >> 1
    return r if sn == 0 else None


def _int(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError("not a non-negative integer")
    return value


class RekorAnchor:
    """Logs each signed checkpoint in a Sigstore Rekor transparency log (``rekord`` entry).

    The public instance is public: a checkpoint holds only a sequence number, a hash, the
    replica id and key ids, no record content. Needs signed checkpoints (``signing_key``).

    ``log_public_pem``: the Rekor instance's public key, pinned from config (for the public
    instance, ``GET https://rekor.sigstore.dev/api/v1/log/publicKey``, checked out of band).
    An answer counts only when the returned entry is the one submitted, its signed entry
    timestamp verifies under that key, and its inclusion proof leads to the root of a tree
    head (checkpoint) signed by that key; anything else fails the anchor.
    """

    def __init__(
        self,
        public_pem: bytes,
        *,
        log_public_pem: bytes,
        url: str = "https://rekor.sigstore.dev",
        timeout_s: float = 10.0,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        if not url.startswith("https://"):
            raise ValueError("Rekor url must be https")
        self.url = url.rstrip("/") + "/api/v1/log/entries"
        self.public_pem = public_pem
        self._log_key, der = _log_key(log_public_pem)
        self._log_id = hashlib.sha256(der).hexdigest()
        self._key_hint = hashlib.sha256(der).digest()[:4]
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
            raw = resp.read(_MAX_REKOR_ANSWER + 1)
        if len(raw) > _MAX_REKOR_ANSWER:
            raise OSError("Rekor answer is too large")
        try:
            why = self.check_answer(json.loads(raw), checkpoint)
        except (ValueError, TypeError, KeyError, AttributeError, binascii.Error) as exc:
            why = f"malformed answer ({type(exc).__name__})"
        if why:
            raise OSError(f"Rekor entry not verified: {why}")

    def check_answer(self, answer: Any, checkpoint: Mapping[str, Any]) -> str:
        """Why Rekor's answer to ``checkpoint``'s entry does not prove it was logged ('' if it
        does). May raise ValueError, TypeError, KeyError on a malformed answer."""
        if not isinstance(answer, dict) or len(answer) != 1:
            return "expected one entry"
        ((uuid, e),) = answer.items()
        body_b64 = e["body"]
        body = base64.b64decode(body_b64, validate=True)
        leaf = hashlib.sha256(b"\x00" + body).digest()
        if not isinstance(uuid, str) or uuid[-64:] != leaf.hex():
            return "entry uuid is not its leaf hash"
        if not self._same_entry(json.loads(body), self.entry(checkpoint)):
            return "logged entry is not the submitted one"
        if e["logID"] != self._log_id:
            return "logID is not the pinned Rekor key"
        set_body = _canonical(
            {
                "body": body_b64,
                "integratedTime": _int(e["integratedTime"]),
                "logID": e["logID"],
                "logIndex": _int(e["logIndex"]),
            }
        )
        v = e["verification"]
        set_sig = base64.b64decode(v["signedEntryTimestamp"], validate=True)
        if not _log_signed(self._log_key, set_sig, set_body):
            return "signed entry timestamp does not verify"
        proof = v["inclusionProof"]
        size, root = _int(proof["treeSize"]), bytes.fromhex(proof["rootHash"])
        hashes = [bytes.fromhex(h) for h in proof["hashes"]]
        if merkle_root_from_proof(leaf, _int(proof["logIndex"]), size, hashes) != root:
            return "inclusion proof does not lead to the root hash"
        return self._check_tree_head(str(proof["checkpoint"]), size, root)

    def _check_tree_head(self, note: str, size: int, root: bytes) -> str:
        """The signed note (checkpoint) must name this tree size and root, signed by the key."""
        text, sep, sigs = note.partition("\n\n")
        lines = text.split("\n")
        if not sep or len(lines) < 3:
            return "tree head is not a signed note"
        if lines[1] != str(size) or base64.b64decode(lines[2], validate=True) != root:
            return "tree head does not match the inclusion proof"
        for line in sigs.splitlines():
            if not line.startswith("\u2014 "):
                continue
            raw = base64.b64decode(line.rsplit(" ", 1)[-1], validate=True)
            if raw[:4] == self._key_hint and _log_signed(
                self._log_key, raw[4:], (text + "\n").encode()
            ):
                return ""
        return "tree head is not signed by the pinned Rekor key"

    @staticmethod
    def _same_entry(logged: Any, sent: Mapping[str, Any]) -> bool:
        """Rekor stores a rekord with its data replaced by the data's SHA-256: compare that."""
        if not isinstance(logged, dict) or not isinstance(logged.get("spec"), dict):
            return False
        spec, want = logged["spec"], sent["spec"]
        data = spec.get("data")
        raw = base64.b64decode(want["data"]["content"])
        digest = {"algorithm": "sha256", "value": hashlib.sha256(raw).hexdigest()}
        return (
            logged.get("kind") == sent["kind"]
            and logged.get("apiVersion") == sent["apiVersion"]
            and spec.get("signature") == want["signature"]
            and (data == want["data"] or data == {"hash": digest})
        )


# -- automatic anchoring ---------------------------------------------------------------------
def _window(ts: Any, interval_s: float) -> int | None:
    """Which ``interval_s`` window of wall-clock time the record timestamp ``ts`` falls in."""
    try:
        return int(datetime.fromisoformat(str(ts)).timestamp() // interval_s)
    except (ValueError, TypeError, OverflowError, OSError):
        return None


RETRY_S = 60.0  # how soon after a failure an anchor is tried again (interval_s if shorter)
STALLED_S = 60.0  # an anchor that takes this long has failed (a hung mount, say)
_CHECKPOINT = -1  # in Anchoring._failed: the checkpoint itself could not be made or signed


def _on_event_loop() -> bool:
    asyncio = sys.modules.get("asyncio.events")  # not loaded: no loop, and the hook starts faster
    return asyncio is not None and asyncio._get_running_loop() is not None


class Anchoring:
    """Anchors the chain head every ``every`` records or ``interval_s`` seconds.

    Pass as ``AuditLogger(anchoring=...)``. Anchoring runs on the logging thread after the
    record is written, or on a thread of its own if that thread runs an event loop, which must
    not wait for an upload. ``background``: a due anchor never runs on the logging thread (for
    a process that anchors at its exit, as the gateway does). A failed anchor is logged and
    counted (``failures``), never raised: the record is already on disk and the agent goes on.
    ``failing``, ``unanchored_s`` (the anchor furthest behind) and ``uncovered_s`` (no stored
    checkpoint at all) say how it stands. A process with a health check calls ``anchor`` when
    ``retry_due()``, so an idle log is anchored and retried too (the gateway's /readyz and
    /metrics do).
    """

    background = False

    def __init__(
        self,
        anchors: Iterable[Anchor],
        *,
        signing_key: Any = None,  # PEM bytes, key spec or agentsec.keys.KeyRing
        every: int = 1000,
        interval_s: float = 300.0,
        monotonic: Callable[[], float] = time.monotonic,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.anchors = list(anchors)
        if not self.anchors:
            raise ValueError("Anchoring needs at least one anchor")
        if all(isinstance(a, RekorAnchor) for a in self.anchors):
            # Rekor keeps only each checkpoint's SHA-256: `audit verify --checkpoint` needs the
            # checkpoints themselves, so Rekor alone left nothing to verify a log against.
            raise ValueError(
                "Rekor stores only a hash of each checkpoint: also anchor to S3 or a WORM "
                "directory, which keep the checkpoints `audit verify --checkpoint` reads"
            )
        if every < 1 or not 0 < interval_s < math.inf:  # NaN never anchored on time
            raise ValueError("every and interval_s must be positive")
        if signing_key is not None:
            sign_checkpoint({"seq": -1, "hash": ""}, signing_key)  # fail now on a bad key
        self.signing_key = signing_key
        self.every, self.interval_s = every, interval_s
        self._monotonic = monotonic
        self._clock = clock or (lambda: datetime.now(UTC))
        self._cadence = threading.Lock()  # held by anchor(), taken before its turn
        self._lock = threading.Lock()  # guards the fields below; never held during an upload
        self._since = 0
        self._last_at = monotonic()
        self._fresh = True
        # Turns to put on the anchors that work (_begin, _end), one at a time and numbered
        self._turn = threading.Condition(self._lock)
        self._begun = self._done = 0
        self._started: float | None = None  # when the turn in progress began
        self._handed: set[str] = set()  # the kinds of work a thread of _later does now
        self._block = (0, -1)  # _begun and _seen when the last block came
        # Of the last block no anchor covers: its chain head (weakly held) and replica id
        self._pending: tuple[Callable[[], Any], str | None] = (lambda: None, None)
        # By position in ``anchors``: the last checkpoint it took, and its last put
        self._stored: dict[int, dict[str, Any]] = {}
        self._puts: dict[int, threading.Thread] = {}
        # By position: class name and error type of what failed when it was last tried
        self._failed: dict[int, tuple[str, str]] = {}
        self._seen = -1  # the last seq logged
        # By position: when the first record that this anchor does not cover was logged
        self._waiting: dict[int, float] = {}
        self.failures = 0
        self.last: dict[str, Any] | None = None

    def observe(self, logger: Any, record: Mapping[str, Any], prev_ts: Any = None) -> None:
        """Count ``record`` and anchor when due. ``prev_ts``: the ts of the record before it."""
        with self._lock:
            seq = record.get("seq")
            if type(seq) is int:
                self._seen = max(self._seen, seq)
                for i in range(len(self.anchors)):
                    if seq > self._stored.get(i, {"seq": -1})["seq"]:
                        self._waiting.setdefault(i, self._monotonic())
            crossed = False
            if self._fresh:
                # A new process (the Claude Code hook runs one per tool call) starts its count
                # from the log, not from zero, or it never reached `every` or `interval_s`:
                # anchor at each multiple of `every`, and when this record is the first in a
                # new `interval_s` window after the one before it.
                self._fresh = False
                if type(seq) is int and seq >= 0:
                    self._since = seq % self.every
                now, before = (
                    _window(record.get("ts"), self.interval_s),
                    _window(prev_ts, self.interval_s),
                )
                crossed = None not in (now, before) and now != before
            self._since += 1
            due = crossed or self._due()
        if due and (self.background or _on_event_loop()):
            # Without ``background`` this record may be the last: wait for a put already running.
            wait = not self.background
            self._later("due", lambda: self.anchor(logger, wait=wait) is not None, self._due)
        elif due:
            self.anchor(logger)

    def _due(self) -> bool:
        return self._since >= self.every or self._monotonic() - self._last_at >= self._pause()

    def _later(self, kind: str, work: Callable[[], bool], again: Callable[[], bool]) -> None:
        """Do ``work`` on another thread, one for each ``kind``, and repeat it while it succeeds
        and ``again`` (called under ``_lock``) says that records logged meanwhile need it."""
        with self._lock:
            if kind in self._handed:
                return
            self._handed.add(kind)

        def run() -> None:
            while True:
                try:
                    ok = work()
                except Exception:  # noqa: BLE001 - or no later record would be anchored
                    ok = False
                    _LOG.error("audit anchoring failed", exc_info=True)
                with self._lock:
                    if not (ok and again()):
                        self._handed.discard(kind)
                        return

        # Not a daemon by default: a script that ends now still anchors what it logged. A retry
        # is one, or a dead store would keep the process from ending.
        daemon = self.background or kind == "retry"
        thread = threading.Thread(target=run, name=f"agentsec-anchor-{kind}", daemon=daemon)
        try:
            thread.start()
        except RuntimeError:  # not run() here: an event loop could wait for another's upload
            with self._lock:
                self._handed.discard(kind)
            _LOG.error("no thread to anchor the audit log: left to a later record", exc_info=True)

    def _pause(self) -> float:
        """How long to wait after an attempt: less while an anchor fails."""
        return min(self.interval_s, RETRY_S) if self._failed else self.interval_s

    @property
    def failed(self) -> tuple[tuple[str, str], ...]:
        """(class name, error type) of each anchor that failed when it was last tried."""
        return tuple(self._failed.values())

    @property
    def failing(self) -> bool:
        """Some anchor failed when it was last tried, or the attempt in progress has stalled."""
        return bool(self._failed) or self._stalled()

    def _stalled(self) -> bool:
        started = self._started
        return started is not None and self._monotonic() - started > STALLED_S

    @property
    def unanchored_s(self) -> float:
        """Seconds since the first record that not every anchor covers yet; 0 if there is none."""
        with self._lock:
            now = self._monotonic()
            return max((now - at for at in self._waiting.values()), default=0.0)

    @property
    def uncovered_s(self) -> float:
        """Seconds since the first record that no stored checkpoint covers yet; 0 if there is
        none. One anchor is enough, but not Rekor: `audit verify --checkpoint` cannot use the
        hash it keeps."""
        with self._lock:
            now = self._monotonic()
            return min(
                now - self._waiting.get(i, now)
                for i, a in enumerate(self.anchors)
                if not isinstance(a, RekorAnchor)
            )

    def retry_due(self) -> bool:
        """Whether records wait to be anchored, or an anchor counts as failed, and it is time to
        try (sooner after a failure)."""
        with self._lock:
            if not self._waiting and not self._failed:
                return False
            return self._monotonic() - self._last_at >= self._pause()

    def anchor(self, logger: Any, *, wait: bool = False) -> dict[str, Any] | None:
        """Sign and anchor ``logger``'s chain head now. ``wait``: if another thread is anchoring,
        wait for it and anchor the head after, instead of skipping. At shutdown call it with
        ``wait=True``, or the records logged during that upload stay unanchored.

        The anchors that work come first. Those that failed are tried after that, outside the
        turn, so ``anchor_block`` does not wait for them."""
        if not self._cadence.acquire(blocking=wait):
            return None  # another thread is anchoring this head
        try:
            seen, took = self._seen, None
            if self._begin(None if wait else 0):
                try:
                    if working := self._working():
                        took = self._attempt(logger, working)
                finally:
                    self._end()
            elif not (working := self._working()):  # a block is putting on those that work
                return None
            failed = [i for i in range(len(self.anchors)) if i not in working]
            if failed:
                took = self._attempt(logger, failed) or took
            elif took is None:
                return None
            with self._lock:
                self._reset(seen)
            return took
        finally:
            self._cadence.release()

    def _reset(self, seen: int) -> None:
        """Count from ``seen``, the last seq logged before the attempt that ends now."""
        self._since = max(0, self._seen - seen)
        self._last_at = self._monotonic()

    def _begin(self, timeout: float | None, since: float = math.inf) -> bool:
        """Wait for the turn to put on the anchors that work; ``_end`` gives it back. False if it
        did not come in time, or a turn that began after number ``since`` has ended."""
        with self._turn:
            self._turn.wait_for(lambda: self._started is None or self._done > since, timeout)
            if self._started is not None or self._done > since:
                return False
            self._started = self._monotonic()
            self._begun += 1
            return True

    def _end(self) -> None:
        with self._turn:
            self._started, self._done = None, self._begun
            self._turn.notify_all()

    def _working(self) -> list[int]:
        failed = self._failed
        return [
            i for i in range(len(self.anchors)) if i not in failed and _CHECKPOINT not in failed
        ]

    def anchor_block(self, logger: Any) -> None:
        """``anchor(wait=True)`` for an enforced block, but only on the anchors that work: the
        next cadence retries the others, or every blocked request would wait out their outage.
        Waits for the turn in progress and the next one, which covers every block logged by then.
        If that leaves the block on no anchor that stores checkpoints, one thread tries again
        until it is on one, without a later record or a probe."""
        with self._lock:
            # A turn numbered above _begun reads the head after the record of this block.
            block = self._block = (self._begun, self._seen)
        if _on_event_loop():
            self._later(
                "block",
                lambda: self._anchor_block(logger, *self._block),
                lambda: self._done <= self._block[0],
            )
        else:
            self._anchor_block(logger, *block)

    def _anchor_block(self, logger: Any, since: int, seq: int) -> bool:
        ok = self._put_block(logger, since)
        if self._covers(seq):
            return ok
        pending = weakref.ref(logger._head), logger.checkpoint().get("replica_id")
        with self._lock:
            # Also for a retry that runs: the head it waited for may be gone.
            self._pending = pending
            retry = "retry" not in self._handed
        if retry:
            _LOG.error("audit block (up to seq %d) not anchored yet: trying again", seq)
            self._later("retry", self._retry, self._retry_again)
        return ok

    def _covers(self, seq: int) -> bool:
        """Whether an anchor that stores checkpoints (Rekor does not) has one for ``seq``."""
        return any(
            self._stored.get(i, {"seq": -1})["seq"] >= seq
            for i, a in enumerate(self.anchors)
            if not isinstance(a, RekorAnchor)
        )

    def _retry(self) -> bool:
        """Work for ``_later``: wait, then anchor if no other thread did."""
        time.sleep(min(self.interval_s, RETRY_S))
        with self._lock:
            ref, replica = self._pending
        head = ref()
        if head is not None and self.retry_due():
            self.anchor(SimpleNamespace(checkpoint=lambda: head.checkpoint(replica)))
        return True

    def _retry_again(self) -> bool:
        """The retry ends with the last logger on the chain, not with the one that logged the block
        (made for one request, say), or an outage would leave a thread for every dead chain."""
        return not self._covers(self._block[1]) and self._pending[0]() is not None

    def _put_block(self, logger: Any, since: int) -> bool:
        if not self._working() or self._stalled():
            return False
        if self._begin(STALLED_S, since):
            try:
                # Asked again: they may have failed while this thread waited.
                if working := self._working():
                    self._attempt(logger, working)
            finally:
                self._end()
        elif self._done <= since:
            _LOG.error("audit block not anchored yet: another upload hangs")
            return False
        return True

    def _put(self, i: int, cp: dict[str, Any], began: float, errors: dict[int, str]) -> None:
        name = type(self.anchors[i]).__name__
        try:
            self.anchors[i].put(cp)
        except Exception as exc:  # noqa: BLE001 - one down must not stop the others
            errors[i] = type(exc).__name__
            _LOG.error("audit anchor %s failed", name, exc_info=True)
        else:
            # Counted here, so also at once while another anchor hangs, and when this put ends
            # after _put_all stopped waiting for it.
            with self._lock:
                self._stored[i] = cp
                self._waiting.pop(i, None)
                if self._seen > cp["seq"]:  # logged during the upload, so not covered by it
                    self._waiting[i] = began

    def _put_all(
        self, todo: list[int], cp: dict[str, Any], began: float, hung: set[int]
    ) -> dict[int, str]:
        """Put ``cp`` on these anchors at once, each on a thread of its own: one that hangs costs
        STALLED_S once and holds up neither the others nor the exit. Returns the error types."""
        errors: dict[int, str] = {}
        deadline = time.monotonic() + STALLED_S
        for i in todo:
            if i in hung:
                continue
            self._puts[i] = threading.Thread(
                target=self._put,
                args=(i, cp, began, errors),
                name="agentsec-anchor-put",
                daemon=True,
            )
            try:
                self._puts[i].start()
            except RuntimeError as exc:  # no thread to be had
                del self._puts[i]
                errors[i] = type(exc).__name__
                _LOG.error("audit anchor %s failed", type(self.anchors[i]).__name__, exc_info=True)
        for i in todo:
            if i in self._puts and i not in hung:
                self._puts[i].join(max(0.0, deadline - time.monotonic()))
            if self._stored.get(i) is not cp and i not in errors:
                errors[i] = "TimeoutError"
                _LOG.error("audit anchor %s hangs", type(self.anchors[i]).__name__)
        return dict(errors)

    def _attempt(self, logger: Any, targets: Sequence[int]) -> dict[str, Any] | None:
        """Put the head on each of the ``targets`` (positions in ``anchors``) that does not have
        it. Two attempts may run at once only on different anchors: ``anchor_block`` on those that
        work (it has the turn), ``anchor`` on those that failed (it holds ``_cadence``)."""
        began, seen = self._monotonic(), self._seen
        cp: dict[str, Any] = {}
        todo: list[int] = []
        failed: dict[int, tuple[str, str]] = {}
        # Puts of an earlier attempt that still run. Read before _stored, which they update.
        hung = {i for i, put in list(self._puts.items()) if put.is_alive()}
        try:
            cp = logger.checkpoint()
            cp.pop("session_id", None)  # the chain is per replica, not per session
            if cp["seq"] < 0:
                self._failed = {}
                return self.last
            todo = [i for i in targets if self._stored.get(i, {}).get("seq") != cp["seq"]]
            if todo:
                cp["ts"] = self._clock().isoformat()
                if self.signing_key is not None:
                    cp = sign_checkpoint(cp, self.signing_key)
        except Exception as exc:  # noqa: BLE001 - as a failed put: the record is on disk
            todo = []
            failed[_CHECKPOINT] = ("checkpoint", type(exc).__name__)
            _LOG.error("audit checkpoint could not be made or signed", exc_info=True)
        for i, error in self._put_all(todo, cp, began, hung).items():
            failed[i] = (type(self.anchors[i]).__name__, error)
        for _ in failed:
            metrics.REGISTRY.audit_anchor_failed()
        with self._lock:
            self.failures += len(failed)
            skipped = {
                i: f for i, f in self._failed.items() if i not in targets and i != _CHECKPOINT
            }
            self._failed = skipped | failed
            # Wait a full cadence before trying again either way (no retry storm on the
            # request path), but only an anchored checkpoint counts as done: after a failure
            # the same head is anchored again, by the next cadence or at shutdown. A block
            # that skipped an anchor does not put off its retry.
            if not skipped:
                self._reset(seen)
            # Also when an anchor took this same head on an earlier attempt.
            took = [c for c in self._stored.values() if c["seq"] == cp.get("seq")]
            # A block may have anchored a later head while this attempt ran.
            if took and (self.last is None or took[0]["seq"] >= self.last["seq"]):
                self.last = took[0]
        return took[0] if took else None


# Path to the Ed25519 private PEM (encrypted: AGENTSEC_KEY_PASSPHRASE[_FILE]), or kms:/env:.
ENV_SIGNING_KEY = "AGENTSEC_AUDIT_SIGNING_KEY"
ENV_ANCHOR_DIR = "AGENTSEC_AUDIT_ANCHOR_DIR"
ENV_ANCHOR_S3 = "AGENTSEC_AUDIT_ANCHOR_S3"  # bucket or bucket/prefix/
# Days each S3 checkpoint is locked (default 400). Checkpoints only, not the log itself.
ENV_ANCHOR_S3_RETAIN_DAYS = "AGENTSEC_AUDIT_ANCHOR_S3_RETAIN_DAYS"
ENV_ANCHOR_REKOR = "AGENTSEC_AUDIT_ANCHOR_REKOR"  # Rekor base URL
ENV_ANCHOR_REKOR_PUBKEY = "AGENTSEC_AUDIT_ANCHOR_REKOR_PUBKEY"  # path to its pinned public PEM
ENV_ANCHOR_EVERY = "AGENTSEC_AUDIT_ANCHOR_EVERY"
ENV_ANCHOR_INTERVAL = "AGENTSEC_AUDIT_ANCHOR_INTERVAL_S"


def _s3_retention(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= MAX_RETAIN_DAYS:
        raise ValueError(
            f"{ENV_ANCHOR_S3_RETAIN_DAYS} must be a whole number of days from 1 to "
            f"{MAX_RETAIN_DAYS}, got {value[:40]!r}"
        )
    return int(value)


def anchoring_from_env(env: Mapping[str, str] | None = None) -> Anchoring | None:
    """The :class:`Anchoring` the ``AGENTSEC_AUDIT_ANCHOR_*`` variables describe, or None.

    One line for any component that builds an ``AuditLogger``:
    ``AuditLogger(sink, chain_key=load_chain_key(), anchoring=anchoring_from_env())``, or leave
    both out: a logger on a file reads the same variables itself.
    """
    env = os.environ if env is None else env
    signing: Any = None
    public = None
    if env.get(ENV_SIGNING_KEY):
        from agentsec.keys import KeyRing, load_private_key

        ref = env[ENV_SIGNING_KEY]
        if ref.startswith(("kms:", "env:")):
            key = load_private_key(ref, env=env)
        else:  # a path (or file:path) to a PEM, encrypted or not, only its owner can read
            key = load_private_key(_private_file(Path(ref.removeprefix("file:"))), env=env)
        signing = KeyRing(signing=key)
        public = _public_pem(key.public_key())
    anchors: list[Anchor] = []
    if env.get(ENV_ANCHOR_DIR):
        anchors.append(WormDirAnchor(env[ENV_ANCHOR_DIR]))
    if env.get(ENV_ANCHOR_S3):
        bucket, _, prefix = env[ENV_ANCHOR_S3].partition("/")
        days = _s3_retention(env.get(ENV_ANCHOR_S3_RETAIN_DAYS, "400"))
        prefix = prefix or "agentsec-anchors/"
        anchors.append(S3ObjectLockAnchor(bucket, prefix=prefix, retain_days=days))
    if env.get(ENV_ANCHOR_REKOR):
        if public is None:
            raise ValueError(f"{ENV_ANCHOR_REKOR} needs {ENV_SIGNING_KEY}")
        if not env.get(ENV_ANCHOR_REKOR_PUBKEY):
            raise ValueError(f"{ENV_ANCHOR_REKOR} needs {ENV_ANCHOR_REKOR_PUBKEY}")
        log_pem = Path(env[ENV_ANCHOR_REKOR_PUBKEY]).read_bytes()
        anchors.append(RekorAnchor(public, log_public_pem=log_pem, url=env[ENV_ANCHOR_REKOR]))
    if not anchors:
        return None
    return Anchoring(
        anchors,
        signing_key=signing,
        every=int(env.get(ENV_ANCHOR_EVERY, "1000")),
        interval_s=float(env.get(ENV_ANCHOR_INTERVAL, "300")),
    )
