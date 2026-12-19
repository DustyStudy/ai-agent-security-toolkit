"""Audit CLI pieces: keyed/signed verification, key generation and OCSF export.

``register(subparsers)`` adds ``audit-keygen`` and ``audit-export``. ``add_verify_args`` and
``run_verify`` back ``agentsec audit verify``; ``keys_from_args`` lets ``audit summary``
read a keyed log.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from agentsec.middleware.anchor import (
    generate_chain_key,
    generate_signing_key,
    load_chain_key,
    verify_checkpoint,
)
from agentsec.middleware.audit import VerifyResult, verify_file
from agentsec.middleware.ocsf import to_ocsf


def clean(text: str, limit: int = 300) -> str:
    """Log-derived text for a terminal: no control characters, bounded."""
    return "".join(c if c.isprintable() else "?" for c in text[:limit])


def add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--key",
        action="append",
        default=[],
        metavar="SPEC",
        help="chain key for an HMAC-keyed log: env:NAME, file:PATH or kms:PATH (repeat for "
        "keys from before a rotation; default: $AGENTSEC_AUDIT_KEY)",
    )
    parser.add_argument(
        "--pubkey",
        help="Ed25519 public key PEM: the --checkpoint must carry a valid signature by it",
    )
    parser.add_argument(
        "--require-keyed",
        action="store_true",
        help="fail an intact log whose chain is unkeyed (anyone with write access could "
        "have rebuilt it)",
    )


def keys_from_args(args: argparse.Namespace) -> list[bytes]:
    specs = list(getattr(args, "key", None) or [])
    keys = [k for k in (load_chain_key(s) for s in specs) if k is not None]
    if not specs:
        default = load_chain_key()
        if default is not None:
            keys.append(default)
    return keys


def _load_checkpoint(path: str) -> dict[str, Any] | None:
    try:
        cp = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError:
        return None
    return cp if isinstance(cp, dict) else None


def _tampered(result: VerifyResult) -> None:
    print(
        f"TAMPERED ({result.status}): {clean(result.reason)} (first bad seq: "
        f"{clean(str(result.first_bad_seq))}, {result.records_checked} valid before it)",
        file=sys.stderr,
    )


def run_verify(args: argparse.Namespace) -> int:
    """``agentsec audit verify``: 0 intact, 1 tampered/truncated/policy fail, 2 usage error."""
    checkpoint = None
    try:
        if args.checkpoint:
            checkpoint = _load_checkpoint(args.checkpoint)
            if checkpoint is None:
                print("error: --checkpoint must be a JSON object file", file=sys.stderr)
                return 2
            if args.pubkey:
                if not verify_checkpoint(checkpoint, Path(args.pubkey).read_bytes()):
                    print("FAIL: checkpoint signature is missing or invalid", file=sys.stderr)
                    return 1
        elif args.pubkey:
            print("error: --pubkey needs --checkpoint", file=sys.stderr)
            return 2
        keys = keys_from_args(args)
        result = verify_file(args.file, checkpoint=checkpoint, keys=keys)
    except (OSError, ValueError) as exc:
        print(f"error: {clean(str(exc))}", file=sys.stderr)
        return 2
    if result.status == "key_required":
        print(f"error: {clean(result.reason)}; pass --key", file=sys.stderr)
        return 2
    if not result.ok:
        _tampered(result)
        return 1
    if not result.records_checked and not args.allow_empty:
        print("FAIL: no records to verify; pass --allow-empty if expected", file=sys.stderr)
        return 2
    keyed_cp = checkpoint is not None and "key_id" in checkpoint
    if result.status != "keyed" and (args.require_keyed or keyed_cp):
        # A keyed checkpoint over an unkeyed log: the chain was stripped and rebuilt.
        why = "the checkpoint is keyed" if keyed_cp else "--require-keyed"
        print(f"FAIL: chain is unkeyed but {why}", file=sys.stderr)
        return 1
    print(f"OK: {result.records_checked} record(s), chain intact ({result.status})")
    if checkpoint is not None:
        # A signature proves who made a checkpoint, not that it is the newest: an older one
        # replayed hides a cut tail. The operator compares this with the anchor store.
        tail = result.records_checked - 1 - int(checkpoint["seq"])
        print(
            f"anchored through seq {checkpoint['seq']} ({clean(str(checkpoint.get('ts', '?')))});"
            f" {tail} record(s) after it are not anchored. Use the newest anchor."
        )
    return 0


def _write_private(path: Path, data: bytes) -> None:
    # Created 0600 and never over an existing file: a key is not silently replaced.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def cmd_keygen(args: argparse.Namespace) -> int:
    try:
        if args.kind == "chain":
            _write_private(Path(args.out), (generate_chain_key() + "\n").encode())
            print(f"wrote chain key {args.out}; set AGENTSEC_AUDIT_KEY=file:{args.out}")
        else:
            private, public = generate_signing_key()
            _write_private(Path(args.out), private)
            Path(args.out + ".pub").write_bytes(public)
            print(f"wrote {args.out} (keep on the agent host) and {args.out}.pub (verifiers)")
    except FileExistsError:
        print(f"error: {args.out} exists; not overwriting a key", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    """Print the log as OCSF JSON lines in the same pass that verifies it: a record is printed
    only once the verifier has accepted it (it asks for the next one, or finishes OK), so a
    file swapped between two reads cannot be exported as verified. On failure the records
    before the bad one are out, and the exit code is 1."""
    pending: list[Any] = []

    def emit() -> None:
        for rec in pending:
            print(json.dumps(to_ocsf(rec), sort_keys=True, separators=(",", ":"), default=str))
        pending.clear()

    def gate(records: Any) -> Any:
        for rec in records:
            emit()  # the verifier asked for another record: the previous one passed
            pending.append(rec)
            yield rec

    try:
        result = verify_file(args.file, gate, keys=keys_from_args(args))
    except (OSError, ValueError) as exc:
        print(f"error: {clean(str(exc))}", file=sys.stderr)
        return 2
    if not result.ok:
        _tampered(result)
        return 1
    emit()
    return 0


def register(subparsers: Any) -> None:
    kg = subparsers.add_parser(
        "audit-keygen", help="Create an audit chain key or an Ed25519 checkpoint signing key."
    )
    kg.add_argument("kind", choices=["chain", "signing"])
    kg.add_argument("out", help="file to create (mode 0600; never overwritten)")
    kg.set_defaults(func=cmd_keygen)

    ex = subparsers.add_parser(
        "audit-export", help="Verify an audit log, then print it as OCSF JSON lines."
    )
    ex.add_argument("file")
    ex.add_argument("--format", choices=["ocsf"], default="ocsf")
    ex.add_argument("--key", action="append", default=[], metavar="SPEC")
    ex.set_defaults(func=cmd_export)
