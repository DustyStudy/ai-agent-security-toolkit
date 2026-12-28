"""Audit CLI pieces: keyed/signed verification, key generation and OCSF export.

``register(subparsers)`` adds ``audit-keygen``, ``audit-export`` and ``audit-rotate``. ``add_verify_args`` and
``run_verify`` back ``agentsec audit verify``; ``keys_from_args`` lets ``audit summary``
read a keyed log.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from agentsec import _files
from agentsec.middleware.anchor import (
    ENV_CHAIN_KEY,
    anchoring_from_env,
    generate_chain_key,
    generate_signing_key,
    load_chain_key,
    verify_checkpoint,
)
from agentsec.middleware.audit import AuditLogger, FileSink, VerifyResult, key_id, verify_file
from agentsec.middleware.ocsf import to_ocsf

ORDER = 110


@contextlib.contextmanager
def only_writer(path: str | Path) -> Iterator[None]:
    """Be the one process that writes the audit log ``path``, or raise OSError: two would fork its
    chain. An OS lock on ``<path>.lock``, which a crash cannot leave held. ``serve``, ``pdp serve``,
    ``pdp clear-session`` and ``audit-rotate`` take it. FileSink does not: several in one process
    may share a file, and the Claude Code hook runs one process per call on one file, under its
    own lock."""
    from agentsec.integrations.claude_code import _try_lock

    log = Path(os.path.realpath(path))
    if _files.is_descriptor(path) or (log.exists() and not log.is_file()):
        yield  # /dev/stdout, a pipe: no chain to resume
        return
    _files.make_dirs(log.parent, 0o750)
    # Private: any account that can open the file can hold its lock, and keep the server down.
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(f"{log}.lock", flags | os.O_CREAT | os.O_EXCL, _files.PRIVATE)
        made = True
    except FileExistsError:
        fd = os.open(f"{log}.lock", flags)
        made = False
    try:
        # One that root makes goes to the log's owner, or it would stop a service that runs as
        # another user. Only a new one: a file found there may be a hard link to another.
        if made and sys.platform != "win32" and os.geteuid() == 0:
            owner = os.stat(log if log.exists() else log.parent)
            # Root without CAP_CHOWN (a container that drops all) may not: it keeps the file.
            with contextlib.suppress(OSError):
                os.fchown(fd, owner.st_uid, owner.st_gid)
        if not _try_lock(fd):
            raise OSError(f"another process writes the audit log {log}: give each its own file")
        yield
    finally:
        os.close(fd)


def clean(text: str, limit: int = 300) -> str:
    """Log-derived text for a terminal: no control characters, bounded."""
    return "".join(c if c.isprintable() else "?" for c in text[:limit])


def _seq(text: str) -> int:
    seq = int(text)
    if seq < 0:
        raise ValueError
    return seq


def add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--start-seq",
        type=_seq,
        metavar="N",
        help="the segments before record N were archived: the log must begin exactly at N. Needs "
        "--pubkey and a --checkpoint at or after N; the earlier records are not checked",
    )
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
    parser.add_argument(
        "--allow-unkeyed",
        action="store_true",
        help="accept a wholly unkeyed log on a host that has a first-run chain key (a log "
        "from before 1.0, or written with AGENTSEC_AUDIT_KEY=none)",
    )


def _chain_keys(args: argparse.Namespace) -> tuple[list[bytes], bool]:
    """The verify keys, and whether the only one is the first-run fallback key (which must not
    make a pre-1.0 unkeyed log fail: nobody asked for a keyed log)."""
    specs = list(getattr(args, "key", None) or [])
    if specs:
        keys = [k for k in map(load_chain_key, specs) if k is not None]
        if len(keys) != len(specs):
            # "" (an unset variable in a script) or none: dropping it would let a keyed log that
            # was stripped and rebuilt without its key pass.
            raise ValueError(
                "--key needs env:NAME, file:PATH or kms:PATH; for an unkeyed log leave it out "
                "and pass --allow-unkeyed"
            )
        return keys, False
    default = load_chain_key(os.environ.get(ENV_CHAIN_KEY) or "")  # never makes a key
    if default is not None:
        return [default], False
    if os.environ.get(ENV_CHAIN_KEY):
        return [], False  # AGENTSEC_AUDIT_KEY=none: unkeyed on purpose
    fallback = _first_run_key()
    return ([fallback], True) if fallback is not None else ([], False)


def keys_from_args(args: argparse.Namespace) -> list[bytes]:
    return _chain_keys(args)[0]


def _first_run_key() -> bytes | None:
    """The chain key 1.0 writes on first run (lane A's default path), if that file exists."""
    from agentsec.middleware import audit

    # shortcut: getattr until lane A's default_chain_key_path is merged; then call it directly.
    locate = getattr(audit, "default_chain_key_path", None)
    path = locate() if locate is not None else None
    if path is None or not Path(path).is_file():
        return None
    return load_chain_key(f"file:{path}")


def _load_checkpoint(path: str | Path) -> dict[str, Any] | None:
    try:
        cp = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError:
        return None
    return cp if isinstance(cp, dict) else None


def _load_checkpoints(path: str) -> list[dict[str, Any]] | None:
    """One checkpoint file, or every ``*.json`` anchor in a directory (one replica's anchors,
    e.g. a copy of ``<prefix>/<replica_id>/``). None if any of them is not a JSON object."""
    files = sorted(Path(path).glob("*.json")) if Path(path).is_dir() else [Path(path)]
    cps = []
    for f in files:
        cp = _load_checkpoint(f)
        if cp is None:
            return None
        cps.append(cp)
    return cps or None


def _tampered(result: VerifyResult) -> None:
    print(
        f"TAMPERED ({result.status}): {clean(result.reason)} (first bad seq: "
        f"{clean(str(result.first_bad_seq))}, {result.records_checked} valid before it)",
        file=sys.stderr,
    )


def _verify(
    args: argparse.Namespace, records: Any = None
) -> tuple[VerifyResult | int, list[dict[str, Any]]]:
    """Verify ``args.file`` under ``--key``, ``--checkpoint``, ``--pubkey``, ``--require-keyed``:
    the result, or an exit code (1 bad signature, 2 usage error), and the checkpoints."""
    checkpoints: list[dict[str, Any]] = []
    for name in ("checkpoint", "pubkey"):
        value = getattr(args, name, None)
        if value is not None and not str(value).strip():
            # Read as left out, it would let a cut log or a forged checkpoint pass.
            print(f"error: --{name} is empty (an unset variable?)", file=sys.stderr)
            return 2, checkpoints
    try:
        if getattr(args, "checkpoint", None):
            loaded = _load_checkpoints(args.checkpoint)
            if loaded is None:
                print(
                    "error: --checkpoint must be a JSON object file or a directory of them",
                    file=sys.stderr,
                )
                return 2, checkpoints
            checkpoints = loaded
            if args.pubkey:
                public = Path(args.pubkey).read_bytes()
                if not all(verify_checkpoint(cp, public) for cp in checkpoints):
                    print("FAIL: checkpoint signature is missing or invalid", file=sys.stderr)
                    return 1, checkpoints
            elif getattr(args, "start_seq", None) is not None:
                print(
                    "error: --start-seq needs --pubkey: an unsigned checkpoint proves nothing "
                    "about the records left out",
                    file=sys.stderr,
                )
                return 2, checkpoints
        elif getattr(args, "start_seq", None) is not None:
            print("error: --start-seq needs --checkpoint and --pubkey", file=sys.stderr)
            return 2, checkpoints
        elif getattr(args, "pubkey", None):
            print("error: --pubkey needs --checkpoint", file=sys.stderr)
            return 2, checkpoints
        keys, fallback_only = _chain_keys(args)
        # A keyed checkpoint over an unkeyed log: the chain was stripped and rebuilt.
        keyed_cp = any("key_id" in cp for cp in checkpoints)
        explicit_key = bool(keys) and not fallback_only
        result = verify_file(
            args.file,
            records,
            checkpoint=checkpoints,
            keys=keys,
            require_keyed=bool(getattr(args, "require_keyed", False) or keyed_cp or explicit_key),
            start_seq=getattr(args, "start_seq", None),
        )
        if (
            fallback_only
            and result.ok
            and result.status == "unkeyed"
            and result.records_checked
            and not getattr(args, "allow_unkeyed", False)
        ):
            # This host keys its logs, so a wholly unkeyed one may be a keyed log rewritten by
            # someone without the key. Nothing in the file can tell the two apart.
            result = VerifyResult(
                False,
                result.records_checked,
                None,
                "no keyed records: written before 1.0, or rewritten without the key (the two "
                "look the same); if this log predates 1.0, rerun with --allow-unkeyed",
                "unkeyed",
            )
    except (OSError, ValueError) as exc:
        print(f"error: {clean(str(exc))}", file=sys.stderr)
        return 2, checkpoints
    return result, checkpoints


verify = _verify


def failed(result: VerifyResult) -> int | None:
    """The exit code for a failed verification (2: no key, or no checkpoint it needs; 1: tampered),
    after printing why; None when it passed. Shared by verify, summary and export."""
    if result.status == "key_required":
        print(f"error: {clean(result.reason)}; pass --key", file=sys.stderr)
        return 2
    if result.status == "checkpoint_required":
        print(f"error: {clean(result.reason)}: give --start-seq a later anchor", file=sys.stderr)
        return 2
    if not result.ok:
        _tampered(result)
        return 1
    return None


def warn_unkeyed(file: Any) -> None:
    print(
        f"warning: {clean(str(file))} is unkeyed (written before 1.0 or with "
        "AGENTSEC_AUDIT_KEY=none): anyone with write access could have rebuilt it",
        file=sys.stderr,
    )


def note_start(args: argparse.Namespace, out: IO[str] | None = None) -> None:
    """Say which records ``--start-seq`` left out (they were archived), if any."""
    if start := getattr(args, "start_seq", None):
        print(f"NOT CHECKED: records 0 to {start - 1} (before --start-seq)", file=out)


def run_verify(args: argparse.Namespace) -> int:
    """``agentsec audit verify``: 0 intact, 1 tampered/truncated/policy fail, 2 usage error."""
    result, checkpoints = _verify(args)
    if isinstance(result, int):
        return result
    code = failed(result)
    if code is not None:
        return code
    if not result.records_checked and not args.allow_empty:
        print("FAIL: no records to verify; pass --allow-empty if expected", file=sys.stderr)
        return 2
    print(f"OK: {result.records_checked} record(s), chain intact ({result.status})")
    start = getattr(args, "start_seq", None) or 0
    note_start(args)
    if result.status == "unkeyed":
        warn_unkeyed(args.file)
    checkpoints = [cp for cp in checkpoints if int(cp["seq"]) >= start - 1]  # those checked
    if checkpoints:
        # A signature proves who made a checkpoint, not that it is the newest: an older one
        # replayed hides a cut tail. Pass the whole anchor directory, so every anchor is checked.
        newest = max(checkpoints, key=lambda cp: int(cp["seq"]))
        tail = start + result.records_checked - 1 - int(newest["seq"])
        print(
            f"anchored through seq {newest['seq']} ({clean(str(newest.get('ts', '?')))}); "
            f"{tail} record(s) after it are not anchored ({len(checkpoints)} anchor(s) checked)."
        )
    return 0


def _write_private(path: Path, data: bytes) -> None:
    # Created 0600 and never over an existing file: a key is not silently replaced.
    with _files.open_write(path, 0o600, exclusive=True, binary=True) as fh:
        fh.write(data)


def cmd_keygen(args: argparse.Namespace) -> int:
    try:
        if args.kind == "chain":
            _write_private(Path(args.out), (generate_chain_key() + "\n").encode())
            print(f"wrote chain key {args.out}; set AGENTSEC_AUDIT_KEY=file:{args.out}")
        else:
            private, public = generate_signing_key()
            pub = _files.create_key_pair(args.out, private, public)
            print(f"wrote {args.out} (keep on the agent host) and {pub} (verifiers)")
    except FileExistsError as exc:
        print(f"error: {exc.filename} exists; not overwriting a key", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    """Print the log as OCSF JSON lines in the same pass that verifies it: a record is printed
    only once the verifier has accepted it (it asks for the next one, or finishes OK), so a
    file swapped between two reads cannot be exported as verified. On failure the records
    before the bad one are out, and the exit code is 1. With ``--checkpoint`` nothing is printed
    until every anchor has matched: a rewritten log fails only at its first anchor, after the
    records before it were read, so they are held in a spool file until then."""
    pending: list[Any] = []
    spool = tempfile.SpooledTemporaryFile(max_size=8 << 20, mode="w+", encoding="utf-8")
    out = spool if getattr(args, "checkpoint", None) else sys.stdout

    def emit() -> None:
        for rec in pending:
            line = json.dumps(to_ocsf(rec), sort_keys=True, separators=(",", ":"), default=str)
            out.write(line + "\n")
        pending.clear()

    def gate(records: Any) -> Any:
        for rec in records:
            emit()  # the verifier asked for another record: the previous one passed
            pending.append(rec)
            yield rec

    with spool:
        result, _ = _verify(args, gate)
        if isinstance(result, int):
            return result
        code = failed(result)
        if code is not None:
            return code
        emit()
        if out is spool:
            spool.seek(0)
            shutil.copyfileobj(spool, sys.stdout)
    note_start(args, sys.stderr)
    if result.status == "unkeyed" and result.records_checked:
        warn_unkeyed(args.file)
    return 0


def cmd_rotate(args: argparse.Namespace) -> int:
    with contextlib.ExitStack() as held:
        if Path(args.file).is_file():  # else no log to rotate, which _rotate reports
            try:
                held.enter_context(only_writer(args.file))
            except OSError as exc:
                print(f"error: {clean(str(exc))}", file=sys.stderr)
                return 2
        return _rotate(args)


def _rotate(args: argparse.Namespace) -> int:
    """Append a signed key rotation record to a stopped agent's keyed log (one writer per file),
    after the whole log verifies under the given keys. Anchored as the agent would anchor it
    (``AGENTSEC_AUDIT_ANCHOR_*``); exit 1 if that anchor fails."""
    try:
        keys = keys_from_args(args)
        new = load_chain_key(args.new_key)
        if not keys or new is None:
            print("error: --key and --new-key are required", file=sys.stderr)
            return 2
        result = verify_file(args.file, keys=keys, require_keyed=True)
        if not result.ok:
            print("error: not rotating a log that does not verify", file=sys.stderr)
            return failed(result) or 1
        sink = FileSink(args.file)
        last = sink.last_record() or {}
        current = next((k for k in keys if key_id(k) == last.get("key_id")), None)
        if current is None:
            print("error: no given key is the log's current key", file=sys.stderr)
            return 2
        anchoring = anchoring_from_env()
        if anchoring is None and not args.no_anchor:
            # Until a checkpoint past the rotation exists, the old key's holder can cut the log
            # there and go on under the old key: refuse before writing anything.
            print(
                "error: no anchoring configured (AGENTSEC_AUDIT_ANCHOR_*): set the agent's "
                "anchoring variables so the rotation is anchored, or pass --no-anchor",
                file=sys.stderr,
            )
            return 1
        logger = AuditLogger(sink, actor="agentsec-cli", chain_key=current, anchoring=anchoring)
        rec = logger.rotate_key(new)
    except (OSError, ValueError) as exc:
        print(f"error: {clean(str(exc))}", file=sys.stderr)
        return 2
    print(f"rotated at seq {rec['seq']}: key_id {rec['rotation']['from']} -> {rec['key_id']}")
    anchored = logger.anchoring.last if logger.anchoring is not None else None
    if logger.anchoring is not None and (anchored is None or anchored["seq"] < rec["seq"]):
        print("FAIL: the rotation is written but not anchored; anchor it", file=sys.stderr)
        return 1
    return 0


def register(subparsers: Any) -> None:
    kg = subparsers.add_parser(
        "audit-keygen", help="Create an audit chain key or an Ed25519 checkpoint signing key."
    )
    kg.add_argument("kind", choices=["chain", "signing"])
    kg.add_argument(
        "out", help="file to create (mode 0600; neither it nor its .pub is ever overwritten)"
    )
    kg.set_defaults(func=cmd_keygen)

    ex = subparsers.add_parser(
        "audit-export", help="Verify an audit log, then print it as OCSF JSON lines."
    )
    ex.add_argument("file")
    ex.add_argument("--format", choices=["ocsf"], default="ocsf")
    ex.add_argument(
        "--checkpoint",
        help="anchor file or directory, as for `audit verify`; a log that does not hold every "
        "anchored record exits 1",
    )
    add_verify_args(ex)
    ex.set_defaults(func=cmd_export)

    rot = subparsers.add_parser(
        "audit-rotate",
        help="Rotate a keyed audit log's chain key: the old key signs the new one (agent stopped).",
    )
    rot.add_argument("file")
    rot.add_argument(
        "--key",
        action="append",
        required=True,
        metavar="SPEC",
        help="current chain key (repeat with the keys from before earlier rotations)",
    )
    rot.add_argument("--new-key", required=True, metavar="SPEC", help="new chain key")
    rot.add_argument(
        "--no-anchor",
        action="store_true",
        help="rotate without anchoring variables set (default: refuse, exit 1); the rotation "
        "is then unanchored until the agent's next anchor",
    )
    rot.set_defaults(func=cmd_rotate)
