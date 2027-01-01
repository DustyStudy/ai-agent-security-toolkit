"""Tamper-evident audit logging for agent activity.

Each record carries ``prev_hash`` and ``hash`` (SHA-256 over the canonical JSON
of the record plus the previous hash), forming a chain. Editing or deleting a
record in the middle of the log breaks verification from that point onward.

With ``chain_key`` the hash is HMAC-SHA256 under that key (records carry ``alg`` and
``key_id``), so someone with write access to the file but not the key cannot rebuild the
chain. Without it anyone can recompute it; such logs still verify and are reported
``unkeyed``. Neither form detects truncation of the tail on its own: anchor signed
checkpoints where the agent host cannot write (``anchoring``, see
:mod:`agentsec.middleware.anchor`) and verify against all of them.
"""

from __future__ import annotations

import bisect
import contextlib
import copy
import errno
import functools
import hashlib
import hmac
import itertools
import json
import logging
import math
import os
import re
import shutil
import stat
import sys
import threading
import time
import uuid
import weakref
from collections import deque
from collections.abc import (
    Callable,
    ItemsView,
    Iterable,
    Iterator,
    KeysView,
    Mapping,
    Sequence,
    ValuesView,
)
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Protocol, TextIO, TypeVar

from agentsec import _files, metrics
from agentsec.middleware.redact import (
    CREDENTIAL_LABEL as _CREDENTIAL_LABEL,
)
from agentsec.middleware.redact import (
    DEFAULT_MAX_SCAN_CHARS,
    _folded,
    find_sensitive,
    fold,
    redact_text,
)
from agentsec.middleware.redact import (
    EMAIL as _EMAIL,
)
from agentsec.middleware.redact import (
    Rule as _Rule,
)
from agentsec.middleware.redact.fold import _FOLD_RUN, INLINE_TAG, TAG_RUN, _scan_fold_char
from agentsec.middleware.redact.formats import _URL_QUOTE, HERE_STRING_OP, HEREDOC_OP, HEREDOC_WORD
from agentsec.middleware.redact.fragments import _ESC_QUOTE
from agentsec.middleware.redact.rules_context import _READ, _READ_HEREDOC
from agentsec.middleware.redact.scan import _join_runs
from agentsec.middleware.redact.views import _ESC, _PCT, _esc_char
from agentsec.types import REASON_CODE, ranked_by_data

_LOG = logging.getLogger("agentsec.audit")
_T = TypeVar("_T")

GENESIS_HASH = "0" * 64
HMAC_ALG = "hmac-sha256"
MIN_CHAIN_KEY_BYTES = 32
# Optional top-level record fields (shared interface 5). Callers pass them to log() as
# ``fields=``; they are covered by the hash like everything else.
# ``remediation`` too, so ``Outcome.to_dict()`` (agentsec.types) can be passed as is.
RECORD_FIELDS = (
    "reason_code",
    "action",
    "risk",
    "would_block",
    "remediation",
    "agent_id",
    "replica_id",
)
_ACTIONS = frozenset({"allow", "log", "ask", "block"})
_REPLICA_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")  # agreed with the gateway (L1)
# reason_code, remediation, agent_id: longer text is cut and its SHA-256 kept, like a data key.
TOP_FIELD_CHARS = 512
# A string is cut to its kept length plus this many chars before it is redacted: the rest is
# dropped from the record anyway, and a secret across the kept length is still read whole,
# unless it is longer than this: _kept ends the kept part before such a one.
REDACT_LOOKAHEAD = 4096
# Chars redacted per record (keys, values and argv lines). Redaction CPU grows with chars, so
# a char budget bounds it where a field count would not (256 fields of 8k chars is 2M). Past
# it a value is RECORD_CAP_MARKER, and one marker stands for the rest of its list or object:
# dropped, never written unredacted.
MAX_RECORD_CHARS = 1 << 20
# What costs CPU whatever its length is charged as chars too: each list item or dict entry, and
# each run of the text rules on a label (two for a name not seen lately, about 0.3 ms).
ITEM_CHARS = 32
PROBE_CHARS = 192
# Each word that may be a label (_LABEL_HINT), for every time the rules read its text:
# text dense with labels costs some 10 times what plain text of its length does.
HINT_CHARS = 32
RECORD_CAP_MARKER = "[TRUNCATED:record_cap]"
_RECORD = threading.local()  # .budget: chars left to redact in the record this thread builds
# A keyed chain changes keys only through this record: written under the new key, it carries
# ``rotation`` = {from, to, sig}, where sig is the old key's HMAC over the new key_id, bound to
# the record's seq and prev_hash (see rotation_sig).
KEY_ROTATION = "audit_key_rotation"

# Event type names. Free-form strings are allowed; these are the ones the
# built-in middleware emits.
PROMPT = "prompt"
UNTRUSTED_INPUT = "untrusted_input"
INJECTION_SIGNAL = "injection_signal"
MODEL_OUTPUT = "model_output"
TOOL_REQUEST = "tool_request"
TOOL_DECISION = "tool_decision"
TOOL_RESULT = "tool_result"
APPROVAL = "approval"
VALIDATION = "validation"
ERROR = "error"
DLP_MATCH = "dlp_match"


class AuditSink(Protocol):
    def write(self, record: dict[str, Any]) -> None: ...

    def last_record(self) -> dict[str, Any] | None: ...


class MemorySink:
    """Keeps records in a list. Useful in tests and for the fuzzer."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def write(self, record: dict[str, Any]) -> None:
        self.records.append(record)

    def last_record(self) -> dict[str, Any] | None:
        return self.records[-1] if self.records else None


class StreamSink:
    """Writes JSON lines to a text stream (stdout by default)."""

    def __init__(self, stream: IO[str] | None = None) -> None:
        self._stream = stream or sys.stdout
        self._last: dict[str, Any] | None = None

    def write(self, record: dict[str, Any]) -> None:
        self._stream.write(json.dumps(record, sort_keys=True) + "\n")
        self._stream.flush()
        self._last = record

    def last_record(self) -> dict[str, Any] | None:
        return self._last


ENV_MAX_BYTES = "AGENTSEC_AUDIT_MAX_BYTES"
ENV_MAX_TOTAL_BYTES = "AGENTSEC_AUDIT_MAX_TOTAL_BYTES"
MIN_LIMIT_BYTES = 1 << 16  # a smaller limit is a wrong unit ("256"): one file per record
MIN_FREE_BYTES = 16 << 20  # free space under which check_writable() fails, before writes do
# The early warning (NIST SP 800-53 AU-5(1)), before the reserve or the total cap is reached.
LOW_FREE_BYTES = 128 << 20
LOW_TOTAL_SHARE = 0.8
MIN_ROOM_BYTES = 1 << 16  # as MIN_FREE_BYTES, under the total cap (a tenth of a smaller one)
SPACE_CHECK_S = 10.0
ROTATE_RETRY_S = 1.0


def size_limits(
    max_bytes: int | None = None, max_total_bytes: int | None = None
) -> tuple[int | None, int | None]:
    """An audit file's limits, from the environment where not given. ValueError for a bad one:
    a limit misread as no limit would let the log fill the disk."""

    def limit(value: Any, env: str, key: str) -> int | None:
        if value is None:
            value = os.environ.get(env, "").strip()
            if not value:
                return None
            if value.isascii() and value.isdigit() and len(value) <= 18:
                value = int(value)
        if type(value) is not int or value < MIN_LIMIT_BYTES:
            raise ValueError(
                f"{env} (gateway: audit.{key}) must be a whole number of bytes, "
                f"{MIN_LIMIT_BYTES} or more, not {str(value)[:40]!r}"
            )
        return value

    return (
        limit(max_bytes, ENV_MAX_BYTES, "max_bytes"),
        limit(max_total_bytes, ENV_MAX_TOTAL_BYTES, "max_total_bytes"),
    )


@dataclass
class _Space:
    """The room left for one audit file. Shared by every sink on it in this process, so that a
    sink made per call neither looks at the disk each time nor repeats a warning."""

    closed: int = 0  # bytes in closed segments
    unseen: int = 0  # bytes written since the last look at the disk
    look_at: float = 0.0  # when to look again (monotonic)
    low: bool = False
    rotate_at: float = 0.0  # no rotation before this: the last one was refused
    to_create: str | None = None  # a rotation renamed the file; its successor's path
    lock: threading.Lock = field(default_factory=threading.Lock)  # held for each file access


_ROOM: dict[str, _Space] = {}


def _segments(path: str | Path) -> list[tuple[Path, os.stat_result]]:
    """The closed files of the log at ``path``, oldest first: ``<file>.seg-<last seq>``.

    Regular files only: a planted FIFO would hang a verifier. What is left out is a gap in the
    chain, so it is reported."""
    folder, name = os.path.split(os.path.realpath(path))
    pattern = re.compile(
        re.escape(name) + r"\.seg-([0-9]{12,18})", re.IGNORECASE if os.name == "nt" else 0
    )
    found = []
    with contextlib.suppress(FileNotFoundError):
        for entry in os.listdir(folder):
            if match := pattern.fullmatch(entry):
                segment = Path(folder, entry)
                with contextlib.suppress(FileNotFoundError):  # archived since it was listed
                    info = segment.stat()
                    if stat.S_ISREG(info.st_mode):
                        found.append((int(match[1]), segment, info))
    return [(segment, info) for _, segment, info in sorted(found, key=lambda f: f[:2])]


def log_files(path: str | Path) -> list[Path]:
    """Every file of the log at ``path`` in chain order: its closed segments, then itself."""
    return [*(segment for segment, _ in _segments(path)), Path(path)]


class FileSink:
    """Appends JSON lines to a file and resumes the hash chain on restart.

    With ``max_bytes`` (``AGENTSEC_AUDIT_MAX_BYTES``) a full file is renamed to
    ``<file>.seg-<its last seq>`` and the same chain goes on in a new one. With
    ``max_total_bytes`` (``AGENTSEC_AUDIT_MAX_TOTAL_BYTES``) a record that would take all of them
    past it is refused. Nothing is ever deleted or overwritten: move closed files away to make
    room. Neither limit applies to a descriptor such as /dev/stdout."""

    def __init__(
        self,
        path: str | Path,
        *,
        fsync: bool | None = None,
        mode: int = _files.LOG,
        max_bytes: int | None = None,
        max_total_bytes: int | None = None,
    ) -> None:
        limits = size_limits(max_bytes, max_total_bytes)
        # Absolute now, so a later chdir neither moves the file nor splits its chain key.
        self.path = Path(os.path.abspath(path))
        _files.make_dirs(self.path.parent, 0o750)
        if fsync is None:  # AGENTSEC_AUDIT_FSYNC=1: every record on disk before the call returns
            fsync = os.environ.get(ENV_FSYNC, "").lower() in ("1", "true", "yes")
        self._fsync = fsync
        # An append not known to be whole: (offset, its bytes, its record's hash).
        self._torn: tuple[int, bytes, Any] | None = None
        self._mode = mode
        if _files.is_descriptor(self.path):
            limits = None, None
        self._max_bytes, self._max_total_bytes = limits
        self._space = _ROOM.setdefault(str(self.path), _Space())
        self._lock = self._space.lock
        # Create it 0640 (or ``mode``) whatever the umask: a umask-000 service otherwise made it
        # world-writable. Under the lock: not while another sink on this file rotates it.
        with self._lock:
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode))

    def write(self, record: dict[str, Any]) -> None:
        line = (_line(record) + os.linesep).encode()
        with self._lock:
            self._undo(record.get("prev_hash"))  # raises while a failed append cannot be undone
            try:
                self._create()
                if not self._append(line, record):
                    self._append(line, record, full_ok=True)
            except BaseException:
                with contextlib.suppress(OSError):  # the next write tries again
                    self._undo()
                raise
            self._torn = None

    def _append(self, line: bytes, record: dict[str, Any], *, full_ok: bool = False) -> bool:
        """Append ``line``; False (nothing written) after closing a full file instead."""
        # Unbuffered: a buffer would be flushed again on close, after the undo.
        with self.path.open("ab", buffering=0) as fh:
            size, full = 0, False
            if fh.seekable():  # a pipe (a container's stdout) has nothing to undo or to limit
                size = fh.seek(0, os.SEEK_END)
                self._check_room(size, len(line))
                full = not full_ok and self._full(size, len(line), record)
                if not full:
                    self._torn = (size, line, record.get("hash"))
            if not full:
                done = 0
                while done < len(line):  # a raw write may be short (a full disk, a quota)
                    done += fh.write(line[done:])
                if self._fsync:
                    os.fsync(fh.fileno())
                return True
            # On disk before a later record is: a crash must not leave a gap between them.
            os.fsync(fh.fileno())
        self._rotate(size, len(line), record)  # closed first: Windows cannot rename an open file
        return False

    def _full(self, size: int, need: int, record: dict[str, Any]) -> bool:
        limit = self._max_bytes
        if limit is None or size + need <= limit or not (size and record["seq"]):
            return False  # nothing in it to close (no record before seq 0)
        return size + need > 2 * limit or time.monotonic() >= self._space.rotate_at

    def _rotate(self, size: int, need: int, record: dict[str, Any]) -> None:
        """Rename the full file to ``<file>.seg-<its last seq>`` and start its successor. A
        refused rename (Windows: a reader has the file open) is retried while appends go on, up
        to twice the limit; from there the record is refused."""
        limit, space = self._max_bytes, self._space
        real = os.path.realpath(self.path)  # not the link: its target is the log
        target = f"{real}.seg-{record['seq'] - 1:012d}"
        claimed = False
        try:
            if os.name == "posix":
                # rename replaces what is there, so take the name first. A crash before the rename
                # leaves an empty segment, which readers skip.
                os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, self._mode))
                claimed = True
            elif os.path.lexists(target):
                raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), target)
            os.rename(real, target)
        except OSError as e:
            with contextlib.suppress(OSError):
                # Still empty: a network file system can report an error for a rename it made.
                if claimed and not os.path.getsize(target):
                    os.unlink(target)
            if limit is None or size + need > 2 * limit:
                raise
            if not space.rotate_at:
                _LOG.warning(
                    "cannot close the full audit log %s (%s): still appending, up to %d bytes; "
                    "then records are refused",
                    self.path,
                    e,
                    2 * limit,
                )
            space.rotate_at = time.monotonic() + ROTATE_RETRY_S
            return
        space.to_create = real
        space.rotate_at = 0.0
        space.closed += size
        self._create()
        if os.name == "posix":  # the rename itself, on disk; some file systems refuse this
            with contextlib.suppress(OSError):
                fd = os.open(os.path.dirname(real), os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)

    def _create(self) -> None:
        """The successor of a file a rotation renamed, if it is not there yet (a full disk)."""
        space = self._space  # shared: any sink on this file may be the next to write
        if space.to_create is not None:
            # nofollow: whatever link is there now was planted after the rename.
            os.close(_files.open_fd(space.to_create, self._mode, append=True, nofollow=True))
            space.to_create = None

    def _check_room(self, size: int, need: int) -> None:
        """Refuse a record that would pass the total cap; look at the disk now and then."""
        space, cap = self._space, self._max_total_bytes
        used = space.closed + size + need
        space.unseen += need
        if (
            time.monotonic() >= space.look_at
            or space.unseen > MIN_FREE_BYTES
            or (
                cap is not None and (used > cap or (used > LOW_TOTAL_SHARE * cap and not space.low))
            )
        ):
            self._look(size + need)
            used = space.closed + size + need  # closed files may have been archived
        if cap is not None and used > cap:
            raise OSError(
                errno.ENOSPC,
                f"audit log would pass its total limit of {cap} bytes ({ENV_MAX_TOTAL_BYTES}); "
                "archive closed segments",
                str(self.path),
            )

    def _look(self, size: int) -> int | None:
        """Recount the closed files, warn once (log and metric) when room gets short, and return
        the free bytes (None: cannot tell). ``size`` is the active file's."""
        space, cap = self._space, self._max_total_bytes
        if cap is not None:  # first: while they cannot be counted, every write looks and is refused
            space.closed = sum(info.st_size for _, info in _segments(self.path))
        space.look_at, space.unseen = time.monotonic() + SPACE_CHECK_S, 0
        free = None
        with contextlib.suppress(OSError):
            if self.path.is_file():  # /dev/stdout is on no disk of its own
                free = shutil.disk_usage(self.path).free
        used = space.closed + size
        low = (free is not None and free < LOW_FREE_BYTES) or (
            cap is not None and used >= LOW_TOTAL_SHARE * cap
        )
        if low != space.low:
            space.low = low
            metrics.REGISTRY.audit_storage(str(self.path), low)
            if low:
                _LOG.warning(
                    "audit log %s is running out of room (free on its disk: %s bytes; used of "
                    "its total limit: %s): records are refused once there is none. Archive "
                    "closed segments or add space",
                    self.path,
                    "unknown" if free is None else free,
                    "no limit" if cap is None else f"{used} of {cap}",
                )
        return free

    def storage_low(self) -> bool:
        """Whether room for the log is getting short (the early warning), looked up now."""
        with self._lock, contextlib.suppress(OSError):
            self._look(self.path.stat().st_size)
        return self._space.low

    def _undo(self, prev_hash: Any = None) -> None:
        """Cut what a failed append left in the file. The caller was told the record was not
        written and its chain did not advance, so a record after the leftover would never verify.
        Bytes that are not that append's (the file was rotated, or repaired by another sink) and
        a record ``prev_hash`` chains onto are left alone."""
        if self._torn is None:
            return
        offset, line, written = self._torn
        with contextlib.suppress(FileNotFoundError), self.path.open("r+b") as fh:
            fh.seek(offset)
            left = fh.read(len(line) + 1)
            if left and line.startswith(left) and (prev_hash is None or prev_hash != written):
                fh.truncate(offset)
        self._torn = None

    def first_record(self) -> dict[str, Any] | None:
        """The log's first record (of its oldest file), or None (no file, empty, or not a JSON
        object)."""
        for path in log_files(self.path):
            with contextlib.suppress(FileNotFoundError), path.open("rb") as fh:
                if line := fh.readline():  # not a segment a crash left empty
                    rec = _parse(line)
                    return rec if isinstance(rec, dict) else None
        return None

    def check_writable(self) -> None:
        """Raise OSError if the file cannot be opened for append, or holds a failed append
        that cannot be undone, or its disk has under MIN_FREE_BYTES free, or its total limit
        under MIN_ROOM_BYTES, so writes are refused or soon will be (a /readyz probe, no record).
        Not by what was refused: one oversize record would keep a replica out of rotation."""
        with self._lock:
            self._create()
            if self._torn is not None:
                # Opened as _undo does, but not cut: only a write knows its prev_hash, so
                # whether another logger has resumed after the record left there.
                with contextlib.suppress(FileNotFoundError), self.path.open("r+b"):
                    pass
            with self.path.open("a", encoding="utf-8"):
                pass
            space, cap = self._space, self._max_total_bytes
            size = self.path.stat().st_size
            free = self._look(size)
            if free is not None and free < MIN_FREE_BYTES:
                raise OSError(
                    errno.ENOSPC,
                    f"the audit log's disk has {free} bytes free, under the reserve of "
                    f"{MIN_FREE_BYTES}",
                    str(self.path),
                )
            if cap is not None and space.closed + size + min(MIN_ROOM_BYTES, cap // 10) > cap:
                raise OSError(
                    errno.ENOSPC,
                    f"audit log has nearly reached its total limit of {cap} bytes "
                    f"({ENV_MAX_TOTAL_BYTES}); archive closed segments",
                    str(self.path),
                )

    @property
    def chain_key(self) -> str:
        """Identifies the file, so loggers writing to it share one chain head."""
        return os.path.normcase(os.path.realpath(self.path))

    def last_record(self) -> dict[str, Any] | None:
        with self._lock:
            path = self.path
            try:
                lines, torn_at = self._tail(path)
            except FileNotFoundError:
                lines, torn_at = [], None
            if lines and torn_at is not None and _parse(lines[-1]) is _NOT_JSON:
                # A final line with no newline that is not JSON is a write cut short by a
                # crash. Refusing here blocked every later session until someone repaired the
                # file by hand; nothing can have chained onto the fragment, so set it aside.
                self._set_aside(lines.pop(), torn_at)
                torn_at = None
            if not lines:
                closed = _segments(path)
                if not closed:
                    return None
                # Stopped between a rotation and the next record: the chain goes on from the
                # newest closed file. A new one at seq 0 would hide everything before it.
                path = closed[-1][0]
                lines, torn_at = self._tail(path)
            last = lines[-1] if lines else b""
            record = _parse(last)
            try:
                valid = _resumable(record, last) and (torn_at is None or path == self.path)
            except (ValueError, RecursionError):  # Python 3.14 reads nesting it cannot re-encode
                valid = False
            if valid and torn_at is not None:
                # The record is whole and only its newline was lost (a crash between the two):
                # finish the line, or the next append would glue onto it ("}{...").
                with self.path.open("ab") as fh:
                    fh.write(b"\n" if lines[-1].endswith(b"\r") else os.linesep.encode())
                    fh.flush()
                    if self._fsync:
                        os.fsync(fh.fileno())
                _LOG.warning("audit log %s lost its final newline; restored it", self.path)
        if not valid:
            # Appending after it would chain onto a guess, so refuse to start; fail closed
            # rather than silently fork the chain.
            raise ValueError(
                f"last line of audit log {path} is not a valid record (torn write?). "
                "Run `agentsec audit verify` on it, then repair it or start a new file (move the "
                "log and its .seg-* files away)."
            )
        return record

    @staticmethod
    def _tail(path: Path) -> tuple[list[bytes], int | None]:
        """The last two non-blank lines, and the offset of the last one if it has no newline.

        Reads backwards from the end: every hook invocation resumes the chain, and reading
        the whole of a growing log each time made every call slower than the one before.
        """
        block = 1 << 16
        with path.open("rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            while True:
                start = max(0, size - block)
                fh.seek(start)
                parts = fh.read().split(b"\n")
                if start:
                    parts = parts[1:]  # may begin mid-line
                lines = [p for p in parts if p.strip()]
                if start == 0 or len(lines) >= 2:
                    break
                block *= 2
        unterminated = bool(parts and parts[-1].strip())
        return lines[-2:], size - len(parts[-1]) if unterminated else None

    def _set_aside(self, fragment: bytes, offset: int) -> None:
        aside = self.path.with_name(f"{self.path.name}.torn-{datetime.now(UTC):%Y%m%dT%H%M%S%fZ}")
        # Copy first, then cut: a crash between the two leaves the fragment in both places.
        with _files.open_write(aside, _files.LOG, exclusive=True, binary=True) as out:
            out.write(fragment)
            out.flush()
            os.fsync(out.fileno())
        os.truncate(self.path, offset)
        _LOG.warning(
            "audit log %s ended in a torn write (%d bytes); moved it to %s and resumed from "
            "the last complete record",
            self.path,
            len(fragment),
            aside,
        )


_NOT_JSON = object()


def _resumable(record: Any, last: bytes) -> bool:
    """Whether ``record`` (the log's last line, parsed) is a whole record to chain onto."""
    return (
        isinstance(record, dict)
        and type(record.get("seq")) is int
        and isinstance(record.get("hash"), str)
        and (
            # A keyed record needs the key, which the logger checks on resume.
            _keyed(record)
            or compute_hash({k: v for k, v in record.items() if k != "hash"}) == record["hash"]
        )
        # Text-mode appends end lines in \r\n on Windows.
        and last.removesuffix(b"\r") == _line(record).encode()
    )


def _line(record: dict[str, Any]) -> str:
    """The exact text FileSink writes for ``record``, without the newline."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"))


def _parse(line: bytes) -> Any:
    """The JSON value on ``line``, or ``_NOT_JSON``."""
    try:
        return json.loads(line.decode("utf-8", "replace"))
    except (ValueError, RecursionError):  # bad JSON, an int too long, nesting too deep
        return _NOT_JSON


class CallbackSink:
    """Forwards each record to a function, e.g. a CloudWatch/SIEM shipper."""

    def __init__(self, fn: Callable[[dict[str, Any]], None]) -> None:
        self._fn = fn
        self._last: dict[str, Any] | None = None

    def write(self, record: dict[str, Any]) -> None:
        self._fn(record)
        self._last = record

    def last_record(self) -> dict[str, Any] | None:
        return self._last


class TeeSink:
    """Writes each record to several sinks; the first is the source of truth.

    The *primary* sink (typically a :class:`FileSink`) keeps the hash chain and is what
    ``AuditLogger`` resumes from, so its errors propagate. A failure in a *secondary* sink
    (a SIEM feed that is down) is logged to the ``agentsec.audit`` logger and does not
    interrupt the agent or the chain: raising after the primary write would leave the
    logger's sequence number behind the file.
    """

    def __init__(self, primary: AuditSink, *secondary: AuditSink) -> None:
        self._primary = primary
        self._secondary = secondary

    def write(self, record: dict[str, Any]) -> None:
        self._primary.write(record)
        for sink in self._secondary:
            try:
                sink.write(record)
            except Exception:  # noqa: BLE001 - see the class docstring
                _LOG.exception("secondary audit sink %s failed", type(sink).__name__)

    def last_record(self) -> dict[str, Any] | None:
        return self._primary.last_record()

    def first_record(self) -> dict[str, Any] | None:
        """For the check that a log which starts keyed has not been continued unkeyed."""
        first = getattr(self._primary, "first_record", None)
        return first() if first else None

    @property
    def chain_key(self) -> str | None:
        return getattr(self._primary, "chain_key", None)


class RetrySink:
    """Delivers records to a secondary sink in order, keeping the ones it could not deliver.

    ``write`` never raises. Undelivered records wait in ``backlog`` and go out, oldest first,
    on the next ``write`` or ``flush``. Past ``max_backlog`` the oldest are dropped and counted in
    ``dropped``. The backlog is in memory, so a restart loses it (the local file still has every
    record): :class:`~agentsec.middleware.siem.BackgroundSink` can resume from that file.
    """

    def __init__(
        self,
        sink: AuditSink,
        clock: Callable[[], float] = time.time,
        *,
        max_backlog: int = 100_000,
    ) -> None:
        self._sink = sink
        self._clock = clock
        self._max = max_backlog
        self.dropped = 0
        self._lock = threading.Lock()
        self._pending: deque[dict[str, Any]] = deque()
        self._last_ok = clock()

    def write(self, record: dict[str, Any]) -> None:
        with self._lock:
            if len(self._pending) >= self._max:
                self._pending.popleft()
                self.dropped += 1
            self._pending.append(record)
        self.flush()

    def flush(self) -> None:
        with self._lock:
            while self._pending:
                try:
                    self._sink.write(self._pending[0])
                except Exception:  # noqa: BLE001 - keep the record and retry on the next flush
                    _LOG.exception("secondary audit sink %s failed", type(self._sink).__name__)
                    return
                self._pending.popleft()
                self._last_ok = self._clock()

    @property
    def backlog(self) -> int:
        return len(self._pending)

    @property
    def last_delivery_age(self) -> float:
        """Seconds since the last delivery; since start-up if there has been none."""
        return self._clock() - self._last_ok

    def last_record(self) -> dict[str, Any] | None:
        return None


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


canonical = _canonical


def compute_hash(record_without_hash: dict[str, Any], key: bytes | None = None) -> str:
    """SHA-256 of the canonical record, or HMAC-SHA256 under ``key`` for a keyed chain."""
    if key is None:
        return hashlib.sha256(_canonical(record_without_hash)).hexdigest()
    return hmac.new(key, _canonical(record_without_hash), hashlib.sha256).hexdigest()


def key_id(key: bytes) -> str:
    """Names a chain key without revealing it, so a verifier can pick the key after rotation."""
    return hmac.new(key, b"agentsec-audit-key-id", hashlib.sha256).hexdigest()[:16]


def _keyed(record: Mapping[str, Any]) -> bool:
    return "alg" in record or "key_id" in record


def rotation_sig(old_key: bytes, seq: Any, prev_hash: Any, old_kid: str, new_kid: str) -> str:
    """The old key's HMAC that hands the chain to ``new_kid`` at ``seq`` after ``prev_hash``."""
    msg = {
        "purpose": "agentsec-audit-key-rotation",
        "seq": seq,
        "prev_hash": prev_hash,
        "from": old_kid,
        "to": new_kid,
    }
    return hmac.new(old_key, _canonical(msg), hashlib.sha256).hexdigest()


# The end of a cut text that may be the start of a secret no rule matches without its end (a JWT
# needs its last part, a URL password its "@"): a run of token characters, or a URL password as
# the url_credentials rule reads one, with any character but a blank, a slash or a quote that
# closes the URL (so minified JSON after a URL is not one). The user name before it may hold
# such quotes in pairs (https://"me":...): the JSON after a URL starts with an odd one.
_RUN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~+/=%-"
_URL_CHAR = r"[^\s/@\"'<>`]|" + _URL_QUOTE
_USER_RUN = r"[^\s:/@\"'<>`]*+"
_QUOTED_USER = rf"{_USER_RUN}(?:(?:[\"'`]{_USER_RUN}[\"'`]|<{_USER_RUN}>){_USER_RUN})++"
_OPEN_URL_PASSWORD = re.compile(
    rf":(?:\\*+/){{2}}(?:{_QUOTED_USER}|(?:(?!:)(?:{_URL_CHAR}))*+):"
    rf"((?:{_URL_CHAR})*+(?:@(?:(?![?#])(?:{_URL_CHAR}))*+)*+[\"'<>`]?)\Z"
)


# A \u, \U or \x escape the cut split, with the first half of its surrogate pair if any, or a
# split terminal colour code.
_SPLIT_ESCAPE = re.compile(
    r"(?<!\\)(?:\\++u[dD][89abAB][0-9a-fA-F]{2})?\\++(?:[uU][0-9a-fA-F]{0,7}|x[0-9a-fA-F]?)?\Z"
    r"|\x1b\[[0-?]{0,64}\Z"
)


def _open_secret(text: str) -> int:
    """Where a secret that the end of ``text`` may have cut starts (its length: none), in any
    view the rules read: as written, with its escapes decoded (as _redact_escaped decodes them),
    and each of those folded."""
    found = len(text)
    level = text
    maps: list[list[int]] = []
    while True:
        end = m.start() if (m := _SPLIT_ESCAPE.search(level)) else len(level)
        head = level[:end]
        runs = [_FOLD_RUN, *_join_runs(head)]
        nul_free = head.replace("\x00", "\x01")  # a NUL does not end a token
        folds = [_folded(nul_free, _scan_fold_char, run) for run in runs]
        for view, origin in ((head, None), *folds):
            url = _OPEN_URL_PASSWORD.search(view)
            at = min(len(view.rstrip(_RUN_CHARS)), url.start(1) if url else len(view))
            if at == len(view):
                continue
            at = at if origin is None else origin[at]
            for pos in reversed(maps):  # back to where the escape that wrote it starts
                at = bisect.bisect_left(pos, at)
            found = min(found, at)
        decoded = _REPR_ESCAPE.sub(_unescape, level) if len(maps) < 3 else level
        if decoded == level:
            return found
        maps.append(_decode_map(level))
        level = decoded


# A value in quotes that a rule reads over several lines, or as a table's cell, only where its
# quote closes. How a text may write each quote (as it is, or escaped), and what holds one but
# closes nothing.
_QUOTE_FORMS = {
    "'": re.compile(r"['＇]|\\[uUx]0{0,6}27|&(?:apos|#)"),
    '"': re.compile(r"[\"＂]|\\[uUx]0{0,6}22|&(?:quot|#)"),
}
_INNER_QUOTE = re.compile(r"\"\"|''|\\.")
# What a rule may want after the closing quote: a table row's other cells (after a "#", which
# starts a comment for the other rules, those of a table with pipes), or the line's end.
# shortcut: up to 64 more cells; raise it if exports with wider rows turn up.
_VALUE_ENDS = ("," * 64 + ";" * 64 + "\t" * 64 + "#" + "|" * 64, "\n")


def _closed(raw: str) -> Iterator[tuple[str, str]]:
    """``raw`` (a cut text) as it would read if a quoted value ended at the cut (its text, what
    ends it), for each quote that may be open there: it is in ``raw`` and none closes in the last
    part. Ordinary text rarely has one, so it is not read again."""
    for quote, written in _QUOTE_FORMS.items():
        head = raw.rstrip("\\" + quote)  # the cut may split a pair, here and before the tail
        tail = _INNER_QUOTE.sub("", head[-(REDACT_LOOKAHEAD // 2) :])[1:]
        if quote not in tail and written.search(raw) and _hinted(_LABEL_HINT, raw):
            for end in _VALUE_ENDS:
                yield head, quote + end
    words = _open_heredocs(raw)
    if words is None:
        yield "", ""  # keep nothing
    elif words:
        # A \r\n in JSON (or &#13;&#10;, %0D%0A) cut in its second half would leave a \r in a line,
        # which no rule reads.
        head = _SPLIT_REF.sub("", _SPLIT_ESCAPE.sub("", raw))
        yield head, "".join(f"\n{word}" for word in words) + "\n" + _REF_TAIL


_HEREDOC_LINES = 256  # what a heredoc rule reads up to the closing word (formats._heredoc)
# PowerShell's here-string (@" to a line that starts with "@) is one too: its word is "@.
_HERE_OPEN = r"@([\"'])[ \t]*+\r?\n"
_HEREDOC_OPEN = f"{HEREDOC_WORD}|{_HERE_OPEN}"
_HEREDOC_HINT = re.compile(_HEREDOC_OPEN)
# One under a credential name, as the rules read it. The opener is only looked at, as its word
# may be the name of the next one (password = <<secret = <<EOT).
_HEREDOC_SECRET = re.compile(
    rf"(?:{_CREDENTIAL_LABEL}{_ESC_QUOTE}(?:{HERE_STRING_OP}(?=@)|{HEREDOC_OP})|{_READ}{_CREDENTIAL_LABEL}{_READ_HEREDOC})"
    f"(?={_HEREDOC_OPEN})"
)
# A line that may be the end of one, as formats._HEREDOC reads it.
_HEREDOC_LAST = re.compile(r"(?m)^[ \t]*+(?:([A-Za-z_]\w{0,63}+)[;,)\"`\]]*+[ \t]*+\r?$|([\"']@))")
_NOT_BLANK = re.compile(r"(?m)^(?![ \t]*+\r?$)")
# A percent escape or an HTML character reference (or a double-encoded one) the cut split.
_SPLIT_REF = re.compile(r"(?:%(?:25)?[0-9A-Fa-f]?|&(?:(?i:amp);)?(?:#?\w{0,8})?)\Z")
# The rules decode these only near one (views._windows). Written after the closing words, so that
# the text up to them is read decoded, as it is when the next one is past the cut.
_REF_TAIL = "&lt;%41"


def _pct_char(m: re.Match[str]) -> str:
    return chr(int(m[0][1:], 16))


def _ref_char(m: re.Match[str]) -> str:
    return _esc_char(m) or m[0]


def _ref_views(view: str) -> Iterator[str]:
    """``view``, and it with its percent escapes, or its JSON escapes and HTML references,
    decoded once and twice, as views._pct_windows and _esc_windows decode them. The last two also
    without the inline tags that shows, as scan._tag_view reads them."""
    yield view
    if "%" in view and (once := _PCT.sub(_pct_char, view)) != view:
        yield from (once, _PCT.sub(_pct_char, once))
    if ("&" in view or "\\" in view) and (once := _ESC.sub(_ref_char, view)) != view:
        for shown in (once, _ESC.sub(_ref_char, once)):
            yield shown
            if INLINE_TAG.search(shown):
                drawn = _folded(shown, _scan_fold_char, TAG_RUN)[0]
                yield from (drawn, _ESC.sub(_ref_char, drawn))


def _open_heredocs(raw: str) -> list[str] | None:
    """The word of each heredoc (or here-string) assigned to a credential name in ``raw`` (a cut
    text) that no line after it closes: the cut may have dropped that line. In the views the
    rules read: as written, folded, without its control characters or inline HTML tags, each of
    those as _ref_views decodes it, and all that with its escapes decoded (as _redact_escaped
    decodes them). In the order to write them after ``raw``, one a line: the one with the most
    lines first, so that each comes within the lines its rule reads. None if one does not."""
    found: dict[str, int] = {}  # its lines so far
    level = raw
    for _ in range(4):
        runs = [_FOLD_RUN, *_join_runs(level)]
        folds = [_folded(level, _scan_fold_char, run)[0] for run in runs]
        shown = dict.fromkeys((level, *folds))
        for view in dict.fromkeys(v for text in shown for v in _ref_views(text)):
            # Most text has none: two cheap tests before the names are looked for.
            if _HEREDOC_HINT.search(view) is None or _LABEL_HINT.search(view) is None:
                continue
            opened = [
                (m[2], m.end(2)) if m[2] else (m[3] + "@", m.end(3))
                for m in _HEREDOC_SECRET.finditer(view)
            ]
            if not opened:
                continue
            closed = {m[1] or m[2]: m.start() for m in _HEREDOC_LAST.finditer(view)}
            lines = [m.start() for m in _NOT_BLANK.finditer(view)]  # a value starts at one
            breaks = [i for i, ch in enumerate(view) if ch == "\n"]
            for word, at in opened:
                if closed.get(word, -1) >= at:
                    continue
                first = bisect.bisect_left(lines, at)
                size = 0
                if first < len(lines):
                    size = len(breaks) - bisect.bisect_left(breaks, lines[first]) + 1
                # One more: the last line may be the start of the word. Any longer one is not
                # read to its end in a text that is not cut either.
                if size <= _HEREDOC_LINES + 1:
                    found[word] = max(size, found.get(word, 0))
        decoded = _REPR_ESCAPE.sub(_unescape, level) if "\\" in level else level
        if decoded == level:
            break
        level = decoded
    words = sorted(found, key=found.__getitem__, reverse=True)
    if any(found[word] + n > _HEREDOC_LINES for n, word in enumerate(words)):
        return None
    return words


class _RecordFullError(Exception):
    """The record's redaction budget is spent: what was being read becomes RECORD_CAP_MARKER."""


def _spend(chars: int) -> None:
    """Take ``chars`` from the record's redaction budget; raises once it is spent."""
    left = getattr(_RECORD, "budget", None)
    if left is None:  # not inside log()
        return
    _RECORD.budget = left - chars
    if left < chars:
        raise _RecordFullError


def _spend_hints(text: str) -> None:
    """Charge for the words in ``text`` that may be labels, before the rules read it. Text
    that is not ASCII is read three times: as written, folded, and stripped."""
    if getattr(_RECORD, "budget", None) is not None:
        cost = HINT_CHARS * sum(1 for _ in _LABEL_HINT.finditer(fold(text)))
        _spend(cost if text.isascii() else 3 * cost + ITEM_CHARS)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _argv_only(
    parts: Sequence[str], find: Callable[[str], Iterable[tuple[int, int, _T]]]
) -> list[tuple[int, int, _T]]:
    """Spans ``find`` reports in ``parts`` read as one command line (joined with spaces) and
    not in the part they lie in read alone: ["mysql", "--password", x] is "mysql --password x",
    where the flag's value is the next element. Past the scan limit the line is read in
    windows overlapping by half. Each part a span lies in is scanned again only when needed."""
    text = " ".join(parts)
    starts = list(itertools.accumulate((len(p) + 1 for p in parts), initial=0))
    own: dict[int, set[tuple[int, int]]] = {}
    seen: set[tuple[int, int]] = set()
    out: list[tuple[int, int, _T]] = []
    step = DEFAULT_MAX_SCAN_CHARS // 2
    for lo in range(0, max(len(text) - step, 1), step):
        for start, end, item in find(text[lo : lo + DEFAULT_MAX_SCAN_CHARS]):
            a, b = lo + start, lo + end
            i = bisect.bisect_right(starts, a) - 1
            if (a, b) in seen:
                continue
            seen.add((a, b))
            if b <= starts[i] + len(parts[i]):  # inside one part: is it the part's own?
                if i not in own:
                    own[i] = {(s, e) for s, e, _ in find(parts[i])}
                if (a - starts[i], b - starts[i]) in own[i]:
                    continue
            out.append((a, b, item))
    return out


argv_only = _argv_only


def _argv_runs(items: Sequence[Any]) -> list[list[tuple[int, str]]]:
    """Runs of two or more consecutive scalars in ``items`` that hold a string, as (index,
    text), each read as a command line: numbers as their JSON text (["-P", 3306, "--password",
    x]), bytes as latin-1 text ([b"--password", b"x"] from subprocess). None is skipped
    (["--password", None, x] is still "--password x"); anything else (a dict, a list, a bool,
    an int too long for text) ends a run."""
    runs: list[list[tuple[int, str]]] = [[]]
    for i, v in enumerate(items):
        if v is None:
            continue
        if isinstance(v, str):
            runs[-1].append((i, v))
        elif isinstance(v, bytes | bytearray | memoryview):
            runs[-1].append((i, bytes(v).decode("latin-1")))
        elif isinstance(v, int | float) and not isinstance(v, bool) and _huge(v) is v:
            runs[-1].append((i, json.dumps(v)))
        elif runs[-1]:
            runs.append([])
    return [
        r for r in runs if len(r) > 1 and any(not isinstance(items[i], int | float) for i, _ in r)
    ]


argv_runs = _argv_runs


def _unique_keys(items: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    """A dict that keeps every entry when two keys clean to the same text.

    Two emails or secrets both redact to "[REDACTED:email]": the later one gets "#2", "#3"
    (in input order), so the log loses no entry and the suffix reveals nothing.
    """
    out: dict[str, Any] = {}
    last: dict[str, int] = {}  # next suffix to try per key: N collisions stay O(N), not O(N^2)
    for key, value in items:
        unique, n = key, last.get(key, 1)
        while unique in out:
            n += 1
            unique = f"{key}#{n}"
        last[key] = n
        out[unique] = value
    return out


unique_keys = _unique_keys


class _Writer:
    """One AuditLogger and its bind() copies, which share it: alive while any of them is."""


@dataclass
class _ChainHead:
    seq: int = 0
    prev_hash: str = GENESIS_HASH
    lock: threading.Lock = field(default_factory=threading.Lock)
    # The chain key every logger on this head writes with: rotate_key() changes it for all.
    secret: bytes | None = None
    kid: str | None = None
    ts: Any = None  # the last record's ts: a new process's anchoring cadence starts from it
    sink: Any = None  # held if _HEADS knows it by id(), which must not be used again meanwhile
    # Those that hold the head to its key. What only keeps it alive (a retry of a block no anchor
    # took, the PDP between two requests) does not.
    writers: weakref.WeakSet[_Writer] = field(default_factory=weakref.WeakSet)

    def checkpoint(self, replica_id: str | None = None) -> dict[str, Any]:
        with self.lock:
            cp: dict[str, Any] = {"seq": self.seq - 1, "hash": self.prev_hash}
            kid = self.kid  # read with seq and hash: a rotation changes all three
        if replica_id is not None:
            cp["replica_id"] = replica_id
        if kid is not None:
            cp["key_id"] = kid
        return cp


# Chain heads shared by every logger on one file in this process; an entry goes away with
# its last logger. Separate *processes* appending to one file still fork the chain: give
# each process its own file.
_HEADS: weakref.WeakValueDictionary[str, _ChainHead] = weakref.WeakValueDictionary()
_HEADS_LOCK = threading.Lock()


class _Unset:
    pass


def _version(spec: str) -> str:
    """Changes when the key ``spec`` names changes: the env value's hash, the file's mtime."""
    kind, _, ref = spec.partition(":")
    if kind == "env":
        return _sha256(os.environ.get(ref, ""))
    try:
        return str(os.stat(ref).st_mtime_ns) if ref else ""
    except OSError:
        return ""


def _env_chain_key(spec: str) -> bytes | None:
    """The chain key ``AGENTSEC_AUDIT_KEY`` names, loaded again only when it changes (a ``kms:``
    key is a KMS call), so a rotated key is used by the next logger."""
    return _load_key(spec, _version(spec)) if spec else None


@functools.lru_cache(maxsize=8)
def _load_key(spec: str, version: str) -> bytes | None:
    from agentsec.middleware.anchor import load_chain_key  # imports this module

    return load_chain_key(spec)


# One Anchoring per audit file and configuration, so loggers made per request or per call on
# one file share its cadence instead of each counting from zero and never anchoring.
_ENV_ANCHORING: dict[tuple[str, tuple[tuple[str, str], ...]], Any] = {}
_ENV_ANCHORING_LOCK = threading.Lock()  # not _HEADS_LOCK: building one can call S3 or disk


def _env_anchoring(file_key: str) -> Any:
    from agentsec.middleware.anchor import anchoring_from_env  # imports this module

    signing = os.environ.get("AGENTSEC_AUDIT_SIGNING_KEY", "")
    env = tuple(
        sorted((k, v) for k, v in os.environ.items() if k.startswith("AGENTSEC_AUDIT_ANCHOR_"))
    ) + ((signing, _version("file:" + signing) if signing else ""),)  # a rotated key reloads
    with _ENV_ANCHORING_LOCK:
        if (file_key, env) not in _ENV_ANCHORING:
            _ENV_ANCHORING[file_key, env] = anchoring_from_env()
        return _ENV_ANCHORING[file_key, env]


_UNSET = _Unset()  # bind(): keep this logger's email key

ENV_STATE_DIR = "AGENTSEC_STATE_DIR"
ENV_FSYNC = "AGENTSEC_AUDIT_FSYNC"
ENV_ANCHOR_OPT_OUT = "AGENTSEC_AUDIT_ANCHOR"  # "none": no anchor on purpose, no warning
_WARNED: set[tuple[str, str]] = set()  # (what, file): each start-up warning once per process


def _warn_once(what: str, file_key: str, message: str, *args: Any) -> None:
    if (what, file_key) not in _WARNED:
        _WARNED.add((what, file_key))
        _LOG.warning(message, *args)


def default_chain_key_path() -> Path:
    """Where the chain key made on first run lives: ``$AGENTSEC_STATE_DIR``, else the user's
    state directory (``%LOCALAPPDATA%\\agentsec``, ``$XDG_STATE_HOME/agentsec`` or
    ``~/.local/state/agentsec``). Not beside the log: write access to the log should not
    mean read access to the key."""
    if os.environ.get(ENV_STATE_DIR):
        base = Path(os.environ[ENV_STATE_DIR])
    elif os.name == "nt":
        base = (
            Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "agentsec"
        )
    else:
        xdg = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
        base = Path(xdg) / "agentsec"
    return base / "audit-chain.key"


_WINDOWS_ACL = os.name == "nt"  # its own flag: tests cover the ACL path on any OS


def _restrict_windows_acl(path: Path) -> None:
    """Owner-only ACL: inheritance off, full control for the current user and nobody else."""
    import getpass
    import subprocess

    icacls = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
    try:
        subprocess.run(  # noqa: S603 - fixed program, path we created
            [icacls, str(path), "/inheritance:r", "/grant:r", f"{getpass.getuser()}:F"],
            check=True,
            capture_output=True,
            timeout=30,
        )
    except subprocess.SubprocessError as e:
        raise OSError(str(e)) from None


def default_chain_key() -> bytes | None:
    """The chain key at :func:`default_chain_key_path`, created on first run (32 random bytes,
    hex, mode 0600; an owner-only ACL on Windows)."""
    from agentsec.middleware.anchor import generate_chain_key  # imports this module

    path = default_chain_key_path()
    if not path.exists():
        # Written whole to a temp file, then linked into place (never replacing): a process
        # starting at the same time sees no key or a complete one, and the first link wins.
        tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        fd = -1
        try:
            _files.make_dirs(path.parent)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            if _WINDOWS_ACL:
                try:  # owner-only while still empty: the secret is never readable by others
                    _restrict_windows_acl(tmp)
                except OSError as e:
                    raise ValueError(
                        f"cannot set an owner-only ACL on the audit chain key {path} ({e}): "
                        f"set AGENTSEC_AUDIT_KEY=file:/path (or env:NAME, kms:PATH) to a key "
                        f"you made with `agentsec audit-keygen` and restricted yourself, or "
                        f"AGENTSEC_AUDIT_KEY=none to run unkeyed"
                    ) from None
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fd = -1
                fh.write(generate_chain_key() + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.link(tmp, path)
                created = True
            except FileExistsError:
                created = False  # another process made it first: use theirs
        except OSError as e:  # a read-only home in a container, say
            raise ValueError(
                f"cannot create the audit chain key {path} ({e.strerror or e}): set "
                f"AGENTSEC_AUDIT_KEY=file:/path (or env:NAME, kms:PATH) to a key you made with "
                f"`agentsec audit-keygen`, or {ENV_STATE_DIR} to a writable directory"
            ) from None
        finally:
            if fd >= 0:
                os.close(fd)
            # Suppressed: under a parent that is a file this raises ENOTDIR (not ENOENT), which
            # replaced the ValueError naming the settings to change.
            with contextlib.suppress(OSError):
                tmp.unlink()
        if created:
            _LOG.warning(
                "audit chain key generated at %s (back it up: verifying the log needs it)", path
            )
    spec = f"file:{path}"
    return _load_key(spec, _version(spec))


def _opted_out_of_key() -> bool:
    return (os.environ.get("AGENTSEC_AUDIT_KEY") or "").strip().lower() == "none"


def log_unkeyed_start(logger: AuditLogger, component: str) -> None:
    """At a server's start: an ``audit_chain_unkeyed`` record when ``AGENTSEC_AUDIT_KEY=none``
    left a file chain unkeyed (a downgrade, audited like the monitor profile)."""
    if _opted_out_of_key() and logger._head.secret is None:  # callers: file-backed loggers only
        logger.log(
            "audit_chain_unkeyed",
            {"action": "log"},
            component=component,
            reason="AGENTSEC_AUDIT_KEY=none",
        )


@functools.lru_cache(maxsize=256)
def _redacted_code(text: str) -> str:
    """A reason code through the built-in rules, once per code: every decision's record has one
    from a small set, and the pass costs about 95 us. The rules read nothing but the text."""
    return redact_text(text, raw=True)[0]


def _blocking(record: Mapping[str, Any]) -> bool:
    """A block or deny that was enforced: anchored at once, not at the next cadence."""
    data = record.get("data")
    data = data if isinstance(data, Mapping) else {}
    event = str(record.get("event", ""))
    action = None if ranked_by_data(event, data) else record.get("action")
    if "block" in (action, data.get("action")) or data.get("verdict") == "deny":
        return True
    return event.endswith("_blocked") and data.get("enforced") is not False


class AuditLogger:
    """Append-only, hash-chained structured logger.

    Any number of loggers in one process may write to the same :class:`FileSink` path;
    they share its chain. Several processes must not append to one file.

    Args:
        sink: Where records go.
        session_id: Correlates all records from one agent session.
        actor: Free-form identity of the agent / end user for attribution.
        redact: Scrub secrets and PII from string fields before writing.
        log_content: If False, string fields longer than ``preview_chars`` are
            replaced by their SHA-256 and length only. Use this when prompts may
            hold regulated data you do not want at rest in the log.
        keep_fields: Top-level ``data`` keys whose strings ``log_content=False`` leaves
            readable (still redacted and truncated), for decision metadata such as denial
            ``reasons`` that an analyst must be able to read. Never list a content field.
        max_field_chars: Truncation limit for any single string field. The full
            content's SHA-256 is always recorded when truncation happens.
        email_key: With ``redact``, email addresses in logged values and keys become
            ``[EMAIL:hmac-sha256:<16 hex>]`` under this key (the same value and format as a
            DLP fingerprint), so repeats correlate. Without a key they become
            ``[REDACTED:email]``: an unkeyed hash of an address is reversed by guessing it.
            The actor, session id and event name are never changed.
        detectors: DLP custom detectors (``DlpPolicy.detectors``): their matches in logged
            values and keys become ``[REDACTED:<kind>]``, like the built-in ones.
        chain_key, anchoring: HMAC chain key and :class:`~agentsec.middleware.anchor.Anchoring`.
            Left out, a logger on a file takes them from ``AGENTSEC_AUDIT_KEY`` and the
            ``AGENTSEC_AUDIT_ANCHOR_*`` variables, so every component that writes an audit file
            honours them; pass None to opt out.
    """

    def __init__(
        self,
        sink: AuditSink,
        *,
        session_id: str | None = None,
        actor: str = "agent",
        redact: bool = True,
        log_content: bool = True,
        preview_chars: int = 64,
        max_field_chars: int = 4000,
        keep_fields: Iterable[str] = (),
        clock: Callable[[], datetime] | None = None,
        email_key: bytes | None = None,
        detectors: tuple[_Rule, ...] = (),
        chain_key: bytes | None | _Unset = _UNSET,
        agent_id: str | None = None,
        replica_id: str | None = None,
        anchoring: Any = _UNSET,
    ) -> None:
        file_key = getattr(sink, "chain_key", None)
        if isinstance(chain_key, _Unset):
            spec = os.environ.get("AGENTSEC_AUDIT_KEY") or ""
            if not file_key:
                chain_key = None
            elif _opted_out_of_key():
                chain_key = None
                _warn_once(
                    "opt-out",
                    str(file_key),
                    "AUDIT CHAIN UNKEYED: AGENTSEC_AUDIT_KEY=none, so anyone who can write %s can "
                    "rewrite its history undetected. Unset it to use the default key",
                    file_key,
                )
            elif spec:
                chain_key = _env_chain_key(spec)
            else:
                last = sink.last_record()
                if last and not _keyed(last):
                    # Keying an unkeyed file in place is refused below; never fail an upgrade.
                    chain_key = None
                    _warn_once(
                        "unkeyed",
                        str(file_key),
                        "audit log %s is unkeyed (written before 1.0 or with "
                        "AGENTSEC_AUDIT_KEY=none): anyone who can write it can rebuild its "
                        "chain. Move it aside, with any .seg-* files of it, to start a keyed log",
                        file_key,
                    )
                else:
                    chain_key = default_chain_key()
        if isinstance(anchoring, _Unset):
            anchoring = _env_anchoring(str(file_key)) if file_key else None
            if file_key and anchoring is None and os.environ.get(ENV_ANCHOR_OPT_OUT) != "none":
                _warn_once(
                    "unanchored",
                    str(file_key),
                    "audit log %s is NOT ANCHORED: whoever can write it can cut off its tail "
                    "undetected. Set AGENTSEC_AUDIT_ANCHOR_DIR, _S3 or _REKOR (and "
                    "AGENTSEC_AUDIT_SIGNING_KEY), or AGENTSEC_AUDIT_ANCHOR=none to accept this",
                    file_key,
                )
        if chain_key is not None and len(chain_key) < MIN_CHAIN_KEY_BYTES:
            raise ValueError(f"chain_key must be at least {MIN_CHAIN_KEY_BYTES} bytes")
        self.agent_id = agent_id
        # One chain per replica (each writes its own file); the env var is set per pod.
        self.replica_id = replica_id or os.environ.get("AGENTSEC_REPLICA_ID") or None
        if self.replica_id is not None and not _REPLICA_ID.fullmatch(self.replica_id):
            raise ValueError("replica_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
        self.anchoring = anchoring
        self.email_key = email_key
        self.detectors = detectors
        self.sink = sink
        self.session_id = session_id or uuid.uuid4().hex
        self.actor = actor
        # Called with (logger, record) after each record is written, outside the chain lock:
        # cross-request checks (agentsec.middleware.risk) read the signals as they are logged.
        self.observer: Callable[[AuditLogger, dict[str, Any]], None] | None = None
        self._redact = redact
        self._log_content = log_content
        self._preview_chars = preview_chars
        self._max_field_chars = max_field_chars
        self._keep_fields = frozenset(keep_fields)
        self._clock = clock or (lambda: datetime.now(UTC))
        # Loggers on the same file (one per conversation, say) share one chain head, so
        # their records interleave into a single chain instead of forking it. A sink with no
        # file behind it (memory, stream, callback) is shared by object: two loggers on one
        # such sink each started at seq 0 and wrote two interleaved chains that never verify.
        # The id cannot be reused while the head lives, because the head holds the sink.
        path_key = getattr(sink, "chain_key", None)
        key = path_key or f"sink-object:{id(sink)}"
        with _HEADS_LOCK:
            head = _HEADS.get(key)
            if head is None:
                head = _ChainHead(sink=None if path_key else sink)
                _HEADS[key] = head
        with head.lock:
            new_kid = key_id(chain_key) if chain_key is not None else None
            if head.writers and head.kid != new_kid:
                # Another live logger writes this chain under another key (or none): taking
                # the head would silently re-key or un-key what that logger writes.
                raise ValueError(
                    "another logger in this process writes this audit log under a different "
                    "chain_key (or none); use the same key, or bind() that logger"
                )
            last = sink.last_record()
            if last and chain_key is None and not _keyed(last):
                first_record = getattr(sink, "first_record", None)
                first = first_record() if first_record is not None else None
                if first and _keyed(first):
                    # A keyed log whose tail (or all but its first line) was rewritten without
                    # the key: appending unkeyed would carry the downgrade on.
                    raise ValueError(
                        "audit log starts HMAC-keyed but ends unkeyed (a downgrade); run "
                        "`agentsec audit verify` on it with its key and start a new file (move the "
                        "log and its .seg-* files away)"
                    )
            if last and chain_key is not None and not _keyed(last):
                # Keying an unkeyed file in place let anyone with write access rewrite its
                # history unkeyed before the next start and have the keyed tail vouch for it.
                # 0.26 wrote these by default; 1.0 keys by default, so this is the upgrade note.
                raise ValueError(
                    f"audit log {getattr(sink, 'path', '(this sink)')} is unkeyed (written before "
                    "1.0, which keys audit logs by default) and a keyed logger will not append "
                    "to it: move it aside, with any .seg-* files of it, to start a new keyed log "
                    "(verify the old one with "
                    "`agentsec audit verify --allow-unkeyed`), or set AGENTSEC_AUDIT_KEY=none "
                    "to keep logging unkeyed. See the CHANGELOG's 1.0.0 upgrade notes."
                )
            if last and _keyed(last):
                # Resuming a keyed chain: without its key, or with another one, the next record
                # would be unverifiable or downgrade the chain, so refuse to start.
                if chain_key is None:
                    raise ValueError("audit log is HMAC-keyed: pass its chain_key to append")
                body = {k: v for k, v in last.items() if k != "hash"}
                if not hmac.compare_digest(compute_hash(body, chain_key), str(last["hash"])):
                    raise ValueError(
                        "last audit record does not verify under this chain_key (wrong key "
                        "or tampered log). Run `agentsec audit verify` on it."
                    )
            head.seq = int(last["seq"]) + 1 if last else 0
            head.prev_hash = str(last["hash"]) if last else GENESIS_HASH
            head.ts = last.get("ts") if last else None
            head.secret = chain_key
            head.kid = new_kid
            self._writer = _Writer()
            head.writers.add(self._writer)
        self._head = head

    # -- public API --------------------------------------------------------
    def log(
        self, event: str, fields: Mapping[str, Any] | None = None, /, **data: Any
    ) -> dict[str, Any]:
        """Append one record. ``fields`` (positional, so a ``data`` key can never set it): the
        optional top-level fields in ``RECORD_FIELDS`` (``reason_code``, ``action``, ``risk``,
        ``would_block``; ``agent_id`` and ``replica_id`` default to this logger's)."""
        # Cleaned before the chain lock is taken: a large record takes a second or so to redact,
        # and every other logger on this file would wait for it.
        outer = getattr(_RECORD, "budget", None)  # a value whose repr() logs: keep ours
        _RECORD.budget = MAX_RECORD_CHARS
        try:
            top = self._top_fields(fields or {})
            # Names, short fields and the tool first, then our own reasons (they quote names the
            # caller chose), so that neither those nor a large argument can use up the budget
            # and blank the verdict, action or call id beside them.
            names = {k: self._clean_data_key(k) for k in data}
            values: dict[str, Any] = {
                k: self._clean_field(k, data[k])
                for k in sorted(data, key=lambda k: _clean_order(k, data[k]))
            }
            body: dict[str, Any] = {
                "session_id": self._clean_key(self.session_id),
                "actor": self._clean_key(self.actor),
                "event": self._clean_key(event),
                "data": _unique_keys((name, values[k]) for k, name in names.items()),
                **top,
            }
        finally:
            _RECORD.budget = outer
        head = self._head
        with head.lock:
            record: dict[str, Any] = {
                "seq": head.seq,
                "ts": self._clock().isoformat(),
                **body,
                "prev_hash": head.prev_hash,
            }
            if head.secret is not None:
                record["alg"] = HMAC_ALG
                record["key_id"] = head.kid
            record["hash"] = compute_hash(record, head.secret)
            self.sink.write(record)
            head.seq += 1
            head.prev_hash = record["hash"]
            prev_ts, head.ts = head.ts, record["ts"]
        self._after(record, prev_ts)
        return record

    def _cleaned(self, key: str, value: Any) -> Any:
        """``value`` as :meth:`log` writes it under ``key``. For a caller that shortens a value
        before it logs it: redaction and the length rules have to read the whole text first."""
        outer = getattr(_RECORD, "budget", None)
        _RECORD.budget = MAX_RECORD_CHARS
        try:
            return self._clean_field(key, value)
        finally:
            _RECORD.budget = outer

    def rotate_key(self, new_key: bytes) -> dict[str, Any]:
        """Hand the chain to ``new_key``: one ``audit_key_rotation`` record, written under the new
        key, in which the current (old) key signs the new key_id. Every logger on this chain
        writes under the new key from then on. Verify across it with both keys. A logger only
        holds a key that verified the log's last record, so rotation needs the old key."""
        if len(new_key) < MIN_CHAIN_KEY_BYTES:
            raise ValueError(f"chain_key must be at least {MIN_CHAIN_KEY_BYTES} bytes")
        new_kid = key_id(new_key)
        top = self._top_fields({})
        head = self._head
        with head.lock:
            old, old_kid = head.secret, head.kid
            if old is None or old_kid is None:
                raise ValueError("audit log is unkeyed: a key rotation needs the current key")
            if head.seq == 0:
                raise ValueError("audit log is empty: start it with the new key instead")
            if hmac.compare_digest(new_kid, old_kid):
                raise ValueError("the new chain key is the current one")
            record: dict[str, Any] = {
                "seq": head.seq,
                "ts": self._clock().isoformat(),
                "session_id": self._clean_key(self.session_id),
                "actor": self._clean_key(self.actor),
                "event": KEY_ROTATION,
                "data": {},
                **top,
                "rotation": {
                    "from": old_kid,
                    "to": new_kid,
                    "sig": rotation_sig(old, head.seq, head.prev_hash, old_kid, new_kid),
                },
                "prev_hash": head.prev_hash,
                "alg": HMAC_ALG,
                "key_id": new_kid,
            }
            record["hash"] = compute_hash(record, new_key)
            self.sink.write(record)
            head.seq += 1
            head.prev_hash = record["hash"]
            head.secret, head.kid = new_key, new_kid
            prev_ts, head.ts = head.ts, record["ts"]
        self._after(record, prev_ts)
        if self.anchoring is not None:
            # Anchor the handover now: until a checkpoint past it exists, whoever holds the old
            # key can cut the log at the rotation and go on under the old key.
            cp = self.anchoring.anchor(self, wait=True)
            if cp is None or int(cp["seq"]) < record["seq"]:
                _LOG.error("audit key rotation at seq %s is not anchored yet", record["seq"])
        return record

    def _after(self, record: dict[str, Any], prev_ts: Any = None) -> None:
        if self.anchoring is not None:
            self.anchoring.observe(self, record, prev_ts=prev_ts)
            if _blocking(record):
                # Anchored now: a deny is what an intruder most wants to cut from the tail.
                if hasattr(self.anchoring, "anchor_block"):  # not every stand-in has it
                    self.anchoring.anchor_block(self)
                else:
                    self.anchoring.anchor(self, wait=True)
        if self.observer is not None:
            try:
                self.observer(self, record)
            except Exception:  # noqa: BLE001 - the record is written; the caller goes on
                _LOG.warning("audit observer failed", exc_info=True)

    def _top_fields(self, given: Mapping[str, Any]) -> dict[str, Any]:
        unknown = set(given) - set(RECORD_FIELDS)
        if unknown:
            raise ValueError(f"unknown record field(s): {sorted(map(str, unknown))}")
        merged = {"agent_id": self.agent_id, "replica_id": self.replica_id, **given}
        out: dict[str, Any] = {}
        for name in RECORD_FIELDS:
            value = merged.get(name)
            if value is None:
                continue
            if name == "risk":
                if isinstance(value, bool) or not isinstance(value, int | float):
                    raise ValueError("risk must be a number between 0 and 1")
                if not 0.0 <= float(value) <= 1.0:  # also rejects NaN
                    raise ValueError("risk must be a number between 0 and 1")
                out[name] = round(float(value), 4)
            elif name == "would_block":
                if not isinstance(value, bool):
                    raise ValueError("would_block must be a bool")
                out[name] = value
            elif name == "action":
                if value not in _ACTIONS:
                    raise ValueError(f"action must be one of {sorted(_ACTIONS)}")
                out[name] = str(value)  # an Action StrEnum is written as its plain value
            elif name == "replica_id":
                if not isinstance(value, str) or not _REPLICA_ID.fullmatch(value):
                    raise ValueError("replica_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
                out[name] = self._clean_top(value)
            else:  # reason_code, remediation, agent_id: free text from callers and plugins
                out[name] = self._clean_top(value)
        return out

    def _clean_top(self, value: Any) -> str:
        """A top-level text field, redacted as a data string is (custom detectors, emails, named
        values) and cut at TOP_FIELD_CHARS. Always a string: SIEM mappings read it as one."""
        if self._redact and not isinstance(value, str):
            try:  # structure first, as a data value: str() would drop a dict's or tuple's labels
                value = json.dumps(self._clean_item("", value, keep=True), default=str)
            except RecursionError:
                return "[REDACTED:too_deep]"
        text = _key_text(value)
        cut = len(text) > TOP_FIELD_CHARS + REDACT_LOOKAHEAD
        if cut:  # as _redact_head: the cut tail is dropped and the kept part is short of it
            text = text[: TOP_FIELD_CHARS + REDACT_LOOKAHEAD]
        raw = text
        if self._redact:
            try:
                if len(text) <= 64 and REASON_CODE.match(
                    text
                ):  # nothing in it to relabel or decode
                    text = self._redact_data(_redacted_code(text))
                else:
                    text = self._redact_escaped(_relabel_json(text))
                text = _redact_spans(text, _named_values(text))
            except RecursionError:
                return "[REDACTED:too_deep]"
            except _RecordFullError:
                return RECORD_CAP_MARKER
        if cut:
            return f"{self._kept(text, TOP_FIELD_CHARS, raw)}...sha256:{_sha256(text)}"
        if len(text) > TOP_FIELD_CHARS:
            return f"{text[:TOP_FIELD_CHARS]}...sha256:{_sha256(text)}"
        return text

    def _clean_field(self, key: str, value: Any) -> Any:
        try:
            keep = key in self._keep_fields
            if key == "reasons" and isinstance(value, list | tuple):
                # Our own sentences, one per check: each is cleaned alone. Read as a (name,
                # value) pair or an argv, "... (github_token)" erased the deny reason after it.
                return self._clean_list(value, keep)
            return self._clean_item(key, value, keep=keep)
        except RecursionError:  # nesting too deep to walk: never logged raw, never lost silently
            return "[REDACTED:too_deep]"

    def bind(
        self,
        *,
        actor: str | None = None,
        session_id: str | None = None,
        email_key: bytes | None | _Unset = _UNSET,
        detectors: tuple[_Rule, ...] | None = None,
    ) -> AuditLogger:
        """A logger with another actor, session, email key or set of custom detectors that
        appends to this logger's chain.

        Cheaper than a new ``AuditLogger`` on the same sink, which re-reads the sink's last
        record: use it for one logger per request or user in a long-running service.
        """
        bound = copy.copy(self)  # shares the sink and the chain head
        if actor is not None:
            bound.actor = actor
        if session_id is not None:
            bound.session_id = session_id
        if not isinstance(email_key, _Unset):
            bound.email_key = email_key
        if detectors is not None:
            bound.detectors = detectors
        return bound

    def checkpoint(self) -> dict[str, Any]:
        """Latest chain head. Anchor this outside the agent host's write reach
        (:mod:`agentsec.middleware.anchor` signs and anchors it automatically)."""
        replica = None if self.replica_id is None else self._clean_key(self.replica_id)
        return {**self._head.checkpoint(replica), "session_id": self._clean_key(self.session_id)}

    # -- internals ---------------------------------------------------------
    def _clean_list(self, values: Iterable[Any], keep: bool) -> list[Any]:
        """Each of ``values`` cleaned; one marker for the rest once the budget is spent."""
        out: list[Any] = []
        try:
            for v in values:
                if self._redact:
                    _spend(ITEM_CHARS)
                out.append(self._clean(v, keep))
        except _RecordFullError:
            out.append(RECORD_CAP_MARKER)
        return out

    def _clean_pairs(
        self, items: Iterable[tuple[Any, Any]], labels: Sequence[str], keep: bool
    ) -> Iterator[tuple[str, Any]]:
        """A dict's entries cleaned, as :meth:`_clean_list` does a list's items."""
        try:
            for k, v in items:
                if self._redact:
                    _spend(ITEM_CHARS)
                # Keys are redacted too: an agent can put a secret in a key as easily as a value.
                yield (
                    self._clean_data_key(k, keep),
                    self._clean_item(k, v, keep, labels if _nv_value_key(k) else ()),
                )
        except _RecordFullError:
            yield RECORD_CAP_MARKER, RECORD_CAP_MARKER

    def _clean(self, value: Any, keep: bool = False) -> Any:
        if isinstance(value, str) and type(value) is not str:
            value = str.__str__(value)  # its own methods (len, lower, isascii) may lie
        value = _huge(value)
        if isinstance(value, str):
            return self._clean_str(value, keep)
        if isinstance(value, dict):
            if self._redact and len(value) > 1 and all(type(k) is int for k in value):
                # A list stored by index ({0: "mysql", 1: "--password", 2: x}) is argv.
                value = dict(zip(value, self._argv_list(list(value.values())), strict=True))
            items = list(value.items())
            if self._redact:
                # dict(scope["headers"]) in ASGI: bytes names and values, read as text like the
                # (b"name", b"value") pairs below, so b"authorization" is the authorization key.
                items = [
                    (
                        bytes(k).decode("latin-1"),
                        bytes(v).decode("latin-1")
                        if isinstance(v, bytes | bytearray | memoryview)
                        else v,
                    )
                    if isinstance(k, bytes | bytearray | memoryview)
                    else (k, v)
                    for k, v in items
                ]
            # {"name": "DB_PASSWORD", "value": x} is the assignment DB_PASSWORD=x, as DLP reads it.
            labels = _nv_labels(items) if self._redact else []
            return _unique_keys(self._clean_pairs(items, labels, keep))
        if isinstance(value, KeysView | ValuesView | ItemsView):
            # dict views carry .mapping; collections.abc views (a Mapping subclass, ChainMap)
            # only the private _mapping.
            try:
                mapping = getattr(value, "mapping", None) or getattr(value, "_mapping", None)
                raw = (
                    dict(mapping)
                    if isinstance(value, ValuesView) and isinstance(mapping, Mapping)
                    else None
                )
            except Exception:  # noqa: BLE001 - an odd view: log it as its list
                raw = None
            if raw is not None:
                # d.values() is read under its keys, so {"password": x}.values() is still
                # redacted, and an int-keyed one as argv.
                return list(self._clean(raw, keep).values())
            value = list(value)  # d.items() as its pairs, not the text "dict_items([...])"
        if isinstance(value, tuple) and hasattr(value, "_asdict"):
            # A NamedTuple is logged as its fields, like a dataclass, so DbCreds.password is
            # read under its name rather than as a bare list item.
            try:
                fields = dict(value._asdict())
            except Exception:  # noqa: BLE001 - a tuple subclass with an odd _asdict: log it as a list
                fields = None
            if fields is not None:
                return self._clean(fields, keep)
        if self._redact and isinstance(value, list | tuple) and len(value) >= 2:
            # ASGI scope and h11/httpcore headers are (b"name", b"value") pairs: read as text.
            name, item = (
                bytes(v).decode("latin-1") if isinstance(v, bytes | bytearray | memoryview) else v
                for v in value[:2]
            )
            if isinstance(name, str) and _p_pair(name, item):
                # getopt's ('-p', pw): -p takes the password, as the argv rule reads it.
                return [
                    self._clean(name, keep),
                    "[REDACTED:cli_credential]",
                    *self._clean_list(value[2:], keep),
                ]
            if (
                isinstance(name, str)
                and item is not None
                and (_credential_key(name[-200:]) is not None or _ssn_key(name[-200:]))
                and not (isinstance(item, str) and _command_flag(name[-200:], item))
                # A list of field names (['password', 'email', 'name']), not a password
                # ('letmein'): the second item must itself read as a field name.
                and not (
                    len(value) > 2
                    and all(isinstance(v, str) and _FIELD_NAME.fullmatch(v) for v in value)
                    and (
                        all(w in _FIELD_WORDS for w in item.split("_"))
                        or _credential_key(item) is not None
                        or _ssn_key(item)
                    )
                )
            ):
                # A (name, value) pair, as in httpx/aiohttp header lists:
                # [("Authorization", "Bearer x")] is the assignment Authorization=...
                # Items after it (a third field) do not make the value any less a value.
                return [
                    self._clean(name, keep),
                    self._clean_item(name, item, keep),
                    *self._clean_list(value[2:], keep),
                ]
        if self._redact and isinstance(value, list | tuple):
            value = self._argv_list(value)
        if isinstance(value, list | tuple | set | frozenset):
            return self._clean_list(value, keep)
        if isinstance(value, float) and not math.isfinite(value):
            return repr(value)  # "nan", "inf": NaN/Infinity are not JSON other parsers accept
        if self._redact and isinstance(value, int | float) and not isinstance(value, bool):
            # DLP scans a JSON number as its decimal text, so redaction does too: a card
            # number sent as {"card": 4111111111111111} must not reach the log in clear.
            text = json.dumps(value)
            if self._redact_data(redact_text(text, raw=True)[0]) != text:
                return self._clean_str(text, keep)
        if isinstance(value, int | float | bool) or value is None:
            return value
        if hasattr(value, "model_dump") and not isinstance(value, type):
            # A pydantic model (an MCP CallToolResult, say) is logged as its data, so
            # credential keys and multi-line text are redacted like any other dict.
            # Never its repr: that keeps nested labelled values in clear. JSON mode refuses past
            # about 100 levels (a hostile MCP result can nest deeper) and an unknown field type,
            # so Python mode is tried next. A walk too deep raises RecursionError: too_deep.
            for mode in ("json", "python"):
                try:
                    data = value.model_dump(mode=mode)
                except Exception:  # noqa: S112
                    continue
                return self._clean(data, keep)
            return "[REDACTED:unserializable]"
        # repr() writes a newline as the text "\n": the key after it then has no word
        # boundary, so the rules see the repr with its escapes decoded.
        return self._clean_str(_REPR_ESCAPE.sub(_unescape, repr(value)), keep)

    def _argv_list(self, value: Sequence[Any]) -> Sequence[Any]:
        """``value`` with what each argv run in it shows as a command line redacted."""
        runs = _argv_runs(value)
        if runs:
            value = list(value)
            for run in runs:
                for (i, text), new in zip(run, self._argv([t for _, t in run]), strict=True):
                    if new != text:
                        value[i] = new
        return value

    def _argv(self, parts: Sequence[str]) -> list[str]:
        """``parts`` with what only their command line shows redacted in the parts it lies in
        (["--password", x] as argv); each part's own findings are left to its cleaning."""

        def find(text: str) -> list[tuple[int, int, str]]:
            _spend(ITEM_CHARS)  # the line, then again each part something was found in
            _spend_hints(text)
            found = find_sensitive(text, max_scan_chars=len(text), raw=True, escapes=True)
            if self.detectors:
                found += find_sensitive(
                    text, max_scan_chars=len(text), extra=self.detectors, builtin=False
                )
            return [(f.start, f.end, f.kind) for f in found] + _named_values(text, argv=True)

        # Each part is cut as _redact_head cuts it: its tail is dropped from the record. The
        # line is not cut, as the parts after a cut would be logged with their flags unread;
        # the record budget bounds it instead.
        whole, cap = parts, self._max_field_chars + REDACT_LOOKAHEAD
        parts = [p[:cap] for p in parts]
        _spend(sum(map(len, parts)) + len(parts))
        merged: list[list[Any]] = []
        for a, b, kind in sorted(_argv_only(parts, find)):
            if merged and a < merged[-1][1]:
                merged[-1][1] = max(b, merged[-1][1])
            else:
                merged.append([a, b, kind])
        out = list(parts)
        starts = list(itertools.accumulate((len(p) + 1 for p in parts), initial=0))
        # Right to left, so an earlier span's offsets still hold after a later one is replaced.
        for a, b, kind in reversed(merged):
            first, last = (bisect.bisect_right(starts, x) - 1 for x in (a, b - 1))
            for i in range(last, first - 1, -1):
                lo, hi = max(a - starts[i], 0), min(b - starts[i], len(parts[i]))
                if lo < hi:  # a span may start or end on the space between two parts
                    out[i] = out[i][:lo] + f"[REDACTED:{kind}]" + out[i][hi:]
        # A part left alone is returned whole (its cleaning cuts it); a redacted one that was cut
        # is trimmed as _kept trims, so the cut cannot leave a split secret in view.
        for i, (w, p, o) in enumerate(zip(whole, parts, out, strict=True)):
            if o is p:
                out[i] = w
            elif len(w) > cap:
                out[i] = self._kept(o, self._max_field_chars, p)
        return out

    def _clean_item(self, key: Any, value: Any, keep: bool, labels: Sequence[str] = ()) -> Any:
        """``value`` read under ``key``, or under each of ``labels`` (_nv_labels) if any."""
        value = _huge(value)
        names: Sequence[Any] = labels or (key,)
        try:
            if self._redact and value is not None:
                for name in names:
                    if (kind := _item_kind(name, value)) is not None:
                        # {"password": "x"} is the assignment password=x: the whole value
                        # goes, whatever it looks like (short, spaced, or starting like
                        # something else).
                        return f"[REDACTED:{kind}]"
                if any(_ssn_key(_key_text(name)[-200:]) for name in names):
                    # {"ssn": "123456789"}: every value under it is read after its label, as DLP.
                    return _ssn_relabel(self._clean(value, keep))
            return self._clean(value, keep)
        except _RecordFullError:
            return RECORD_CAP_MARKER

    def _clean_key(self, key: Any) -> str:
        text = _key_text(key)
        return redact_text(text, raw=True)[0] if self._redact else text

    def _clean_data_key(self, key: Any, keep: bool = False) -> str:
        # Custom detectors apply to data, not to the actor, session id or event name: an
        # employee-ID pattern must not erase who did what. A key is read like a value: JSON or
        # repr text in it keeps its labels.
        text = _key_text(key)
        cut = len(text) > self._max_field_chars + REDACT_LOOKAHEAD
        if cut:  # as _redact_head: the cut tail is dropped and the kept part is short of it
            text = text[: self._max_field_chars + REDACT_LOOKAHEAD]
        raw = text
        if self._redact:
            try:
                _spend(len(text))
                text = self._redact_escaped(_relabel_json(text))
            except _RecordFullError:
                return RECORD_CAP_MARKER
        # A key carries content as easily as a value, so it gets the same length policy. The
        # hash stays in the key, so two long keys cannot collapse into one. A literal
        # "sha256:..." key is hashed too, so it cannot pose as another key's hash.
        if (
            not self._log_content
            and not keep
            and (cut or len(text) > self._preview_chars or text.startswith("sha256:"))
        ):
            return f"sha256:{_sha256(text)}"
        if cut:
            return f"{self._kept(text, self._max_field_chars, raw)}...sha256:{_sha256(text)}"
        if len(text) > self._max_field_chars:
            return f"{text[: self._max_field_chars]}...sha256:{_sha256(text)}"
        return text

    def _redact_data(self, text: str) -> str:
        """Custom detector matches and email addresses, found on folded text like DLP does,
        so a zero-width or fullwidth character cannot carry a value DLP flagged into the log."""
        findings = find_sensitive(
            text, max_scan_chars=len(text), include_email=True, extra=self.detectors, builtin=False
        )
        out: list[str] = []
        cursor = 0
        for f in findings:
            out.append(text[cursor : f.start])
            out.append(
                self._email(fold(text[f.start : f.end]))
                if f.kind == _EMAIL.kind
                else f"[REDACTED:{f.kind}]"
            )
            cursor = f.end
        out.append(text[cursor:])
        # The raw pass too: folding can turn a trailing "²" or "１" into a digit that breaks a
        # pattern's end guard, so the folded scan alone would miss what the raw one catches.
        text = "".join(out)
        for rule in self.detectors:
            text = rule.pattern.sub(f"[REDACTED:{rule.kind}]", text)
        return _EMAIL.pattern.sub(lambda m: self._email(m[0]), text)

    def _email(self, address: str) -> str:
        if self.email_key is None:
            return "[REDACTED:email]"
        digest = hmac.new(self.email_key, address.encode(), hashlib.sha256).hexdigest()
        return f"[EMAIL:hmac-sha256:{digest[:16]}]"

    def _redact_escaped(self, text: str) -> str:
        """Redact ``text``, and redact it read with its string escapes decoded as well.

        JSON text (an MCP tool's dict result) writes a newline as a backslash-n and a quote
        as a backslash-quote or a backslash-u0022 (.NET): the key then has no word boundary,
        a backslash before its ":", or a value the raw scan cuts at the escape. So the rules
        also run on the text decoded, up to three levels for JSON inside JSON. Every level's
        findings are mapped onto the most decoded text and redacted there together, so a
        value is redacted whole whether its backslash is an escape or a literal character.
        """
        _spend_hints(text)
        levels = [text]
        while len(levels) < 4 and "\\" in levels[-1] and len(text) <= DEFAULT_MAX_SCAN_CHARS:
            decoded = _REPR_ESCAPE.sub(_unescape, levels[-1])
            if decoded == levels[-1]:
                break
            # Each decoded level is mapped back, read by every rule, and its result read again.
            _spend(3 * ITEM_CHARS + 2 * len(decoded))
            _spend_hints(decoded)
            _spend_hints(decoded)
            levels.append(decoded)
        if len(levels) == 1:
            return self._redact_data(redact_text(text, raw=True)[0])
        maps = [_decode_map(level) for level in levels[:-1]]
        spans: list[tuple[int, int, str]] = []
        decoded_hit = False
        for k, level in enumerate(levels):
            findings = find_sensitive(level, raw=True, escapes=True) + find_sensitive(
                level,
                max_scan_chars=len(level),
                include_email=True,
                extra=self.detectors,
                builtin=False,
            )
            decoded_hit = decoded_hit or (k > 0 and bool(findings))
            for f in findings:
                start, end = f.start, f.end
                for pos in maps[k:]:
                    start, end = pos[start], max(pos[end], pos[end - 1] + 1)
                spans.append((start, end, f.kind))
        if not decoded_hit:
            return self._redact_data(redact_text(text, raw=True)[0])
        deepest = levels[-1]
        spans.sort()
        merged: list[list[Any]] = []
        for start, end, kind in spans:
            if merged and start < merged[-1][1]:
                merged[-1][1] = max(end, merged[-1][1])
                if merged[-1][2] == _EMAIL.kind:  # a secret beats the address it overlaps
                    merged[-1][2] = kind
            else:
                merged.append([start, end, kind])
        out: list[str] = []
        cursor = 0
        for start, end, kind in merged:
            out.append(deepest[cursor:start])
            out.append(
                self._email(fold(deepest[start:end]))
                if kind == _EMAIL.kind
                else f"[REDACTED:{kind}]"
            )
            cursor = end
        out.append(deepest[cursor:])
        return self._redact_data("".join(out))

    def _redact_head(self, text: str, keep_chars: int, end: str = "") -> tuple[str, int, bool]:
        """``text`` cut to ``keep_chars`` + REDACT_LOOKAHEAD, then redacted, so a huge string
        costs what a short one does. ``end`` is read after it (_closed), but not as JSON: it
        would close a string that holds the whole text. Returns (text, its length with the cut
        tail counted, whether it was cut)."""
        size = len(text)
        cut = size > keep_chars + REDACT_LOOKAHEAD
        if cut:
            text = text[: keep_chars + REDACT_LOOKAHEAD]
        if self._redact:
            _spend(len(text))
            # Data only: the actor (often an address) goes through _clean_key and stays.
            text = self._redact_escaped(_relabel_json(text) + end)
            # After the label rules, so a value they redact whole is not cut first.
            text = _redact_spans(text, _named_values(text))
        if not cut:
            return text, len(text), False
        return text, len(text) + size - keep_chars - REDACT_LOOKAHEAD, True

    def _kept(self, text: str, limit: int, raw: str) -> str:
        """The first ``limit`` chars of redacted ``text``, which was ``raw`` (cut), and
        REDACT_LOOKAHEAD fewer than it has: a secret the cut split may not have matched, and a
        long redaction before it (a key block) would otherwise shift it into the kept part. One
        that may be longer than that is left out: only what the text redacted without it, or with
        its closing quote, begins with too is kept. Found in ``raw``, as redaction may decode an
        escape in it to a blank."""
        end = max(min(limit, len(text) - REDACT_LOOKAHEAD), 0)
        if not self._redact:
            return text[:end]
        at = _open_secret(raw)
        # half: redactions inside it may lengthen it
        heads = [(raw[:at], "")] if at < len(raw) - REDACT_LOOKAHEAD // 2 else []
        try:
            for part, close in itertools.chain(heads, _closed(raw)):
                head = self._redact_head(part, len(part), close)[0]
                end = min(end, len(os.path.commonprefix([text, head])))
        except (_RecordFullError, RecursionError):
            return ""
        return text[:end]

    def _clean_str(self, text: str, keep: bool = False) -> Any:
        raw = text[: self._max_field_chars + REDACT_LOOKAHEAD]
        text, length, cut = self._redact_head(text, self._max_field_chars)
        if not self._log_content and not keep and length > self._preview_chars:
            return {"sha256": _sha256(text), "length": length}
        if cut:
            return {
                "truncated": self._kept(text, self._max_field_chars, raw),
                "sha256": _sha256(text),
                "length": length,
            }
        if len(text) > self._max_field_chars:
            return {
                "truncated": text[: self._max_field_chars],
                "sha256": _sha256(text),
                "length": len(text),
            }
        return text


# The escapes repr() and JSON write inside a str: \\ \" \' \n \t \r \xhh \uhhhh \Uhhhhhhhh,
# and JSON's \/ \b \f (PHP's json_encode writes every slash as \/).
# JSON allows uppercase hex, and .NET writes it (a plus sign as backslash-u002B).
# A UTF-16 surrogate pair (json.dumps writes U+1D400 as two \u escapes) is one escape.
_REPR_ESCAPE = re.compile(
    r"\\(?:[\\\"'ntr/bf]|x[0-9a-fA-F]{2}|u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}"
    r"|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})"
)
REPR_ESCAPE = _REPR_ESCAPE
# Where a JSON value _relabel_json tries to decode may start: a string, or an object or array
# whose next character could follow (so prose and code brackets are rarely tried).
_JSON_OPEN = re.compile(r'"|\{(?=\s*["}])|\[(?=\s*[-0-9"\[{\]tfn])')
# Every name _credential_key or _ssn_key takes holds one of these (a test checks); a \u escape
# may spell one. Text with none has no label to lose, so it is not decoded at all.
_LABEL_HINT = re.compile(
    r"(?i:pass|pw|token|secret|key|cred|priv|auth|cookie|sig|ssn|tin|tax|social|psk)|\\u"
    r"|-p[\"'’”＂＇]"  # a quoted '-p', as in getopt's [('-p', pw)] (_p_pair)
)


def _parse_int(digits: str) -> int | str:
    # Past Python's 4300-digit limit int() raises, which would leave the whole text undecoded.
    return int(digits) if len(digits) < 4000 else digits


class _Pairs(list[Any]):
    """A decoded JSON object as its (key, value) pairs: a repeated key keeps every value, so
    {"tax_id": "123456789", "tax_id": null} cannot hide the first behind the last."""


def _dump(node: Any) -> str:
    if isinstance(node, _Pairs):
        return "{" + ", ".join(f"{_dump(str(k))}: {_dump(v)}" for k, v in node) + "}"
    if isinstance(node, list):
        return "[" + ", ".join(_dump(v) for v in node) + "]"
    return json.dumps(node, ensure_ascii=False)


_JSON = json.JSONDecoder(parse_int=_parse_int, object_pairs_hook=_Pairs)
# A label and its scalar in text that is not strict JSON (a trailing comma, cut off, Python
# repr "{'tax_id': '219099999'}", a repr's keyword tax_id='...'), where the decode fails.
_TEXT_LABEL = re.compile(
    r"(?:([\"'])([^\"'\\\n]{1,200})\1[ \t]*:[ \t]*|(?<=[(,])[ \t]*([A-Za-z_]\w{0,199})[ \t]*=[ \t]*"
    # A (name, value) pair: [('x-api-key', '...')], ValueError(('password', '...')).
    # pprint wraps it across lines; an ASGI scope's is bytes: [(b'x-api-key', b'...')].
    # Either may be wrapped: [(bytearray(b'x-api-key'), bytearray(b'...'))].
    r"|(?<=[(\[])\s*(?:(?:bytearray|bytes)\(\s*)?(?i:[rbuf]{1,2})?([\"'])([^\"'\\\n]{1,200})\4"
    r"(?:\s*\))?\s*,\s*)(?:(?:bytearray|bytes)\(\s*)?"
    # A quoted value may carry a literal prefix (b'...', rb'...', r#"..."#) or open with three
    # quotes; one past the cap or a raw newline matches up to there, with no closing quote
    # (_over_cap), and _quoted_end finds where it really ends.
    r"(?:(?:(?i:[rbuf]{1,2})?|r\#{1,8})([\"'])(?:\6\6)?"
    r"((?:(?!\6)[^\\\n]|\\.){1,4096}+|(?=\n))(?:\6|(?=(?!\6)[^\\]|\\))"
    r"|([\[(][^\[\]()\n]{0,1024}[\])])"
    # Unquoted, only a number ({"tax_id": 219099999,}): a bare word is code (os.environ).
    r"|(-?\d{1,64})(?![\w.])"
    # An object, a nested list or a call (a repr's Inner(...)): only its opening bracket here
    # (_object_end finds where it closes), so labels inside it still match.
    r"|([{\[(]|[A-Za-z_][\w.]{0,199}\())"
)
# Curly and fullwidth quotes, read as straight ones by _TEXT_LABEL (open and close may differ).
_QUOTES = str.maketrans("\u2018\u2019\uff07\u201c\u201d\uff02", "'''\"\"\"")
# The rest of a quoted value, to its closing quote or the end of the text.
_STRING_REST = {q: re.compile(r"(?s)(?:[^\\" + q + r"]|\\.)*") for q in "\"'"}
# The same for a triple-quoted value: to its closing three quotes.
_TRIPLE_REST = {
    q: re.compile(r"(?s)(?:[^\\" + q + r"]|\\.|" + q + "(?!" + q * 2 + "))*") for q in "\"'"
}
# After a (name, value) pair's value: the rest of its closing quotes (''', "#), then its bracket,
# a comma (a third item, a trailing comma) or a comment.
_PAIR_END = re.compile(r"[\"'#]*\s*[,#)\]]")
# Brackets, and the strings that may hold one; an unclosed string runs to the end (never fails).
_BRACKET_TOKEN = re.compile(r"""(?s)[{}\[\]()]|"(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?""")
# A run of digits, maybe spaced or hyphenated (219-09-9999).
_DIGIT_RUN = re.compile(r"\d(?:[ -]?\d)*")
# Cheap test before the label checks, which run every text rule on the name.
_MAYBE_LABEL = re.compile(r"(?i)pass|pw|token|secret|key|auth|cred|priv|ssn|tin|tax|social|psk")
_NON_LETTER = re.compile(r"[^A-Za-z\\]+")


def _hinted(pattern: re.Pattern[str], text: str) -> bool:
    """``pattern`` (a label hint) in ``text``, or in its folded letters alone: the label checks
    split a name at any non-letter and fold it, so t<ZWSP>axpayerId, apps-ecret and fullwidth
    auth all name one that the raw text does not spell."""
    return bool(pattern.search(text) or pattern.search(_NON_LETTER.sub("", fold(text))))


def _relabel_json(text: str) -> str:
    """``text`` with each JSON object, array or string in it (the whole text, JSON Lines, or
    JSON after a prefix) re-serialized with every value under a credential or SSN label
    redacted, as AuditLogger._clean redacts the dict or [name, value] form. As text the label is
    lost: no rule reads taxpayerId, auth or ["Authorization", x] as naming the value after it.
    A value with no such label stays as written; the text rules then run on the result."""
    if len(text) > DEFAULT_MAX_SCAN_CHARS or not _hinted(_LABEL_HINT, text):
        return text  # past the scan limit the text rules withhold it whole; no label to lose
    _spend_hints(text)
    out: list[str] = []
    cursor = pos = 0
    # What failed decodes may cost, so the scan stays near linear: the chars each read, and the
    # prefix each error counts lines in (JSONDecodeError does, up to where it failed).
    budget = 4 * len(text) + 1024
    prefix = 1000 * len(text) + 1_000_000
    try:
        while (m := _JSON_OPEN.search(text, pos)) is not None:
            pos = m.start()
            try:
                value, end = _JSON.raw_decode(text, pos)
            except ValueError as e:
                at = getattr(e, "pos", len(text))
                budget -= at - pos + 1
                prefix -= at
                if budget < 0 or prefix < 0:
                    break  # crafted to make decoding quadratic: stop decoding here
                pos += 1
                continue
            new = _relabel(value)
            if new != value:
                out += [text[cursor:pos], _dump(new)]
                cursor = end
            pos = end
        else:
            pos = len(text)
    except RecursionError:
        pass  # too deep to read its labels: stop decoding at this value
    # The text before ``pos`` was read; the rest is withheld only if it could hold a label the
    # text rules cannot see (an attacker's prefix cannot blank the record of what came before).
    tail = text[pos:]
    if _hinted(_LABEL_HINT, tail):
        tail = "[REDACTED:json]"
    if out or tail != text[pos:]:
        text = "".join([*out, text[cursor:pos], tail])
    return _text_relabelled(text)


def _text_relabelled(text: str) -> str:
    """``text`` with each value under a credential or SSN label (_TEXT_LABEL) redacted. An
    object, nested list or call under a credential label is withheld to its closing bracket (to
    the end if it has none); in one under an SSN label every number is read as labelled, as
    the dict form is."""
    text = _ssn_objects(text)
    # Matched with curly quotes read as straight ones (_QUOTES); the positions are the same.
    scan = text.translate(_QUOTES)
    out: list[str] = []
    cursor = 0
    for m in _label_matches(scan):
        if m.start() < cursor:
            continue  # inside an object already withheld
        name = m[2] or m[3] or m[5]
        kind = _credential_key(name[-200:]) if _hinted(_MAYBE_LABEL, name) else None
        if kind is None and m[5] is not None and _p_pair(name, m[7]):
            kind = "cli_credential"
        if m[7] is not None and kind is not None and not m[7].startswith("[REDACTED:"):
            # Withheld to its closing quote (to the end if it has none), not cut at the cap,
            # a newline or the first quote of a triple-quoted or raw string.
            out += [text[cursor : m.start(7)], f"[REDACTED:{kind}]"]
            cursor = _quoted_end(scan, m)
        elif _over_cap(m):
            if _hinted(_MAYBE_LABEL, name) and _ssn_key(name[-200:]):
                end = _quoted_end(scan, m)
                inner = _DIGIT_RUN.sub(lambda d: str(_ssn_relabel(d[0])), text[m.start(7) : end])
                out += [text[cursor : m.start(7)], inner]
                cursor = end
        elif m[10] is None:
            new = _text_labelled(m, text)
            if new != text[m.start() : m.end()]:
                out += [text[cursor : m.start()], new]
                cursor = m.end()
        elif kind is not None:
            out += [text[cursor : m.start(10)], f"[REDACTED:{kind}]"]
            cursor = _object_end(scan, m.end(10) - 1)
    return "".join([*out, text[cursor:]]) if out else text


def _quoted_end(text: str, m: re.Match[str]) -> int:
    """Where the quoted value m[7] ends: before its closing quote (three for a triple-quoted
    value, the quote and its hashes for r#"..."#), across newlines; the end of ``text`` if
    it has none."""
    q, start = m[6], m.start(6)
    hashes = 0
    while text[start - 1 - hashes] == "#":
        hashes += 1  # the r#"..."# prefix _TEXT_LABEL matched, at most 8
    if hashes:
        end = text.find(q + "#" * hashes, m.start(7))
        return len(text) if end < 0 else end
    rest = _TRIPLE_REST if text.startswith(q * 3, start) else _STRING_REST
    return rest[q].match(text, m.start(7)).end()  # type: ignore[union-attr]


def _ssn_objects(text: str) -> str:
    """``text`` with each number in an object, nested list or call under an SSN label read
    after the label (``{'tax_id': {'v': '219099999'}}``)."""
    scan = text.translate(_QUOTES)
    out: list[str] = []
    cursor = 0
    for m in _label_matches(scan):
        name = m[2] or m[3] or m[5]
        if (
            m[10] is None
            or m.start() < cursor  # inside one already read
            or not _hinted(_MAYBE_LABEL, name)
            or _credential_key(name[-200:]) is not None
            or not _ssn_key(name[-200:])
        ):
            continue
        end = _object_end(scan, m.end(10) - 1)
        inner = _DIGIT_RUN.sub(lambda d: str(_ssn_relabel(d[0])), text[m.end(10) : end])
        out += [text[cursor : m.end(10)], inner]
        cursor = end
    return "".join([*out, text[cursor:]]) if out else text


def _over_cap(m: re.Match[str]) -> bool:
    """A quoted value that runs on past _TEXT_LABEL's cap or a raw newline: the match ends
    inside it."""
    return m[7] is not None and m.end() == m.end(7)


def _label_matches(text: str) -> Iterator[re.Match[str]]:
    """_TEXT_LABEL's matches. After a value past the cap or a newline the search resumes inside
    it, so a label in it is still read, as when such a value matched nothing. A pair's value
    must end the item; a flag with items after it is an argv: in ['sshpass', '-p', pw] '-p' is
    no value of 'sshpass' (the argv rule redacts pw)."""
    pos = 0
    while (m := _TEXT_LABEL.search(text, pos)) is not None:
        over = _over_cap(m)
        pos = m.start() + 1 if over else m.end()
        if m[5] is None or over or m[10] is not None:
            yield m
        elif (end := _PAIR_END.match(text, m.end())) is not None and not (
            end[0][-1] in ",#" and _command_flag(m[5][-200:], m[7] or m[8] or m[9] or "")
        ):
            yield m


def _object_end(text: str, start: int) -> int:
    """Where the bracket opening at ``start`` closes, or the end of ``text`` (cut off)."""
    depth = 0
    for t in _BRACKET_TOKEN.finditer(text, start):
        if t[0] in "{[(":
            depth += 1
        elif t[0] in "}])":
            depth -= 1
            if depth == 0:
                return t.end()
    return len(text)


def _text_labelled(m: re.Match[str], text: str) -> str:
    """m's span of ``text`` (m matched its _QUOTES-translated copy) with the value redacted."""
    whole = text[m.start() : m.end()]
    name = m[2] or m[3] or m[5]
    group = next(g for g in (7, 8, 9) if m[g] is not None)
    value = m[group]
    if not _hinted(_MAYBE_LABEL, name) or value.startswith("[REDACTED:"):
        return whole
    if (kind := _credential_key(name[-200:])) is not None:
        new = f"[REDACTED:{kind}]"
    elif _ssn_key(name[-200:]):
        new = _ssn_relabel(value)
    else:
        return whole
    a, b = m.start(group) - m.start(), m.end(group) - m.start()
    return whole[:a] + new + whole[b:]


def _nv_value_key(key: Any) -> bool:
    return isinstance(key, str) and _nv_field(key) in _NV_VALUE_KEYS


nv_value_key = _nv_value_key


def _relabel(node: Any) -> Any:
    if isinstance(node, _Pairs):
        labels = _nv_labels(node)
        return _Pairs(
            (k, _labelled(v, *(labels if labels and _nv_value_key(k) else [str(k)])))
            for k, v in node
        )
    if isinstance(node, dict):
        return {k: _labelled(v, str(k)) for k, v in node.items()}
    if isinstance(node, list):
        if len(node) == 2 and isinstance(node[0], str):  # a [name, value] pair
            return [_relabel(node[0]), _labelled(node[1], node[0])]
        return [_relabel(v) for v in node]
    if isinstance(node, str):
        return _relabel_json(node)  # JSON inside a JSON string
    return node


def _labelled(value: Any, *names: str) -> Any:
    if value is not None:
        for name in names:
            if (kind := _key_kind(name[-200:], value)) is not None:
                return f"[REDACTED:{kind}]"
        if any(_ssn_key(name[-200:]) for name in names):
            return _ssn_relabel(_relabel(value))
    return _relabel(value)


def _decode_map(text: str) -> list[int]:
    """Where each index of ``text`` (and its end) lands once _REPR_ESCAPE is decoded."""
    pos: list[int] = []
    out = cursor = 0
    for m in _REPR_ESCAPE.finditer(text):
        pos.extend(range(out, out + m.start() - cursor))
        out += m.start() - cursor
        pos.extend([out] * (m.end() - m.start()))  # inside an escape: where its output starts
        out += len(_unescape(m))
        cursor = m.end()
    pos.extend(range(out, out + len(text) - cursor + 1))
    return pos


def _unescape(match: re.Match[str]) -> str:
    if match[0] == "\\/":  # not a Python escape, so unicode_escape would keep it
        return "/"
    try:
        char = match[0].encode("ascii").decode("unicode_escape")
    except (UnicodeDecodeError, ValueError):  # \U00110000 is past the last code point
        return match[0]
    if len(char) == 2:  # a surrogate pair: the one character it encodes
        char = char.encode("utf-16", "surrogatepass").decode("utf-16")
    return match[0] if "\ud800" <= char[0] <= "\udfff" else char  # a lone surrogate stays escaped


unescape = _unescape


# camelCase, snake_case, kebab-case and dotted names all split into the same words.
_KEY_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
KEY_WORDS = _KEY_WORDS
_PASSWORD_WORDS = frozenset({"password", "passwd", "pwd"})
_SECRET_WORDS = frozenset({"token", "secret", "key", "credential", "credentials", "private"})
# Names written with no word boundary, which the split cannot see into.
_SECRET_NAMES = frozenset(
    {
        "secretaccesskey",
        "awssecretaccesskey",
        "sessiontoken",
        "secretkey",
        "privatekey",
        "signingkey",
        "clientsecret",
        "appsecret",
        "apitoken",
        "idtoken",
        "bearertoken",
        "secretstring",  # Secrets Manager get-secret-value: the secret itself
        "secretbinary",
    }
)


# {name, value} objects (HAR and Postman headers, k8s/ECS env, SSM Name/Value, CloudFormation
# ParameterKey/ParameterValue, 1Password label/value, form-filling tools' id/value and
# field/value): the field naming the entry, and the field holding its value. Compared without
# case, "_" and "-". Shared with DLP's structural walk so the two read the same pairs.
_NV_LABEL_KEYS = frozenset(
    {"name", "key", "label", "parameterkey", "parametername", "optionname", "variable"}
)
# These name a form field, or as often a column in a filter: _column_name is no label here.
_NV_ID_KEYS = frozenset({"id", "field", "fieldname", "fieldid"})
_NV_VALUE_KEYS = frozenset({"value", "parametervalue", "fieldvalue"})


def _nv_field(key: str) -> str:
    return key.lower().replace("_", "").replace("-", "")


_KEY_KINDS = frozenset(
    {"api", "access", "secret", "private", "signing", "encryption", "auth", "session", "ssh"}
    | {"master", "account"}
)
_MAX_NV_LABELS = 8


def _column_name(name: str) -> bool:
    """A credential name that is as often a plain column or token: issue_key, foreign_key,
    token, auth (not api_key, access_token or basic_auth)."""
    *before, last = [w.lower() for w in _KEY_WORDS.findall(fold(name))] or [""]
    if last == "key":
        return _KEY_KINDS.isdisjoint(before)
    return not before and last in ("token", "auth")


def _nv_labels(pairs: Iterable[tuple[Any, Any]]) -> list[str]:
    """The credential and SSN names a {name, value} object gives its value field. All of
    them: an ssn or pin label redacts only some values, so one put first must not hide the
    password label after it ({"id": "ssn", "name": "password", "value": x})."""
    pairs = list(pairs)
    # Rows with an id or a name and no value field label nothing: checking a name is not cheap.
    if not any(_nv_value_key(k) for k, _ in pairs):
        return []
    labels: dict[str, None] = {}
    for k, v in pairs:
        if not (isinstance(k, str) and isinstance(v, str)):
            continue
        field, name = _nv_field(k), v[-200:]
        if field in _NV_LABEL_KEYS or field in _NV_ID_KEYS:
            named = _credential_key(name) is not None and not (
                field in _NV_ID_KEYS and _column_name(name)
            )
            if named or _ssn_key(name):
                labels[name] = None
        elif field == "type" and len(v) <= 64 and fold(v).strip().lower() in _PASSWORD_WORDS:
            # An HTML input's type=password. Not every credential word: a lexer's
            # {"type": "token", "value": ...} names no secret.
            labels["password"] = None
        if len(labels) > _MAX_NV_LABELS:
            # Crafted (n_ame, na_me, ... for each): read as the strictest names, or each value
            # field would be checked under each label.
            return ["password", "ssn"]
    return list(labels)


nv_labels = _nv_labels


def _probe(key: str, value: str) -> str | None:
    """The secret kind the text rules give ``value`` in ``key=value``, else None."""
    prefix = f"{key}="
    _spend(PROBE_CHARS + min(len(value), DEFAULT_MAX_SCAN_CHARS))
    for f in find_sensitive(prefix + value):
        if f.category == "secret" and f.start == len(prefix):
            return f.kind
    return None


@functools.lru_cache(maxsize=1024)
def _credential_key(key: str) -> str | None:
    """The redaction kind if ``key`` names a credential, else None."""
    # A digit value too: the pin rule (pin, user_pin) takes only 4-12 digits.
    return _named_credential_key(key) or _probe(key, "12345678")


credential_key = _credential_key


def _key_kind(key: str, value: Any) -> str | None:
    """The redaction kind for ``value`` under ``key``. A PIN key (pin, user_pin) redacts a
    4-12 digit value only, as the text rule reads pin=...: {"pin": "GPIO17"} names a pin.
    Any other value type under it (a list, a dict) still goes whole."""
    kind = _credential_key(key)
    if kind is None or _named_credential_key(key) is not None:
        return kind
    if isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool)):
        return _probe(key, str(value))
    return kind


@functools.lru_cache(maxsize=1024)
def _named_credential_key(key: str) -> str | None:
    """``_credential_key`` without the digit probe: the key is a credential whatever its value."""
    if key.casefold() in {"authorization", "proxy-authorization", "cookie", "set-cookie"}:
        return "credential_header"
    if (kind := _probe(key, "x" * 8)) is not None:
        return kind
    # The probe only sees what the text rules find in an 8-character value, so it misses
    # SecretAccessKey, sessionToken, private_key and the like. Decide those by name.
    # Folded first: a fullwidth or zero-width-split name (ａｕｔｈ, a<ZWSP>uth) is the same name.
    words = [w.lower() for w in _KEY_WORDS.findall(fold(key))]
    if not words:
        return None
    if words[-1] in _PASSWORD_WORDS:
        return "password_assignment"
    if words[-1] == "auth":
        # requests' auth=("user", "password"), basic_auth, proxy_auth: the value is a credential.
        return "secret_assignment"
    # A bare "key" (an S3 object key, a keyboard key) and a public key are not secrets.
    plain_key = words[-1] == "key" and (len(words) == 1 or words[-2] == "public")
    if (words[-1] in _SECRET_WORDS and not plain_key) or "".join(words) in _SECRET_NAMES:
        return "secret_assignment"
    return None


named_credential_key = _named_credential_key

_SHORT_FLAG = re.compile(r"-{1,2}[A-Za-z][\w-]{0,30}")


@functools.lru_cache(maxsize=1024)
def _command_flag(name: str, flag: str) -> bool:
    """``name`` is a command whose ``flag`` takes the next item as its value, as the argv rule
    reads it (['sshpass', '-p', pw]): then ``flag`` is no value of a (name, value) pair. A
    label (password, x-api-key) opens no command line, so its '-...' value is still a value.
    After a flag (['--password', '--verbose']) a flag is the next flag, as the argv rule reads it."""
    if not _SHORT_FLAG.fullmatch(flag):
        return False
    text = f"{name} {flag} "
    if name.startswith("-"):
        # A long flag (--verbose) or a bare short one (-v) is the next flag; -Xsecret9 is a value.
        return flag.startswith("--") or len(flag) == 2
    _spend(PROBE_CHARS)
    return any(f.start == len(text) for f in find_sensitive(text + "x" * 8))


# A list of field names (['password', 'email', 'name']) is no (name, value) pair.
_FIELD_NAME = re.compile(r"[a-z][a-z_]{0,63}")
# A snake_case item (user_name, created_at) counts when each of its words is one of these.
_FIELD_WORDS = frozenset(
    {"email", "name", "username", "user", "login", "id", "phone", "address", "role", "type"}
    | {"department", "location", "title", "company", "organization", "country", "city"}
    | {"state", "zip", "first", "last", "full", "display", "created", "updated", "at"}
    | {"status", "description"}
)


def _p_pair(name: str, value: object) -> bool:
    """(name, value) is getopt's ('-p', pw): -p with a value that is no flag, no port or port
    mapping (docker -p 8080:80) and no path (mkdir -p build/out)."""
    return (
        name == "-p"
        and isinstance(value, str)
        and value != ""
        and not value.startswith("-")
        and not _PORT_OR_PATH.search(value)
    )


_PORT_OR_PATH = re.compile(r"\A[\d.:]+\Z|[/\\]")

_TOKEN = re.compile(r"\S+")
_SPACE = re.compile(r"\S\s+\S")
_OUTER = "\"'`()[]{},;"
_NAME_SEP = re.compile(r"[._\-/:]")
_SET_VERBS = frozenset({"set", "config", "configure", "put"})
_ADD_PASSWORD = frozenset({"add-generic-password", "add-internet-password"})
_REDIS_CLIS = frozenset({"redis-cli", "valkey-cli", "keydb-cli"})
# Programs whose command lines set credentials by name (a string's first token picks them).
_CLIS = _REDIS_CLIS | {"aws", "git", "npm", "pnpm", "yarn", "dotenv", "rclone", "vault", "gh"}
_CLIS |= {"az", "gcloud", "kubectl", "docker", "heroku", "op", "pip", "poetry", "security"}
_CLIS |= {"helm", "cargo", "gem", "bundle", "composer", "dotnet", "nuget", "twine", "conda"}
_PREFIXES = frozenset({"sudo", "env", "$", ">", "#", "PS>"})
_PROGRAM = re.compile(r"[a-z][\w.-]*")
_SENTENCE = re.compile(r"[.,;?]\s|\.\s*\Z")
# A flag: -x, --word[=v], or a lowercase Go-style -word[=v] (vault login -method=token).
_FLAG = re.compile(r"-[A-Za-z]|-[a-z][a-z-]*(?:=\S*)?|--[a-z][\w-]*(?:=\S*)?")
_VAR = re.compile(r"\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})")
_CONTINUATION = re.compile(r"\\\r?\n")
# Config names that hold a key id or a file path, not a credential (user.signingkey ABCD1234).
_KEY_REFS = frozenset({"signingkey", "sslkey", "sslcert", "sslcainfo", "sslcapath"})


def _base(word: str) -> str:
    """A program token's name: C:\\redis\\redis-cli.exe is redis-cli."""
    return re.split(r"[/\\]", word)[-1].lower().removesuffix(".exe")


def _key_ref(name: str) -> bool:
    """``name`` is a config key naming a key id or file (user.signingkey, http.sslKey)."""
    last = re.split(r"[.:/]", name)[-1].lower().replace("_", "").replace("-", "")
    return last in _KEY_REFS or last.endswith(("keyid", "keyfile", "keypath", "certfile"))


def _operand(token: str) -> bool:
    """``token`` can be a value: not empty, no flag, no $VAR or ${VAR} placeholder. A quoted
    token is literal: a quoted -x is a value, and so is a single-quoted $x."""
    bare = token.strip(_OUTER)
    if bare == "" or bare.startswith(("REDACTED:", "EMAIL:")):
        return False
    if token[:1] == "'" or (token[:1] in '"`' and not bare.startswith("$")):
        return True
    if bare.startswith("$"):
        return not _VAR.fullmatch(token.strip("\"'`,;"))
    return not _FLAG.fullmatch(bare)


def _skipped(word: str) -> bool:
    """``word`` comes before a line's program: sudo, env, a prompt, or VAR=x."""
    return word in _PREFIXES or ("=" in word and not word.startswith("-"))


def _command_line(words: Iterable[str], line: str) -> int:
    """``line`` (its tokens ``words``) reads as a command, not prose: its program (after sudo,
    env, VAR=x or a prompt) is a known CLI or a path, or a lowercase word on a line with no
    sentence punctuation (1: then only a set verb names a credential); else 0."""
    for w in words:
        if _skipped(w):
            continue
        if _base(w) in _CLIS or re.search(r"[/\\]", w):
            return 2
        return int(bool(_PROGRAM.fullmatch(w)) and not _SENTENCE.search(line))
    return 0


def _named_values(text: str, argv: bool = False) -> list[tuple[int, int, str]]:
    """Spans of the values a command line gives after a credential name, as the argv rule
    reads ``--password x``: ``aws configure set aws_secret_access_key x``, ``git config
    user.password x``, ``security add-generic-password ... -w x``, ``redis-cli AUTH [user] x``,
    ``vault login x``. Tokens split on whitespace; a value is on its name's line (a trailing
    backslash continues the line).

    A credential name takes the next token only in an ``argv`` (read fail-safe: ["echo",
    "api_key", "missing"] redacts "missing") or on a line that reads as a command
    (``_command_line``), so prose ("set the api_key field before calling") is left alone. The
    value side has no exemption past flags and $VAR: weak passwords (hunter2) are values."""
    if not _SPACE.search(text) or not (_MAYBE_LABEL.search(text) or "login" in text):
        return []  # one token (a lone argv part) has no value after it
    scan = _CONTINUATION.sub(lambda m: " " * len(m.group()), text)
    toks = [(m.start(), m.end()) for m in _TOKEN.finditer(scan)]
    words = [text[a:b].strip(_OUTER) for a, b in toks]
    out: list[tuple[int, int, str]] = []
    add_pw = redis = False
    line = 0  # index of the first token on the current line
    cmd = 2 if argv else 0

    def value(j: int, kind: str, skip: int = 0) -> None:
        a, b = toks[j]
        raw = text[a + skip : b]
        lead = len(raw) - len(raw.lstrip("\"'`"))
        out.append((a + skip + lead, a + skip + len(raw.rstrip(_OUTER)), kind))

    def operand(j: int) -> bool:
        return _operand(text[slice(*toks[j])])

    # first[i]: the first word at or after i that _command_line does not skip (len: none).
    first = [len(words)] * (len(words) + 1)
    for k in range(len(words) - 1, -1, -1):
        first[k] = first[k + 1] if _skipped(words[k]) else k

    for i, name in enumerate(words):
        if i == 0 or "\n" in scan[toks[i - 1][1] : toks[i][0]]:
            line, add_pw, redis = i, False, False
            if not argv:
                eol = scan.find("\n", toks[i][0])
                # Only the first unskipped word from i on decides. Passing every word from i on
                # rescanned the rest of the text per line: quadratic on many short lines.
                j = first[i]
                cmd = _command_line(words[j : j + 1], scan[toks[i][0] : eol if eol >= 0 else None])
        add_pw = add_pw or name in _ADD_PASSWORD
        redis = redis or (i > line and _base(words[i - 1]) in _REDIS_CLIS)
        rest = [
            j
            for j in range(i + 1, min(i + 4, len(toks)))
            if "\n" not in scan[toks[i][1] : toks[j][0]]
        ]
        if name.endswith((":", "=")) or name.startswith(("REDACTED:", "EMAIL:")):
            continue  # labels the text rules read; a placeholder names nothing
        if add_pw and name.startswith("-w") and len(name) > 2:
            value(i, "cli_credential", 2)  # -wSECRET, -w'SECRET'
            continue
        if not rest:
            continue
        # The verb before the name, past any flags (pnpm config set --global password x).
        k = i - 1
        while k > max(line, i - 4) and words[k].startswith("-"):
            k -= 1
        verb = words[k].lower() if line <= k < i else ""
        prev = _base(words[i - 1]) if i > line else ""
        if (name == "AUTH" and i == line) or (name.upper() == "AUTH" and redis):
            # AUTH [user] password: the last operand, or both when the line runs on.
            ops = [j for j in rest[:2] if operand(j)]
            for j in ops if len(rest) > 2 else ops[-1:]:
                value(j, "cli_credential")
        elif name == "-w" and add_pw:
            if operand(rest[0]):
                value(rest[0], "cli_credential")
        elif name == "login" and prev == "vault":
            # vault login [-flags] TOKEN; a method's k=v pairs are no token.
            ops = [j for j in rest if operand(j)]
            if ops and "=" not in words[ops[0]]:
                value(ops[0], "cli_credential")
        # A credential name takes the next token as its value only when it reads as a config
        # key: it holds a separator (user.password, _authToken, API_KEY) or follows a set verb.
        elif (
            (cmd == 2 or (cmd == 1 and verb in _SET_VERBS))
            and operand(rest[0])
            and _MAYBE_LABEL.search(name)
            and not _key_ref(name)
            and (_NAME_SEP.search(name) or verb in _SET_VERBS)
        ):
            nxt = words[rest[0]]
            kind = _item_kind(name, nxt)
            # Two names in a row (password api_key email) are a list of field names.
            if kind is not None and nxt.lower() not in _FIELD_WORDS and not _credential_key(nxt):
                value(rest[0], kind)
    return out


def _redact_spans(text: str, spans: list[tuple[int, int, str]]) -> str:
    """``text`` with each of ``spans`` (in order) replaced by its kind; an overlap is skipped."""
    if not spans:
        return text
    out: list[str] = []
    cursor = 0
    for a, b, kind in spans:
        if a >= cursor and b > a:
            out.append(text[cursor:a])
            out.append(f"[REDACTED:{kind}]")
            cursor = b
    out.append(text[cursor:])
    return "".join(out)


def _item_kind(key: Any, value: Any) -> str | None:
    """``_key_kind`` for a logged key of any type: its text read from both ends (a long key may
    put the name first), and each element of a tuple key."""
    names = [_key_text(key)] + ([_key_text(k) for k in key] if isinstance(key, tuple) else [])
    for name in names:
        for part in dict.fromkeys((name[-200:], name[:200])):
            if (kind := _key_kind(part, value)) is not None:
                return kind
    return None


def _huge(value: Any) -> Any:
    """``value``, or a placeholder for an int too long for text (json.dumps raises past
    4300 digits, which would fail the whole record)."""
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > 14000:
        try:
            str(value)
        except ValueError:
            return f"<int: ~{int(value.bit_length() * math.log10(2)) + 1} digits>"
    return value


# Whole words (syntax_id is not a tax id); the long names may also be written glued.
_SSN_WORDS = frozenset({"ssn", "tin", "taxid", "taxidentification"})
_SSN_NAMES = (
    "socialsecurity",
    "socialsecuritynumber",
    "socialsecurityno",
    "taxpayerid",
    "taxpayeridentification",
)
_NUMBER_WORDS = frozenset({"number", "no", "num", "nbr", "nr"})


@functools.lru_cache(maxsize=1024)
def _ssn_key(key: str) -> bool:
    """``key`` labels an SSN or TIN ({"ssn": ...}, customerSSN, ssn_number, tax_id,
    taxpayer_id): the us_ssn rule takes a bare 9-digit value only after such a label, and a
    dict key is scanned apart."""
    words = [w.lower() for w in _KEY_WORDS.findall(key)]
    if len(words) > 1 and words[-1] in _NUMBER_WORDS:
        words.pop()  # "SSN Number", ssn_no, TIN No
    tails = ["".join(words[-n:]) for n in (1, 2, 3)]
    return bool(words) and (any(t in _SSN_WORDS for t in tails) or tails[2].endswith(_SSN_NAMES))


ssn_key = _ssn_key


def _ssn_relabel(value: Any) -> Any:
    """``value`` (already cleaned) with a 9-digit SSN in any string or number redacted, as the
    us_ssn rule reads it after its label."""
    if isinstance(value, _Pairs):
        return _Pairs((k, _ssn_relabel(v)) for k, v in value)
    if isinstance(value, dict):
        return {k: _ssn_relabel(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_ssn_relabel(v) for v in value]
    if isinstance(value, str | int | float) and not isinstance(value, bool):
        text = value if isinstance(value, str) else json.dumps(value)
        if sum(map(str.isdigit, text)) < 9:  # an SSN has nine digits: skip the scan
            return value
        _spend(PROBE_CHARS)  # under nested SSN labels a value is read again at each level
        labelled = redact_text(f"ssn: {text}", raw=True)[0]
        if labelled.startswith("ssn: ") and labelled != f"ssn: {text}":
            return labelled[5:]
    return value


@dataclass
class VerifyResult:
    ok: bool
    records_checked: int
    first_bad_seq: int | None = None
    reason: str = ""
    # keyed | unkeyed (intact) ; broken | truncated | unknown_key | unkeyed | key_required |
    # checkpoint_required (failed; the last two mean no key, or no checkpoint for start_seq, was
    # given: usage errors)
    status: str = ""


def _b(text: str) -> bytes:
    return text.encode("utf-8", "backslashreplace")


def _keyring(keys: bytes | Iterable[bytes] | None) -> dict[str, bytes]:
    if keys is None:
        return {}
    if isinstance(keys, bytes | bytearray):
        keys = [bytes(keys)]
    return {key_id(k): k for k in keys}


def verify_records(
    records: Iterable[dict[str, Any]],
    checkpoint: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
    keys: bytes | Iterable[bytes] | None = None,
    *,
    require_keyed: bool | None = None,
    start_seq: int | None = None,
) -> VerifyResult:
    """Verify the chain. With ``checkpoint`` (from :meth:`AuditLogger.checkpoint`, kept off the
    host), the record at its ``seq`` must carry its ``hash``: a truncated or rebuilt log fails.
    A list of checkpoints (every anchor of the replica) must all match: an older one alone
    cannot hide a cut tail, and anchors of a deleted chain fail a new one.

    ``keys``: the chain key, or several (old and new after a rotation), for HMAC-keyed records.
    A key_id none of them has fails as ``unknown_key``; with no keys at all, ``key_required``.
    The key_id may change only at an ``audit_key_rotation`` record signed by the previous key.
    ``require_keyed`` (default: when ``keys`` are given): an unkeyed record fails with status
    ``unkeyed``, since anyone with write access could have written it. Otherwise ``status`` says
    ``keyed`` when the log ends in keyed records, ``unkeyed`` when anyone could have rebuilt it.

    ``start_seq``: the log's earlier records were archived and it must begin exactly at this seq.
    Nothing in it proves what came before, so a checkpoint at or after ``start_seq`` is needed
    (verify its signature first, :func:`agentsec.middleware.anchor.verify_checkpoint`): every
    record's hash commits to the ones before it, so that one proves the records up to it.
    Checkpoints of the records left out are not checked.
    """
    ring = _keyring(keys)
    if require_keyed is None:
        require_keyed = bool(ring)
    prev = GENESIS_HASH
    expected_seq: int | None = None
    checked = 0
    seen_keyed = False
    cur_kid: str | None = None  # key_id of the previous keyed record
    wants: dict[int, str] = {}

    def fail(seq: Any, reason: str, status: str = "broken") -> VerifyResult:
        return VerifyResult(False, checked, seq, reason, status)

    cps = [checkpoint] if isinstance(checkpoint, Mapping) else list(checkpoint or ())
    for cp in cps:
        want_seq = cp.get("seq") if isinstance(cp, Mapping) else None
        want_hash = cp.get("hash") if isinstance(cp, Mapping) else None
        if (
            not isinstance(want_seq, int)
            or isinstance(want_seq, bool)
            or not isinstance(want_hash, str)
        ):
            return fail(None, "checkpoint needs an integer seq and a hash")
        if want_seq < 0:  # taken before the first record: nothing to anchor
            continue
        if wants.setdefault(want_seq, want_hash) != want_hash:
            return fail(want_seq, "two checkpoints disagree on this seq")
    before: str | None = None  # the checkpoint of the record just before start_seq, if any
    if start_seq is not None:
        before = wants.get(start_seq - 1)
        wants = {seq: digest for seq, digest in wants.items() if seq >= start_seq}
        if not wants:
            return fail(None, "no checkpoint at or after the start seq", "checkpoint_required")
    for rec in records:
        if not isinstance(rec, dict):
            return fail(None, "record is not a JSON object")
        seq = rec.get("seq")
        if expected_seq is not None and seq != expected_seq:
            return fail(seq, f"sequence gap: expected {expected_seq}")
        if not checked and start_seq is not None:
            if seq != start_seq or isinstance(seq, bool):
                return fail(seq, f"the log does not begin at the start seq {start_seq}")
            prev = str(rec.get("prev_hash")) if before is None else before
        if rec.get("prev_hash") != prev:
            if not checked and start_seq is None and isinstance(seq, int) and seq > 0:
                return fail(seq, f"the log begins at seq {seq}: an earlier segment is missing")
            return fail(seq, "prev_hash does not match previous record")
        claimed = rec.get("hash")
        body = {k: v for k, v in rec.items() if k != "hash"}
        key = None
        if _keyed(rec):
            if rec.get("alg") != HMAC_ALG:
                return fail(seq, f"unsupported alg {str(rec.get('alg'))[:32]!r}")
            kid = str(rec.get("key_id"))
            key = ring.get(kid)
            if key is None and not ring:
                return fail(seq, "record is HMAC-keyed: no chain key given", "key_required")
            if key is None:
                # With keys given, a key_id none of them has is a forged or foreign record:
                # TAMPERED (exit 1), not a usage error, so alerting on exit 1 sees it.
                return fail(seq, "no given chain key has this record's key_id", "unknown_key")
            rotated = rec.get("rotation")
            if not checked and start_seq and isinstance(rotated, dict):
                cur_kid = str(rotated.get("from"))  # archived with its record; sig checked below
            if (cur_kid is not None and kid != cur_kid) or rotated is not None:
                # The key changes only by a rotation record the previous key signed.
                old = ring.get(str(cur_kid))
                if (
                    not isinstance(rotated, dict)
                    or rec.get("event") != KEY_ROTATION
                    or old is None
                    or set(rotated) != {"from", "to", "sig"}
                    or rotated["from"] != cur_kid
                    or rotated["to"] != kid
                    or kid == cur_kid
                    or not hmac.compare_digest(
                        _b(str(rotated["sig"])),
                        _b(rotation_sig(old, seq, rec.get("prev_hash"), str(cur_kid), kid)),
                    )
                ):
                    return fail(seq, "chain key changed without a valid signed rotation record")
            cur_kid = kid
            seen_keyed = True
        elif seen_keyed:
            # Rebuilding the tail unkeyed would otherwise pass as an "unkeyed" log.
            return fail(seq, "unkeyed record after keyed records (downgrade)")
        elif require_keyed:
            return fail(seq, "record is not HMAC-keyed but a keyed log was required", "unkeyed")
        if not hmac.compare_digest(_b(compute_hash(body, key)), _b(str(claimed))):
            return fail(seq, "record contents do not match hash")
        if isinstance(seq, int) and not isinstance(seq, bool) and seq in wants:
            # Bytes: compare_digest raises TypeError on a non-ASCII str (a hand-edited checkpoint).
            if not hmac.compare_digest(_b(str(claimed)), _b(wants.pop(seq))):
                return fail(seq, "record does not match the checkpoint")
        prev = str(claimed)
        expected_seq = (seq + 1) if isinstance(seq, int) else None
        checked += 1
    if wants:
        return fail(None, f"log ends before checkpoint seq {max(wants)} (truncated)", "truncated")
    return VerifyResult(True, checked, status="keyed" if seen_keyed else "unkeyed")


def read_records(path: str | Path, bad: list[str], *, exact: bool = True) -> Iterator[Any]:
    """Yield each JSON line of an audit file. Stops at an unreadable line, noting it in ``bad``.

    ``exact``: also stop at a line that is not byte for byte what FileSink writes. The hash
    covers the parsed record, so a repeated key, an escaped character or extra whitespace would
    otherwise verify while grep and first-match readers saw something else.

    The log's closed segments (``<path>.seg-*``) are read first, oldest first.
    """
    # Opened before the segments are listed: if the logger closes this file meanwhile, it is
    # still read here as the last one, and it and the newer ones in the list are left out.
    with _open_active(path) as active:
        closed: list[Path] = []
        with contextlib.suppress(OSError):  # a folder that cannot be listed: a gap if any is there
            closed = _older_segments(path, os.fstat(active.fileno()))
        for segment in closed:
            with segment.open(encoding="utf-8", newline="") as fh:
                yield from _read_lines(fh, bad, exact, f"{segment.name} ")
            if bad:
                return
        yield from _read_lines(active, bad, exact, f"{Path(path).name} " if closed else "")


def _older_segments(path: str | Path, active: os.stat_result) -> list[Path]:
    """The closed segments that come before the open file ``active``, which was at ``path``.

    A list taken during a rotation can miss a segment and hold a newer one. So it counts only if
    ``active`` is either still at ``path`` and not in the list (nothing was closed meanwhile), or
    gone from ``path`` and in it. If not, it is taken again: once ``path`` leads elsewhere the
    rename is done, and the next list has it."""
    for _ in range(5):
        listed = _segments(path)
        try:  # after the list: what is still at ``path`` now was not closed while it was taken
            moved = not os.path.samestat(os.stat(path), active)
        except OSError:  # renamed, and the next file is not made yet
            moved = True
        at = next((i for i, (_, info) in enumerate(listed) if os.path.samestat(info, active)), None)
        if moved == (at is not None):
            listed = listed[:at]
            break
        time.sleep(0.01)
    # Else a hard link (both names lead to one file) or another tool moved it: all are read, so
    # what is wrong breaks the chain. An empty one is left out, not opened later: it may be the
    # name _rotate took, which leads to ``active`` itself after the rename.
    return [segment for segment, info in listed if info.st_size]


def _whole_lines(fh: TextIO) -> Iterator[str]:
    """The lines of ``fh``. One with no newline is the last: it is read again until it has one,
    as the logger may be writing it (empty if the logger took a failed append back).

    What is added after it is not read: a writer could otherwise make every line a last one to
    wait for, and hold off the verdict for ever."""
    for line in fh:
        if line.endswith(("\n", "\r")):
            yield line
            continue
        start = fh.buffer.tell() - len(line.encode())
        for _ in range(5):
            time.sleep(0.01)
            fh.seek(start)
            line = fh.readline()  # noqa: PLW2901
            if not line or line.endswith("\n"):
                break
        yield line
        return


def _open_active(path: str | Path) -> TextIO:
    # newline="": a lone CR still ends a line here but stays on it, so the exact check sees it.
    # Readers that split on LF would see the records it joins as one line.
    for _ in range(5):  # a busy logger may be rotating again at the next try
        try:
            return Path(path).open(encoding="utf-8", newline="")
        except (FileNotFoundError, PermissionError) as e:
            if isinstance(e, FileNotFoundError) and not _segments(path):
                raise
            # The logger may be between closing one file and making the next. Windows denies the
            # open while the file is being renamed.
            time.sleep(0.01)
    return Path(path).open(encoding="utf-8", newline="")


def _read_lines(fh: TextIO, bad: list[str], exact: bool, where: str) -> Iterator[Any]:
    # One record in memory at a time: a production log can be larger than RAM.
    lineno = 0
    try:
        for lineno, line in enumerate(_whole_lines(fh), start=1):  # noqa: B007 - read in the except
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):  # bad JSON, a huge int, deep nesting
                bad.append(f"{where}line {lineno} is not valid JSON")
                return
            text = line[:-2] if line.endswith("\r\n") else line.removesuffix("\n")
            try:
                canonical = _line(record) if exact else text
            except (ValueError, RecursionError):  # Python 3.14 reads nesting it cannot write
                bad.append(f"{where}line {lineno} is not valid JSON")
                return
            if text != canonical:
                bad.append(f"{where}line {lineno} is not in the form the audit logger writes")
                return
            yield record
    except UnicodeDecodeError:
        # The logger only writes ASCII-escaped JSON, so invalid UTF-8 was put there by hand.
        bad.append(f"{where}line {lineno + 1} is not valid UTF-8")


def verify_file(
    path: str | Path,
    records: Callable[[Iterator[Any]], Iterator[Any]] | None = None,
    checkpoint: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
    keys: bytes | Iterable[bytes] | None = None,
    *,
    require_keyed: bool | None = None,
    start_seq: int | None = None,
) -> VerifyResult:
    """Verify a JSONL audit file and its closed segments (``<path>.seg-*``) as one chain.
    Malformed lines are reported as tampering.

    ``records`` wraps the record stream, so a caller can read the records in the same pass.
    ``checkpoint``, ``keys``, ``require_keyed``, ``start_seq``: see :func:`verify_records`.
    """
    bad: list[str] = []
    stream = read_records(path, bad)
    result = verify_records(
        records(stream) if records else stream,
        checkpoint,
        keys,
        require_keyed=require_keyed,
        start_seq=start_seq,
    )
    if bad:  # the reader stopped there, so name it rather than a checkpoint "truncated"
        return VerifyResult(False, result.records_checked, None, bad[0], "broken")
    return result


def _clean_order(key: str, value: Any) -> int:
    """When a data field is cleaned: scalars cheap to clean first, such as a verdict (not a
    list, a dict or long text), then the tool's name, the reasons and the rest."""
    if value is None or isinstance(value, int | float):
        return 0
    if isinstance(value, str) and len(value) <= TOP_FIELD_CHARS:
        return 0
    return {"tool": 1, "reasons": 2}.get(key, 3)


def _key_text(key: Any) -> str:
    """``str(key)`` with ints too long for text (in a tuple key too) as ``_huge`` placeholders:
    str() of such an int raises and would lose the whole record."""
    if isinstance(key, tuple):
        key = tuple(_huge(k) for k in key)
    return str(_huge(key))
