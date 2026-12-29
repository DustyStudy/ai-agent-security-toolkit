"""Send audit records to a SIEM over syslog (UDP, TCP or TLS) or HTTP(S).

Nothing here is SIEM-specific: syslog is RFC 5424 (octet-counted framing on TCP and TLS, RFC
6587/5425) and HTTP is one ``POST`` per record, so any collector that takes syslog or an HTTP
event endpoint works (Splunk, Sentinel, QRadar, Elastic, Graylog, a Vector or Fluent Bit relay).
Each record goes as a CEF line (:func:`~agentsec.middleware.cef.format_cef`), as the JSON
record itself, or as an OCSF event (:func:`~agentsec.middleware.ocsf.to_ocsf`).

Wrap a network sink in :class:`BackgroundSink` and put that behind the hash-chained file with
:class:`~agentsec.middleware.audit.TeeSink`: the file stays the record, delivery happens off the
request path, and a SIEM that is down only grows the backlog, which is retried oldest first
with backoff. Given that file as its ``journal``, the feed resumes from it after a restart.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import math
import os
import re
import socket
import ssl
import stat
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Generator, Mapping
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlsplit

from agentsec import _files
from agentsec.middleware.audit import (
    _older_segments,
    _open_active,
    _parse,
    _segments,
    compute_hash,
    key_id,
)
from agentsec.middleware.cef import format_cef
from agentsec.middleware.cef import record_severity as _record_severity
from agentsec.middleware.ocsf import to_ocsf
from agentsec.sandbox.policy_hook import check_headers as _check_headers
from agentsec.sandbox.policy_hook import opener as _opener
from agentsec.types import REASON_CODE

_LOG = logging.getLogger("agentsec.audit")


def _is_loopback_ip(host: str) -> bool:
    """A loopback IP literal. Not the name ``localhost``: a hostile resolver or hosts file
    could map that elsewhere, and plain syslog or HTTP has no certificate to catch it."""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


FORMATS = ("cef", "json", "ocsf")
MAX_UDP_BYTES = 8192  # larger datagrams are cut; use TCP or TLS for big records
_FACILITY = 13 * 8  # "log audit"
# Answers about this record, not the endpoint: retrying cannot help, and retrying in order
# would hold every later record behind it. Auth, 404, 429 and 5xx are retried.
_REJECTS_RECORD = frozenset({400, 413, 422})
# Past this many rejections in a row the endpoint, not the records, is the likely problem (a
# wrong index, body format or scheme answers 400 to everything): keep and retry instead of
# dropping the whole feed, so the backlog metric shows it.
MAX_CONSECUTIVE_REJECTS = 10


class RecordRejected(OSError):
    """The collector refused this record itself (400, 413, 422); it is dropped, not retried."""


class _Unrenderable(RecordRejected):
    """The record has no form in the feed's format: that says nothing about the endpoint."""


# Under the 1 MB request cap common to HTTP collectors (Azure Monitor Logs Ingestion, others).
MAX_BODY_BYTES = 512 * 1024
# Stub data keeps scalars that rank or explain the event, never caller text such as tool names.
_STUB_TEXT_KEYS = frozenset({"verdict", "kind", "action", "code", "stage"})
# action and would_block rank the event (OCSF, CEF); reason_code is cut to [A-Za-z0-9_.:+-].
_STUB_BARE_KEYS = (
    "seq",
    "ts",
    "event",
    "prev_hash",
    "hash",
    "action",
    "would_block",
    "reason_code",
)
_TRANSIENT = frozenset({408, 425, 429})
_BARE = re.compile(r"[^A-Za-z0-9_.:+-]")


def _seq(record: dict[str, Any]) -> str:
    return _token(record.get("seq"))


def _short(value: Any) -> bool:
    """A bool or number every JSON parser reads: no NaN, no 4000-digit int (it filled UDP)."""
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, int) and -(2**63) <= value < 2**63


def _stub(record: dict[str, Any], size: int, *, text: bool = True) -> dict[str, Any]:
    """``record`` without its content: its chain fields, event and the scalars that set its
    severity, so a SIEM can find the whole record in the audit file by ``seq`` and ``hash``.
    With ``text=False`` it holds no text a caller chose (for a collector that refused it)."""
    data = record.get("data")
    kept = {
        k: v if not isinstance(v, str) else v[:64] if text else _BARE.sub("", v)[:32]
        for k, v in (data.items() if isinstance(data, dict) else ())
        if isinstance(k, str)
        and len(k) <= 64
        and (_short(v) or (isinstance(v, str) and k in _STUB_TEXT_KEYS))
        and (text or (k.isascii() and k.isidentifier()))
    }
    stub = {
        k: (v[:256] if text else _BARE.sub("", v)[:128]) if isinstance(v, str) else v
        for k, v in record.items()
        if k != "data"
        and (text or k in _STUB_BARE_KEYS)
        and (v is None or isinstance(v, str) or _short(v))  # an edit can put a 1 MB list there
    }
    if not text and not REASON_CODE.match(str(stub.get("reason_code", "x.y"))):
        del stub["reason_code"]  # a plugin's free text, not a dotted code
    kept = {**dict(list(kept.items())[:32]), "siem_stub": True, "record_bytes": size}
    # The guard and the PDP put their reason_code in data: kept as the top-level one is.
    code = data.get("reason_code") if isinstance(data, dict) else None
    if isinstance(code, str) and (text or (len(code) <= 128 and REASON_CODE.match(code))):
        kept["reason_code"] = code[:128]
    return {**stub, "data": kept}


def _render(record: dict[str, Any], fmt: str) -> str:
    try:
        if fmt == "cef":
            return format_cef(record)
        if fmt == "ocsf":
            record = to_ocsf(record)
        dumps = partial(json.dumps, sort_keys=True, separators=(",", ":"), default=str)
        try:
            return dumps(record, allow_nan=False)
        except ValueError:  # NaN and Infinity are not JSON: they go as text
            return dumps(json.loads(dumps(record), parse_constant=str))
    except Exception as e:  # noqa: BLE001 - it depends on the record alone
        # Retrying cannot help (an int past the digit limit, anything an edit of the audit
        # file put there): dropped and counted, so it does not hold up every record behind it.
        raise _Unrenderable(f"record cannot be rendered ({type(e).__name__})") from None


def _token(value: Any, limit: int = 32) -> str:
    # RFC 5424 header fields: printable ASCII, no spaces, bounded; "-" when empty.
    text = "".join(c for c in str(value or "") if "!" <= c <= "~")[:limit]
    return text or "-"


def _syslog_severity(record: dict[str, Any]) -> int:
    # CEF 0-10 to syslog 7 (debug) .. 2 (critical).
    data = record.get("data")
    data = data if isinstance(data, dict) else {}
    cef = _record_severity(record, str(record.get("event", "")), data)
    return 2 if cef >= 9 else 3 if cef >= 7 else 4 if cef >= 4 else 6


def tls_context(
    ca_file: str | None = None, cert_file: str | None = None, key_file: str | None = None
) -> ssl.SSLContext:
    """A verifying client context: system CAs (or *ca_file*), optional client cert for mTLS."""
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert_file:
        ctx.load_cert_chain(cert_file, key_file)
    return ctx


class SyslogSink:
    """Writes each record as one RFC 5424 syslog message.

    ``address`` is ``udp://host:514``, ``tcp://host:601`` or ``tls://host:6514``. Plain UDP and
    TCP are only allowed to a loopback IP (a local relay; not the name ``localhost``); anything crossing the network must
    use TLS. A failed send closes the connection and raises, so a retrying wrapper resends.
    """

    def __init__(
        self,
        address: str,
        *,
        format: str = "cef",
        timeout_s: float = 5.0,
        ssl_context: ssl.SSLContext | None = None,
        app_name: str = "agentsec",
        hostname: str | None = None,
    ) -> None:
        parts = urlsplit(address)
        if parts.scheme not in ("udp", "tcp", "tls") or not parts.hostname or not parts.port:
            raise ValueError("syslog address must be udp://, tcp:// or tls://host:port")
        if parts.scheme != "tls" and not _is_loopback_ip(parts.hostname):
            raise ValueError(
                "plain udp/tcp syslog only to a loopback IP such as 127.0.0.1; use tls:// otherwise"
            )
        if format not in FORMATS:
            raise ValueError(f"format must be one of {FORMATS}")
        self.scheme, self.host, self.port = parts.scheme, parts.hostname, parts.port
        self._format = format
        self._timeout = timeout_s
        self._ctx = ssl_context or (tls_context() if self.scheme == "tls" else None)
        self._app = app_name
        self._hostname = _token(hostname or socket.gethostname(), 255)
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()

    def message(self, record: dict[str, Any]) -> bytes:
        stamp = _token(record.get("ts") or datetime.now(UTC).isoformat(), 64)
        pri = _FACILITY + _syslog_severity(record)
        head = f"<{pri}>1 {stamp} {self._hostname} {self._app} - {_token(record.get('event'))} - "
        # backslashreplace: a character UTF-8 cannot encode must not fail the record forever.
        return (head + _render(record, self._format)).encode("utf-8", "backslashreplace")

    def _connect(self) -> socket.socket:
        if self.scheme == "udp":
            sock = socket.socket(
                socket.AF_INET6 if ":" in self.host else socket.AF_INET, socket.SOCK_DGRAM
            )
            sock.connect((self.host, self.port))
            return sock
        sock = socket.create_connection((self.host, self.port), timeout=self._timeout)
        if self._ctx is not None:
            sock = self._ctx.wrap_socket(sock, server_hostname=self.host)
        return sock

    def write(self, record: dict[str, Any]) -> None:
        msg = self.message(record)
        if self.scheme == "udp" and len(msg) > MAX_UDP_BYTES:
            # Cut, a big record lost its chain fields and verdict (JSON sorts "data" first):
            # its stub of fixed shape goes instead, as over HTTP; the audit file has it whole.
            size = len(msg)
            msg = self.message(_stub(record, size))
            if len(msg) > MAX_UDP_BYTES:
                msg = self.message(_stub(record, size, text=False))
        with self._lock:
            try:
                if self._sock is not None and self.scheme != "udp" and not _open(self._sock):
                    self.close_locked()
                if self._sock is None:
                    self._sock = self._connect()
                if self.scheme == "udp":
                    # Cut on a character boundary: half a UTF-8 sequence made the datagram invalid.
                    self._sock.send(msg[:MAX_UDP_BYTES].decode("utf-8", "ignore").encode())
                else:
                    self._sock.sendall(b"%d %s" % (len(msg), msg))
            except OSError:
                self.close_locked()
                raise

    def close_locked(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def close(self) -> None:
        with self._lock:
            self.close_locked()

    def last_record(self) -> dict[str, Any] | None:
        return None


def _open(sock: socket.socket) -> bool:
    """False if the collector has closed this stream (an idle timeout, a restart).

    A send into a socket the peer closed still succeeds once, so that record was lost unseen;
    a collector sends nothing, so a readable socket with no data left is a closed one. A peer
    that closes between this check and the send can still take one record (only an
    acknowledging protocol such as RELP closes that).
    """
    # A non-blocking read, not select(): select refuses a descriptor past 1023 on Linux.
    timeout = sock.gettimeout()
    try:
        sock.setblocking(False)
        return sock.recv(4096) != b""  # TLS: a session ticket is read, not returned
    except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
        return True
    except OSError:
        return False
    finally:
        try:
            sock.settimeout(timeout)
        except OSError:
            pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise OSError("SIEM endpoint answered with a redirect; refused")


class HttpSink:
    """POSTs each record to an HTTP event endpoint; any 2xx answer is a delivery.

    https only (plain http only to a loopback IP, not the name ``localhost``), no redirects, credentials in *headers*.
    shortcut: one request per record; add batching if a SIEM rate-limits requests.
    """

    def __init__(
        self,
        url: str,
        *,
        format: str = "json",
        headers: Mapping[str, str] | None = None,
        timeout_s: float = 5.0,
        ssl_context: ssl.SSLContext | None = None,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        self._max_body = max_body_bytes
        parts = urlsplit(url)
        if parts.scheme != "https" and not (
            parts.scheme == "http" and _is_loopback_ip(parts.hostname or "")
        ):
            raise ValueError(
                "SIEM URL must be https (http only to a loopback IP such as 127.0.0.1)"
            )
        if parts.username or parts.password:
            raise ValueError("put credentials in headers, not in the SIEM URL")
        if format not in FORMATS:
            raise ValueError(f"format must be one of {FORMATS}")
        _check_headers(headers or {}, "SIEM")
        self.url = url
        self._format = format
        kind = "application/json" if format != "cef" else "text/plain; charset=utf-8"
        self._headers = {"Content-Type": kind, **(headers or {})}
        self._timeout = timeout_s
        handlers: list[Any] = [_NoRedirect]
        if ssl_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
        self._opener = _opener(parts.hostname or "", *handlers)

    def write(self, record: dict[str, Any]) -> None:
        size = len(self._encode(record))
        # A record's size and content are the caller's to choose (a request's tool names, say),
        # so one the collector cannot take goes as a stub of fixed shape: it still reaches the
        # SIEM, ranked by its severity, and the audit file has it whole. The first stub keeps
        # short text such as the actor; the last has none a caller chose.
        forms = [("its stub", _stub(record, size))]
        if size <= self._max_body:
            forms.insert(0, ("the record", record))
        else:
            _LOG.warning("SIEM record %s is %d bytes; sending its stub", _seq(record), size)
        refused: urllib.error.HTTPError | None = None
        for what, form in forms:
            try:
                return self._post(self._encode(form))
            except RecordRejected as e:
                _LOG.warning(
                    "SIEM endpoint refused %s of %s (%s); sending a stub", what, _seq(record), e
                )
            except urllib.error.HTTPError as e:
                # A 403 can be a WAF in front of the collector answering the record's text:
                # retried in order, one such record held up every record behind it. The stub
                # with no text of the caller's tells: taken, it was the content; refused, the
                # endpoint. A 5xx, 408 or 429 is mostly an outage: the record is retried whole.
                if e.code >= 500 or e.code in _TRANSIENT:
                    raise
                refused = e
                break
        try:
            self._post(self._encode(_stub(record, size, text=False)))
        except OSError:
            if refused is None:
                raise
            raise refused from None  # the endpoint's own answer: keep the record and retry
        if refused is not None:
            _LOG.warning(
                "SIEM endpoint answered %s to record %s but took its stub",
                refused.code,
                _seq(record),
            )

    def _encode(self, record: dict[str, Any]) -> bytes:
        return _render(record, self._format).encode("utf-8", "backslashreplace")

    def _post(self, body: bytes) -> None:
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self.url, data=body, headers=self._headers, method="POST"
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if not 200 <= response.status < 300:
                    raise OSError(f"SIEM endpoint answered {response.status}")
        except urllib.error.HTTPError as e:
            if e.code in _REJECTS_RECORD:
                raise RecordRejected(f"SIEM endpoint rejected the record ({e.code})") from None
            raise

    def last_record(self) -> dict[str, Any] | None:
        return None


class CefFileSink:
    """Appends each record to a file as one CEF line, whole or not at all.

    No buffer: a stream kept what a full disk refused in its own, and wrote it again beside
    every retry.
    """

    def __init__(self, path: str | Path) -> None:
        self._fd = _files.open_fd(path, _files.PRIVATE, append=True)
        info = os.fstat(self._fd)
        if stat.S_ISREG(info.st_mode) and info.st_size:
            last = b"\n"
            with contextlib.suppress(OSError), open(path, "rb") as fh:
                fh.seek(-1, os.SEEK_END)
                last = fh.read(1)
            if last != b"\n":  # a crash cut the last line short: it ends here
                os.write(self._fd, os.linesep.encode())

    def close(self) -> None:
        os.close(self._fd)

    def write(self, record: dict[str, Any]) -> None:
        line = (_render(record, "cef") + os.linesep).encode("utf-8", "backslashreplace")
        try:
            end = os.lseek(self._fd, 0, os.SEEK_END)
        except OSError:  # a pipe: nothing to cut off
            end = None
        try:
            while line:  # a write may be short (a full disk, a quota)
                line = line[os.write(self._fd, line) :]
        except OSError:
            if end is not None:
                with contextlib.suppress(OSError):
                    os.ftruncate(self._fd, end)
            raise

    def last_record(self) -> dict[str, Any] | None:
        return None


_Place = tuple[int, int]  # a file's inode and an offset in it
_OLDEST: _Place = (0, 0)
_MAX_LINE = 32 << 20  # more than any record the logger writes (see MAX_RECORD_CHARS)
_BATCH_RECORDS, _BATCH_BYTES = 100, 1 << 20


class _FileJournal:
    """Reads records back from a JSONL audit file and its closed segments, for a feed that is
    behind it.

    A file is open only inside a call, and the active one only while it is read itself: Windows
    does not rename an open file, so a reader holds off the logger's rotation.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._at: tuple[int, _Place] = (-1, _OLDEST)  # a seq, and the place just after it

    def _files(self, seq: int) -> Generator[BinaryIO]:
        """Each file of the log, oldest first, but not the segments whose name says that they
        end before ``seq``. A rotation meanwhile hides no record: the active file is read only
        once every segment before that very file was."""
        read: set[Path] = set()
        while True:
            try:
                active = _open_active(self._path)
            except FileNotFoundError:
                if _segments(self._path):
                    raise  # the logger has yet to make the next file: nothing is lost, try later
                return
            with active:
                older = [
                    segment
                    for segment in _older_segments(self._path, os.fstat(active.fileno()))
                    if segment not in read and int(segment.name.rpartition("-")[2]) >= seq
                ]
                if not older:
                    yield active.buffer
                    return
            for segment in older:
                read.add(segment)
                try:
                    fh = segment.open("rb")
                except FileNotFoundError:  # archived since it was listed
                    continue
                with fh:
                    yield fh

    def _records(
        self, start: _Place = _OLDEST, needle: bytes = b"", *, seq: int = 0
    ) -> Generator[tuple[dict[str, Any], _Place, int]]:
        """Each record from ``start`` on whose line holds ``needle``, the place after it and
        its length, from the files that can hold ``seq`` or later ones. Lines that are not a
        record are skipped: the caller sees the gap in ``seq``."""
        with contextlib.closing(self._files(seq)) as files:
            for fh in files:
                inode, offset = os.fstat(fh.fileno()).st_ino, 0
                if start[0]:
                    if inode != start[0]:
                        continue
                    offset, start = start[1], _OLDEST
                fh.seek(offset)
                while line := fh.readline(_MAX_LINE):
                    offset += len(line)
                    if needle in line:
                        record = _parse(line)
                        if isinstance(record, dict) and type(record.get("seq")) is int:
                            yield record, (inode, offset), len(line)

    def _past(self, seq: int, digest: str | None = None) -> _Place | None:
        """The place just after record ``seq`` (with this hash), or None if it is not there."""
        at, place = self._at
        if at == seq and digest is None:
            return place
        # Only lines that hold the number are parsed: a log may be gigabytes long. Last, the
        # whole log: a segment may have been given another name.
        starts = ((place if at <= seq else _OLDEST, seq), (_OLDEST, seq), (_OLDEST, 0))
        for start, first in dict.fromkeys(starts):
            with contextlib.closing(self._records(start, b'"seq":%d' % seq, seq=first)) as found:
                for record, after, _ in found:
                    if record["seq"] == seq and digest in (None, record.get("hash")):
                        self._at = seq, after
                        return after
        return None

    def has(self, seq: int, digest: str) -> bool:
        return self._past(seq, digest) is not None

    def first(self) -> dict[str, Any] | None:
        with contextlib.closing(self._records()) as records:
            return next((record for record, *_ in records), None)

    def after(self, seq: int, before: int) -> list[dict[str, Any]]:
        """The next records between ``seq`` and ``before``, by rising seq: at most
        _BATCH_RECORDS, and no more once they pass _BATCH_BYTES. Empty: the log has none."""
        best: list[dict[str, Any]] = []
        # Again from the start: the file was replaced, or its place archived. Then the whole log.
        for start, first in ((self._past(seq), seq), (_OLDEST, seq), (_OLDEST, 0)):
            if start is None:
                continue
            out: list[dict[str, Any]] = []
            size, last = 0, seq
            with contextlib.closing(self._records(start, seq=first)) as records:
                for record, place, length in records:
                    # Not the end at a seq past ``before``: a forged line can hold any number.
                    if last < record["seq"] < before:
                        out.append(record)
                        last = record["seq"]
                        size += length
                        self._at = last, place
                        full = len(out) >= _BATCH_RECORDS or size >= _BATCH_BYTES
                        if full or last == before - 1:
                            break
            if out and (not best or out[0]["seq"] < best[0]["seq"]):
                best = out
            if best and best[0]["seq"] == seq + 1:
                break
        return best


CURSOR_S = 1.0  # how often a feed's cursor is written, at most


class BackgroundSink:
    """Delivers records to *sink* from a worker thread, in order, retrying with backoff.

    ``write`` only queues, so a slow or unreachable SIEM never delays a request. A failed
    delivery is retried after 1, 2, 4 ... up to *max_backoff_s* seconds. A record the sink
    refuses as such (:class:`RecordRejected`) is dropped and counted in ``dropped`` (the audit
    file still has it), so it cannot hold the records behind it, unless more than
    ``MAX_CONSECUTIVE_REJECTS`` in a row are refused: then the endpoint is taken to be
    misconfigured and the records are kept and retried like any other failure. A record that
    cannot be rendered in the feed's format is always dropped and counted.

    On its own the backlog is in memory: a restart loses it, and past *max_backlog* records
    (100,000) the oldest are dropped and counted. With *journal*, the audit file these records
    are also written to (the primary of the same :class:`~agentsec.middleware.audit.TeeSink`),
    and *cursor*, a file of this feed's own, neither loses any: the cursor holds the ``seq`` and
    ``hash`` of the last record delivered, only *max_backlog* records (100) stay in memory, and
    the rest are read back from the audit file. Delivery is then at least once: after a crash,
    about the last second's records are sent again (same ``seq`` and ``hash``). ``dropped`` then
    also counts records that the file and its closed segments no longer have, as when a segment
    was archived before the cursor was past it. Set ``hmac_key`` (returns the chain key, None for
    an unkeyed chain) to have records read back checked against their hash; that they follow each
    other in the chain is always checked. A mismatch is logged as an error and sent on. Call
    :meth:`open_cursor` before the first record to know that the cursor can be written: until
    there is one, a restart skips the records that wait.
    """

    def __init__(
        self,
        sink: Any,
        *,
        max_backlog: int | None = None,
        max_backoff_s: float = 60.0,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Any] | None = None,
        journal: str | Path | None = None,
        cursor: str | Path | None = None,
    ) -> None:
        if (journal is None) != (cursor is None):
            raise ValueError("journal and cursor go together")
        self._sink = sink
        # A record can hold about 1 MB of text, so this also bounds the bytes held.
        default = 100_000 if journal is None else 100
        self._max = default if max_backlog is None else max_backlog
        self._journal = None if journal is None else _FileJournal(journal)
        self._cursor = cursor
        self.hmac_key: Callable[[], bytes | None] | None = None
        self._sent: tuple[int, str] | None = None  # seq and hash of the last record dealt with
        self._start: tuple[int, str] = (-1, "")  # the same, of the one before this run's first
        self._newest = -1  # seq of the last record written
        self._read: deque[dict[str, Any]] = deque()  # read back from the file, not sent yet
        self._unsaved = self._cursor_failed = False
        self._saved_at = -math.inf
        self._max_backoff = max_backoff_s
        self._clock = clock
        self._pending: deque[dict[str, Any]] = deque()
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._wait = sleep or self._stop.wait
        self._last_ok = clock()
        self._closed = False
        self._inflight: dict[str, Any] | None = None
        self.dropped = 0
        self._rejected_in_a_row = 0
        self._thread = threading.Thread(target=self._run, name="agentsec-siem", daemon=True)
        self._thread.start()

    def open_cursor(self, seq: int, digest: str) -> None:
        """Write the cursor now; OSError if it cannot be. One that is there is written again as
        it is; a new one starts after record ``seq`` (with this hash), the last in the log."""
        if self._cursor is None:
            return
        try:
            text = (_files.read_regular(self._cursor, 4096) or b"").decode("utf-8", "replace")
        except FileNotFoundError:
            text = json.dumps({"seq": seq, "hash": digest})
            self._warn_new(seq + 1)
        except OSError:
            text = ""  # as any cursor that cannot be read: _resume() sends everything again
        _files.write_atomic(self._cursor, text, _files.PRIVATE)

    def _warn_new(self, seq: int) -> None:
        if seq:
            _LOG.warning(
                "SIEM feed via %s has no cursor yet: it starts at audit record %d; ship "
                "earlier ones from the audit file if the SIEM needs them",
                type(self._sink).__name__,
                seq,
            )

    def write(self, record: dict[str, Any]) -> None:
        with self._cond:
            if self._journal is not None:
                if self._newest < 0:  # noted here: the queue can drop it before the worker runs
                    self._start = record["seq"] - 1, record["prev_hash"]
                self._newest = record["seq"]
            if self._closed:
                if self._journal is None:  # else the next start sends it from the file
                    self.dropped += 1  # no worker left to send it
                return
            # The head being sent is the worker's: it is neither counted nor dropped here.
            busy = bool(self._pending) and self._pending[0] is self._inflight
            if len(self._pending) - busy >= self._max and len(self._pending) > busy:
                del self._pending[1 if busy else 0]
                if self._journal is None:  # else _next() reads it back from the file
                    self.dropped += 1
            self._pending.append(record)
            self._cond.notify()

    def flush(self) -> None:
        with self._cond:
            self._cond.notify()

    def _next(self) -> dict[str, Any] | None:
        """The record to send now, or None once closed with an empty queue. With a journal, the
        records the queue does not have (since a restart, or past its limit) come first."""
        while True:
            self._save_cursor()
            with self._cond:
                if not self._pending:
                    if self._closed:
                        return None
                    self._cond.wait(CURSOR_S if self._unsaved else None)
                    continue
                head = self._pending[0]
                if self._journal is None or (self._sent and head["seq"] <= self._sent[0] + 1):
                    if self._sent and head["prev_hash"] != self._sent[1]:
                        self._mismatch(head["seq"] - 1)
                        self._sent = head["seq"] - 1, head["prev_hash"]  # said once
                    self._inflight = head
                    return head
            if self._sent is None:
                self._sent, self._unsaved = self._resume(self._journal, self._start), True
            elif self._read:
                return self._read[0]
            else:
                self._read_back(self._journal, self._sent, head)

    def _resume(self, journal: _FileJournal, now: tuple[int, str]) -> tuple[int, str]:
        """Where the feed stands: the cursor's seq and hash, or without one *now*, those of the
        record before the first of this run."""
        first = None
        try:
            at = json.loads(_files.read_regular(self._cursor or "", 4096) or b"")
            seq, digest = at["seq"], at["hash"]
            if type(seq) is not int or type(digest) is not str:
                raise ValueError("not a cursor")
        except FileNotFoundError:
            self._warn_new(now[0] + 1)
            return now
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            why = "cannot be read"
            first = journal.first()
        else:
            if (seq, digest) == now:
                return now
            first = journal.first()
            if first is not None and first["seq"] > seq:
                return seq, digest  # archived since: _read_back() counts the gap, if there is one
            if journal.has(seq, digest):
                return seq, digest
            why = "does not match the audit file (replaced or edited)"
        _LOG.error(
            "the cursor of the SIEM feed via %s %s: sending again from the oldest record there is",
            type(self._sink).__name__,
            why,
        )
        if first is None or first["seq"] > now[0]:
            return now
        return first["seq"] - 1, str(first.get("prev_hash"))

    def _read_back(
        self, journal: _FileJournal, sent: tuple[int, str], head: dict[str, Any]
    ) -> None:
        """Take the next records before ``head`` from the audit file, checked, into _read."""
        batch = journal.after(sent[0], head["seq"])
        (seq, digest), lost, bad = sent, 0, None
        old: list[int] = []  # under another key, so only their links are checked
        for record in batch:
            intact = self._intact(record)
            if intact is None:
                old.append(record["seq"])
            if record["seq"] != seq + 1:
                lost += record["seq"] - seq - 1
            elif record.get("prev_hash") != digest or intact is False:
                bad = record["seq"] if bad is None else bad
            seq, digest = record["seq"], str(record.get("hash"))
        if not batch:
            lost = head["seq"] - 1 - seq
            self._sent, self._unsaved = (head["seq"] - 1, head["prev_hash"]), True
        self._read.extend(batch)
        if bad is not None:
            self._mismatch(bad)
        if old:
            _LOG.warning(
                "SIEM delivery via %s: %d records from %d on were written under another key, as "
                "before a key rotation, and sent without a check of their hash; `agentsec audit "
                "verify` with both keys checks them",
                type(self._sink).__name__,
                len(old),
                old[0],
            )
        if lost:
            _LOG.error(
                "SIEM delivery via %s: %d records are no longer in the audit file; going on "
                "without them",
                type(self._sink).__name__,
                lost,
            )
            with self._cond:
                self.dropped += lost

    def _intact(self, record: dict[str, Any]) -> bool | None:
        """Whether its hash verifies; None if it names another key than the current one."""
        if self.hmac_key is None:
            return True
        key, named = self.hmac_key(), record.get("key_id")
        if key is not None and named and named != key_id(key):
            return None
        body = {k: v for k, v in record.items() if k != "hash"}
        try:
            return compute_hash(body, key) == record.get("hash")
        except (ValueError, RecursionError):
            return False

    def _mismatch(self, seq: int) -> None:
        _LOG.error(
            "SIEM delivery via %s: audit record %d, read back from the audit file, does not "
            "verify (edited). Sent as it is; run `agentsec audit verify`",
            type(self._sink).__name__,
            seq,
        )

    def _save_cursor(self, *, now: bool = False) -> None:
        """Write how far the feed got, at most every CURSOR_S. Only the worker calls this."""
        if self._cursor is None or self._sent is None or not self._unsaved:
            return
        clock = time.monotonic()
        if not now and clock - self._saved_at < CURSOR_S:
            return
        self._saved_at = clock
        seq, digest = self._sent
        try:
            _files.write_atomic(
                self._cursor, json.dumps({"seq": seq, "hash": digest}), _files.PRIVATE
            )
        except OSError as e:
            if not self._cursor_failed:  # once: it is tried again every second
                _LOG.error(
                    "cannot write the cursor of the SIEM feed via %s (%s): until it can, a "
                    "restart sends records again; with no cursor on disk, a restart skips the "
                    "records that wait",
                    type(self._sink).__name__,
                    type(e).__name__,
                )
            self._cursor_failed = True
        else:
            self._unsaved = self._cursor_failed = False

    def _done(self, record: dict[str, Any], *, delivered: bool) -> None:
        with self._cond:
            queue = self._read if self._read and self._read[0] is record else self._pending
            if queue and queue[0] is record:
                queue.popleft()
                self.dropped += not delivered
            if self._journal is not None:
                self._sent, self._unsaved = (record["seq"], str(record.get("hash"))), True
            if delivered:
                self._last_ok = self._clock()
            self._cond.notify_all()

    def _run(self) -> None:
        try:
            self._deliver()
        finally:
            self._save_cursor(now=True)

    def _deliver(self) -> None:
        backoff = 1.0
        while True:
            try:
                record = self._next()
            except Exception:  # noqa: BLE001 - the audit file cannot be read now: retry
                _LOG.exception("SIEM delivery via %s cannot read back", type(self._sink).__name__)
                if self._closed:
                    return self._count_unsent()
                self._wait(backoff)
                backoff = min(backoff * 2, self._max_backoff)
                continue
            if record is None:
                return
            try:
                self._sink.write(record)
            except RecordRejected as e:
                refused = not isinstance(e, _Unrenderable)
                self._rejected_in_a_row += refused
                if refused and self._rejected_in_a_row > MAX_CONSECUTIVE_REJECTS:
                    _LOG.error(
                        "SIEM delivery via %s: %d records in a row rejected (%s); keeping them "
                        "and retrying, check the endpoint",
                        type(self._sink).__name__,
                        self._rejected_in_a_row,
                        e,
                    )
                    if self._closed:
                        return self._count_unsent()
                    self._wait(backoff)
                    backoff = min(backoff * 2, self._max_backoff)
                    continue
                # One bad record must not stop the feed: drop it (the audit file has it).
                _LOG.warning(
                    "SIEM delivery via %s dropped record: %s", type(self._sink).__name__, e
                )
                self._done(record, delivered=False)
                continue
            except Exception:  # noqa: BLE001 - keep the record, back off and retry
                _LOG.exception("SIEM delivery via %s failed", type(self._sink).__name__)
                if self._closed:
                    return self._count_unsent()
                self._wait(backoff)  # new records do not cut the backoff short
                backoff = min(backoff * 2, self._max_backoff)
                continue
            backoff = 1.0
            self._rejected_in_a_row = 0
            self._done(record, delivered=True)

    def drain(self, timeout_s: float) -> bool:
        """Wait up to *timeout_s* for the backlog to empty; True if it did."""
        deadline = time.monotonic() + timeout_s
        with self._cond:
            while self._pending:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._cond.wait(min(left, 0.05))
        return True

    def close(self, timeout_s: float = 2.0) -> None:
        self.drain(timeout_s)
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        self._stop.set()
        self._thread.join(timeout_s)
        if self._thread.is_alive():
            # Mid-send: the worker owns its record and counts what is left when it ends.
            with self._cond:
                keep = [r for r in self._pending if r is self._inflight]
                if self._journal is None:
                    self.dropped += len(self._pending) - len(keep)
                self._pending.clear()
                self._pending.extend(keep)
            return
        self._count_unsent()
        getattr(self._sink, "close", lambda: None)()

    def _count_unsent(self) -> None:
        with self._cond:
            if self._pending and self._journal is not None:
                _LOG.warning(
                    "SIEM delivery closed with %d records unsent: %s",
                    self.backlog,
                    "its cursor could not be written, so the next start may skip them; they are "
                    "in the audit file"
                    if self._cursor_failed
                    else "the next start sends them from the audit file",
                )
                self._pending.clear()
            elif self._pending:  # the collector was down: counted, not left queued unseen
                _LOG.warning("SIEM delivery closed with %d records unsent", len(self._pending))
                self.dropped += len(self._pending)
                self._pending.clear()

    @property
    def backlog(self) -> int:
        """Records written and not delivered yet, those only in the audit file included."""
        if self._journal is None:
            return len(self._pending)
        return max(self._newest - (self._sent or self._start)[0], 0)

    @property
    def last_delivery_age(self) -> float:
        return self._clock() - self._last_ok

    def last_record(self) -> dict[str, Any] | None:
        return None


__all__ = [
    "BackgroundSink",
    "CefFileSink",
    "HttpSink",
    "RecordRejected",
    "SyslogSink",
    "tls_context",
]
