"""Send audit records to a SIEM over syslog (UDP, TCP or TLS) or HTTP(S).

Nothing here is SIEM-specific: syslog is RFC 5424 (octet-counted framing on TCP and TLS, RFC
6587/5425) and HTTP is one ``POST`` per record, so any collector that takes syslog or an HTTP
event endpoint works (Splunk, Sentinel, QRadar, Elastic, Graylog, a Vector or Fluent Bit relay).
Each record goes as a CEF line (:func:`~agentsec.middleware.cef.format_cef`), as the JSON
record itself, or as an OCSF event (:func:`~agentsec.middleware.ocsf.to_ocsf`).

Wrap a network sink in :class:`BackgroundSink` and put that behind the hash-chained file with
:class:`~agentsec.middleware.audit.TeeSink`: the file stays the record, delivery happens off the
request path, and a SIEM that is down only grows the backlog, which is retried oldest first
with backoff.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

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
        and (
            isinstance(v, bool | float)
            or (isinstance(v, int) and -(2**63) <= v < 2**63)  # a 4000-digit int filled UDP
            or (isinstance(v, str) and k in _STUB_TEXT_KEYS)
        )
        and (text or (k.isascii() and k.isidentifier()))
    }
    stub = {
        k: (v[:256] if text else _BARE.sub("", v)[:128]) if isinstance(v, str) else v
        for k, v in record.items()
        if k != "data" and (text or k in _STUB_BARE_KEYS)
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
        return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    except (ValueError, TypeError, RecursionError) as e:
        # Retrying cannot help (an int past the digit limit, reasons not a list): dropped and
        # counted, so it does not hold up every record behind it.
        raise RecordRejected(f"record cannot be rendered ({type(e).__name__})") from None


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


class BackgroundSink:
    """Delivers records to *sink* from a worker thread, in order, retrying with backoff.

    ``write`` only queues, so a slow or unreachable SIEM never delays a request. A failed
    delivery is retried after 1, 2, 4 ... up to *max_backoff_s* seconds. Past *max_backlog*
    queued records the oldest are dropped and counted in ``dropped`` (the audit file still has
    them). A record the sink refuses as such (:class:`RecordRejected`) is dropped and counted
    the same way, so it cannot hold the records behind it, unless more than
    ``MAX_CONSECUTIVE_REJECTS`` in a row are refused: then the endpoint is taken to be
    misconfigured and the records are kept and retried like any other failure. The backlog is in memory, so a
    restart loses it too.
    """

    def __init__(
        self,
        sink: Any,
        *,
        max_backlog: int = 100_000,
        max_backoff_s: float = 60.0,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Any] | None = None,
    ) -> None:
        self._sink = sink
        self._max = max_backlog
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

    def write(self, record: dict[str, Any]) -> None:
        with self._cond:
            if self._closed:
                self.dropped += 1  # no worker left to send it
                return
            # The head being sent is the worker's: it is neither counted nor dropped here.
            busy = bool(self._pending) and self._pending[0] is self._inflight
            if len(self._pending) - busy >= self._max and len(self._pending) > busy:
                del self._pending[1 if busy else 0]
                self.dropped += 1
            self._pending.append(record)
            self._cond.notify()

    def flush(self) -> None:
        with self._cond:
            self._cond.notify()

    def _run(self) -> None:
        backoff = 1.0
        while True:
            with self._cond:
                while not self._pending and not self._closed:
                    self._cond.wait()
                if not self._pending:
                    return
                record = self._inflight = self._pending[0]
            try:
                self._sink.write(record)
            except RecordRejected as e:
                self._rejected_in_a_row += 1
                if self._rejected_in_a_row > MAX_CONSECUTIVE_REJECTS:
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
                with self._cond:
                    if self._pending and self._pending[0] is record:
                        self._pending.popleft()
                        self.dropped += 1
                    self._cond.notify_all()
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
            with self._cond:
                if self._pending and self._pending[0] is record:
                    self._pending.popleft()
                self._last_ok = self._clock()
                self._cond.notify_all()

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
                self.dropped += len(self._pending) - len(keep)
                self._pending.clear()
                self._pending.extend(keep)
            return
        self._count_unsent()
        getattr(self._sink, "close", lambda: None)()

    def _count_unsent(self) -> None:
        with self._cond:
            if self._pending:  # the collector was down: counted, not left queued unseen
                _LOG.warning("SIEM delivery closed with %d records unsent", len(self._pending))
                self.dropped += len(self._pending)
                self._pending.clear()

    @property
    def backlog(self) -> int:
        return len(self._pending)

    @property
    def last_delivery_age(self) -> float:
        return self._clock() - self._last_ok

    def last_record(self) -> dict[str, Any] | None:
        return None


__all__ = ["BackgroundSink", "HttpSink", "RecordRejected", "SyslogSink", "tls_context"]
