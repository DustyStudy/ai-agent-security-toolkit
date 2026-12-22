"""Check that upstreams refuse direct connections: run it from a client, not the gateway host."""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import socket
import threading
import time
from collections.abc import Callable
from urllib.parse import SplitResult, urlsplit

from agentsec.gateway.config import GatewayConfig
from agentsec.gateway.config import is_loopback as _is_loopback
from agentsec.sandbox.validators import parse_ip_literal as _parse_ip_literal


def _is_unspecified(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_unspecified  # 0.0.0.0, ::
    except ValueError:
        return False


def _local(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback or addr.is_unspecified


def _loopback_kind(host: str) -> str | None:
    """``"literal"`` when the URL itself names this machine (``localhost.``, ``127.1``, a mapped
    address, which the exact checks miss), ``"dns"`` when only this client's DNS answers say so
    (split-horizon DNS may differ on the gateway), else None."""
    name = host.rstrip(".").lower()
    if _is_loopback(host) or _is_unspecified(host) or name == "localhost":
        return "literal"
    if name.endswith(".localhost"):
        return "literal"
    literal = _parse_ip_literal(host)  # 127.1, 0x7f.1: Windows' resolver refuses these
    if literal is not None:
        return "literal" if _local(literal) else None
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return None
    addrs = [ipaddress.ip_address(str(info[4][0]).split("%")[0]) for info in infos]
    return "dns" if addrs and all(map(_local, addrs)) else None


def probe_isolation(
    config: GatewayConfig, timeout: float = 3.0, gateway_host: str | None = None
) -> list[dict[str, str | int]]:
    """One row per upstream; ``status`` is ``reachable`` (a finding), ``isolated`` or ``unchecked``.

    Only a TCP connect to the host and port of each URL: no request is sent, and the secret
    references (``api_key_ref``, ``auth_ref``) are never read.
    """
    targets = [("model", u.name, u.url) for u in config.upstreams.values()]
    targets += [("mcp", m.name, m.url) for m in config.mcp_upstreams.values()]
    seen: dict[tuple[str, int], tuple[str, str]] = {}  # many models share one server
    rows: list[dict[str, str | int]] = []
    for kind, name, url in targets:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        kind_of_loopback = _loopback_kind(host)
        if kind_of_loopback == "dns":
            rows.append(
                {"kind": kind, "name": name, "host": host, "port": port, "status": "unchecked",
                 "detail": "resolves to loopback here: probe from a client that resolves it as "
                 "the agents do"}
            )  # fmt: skip
            continue
        if kind_of_loopback:
            # Loopback here is this machine, not the gateway host: probing it proves nothing.
            if gateway_host is None:
                rows.append(
                    {"kind": kind, "name": name, "host": host, "port": port, "status": "unchecked",
                     "detail": "loopback URL: pass --gateway-host to probe this port there"}
                )  # fmt: skip
                continue
            host = gateway_host
        if (host, port) not in seen:
            # shortcut: one connect at a time, so N dead hosts take N * timeout; thread it if slow.
            try:
                socket.create_connection((host, port), timeout=timeout).close()
                seen[host, port] = ("reachable", "TCP connect succeeded: not isolated")
            except OSError as e:
                seen[host, port] = ("isolated", str(e) or type(e).__name__)
        status, detail = seen[host, port]
        rows.append(
            {"kind": kind, "name": name, "host": host, "port": port, "status": status,
             "detail": detail}
        )  # fmt: skip
    return rows


# Read-only listing routes: llama-server's OpenAI-compatible list, Ollama's list and version.
MODEL_ROUTES = ("/v1/models", "/api/tags", "/api/version")
MAX_BODY_BYTES = 256 * 1024


def _looks_open(route: str, body: bytes) -> bool:
    """The body a server sends only to a caller it lets in: a model list, or Ollama's version."""
    try:
        doc = json.loads(body)
    except ValueError:
        return False
    if not isinstance(doc, dict):
        return False
    if route == "/api/version":  # Ollama has no authentication: if it answers, it all answers
        return isinstance(doc.get("version"), str)
    return isinstance(doc.get("data" if route == "/v1/models" else "models"), list)


def _connect_by(deadline: float) -> Callable[..., socket.socket]:
    """``socket.create_connection`` sharing one deadline across every resolved address
    (the stdlib gives each address the whole timeout)."""

    def connect(address: tuple[str, int], *_: object, **__: object) -> socket.socket:
        err: OSError = TimeoutError("timed out")
        for family, kind, proto, _name, addr in socket.getaddrinfo(*address, 0, socket.SOCK_STREAM):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(remaining)
                sock.connect(addr)
                return sock
            except OSError as e:
                sock.close()
                err = e
        raise err

    return connect


def _get(origin: SplitResult, route: str, deadline: float) -> tuple[str, str]:
    """One GET with no credentials, done by ``deadline`` (``time.monotonic``) or abandoned;
    ``(status, detail)``. Redirects are reported, not followed."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return "unknown", f"{route}: not tried, out of time"
    host, port = origin.hostname or "", origin.port
    if origin.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=remaining
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=remaining)
    conn._create_connection = _connect_by(deadline)  # type: ignore[attr-defined]
    cut = threading.Event()

    def stop() -> None:  # socket timeouts are per read: a server dripping bytes beats them
        cut.set()
        with contextlib.suppress(OSError, AttributeError):
            conn.sock.shutdown(socket.SHUT_RDWR)  # None until TCP connects

    timer = threading.Timer(remaining, stop)
    timer.daemon = True
    timer.start()
    try:
        try:
            conn.connect()  # shortcut: name resolution is not bounded by the deadline
        except OSError as e:  # SSLError and a handshake timeout included
            if conn.sock is not None:  # TCP connected, TLS did not finish: not a refusal
                return "unknown", f"TLS handshake did not complete: {e or type(e).__name__}"
            return "unreachable", str(e) or type(e).__name__
        conn.request("GET", route, headers={"Accept": "application/json", "User-Agent": "agentsec"})
        resp = conn.getresponse()
        body, size = b"", 0
        while size <= MAX_BODY_BYTES:
            chunk = resp.read1(min(65536, MAX_BODY_BYTES + 1 - size))
            if not chunk:
                break
            body, size = body + chunk, size + len(chunk)
    except (OSError, http.client.HTTPException) as e:
        if cut.is_set() or isinstance(e, TimeoutError):
            return "unknown", f"{route}: no whole answer in time"
        return "unknown", f"{route}: {e or type(e).__name__}"
    finally:
        timer.cancel()
        conn.close()  # also the raw socket left by a failed TLS handshake
    if cut.is_set():  # the cut can also look like the end of the body
        return "unknown", f"{route}: no whole answer in time"
    code = resp.status
    # Ollama and llama-server answer 403 to a Host or Origin they do not allow (their
    # DNS-rebinding guard), with or without a key: only 401, or a 403 asking for credentials,
    # says a key is required.
    if code == 401 or (code == 403 and resp.getheader("WWW-Authenticate")):
        return "auth_required", f"{route}: HTTP {code}"
    if code == 403:
        return "unknown", (
            f"{route}: HTTP 403 with no WWW-Authenticate: the server may have rejected the "
            "request's Host or Origin, not asked for credentials. Probe it by 127.0.0.1 or "
            "a host name it allows"
        )
    if 300 <= code < 400:
        return "unknown", f"{route}: HTTP {code} redirect not followed"
    if not 200 <= code < 300:
        return "unknown", f"{route}: HTTP {code}"
    if size > MAX_BODY_BYTES:
        return "unknown", f"{route}: HTTP {code}, body over {MAX_BODY_BYTES} bytes not read"
    if _looks_open(route, body):
        return "open", f"{route}: HTTP {code} without credentials"
    return "unknown", f"{route}: HTTP {code}, not a model list"


def endpoint_origin(url: str) -> SplitResult:
    """``scheme://host:port`` of ``url``; a path is dropped, the routes are fixed."""
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        # urlsplit silently drops tabs and line breaks, which would name a different host.
        raise ValueError(f"{url!r}: whitespace or a control character in the URL")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{url!r}: not an http(s) URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{url!r}: user info in the URL; the check sends no credentials")
    try:
        parts.hostname.encode("idna")  # what http.client sends; a lone surrogate fails here
    except UnicodeError as e:
        raise ValueError(f"{url!r}: host name cannot be encoded ({e})") from None
    port = parts.port or (443 if parts.scheme == "https" else 80)  # ValueError on a bad port
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return urlsplit(f"{parts.scheme}://{host}:{port}")


def probe_endpoints(urls: list[str], timeout: float = 3.0) -> list[dict[str, str]]:
    """One row per model endpoint; ``status`` is ``open`` (a finding), ``auth_required``,
    ``unreachable`` or ``unknown``.

    Only unauthenticated GETs of :data:`MODEL_ROUTES` on each URL given: nothing else is
    contacted, no credential, body or generation request is sent, no redirect is followed.
    Each endpoint gets ``timeout`` seconds in all (name resolution aside).
    """
    rows: list[dict[str, str]] = []
    for origin in dict.fromkeys(endpoint_origin(u) for u in urls):
        deadline = time.monotonic() + timeout
        results: list[tuple[str, str]] = []
        for route in MODEL_ROUTES:
            results.append(_get(origin, route, deadline))
            if results[-1][0] in ("open", "unreachable"):
                break  # the answer is known, or the server is gone: send nothing more
        statuses = {s for s, _ in results}
        # Fail closed: a pass needs every route to refuse, or nothing to have answered at all.
        if "open" in statuses:
            status = "open"
        elif results[0][0] == "unreachable":
            status = "unreachable"
        elif statuses == {"auth_required"}:
            status = "auth_required"
        else:
            status = "unknown"
        detail = "; ".join(d for s, d in results if s == status or status == "unknown")
        rows.append({"url": origin.geturl(), "status": status, "detail": detail})
    return rows
