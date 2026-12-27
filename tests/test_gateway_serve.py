"""The gateway's HTTP server settings, against a real uvicorn: the request-head deadline, clients
that do not read their answers, and connections reset before they are accepted."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import socket
import struct
import sys
import threading
import time

import pytest

from agentsec.gateway import header_timeout_protocol

uvicorn = pytest.importorskip("uvicorn")

TIMEOUT = 0.5
# (the time without progress a slow client is cut off after, what it reads in 12 times that).
# macOS takes an answer into the kernel in bursts of several 100 KB: at 400 KB/s, a client that
# keeps reading shows no progress for over half a second.
SLOW = (1.5, 24_000_000) if sys.platform == "darwin" else (TIMEOUT, 2_400_000)


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    if scope["path"] == "/block":
        time.sleep(TIMEOUT)  # the whole event loop, so new connections wait to be accepted
    if scope["path"] == "/slow":
        await asyncio.sleep(3 * TIMEOUT)  # longer than the head deadline
    body = b"ok"
    if scope["path"].startswith("/bytes/"):
        body = b"x" * int(scope["path"].removeprefix("/bytes/"))
    length = [(b"content-length", b"%d" % len(body))]
    await send({"type": "http.response.start", "status": 200, "headers": length})
    await send({"type": "http.response.body", "body": body})


@contextlib.contextmanager
def serving(protocol, **config):
    # Bound here and handed to uvicorn, so no other process can take the port in between.
    sock = socket.socket()
    # Small, and inherited by accepted sockets: an unread answer stays in the server's memory.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            http=protocol,
            ws="none",  # as serve() runs it
            lifespan="off",
            log_level="error",
            **config,
        )
    )
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started
    try:
        yield server, sock.getsockname()[1]
    finally:
        server.should_exit = server.force_exit = True
        thread.join(timeout=10)


@pytest.fixture(scope="module")
def port():
    # A long keep-alive, so only the head deadline can close a connection here.
    with serving(header_timeout_protocol(TIMEOUT), timeout_keep_alive=30) as (_, port):
        yield port


def connect(port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.settimeout(10)
    return sock


def closed_within(sock, seconds):
    """True if the server closes the connection (EOF) within ``seconds``."""
    sock.settimeout(seconds)
    try:
        return sock.recv(1) == b""
    except TimeoutError:
        return False
    except ConnectionError:
        return True


def response(sock):
    data = b""
    while not data.endswith(b"ok"):
        chunk = sock.recv(4096)
        assert chunk, f"connection closed after {data!r}"
        data += chunk
    return data


GET = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"


def test_a_connection_that_sends_nothing_is_closed(port):
    with connect(port) as sock:
        start = time.monotonic()
        assert closed_within(sock, 10 * TIMEOUT)
        assert time.monotonic() - start >= TIMEOUT * 0.8


def test_a_request_head_sent_a_byte_at_a_time_is_closed_at_the_deadline(port):
    with connect(port) as sock:
        start = time.monotonic()
        closed = False
        for byte in b"GET / HTTP/1.1\r\nHost: x\r\nX-Pad: " + b"a" * 200:
            try:
                sock.sendall(bytes([byte]))
            except ConnectionError:
                closed = True
                break
            time.sleep(TIMEOUT / 10)  # every byte arrives well inside the deadline
            if time.monotonic() - start > 3 * TIMEOUT:
                break
        assert closed or closed_within(sock, TIMEOUT)
        assert time.monotonic() - start < 4 * TIMEOUT


def test_requests_are_served_and_a_kept_alive_connection_can_wait(port):
    with connect(port) as sock:
        sock.sendall(GET)
        assert response(sock).startswith(b"HTTP/1.1 200")
        time.sleep(2 * TIMEOUT)  # idle between requests: the keep-alive timer's job, not ours
        sock.sendall(GET)
        assert response(sock).startswith(b"HTTP/1.1 200")


def test_a_slow_response_is_not_cut_off(port):
    with connect(port) as sock:
        sock.sendall(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        assert response(sock).startswith(b"HTTP/1.1 200")


def test_a_stalled_second_head_on_a_kept_alive_connection_is_closed(port):
    with connect(port) as sock:
        sock.sendall(GET)
        assert response(sock).startswith(b"HTTP/1.1 200")
        sock.sendall(b"GET / HTTP/1.1\r\nHost")  # and then nothing
        assert closed_within(sock, 10 * TIMEOUT)


def test_an_upgrade_request_is_answered_as_plain_http(port):
    # RFC 6455's sample nonce, encoded here so secret scanners do not flag a base64 literal.
    key = base64.b64encode(b"the sample nonce")
    with connect(port) as sock:
        sock.sendall(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            b"Sec-WebSocket-Key: " + key + b"\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        assert response(sock).startswith(b"HTTP/1.1 200")  # not a 101: no protocol handoff


def test_a_partial_head_pipelined_behind_a_request_is_closed(port):
    with connect(port) as sock:
        sock.sendall(GET + b"GET / HTTP/1.1\r\nHost")
        assert response(sock).startswith(b"HTTP/1.1 200")
        assert closed_within(sock, 10 * TIMEOUT)


# ------------------------------------------------------------ clients that do not read


def ask(port, size, headers, count=1):
    """``count`` requests for ``size`` bytes each on a socket with a small receive window."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.settimeout(10)
    sock.connect(("127.0.0.1", port))
    get = b"GET /bytes/%d HTTP/1.1\r\nHost: x\r\n" % size
    sock.sendall((get + b"\r\n") * (count - 1) + get + headers + b"\r\n")
    return sock


def connections_reach(server, count, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if len(server.server_state.connections) == count:
            return True
        time.sleep(0.02)
    return False


CLOSE = b"Connection: close\r\n"


@pytest.mark.parametrize(
    ("size", "headers", "count"),
    [
        (5_000_000, b"", 1),  # over the transport's 64 KiB mark: writing is paused
        pytest.param(  # under it: close() waits for the client to read the rest
            *(20_000, CLOSE, 3),
            marks=pytest.mark.skipif(
                sys.platform == "darwin", reason="the kernel takes the whole answer"
            ),
        ),
    ],
)
def test_a_client_that_never_reads_its_answer_is_cut_off(size, headers, count):
    with serving(header_timeout_protocol(10, TIMEOUT)) as (server, port):
        with ask(port, size, headers, count):
            assert connections_reach(server, 1, 5)
            time.sleep(TIMEOUT / 2)
            assert len(server.server_state.connections) == 1  # held by the unread answer
            assert connections_reach(server, 0, 10 * TIMEOUT)


@pytest.mark.parametrize("headers", [b"", CLOSE])
def test_a_slow_client_that_keeps_reading_gets_the_whole_answer(headers):
    # Three answers, each read in twice the most a client may go without progress. Windows takes
    # the first two into the kernel whole, so only the third shows a cut there.
    limit_s, size = SLOW
    total_s = 12 * limit_s
    protocol = header_timeout_protocol(10, limit_s)
    with serving(protocol) as (_, port), ask(port, size // 3, headers, 3) as c:
        start, got = time.monotonic(), 0
        while got < size:
            chunk = c.recv(65536)
            assert chunk, f"cut off after {got} bytes"
            got += len(chunk)
            time.sleep(max(0.0, start + got / size * total_s - time.monotonic()))
        assert time.monotonic() - start > 10 * limit_s


# ----------------------------------------------- connections reset before the accept


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows uses asyncio's proactor loop")
def test_connections_reset_before_the_accept_do_not_close_the_listener(caplog):
    protocol = header_timeout_protocol(30)
    with serving(protocol, loop="agentsec.gateway:windows_loop") as (_, port), connect(port) as c:
        c.sendall(b"GET /block HTTP/1.1\r\nHost: x\r\n\r\n")
        for _ in range(500):
            with socket.socket() as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
                sock.connect(("127.0.0.1", port))  # refused once the listener is gone
        # More sockets than select() takes on Windows (512), which rules out a selector loop.
        idle = [connect(port) for _ in range(600)]
        with connect(port) as sock:
            sock.sendall(GET)
            assert response(sock).startswith(b"HTTP/1.1 200")
        for sock in idle:
            sock.close()
    assert "accept_coro" not in caplog.text  # a traceback per reset would fill the log
