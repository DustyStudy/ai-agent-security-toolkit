"""The shared HTTP server pieces: a socket error in a request thread prints no traceback (a client
cut at a deadline is routine, and a traceback each is log noise anyone can drive)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler

from agentsec._httpserve import CappedServer


def test_socket_errors_are_quiet_and_others_still_print(capsys) -> None:
    srv = CappedServer(("127.0.0.1", 0), BaseHTTPRequestHandler, max_concurrent=1)
    try:
        for exc in (ConnectionResetError(10054, "reset"), ConnectionAbortedError(), TimeoutError()):
            try:
                raise exc
            except OSError:
                srv.handle_error(None, ("127.0.0.1", 1))
        assert capsys.readouterr().err == ""
        try:
            raise ValueError("boom")
        except ValueError:
            srv.handle_error(None, ("127.0.0.1", 1))
        assert "ValueError: boom" in capsys.readouterr().err
    finally:
        srv.server_close()


def test_a_server_side_os_error_still_prints(capsys) -> None:
    srv = CappedServer(("127.0.0.1", 0), BaseHTTPRequestHandler, max_concurrent=1)
    try:
        try:
            raise FileNotFoundError(2, "No such file", "policy.json")
        except OSError:
            srv.handle_error(None, ("127.0.0.1", 1))
        assert "FileNotFoundError" in capsys.readouterr().err
    finally:
        srv.server_close()
