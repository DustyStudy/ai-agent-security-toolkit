"""Input size caps at each entry point: over the cap is refused fail-closed, at the cap works.

* Claude Code hook stdin (``agentsec hook``, ``agentsec hook-remote``): MAX_EVENT_BYTES.
* PDP HTTP server: ``max_body`` (413), Content-Length required (411).
* Gateway /mcp: ``max_body_bytes`` on requests (413), ``max_response_bytes`` on upstream answers.
  The per-result scan cap (DEFAULT_MAX_SCAN_CHARS) is covered in test_secfix_r30_mcp_gateway.py.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time

import pytest

from agentsec.cli import main
from agentsec.commands import pdp as cli_pdp
from agentsec.integrations import claude_code
from tests.conftest import child_pythonpath
from tests.test_claude_code_hook import cli_args, pre, state, workspace
from tests.test_l5_pdp import AUTH, LIVE_S, FakeClient, engine, key, req, server

__all__ = ["cli_args", "engine", "key", "server", "state", "workspace"]  # fixtures, reused

CAP = 4096


def sized(event: dict, size: int) -> bytes:
    """``event`` padded (in a field the hook ignores) to exactly ``size`` bytes of JSON."""
    event["transcript_pad"] = ""
    raw = json.dumps(event).encode()
    event["transcript_pad"] = "x" * (size - len(raw))
    raw = json.dumps(event).encode()
    assert len(raw) == size
    return raw


class Stdin:
    """A binary stdin that records how much each read asked for."""

    def __init__(self, raw: bytes) -> None:
        self.buffer = self
        self._io = io.BytesIO(raw)
        self.asked: list[int] = []

    def read(self, n: int = -1) -> bytes:
        self.asked.append(n)
        return self._io.read(n)


# ------------------------------------------------------------------------- hook stdin


def test_hook_input_cap_default_is_8_mib():
    assert claude_code.MAX_EVENT_BYTES == 8 << 20


def run_hook(monkeypatch, capsys, raw, cli_args):
    stdin = Stdin(raw)
    monkeypatch.setattr(sys, "stdin", stdin)
    code = main(["hook", *cli_args])
    return code, capsys.readouterr(), stdin.asked


def test_hook_input_at_the_cap_is_handled(monkeypatch, capsys, cli_args):
    monkeypatch.setattr(claude_code, "MAX_EVENT_BYTES", CAP)
    raw = sized(pre("WebSearch", query="q"), CAP)
    code, out, asked = run_hook(monkeypatch, capsys, raw, cli_args)
    assert code == 0, out.err
    assert asked == [CAP + 1]  # never an unbounded read


def test_hook_input_over_the_cap_blocks_unread_and_taints(monkeypatch, capsys, cli_args, state):
    monkeypatch.setattr(claude_code, "MAX_EVENT_BYTES", CAP)
    raw = sized(pre("WebSearch", query="q"), CAP * 4)
    code, out, asked = run_hook(monkeypatch, capsys, raw, cli_args)
    assert (code, out.out) == (2, "")
    assert out.err.strip() == f"agentsec hook: blocked, ValueError: hook input over {CAP} bytes"
    assert asked == [CAP + 1]
    # It may be a tool result the model has already seen: its session is tainted.
    record = claude_code._state_file(state, "s1").read_text()
    assert "tool result not parsed" in record


def pipe_to_hook(raw: bytes, cli_args) -> tuple[int, str, float]:
    """Run ``agentsec hook`` as a real process with ``raw`` on a real stdin pipe."""
    code, _, err, took = run_agentsec(raw, ["hook", *cli_args])
    return code, err, took


def run_agentsec(
    raw: bytes, argv: list[str], prelude: str = "", env: dict[str, str] | None = None
) -> tuple[int, str, str, float]:
    """``agentsec *argv`` through the console-script shim, ``prelude`` run first (a stub)."""
    entry = "import _agentsec_entry,sys; sys.argv=['agentsec',*sys.argv[1:]]"
    code_text = f"{prelude}\n{entry}; sys.exit(_agentsec_entry.main())"
    command = [sys.executable, "-c", code_text, *argv]
    env = {**os.environ, **(env or {}), "PYTHONPATH": child_pythonpath()}
    started = time.monotonic()
    proc = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
    )
    out: dict[str, bytes] = {}

    def write() -> None:
        try:
            assert proc.stdin is not None
            proc.stdin.write(raw)
            proc.stdin.close()
        except OSError:
            pass  # the child stopped reading at the cap (BrokenPipe, or EINVAL on Windows)

    def drain(name: str, stream) -> None:
        out[name] = stream.read()

    threads = [
        threading.Thread(target=write, daemon=True),
        threading.Thread(target=drain, args=("err", proc.stderr), daemon=True),
        threading.Thread(target=drain, args=("out", proc.stdout), daemon=True),
    ]
    for t in threads:
        t.start()
    code = proc.wait(timeout=60)
    took = time.monotonic() - started
    for t in threads:
        t.join(60)
    text = {k: v.decode("utf-8", "replace") for k, v in out.items()}
    return code, text.get("out", ""), text.get("err", ""), took


def bash_event(size: int) -> bytes:
    """A Bash PreToolUse event of exactly ``size`` bytes of JSON."""
    raw = json.dumps(pre("Bash", command="")).encode()
    raw = json.dumps(pre("Bash", command="x" * (size - len(raw)))).encode()
    assert len(raw) == size
    return raw


def test_a_real_9_mib_event_is_refused_at_the_real_cap_and_1_mib_is_not(cli_args):
    cap = claude_code.MAX_EVENT_BYTES
    code, err, took = pipe_to_hook(bash_event(9 << 20), cli_args)
    assert code == 2, err
    assert f"hook input over {cap} bytes" in err
    assert took < 15, took

    code, err, _ = pipe_to_hook(bash_event(1 << 20), cli_args)
    assert code in (0, 2), err  # allowed, or a policy decision
    assert f"hook input over {cap} bytes" not in err


def startup_s(cli_args) -> float:
    """How long a trivial allowed call takes end to end: interpreter start and imports."""
    code, err, took = pipe_to_hook(ALLOWED, cli_args)
    assert code == 0, err
    return took


def test_a_7_9_mib_command_is_denied_for_its_size_within_seconds(cli_args):
    base = startup_s(cli_args)
    code, err, took = pipe_to_hook(bash_event(int(7.9 * (1 << 20))), cli_args)
    assert code == 2, err
    assert err.strip() == (
        "agentsec policy: sensitive data in arguments (scan_limit); "
        "argument 'command': longer than 8000 characters"
    )
    assert took - base < 5, (took, base)


def run_remote(monkeypatch, capsys, raw, tmp_path):
    fake = FakeClient({"action": "allow"})
    monkeypatch.setattr("agentsec.pdp.client.PdpClient", lambda *a, **k: fake)
    monkeypatch.setenv(cli_pdp.TOKEN_ENV, "t" * 40)
    stdin = Stdin(raw)
    monkeypatch.setattr(sys, "stdin", stdin)
    args = argparse.Namespace(
        pdp_url="http://127.0.0.1:9",
        token_file=None,
        timeout=1,
        block_approvals=False,
        state_dir=str(tmp_path),
    )
    code = cli_pdp.cmd_hook_remote(args)
    return code, capsys.readouterr(), stdin.asked, fake.calls


def test_hook_remote_input_at_the_cap_is_checked(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(claude_code, "MAX_EVENT_BYTES", CAP)
    raw = sized(pre("WebSearch", query="q"), CAP)
    code, out, asked, calls = run_remote(monkeypatch, capsys, raw, tmp_path)
    assert code == 0, out.err
    assert asked == [CAP + 1] and [k for k, _ in calls] == ["tool-call"]


def test_hook_remote_input_over_the_cap_blocks_and_is_never_checked(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(claude_code, "MAX_EVENT_BYTES", CAP)
    raw = sized(pre("WebSearch", query="q"), CAP * 4)
    code, out, asked, calls = run_remote(monkeypatch, capsys, raw, tmp_path)
    assert (code, out.out) == (2, "")
    assert f"hook input over {CAP} bytes" in out.err
    assert asked == [CAP + 1]
    # Only the taint reaches the PDP, never the call itself.
    assert [k for k, _ in calls] == ["input"]


# ------------------------------------------------------------------------- PDP server


def check_input_body(size: int) -> bytes:
    raw = json.dumps({"text": "", "session_id": "s"}).encode()
    body = json.dumps({"text": "x" * (size - len(raw)), "session_id": "s"}).encode()
    assert len(body) == size
    return body


def test_pdp_body_at_max_body_is_checked(server):
    status, _, body = req(
        server, "POST", "/v1/check/input", raw=check_input_body(server.max_body), headers=AUTH
    )
    assert status == 200 and json.loads(body)["action"] != "block"


def test_pdp_body_over_max_body_is_413_block(server):
    status, _, body = req(
        server, "POST", "/v1/check/input", raw=check_input_body(server.max_body + 1), headers=AUTH
    )
    answer = json.loads(body)
    assert status == 413 and answer["action"] == "block"
    assert answer["reason_code"] == "pdp.too_large"


def test_pdp_body_without_content_length_is_411(server):
    head = "".join(f"{k}: {v}\r\n" for k, v in AUTH.items())
    msg = "POST /v1/check/input HTTP/1.1\r\nHost: x\r\nConnection: close\r\n" + head + "\r\n"
    with socket.create_connection(("127.0.0.1", server.server_port), timeout=LIVE_S) as s:
        s.sendall(msg.encode() + b'{"text":"x"}')
        s.shutdown(socket.SHUT_WR)
        answer = b""
        while chunk := s.recv(65536):
            answer += chunk
    assert answer.startswith(b"HTTP/1.0 411") or answer.startswith(b"HTTP/1.1 411")
    assert b'"action": "block"' in answer


# ------------------------------------------------------------------------- gateway /mcp


def mcp_imports():
    pytest.importorskip("mcp")
    pytest.importorskip("uvicorn")
    return pytest.importorskip("httpx2")


def initialize_body(size: int) -> bytes:
    def body(pad: str) -> bytes:
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "t" + pad, "version": "1"},
                },
            }
        ).encode()

    out = body("x" * (size - len(body(""))))
    assert len(out) == size
    return out


@pytest.fixture
def small_mcp(tmp_path):
    mcp_imports()
    import dataclasses

    from agentsec.gateway import Gateway
    from agentsec.middleware.audit import MemorySink
    from tests.test_gateway_mcp import Upstreams, docs_server, serving, write_config

    cfg = dataclasses.replace(write_config(tmp_path), max_body_bytes=CAP)
    app = Gateway(
        cfg,
        sink=MemorySink(),
        mcp_connector=Upstreams(docs=docs_server()).connect,
        allow_unprotected_header_identity=True,  # as test_gateway_mcp's own fixture
    )
    with serving(app) as url:
        yield url


def post_mcp(url, content):
    import asyncio

    httpx2 = mcp_imports()
    from tests.test_gateway_mcp import headers

    async def main():
        hdrs = {
            **headers(),
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        async with httpx2.AsyncClient(timeout=LIVE_S) as http:
            return await http.post(url, content=content, headers=hdrs)

    return asyncio.run(main())


def test_mcp_request_at_max_body_bytes_is_served(small_mcp):
    resp = post_mcp(small_mcp, initialize_body(CAP))
    assert resp.status_code == 200 and resp.headers.get("mcp-session-id")


def test_mcp_request_over_max_body_bytes_is_413(small_mcp):
    resp = post_mcp(small_mcp, initialize_body(CAP + 1))
    assert resp.status_code == 413 and not resp.headers.get("mcp-session-id")


def test_mcp_chunked_request_over_max_body_bytes_is_413(small_mcp):
    body = initialize_body(CAP * 4)

    async def chunks():
        for i in range(0, len(body), 1000):
            yield body[i : i + 1000]

    resp = post_mcp(small_mcp, chunks())
    assert resp.status_code == 413 and not resp.headers.get("mcp-session-id")


@pytest.mark.parametrize("size", [5000, 5001])
def test_mcp_upstream_response_cap(size):
    import asyncio

    httpx2 = mcp_imports()
    from agentsec.gateway import mcp as gwmcp

    async def main():
        async def body():
            for i in range(0, size, 1000):
                yield b"x" * min(1000, size - i)

        big = httpx2.MockTransport(lambda request: httpx2.Response(200, content=body()))
        capped = gwmcp._capped_transport(httpx2, big, 5000)
        async with httpx2.AsyncClient(transport=capped) as http:
            return (await http.get("http://upstream.internal/mcp")).content

    if size > 5000:
        with pytest.raises(gwmcp.UpstreamTooLarge):
            asyncio.run(main())
    else:
        assert len(asyncio.run(main())) == size


# ----------------------------------------------------- early refusal of an oversized argument


def test_an_argument_past_the_scan_limit_skips_the_slow_passes(monkeypatch, workspace, state):
    from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS
    from agentsec.sandbox import guard as guard_mod
    from tests.test_claude_code_hook import guard_for

    def never(*_a, **_k):
        raise AssertionError("a slow pass ran on an argument the DLP scan limit already denies")

    monkeypatch.setattr(claude_code, "unquoted", never)
    monkeypatch.setattr(claude_code, "check_arg", never)
    monkeypatch.setattr(guard_mod, "check_arg", never)
    monkeypatch.setattr(guard_mod.ToolGuard, "_content_reasons", never)
    command = "git push --force " + "x" * DEFAULT_MAX_SCAN_CHARS
    result = claude_code.handle(pre("Bash", command=command), guard_for(workspace), state)
    assert result.exit_code == claude_code.BLOCK
    assert result.stderr == (
        "agentsec policy: sensitive data in arguments (scan_limit); "
        "argument 'command': longer than 8000 characters"
    )


def test_an_argument_under_the_scan_limit_gets_every_check(workspace, state):
    from tests.test_claude_code_hook import guard_for

    command = "git push --force origin main " + "x" * 9000  # over max_length, under the limit
    result = claude_code.handle(pre("Bash", command=command), guard_for(workspace), state)
    assert result.exit_code == claude_code.BLOCK
    assert "longer than 8000 characters" in result.stderr
    assert "matches denied pattern" in result.stderr


# ------------------------------------------------------------------------ hook deadline

SLOW = (
    "import time\n"
    "from agentsec.integrations import claude_code as c\n"
    "c.handle = c.handle_remote = lambda *a, **k: time.sleep(60)\n"
)
ALLOWED = json.dumps(pre("WebSearch", query="q")).encode()
# Far under the stub's 60 s sleep, so it proves the deadline cut the call; wide because the
# startup baseline is a separate process and can differ by seconds under -n auto.
DEADLINE_MARGIN_S = 20.0


# The deadline counts from the command's start, after the interpreter and imports: the
# timings below are measured over a fast call's own time (startup_s).


def test_a_slow_hook_blocks_at_its_deadline(cli_args):
    base = startup_s(cli_args)
    code, out, err, took = run_agentsec(ALLOWED, ["hook", *cli_args, "--deadline", "1"], SLOW)
    assert (code, out) == (2, "")
    assert err.strip() == "agentsec hook: blocked, deadline of 1 s passed"
    assert took - base < DEADLINE_MARGIN_S, (took, base)


def test_a_slow_hook_remote_blocks_at_its_deadline_and_marks_taint(cli_args, tmp_path):
    base = startup_s(cli_args)
    argv = ["hook-remote", "--pdp-url", "http://127.0.0.1:9", "--state-dir", str(tmp_path)]
    env = {cli_pdp.TOKEN_ENV: "t" * 40, "AGENTSEC_HOOK_DEADLINE_S": "1"}
    code, out, err, took = run_agentsec(ALLOWED, argv, SLOW, env)
    assert (code, out) == (2, "")
    assert err.strip() == "agentsec hook-remote: blocked, deadline of 1 s passed"
    assert took - base < DEADLINE_MARGIN_S, (took, base)
    assert claude_code._taint_marker(tmp_path, "s1").exists()  # replayed before the next call


def test_a_normal_allow_is_unaffected_by_the_deadline(cli_args):
    code, out, err, _ = run_agentsec(ALLOWED, ["hook", *cli_args, "--deadline", "30"])
    assert (code, out, err) == (0, "", "")


def test_the_watchdog_never_fires_once_a_decision_is_claimed(monkeypatch, capsys):
    from agentsec.integrations import hook_deadline

    fired: list[int] = []
    monkeypatch.setattr(hook_deadline.os, "_exit", fired.append)
    dog = hook_deadline.Watchdog(0.2, "hook")
    assert dog.claim()
    time.sleep(0.5)
    assert fired == [] and capsys.readouterr().err == ""
    late = hook_deadline.Watchdog(0.1, "hook")
    time.sleep(0.4)
    assert fired == [2] and not late.claim()
    assert capsys.readouterr().err == "agentsec hook: blocked, deadline of 0.1 s passed\n"


@pytest.mark.parametrize("flag", ["0", "-1", "nan", "inf", "abc"])
def test_a_bad_deadline_flag_blocks(monkeypatch, capsys, cli_args, flag):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(ALLOWED)))
    assert main(["hook", *cli_args, f"--deadline={flag}"]) == 2


def test_a_bad_deadline_env_blocks_and_the_flag_wins(monkeypatch, capsys, cli_args):
    monkeypatch.setenv("AGENTSEC_HOOK_DEADLINE_S", "abc")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(ALLOWED)))
    assert main(["hook", *cli_args]) == 2
    assert "AGENTSEC_HOOK_DEADLINE_S" in capsys.readouterr().err
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(ALLOWED)))
    assert main(["hook", *cli_args, "--deadline", "5"]) == 0
