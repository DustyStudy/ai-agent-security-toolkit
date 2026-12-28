"""PDP and integration fixes, Dec 27: a body the upstream decodes another way (I1), quotas per client
behind Envoy (I3), value labels at the PDP (I4), a store outage on the Envoy path (I5), empty flag
values (I6), paging a real ClientSession (I7) and a second writer on one audit file (H2). The
LangGraph Command fix (I2) is tested in test_l6_integrations.py."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from agentsec import keys  # noqa: E402
from agentsec.cli import main  # noqa: E402
from agentsec.integrations.mcp import GuardedMCPClient, ToolPins  # noqa: E402
from agentsec.middleware.audit import AuditLogger, FileSink, verify_file  # noqa: E402
from agentsec.pdp import auth  # noqa: E402
from agentsec.pdp.engine import Engine, Tenant  # noqa: E402
from agentsec.pdp.server import _JSON_TYPE, PdpServer, tls_context  # noqa: E402
from agentsec.pdp.sessions import StoreSessions, session_key  # noqa: E402
from agentsec.sandbox import Policy, ToolDenied, ToolGuard  # noqa: E402
from agentsec.state import StateError, open_store  # noqa: E402
from tests.test_l5_pdp import AUTH, ENVOY, POLICY, TOKEN, req, rpc  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
MCP = "/envoy/ext_authz/mcp"
LISTING = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


@pytest.fixture
def serve(tmp_path):
    started = []

    def start(engine: Engine | None = None, **kw) -> PdpServer:
        engine = engine or Engine(Policy.from_dict(POLICY), tmp_path / "state", profile="balanced")
        kw = {"envoy_identity_header": "x-user", **kw}
        srv = PdpServer(("127.0.0.1", 0), engine, {TOKEN: "ci"}, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        started.append(srv)
        return srv

    yield start
    for srv in started:
        srv.shutdown()
        srv.server_close()


def _envoy(content_type: str | None, **more: str) -> dict[str, str]:
    headers = {k: v for k, v in ENVOY.items() if k != "Content-Type"}
    return headers | ({} if content_type is None else {"Content-Type": content_type}) | more


# -- I1 ----------------------------------------------------------------------------------------
def _smuggled() -> bytes:
    """tools/list when read as UTF-8, tools/call when read as UTF-7."""
    call = '","method":"tools/call","params":{"name":"rm_rf","arguments":{}},"jsonrpc":"2.0"}'
    hidden = "+" + __import__("base64").b64encode(call.encode("utf-16-be")).decode().rstrip("=")
    body = '{"jsonrpc":"2.0","method":"tools/list","id":"' + hidden + '-"}'
    assert json.loads(body)["method"] == "tools/list"
    assert '"method":"tools/call"' in body.encode().decode("utf-7")
    return body.encode()


@pytest.mark.parametrize(
    "content_type",
    [
        None,
        "",
        "application/json; charset=utf-7",
        "application/json; charset=UTF-7",
        'application/json; charset="utf-7"',
        "application/json; charset=utf-8; charset=utf-7",
        'application/json; x="; charset=utf-8"; charset=utf-7',
        'application/json; x="a;charset=utf-7"; charset=utf-8',
        "application/json; charset*=utf-7''utf-7",
        "application/json; charset=utf-8, application/json; charset=utf-7",
        "application/json, application/json; charset=utf-7",
        "application/json; charset=utf-16le",
        "application/json; charset=iso-8859-1",
        'application/json; charset="utf-8',
        "application/json;",
        # Not JSON: the upstream may read a form in it (id: "&method=tools/call&...").
        "application/x-www-form-urlencoded",
        "multipart/form-data; boundary=x",
        "text/plain",
    ],
)
def test_envoy_refuses_a_body_the_upstream_may_decode_another_way(serve, content_type):
    srv = serve()
    status, _, raw = req(srv, "POST", MCP, raw=_smuggled(), headers=_envoy(content_type))
    assert status == 403
    assert "allowed_headers" in json.loads(raw)["reasons"][0]


@pytest.mark.parametrize(
    "content_type",
    [
        "application/json",
        "Application/JSON",
        "application/json; charset=utf-8",
        "application/json;charset=UTF-8",
        'application/json ; charset="utf-8"',
        "application/json; Charset=utf8",
        "application/json-rpc",
        "application/vnd.acme+json",
    ],
)
def test_envoy_still_takes_json_in_utf8(serve, content_type):
    srv = serve()
    assert req(srv, "POST", MCP, rpc("lookup"), _envoy(content_type))[0] == 200
    assert req(srv, "POST", MCP, rpc("rm_rf"), _envoy(content_type))[0] == 403


def test_envoy_needs_no_content_type_without_a_body(serve):
    srv = serve()
    for method in ("GET", "HEAD", "DELETE", "OPTIONS"):
        assert req(srv, method, MCP, headers=_envoy(None))[0] == 200


def test_envoy_refuses_other_unicode_encodings_and_compression(serve):
    srv = serve()
    text = json.dumps(LISTING)
    json_type = _envoy("application/json")
    for codec in ("utf-16", "utf-16-le", "utf-32", "utf-8-sig"):
        assert req(srv, "POST", MCP, raw=text.encode(codec), headers=json_type)[0] == 403, codec
    for encoding in ("br", "gzip", "identity, br", ""):
        headers = _envoy("application/json", **{"Content-Encoding": encoding})
        assert req(srv, "POST", MCP, LISTING, headers)[0] == 403, encoding
    headers = _envoy("application/json", **{"Content-Encoding": "identity"})
    assert req(srv, "POST", MCP, LISTING, headers)[0] == 200


def test_the_content_type_check_is_linear():
    for text in ("application/" + "a" * 60_000, "application/json" + " " * 60_000 + "x"):
        started = time.perf_counter()
        assert not _JSON_TYPE.fullmatch(text)
        assert time.perf_counter() - started < 1


def test_the_envoy_examples_forward_what_the_pdp_needs():
    yaml = pytest.importorskip("yaml")
    base = ROOT / "examples" / "deploy" / "envoy-istio"
    envoy = json.dumps(yaml.safe_load((base / "envoy.yaml").read_text("utf-8")))
    istio = json.dumps(
        yaml.safe_load((base / "istio" / "extension-provider.yaml").read_text("utf-8"))
    )
    docs = (ROOT / "docs" / "PDP.md").read_text("utf-8")
    for name in ("content-type", "content-encoding"):
        assert json.dumps({"exact": name}) in envoy
        assert f'"{name}"' in istio
        assert f"{{exact: {name}}}" in docs
    strip = (base / "istio" / "mcp-authorization.yaml").read_text("utf-8")
    assert '{"remove": "content-encoding"}' in envoy and "remove: content-encoding" in strip


# -- I3 ----------------------------------------------------------------------------------------
def _as(user: str) -> dict[str, str]:
    return {**ENVOY, "x-user": user}


@pytest.fixture
def steady_minute(monkeypatch):
    """Quotas count per clock minute: do not let one end during a test."""
    from agentsec.pdp import server

    now = time.time()
    monkeypatch.setattr(server.time, "time", lambda: now)


def test_one_client_behind_envoy_does_not_use_up_the_others_minute(serve, steady_minute):
    srv = serve(requests_per_minute=3)
    assert [req(srv, "POST", MCP, LISTING, _as("mallory"))[0] for _ in range(5)] == [
        *[200] * 3,
        *[429] * 2,
    ]
    assert req(srv, "POST", MCP, rpc("lookup"), _as("alice"))[0] == 200


def test_checks_in_flight_are_counted_per_client(serve):
    srv = serve(caller_concurrent=1)
    assert srv.admit("ci", "ci\0mallory") is None
    assert req(srv, "POST", MCP, LISTING, _as("mallory"))[0] == 429
    for _ in range(3):  # and each request gives its own slot back
        assert req(srv, "POST", MCP, LISTING, _as("alice"))[0] == 200
    srv.release("ci\0mallory")
    assert req(srv, "POST", MCP, LISTING, _as("mallory"))[0] == 200


def test_a_batch_costs_as_many_checks_as_it_has_tool_calls(serve, steady_minute):
    srv = serve(requests_per_minute=4)
    status, _, raw = req(srv, "POST", MCP, [rpc("lookup", id_=i) for i in range(5)], _as("a"))
    assert status == 403 and json.loads(raw)["reason_code"] == "pdp.rate_limited"
    assert "batch of 5" in json.loads(raw)["reasons"][0]  # it could never pass: not a 429
    batch = [LISTING, *(rpc("lookup", id_=i) for i in range(3))]
    assert req(srv, "POST", MCP, batch, _as("a"))[0] == 200  # the refused one cost nothing
    assert req(srv, "POST", MCP, LISTING, _as("a"))[0] == 200  # a request with none costs one
    assert req(srv, "POST", MCP, LISTING, _as("a"))[0] == 429


def test_a_tenants_entry_for_the_envoy_caller_sets_each_clients_limit(
    serve, tmp_path, steady_minute
):
    tenants = {"ci": Tenant(requests_per_minute=1)}
    engine = Engine(Policy.from_dict(POLICY), tmp_path / "s", tenants=tenants)
    srv = serve(engine, requests_per_minute=100)
    for user in ("alice", "bob"):
        assert [req(srv, "POST", MCP, LISTING, _as(user))[0] for _ in range(2)] == [200, 429]


def test_without_an_identity_header_envoy_shares_the_callers_quota(serve, steady_minute):
    srv = serve(envoy_identity_header=None, requests_per_minute=2)
    assert req(srv, "POST", MCP, LISTING, ENVOY)[0] == 200
    assert req(srv, "POST", "/v1/check/output", {"text": "x"}, AUTH)[0] == 200
    assert req(srv, "POST", MCP, LISTING, ENVOY)[0] == 429


# -- I4 ----------------------------------------------------------------------------------------
FETCH = {"returns_untrusted": True}


@pytest.mark.parametrize(
    ("policy", "warned"),
    [
        ({"tools": {"fetch": FETCH, "post": {"public_sink": True}}}, True),
        (
            {
                "tools": {"fetch": FETCH, "post": {"side_effects": True}},
                "taint": {"enabled": False},
            },
            True,
        ),
        ({"tools": {"fetch": FETCH, "post": {"public_sink": True, "side_effects": True}}}, False),
        ({"tools": {"fetch": FETCH, "post": {"public_sink": True, "allow": False}}}, False),
        ({"tools": {"crm": {}, "post": {"public_sink": True}}}, False),
        (
            {
                "tools": {"fetch": FETCH, "post": {"public_sink": True}},
                "flow": {"value_labels": False},
            },
            False,
        ),
    ],
)
def test_the_pdp_says_which_tools_it_does_not_check_value_labels_for(
    tmp_path, caplog, policy, warned
):
    with caplog.at_level(logging.WARNING, logger="agentsec.pdp"):
        Engine(Policy.from_dict(policy), tmp_path / "a")
    assert ("value_labels" in caplog.text and "post" in caplog.text) is warned
    caplog.clear()
    tenants = {"bot": Tenant(policy=Policy.from_dict(policy))}
    with caplog.at_level(logging.WARNING, logger="agentsec.pdp"):
        Engine(Policy.from_dict(POLICY), tmp_path / "b", tenants=tenants)
    assert ("bot's policy" in caplog.text) is warned


# -- I5 ----------------------------------------------------------------------------------------
def test_a_store_outage_is_a_403_to_envoy_and_a_503_to_clients(serve, monkeypatch):
    srv = serve()

    def down(*_args, **_kw):
        raise StateError("store is down")

    monkeypatch.setattr(srv.engine.store, "incr", down)
    call = {"tool": "lookup", "session_id": "s"}
    for path, body, headers, status in (
        (MCP, rpc("lookup"), ENVOY, 403),
        ("/v1/check/tool-call", call, AUTH, 503),
    ):
        got, _, raw = req(srv, "POST", path, body, headers)
        assert (got, json.loads(raw)["reason_code"]) == (status, "pdp.unavailable")


def _raw(srv: PdpServer, method: str, path: str, body: bytes, headers: dict[str, str]) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", "Host: x", f"Content-Length: {len(body)}"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    out = b""
    with socket.create_connection(("127.0.0.1", srv.server_port), timeout=10) as sock:
        sock.sendall("\r\n".join([*lines, "", ""]).encode() + body)
        while chunk := sock.recv(65536):
            out += chunk
    return out


@pytest.mark.parametrize("method", ["TRACE", "PROPFIND", "QUERY", "LINK", "post", "X-Y"])
def test_an_unknown_method_is_a_403_to_envoy(serve, method):
    srv = serve(max_body=1000)
    # The second body is over the limit: left unread, the close would reset the answer away.
    for body in (json.dumps(rpc("rm_rf")).encode(), b"x" * 300_000):
        answer = _raw(srv, method, MCP, body, ENVOY)
        assert answer.startswith(b"HTTP/1.1 403 ") and b"pdp.bad_request" in answer
    assert _raw(srv, method, "/v1/check/tool-call", b"", AUTH).startswith(b"HTTP/1.1 501 ")


# -- I6 ----------------------------------------------------------------------------------------
SERVE = ["pdp", "serve", "--policy", "p", "--state-dir", "s", "--tokens-file", "t"]
CLEAR = ["pdp", "clear-session", "--state-dir", "s", "--caller", "ci"]
MINT = ["pdp", "mint-session", "--key", "k", "--caller", "ci"]
HOOK = ["hook", "--policy", "p", "--state-dir", "s"]


@pytest.mark.parametrize("empty", ["", " "])
@pytest.mark.parametrize(
    ("argv", "flag"),
    [
        *(
            (SERVE, flag)
            for flag in (
                "--client-ca",
                "--tenants",
                "--audit",
                "--signing-key",
                "--session-key",
                "--tls-cert",
                "--tls-key",
                "--tokens-file",
                "--state-dir",
            )
        ),
        (CLEAR, "--session"),
        (CLEAR, "--state-dir"),
        (MINT, "--session"),
        (HOOK, "--audit"),
        (HOOK, "--state-dir"),
        (["hook-remote", "--pdp-url", "http://127.0.0.1:1"], "--state-dir"),
        (["hook-remote", "--pdp-url", "http://127.0.0.1:1"], "--token-file"),
        (["pdp", "keygen", "--out", "unused.key"], "--kms-key-id"),
    ],
)
def test_an_empty_flag_value_is_refused(argv, flag, empty, capsys):
    try:
        code = main([*argv, flag, empty])
    except SystemExit as stopped:
        code = stopped.code
    assert code == 2  # which also blocks a hook's tool call
    err = capsys.readouterr().err
    assert flag in err and "is empty" in err


def test_a_client_ca_without_a_server_certificate_is_refused(tmp_path, capsys):
    assert main([*SERVE, "--client-ca", "ca.pem"]) == 2
    assert "--client-ca needs --tls-cert" in capsys.readouterr().err


def test_library_callers_cannot_drop_mtls_or_the_session_with_an_empty_string(monkeypatch):
    import ssl

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", lambda *_a, **_k: None)
    with pytest.raises(OSError):
        tls_context("c.pem", "k.pem", "")
    assert tls_context("c.pem", "k.pem").verify_mode == ssl.CERT_NONE
    key = keys.generate_private_key()
    for empty in ("", " "):
        with pytest.raises(ValueError, match="session"):
            auth.mint_session(key, "ci", session=empty)
    token = auth.mint_session(key, "ci", session=None)
    assert auth.verify_session(token, keys.public_pem(key)) == auth.Identity("ci", None)


# -- I7 ----------------------------------------------------------------------------------------
class _Paged:
    """mcp.ClientSession's list_tools: pages come through ``params``."""

    pages = {None: (["alpha"], "2"), "2": (["beta"], None)}

    async def list_tools(self, *, params=None):
        cursor = (
            params.get("cursor") if isinstance(params, dict) else getattr(params, "cursor", None)
        )
        names, following = self.pages[cursor]
        tools = [{"name": n, "description": n, "inputSchema": {}} for n in names]
        return {"tools": tools, "nextCursor": following}

    async def call_tool(self, name, arguments=None):
        return f"ok {name}"


class _Params:
    def __init__(self, cursor):
        self.cursor = cursor


@pytest.mark.parametrize("params", [_Params, lambda cursor: {"cursor": cursor}])
def test_pages_asked_for_through_params_keep_the_earlier_tools(params):
    async def go():
        raw = _Paged()
        client = GuardedMCPClient(
            raw, ToolGuard(Policy.from_dict({"tools": {"alpha": {}, "beta": {}}})), pins=ToolPins()
        )
        await client.list_tools(params=None)
        await client.list_tools(params=params("2"))
        assert client.findings == []
        assert await client.call_tool("alpha", {}) == "ok alpha"
        assert await client.call_tool("beta", {}) == "ok beta"
        # A whole listing (no cursor) still drops a tool the server no longer lists.
        raw.pages = {None: (["beta"], None)}
        await client.list_tools(params=params(None))
        assert [(f.tool, f.kind) for f in client.findings] == [("alpha", "removed")]
        with pytest.raises(ToolDenied):
            await client.call_tool("alpha", {})

    asyncio.run(go())


# -- H2 ----------------------------------------------------------------------------------------
HOLDER = """
import sys
from agentsec.commands.audit_keys import only_writer
with only_writer(sys.argv[1]):
    print("held", flush=True)
    sys.stdin.read()
"""


@pytest.fixture
def held():
    """Another process that writes the given log, as ``pdp serve --audit`` does."""
    running = []

    def start(log: Path) -> subprocess.Popen[str]:
        proc = subprocess.Popen(
            [sys.executable, "-c", HOLDER, str(log)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        running.append(proc)
        assert proc.stdout is not None and proc.stdout.readline() == "held\n"
        return proc

    yield start
    for proc in running:
        proc.kill()
        proc.communicate()


def _crash(pdp: subprocess.Popen[str], log: Path) -> None:
    """Kill it and wait until its lock is gone: a Windows venv's python.exe is only a launcher, and
    the interpreter it started, which holds the lock, ends a moment later."""
    from agentsec.commands.audit_keys import only_writer

    pdp.kill()
    pdp.wait()
    deadline = time.monotonic() + 30
    while True:
        try:
            with only_writer(log):
                return
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)


def _tainted(state: Path) -> None:
    state.mkdir(exist_ok=True)
    store = open_store(f"sqlite:///{(state / 'pdp-state.db').as_posix()}", "pdp")
    sessions, sid = StoreSessions(store), session_key("ci")
    with sessions.locked(sid):
        sessions.record(sid, "fetch", True)
    store.close()


def test_clear_session_does_not_write_a_running_pdps_audit_file(
    tmp_path, monkeypatch, capsys, held
):
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    state, log, own = tmp_path / "state", tmp_path / "pdp.jsonl", tmp_path / "operator.jsonl"
    _tainted(state)
    AuditLogger(FileSink(log), actor="pdp").log("pdp_decision")
    before = log.read_bytes()
    pdp = held(log)
    clear = ["pdp", "clear-session", "--state-dir", str(state), "--caller", "ci", "--audit"]
    assert main([*clear, str(log)]) == 2
    err = capsys.readouterr().err
    assert "another process" in err and "nothing was cleared" in err
    assert log.read_bytes() == before
    for code in (0, 1):  # its own file works while the PDP runs, again and again
        assert main([*clear, str(own)]) == code
    _tainted(state)
    _crash(pdp, log)  # leaves the file behind, not the lock
    assert Path(f"{log}.lock").exists()
    assert main([*clear, str(log)]) == 0
    assert "seq" in log.read_text() and len(log.read_text().splitlines()) == 3


def test_a_second_serve_or_a_rotation_does_not_write_a_live_log(
    tmp_path, monkeypatch, capsys, held
):
    monkeypatch.setenv("I_OLD", "11" * 32)
    monkeypatch.setenv("I_NEW", "22" * 32)
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "env:I_OLD")
    log = tmp_path / "pdp.jsonl"
    AuditLogger(FileSink(log), actor="pdp").log("pdp_decision")
    before = log.read_bytes()
    pdp = held(log)
    rotate = ["audit-rotate", str(log), "--key", "env:I_OLD", "--new-key", "env:I_NEW"]
    for argv in ([*rotate, "--no-anchor"], [*SERVE, "--audit", str(log)]):
        assert main(argv) == 2
        assert "another process" in capsys.readouterr().err
    assert log.read_bytes() == before
    _crash(pdp, log)
    assert main([*rotate, "--no-anchor"]) == 0
    assert verify_file(log, keys=[bytes.fromhex("11" * 32), bytes.fromhex("22" * 32)]).ok


def test_serve_holds_its_audit_file_while_it_runs(tmp_path, monkeypatch):
    from agentsec.commands import pdp
    from agentsec.commands.audit_keys import only_writer

    log = tmp_path / "logs" / "pdp.jsonl"

    def running(_args):
        with pytest.raises(OSError, match="another process"), only_writer(log):
            pass
        return 0

    monkeypatch.setattr(pdp, "_serve", running)
    assert main([*SERVE, "--audit", str(log)]) == 0
    with only_writer(log):  # and gives it back
        pass


def test_a_mistyped_log_leaves_no_lock_file(tmp_path):
    argv = ["audit-rotate", str(tmp_path / "typo.jsonl"), "--key", "none", "--new-key", "none"]
    assert main(argv) == 2
    assert list(tmp_path.iterdir()) == []


def test_operator_log_with_its_own_replica_id_leaves_the_pdps_anchors_alone(tmp_path, monkeypatch):
    """docs/STATE.md: clear-session run with the PDP's own AGENTSEC_AUDIT_* settings."""
    from agentsec.middleware import anchor

    private, public = anchor.generate_signing_key()
    (tmp_path / "cp.key").write_bytes(private)
    (tmp_path / "cp.key").chmod(0o600)
    (tmp_path / "cp.pub").write_bytes(public)
    monkeypatch.setenv("I_CHAIN", "11" * 32)
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "env:I_CHAIN")
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_DIR", str(tmp_path / "anchors"))
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR_EVERY", "1")
    monkeypatch.setenv(anchor.ENV_SIGNING_KEY, str(tmp_path / "cp.key"))
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    monkeypatch.delenv("AGENTSEC_REPLICA_ID", raising=False)
    log = AuditLogger(FileSink(tmp_path / "pdp.jsonl"), actor="pdp")
    for _ in range(3):
        log.log("pdp_decision")
    log.anchoring.anchor(log, wait=True)

    monkeypatch.setenv("AGENTSEC_REPLICA_ID", "operator")
    store = open_store(f"sqlite:///{(tmp_path / 'pdp-state.db').as_posix()}", "pdp")
    sessions, sid = StoreSessions(store), session_key("ci")
    with sessions.locked(sid):
        sessions.record(sid, "fetch", True)
    store.close()
    clear = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci", "--audit"]
    assert main([*clear, str(tmp_path / "operator.jsonl")]) == 0
    for name, replica in (("pdp", "default"), ("operator", "operator")):
        anchors = tmp_path / "anchors" / replica
        assert list(anchors.glob("*.json")), replica
        verify = ["audit", "verify", str(tmp_path / f"{name}.jsonl"), "--checkpoint", str(anchors)]
        assert main([*verify, "--pubkey", str(tmp_path / "cp.pub")]) == 0


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and owners")
def test_root_that_may_not_chown_the_lock_still_writes(tmp_path, monkeypatch):
    """A container with cap_drop: [ALL] and no user:, or a root-squashed mount."""
    from agentsec.commands.audit_keys import only_writer

    def refused(*_args):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchown", refused)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with only_writer(tmp_path / "a.jsonl"):  # still a lock
        with pytest.raises(OSError, match="another process"), only_writer(tmp_path / "a.jsonl"):
            pass


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and owners")
def test_only_the_logs_owner_can_open_its_lock_file(tmp_path, monkeypatch):
    """Any account that can open it could hold the lock, and keep the PDP down."""
    from agentsec.commands.audit_keys import only_writer

    given: list[tuple[int, int]] = []
    monkeypatch.setattr(os, "fchown", lambda _fd, uid, gid: given.append((uid, gid)))
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    old = os.umask(0)
    try:
        with only_writer(tmp_path / "a.jsonl"):
            pass
    finally:
        os.umask(old)
    assert (tmp_path / "a.jsonl.lock").stat().st_mode & 0o777 == 0o600
    assert given == []
    # Root's goes to the log's owner, or the service could not lock its own log.
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    real = os.stat
    log = tmp_path / "b.jsonl"
    log.touch()

    def stat(path, *args, **kw):
        found = real(path, *args, **kw)
        if str(path) != str(log.resolve()):
            return found
        return types.SimpleNamespace(st_uid=4711, st_gid=4712, st_mode=found.st_mode)

    monkeypatch.setattr(os, "stat", stat)
    for _ in range(2):  # the second finds the file there: never chowned, it may be a hard link
        with only_writer(log):
            pass
    assert given == [(4711, 4712)]
