"""PDP sessions on the shared state store: restarts, replicas, processes, keying, tenancy and
per-caller quotas."""

from __future__ import annotations

import json
import multiprocessing
import threading
from pathlib import Path

import pytest

from agentsec.pdp.engine import BadRequest, Engine, Tenant
from agentsec.pdp.server import PdpServer
from agentsec.pdp.sessions import SessionBusy, StoreSessions
from agentsec.sandbox import Policy
from agentsec.state import open_store
from tests.test_l5_pdp import AUTH, TOKEN, req

POLICY = {
    "tools": {
        "read_web": {"returns_untrusted": True, "allow_extra_args": True},
        "send_email": {"side_effects": True, "allow_extra_args": True},
        "five": {"max_calls": 5},
    },
    "taint": {"action": "approve"},
}


def engine(state_dir: Path, url: str | None = None, **kw: object) -> Engine:
    store = open_store(url, "pdp") if url else None
    return Engine(Policy.from_dict(POLICY), state_dir, profile="balanced", store=store, **kw)


def call(eng: Engine, tool: str, caller: str = "ci", session_id: str = "s", **kw: object) -> str:
    out = eng.check_tool_call(caller, {"tool": tool, "session_id": session_id}, **kw)
    return str(out["action"])


def _taint_in_child(state_dir: str) -> None:
    import faulthandler

    faulthandler.enable()  # a native crash in the child prints its stack, not a bare -11
    eng = Engine(Policy.from_dict(POLICY), state_dir, profile="balanced")
    assert call(eng, "read_web") == "allow"


def test_a_restart_in_a_new_process_keeps_taint(tmp_path: Path) -> None:
    state = tmp_path / "state"
    ctx = multiprocessing.get_context("spawn")
    p = ctx.Process(target=_taint_in_child, args=(str(state),))
    p.start()
    p.join(120)
    assert p.exitcode == 0
    assert (state / "pdp-state.db").exists()  # the default store: SQLite in state_dir
    assert call(engine(state), "send_email") == "ask"  # still tainted after the restart


def test_a_second_replica_sees_taint_and_shares_call_limits(tmp_path: Path) -> None:
    url = f"sqlite:///{(tmp_path / 'shared.db').as_posix()}"
    one, two = engine(tmp_path / "a", url), engine(tmp_path / "b", url)
    call(one, "read_web")
    assert call(two, "send_email") == "ask"
    results: list[str] = []
    barrier = threading.Barrier(20)

    def hammer(eng: Engine) -> None:
        barrier.wait()
        results.append(call(eng, "five"))

    threads = [threading.Thread(target=hammer, args=(e,)) for e in [one, two] * 10]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("allow") == 5 and results.count("block") == 15


def _limited_in_child(state_dir: str, url: str, out: multiprocessing.Queue) -> None:  # type: ignore[type-arg]
    eng = Engine(
        Policy.from_dict(POLICY), state_dir, profile="balanced", store=open_store(url, "pdp")
    )
    out.put([call(eng, "five") for _ in range(3)])


def test_processes_share_one_limit_without_a_lock_file(tmp_path: Path) -> None:
    url = f"sqlite:///{(tmp_path / 'shared.db').as_posix()}"
    ctx = multiprocessing.get_context("spawn")
    out = ctx.Queue()
    dirs = [tmp_path / f"p{i}" for i in range(4)]
    procs = [ctx.Process(target=_limited_in_child, args=(str(d), url, out)) for d in dirs]
    for p in procs:
        p.start()
    results = [a for _ in procs for a in out.get(timeout=120)]
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    assert results.count("allow") == 5 and len(results) == 12
    assert not any((d / ".lock").exists() for d in dirs)


def test_a_fresh_session_id_does_not_reset_taint_or_limits(tmp_path: Path) -> None:
    eng = engine(tmp_path)
    call(eng, "read_web", session_id="s1")
    assert call(eng, "send_email", session_id="s2") == "ask"
    for i in range(5):
        assert call(eng, "five", session_id=f"new-{i}") == "allow"
    assert call(eng, "five", session_id="another") == "block"
    assert call(eng, "send_email", caller="other") == "allow"  # callers share nothing
    eng.check_input("other", {"text": "a page", "untrusted": True, "session_id": "x"})
    assert call(eng, "send_email", caller="other", session_id="y") == "ask"


def test_a_bound_session_is_its_own_and_the_body_cannot_name_another(tmp_path: Path) -> None:
    eng = engine(tmp_path)
    call(eng, "read_web", session_id="alice", session="alice")
    assert call(eng, "send_email", session_id="bob", session="bob") == "allow"
    assert call(eng, "send_email", session_id="alice", session="alice") == "ask"
    with pytest.raises(BadRequest, match="bound"):
        call(eng, "send_email", session_id="bob", session="alice")


def test_an_operator_clears_one_callers_session_from_another_process(tmp_path: Path) -> None:
    eng = engine(tmp_path)
    call(eng, "read_web")
    call(eng, "read_web", caller="other")
    call(eng, "read_web", session_id="run-1", session="run-1")
    # What the docs tell an operator to run: a separate store handle, PDP still up.
    ops = StoreSessions(open_store(f"sqlite:///{tmp_path.as_posix()}/pdp-state.db", "pdp"))
    assert ops.clear("ci") is True
    assert ops.clear("ci") is False
    assert call(eng, "send_email") == "allow"
    # Other callers, and the bound session, keep theirs.
    assert call(eng, "send_email", caller="other") == "ask"
    assert call(eng, "send_email", session_id="run-1", session="run-1") == "ask"
    assert ops.clear("ci", "run-1") is True
    assert call(eng, "send_email", session_id="run-1", session="run-1") == "allow"


def test_each_tenant_gets_its_own_policy_and_profile(tmp_path: Path) -> None:
    strict = Policy.from_dict({"tools": {"send_email": {"side_effects": True}}})
    eng = engine(
        tmp_path,
        tenants={
            "locked": Tenant(policy=strict, profile="strict"),
            "watch": Tenant(profile="monitor"),
        },
    )
    assert call(eng, "read_web", caller="locked") == "block"  # not in its policy
    assert call(eng, "read_web", caller="ci") == "allow"
    out = eng.check_tool_call("watch", {"tool": "undeclared", "session_id": "s"})
    assert out["action"] == "log" and out["would_block"]  # monitor: reported, not enforced
    assert eng.rules("locked").profile == "strict" and eng.rules("nobody").profile == "balanced"


def test_quotas_are_per_caller(tmp_path: Path) -> None:
    eng = engine(tmp_path, tenants={"big": Tenant(max_concurrent=3)})
    srv = PdpServer(("127.0.0.1", 0), eng, {TOKEN: "ci"}, caller_concurrent=2)
    try:
        assert srv.admit("ci") is None and srv.admit("ci") is None
        assert srv.admit("ci") == 1  # a third in flight waits
        assert srv.admit("other") is None  # another caller is not starved
        assert [srv.admit("big") for _ in range(4)] == [None, None, None, 1]
        srv.release("ci")
        assert srv.admit("ci") is None
    finally:
        srv.server_close()


def test_requests_per_minute_answer_429_with_retry_after(tmp_path: Path) -> None:
    srv = PdpServer(("127.0.0.1", 0), engine(tmp_path), {TOKEN: "ci"}, requests_per_minute=2)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        body = {"text": "hello"}
        assert req(srv, "POST", "/v1/check/input", body, AUTH)[0] == 200
        assert req(srv, "POST", "/v1/check/input", body, AUTH)[0] == 200
        status, headers, _ = req(srv, "POST", "/v1/check/input", body, AUTH)
        assert status == 429 and 1 <= int(headers["Retry-After"]) <= 60
        assert srv.admit("ci") is not None
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_corrupt_session_record_blocks(tmp_path: Path) -> None:
    eng = engine(tmp_path)
    eng.store.set(
        "session:" + Engine._session("ci", None), b'{"calls": {}, "total": "0", "taint": []}'
    )
    # Not a ValueError: the server would answer it as the caller's bad request.
    with pytest.raises(RuntimeError, match="ValueError: PDP session record is malformed"):
        call(eng, "send_email")


GOOD_TENANTS = (
    "version: 1\n"
    "tenants:\n"
    "  ci: {policy: strict.yaml, profile: strict, max_concurrent: 4}\n"
    "  bot: {requests_per_minute: 60}\n"
    "  plain:\n"
)
BAD_TENANTS = [
    ("version: 1\ntenants: {ci: {polcy: x.yaml}}", "unknown key"),
    ("version: 1\ntenants: {ci: {max_concurrent: 0}}", "at least 1"),
    ("version: 1\ntenants: {ci: {profile: lax}}", "lax"),
    ("version: 1\ntenant: {}", "unknown top-level"),
    ("tenants: {}", "version"),
    ("version: 2\ntenants: {}", "needs a newer agentsec"),
]


def test_tenants_file_loads_and_refuses_mistakes(tmp_path: Path) -> None:
    from agentsec.pdp.engine import load_tenants

    (tmp_path / "strict.yaml").write_text("version: 2\ntools: {send_email: {side_effects: true}}\n")
    path = tmp_path / "tenants.yaml"
    path.write_text(GOOD_TENANTS)
    tenants = load_tenants(path)
    assert tenants["ci"].profile == "strict" and tenants["ci"].max_concurrent == 4
    assert tenants["ci"].policy is not None and "send_email" in tenants["ci"].policy.tools
    assert tenants["bot"].policy is None and tenants["bot"].requests_per_minute == 60
    assert tenants["plain"] == Tenant()
    for bad, error in BAD_TENANTS:
        path.write_text(bad)
        with pytest.raises(ValueError, match=error):
            load_tenants(path)


def test_tenants_schema_agrees_with_the_loader() -> None:
    import json
    from importlib.resources import files

    import jsonschema
    import yaml

    schema = json.loads(files("agentsec.schemas").joinpath("tenants-v1.json").read_text())
    jsonschema.validate(yaml.safe_load(GOOD_TENANTS), schema)
    for bad, _ in BAD_TENANTS:
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(yaml.safe_load(bad), schema)


def test_an_unlisted_caller_gets_the_server_defaults(tmp_path: Path) -> None:
    eng = engine(tmp_path, tenants={"ci": Tenant(profile="strict")})
    srv = PdpServer(("127.0.0.1", 0), eng, {TOKEN: "ci"}, caller_concurrent=2)
    try:
        assert eng.rules("stranger") == eng.rules("nobody") and eng.rules("ci").profile == "strict"
        assert [srv.admit("stranger") for _ in range(3)] == [None, None, 1]
    finally:
        srv.server_close()


def test_the_hook_without_a_backend_still_uses_state_dir_files(tmp_path: Path) -> None:
    from agentsec.integrations.claude_code import handle

    event = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "read_web"}
    assert handle(event, Policy.from_dict(POLICY), tmp_path).exit_code == 0
    files = sorted(p.name for p in tmp_path.iterdir())
    assert ".lock" in files and any(f.endswith(".jsonl") for f in files)
    [line] = next(tmp_path.glob("*.jsonl")).read_text(encoding="utf-8").splitlines()
    record = json.loads(line)
    assert isinstance(record.pop("time"), float)  # for rate_limit; 0.26.0 ignores the field
    assert record == {"call": "read_web", "untrusted": True}  # the 0.26.0 format


def test_threads_queue_for_a_session_and_still_honour_other_processes_leases() -> None:
    store = open_store("memory://", "pdp")
    mine, other_process = StoreSessions(store, wait_s=0.2), StoreSessions(store, wait_s=0.2)
    held, done = threading.Event(), threading.Event()

    def hold() -> None:
        with mine.locked("s"):
            held.set()
            done.wait(5)

    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    with pytest.raises(SessionBusy):  # a thread of the same process waits, then fails closed
        with mine.locked("s"):
            pass
    with pytest.raises(SessionBusy):  # the store lease still keeps other processes out
        with other_process.locked("s"):
            pass
    with mine.locked("other"):  # other sessions never wait
        pass
    done.set()
    t.join()
    with mine.locked("s"), other_process.locked("t"):
        pass
    assert mine._local == {}  # no per-session lock outlives its users
