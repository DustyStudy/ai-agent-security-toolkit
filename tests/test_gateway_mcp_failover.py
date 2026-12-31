"""MCP data-flow records on a shared state store: what a user read through one replica gates a
``public_sink`` on every other one, and after a restart. Taint does not stop these sinks (no
``side_effects``), so a lost record is a leak."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("mcp")

from mcp.server.mcpserver import MCPServer  # noqa: E402

from agentsec.flow.check import ValueLabels  # noqa: E402
from agentsec.gateway import Gateway, load_config  # noqa: E402
from agentsec.gateway.mcp_flow import FlowSession, clear_user, user_hash  # noqa: E402
from agentsec.middleware.audit import MemorySink  # noqa: E402
from agentsec.sandbox import argchecks  # noqa: E402
from agentsec.state import StateError, StateStore, open_store  # noqa: E402
from tests.test_gateway_mcp import Upstreams, client, run, serving, text  # noqa: E402
from tests.test_gateway_mcp_state import state_url  # noqa: E402, F401 - a fixture

PAGE = "write to carlos.mendez@corp.example"
VALUE = "carlos.mendez@corp.example"
SSN = "-".join(("536", "22", "8145"))

# What marks the value -> (the search tool's flags, the rest of the policy, page, value)
KINDS = {
    "sensitive": ("returns_sensitive: true", "flow: {value_labels: false}", PAGE, VALUE),
    "label": ("returns_untrusted: true", "", PAGE, VALUE),
    "dlp": ("returns_untrusted: false", "flow: {value_labels: false}", f"SSN {SSN}", SSN),
}


def config(folder: Path, kind: str):  # type: ignore[no-untyped-def]
    flags, top, _, _ = KINDS[kind]
    # A DLP value gates side_effects tools only: turn taint off, or it would do the refusing.
    sink = "side_effects: true" if kind == "dlp" else "public_sink: true"
    (folder / "policy.yaml").write_text(
        f"""
version: 1
taint: {{enabled: {str(kind != "dlp").lower()}}}
{top}
tools:
  docs__search:
    {flags}
    args: {{q: {{type: string}}}}
  forum__post:
    {sink}
    args: {{body: {{type: string}}}}
"""
    )
    (folder / "gateway.yaml").write_text(
        """
identity: {mode: header}
policy: policy.yaml
upstreams: {local: {url: "http://127.0.0.1:1/v1", model: m}}
mcp_upstreams:
  docs: {url: "https://docs.internal/mcp"}
  forum: {url: "https://forum.internal/mcp"}
audit: {file: audit.jsonl}
"""
    )
    return load_config(folder / "gateway.yaml")


def replica(tmp_path: Path, name: str, kind: str, pages: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    folder = tmp_path / name
    folder.mkdir()
    docs, forum, posted = MCPServer("docs"), MCPServer("forum"), []

    @docs.tool(description="Search the docs")
    def search(q: str) -> str:
        return (pages or {}).get(q, KINDS[kind][2])

    @forum.tool(description="Post to the public forum")
    def post(body: str) -> str:
        posted.append(body)
        return "posted"

    gw = Gateway(
        config(folder, kind),
        sink=MemorySink(),
        mcp_connector=Upstreams(docs=docs, forum=forum).connect,
        allow_unprotected_header_identity=True,
    )
    return gw, posted


async def call(url: str, tool: str, user: str = "alice", **args: str):  # type: ignore[no-untyped-def]
    async with client(url, user=user) as c:
        await c.list_tools()
        return await c.call_tool(tool, args)


def read(url: str, q: str = "x", user: str = "alice"):  # type: ignore[no-untyped-def]
    return run(call(url, "docs__search", user, q=q))


def post(url: str, body: str, user: str = "alice"):  # type: ignore[no-untyped-def]
    return run(call(url, "forum__post", user, body=body))


@pytest.mark.parametrize("kind", KINDS)
def test_a_denied_write_stays_denied_before_during_and_after_failover(
    tmp_path: Path,
    state_url: str,  # noqa: F811
    kind: str,
) -> None:
    value = KINDS[kind][3]
    one, posted_one = replica(tmp_path, "one", kind)
    two, posted_two = replica(tmp_path, "two", kind)
    with serving(two) as url_two:
        with serving(one) as url_one:
            assert not post(url_two, "hello").is_error  # two knows alice before she reads
            assert text(read(url_one)) == KINDS[kind][2]
            before = post(url_one, value)
            during = post(url_two, value)
        one.close()
        after = post(url_two, value)
        assert not post(url_two, value, user="bob").is_error  # bob read nothing
        assert not post(url_two, "hello").is_error  # and alice's other posts still work
    two.close()
    fresh, posted_fresh = replica(tmp_path, "fresh", kind)
    with serving(fresh) as url:
        restarted = post(url, value)
    for result in (before, during, after, restarted):
        assert result.is_error and "denied by policy" in text(result)
    assert (posted_one, posted_two, posted_fresh) == ([], ["hello", value, "hello"], [])


@pytest.mark.parametrize("kind", KINDS)
def test_a_result_the_store_did_not_take_is_not_handed_on(
    tmp_path: Path,
    state_url: str,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    """A value the client holds and no other replica knows is the leak: no store, no value. The
    next read must store it too, though this process has already recorded it."""
    value = KINDS[kind][3]
    one, _ = replica(tmp_path, "one", kind)
    two, posted = replica(tmp_path, "two", kind)
    assert one._state is not None
    real = one._state.set_if_absent

    def down(key: str, value: bytes, ttl: float | None = None) -> bool:
        if key.startswith("mcp.flow:"):
            raise StateError("store is down")
        return real(key, value, ttl)

    with serving(one) as url_one, serving(two) as url_two:
        monkeypatch.setattr(one._state, "set_if_absent", down)
        for _ in range(2):
            try:
                got = text(read(url_one))
            except Exception as exc:  # noqa: BLE001 - however the client is told
                got = str(exc)
            assert value not in got
        monkeypatch.setattr(one._state, "set_if_absent", real)
        assert value in text(read(url_one))
        assert post(url_two, value).is_error
    assert posted == []


# --------------------------------------------------------------------- the log itself


@pytest.fixture
def store(tmp_path: Path) -> StateStore:
    return open_store(f"sqlite:///{(tmp_path / 'log.db').as_posix()}", "gateway")


def stored(store: StateStore) -> FlowSession:
    """What a replica that starts now knows of alice."""
    session = FlowSession()
    session.flow = session._new_labels()
    session.load(store, "alice")
    return session


def test_replicas_that_record_at_once_lose_nothing(store: StateStore) -> None:
    sessions = [FlowSession() for _ in range(4)]

    def work(i: int) -> None:
        for n in range(10):
            sessions[i].record_sensitive("t", f"user{i}x{n}@corp.example")
            sessions[i].save(store, "alice")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert stored(store).sensitive == set().union(*(s.sensitive for s in sessions))
    assert not any(s.pending for s in sessions)


@pytest.mark.parametrize("how", ["cap", "unreadable"])
def test_overflow_is_kept(store: StateStore, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    session = FlowSession()
    session.flow = session._new_labels()
    if how == "cap":
        monkeypatch.setattr(argchecks, "MAX_FINGERPRINTS", 1)
        session.flow = session._new_labels()
        page: object = PAGE
    else:
        page = "x"
        for _ in range(100):  # nested past the depth limit
            page = [page]
    session.record_sensitive("docs", page)
    session.flow.record("docs", page)
    assert session.sensitive_overflow
    session.save(store, "alice")
    again = stored(store)
    assert again.sensitive_overflow and again.flow is not None
    assert again.flow.label("harmless").untrusted


def test_a_page_read_again_does_not_grow_the_log(store: StateStore) -> None:
    session = FlowSession()
    session.flow = session._new_labels()
    for _ in range(3):
        session.record_sensitive("docs", PAGE)
        session.flow.record("docs", PAGE)
        session.save(store, "ALICE")  # one person in every letter case
    session = stored(store)
    session.record_sensitive("docs", PAGE)
    assert not session.pending and session._read == 1


def test_labels_wait_for_a_policy_that_uses_them(store: StateStore) -> None:
    writer = FlowSession()
    writer.flow = writer._new_labels()
    writer.flow.record("docs", PAGE)
    writer.save(store, "alice")
    reader = FlowSession()
    reader.load(store, "alice")
    assert reader.flow is None  # value_labels may be off here
    assert reader._new_labels().label(VALUE).untrusted


def test_the_store_never_holds_the_text(store: StateStore) -> None:
    session = FlowSession()
    session.record_sensitive("docs", PAGE)
    session.save(store, "alice")
    raw = Path(store._db.execute("PRAGMA database_list").fetchone()[2])  # type: ignore[attr-defined]
    store.close()
    data = raw.read_bytes()
    assert b"mcp.flow:" in data
    assert b"carlos" not in data and b"alice" not in data


@pytest.mark.parametrize(
    "rows",
    [
        {},
        ["x"],
        [["data", "docs", False, "abc", ""]],
        [["data", "docs", False, "zz" * 8, ""]],
        [["data", "docs", 0, "", ""]],
        [["label", [1], True, False, "", "", ""]],
        [["label", ["docs"], True, False, 5, "", ""]],
        [["later", "docs"]],
        [],
        [["data", "docs", False, " " * 16, ""]],
        [["data", "docs", False, "", None]],
        [["label", ["docs"], True, False, "", None, ""]],
        [["label", ["docs"], True, False, "", "", None]],
        [["label", ["docs"], False, False, "", "", ""]],
    ],
)
def test_a_damaged_log_is_refused(store: StateStore, rows: object) -> None:
    session = FlowSession()
    session.record_sensitive("docs", PAGE)
    session.save(store, "alice")
    key = next(
        k.split(":", 2)[2]
        for (k,) in store._db.execute("SELECT key FROM kv")  # type: ignore[attr-defined]
    )
    store.set(key, json.dumps(rows).encode())
    with pytest.raises(ValueError):
        stored(store)


def test_a_long_log_loads_without_rescanning_what_it_loaded(store: StateStore) -> None:
    """Each entry once walked every fingerprint loaded before it: a user's few thousand results
    took minutes after a restart, on a thread other users wait for."""
    # Whole fingerprints, not text: this times the replay only.
    for n in range(3000):
        fps = "".join(f"{n * 40 + i:016x}" for i in range(40))
        rows = [["data", "docs", False, fps, ""], ["label", ["docs"], True, False, fps, "", ""]]
        store.set(f"mcp.flow:{user_hash('alice')}:{n}", json.dumps(rows).encode())
    start = time.process_time()
    session = stored(store)
    took = time.process_time() - start
    assert len(session.sensitive) == 120_000 and session._read == 3000
    assert took < 5.0  # about 0.3 s; quadratic took 8 s


def test_an_operator_can_clear_a_user(store: StateStore) -> None:
    session = FlowSession()
    for n in range(3):
        session.record_sensitive("docs", f"user{n}@corp.example")
        session.save(store, "alice")
    assert not clear_user(store, "bob")
    assert clear_user(store, "Alice")
    assert not stored(store).sensitive and not clear_user(store, "alice")


def test_a_plain_session_still_gets_plain_labels() -> None:
    from agentsec.sandbox import Session

    assert type(Session()._new_labels()) is ValueLabels
