"""Stage 3 review fixes, PDP group: C1, C2, C6, B1, B2, B5, B7, F2."""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from agentsec import keys  # noqa: E402
from agentsec.pdp import auth  # noqa: E402
from agentsec.pdp.engine import Engine, state_url  # noqa: E402
from agentsec.pdp.server import ACTIVE_TTL_S, PdpServer  # noqa: E402
from agentsec.pdp.sessions import SessionBusy, StoreSessions  # noqa: E402
from agentsec.sandbox import Policy  # noqa: E402
from agentsec.state import StateError  # noqa: E402
from agentsec.state.memory import MemoryStore  # noqa: E402
from tests.test_l5_pdp import req  # noqa: E402

A = "a" * 40
B = "b" * 40
POLICY = {
    "tools": {
        "read_web": {"returns_untrusted": True, "allow_extra_args": True},
        "send_email": {"side_effects": True, "allow_extra_args": True},
    },
    "taint": {"action": "approve"},
}
RPC = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_web"}}


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))


def _engine(tmp_path: Path, **kw: object) -> Engine:
    return Engine(Policy.from_dict(POLICY), tmp_path / "st", profile="balanced", **kw)


# -- C1 ---------------------------------------------------------------------------------------
def test_session_credential_is_refused_on_the_envoy_endpoint(tmp_path) -> None:
    """C1: a per-session credential must not authenticate /envoy/ext_authz, where the session
    comes from the client's identity header; the static token Envoy holds still works."""
    sk = keys.generate_private_key()
    f = tmp_path / "tokens"
    _write(f, f"envoy {A}\n")
    tf = auth.TokenFile(f, session_keys=keys.public_pem(sk))
    srv = PdpServer(("127.0.0.1", 0), _engine(tmp_path), tf, envoy_identity_header="x-client-id")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cred = auth.mint_session(sk, "build-agent", session="S-bound", ttl_s=600)
    try:
        for token in (cred, auth.mint_session(sk, "build-agent", ttl_s=600)):
            headers = {auth.ENVOY_TOKEN_HEADER: token, "x-client-id": "fresh-1"}
            status, _, _ = req(srv, "POST", "/envoy/ext_authz/x", RPC, headers)
            assert status == 401
        headers = {
            auth.ENVOY_TOKEN_HEADER: A,
            "x-client-id": "fresh-1",
            "Content-Type": "application/json",
        }
        assert req(srv, "POST", "/envoy/ext_authz/x", RPC, headers)[0] == 200
        # The session credential still works where it binds the session: /v1/check/*.
        status, _, _ = req(
            srv, "POST", "/v1/check/input", {"text": "hi"}, {"Authorization": f"Bearer {cred}"}
        )
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()


# -- C2 ---------------------------------------------------------------------------------------
def test_emptied_or_deleted_token_file_revokes_every_static_token(tmp_path, caplog) -> None:
    """C2: an empty or missing token file means no static tokens; session credentials work."""
    sk = keys.generate_private_key()
    f = tmp_path / "tokens"
    _write(f, f"ci {A}\n")
    tf = auth.TokenFile(f, session_keys=keys.public_pem(sk), poll_s=0)
    cred = auth.mint_session(sk, "agent", session="s")
    assert auth.find_caller(tf, A) == "ci"
    _write(f, "# all revoked\n")
    assert auth.find_caller(tf, A) is None
    assert auth.find_caller(tf, cred) == "agent"
    _write(f, f"ci {A}\n")
    assert auth.find_caller(tf, A) == "ci"
    f.unlink()
    assert auth.find_caller(tf, A) is None
    assert auth.find_caller(tf, cred) == "agent"
    _write(f, f"ci {B}\n")  # put back: read again
    assert auth.find_caller(tf, B) == "ci"


def test_unparsable_token_file_keeps_only_tokens_still_in_it(tmp_path, caplog) -> None:
    """C2: a parse error keeps only old tokens that also appear in the new text."""
    f = tmp_path / "tokens"
    _write(f, f"ci {A}\nops {B}\n")
    tf = auth.TokenFile(f, poll_s=0)
    _write(f, f"ci {A}\nthis line does not parse\n")  # B's line deleted, a typo added
    with caplog.at_level(logging.ERROR, logger="agentsec.pdp"):
        assert auth.find_caller(tf, A) == "ci"
    assert auth.find_caller(tf, B) is None
    assert "not parsed" in caplog.text
    _write(f, f"ci {A}\nops {B}\n")  # fixed: B is in the file again
    assert auth.find_caller(tf, B) == "ops"


# -- C6 ---------------------------------------------------------------------------------------
def test_deeply_nested_session_credential_is_refused_not_raised() -> None:
    """C6: RecursionError from json.loads on a nested header is a refusal."""
    key = keys.generate_private_key()
    small = base64.urlsafe_b64encode(b"[" * 3000).rstrip(b"=").decode()
    assert auth.verify_session(f"{small}.e30.AAAA", key.public_key()) is None


def test_deeply_nested_scoped_credential_is_a_credential_error() -> None:
    """C6: verify_credential answers CredentialError, not RecursionError."""
    from agentsec.pdp.credentials import CredentialError, verify_credential

    key = keys.generate_private_key()
    small = base64.urlsafe_b64encode(b"[" * 3000).rstrip(b"=").decode()
    with pytest.raises(CredentialError):
        verify_credential(f"{small}.e30.AAAA", key.public_key(), "t", {})


# -- B1 ---------------------------------------------------------------------------------------
class _Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


def _quota_server(tmp_path: Path, concurrent: int) -> tuple[PdpServer, MemoryStore, _Clock]:
    clock = _Clock()
    store = MemoryStore("pdp", clock=clock)
    srv = PdpServer(
        ("127.0.0.1", 0), _engine(tmp_path, store=store), {A: "ci"}, caller_concurrent=concurrent
    )
    return srv, store, clock


def _active_deadline(store: MemoryStore) -> float | None:
    (deadline,) = [d for k, (_, d) in store._data.items() if ":quota.active:" in k]
    return deadline


def test_a_release_after_the_count_expired_frees_no_extra_slot(tmp_path) -> None:
    """B1: a release past expiry must not leave the in-flight key without a TTL."""
    srv, store, clock = _quota_server(tmp_path, 2)
    try:
        assert srv.admit("mallory") is None and srv.admit("mallory") is None
        clock.now += ACTIVE_TTL_S + 1
        srv.release("mallory")
        srv.release("mallory")
        assert _active_deadline(store) is not None  # never left without an expiry
        assert srv.admit("mallory") is None and srv.admit("mallory") is None
        assert srv.admit("mallory") == 1
        # Leaked slots (a replica crashed mid-check) are forgotten after the TTL.
        clock.now += ACTIVE_TTL_S + 1
        assert srv.admit("mallory") is None
    finally:
        srv.server_close()


def test_concurrent_late_releases_neither_free_nor_lock_slots(tmp_path) -> None:
    """B1: two late releases each undo only their own decrement."""
    srv, store, clock = _quota_server(tmp_path, 1)
    try:
        assert srv.admit("mallory") is None
        clock.now += ACTIVE_TTL_S + 1
        srv.release("mallory")
        srv.release("mallory")
        assert _active_deadline(store) is not None
        assert srv.admit("mallory") is None  # an idle caller is never locked out
        assert srv.admit("mallory") == 1
    finally:
        srv.server_close()


# -- B2 ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "url",
    [
        "redis://cache.internal:6379/0",
        "rediss://cache:6380?ssl_cert_reqs=none",
        "REDISS://cache:6380",
    ],
)
def test_pdp_state_url_gets_the_redis_checks(tmp_path, monkeypatch, url) -> None:
    """B2: the PDP's redis state URL is checked like the gateway's."""
    monkeypatch.setenv("AGENTSEC_STATE_URL", url)
    with pytest.raises(StateError) as e:
        state_url(tmp_path)
    assert "--allow-plaintext-redis" in str(e.value) or "lower case" in str(e.value)
    with pytest.raises(StateError):
        _engine(tmp_path)
    if url.startswith("redis://"):
        assert state_url(tmp_path, allow_plaintext_redis=True) == url


def test_pdp_state_url_accepts_tls_loopback_and_sqlite(tmp_path, monkeypatch) -> None:
    """B2: rediss://, loopback redis:// and the SQLite default pass."""
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    assert state_url(tmp_path).startswith("sqlite:///")
    for url in ("rediss://cache:6380/0", "redis://127.0.0.1:6379"):
        assert state_url(tmp_path, url=url) == url


def test_clear_session_refuses_plain_remote_redis(tmp_path, monkeypatch, capsys) -> None:
    """B2: clear-session --state-url goes through the same check, before connecting."""
    from agentsec.cli import main

    args = ["pdp", "clear-session", "--state-url", "redis://cache:6379", "--caller", "ci"]
    assert main(args) == 2
    assert "rediss://" in capsys.readouterr().err


def test_gateway_still_re_exports_redis_url() -> None:
    """B2: agentsec.gateway.config.redis_url keeps raising ConfigError."""
    from agentsec.gateway import ConfigError
    from agentsec.gateway.config import redis_url

    with pytest.raises(ConfigError, match="shared_state.allow_plaintext_redis"):
        redis_url("redis://cache:6379", allow_plaintext=False)


# -- B5 ---------------------------------------------------------------------------------------
BACKENDS = ["memory", "sqlite", "redis"]


def _store(backend: str, tmp_path: Path):  # type: ignore[no-untyped-def]
    import uuid

    from agentsec.state import open_store
    from tests.test_state_store import backend_url

    return open_store(backend_url(backend, tmp_path), f"b5-{uuid.uuid4().hex[:12]}")


@pytest.mark.parametrize("backend", BACKENDS)
def test_fenced_set_and_compare_and_delete(backend, tmp_path) -> None:
    """B5: the two atomic store methods the lease relies on."""
    store = _store(backend, tmp_path)
    try:
        assert not store.set_fenced("rec", b"x", "lock", b"me")  # no fence: refused
        store.set("lock", b"other")
        assert not store.set_fenced("rec", b"x", "lock", b"me")  # someone else's
        assert store.get("rec") is None
        store.set("lock", b"me")
        assert store.set_fenced("rec", b"x", "lock", b"me")
        assert store.get("rec") == b"x"
        assert not store.compare_and_delete("lock", b"other")
        assert store.get("lock") == b"me"
        assert store.compare_and_delete("lock", b"me")
        assert store.get("lock") is None
        assert not store.compare_and_delete("lock", b"me")
    finally:
        store.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_a_slow_holder_whose_lease_expired_cannot_write(backend, tmp_path) -> None:
    """B5: a check that outlived its lease cannot overwrite the new holder's taint."""
    store = _store(backend, tmp_path)
    slow, fast = StoreSessions(store, lease_s=0.3), StoreSessions(store, lease_s=30)
    try:
        with slow.locked("s"):
            slow.record("s", "lookup", False)  # under its lease: written
            with fast.locked("s"):  # waits out the slow holder's lease, then takes it
                fast.record("s", "read_web", True)
                with pytest.raises(SessionBusy):
                    slow.record("s", "lookup", False)
                with pytest.raises(SessionBusy):
                    slow.taint("s", "x")
        session = fast.load("s")
        assert session.total_calls == 2 and session.tainted  # the taint survived
    finally:
        store.close()


@pytest.mark.parametrize("backend", BACKENDS)
def test_release_by_an_old_holder_keeps_the_new_holders_lease(backend, tmp_path) -> None:
    """B5: the old holder's release deletes only its own lease."""
    from contextlib import ExitStack

    store = _store(backend, tmp_path)
    slow, fast = StoreSessions(store, lease_s=0.3), StoreSessions(store, lease_s=30)
    try:
        old = ExitStack()
        old.enter_context(slow.locked("s"))
        with fast.locked("s"):
            held = store.get("lock:s")
            old.close()  # the slow holder finishes late
            assert store.get("lock:s") == held is not None
            fast.record("s", "read_web", True)  # still fenced by its own lease
        assert store.get("lock:s") is None
    finally:
        store.close()


def test_a_write_without_a_lease_fails_closed() -> None:
    """B5: a record or taint outside locked() is refused, not written unfenced."""
    sessions = StoreSessions(MemoryStore("pdp"))
    with pytest.raises(SessionBusy):
        sessions.taint("s2", "x")


# -- B7 ---------------------------------------------------------------------------------------
def test_leftover_026_session_files_are_warned_about(tmp_path, monkeypatch, caplog) -> None:
    """B7: 0.26 *.jsonl session files in the state dir are ignored: say so at startup."""
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    st = tmp_path / "st"
    st.mkdir()
    (st / "audit.jsonl").write_text("")  # an audit file there is fine
    with caplog.at_level(logging.WARNING, logger="agentsec.pdp"):
        _engine(tmp_path)
    assert "0.26" not in caplog.text
    (st / ("0123456789abcdef" * 2 + ".jsonl")).write_text("{}\n")
    with caplog.at_level(logging.WARNING, logger="agentsec.pdp"):
        _engine(tmp_path)
    assert "0.26" in caplog.text and "1 " in caplog.text


# -- F2 ---------------------------------------------------------------------------------------
def test_envoy_examples_strip_client_sent_agentsec_headers() -> None:
    """F2: the Envoy and Istio examples drop client copies of the PDP's answer headers."""
    import yaml

    root = Path(__file__).resolve().parents[1] / "examples" / "deploy" / "envoy-istio"
    for path in (root / "envoy.yaml", root / "istio" / "mcp-authorization.yaml"):
        docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        text = json.dumps(docs)
        for header in ("x-agentsec-credential", "x-agentsec-decision"):
            assert json.dumps({"remove": header}) in text, (path.name, header)
        custom = [d["spec"] for d in docs if d.get("spec", {}).get("action") == "CUSTOM"]
        # An empty rule matches every request; one with paths lets /MCP or /messages past the PDP.
        assert all({} in spec["rules"] for spec in custom)
        assert custom or path.name == "envoy.yaml"


# -- M2 ---------------------------------------------------------------------------------------
def test_keygen_public_key_is_0644_and_never_overwritten(tmp_path, monkeypatch) -> None:
    """M2: <out>.pub is created 0644 with O_EXCL, whatever the umask, and an existing file
    (or a link planted in its place) is neither followed nor overwritten."""
    from agentsec.cli import main

    real_open = os.open
    modes: dict[str, tuple[int, int]] = {}

    def spy(path, flags, mode=0o777):  # type: ignore[no-untyped-def]
        modes[Path(path).name] = (flags, mode)
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", spy)
    old = os.umask(0) if os.name == "posix" else None
    try:
        assert main(["pdp", "keygen", "--out", str(tmp_path / "k.pem")]) == 0
    finally:
        if old is not None:
            os.umask(old)
    flags, mode = modes["k.pem.pub"]
    assert mode == 0o644 and flags & os.O_EXCL and flags & os.O_CREAT
    if os.name == "posix":
        assert (tmp_path / "k.pem.pub").stat().st_mode & 0o777 == 0o644
    # An existing .pub stays as it was, and no private key is left behind.
    (tmp_path / "j.pem.pub").write_bytes(b"planted")
    with pytest.raises(FileExistsError):
        main(["pdp", "keygen", "--out", str(tmp_path / "j.pem")])
    assert (tmp_path / "j.pem.pub").read_bytes() == b"planted"
    assert not (tmp_path / "j.pem").exists()
