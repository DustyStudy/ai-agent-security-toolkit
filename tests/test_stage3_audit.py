"""Stage 3 security-review fixes, group "audit": approvers, audit key, key loaders, state."""

from __future__ import annotations

import logging
import os
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from agentsec import keys
from agentsec.middleware import anchor, audit
from agentsec.sandbox.approvers import WebhookApprover
from agentsec.state.memory import MemoryStore
from agentsec.state.sqlite import SqliteStore
from tests.test_l4a_policy_features import _ask, _call, _link
from tests.test_secure_defaults_approvers import HOOK, SSO, _make, _post


# -- approvers -------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("requester", "user"),
    [(" alice ", "alice"), ("alice", " ALICE"), ("\uff41lice", "alice"), ("STRASSE", "straße")],
)
def test_self_approval_compares_normalised_names(monkeypatch, requester, user):
    """A4: requester and approver are compared after strip + NFKC + casefold."""
    a = _make(monkeypatch, identity=SSO, requester=requester)
    try:
        out = _ask(a, _call("send_mail", to="bob", body="x"))
        page = _post(_link(a), "approve", user=user)
        out["thread"].join(5)
        assert out["answer"] is False and "own request" in page
    finally:
        a.close()


def test_identity_without_requester_warns(monkeypatch, caplog):
    """A4: with an identity and no requester, the self-approval check cannot run: say so."""
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        a = _make(monkeypatch, identity=SSO)
    a.close()
    assert any("requester" in r.getMessage() for r in caplog.records)


def test_no_identity_no_requester_is_quiet(monkeypatch, caplog):
    """A4: loopback development without identity stays quiet."""
    with caplog.at_level(logging.WARNING, logger="agentsec"):
        a = _make(monkeypatch)
    a.close()
    assert not any("requester" in r.getMessage() for r in caplog.records)


_PJ = {
    "header": "cf-access-jwt-assertion",
    "issuer": "https://idp",
    "audience": "aud",
    "jwks_url": "https://idp/jwks",
}


@pytest.mark.parametrize(
    "bad",
    [{"leeway_s": 300}, {"jwks_url": "http://idp.example/jwks"}, {"algorithms": ["HS256"]}],
)
def test_approver_proxy_jwt_is_validated_like_the_gateway(bad):
    """A7: approver identity.proxy_jwt goes through gateway config validation."""
    pytest.importorskip("jwt")
    with pytest.raises(ValueError, match="proxy_jwt"):
        WebhookApprover(
            HOOK,
            public_url="http://127.0.0.1:1",
            listen=("127.0.0.1", 0),
            identity={"proxy_jwt": {**_PJ, **bad}},
        )


def test_approver_proxy_jwt_valid_settings_load():
    """A7: a valid proxy_jwt section still loads."""
    pytest.importorskip("jwt")
    a = WebhookApprover(
        HOOK,
        public_url="http://127.0.0.1:1",
        listen=("127.0.0.1", 0),
        identity={"proxy_jwt": dict(_PJ)},
        requester="alice",
    )
    try:
        assert a._verifier.settings.leeway_s == 10.0
    finally:
        a.close()


# -- memory state store ----------------------------------------------------------------------
def test_memory_store_sweeps_expired_keys():
    """A2: expired keys that are never read again are dropped by an amortised sweep."""
    now = [1000.0]
    store = MemoryStore("t", clock=lambda: now[0])
    for i in range(5000):
        store.set_if_absent(f"jti:{i}", b"1", ttl=1)
    now[0] += 5
    for i in range(10000):
        store.incr(f"authfail:{i}", ttl=60)
    assert not any("jti:" in k for k in store._data)
    assert len(store._data) <= 10000


# -- audit chain key -------------------------------------------------------------------------
@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    d = tmp_path / "state"
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(d))
    return d


def test_windows_acl_failure_fails_startup(state_dir, monkeypatch):
    """X3/A8: no owner-only ACL, no key: start-up fails naming AGENTSEC_AUDIT_KEY."""

    def boom(path):
        raise OSError("icacls missing")

    monkeypatch.setattr(audit, "_restrict_windows_acl", boom)
    monkeypatch.setattr(audit, "_WINDOWS_ACL", True)
    with pytest.raises(ValueError, match="AGENTSEC_AUDIT_KEY"):
        audit.default_chain_key()
    assert list(state_dir.iterdir()) == []  # no key, no temp file left behind


def test_acl_is_set_before_the_secret_is_written(state_dir, monkeypatch):
    """X3/A8 + A11: the ACL goes on an empty file, and the key path appears only complete."""
    seen: list[tuple[int, bool]] = []

    def record(path):
        seen.append((Path(path).stat().st_size, (state_dir / "audit-chain.key").exists()))

    monkeypatch.setattr(audit, "_restrict_windows_acl", record)
    monkeypatch.setattr(audit, "_WINDOWS_ACL", True)
    key = audit.default_chain_key()
    assert seen == [(0, False)]
    assert key is not None and len(key) >= audit.MIN_CHAIN_KEY_BYTES
    assert [p.name for p in state_dir.iterdir()] == ["audit-chain.key"]
    if os.name == "posix":
        assert stat.S_IMODE((state_dir / "audit-chain.key").stat().st_mode) == 0o600


def test_losing_the_first_start_race_uses_the_winners_key(state_dir, monkeypatch):
    """A11: a process that loses the race to create the key reads the complete winner's key."""
    winner = "ab" * 32
    real_link = os.link

    def racing_link(src, dst):
        # The other process got there, with the 0600 file default_chain_key itself makes.
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(winner + "\n")
        real_link(src, dst)

    monkeypatch.setattr(audit.os, "link", racing_link)
    assert audit.default_chain_key() == bytes.fromhex(winner)
    assert [p.name for p in state_dir.iterdir()] == ["audit-chain.key"]
    if os.name == "posix":
        assert stat.S_IMODE((state_dir / "audit-chain.key").stat().st_mode) == 0o600


# -- key file owner --------------------------------------------------------------------------
def _fake_stat(uid: int) -> os.stat_result:
    return os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, uid, 0, 10, 0, 0, 0))


@pytest.mark.parametrize("load", ["keys", "anchor"])
def test_key_file_owned_by_another_user_is_refused(tmp_path, monkeypatch, load):
    """A9: a key file must belong to this user (or root), checked on the opened file."""
    path = tmp_path / "k"
    path.write_text("ab" * 32, encoding="ascii")
    monkeypatch.setattr(keys, "_POSIX", True)
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(os, "fstat", lambda fd: _fake_stat(1234))
    with pytest.raises(ValueError, match="owned by"):
        if load == "keys":
            keys._owner_only(path)
        else:
            anchor.load_chain_key(f"file:{path}")
    for uid in (1000, 0):  # this user, or root
        monkeypatch.setattr(os, "fstat", lambda fd, uid=uid: _fake_stat(uid))
        assert keys._owner_only(path) == b"ab" * 32


# -- sqlite state store ----------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_existing_sqlite_file_is_made_private(tmp_path):
    """A10: an existing state file with a loose mode is set to 0600 on open."""
    path = tmp_path / "state.db"
    path.touch()
    path.chmod(0o644)
    SqliteStore(path, "t").close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


class _FailingPurge:
    def __init__(self, db: sqlite3.Connection) -> None:
        self._db = db

    def execute(self, sql: str, *args: Any) -> Any:
        if sql.startswith("DELETE FROM kv WHERE expires"):
            raise sqlite3.OperationalError("disk I/O error")
        return self._db.execute(sql, *args)

    def close(self) -> None:
        self._db.close()


def test_sqlite_purge_failure_does_not_fail_the_write(tmp_path, monkeypatch, caplog):
    """B6: the purge after a committed write is housekeeping: its error is logged, not raised."""
    from agentsec.state import sqlite as backend

    monkeypatch.setattr(backend, "PURGE_EVERY", 1)
    store = SqliteStore(tmp_path / "s.db", "t")
    store._db = _FailingPurge(store._db)  # type: ignore[assignment]
    try:
        with caplog.at_level(logging.WARNING, logger="agentsec"):
            store.set("a", b"1")
            assert store.set_if_absent("b", b"2") is True
            assert store.incr("c") == 1
        assert store.get("a") == b"1" and store.get("b") == b"2"
        assert any("purge" in r.getMessage() for r in caplog.records)
    finally:
        store.close()


# -- KMS -------------------------------------------------------------------------------------
class _Kms:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def decrypt(self, **kw: Any) -> dict[str, Any]:
        self.calls.append(kw)
        return {"Plaintext": b"s" * 32}


def test_kms_unwrap_passes_key_id_when_known():
    """C5: Decrypt names the KMS key when the caller knows it, and works without it."""
    from agentsec.keys.kms import unwrap

    kms = _Kms()
    arn = "alias/agentsec-test"
    unwrap("AAAA", "audit-chain", kms_client=kms, key_id=arn)
    unwrap("AAAA", "audit-chain", kms_client=kms)
    assert kms.calls[0]["KeyId"] == arn
    assert "KeyId" not in kms.calls[1]


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_file_sink_creates_the_log_without_world_bits(tmp_path: Path) -> None:
    """M1: under umask 000 a new audit log was created 0666 (world-writable)."""
    old = os.umask(0)
    try:
        audit.FileSink(tmp_path / "a.jsonl").write({"x": 1})
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "a.jsonl").stat().st_mode) == 0o640


def test_file_sink_creates_the_file_with_an_explicit_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M1 on any OS: the create goes through os.open with 0o640, not the umask default."""
    seen: list[int] = []
    real = os.open

    def spy(path, flags, mode=0o777, *a, **k):
        if str(path).endswith("a.jsonl"):
            seen.append(mode)
        return real(path, flags, mode, *a, **k)

    monkeypatch.setattr(audit.os, "open", spy)
    audit.FileSink(tmp_path / "a.jsonl").write({"x": 1})
    assert seen and seen[0] == 0o640
