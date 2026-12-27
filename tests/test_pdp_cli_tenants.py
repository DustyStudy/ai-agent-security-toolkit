"""`agentsec pdp serve` tenancy and quota flags, and the operator's `pdp clear-session`."""

from __future__ import annotations

import json

import pytest

from agentsec.cli import main

TOKEN = "t" * 40


class _Stop(Exception):
    pass


def _serve_args(tmp_path, *extra: str) -> list[str]:
    pol = tmp_path / "policy.yaml"
    pol.write_text("version: 2\n")
    tok = tmp_path / "tokens"
    tok.write_text(f"ci {TOKEN}\n")
    return [
        "pdp", "serve", "--policy", str(pol), "--state-dir", str(tmp_path),
        "--tokens-file", str(tok), *extra,
    ]  # fmt: skip


@pytest.fixture
def captured(monkeypatch) -> dict:
    """Stand in for PdpServer: record what serve built, then stop before listening."""
    seen: dict = {}

    def fake(address, engine, tokens, **kw):
        seen.update(kw, engine=engine)
        raise _Stop

    monkeypatch.setattr("agentsec.pdp.server.PdpServer", fake)
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    return seen


def test_serve_defaults_reach_the_server(tmp_path, captured) -> None:
    with pytest.raises(_Stop):
        main(_serve_args(tmp_path))
    assert captured["max_concurrent"] == 256
    assert captured["caller_concurrent"] == 16
    assert captured["requests_per_minute"] is None
    assert captured["engine"].tenants == {}


def test_serve_passes_tenants_and_quotas(tmp_path, captured) -> None:
    tenants = tmp_path / "tenants.yaml"
    tenants.write_text("version: 1\ntenants:\n  ci: {profile: strict, max_concurrent: 2}\n")
    args = _serve_args(
        tmp_path, "--tenants", str(tenants), "--max-concurrent", "9",
        "--caller-concurrent", "3", "--requests-per-minute", "30",
    )  # fmt: skip
    with pytest.raises(_Stop):
        main(args)
    assert (captured["max_concurrent"], captured["caller_concurrent"]) == (9, 3)
    assert captured["requests_per_minute"] == 30
    assert captured["engine"].tenants["ci"].max_concurrent == 2


def test_serve_refuses_a_bad_tenants_file(tmp_path, captured, capsys) -> None:
    tenants = tmp_path / "tenants.yaml"
    tenants.write_text("version: 1\ntenant: {}\n")
    assert main(_serve_args(tmp_path, "--tenants", str(tenants))) == 2
    assert "unknown top-level" in capsys.readouterr().err
    assert not captured


def _taint(state_dir, caller: str, session: str | None = None) -> None:
    from agentsec.pdp.engine import state_url
    from agentsec.pdp.sessions import StoreSessions, session_key
    from agentsec.state import open_store

    store = open_store(state_url(state_dir), "pdp")
    sessions, sid = StoreSessions(store), session_key(caller, session)
    with sessions.locked(sid):  # writes are fenced by the session lease
        sessions.record(sid, "fetch", True)
    store.close()


def test_clear_session(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    _taint(tmp_path, "ci")
    _taint(tmp_path, "ci", "s1")
    audit = tmp_path / "audit.jsonl"
    base = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci"]
    assert main([*base, "--audit", str(audit)]) == 0
    assert main(base) == 1  # already cleared
    assert main([*base, "--session", "s1"]) == 0  # the bound session is its own record
    assert main([*base, "--session", "s1"]) == 1
    url = f"sqlite:///{(tmp_path / 'pdp-state.db').as_posix()}"
    assert main(["pdp", "clear-session", "--state-url", url, "--caller", "other"]) == 1
    started, record = [json.loads(line) for line in audit.read_text().splitlines()]
    assert started["event"] == "pdp_session_clear_started"  # before anything was cleared
    assert started["data"]["caller"] == "ci" and "cleared" not in started["data"]
    assert record["event"] == "pdp_session_cleared"
    assert record["data"]["caller"] == "ci" and record["data"]["cleared"] is True


@pytest.mark.parametrize("limit", ["64k", "99"])  # a bad one, and one with no room for a record
def test_clear_session_clears_nothing_it_cannot_record(
    tmp_path, monkeypatch, capsys, limit
) -> None:
    from agentsec.middleware import audit

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    monkeypatch.setattr(audit, "MIN_LIMIT_BYTES", 1)
    _taint(tmp_path, "ci")
    base = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci"]
    monkeypatch.setenv("AGENTSEC_AUDIT_MAX_TOTAL_BYTES", limit)
    assert main([*base, "--audit", str(tmp_path / "audit.jsonl")]) == 2
    err = capsys.readouterr().err
    assert "AGENTSEC_AUDIT_MAX_TOTAL_BYTES" in err and "nothing was cleared" in err
    assert main(base) == 0  # it was still there


@pytest.mark.parametrize("error", [OSError, ValueError, ImportError, RuntimeError])
def test_clear_session_clears_nothing_without_the_audit_key(
    tmp_path, monkeypatch, capsys, error
) -> None:
    from agentsec.middleware import anchor

    def load(_spec):
        raise error("no key")

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    _taint(tmp_path, "ci")
    base = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci"]
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", f"file:{tmp_path / 'absent'}")
    monkeypatch.setattr(anchor, "load_chain_key", load)
    assert main([*base, "--audit", str(tmp_path / "audit.jsonl")]) == 2
    assert "no key; nothing was cleared" in capsys.readouterr().err
    assert main(base) == 0  # it was still there


def test_clear_session_says_so_when_only_the_result_is_not_recorded(
    tmp_path, monkeypatch, capsys
) -> None:
    from agentsec.middleware import audit

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    _taint(tmp_path, "ci")
    real = audit.FileSink.write

    def write(self, record):
        if record["event"] == "pdp_session_cleared":
            raise OSError(28, "No space left on device")
        real(self, record)

    monkeypatch.setattr(audit.FileSink, "write", write)
    base = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci"]
    assert main([*base, "--audit", str(tmp_path / "audit.jsonl")]) == 2
    err = capsys.readouterr().err
    assert "No space" in err and "cleared ci" in err
    assert "pdp_session_clear_started" in (tmp_path / "audit.jsonl").read_text()
    assert main(base) == 1


def test_clear_session_needs_exactly_one_store(tmp_path) -> None:
    with pytest.raises(SystemExit):
        main(["pdp", "clear-session", "--caller", "ci"])


@pytest.mark.parametrize("empty", ["", " "])
def test_clear_session_refuses_an_empty_audit_path(tmp_path, monkeypatch, capsys, empty) -> None:
    """An unset variable in a script (``--audit "$LOG"``) must not clear unrecorded."""
    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    _taint(tmp_path, "ci")
    base = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci"]
    assert main([*base, "--audit", empty]) == 2
    err = capsys.readouterr().err
    assert "--audit" in err and "nothing was cleared" in err
    assert main(base) == 0  # it was still there


@pytest.mark.parametrize("error", ["sqlite", "busy", "unknown"])
def test_clear_session_exits_2_when_the_store_fails(tmp_path, monkeypatch, capsys, error) -> None:
    import sqlite3

    from agentsec.pdp import sessions

    raised = {
        "sqlite": sqlite3.OperationalError("disk I/O error"),
        "busy": sessions.SessionBusy("session is busy"),
        "unknown": Exception("a redis client's own error"),
    }[error]

    def clear(self, caller, session=None):
        raise raised

    monkeypatch.delenv("AGENTSEC_STATE_URL", raising=False)
    _taint(tmp_path, "ci")
    monkeypatch.setattr(sessions.StoreSessions, "clear", clear)
    audit = tmp_path / "audit.jsonl"
    base = ["pdp", "clear-session", "--state-dir", str(tmp_path), "--caller", "ci"]
    assert main([*base, "--audit", str(audit)]) == 2
    err = capsys.readouterr().err
    assert str(raised) in err and "may not have been cleared" in err and "Traceback" not in err
    # Only the start is on the record: no result is claimed.
    events = [json.loads(line)["event"] for line in audit.read_text().splitlines()]
    assert events == ["pdp_session_clear_started"]
