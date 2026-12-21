"""Stage 3 N-findings: monitor tenants (N2), audit downgrade (N4), state URL echo (N7) and
the chain_key one-liner (N8)."""

from __future__ import annotations

import pytest

from agentsec.state import StateError, open_store

# ------------------------------------------------------------- N7: state URL not echoed


@pytest.mark.parametrize(
    "url",
    ["redis//user:s3cret@host:6379", "user:s3cret@host", "re dis+s3cret://x", "s3cret"],
)
def test_a_bad_state_url_is_not_echoed(url: str) -> None:
    with pytest.raises(StateError) as exc:
        open_store(url, "t")
    assert "s3cret" not in str(exc.value)


def test_an_unknown_plain_scheme_is_still_named() -> None:
    with pytest.raises(StateError, match="'mongodb://'"):
        open_store("mongodb://u:p@h", "t")


# ------------------------------------------- N8: the documented chain_key one-liner


def test_the_documented_one_liner_keeps_the_default_key(tmp_path, monkeypatch) -> None:
    from agentsec.middleware.anchor import load_chain_key
    from agentsec.middleware.audit import AuditLogger, FileSink, default_chain_key, key_id

    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR", "none")
    logger = AuditLogger(FileSink(tmp_path / "a.jsonl"), chain_key=load_chain_key())
    record = logger.log("x")
    assert record.get("alg") and record.get("key_id") == key_id(default_chain_key())


def test_an_explicit_empty_spec_is_still_no_key(monkeypatch) -> None:
    from agentsec.middleware.anchor import load_chain_key

    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    assert load_chain_key("") is None


# ------------------------------------------------- N4: a keyed log cannot be downgraded


def _keyed_log(path, key):
    import json

    from agentsec.middleware.audit import AuditLogger, FileSink

    lg = AuditLogger(FileSink(path), chain_key=key, anchoring=None)
    lg.log("tool_decision", tool="read", verdict="allow")
    lg.log("tool_decision", tool="read", verdict="allow")
    del lg
    return [json.loads(x) for x in path.read_text().splitlines()]


def _unkeyed(records):
    """Rebuild ``records`` as a valid unkeyed chain, as someone without the key could."""
    from agentsec.middleware.audit import GENESIS_HASH, compute_hash

    out, prev = [], GENESIS_HASH
    for r in records:
        body = {k: v for k, v in r.items() if k not in ("hash", "alg", "key_id")}
        body["prev_hash"] = prev
        body["hash"] = prev = compute_hash(body, None)
        out.append(body)
    return out


def _write(path, records):
    from agentsec.middleware.audit import _line

    path.write_text("".join(_line(r) + "\n" for r in records), encoding="utf-8")


@pytest.fixture
def default_key(tmp_path, monkeypatch):
    from agentsec.middleware import audit

    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR", "none")
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(tmp_path / "state"))
    return audit.default_chain_key()


def test_the_logger_refuses_to_append_unkeyed_after_a_keyed_start(tmp_path, default_key) -> None:
    from agentsec.middleware.audit import AuditLogger, FileSink, compute_hash

    path = tmp_path / "a.jsonl"
    records = _keyed_log(path, default_key)
    tail = {"seq": 2, "event": "x", "prev_hash": records[-1]["hash"]}
    tail["hash"] = compute_hash(tail, None)
    _write(path, [*records, tail])
    with pytest.raises(ValueError, match="keyed"):
        AuditLogger(FileSink(path))  # the default resolution
    with pytest.raises(ValueError, match="keyed"):
        AuditLogger(FileSink(path), chain_key=None, anchoring=None)


def test_verify_without_a_key_fails_a_keyed_log_rewritten_unkeyed(
    tmp_path, default_key, capsys
) -> None:
    from agentsec.cli import main

    path = tmp_path / "a.jsonl"
    _write(path, _unkeyed(_keyed_log(path, default_key)))
    assert main(["audit", "verify", str(path)]) == 1
    assert "TAMPERED (unkeyed)" in capsys.readouterr().err
    # An old unkeyed log is accepted when asked for.
    assert main(["audit", "verify", str(path), "--allow-unkeyed"]) == 0


def test_verify_without_a_key_fails_an_unkeyed_tail_after_keyed_records(
    tmp_path, default_key
) -> None:
    from agentsec.cli import main
    from agentsec.middleware.audit import compute_hash

    path = tmp_path / "a.jsonl"
    records = _keyed_log(path, default_key)
    tail = {"seq": 2, "event": "x", "prev_hash": records[-1]["hash"]}
    tail["hash"] = compute_hash(tail, None)
    _write(path, [*records, tail])
    assert main(["audit", "verify", str(path), "--allow-unkeyed"]) == 1


# ------------------------------------------- G-L11: summary says when a log is unkeyed


def test_summary_says_an_unkeyed_log_can_be_rebuilt(tmp_path, monkeypatch, capsys) -> None:
    import json

    from agentsec.cli import main
    from agentsec.middleware.audit import AuditLogger, FileSink

    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")  # verified as unkeyed on purpose
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR", "none")
    path = tmp_path / "a.jsonl"
    AuditLogger(FileSink(path), chain_key=None, anchoring=None).log("x")
    assert main(["audit", "summary", str(path)]) == 0
    out = capsys.readouterr()
    assert "chain intact (unkeyed)" in out.out
    assert "could have rebuilt it" in out.err
    assert main(["audit", "summary", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["chain"] == "unkeyed"


# ------------------------------------------- N2: a monitor tenant needs --allow-monitor


def _pdp_args(tmp_path, *extra):
    import argparse

    from agentsec import cli_l5

    (tmp_path / "t").write_text("ci " + "x" * 40 + "\n")
    (tmp_path / "p.yaml").write_text("profile: strict\ntools: {}\n")
    (tmp_path / "tenants.yaml").write_text("version: 1\ntenants:\n  ci: {profile: monitor}\n")
    p = argparse.ArgumentParser()
    cli_l5.register(p.add_subparsers(dest="command"))
    return p.parse_args(
        ["pdp", "serve", "--policy", str(tmp_path / "p.yaml"), "--state-dir", str(tmp_path)]
        + ["--tokens-file", str(tmp_path / "t"), "--tenants", str(tmp_path / "tenants.yaml")]
        + ["--audit", str(tmp_path / "audit.jsonl"), *extra]
    )


@pytest.fixture
def no_monitor_consent(tmp_path, monkeypatch):
    from agentsec import profiles

    monkeypatch.delenv(profiles.ALLOW_ENV, raising=False)
    monkeypatch.delenv(profiles.ENV, raising=False)
    monkeypatch.setattr(profiles, "_flag_given", False)
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR", "none")


def test_pdp_refuses_a_monitor_tenant_without_consent(
    tmp_path, no_monitor_consent, monkeypatch, capsys
) -> None:
    from agentsec.pdp import server as server_mod

    monkeypatch.setattr(server_mod, "PdpServer", lambda *a, **k: pytest.fail("started"))
    args = _pdp_args(tmp_path)
    assert args.func(args) == 2
    assert "allow-monitor" in capsys.readouterr().err


def test_pdp_audits_an_allowed_monitor_tenant_once(
    tmp_path, no_monitor_consent, monkeypatch
) -> None:
    import json

    from agentsec.pdp import server as server_mod

    class Stop(Exception):
        pass

    def fake(*a, **k):
        raise Stop

    monkeypatch.setattr(server_mod, "PdpServer", fake)
    args = _pdp_args(tmp_path, "--allow-monitor")
    with pytest.raises(Stop):
        args.func(args)
    events = [json.loads(x)["event"] for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert events.count("profile_downgrade") == 1
