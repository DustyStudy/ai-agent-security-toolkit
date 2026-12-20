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
