"""Offboarding must not report success for work it did not do."""

from __future__ import annotations

import json

import pytest

from agentsec.cli import main as cli
from agentsec.gateway import load_config
from agentsec.gateway.tokens import TokenStore


def _events(tmp_path, doc):
    path = tmp_path / "ev.json"
    path.write_text(json.dumps(doc))
    return str(path)


# ---------------------------------------------------------------- T1: missing store
def test_an_existing_store_opens_without_create(tmp_path):
    TokenStore(tmp_path / "t.db").close()
    TokenStore(tmp_path / "t.db", create=False).close()
    with pytest.raises(FileNotFoundError):
        TokenStore(tmp_path / "other.db", create=False)
    assert not (tmp_path / "other.db").exists()


# ---------------------------------------------------------------- T2: disabled users
# ---------------------------------------------------------------- T3: no match
# ---------------------------------------------------------------- T4: revoke of nothing
# ---------------------------------------------------------------- T5: events first
def test_only_serve_advances_the_bundle_state_file(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from tests.test_gateway_bundle import make_bundle, write_config

    root = make_bundle(tmp_path / "b", revision=10)
    write_config(tmp_path, root, ", state_file: state.json")
    cfg = str(tmp_path / "gateway.yaml")
    state = tmp_path / "state.json"
    load_config(cfg)
    assert cli(["serve", "--config", cfg, "--check"]) == 0
    assert not state.exists()
    served = []
    monkeypatch.setattr("agentsec.gateway.serve", served.append)
    assert cli(["serve", "--config", cfg]) == 0
    assert len(served) == 1 and json.loads(state.read_text())["revision"] == 10
