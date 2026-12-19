"""A long or odd host name still gives the gateway a valid replica id; an explicit one must fit."""

from __future__ import annotations

import pytest

from agentsec.gateway import config

LONG = "sat12-bq151-64b3bbdd-eeec-45dc-8acf-ac0c68aa062c-723A436341CD.local"


def test_a_long_host_name_becomes_a_valid_unique_id():
    rid = config._host_replica_id(LONG)
    assert config.REPLICA_ID.fullmatch(rid) and rid.startswith("sat12-bq151")
    assert rid != config._host_replica_id(LONG.replace("723A", "999A"))
    assert config.REPLICA_ID.fullmatch(config._host_replica_id("_weird host!"))
    assert config._host_replica_id("pod-1") == "pod-1"


def test_the_host_name_default_is_used_when_nothing_is_set(monkeypatch):
    monkeypatch.delenv("AGENTSEC_REPLICA_ID", raising=False)
    monkeypatch.setattr(config.socket, "gethostname", lambda: LONG)
    assert config.REPLICA_ID.fullmatch(config._replica_id({}))


def test_an_explicit_id_that_does_not_fit_is_still_refused(monkeypatch):
    monkeypatch.setenv("AGENTSEC_REPLICA_ID", LONG)
    with pytest.raises(config.ConfigError):
        config._replica_id({})
