"""Artifacts written by agentsec 0.26.0 (the PyPI wheel) load, verify or migrate on 1.0.

The fixtures in tests/fixtures/upgrade-0.26.0 were produced by
docs/evidence/v1.0.0/upgrade/gen026.py with ai-agent-security-toolkit==0.26.0 from PyPI
(REPORT-0.26.0.json is that run's self-check). All keys are throwaway test keys; the private
signing keys were not kept, so the signatures here can only be verified, never re-made.
"""

from __future__ import annotations

import json
import secrets
import shutil
import warnings
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from agentsec.gateway.bundle import load_bundle, load_public_key
from agentsec.gateway.config import ConfigError, load_config, placeholder_key_resolver
from agentsec.gateway.identity import check_identity
from agentsec.middleware.anchor import verify_checkpoint
from agentsec.middleware.audit import AuditLogger, FileSink, verify_file
from agentsec.policy import load_policy, migrate_text, needs_migration

FX = Path(__file__).resolve().parents[1] / "fixtures" / "upgrade-0.26.0"
KEY1 = bytes.fromhex((FX / "keys" / "audit-chain-key-1.hex").read_text().strip())
KEY2 = bytes.fromhex((FX / "keys" / "audit-chain-key-2.hex").read_text().strip())
POLICIES = sorted((FX / "policies").glob("*.yaml"))


def anchors() -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted((FX / "audit" / "anchors").rglob("*.json"))]


def test_fixtures_were_made_by_0_26_0() -> None:
    report = json.loads((FX / "REPORT-0.26.0.json").read_text())
    assert report["agentsec"] == "0.26.0"
    assert len(POLICIES) == 3


@pytest.mark.parametrize("path", POLICIES, ids=lambda p: p.name)
def test_v1_policy_loads_with_one_deprecation_warning(path: Path) -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        old = load_policy(path)
    deprecations = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert len(deprecations) == 1
    assert "agentsec policy migrate" in str(deprecations[0].message)
    text = path.read_text(encoding="utf-8")
    assert needs_migration(yaml.safe_load(text))
    migrated = migrate_text(text)
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        new = load_policy(yaml.safe_load(migrated))
    assert new == old


def test_keyed_audit_log_verifies_across_the_0_26_rotation() -> None:
    cps = anchors()
    assert len(cps) == 4
    result = verify_file(FX / "audit" / "keyed.jsonl", checkpoint=cps, keys=[KEY1, KEY2])
    assert (result.ok, result.records_checked, result.status) == (True, 20, "keyed")
    final = json.loads((FX / "audit" / "checkpoint-final.json").read_text())
    assert verify_file(FX / "audit" / "keyed.jsonl", checkpoint=final, keys=[KEY1, KEY2]).ok


def test_keyed_audit_log_needs_the_key_from_after_the_rotation() -> None:
    result = verify_file(FX / "audit" / "keyed.jsonl", keys=[KEY1])
    assert not result.ok
    assert (result.status, result.first_bad_seq) == ("unknown_key", 13)


def test_0_26_signed_checkpoints_verify_without_kid() -> None:
    pub = (FX / "keys" / "checkpoint-signing.pub").read_bytes()
    with pytest.warns(DeprecationWarning, match="no kid"):
        assert all(verify_checkpoint(cp, pub) for cp in anchors())
    tampered = dict(anchors()[0], seq=anchors()[0]["seq"] + 1)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        assert not verify_checkpoint(tampered, pub)


def test_unkeyed_0_26_log_verifies_as_unkeyed() -> None:
    result = verify_file(FX / "audit" / "unkeyed.jsonl")
    assert (result.ok, result.records_checked, result.status) == (True, 5, "unkeyed")


def test_1_0_appends_to_both_0_26_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("AGENTSEC_AUDIT_ANCHOR", "none")
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    for name in ("keyed.jsonl", "unkeyed.jsonl"):
        shutil.copy(FX / "audit" / name, tmp_path / name)
    AuditLogger(FileSink(tmp_path / "keyed.jsonl"), chain_key=KEY2, anchoring=None).log(
        "after_upgrade"
    )
    keyed = verify_file(tmp_path / "keyed.jsonl", checkpoint=anchors(), keys=[KEY1, KEY2])
    assert (keyed.ok, keyed.records_checked, keyed.status) == (True, 21, "keyed")
    # An unkeyed 0.26 log keeps appending unkeyed (an upgrade never fails), even though 1.0
    # creates a default key for new logs.
    AuditLogger(FileSink(tmp_path / "unkeyed.jsonl")).log("after_upgrade")
    unkeyed = verify_file(tmp_path / "unkeyed.jsonl")
    assert (unkeyed.ok, unkeyed.records_checked, unkeyed.status) == (True, 6, "unkeyed")


@pytest.mark.parametrize("name", ["gateway.yaml", "gateway.container.yaml"])
def test_0_26_gateway_config_loads_but_header_mode_needs_a_secret(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTSEC_DLP_FINGERPRINT_KEY", "0123456789abcdef0123456789abcdef")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # its v1 tool policy
        config = load_config(FX / "gateway" / name)
    assert config.identity_mode == "header"
    with pytest.raises(ConfigError, match="header_secret"):
        check_identity(config)


def test_0_26_gateway_config_starts_once_a_header_secret_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENTSEC_DLP_FINGERPRINT_KEY", "0123456789abcdef0123456789abcdef")
    monkeypatch.setenv("AGENTSEC_TEST_HEADER_SECRET", secrets.token_urlsafe(32))
    shutil.copy(FX / "gateway" / "policy.yaml", tmp_path / "policy.yaml")
    text = (FX / "gateway" / "gateway.yaml").read_text(encoding="utf-8")
    assert "\nidentity:\n" in text
    text = text.replace(
        "\nidentity:\n", "\nidentity:\n  header_secret: env:AGENTSEC_TEST_HEADER_SECRET\n", 1
    )
    (tmp_path / "gateway.yaml").write_text(text, encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        check_identity(load_config(tmp_path / "gateway.yaml"))


def test_0_26_signed_bundle_verifies_on_1_0() -> None:
    key = load_public_key((FX / "keys" / "bundle-signing.pub").read_bytes())
    with pytest.warns(DeprecationWarning, match="no kid"):
        policies = load_bundle(
            FX / "bundle",
            key,
            now=datetime(2027, 1, 1, tzinfo=UTC),  # the bundle expires 2027-06-30
            resolve_secret=placeholder_key_resolver([]),
        )
    assert [g.group for g in policies.groups] == ["ml-platform", "*"]


def test_0_26_bundle_with_a_changed_policy_is_refused(tmp_path: Path) -> None:
    shutil.copytree(FX / "bundle", tmp_path / "bundle")
    p = tmp_path / "bundle" / "policies" / "default.yaml"
    p.write_text(p.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    key = load_public_key((FX / "keys" / "bundle-signing.pub").read_bytes())
    with warnings.catch_warnings(), pytest.raises(Exception, match="(?i)hash|sha|digest|match"):
        warnings.simplefilter("ignore", DeprecationWarning)
        load_bundle(tmp_path / "bundle", key, now=datetime(2027, 1, 1, tzinfo=UTC))


def _host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A 1.0 host: its own state dir, no key or anchor variables set."""
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(tmp_path / "state"))
    for name in ("AGENTSEC_AUDIT_KEY", "AGENTSEC_AUDIT_ANCHOR", "AGENTSEC_AUDIT_ANCHOR_DIR"):
        monkeypatch.delenv(name, raising=False)
    log = tmp_path / "unkeyed.jsonl"
    shutil.copy(FX / "audit" / "unkeyed.jsonl", log)
    return log


def test_0_26_documented_one_liner_is_refused_with_the_upgrade_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # docs/AUDIT.md in 0.26.0 showed this line; there it gave an unkeyed log, in 1.0 it keys.
    from agentsec.middleware.anchor import load_chain_key

    log = _host(tmp_path, monkeypatch)
    before = log.read_bytes()
    with pytest.raises(ValueError) as caught:
        AuditLogger(FileSink(log), chain_key=load_chain_key())
    message = str(caught.value)
    for part in (str(log), "move it aside", "AGENTSEC_AUDIT_KEY=none", "CHANGELOG", "1.0.0"):
        assert part in message
    assert log.read_bytes() == before  # fail closed: the old log is never renamed or touched


def test_audit_key_none_keeps_the_0_26_one_liners_unkeyed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.middleware.anchor import anchoring_from_env, load_chain_key

    log = _host(tmp_path, monkeypatch)
    monkeypatch.setenv("AGENTSEC_AUDIT_KEY", "none")
    assert load_chain_key() is None
    assert anchoring_from_env() is None
    AuditLogger(FileSink(log), chain_key=load_chain_key()).log("after_upgrade")
    AuditLogger(FileSink(log), chain_key=load_chain_key(), anchoring=anchoring_from_env()).log(
        "after_upgrade_with_anchoring"
    )
    result = verify_file(log)
    assert (result.ok, result.records_checked, result.status) == (True, 7, "unkeyed")


def test_verify_of_a_0_26_log_on_a_keyed_host_names_the_cause_and_the_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentsec.cli import main
    from agentsec.middleware.audit import default_chain_key

    log = _host(tmp_path, monkeypatch)
    assert default_chain_key() is not None  # this host has started a 1.0 component once
    capsys.readouterr()
    assert main(["audit", "verify", str(log)]) == 1
    out = capsys.readouterr()
    text = out.out + out.err
    assert "TAMPERED (unkeyed)" in text
    assert "written before 1.0" in text and "--allow-unkeyed" in text
    assert main(["audit", "verify", str(log), "--allow-unkeyed"]) == 0


def test_verify_of_a_0_26_log_on_a_host_without_a_key_passes_and_makes_no_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.cli import main
    from agentsec.middleware.audit import default_chain_key_path

    log = _host(tmp_path, monkeypatch)
    assert main(["audit", "verify", str(log)]) == 0
    assert not default_chain_key_path().exists()
