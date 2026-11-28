"""Residual risks from the 0.14.1 review that the maintainer chose to fix for 0.15.0.

3: offboarding and `token revoke --user` compared user names exactly (fails open).
4: plain syslog/HTTP SIEM targets accepted the name ``localhost``.
(5, SAML, is in test_release_risk_followups_saml.py.)
"""

from __future__ import annotations

import pytest

from agentsec.cli import main as cli
from agentsec.gateway import ConfigError, offboard
from agentsec.gateway.tokens import TokenError, TokenStore
from agentsec.middleware.siem import HttpSink, SyslogSink
from tests.test_gateway import write_config
from tests.test_gateway_tokens import TOKENS, _live, _two_gateways


# ---------------------------------------------------------------- 3: any-case revocation
def test_offboarding_disables_the_user_in_every_letter_case(tmp_path):
    _, stores = _two_gateways(tmp_path)
    out = offboard.run(tmp_path / "l.db", [str(s) for s in stores], [("user", "ALICE", "")])
    assert out.revoked == 2 and not out.unmatched
    for path in stores:
        assert _live(path, "alice") == []
        s = TokenStore(path)
        try:
            with pytest.raises(TokenError, match="disabled"):
                s.issue("Alice", ("dev",), "again", 3600, 5)
        finally:
            s.close()


def test_a_removed_group_revokes_in_any_case_of_the_user_but_not_of_the_group(tmp_path):
    _, stores = _two_gateways(tmp_path)
    out = offboard.run(tmp_path / "l.db", [str(stores[0])], [("group", "Bob", "Admins")])
    assert out.revoked == 0  # the group name is the IdP's and stays exact
    out = offboard.run(tmp_path / "l2.db", [str(stores[0])], [("group", "Bob", "admins")])
    assert out.revoked == 1
    assert _live(stores[0], "bob") == [("dev",)]


def test_token_revoke_and_enable_match_the_user_in_any_case(tmp_path, capsys):
    write_config(tmp_path, TOKENS)
    cfg = str(tmp_path / "gateway.yaml")
    store = TokenStore(tmp_path / "tokens.db")
    store.issue("alice@corp.example", ("dev",), "a", 3600, 5)
    store.close()
    assert cli(["token", "revoke", "--config", cfg, "--user", "Alice@Corp.Example"]) == 0
    assert "revoked 1 token(s)" in capsys.readouterr().out
    store = TokenStore(tmp_path / "tokens.db")
    store.disable_user("alice@corp.example")  # an exact entry, as 0.14.x offboarding wrote
    store.close()
    assert cli(["token", "enable", "--config", cfg, "--user", "ALICE@corp.example"]) == 0
    store = TokenStore(tmp_path / "tokens.db")
    assert not store.is_user_disabled("alice@corp.example")
    store.close()


# ---------------------------------------------------------------- 4: SIEM loopback literal
@pytest.mark.parametrize(
    "make",
    [
        lambda: SyslogSink("udp://localhost:514"),
        lambda: SyslogSink("tcp://LOCALHOST:601"),
        lambda: HttpSink("http://localhost:8080/events"),
        lambda: SyslogSink("tcp://foo.localhost:601"),
    ],
)
def test_plain_siem_targets_refuse_the_name_localhost(make):
    with pytest.raises(ValueError, match="loopback IP"):
        make()


def test_plain_siem_targets_accept_loopback_ip_literals_and_tls_accepts_names():
    SyslogSink("udp://127.0.0.1:514")
    SyslogSink("tcp://[::1]:601")
    HttpSink("http://127.0.0.1:8080/events")
    SyslogSink("tls://localhost:6514")  # the certificate check covers a resolved name
    HttpSink("https://localhost/events")


def test_a_gateway_config_with_a_plain_localhost_siem_target_does_not_load(tmp_path):
    with pytest.raises(ConfigError, match="loopback IP"):
        write_config(
            tmp_path, "audit:\n  file: audit.jsonl\n  siem:\n    - url: tcp://localhost:601\n"
        )
