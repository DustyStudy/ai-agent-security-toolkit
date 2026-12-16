"""Lane C pass 2 regressions.

- A duplicate key inside a mapping used only as a YAML merge value (``<<: {a: 1, a: 2}``)
  passed the strict loader, last value winning, so a policy could load without the approval
  its text showed.
- probe-isolation took ``localhost.`` or ``127.1`` for a remote host, probed the client's own
  loopback and could report ISOLATED.
"""

from __future__ import annotations

import contextlib
import socket
from types import SimpleNamespace

import pytest
import yaml

from agentsec.gateway import probe
from agentsec.sandbox.policy import PolicyError, load_yaml_strict


@pytest.mark.parametrize(
    "text",
    [
        "t:\n  <<: {approve: true, approve: false}\n",
        "t:\n  <<: [{approve: true, approve: false}]\n",
        "t:\n  <<: {x: 1, <<: {approve: true, approve: false}}\n",
        # pass 3: two `<<` keys in one mapping; the second silently replaced the first
        "a: &a {approve: true}\nb: &b {approve: false}\nt:\n  <<: *a\n  <<: *b\n",
        "t: {<<: {approve: true}, <<: {x: 1}}\n",
    ],
)
def test_duplicate_key_in_merged_mapping_refused(text):
    with pytest.raises(PolicyError):
        load_yaml_strict(text)


@pytest.mark.parametrize(
    "text",
    [
        "base: &b {approve: true}\nt:\n  <<: *b\n  approve: false\n",  # override, not duplicate
        "t:\n  <<: [{a: 1}, {a: 2}]\n",  # two merged mappings may share a key
        # chained merges: an anchored mapping that itself merges and overrides
        "d: &d {x: 5}\np: &p {<<: *d, x: 10}\nt: {<<: *p, r: eu}\n",
        "b: &b {<<: {x: 1}, x: 2}\nt: {<<: *b}\n",
        "b: &b {<<: [{x: 1}, {x: 2}]}\nt: {<<: *b}\n",
    ],
)
def test_merges_without_duplicates_still_load(text):
    assert load_yaml_strict(text)["t"]


def test_chained_merge_keeps_the_override():
    data = load_yaml_strict("d: &d {x: 5}\np: &p {<<: *d, x: 10}\nt: {<<: *p, r: eu}\n")
    assert data["t"] == {"x": 10, "r": "eu"}


@pytest.mark.parametrize("text", ["x: &a {<<: *a}\n", "? [a]\n: 1\n"])
def test_odd_documents_fail_as_yaml_errors(text):
    # A self-merge or an unhashable key: loads or is a YAML error callers catch, not a crash.
    with contextlib.suppress(yaml.YAMLError, PolicyError):
        load_yaml_strict(text)


def test_token_commands_read_the_config_strictly(tmp_path):
    from agentsec.cli import _token_settings
    from agentsec.gateway.config import ConfigError

    path = tmp_path / "gateway.yaml"
    path.write_text("tokens: {store: a.db}\ntokens: {store: b.db}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="duplicate key"):
        _token_settings(str(path))


@pytest.mark.parametrize(
    "host",
    ["localhost", "localhost.", "LOCALHOST", "a.localhost", "127.1", "0x7f.1", "::1",
     "::ffff:127.0.0.1", "0.0.0.0"],
)  # fmt: skip
def test_loopback_spellings_are_this_machine(host):
    assert probe._loopback_kind(host) == "literal"


def test_dns_and_remote_hosts(monkeypatch):
    def fake(host, *_a, **_k):
        ip = {"remote.example": "203.0.113.5", "split.example": "127.0.0.1"}.get(host)
        if ip is None:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

    monkeypatch.setattr(probe.socket, "getaddrinfo", fake)
    assert probe._loopback_kind("remote.example") is None
    assert probe._loopback_kind("nowhere.invalid") is None
    # Only this client's DNS says loopback: unchecked, never swapped for --gateway-host.
    assert probe._loopback_kind("split.example") == "dns"
    config = SimpleNamespace(
        upstreams={"m": SimpleNamespace(name="m", url="https://split.example:8443")},
        mcp_upstreams={},
    )
    rows = probe.probe_isolation(config, gateway_host="gateway.example")  # type: ignore[arg-type]
    assert [r["status"] for r in rows] == ["unchecked"]
