"""Follow-ups: header identity is read as UTF-8, and gateway YAML refuses duplicate keys."""

from __future__ import annotations

import pytest

from agentsec.gateway import load_config
from agentsec.gateway.bundle import BundleError, sign_bundle
from agentsec.sandbox.policy import PolicyError
from tests.test_gateway import POLICY, USER, call, chat, gateway, write_config
from tests.test_gateway_bundle import KEY, load, make_bundle, manifest, pem


def events(sink, name):
    return [r for r in sink.records if r["event"] == name]


def test_a_utf8_header_name_is_read_as_utf8(tmp_path):
    # Proxies send a non-ASCII user as raw UTF-8; read as Latin-1 it would be a mojibake name.
    app, sink = gateway(tmp_path)
    jose = [(b"x-auth-request-user", "josé@corp.example".encode()), USER[1]]
    assert call(app, body=chat(), headers=jose)[0] == 200
    request = events(sink, "gateway_request")[-1]
    assert request["actor"] == "josé@corp.example"


@pytest.mark.parametrize("header", [b"x-auth-request-user", b"x-auth-request-groups"])
def test_a_trusted_header_that_is_not_utf8_is_refused(tmp_path, header):
    app, _ = gateway(tmp_path)
    headers = [*(h for h in USER if h[0] != header), (header, b"jos\xe9")]
    assert call(app, body=chat(), headers=headers)[0] == 401


DUPLICATE = POLICY + "  search:\n    args: {}\n"  # a second block would drop the first's rules


def test_a_gateway_policy_with_a_duplicate_key_is_refused(tmp_path):
    write_config(tmp_path)
    (tmp_path / "policy.yaml").write_text(DUPLICATE)
    with pytest.raises(PolicyError, match="duplicate key"):
        load_config(tmp_path / "gateway.yaml")


def test_a_gateway_config_with_a_duplicate_key_is_refused(tmp_path):
    write_config(tmp_path)
    with (tmp_path / "gateway.yaml").open("a") as fh:
        fh.write("mode: monitor\n")
    with pytest.raises(PolicyError, match="duplicate key"):
        load_config(tmp_path / "gateway.yaml")


def test_a_merge_key_still_loads(tmp_path):
    write_config(tmp_path)
    (tmp_path / "policy.yaml").write_text(
        "version: 1\n"
        "tools:\n"
        "  search: &base\n"
        "    args:\n"
        "      q: {type: string}\n"
        "  lookup:\n"
        "    <<: *base\n"
        "    side_effects: true\n"
    )
    policy = load_config(tmp_path / "gateway.yaml").policies.groups[0].policy
    assert set(policy.tools["lookup"].args) == {"q"} and policy.tools["lookup"].side_effects


def test_bundle_duplicate_keys_are_refused_and_a_valid_bundle_loads(tmp_path):
    root = make_bundle(tmp_path / "b")
    assert load(root).revision.startswith("bundle:1:")

    (root / "policies" / "eng.yaml").write_text("version: 1\ntools:\n  search: {}\n  search: {}\n")
    sign_bundle(root, pem(KEY))
    with pytest.raises(BundleError, match="eng.yaml: duplicate key"):
        load(root)

    (root / "manifest.yaml").write_text(manifest(2) + "revision: 3\n")
    with pytest.raises(BundleError, match="manifest.yaml: duplicate key"):
        sign_bundle(root, pem(KEY))
