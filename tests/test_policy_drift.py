"""``agentsec policy-drift``: anything but a complete match on every replica exits non-zero."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("cryptography")

from agentsec.cli import main  # noqa: E402
from agentsec.gateway import Gateway  # noqa: E402
from agentsec.gateway.bundle import sign_bundle  # noqa: E402
from agentsec.gateway.config import load_config  # noqa: E402
from tests.test_gateway import FakeUpstream  # noqa: E402
from tests.test_gateway_bundle import KEY, OTHER, load, make_bundle, pem, pub, pub_pem  # noqa: E402
from tests.test_gateway_metrics import admin, write_config  # noqa: E402

REV = "bundle:7:0123456789abcdef:fedcba9876543210"


def answer(tmp_path, name="gw-0", raw=None, **changes):
    doc = {"status": "ready", "replica_id": name, "policy_rev": REV, "monitor_groups": []}
    path = tmp_path / f"{name}.json"
    path.write_bytes(json.dumps(doc | changes).encode() if raw is None else raw)
    return str(path)


def drift(*args):
    return main(["policy-drift", *args])


def test_matching_replicas_pass_with_one_line_each(tmp_path, capsys):
    files = [answer(tmp_path, f"gw-{i}") for i in range(3)]
    assert drift("--revision", REV, *files) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"expected {REV}",
        "OK gw-0",
        "OK gw-1",
        "OK gw-2",
    ]


@pytest.mark.parametrize(
    ("changes", "says"),
    [
        ({"policy_rev": REV.replace(":7:", ":6:")}, "runs policy"),
        ({"policy_rev": REV[:-1] + "1"}, "runs policy"),  # same number, other signed files
        ({"policy_rev": None}, "runs policy"),
        ({"monitor_groups": ["eng"]}, "in monitor mode"),
        ({"monitor_groups": None}, "missing or malformed"),
        ({"monitor_groups": "eng"}, "missing or malformed"),
        ({"monitor_groups": [["eng"]]}, "missing or malformed"),
        ({"status": "policy_expired"}, "not ready"),
        ({"status": True}, "not ready"),
        ({"replica_id": "gw-1"}, "answered as replica"),
        ({"replica_id": "x\nOK gw-9"}, "answered as replica"),  # still one line
        ({"raw": b""}, "no readable"),
        ({"raw": b'{"status": "ready", '}, "no readable"),
        ({"raw": b"\xff\xfe\x00"}, "no readable"),
        ({"raw": b"[" * 200_000}, "no readable"),
        ({"raw": b'{"status": "policy_expired", "status": "ready"}'}, "no readable"),
        ({"raw": b"[]"}, "not a /readyz answer"),
        ({"raw": b"{}"}, "not ready"),
    ],
)
def test_one_bad_replica_fails_the_report(tmp_path, capsys, changes, says):
    files = [answer(tmp_path, "gw-0", **changes), answer(tmp_path, "gw-2")]
    assert drift("--revision", REV, *files) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert lines[1].startswith("DRIFT gw-0: ") and says in lines[1]
    assert lines[2] == "OK gw-2"


def test_a_missing_answer_fails(tmp_path, capsys):
    assert drift("--revision", REV, answer(tmp_path), str(tmp_path / "gw-1.json")) == 1
    assert "DRIFT gw-1: no readable /readyz answer" in capsys.readouterr().out


def test_monitor_groups_are_allowed_by_exact_name_only(tmp_path):
    file = answer(tmp_path, monitor_groups=["eng", "*"])
    allow = "--allow-monitor-group"
    assert drift("--revision", REV, allow, "*", file) == 1  # not a wildcard
    assert drift("--revision", REV, allow, "*", allow, "eng", file) == 0


def test_unusable_arguments_exit_2(tmp_path):
    file = answer(tmp_path)
    assert drift("--revision", "", file) == 2
    assert drift("--revision", REV, "--public-key", "x", file) == 2
    assert drift("--bundle", str(tmp_path), file) == 2
    assert drift("--revision", REV, file, file) == 2


def test_the_bundle_gives_the_revision_only_when_it_verifies(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTSEC_PROFILE", "monitor")  # this machine's, not the gateway's
    root = make_bundle(tmp_path / "b")
    file = answer(tmp_path, policy_rev=load(root).revision)
    args = ("--bundle", str(root), "--public-key", str(pub(tmp_path)), file)
    assert drift(*args) == 0
    other = tmp_path / "other.pub"
    other.write_bytes(pub_pem(OTHER))
    assert drift("--bundle", str(root), "--public-key", str(other), file) == 2
    (root / "policies" / "eng.yaml").write_text("version: 1\n")
    assert drift(*args) == 2


def test_the_bundle_shows_a_tool_policy_in_monitor(tmp_path, capsys):
    root = make_bundle(tmp_path / "b")
    (root / "policies" / "eng.yaml").write_text("version: 1\nprofile: monitor\ntools: {}\n")
    sign_bundle(root, pem(KEY))
    file = answer(tmp_path, policy_rev=load(root).revision)  # as a gateway up to 1.3.0 answers
    args = ("--bundle", str(root), "--public-key", str(pub(tmp_path)), file)
    assert drift(*args) == 1
    assert 'in monitor mode: ["eng"]' in capsys.readouterr().out
    assert drift(*args, "--allow-monitor-group", "eng") == 0
    # --revision cannot see it on such a replica, and says so
    capsys.readouterr()
    assert drift("--revision", load(root).revision, file) == 0
    assert "up to 1.3.0" in capsys.readouterr().err
    # on another revision, what this bundle holds is not known to be running
    assert drift(*args[:-1], answer(tmp_path)) == 1
    assert "in monitor mode" not in capsys.readouterr().out


def test_it_reads_what_the_gateway_answers(tmp_path):
    app = Gateway(
        write_config(tmp_path),
        transport=FakeUpstream(),
        allow_unprotected_header_identity=True,
    )
    status, body = admin(app, "/readyz")
    assert status == 200
    doc = json.loads(body)
    file = answer(tmp_path, doc["replica_id"], raw=body.encode())
    assert drift("--revision", doc["policy_rev"], file) == 0
    assert drift("--revision", REV, file) == 1


def test_revision_finds_a_real_tool_policy_in_monitor(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AGENTSEC_ALLOW_MONITOR", "1")
    write_config(tmp_path)  # mode: enforce
    policy = tmp_path / "policy.yaml"
    policy.write_text(policy.read_text() + "\nprofile: monitor\n")
    app = Gateway(
        load_config(tmp_path / "gateway.yaml"),
        transport=FakeUpstream(),
        allow_unprotected_header_identity=True,
    )
    body = admin(app, "/readyz")[1]
    doc = json.loads(body)
    file = answer(tmp_path, doc["replica_id"], raw=body.encode())
    assert drift("--revision", doc["policy_rev"], file) == 1
    assert 'in monitor mode: ["*"]' in capsys.readouterr().out
    assert drift("--revision", doc["policy_rev"], "--allow-monitor-group", "*", file) == 0


def test_a_real_monitor_and_expired_answer_fails(tmp_path, capsys):
    app = Gateway(
        write_config(tmp_path, mode="monitor"),
        transport=FakeUpstream(),
        allow_unprotected_header_identity=True,
    )
    past = datetime.now(UTC) - timedelta(seconds=1)
    app._policies = dataclasses.replace(app._policies, expires=past)
    status, body = admin(app, "/readyz")
    assert status == 503
    doc = json.loads(body)
    file = answer(tmp_path, doc["replica_id"], raw=body.encode())
    assert drift("--revision", doc["policy_rev"], file) == 1
    out = capsys.readouterr().out
    assert 'not ready: "policy_expired"; in monitor mode: ["*"]' in out
