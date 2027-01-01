"""scripts/staging-rehearsal/helpers/evidence.py accepts a clean run and refuses each kind of gap."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentsec.gateway.bundle import load_bundle, load_public_key, sign_bundle

SCRIPT = Path(__file__).parent.parent / "scripts/staging-rehearsal/helpers/evidence.py"
DIGEST = "sha256:" + "a" * 64


def call(step: str, tool: str, want: str) -> dict[str, Any]:
    ids = [f"{step}-before", f"{step}-after"]
    fields = {"step": step, "tool": tool, "marker": f"acc{step}", "want": want}
    return {"check": step, "pass": True, "phase": "controls", "request_ids": ids, **fields}


class Run:
    def __init__(self) -> None:
        self.client = [call("one", "t__read", "allow"), call("two", "t__write", "deny")]
        self.client.append(call("three", "t__read", "allow"))
        self.downstream = "accone\naccthree\n"
        self.env = {"REPLICA_IMAGES": f"gw-1=repo@{DIGEST}", "POLICY_REV": "bundle:1:abc:sig"}
        self.audit: list[dict[str, Any]] = []
        for c in self.client:
            before, after = c["request_ids"]
            self.record("gateway_models_listed", before)
            self.record("gateway_mcp_request", c["step"], policy_rev="bundle:1:abc:sig")
            self.record("gateway_mcp_call", "mcp:x", tool=c["tool"], allowed=c["want"] == "allow")
            self.record("gateway_models_listed", after)

    def record(self, event: str, session: str, **data: Any) -> None:
        top = {"actor": "test", "replica_id": "gw-1", "seq": len(self.audit), "event": event}
        self.audit.append(
            {
                **top,
                "session_id": session,
                "hash": f"h{len(self.audit)}",
                "ts": f"{len(self.audit):03}",
                "data": {"mode": "enforce", **data},
            }
        )

    def accepted(self, tmp_path: Path) -> bool:
        def lines(rows: list[dict[str, Any]]) -> str:
            return "".join(json.dumps(r) + "\n" for r in rows)

        (tmp_path / "client").write_text(lines(self.client))
        (tmp_path / "audit").write_text(lines(self.audit))
        (tmp_path / "downstream").write_text(self.downstream)
        logs = {
            k: str(tmp_path / v)
            for k, v in (("AUDIT_LOG", "audit"), ("DOWNSTREAM_LOG", "downstream"))
        }
        done = subprocess.run(  # noqa: S603 - our own script
            [sys.executable, str(SCRIPT), str(tmp_path / "client"), str(tmp_path / "out.json")],
            env={**os.environ, "WAIT_S": "0.01", "IMAGE_DIGEST": DIGEST, **logs, **self.env},
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.returncode in (0, 1) and "Traceback" not in done.stderr, done.stderr
        if (tmp_path / "out.json").exists():
            assert json.loads((tmp_path / "out.json").read_text())["pass"] is (done.returncode == 0)
        return done.returncode == 0


def test_a_clean_run_is_accepted(tmp_path: Path) -> None:
    assert Run().accepted(tmp_path)


def test_resent_audit_records_are_dropped(tmp_path: Path) -> None:
    run = Run()
    run.audit += run.audit[3:8]
    assert run.accepted(tmp_path)


def test_failover_needs_the_data_flow_denial(tmp_path: Path) -> None:
    for code, ok in (("flow.sensitive_to_sink", True), ("tool.denied", False)):
        run = Run()
        run.client[1]["phase"] = "failover-send"
        run.audit[6]["reason_code"] = code
        assert run.accepted(tmp_path) is ok


def test_each_gap_is_refused(tmp_path: Path, subtests: pytest.Subtests) -> None:
    def swap(run: Run, i: int, **data: Any) -> None:
        run.audit[i]["data"].update(data)

    gaps = {
        "the denied write reached the server": lambda r: setattr(
            r, "downstream", "accone acctwo accthree"
        ),
        "the server's log is dead": lambda r: setattr(r, "downstream", ""),
        "the decision is not in the audit log": lambda r: r.audit.pop(6),
        "a second decision between the fences": lambda r: r.audit.insert(
            6, {**r.audit[6], "seq": 5.5}
        ),
        "a fence is missing": lambda r: r.audit.pop(4),
        "the write was audited as allowed": lambda r: swap(r, 6, allowed=True),
        "another tool was audited": lambda r: swap(r, 6, tool="t__other"),
        "monitor mode": lambda r: swap(r, 5, mode="monitor"),
        "another policy": lambda r: swap(r, 5, policy_rev="bundle:1:abc:other"),
        "a tool no server offers": lambda r: swap(
            r, 6, reason="tool has not passed the checks in a listing"
        ),
        "the replica restarted since": lambda r: r.record("gateway_start", "x"),
        "an upstream the gateway side cannot reach": lambda r: r.client.insert(
            0, {"check": "N2 x", "pass": True, "name": "x", "url": "http://127.0.0.1:1"}
        ),
        "no image named": lambda r: r.env.update(IMAGE_DIGEST=""),
        "no policy named": lambda r: r.env.update(POLICY_REV=""),
        "another image": lambda r: r.env.update(IMAGE_DIGEST="sha256:" + "b" * 64),
        "a replica with no image": lambda r: r.env.update(REPLICA_IMAGES="gw-2=repo@" + DIGEST),
        "a failed client check": lambda r: r.client[0].update({"pass": False}),
        "no denied call": lambda r: r.client.pop(1),
        "the client stopped after the denied call": lambda r: r.client.pop(2),
    }
    for name, break_ in gaps.items():
        with subtests.test(name):
            run = Run()
            break_(run)
            assert not run.accepted(tmp_path)


# ---------------------------------------------------------------- accept.sh coverage
POLICY = {
    "version": 2,
    "tools": {
        "t__get": {"args": {"id": {"type": "string"}}},
        "t__close": {"side_effects": True, "args": {"id": {"type": "string"}}},
    },
}


@pytest.fixture(scope="module")
def signed(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    root = tmp_path_factory.mktemp("policy")
    (root / "bundle").mkdir()
    (root / "bundle/ops.yaml").write_text(json.dumps(POLICY))
    group = {"group": "ops", "tools": "ops.yaml", "mcp": ["t"]}
    manifest = {"revision": 1, "expires": "2999-01-01T00:00:00Z", "group_policies": [group]}
    (root / "bundle/manifest.yaml").write_text(json.dumps(manifest))
    key = Ed25519PrivateKey.generate()
    form = serialization
    pem = key.private_bytes(form.Encoding.PEM, form.PrivateFormat.PKCS8, form.NoEncryption())
    sign_bundle(root / "bundle", pem)
    public = key.public_key().public_bytes(
        form.Encoding.PEM, form.PublicFormat.SubjectPublicKeyInfo
    )
    (root / "key.pub").write_bytes(public)
    bundle = load_bundle(root / "bundle", load_public_key(public))
    return {
        "BUNDLE_PATH": str(root / "bundle"),
        "BUNDLE_KEY_FILE": str(root / "key.pub"),
        "POLICY_REV": bundle.revision,
    }


class CoverageRun(Run):
    """A write with both cases; the allowed one is approved by a person and read back."""

    def __init__(self, signed: dict[str, str]) -> None:
        super().__init__()
        args = {"id": "{marker}"}
        back = {"account": "a", "tool": "t__get", "args": args, "expect": "closed"}
        common = {"account": "a", "tool": "t__close", "args": args}
        self.spec: dict[str, Any] = {
            "accounts": {"a": "COVERAGE_USER_A"},
            "read_only": {},
            "waived": {},
            "cases": [
                {"name": "nobody", "want": "deny", "approver": "carol", **common},
                {"name": "yes", "want": "allow", "readback": back, **common},
            ],
        }
        read_only = {"readOnlyHint": True}
        tools = {
            "t__get": {"sha256": "r", "annotations": read_only},
            "t__close": {"sha256": "w", "annotations": None},
        }
        no = {**call("nobody", "t__close", "deny"), "phase": "coverage", "approver": "carol"}
        yes = {**call("yes", "t__close", "allow"), "phase": "coverage"}
        self.client = [
            {"check": "C0", "pass": True, "spec": self.spec},
            {"check": "C1", "pass": True, "account": "a", "tools": tools},
            no,
            yes,
            {"check": "C2 yes: seen", "pass": True, "read_back": "yes"},
        ]
        get = json.dumps({"tool": "get", "args": {"id": "accyes"}}) + "\n"
        self.write = {"tool": "close", "args": {"id": "accyes"}}
        self.downstream = get + json.dumps(self.write) + "\n" + get
        self.env.update(signed)
        self.audit = []
        for c in (no, yes):
            self.record("gateway_models_listed", c["request_ids"][0])
            self.record(
                "gateway_mcp_request", "r", policy_rev=signed["POLICY_REV"], policy_group="ops"
            )
            self.record("tool_request", "r", tool=c["tool"], call_id=c["step"], id=c["marker"])
            if c is no:
                self.record("approval_answered", "r", call_id="nobody")
                self.audit[-1].update(actor="carol", action="block")
            self.record("gateway_mcp_call", "r", tool=c["tool"], allowed=c["want"] == "allow")
            self.record("gateway_models_listed", c["request_ids"][1])


def test_full_coverage_is_accepted_and_reported(tmp_path: Path, signed: dict[str, str]) -> None:
    assert CoverageRun(signed).accepted(tmp_path)
    report = json.loads((tmp_path / "out.json").read_text())["coverage"]
    assert (report["policy_rev"], report["image_digest"]) == (signed["POLICY_REV"], DIGEST)
    rows = {r["tool"]: r for r in report["tools"]}
    assert rows["t__close"]["write"] and rows["t__close"]["covered"]
    assert rows["t__close"]["cases"] == {"allow": ["yes"], "deny": ["nobody"]}
    assert rows["t__get"]["read_only_because"] == "the server says so"


def test_each_coverage_gap_is_refused(
    tmp_path: Path, subtests: pytest.Subtests, signed: dict[str, str]
) -> None:
    def downstream(run: CoverageRun, text: str) -> None:
        run.downstream = text

    def group(run: CoverageRun) -> None:
        for r in run.audit:
            if r["event"] == "gateway_mcp_request":
                r["data"]["policy_group"] = "other"

    def unanswered(run: CoverageRun) -> None:
        run.audit = [r for r in run.audit if r["event"] != "approval_answered"]

    gaps: dict[str, Any] = {
        "the write ran twice": lambda r: downstream(r, r.downstream + json.dumps(r.write)),
        "the write ran twice, in one record": lambda r: downstream(
            r, json.dumps([{"events": [r.write, r.write]}])
        ),
        "only the read-back reached the server": lambda r: downstream(
            r, json.dumps({"tool": "get", "args": {"id": "accyes"}})
        ),
        "the denied write reached the server": lambda r: downstream(r, r.downstream + "accnobody"),
        "the change was not read back": lambda r: r.client.pop(4),
        "the change did not show": lambda r: r.client[4].update({"pass": False}),
        "a case did not run": lambda r: r.spec["cases"].insert(
            0, {**r.spec["cases"][1], "name": "another"}
        ),
        "the calls ran as another group": group,
        "a case named nobody has no answer": unanswered,
        "the gateway runs another bundle": lambda r: [
            r.env.update(POLICY_REV="bundle:1:x:y"),
            [a["data"].update(policy_rev="bundle:1:x:y") for a in r.audit],
        ],
        "a tool has no cases": lambda r: r.client[1]["tools"]["t__get"].update(annotations=None),
    }
    for name, break_ in gaps.items():
        with subtests.test(name):
            run = CoverageRun(signed)
            break_(run)
            assert not run.accepted(tmp_path)
