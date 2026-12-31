"""scripts/staging-rehearsal/helpers/evidence.py accepts a clean run and refuses each kind of gap."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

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
