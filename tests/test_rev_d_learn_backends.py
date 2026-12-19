"""policy-learn never widens on odd values or unpairable calls; Cedar and the approval page
fail closed on what they cannot represent or show."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any

import pytest

from agentsec.middleware.audit import AuditLogger, FileSink
from agentsec.sandbox import Policy, Session, ToolGuard
from agentsec.sandbox.approvers import WebhookApprover
from agentsec.sandbox.replay import learn, read_records
from agentsec.types import ToolCall


def _learn(tmp_path: Path, calls: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    log = tmp_path / "audit.jsonl"
    guard = ToolGuard(Policy.from_dict({"profile": "monitor", "tools": {}}),
                      audit=AuditLogger(FileSink(log)))  # fmt: skip
    s = Session()
    for name, args in calls:
        guard.authorize(ToolCall(name=name, arguments=args), s)
    return learn(read_records(log))


def _allowed(proposal: dict[str, Any], name: str, **args: Any) -> bool:
    guard = ToolGuard(Policy.from_dict(proposal))
    return guard.evaluate(ToolCall(name=name, arguments=args), Session()).allowed


GOOD_URL = "https://api.good.example/v1/item"
EVIL_URL = "https://attacker.example/collect"


def test_upper_case_scheme_keeps_the_host_allowlist(tmp_path):
    p = _learn(tmp_path, [("fetch", {"url": GOOD_URL})] * 3
               + [("fetch", {"url": "HTTPS://api.good.example/v1"})])  # fmt: skip
    assert p["tools"]["fetch"]["args"]["url"]["hosts"] == ["api.good.example"]
    assert not _allowed(p, "fetch", url=EVIL_URL)
    assert _allowed(p, "fetch", url=GOOD_URL)


def test_a_non_url_value_does_not_turn_a_url_arg_into_any(tmp_path):
    p = _learn(tmp_path, [("fetch", {"url": GOOD_URL})] * 3 + [("fetch", {"url": "item 7"})])
    rule = p["tools"]["fetch"]
    assert rule["args"]["url"]["type"] == "url" and "REVIEW" in rule["description"]
    assert not _allowed(p, "fetch", url=EVIL_URL)


def test_unrelated_mixed_kinds_are_not_allowed_at_all(tmp_path):
    p = _learn(tmp_path, [("t", {"x": "a"}), ("t", {"x": True})])
    assert "x" not in p["tools"]["t"]["args"]
    assert "mixed kinds" in p["tools"]["t"]["description"]
    assert not _allowed(p, "t", x=[1, 2])


def test_relative_path_is_left_out_of_roots(tmp_path):
    ws = tmp_path / "work" / "proj"
    p = _learn(tmp_path, [("read_file", {"path": str(ws / "a.py")})] * 3
               + [("read_file", {"path": "notes.txt"})])  # fmt: skip
    assert p["tools"]["read_file"]["args"]["path"]["roots"] == [str(ws)]
    outside = Path(tmp_path.anchor) / "Windows" / "win.ini"
    assert not _allowed(p, "read_file", path=str(outside))


def test_a_root_at_or_near_the_drive_root_is_not_learned(tmp_path):
    ws = tmp_path / "work" / "proj"
    anchor = Path(tmp_path.anchor)
    p = _learn(tmp_path, [("read_file", {"path": str(ws / "a.py")})] * 3
               + [("read_file", {"path": str(anchor / "x")}),
                  ("read_file", {"path": str(anchor / "etc" / "x")})])  # fmt: skip
    rule = p["tools"]["read_file"]
    assert rule["args"]["path"]["roots"] == [str(ws)]
    assert "drive root" in rule["description"]
    assert not _allowed(p, "read_file", path=str(anchor / "etc" / "passwd"))


def test_only_shallow_paths_learn_no_path_arg(tmp_path):
    anchor = Path(tmp_path.anchor)
    p = _learn(tmp_path, [("read_file", {"path": str(anchor / "x")})])
    assert "path" not in p["tools"]["read_file"]["args"]


def test_concurrent_calls_of_one_tool_are_not_learned(tmp_path):
    log = tmp_path / "audit.jsonl"
    policy = Policy.from_dict({"profile": "balanced", "tools": {
        "read_file": {"require_approval": True, "args": {"path": {"type": "string"}}}}})  # fmt: skip
    good, bad = str(tmp_path / "work" / "a.py"), str(tmp_path / "secret" / "b.txt")
    second_asked = asyncio.Event()

    async def human(call: ToolCall, decision: Any) -> bool:
        # Answer only once both requests are logged, the good one first: the log then reads
        # req good, req bad, allow, deny with no id tying a decision to its request.
        if call.arguments["path"] == good:
            await second_asked.wait()
            return True
        second_asked.set()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        return False

    async def main() -> None:
        g = ToolGuard(policy, approver=human, audit=AuditLogger(FileSink(log)))
        s = Session()
        await asyncio.gather(
            g.aauthorize(ToolCall(name="read_file", arguments={"path": good}), s),
            g.aauthorize(ToolCall(name="read_file", arguments={"path": bad}), s),
        )

    asyncio.run(main())
    events = [(r["event"], r["data"].get("verdict")) for r in read_records(log)
              if r["event"] in ("tool_request", "tool_decision")]  # fmt: skip
    assert events == [("tool_request", None), ("tool_request", None),
                      ("tool_decision", "allow"), ("tool_decision", "deny")]  # fmt: skip
    assert learn(read_records(log))["tools"] == {}


def test_sequential_calls_are_still_learned(tmp_path):
    p = _learn(tmp_path, [("search", {"q": "a"}), ("search", {"q": "b"})])
    assert p["tools"]["search"]["args"]["q"]["type"] == "string"
    assert "description" not in p["tools"]["search"]


CEDAR = """
permit(principal, action, resource);
forbid(principal, action, resource == Tool::"send_email")
  when { context.arguments.to like "*@other.example" };
"""


@pytest.mark.parametrize(
    "to", [["drop@other.example"], {"a": "drop@other.example"}, 1.5, None, 2**64]
)
def test_cedar_refuses_arguments_it_cannot_represent(to):
    from agentsec.sandbox.backends import CedarPolicyHook

    pytest.importorskip("cedarpy")
    local = Policy.from_dict({"tools": {"send_email": {"args": {"to": {"type": "any"}}}}})
    g = ToolGuard(local, policy_hook=CedarPolicyHook(CEDAR, agent="bot"))
    assert not g.authorize(ToolCall(name="send_email", arguments={"to": to}), Session()).allowed
    assert g.authorize(ToolCall(name="send_email", arguments={"to": "a@corp.example"}),
                       Session()).allowed  # fmt: skip


def test_cedar_policy_error_refuses():
    from agentsec.sandbox.backends import CedarPolicyHook

    pytest.importorskip("cedarpy")
    local = Policy.from_dict({"tools": {"send_email": {"allow_extra_args": True}}})
    g = ToolGuard(local, policy_hook=CedarPolicyHook(CEDAR, agent="bot"))
    # The forbid errors (no "to" in context) and is skipped by Cedar: refuse, not allow.
    assert not g.authorize(ToolCall(name="send_email", arguments={}), Session()).allowed


@pytest.fixture
def approver():
    ap = WebhookApprover("https://hooks.invalid/x", public_url="http://127.0.0.1:1",
                         listen=("127.0.0.1", 0))  # fmt: skip
    yield ap
    ap.close()


def _pend(ap: WebhookApprover, call: ToolCall) -> dict[str, Any]:
    entry = {"event": threading.Event(), "answer": None, "call": call, "reasons": []}
    ap._pending["t"] = entry
    return entry


def test_page_too_large_offers_deny_only_and_names_every_argument(approver):
    call = ToolCall(name="send_email", arguments={
        "to": "boss@corp.example", "body": "x" * 5000, "bcc": "drop@other.example"})  # fmt: skip
    entry = _pend(approver, call)
    page = approver._page("t")
    assert "value=approve" not in page and "bcc" in page and "x" * 100 not in page
    assert approver._answer("t", "approve") and entry["answer"] is False  # a forged POST


def test_page_shows_bidi_and_zero_width_as_escapes(approver):
    entry = _pend(approver, ToolCall(name="send_email",
                                     arguments={"to": "a@corp.example\u202e\u200b,x"}))  # fmt: skip
    page = approver._page("t")
    assert "\u202e" not in page and "\\u202e" in page and "\\u200b" in page
    assert "value=approve" in page
    assert approver._answer("t", "approve") and entry["answer"] is True
