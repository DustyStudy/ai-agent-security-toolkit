"""scripts/staging-rehearsal/helpers/cases.py: a write-capable tool without cases is a gap."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from agentsec.sandbox.policy import ToolRule, looks_state_changing

KIT = Path(__file__).parent.parent / "scripts/staging-rehearsal"
_spec = importlib.util.spec_from_file_location("staging_cases", KIT / "helpers/cases.py")
assert _spec is not None and _spec.loader is not None
coverage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(coverage)

READ = {"sha256": "r", "annotations": {"readOnlyHint": True}}
WRITE = {"sha256": "w", "annotations": None}
BACK = {"account": "a", "tool": "t__get", "args": {"id": "{marker}"}, "expect": "closed"}


def case(name: str, want: str, tool: str = "t__close", **extra: Any) -> dict[str, Any]:
    return {
        "name": name,
        "account": "a",
        "tool": tool,
        "args": {"id": "{marker}"},
        "want": want,
        **extra,
    }


class Run:
    """One group that may read and close tickets, with a case for each outcome."""

    def __init__(self) -> None:
        self.rules = {"t__get": ToolRule(), "t__close": ToolRule(side_effects=True)}
        self.live = {"a": {"t__get": READ, "t__close": WRITE}}
        self.pins = {"t": {"t__close": "w"}}
        self.spec: dict[str, Any] = {
            "accounts": {"a": "COVERAGE_USER_A"},
            "read_only": {},
            "waived": {},
            "cases": [case("no", "deny"), case("yes", "allow", readback=BACK)],
        }
        self.group = "ops"
        self.read_back = {"yes"}  # the cases whose change the client saw

    def assess(self) -> tuple[list[dict[str, Any]], list[str]]:
        calls = [
            (self.group, {"step": c["name"], "tool": c["tool"], "want": c["want"]})
            for c in self.spec["cases"]
        ]
        return coverage.assess(  # type: ignore[no-any-return]
            [("ops", {"t"}, self.rules)],
            self.pins,
            self.live,
            calls,
            self.read_back,
            self.spec,
            looks_state_changing,
        )


def test_a_covered_policy_has_no_gaps() -> None:
    rows, problems = Run().assess()
    assert problems == []
    close = next(r for r in rows if r["tool"] == "t__close")
    assert close["write"] and close["covered"] and close["pinned"]
    assert close["definition_sha256"] == "w"
    assert close["cases"] == {"allow": ["yes"], "deny": ["no"]}


def _tool(run: Run, name: str, rule: ToolRule, seen: dict[str, Any] | None) -> None:
    run.rules[name] = rule
    if seen is not None:
        run.live["a"][name] = seen


GAPS = {
    "no denied case": (lambda r: r.spec["cases"].pop(0), "no passing case for deny"),
    "no allowed case": (lambda r: r.spec["cases"].pop(1), "no passing case for allow"),
    "the cases ran as another group": (lambda r: setattr(r, "group", "other"), "allow or deny"),
    "a write that needs approval": (
        lambda r: _tool(r, "t__x", ToolRule(require_approval=True), READ),
        "t__x: no passing case",
    ),
    "a read-only review of an older definition": (
        lambda r: (
            _tool(r, "t__sync", ToolRule(), WRITE),
            r.spec["read_only"].update({"t__sync": {"sha256": "old", "reason": "reviewed"}}),
        ),
        "changed since it was reviewed",
    ),
    "a read-only review of a tool that is gone": (
        lambda r: r.spec["read_only"].update({"t__x": {"sha256": "w", "reason": "reviewed"}}),
        "lists no such tool",
    ),
    "the change was not seen": (lambda r: r.read_back.clear(), "does not read back"),
    "an allowed write is not read back": (
        lambda r: (r.spec["cases"][1].pop("readback"), r.read_back.clear()),
        "does not read back",
    ),
    "a new write tool": (
        lambda r: _tool(r, "t__refund", ToolRule(side_effects=True), WRITE),
        "t__refund: no passing case for allow or deny",
    ),
    "a public sink": (
        lambda r: _tool(r, "t__x", ToolRule(public_sink=True), READ),
        "t__x: no passing case",
    ),
    "a tool named like a write": (
        lambda r: _tool(r, "t__delete_all", ToolRule(), READ),
        "t__delete_all: no passing case",
    ),
    "a tool nobody called read-only": (
        lambda r: _tool(r, "t__sync", ToolRule(), WRITE),
        "t__sync: no passing case",
    ),
    "the server says it writes": (
        lambda r: (
            _tool(r, "t__sync", ToolRule(), {"sha256": "", "annotations": {"readOnlyHint": False}}),
            r.spec["read_only"].update({"t__sync": {"sha256": "", "reason": "reviewed"}}),
        ),
        "the policy does not",
    ),
    "a tool the gateway listed to nobody": (
        lambda r: _tool(r, "t__gone", ToolRule(), None),
        "listed it to no account",
    ),
    "a tool the client runs": (
        lambda r: _tool(r, "send_email", ToolRule(side_effects=True), None),
        "not served on /mcp",
    ),
    "a waiver for a tool that is served": (
        lambda r: (r.spec["waived"].update({"ops/t__close": "later"}), r.spec["cases"].pop(0)),
        "no passing case for deny",
    ),
    "a waiver nothing uses": (
        lambda r: r.spec["waived"].update({"ops/t__close": "later"}),
        "waived, but served",
    ),
    "two definitions of one tool": (
        lambda r: r.live.update(b={"t__close": {"sha256": "other", "annotations": None}}),
        "different definitions",
    ),
}


@pytest.mark.parametrize("gap", GAPS)
def test_each_gap_is_reported(gap: str) -> None:
    run = Run()
    break_, message = GAPS[gap]
    break_(run)
    assert message in "\n".join(run.assess()[1])


def test_a_reviewed_read_only_tool_and_a_waived_client_tool_are_no_gaps() -> None:
    run = Run()
    _tool(run, "t__sync", ToolRule(), WRITE)
    _tool(run, "send_email", ToolRule(side_effects=True), None)
    _tool(run, "t__off", ToolRule(allow=False, side_effects=True), None)
    run.spec["read_only"]["t__sync"] = {"sha256": "w", "reason": "reviewed"}
    run.spec["waived"]["ops/send_email"] = "the client runs it"
    rows, problems = run.assess()
    assert problems == []
    assert {"group": "ops", "tool": "send_email", "covered": False}.items() <= rows[0].items()
    assert rows[0]["waived"] == "the client runs it"


def test_a_case_that_did_not_run_is_a_gap() -> None:
    run = Run()
    rows, problems = coverage.assess(
        [("ops", {"t"}, run.rules)], {}, run.live, [], set(), run.spec, looks_state_changing
    )
    assert "did not pass: ['no', 'yes']" in problems[0]


def test_the_kits_own_cases_load() -> None:
    coverage.check_cases(json.loads((KIT / "conf/coverage-cases.json").read_text()))


@pytest.mark.parametrize(
    "change",
    [
        {"want": "maybe"},
        {"args": {"id": "1"}},
        {"account": "nobody"},
        {"name": "no"},
        {"name": ""},
        {"wants": "allow"},
        {"readback": {**BACK, "expect": ""}},
        {"readback": {**BACK, "args": {"id": "1"}}},
        {"readback": {**BACK, "account": "nobody"}},
        {"readback": None},
        {"no_readback": "none"},
        {"want": "deny"},
        {"args": {"note": "{marker}"}},  # the denied case marks an argument nobody saw logged
    ],
)
def test_a_case_that_would_test_less_than_it_says_is_refused(change: Any) -> None:
    spec = copy.deepcopy(Run().spec)
    coverage.check_cases(spec)
    spec["cases"][1].update(change)
    with pytest.raises(SystemExit):
        coverage.check_cases(spec)


def test_an_empty_reason_and_a_denied_last_case_are_refused() -> None:
    for break_ in (
        lambda s: (s["cases"][1].pop("readback"), s["cases"][1].update(no_readback=" ")),
        lambda s: s["cases"].reverse(),
        lambda s: s["waived"].update({"ops/x": ""}),
        lambda s: s["read_only"].update({"t__get": "reviewed"}),
    ):
        spec = copy.deepcopy(Run().spec)
        break_(spec)
        with pytest.raises(SystemExit):
            coverage.check_cases(spec)
