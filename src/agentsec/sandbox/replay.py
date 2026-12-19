"""Learn a tool policy from audit logs, and replay a policy over past logs.

Both read the ``tool_request`` / ``tool_decision`` records ``ToolGuard`` writes (JSONL, one
record per line, as :class:`agentsec.middleware.audit.AuditLogger` writes them).

``learn`` proposes an allowlist from the calls that ran: each tool seen, each argument with a
type, length bound, URL hosts or path roots taken from what was observed. It learns only from
calls that were allowed, or that a ``monitor`` profile let through for a reason that is about
the policy being incomplete (an undeclared tool or argument, a limit), never from a call
flagged as an attack (injection patterns, taint, data flow, DLP). Review it before use.

``replay`` runs a policy over the requests in a log and reports what it would have allowed,
asked about, or blocked, with reason codes. What a log cannot show is not replayed: URL
arguments are logged as hashes (their URL rules are skipped), secrets are logged redacted (DLP
sees the redaction), and rate limits are skipped (the log's timing is not reproduced).
"""

from __future__ import annotations

import copy
import json
import math
import os
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agentsec.sandbox.guard import Decision, Session, ToolGuard, Verdict, reason_code
from agentsec.sandbox.policy import Policy, looks_state_changing
from agentsec.types import ToolCall

# monitor-mode reasons that mean "the policy does not know this yet", not "this looks bad".
_LEARNABLE = {"tool.undeclared", "tool.unexpected_arg", "tool.missing_arg", "arg.invalid",
              "budget.exceeded", "budget.rate_limited"}  # fmt: skip
_HASHED = re.compile(r"sha256:[0-9a-f]{64}")


def read_records(path: str | Path) -> Iterator[dict[str, Any]]:
    """Records of a JSONL audit log; lines that are not JSON objects are skipped."""
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and isinstance(rec.get("data"), dict):
                yield rec


def _session_of(rec: dict[str, Any]) -> str:
    return str(rec["data"].get("tool_session") or rec.get("session_id") or "")


def _screen(name: str) -> ToolGuard:
    """A strict guard that declares ``name`` with any arguments: it checks only content
    (traversal, SQL, shell, SSRF, secrets), for calls the logged policy never looked into."""
    return ToolGuard(
        Policy.from_dict(
            {"profile": "strict", "max_total_calls": None, "rate_limit": None,
             "tools": {name: {"allow_extra_args": True}}}
        )
    )  # fmt: skip


def ran_calls(records: Iterable[dict[str, Any]]) -> Iterator[tuple[str, ToolCall]]:
    """``(session, call)`` for each request whose decision let it run (see module doc)."""
    pending: dict[str, ToolCall] = {}
    screens: dict[str, ToolGuard] = {}
    for rec in records:
        data, sid = rec["data"], _session_of(rec)
        if rec.get("event") == "tool_request" and isinstance(data.get("tool"), str):
            args = data.get("arguments")
            pending[sid] = ToolCall(
                name=data["tool"], arguments=args if isinstance(args, dict) else {}
            )
        elif rec.get("event") == "tool_decision" and sid in pending:
            call = pending.pop(sid)
            if call.name != data.get("tool") or data.get("verdict") != "allow":
                continue
            if data.get("would_block"):
                reasons = data.get("reasons")
                codes = (
                    {reason_code(r) for r in reasons if isinstance(r, str)}
                    if isinstance(reasons, list)
                    else set()
                )
                # Every reason must be "the policy did not know this", not only the first.
                if not codes or not codes <= _LEARNABLE:
                    continue
            screen = screens.get(call.name) or screens.setdefault(call.name, _screen(call.name))
            if not screen.evaluate(call, Session()).allowed:
                continue  # its arguments look like an attack, whatever the old policy said
            yield sid, call


def learn(records: Iterable[dict[str, Any]], *, profile: str = "balanced") -> dict[str, Any]:
    """A proposed policy (a dict, ready for ``yaml.safe_dump``) from the calls that ran."""
    values: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
    counts: dict[str, int] = Counter()
    per_session: Counter[tuple[str, str]] = Counter()
    for sid, call in ran_calls(records):
        counts[call.name] += 1
        per_session[(sid, call.name)] += 1
        for arg, value in call.arguments.items():
            values[call.name][arg].append(value)
    tools: dict[str, Any] = {}
    for name in sorted(counts):
        args = {
            arg: _arg_rule(seen, required=len(seen) == counts[name])
            for arg, seen in sorted(values[name].items())
        }
        busiest = max(n for (_, tool), n in per_session.items() if tool == name)
        rule: dict[str, Any] = {"max_calls": max(5, busiest * 2), "args": args}
        if looks_state_changing(name):
            rule["side_effects"] = True
        tools[name] = rule
    return {"version": 1, "profile": profile, "tools": tools}


def _arg_rule(seen: list[Any], *, required: bool) -> dict[str, Any]:
    out: dict[str, Any] = {"required": True} if required else {}
    kinds = {_kind(v) for v in seen}
    if len(kinds) != 1:
        return {**out, "type": "any"}
    kind = kinds.pop()
    if kind == "url":
        hosts = sorted({urlsplit(v).hostname or "" for v in seen if not _HASHED.fullmatch(v)})
        rule = {**out, "type": "url"}
        if hosts and "" not in hosts:
            rule["hosts"] = hosts
        return rule
    if kind == "path":
        return {**out, "type": "path", "roots": sorted({os.path.dirname(v) for v in seen})}
    if kind == "string":
        longest = max(len(v) for v in seen)
        return {
            **out,
            "type": "string",
            "max_length": max(64, 2 ** math.ceil(math.log2(longest * 2 or 1))),
        }
    return {**out, "type": kind}


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        if _HASHED.fullmatch(value) or re.match(r"https?://", value):
            return "url"  # ToolGuard logs URL arguments as their hash
        if os.path.isabs(value) and "\n" not in value and len(value) < 1024:
            return "path"
        return "string"
    return "any"


def replay(
    policy: Policy, records: Iterable[dict[str, Any]], *, examples: int = 20
) -> dict[str, Any]:
    """What ``policy`` would have decided for each ``tool_request`` in ``records``."""
    test = copy.deepcopy(policy)
    test.profile = None  # report what would block, even for a monitor policy
    test.rate_limit = None  # shortcut: log timing is not replayed; replay ts if limits matter
    for rule in test.tools.values():
        for arg in rule.args.values():
            if arg.type == "url":  # logged as a hash: nothing to check
                arg.type, arg.required = "any", False
    guard = ToolGuard(test)
    sessions: dict[str, Session] = {}
    actions: Counter[str] = Counter()
    codes: Counter[str] = Counter()
    tools: Counter[str] = Counter()
    found: list[dict[str, Any]] = []
    for rec in records:
        data = rec["data"]
        if rec.get("event") != "tool_request" or not isinstance(data.get("tool"), str):
            continue
        args = data.get("arguments")
        call = ToolCall(name=data["tool"], arguments=args if isinstance(args, dict) else {})
        session = sessions.setdefault(_session_of(rec), Session())
        decision = guard.evaluate(call, session)
        if decision.verdict != Verdict.DENY:
            guard._commit(call, session, Decision(Verdict.ALLOW, call.name))  # count and taint
        actions[decision.action] += 1
        if decision.action != "allow":
            codes[str(decision.reason_code)] += 1
            tools[call.name] += 1
            if len(found) < examples:
                found.append({"seq": rec.get("seq"), "ts": rec.get("ts"), "tool": call.name,
                              "action": decision.action, "reason_code": decision.reason_code,
                              "reasons": list(decision.reasons)})  # fmt: skip
    return {
        "requests": sum(actions.values()),
        "actions": dict(actions),
        "reason_codes": dict(codes.most_common()),
        "tools": dict(tools.most_common()),
        "examples": found,
    }
