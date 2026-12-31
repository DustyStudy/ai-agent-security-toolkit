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
from pathlib import Path, PurePath
from typing import Any
from urllib.parse import urlsplit

from agentsec.sandbox.guard import Decision, Session, ToolGuard, Verdict, reason_code
from agentsec.sandbox.policy import ArgRule, Policy, looks_state_changing
from agentsec.types import ToolCall

# monitor-mode reasons that mean "the policy does not know this yet", not "this looks bad".
_LEARNABLE = {"tool.undeclared", "tool.unexpected_arg", "tool.missing_arg", "arg.invalid",
              "budget.exceeded", "budget.rate_limited"}  # fmt: skip
# A URL argument as ToolGuard logs it (sha256: in logs written before url_hmac).
_HASHED = re.compile(r"sha256:[0-9a-f]{64}|url_hmac:[0-9a-f]{16}|\[url withheld\]")
_URLISH = re.compile(r"[a-z][a-z0-9+.-]*://", re.IGNORECASE)
# No whitespace, and a separator, a drive prefix (C:x) or a file extension.
_RELPATH = re.compile(r"\A(?=\S+\Z)(?:.*[/\\]|[A-Za-z]:|.*\.[A-Za-z][A-Za-z0-9]{0,7}\Z)")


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


def _logged_call(data: dict[str, Any]) -> ToolCall:
    """The logged call. Arguments that were not an object stay so: the guard denies them, while
    ``{}`` could pass."""
    args = data.get("arguments", {})
    if (
        isinstance(args, dict)
        and args.keys() - {"truncated"} == {"sha256", "length"}
        and isinstance(args["length"], int)
        and re.fullmatch(r"[0-9a-f]{64}", str(args["sha256"]))
    ):
        args = "[long text]"  # how AuditLogger writes a string past its length limits
    return ToolCall(name=data["tool"], arguments=args)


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


def ran_calls(
    records: Iterable[dict[str, Any]], *, skipped: Counter[str] | None = None
) -> Iterator[tuple[str, ToolCall]]:
    """``(session, call)`` for each request whose decision let it run (see module doc).

    A request and its decision are paired by the ``call_id`` ToolGuard writes on both. Older
    logs have none: there concurrent calls of one tool in a session cannot be told apart, and
    those are not learned from (counted per tool in ``skipped``).
    """
    # Per session, the requests without a call id still waiting for a decision:
    # [call, ambiguous]; and per (session, call id), those with one.
    pending: dict[str, list[list[Any]]] = defaultdict(list)
    by_id: dict[tuple[str, str], ToolCall] = {}
    screens: dict[str, ToolGuard] = {}
    ran: list[tuple[str, str | None, ToolCall]] = []
    denied: set[tuple[str, str]] = set()
    for rec in records:
        data, sid = rec["data"], _session_of(rec)
        cid = data.get("call_id")
        cid = cid if isinstance(cid, str) and cid else None
        if rec.get("event") == "tool_request" and isinstance(data.get("tool"), str):
            call = _logged_call(data)
            if cid is None:
                pending[sid].append([call, False])
            elif (sid, cid) in by_id:  # a repeated id names two requests: neither is learned
                by_id[(sid, cid)] = ToolCall(name="")
            else:
                by_id[(sid, cid)] = call
            continue
        if rec.get("event") != "tool_decision":
            continue
        if cid is not None:
            if data.get("verdict") != "allow":
                denied.add((sid, cid))  # a later re-check (a path's) undoes an earlier allow
            found = by_id.pop((sid, cid), None)
            if found is None or found.name != data.get("tool"):
                continue  # a second decision of one call (a path re-check), or a forged id
            call, ambiguous = found, False
        elif pending.get(sid):
            same = [e for e in pending[sid] if e[0].name == data.get("tool")]
            if not same:
                continue
            if len(same) > 1:  # which request this decision answers is unknown
                for e in same:
                    e[1] = True
            entry = same[-1]
            pending[sid].remove(entry)
            call, ambiguous = entry
        else:
            continue
        if ambiguous:
            if skipped is not None:
                skipped[call.name] += 1
            continue
        if data.get("verdict") != "allow":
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
        ran.append((sid, cid, call))
    for sid, cid, call in ran:
        if cid is None or (sid, cid) not in denied:
            yield sid, call


def learn(records: Iterable[dict[str, Any]], *, profile: str = "balanced") -> dict[str, Any]:
    """A proposed policy (a dict, ready for ``yaml.safe_dump``) from the calls that ran."""
    values: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
    counts: dict[str, int] = Counter()
    per_session: Counter[tuple[str, str]] = Counter()
    skipped: Counter[str] = Counter()
    for sid, call in ran_calls(records, skipped=skipped):
        counts[call.name] += 1
        per_session[(sid, call.name)] += 1
        for arg, value in call.arguments.items():
            values[call.name][arg].append(value)
    tools: dict[str, Any] = {}
    for name in sorted(counts):
        args: dict[str, Any] = {}
        notes: list[str] = []
        for arg, seen in sorted(values[name].items()):
            rule, note = _arg_rule(seen, required=len(seen) == counts[name])
            if rule is not None:
                args[arg] = rule
            if note:
                notes.append(f"{arg}: {note}")
        if skipped[name]:
            notes.append(f"{skipped[name]} concurrent call(s) not learned from")
        busiest = max(n for (_, tool), n in per_session.items() if tool == name)
        tool_rule: dict[str, Any] = {"max_calls": max(5, busiest * 2), "args": args}
        if looks_state_changing(name):
            tool_rule["side_effects"] = True
        if notes:
            tool_rule["description"] = "REVIEW (policy-learn): " + "; ".join(notes)
        tools[name] = tool_rule
    return {"version": 1, "profile": profile, "tools": tools}


def _arg_rule(seen: list[Any], *, required: bool) -> tuple[dict[str, Any] | None, str]:
    """The rule for one argument and a review note. Never wider than what was seen: values
    that do not fit the argument's kind are left out (noted), or the argument is not allowed
    at all (``None``) rather than learned as ``any``."""
    out: dict[str, Any] = {"required": True} if required else {}
    by_kind: dict[str, list[Any]] = defaultdict(list)
    for v in seen:
        by_kind[_kind(v)].append(v)
    kinds = set(by_kind)
    note = ""
    if kinds == {"integer", "number"}:
        return {**out, "type": "number"}, ""
    if len(kinds) > 1:
        strict = kinds & {"url", "path"}
        if len(strict) != 1 or not kinds - strict <= {"string", "relpath"}:
            return None, f"mixed kinds {sorted(kinds)}, not allowed"
        kind = strict.pop()
        note = f"{len(seen) - len(by_kind[kind])} value(s) that are not a {kind} left out"
    else:
        kind = kinds.pop()
    seen = by_kind[kind]
    if kind == "url":
        plain = [v for v in seen if not _HASHED.fullmatch(v)]
        hosts = sorted({(urlsplit(v).hostname or "").rstrip(".") for v in plain} - {""})
        rule = {**out, "type": "url"}
        if hosts:
            rule["hosts"] = hosts
        elif plain:
            return None, "no URL with a host seen, not allowed"
        schemes = sorted({urlsplit(v).scheme.lower() for v in plain})
        if schemes and schemes != ["https"]:
            rule["schemes"] = schemes
        return rule, note
    if kind == "relpath":
        return None, "relative paths seen, not allowed: declare it a path with roots"
    if kind == "path":
        dirs = {os.path.dirname(v) for v in seen}
        # A drive root or a folder right under it would allow most of the disk.
        roots = sorted(d for d in dirs if len(PurePath(d).parts) >= 3)
        if len(roots) < len(dirs):
            note = "; ".join(filter(None, [note, "roots too near the drive root left out"]))
        if not roots:
            return None, note
        return {**out, "type": "path", "roots": roots}, note
    if kind == "string":
        longest = max(len(v) for v in seen)
        return {
            **out,
            "type": "string",
            "max_length": max(64, 2 ** math.ceil(math.log2(longest * 2 or 1))),
        }, note
    return {**out, "type": kind}, note


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        if _HASHED.fullmatch(value) or _URLISH.match(value):
            return "url"  # ToolGuard logs URL arguments as their hash
        if os.path.isabs(value) and "\n" not in value and len(value) < 1024:
            return "path"
        if len(value) < 1024 and _RELPATH.search(value):
            return "relpath"  # learned as a free string it would allow any path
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
        for name, arg in rule.args.items():
            if arg.type == "url":  # logged as a hash: nothing to check
                rule.args[name] = ArgRule(type="any")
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
        call = _logged_call(data)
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
