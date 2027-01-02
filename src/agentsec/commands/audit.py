"""``agentsec audit verify|summary``."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, deque
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from agentsec.commands import audit_keys
from agentsec.middleware.audit import read_records
from agentsec.middleware.cef import act
from agentsec.sarif import clean

ORDER = 30


def cmd_audit(args: argparse.Namespace) -> int:
    try:
        if args.action == "summary":
            return _audit_summary(args)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return audit_keys.run_verify(args)


def _iso(text: str) -> datetime:
    when = datetime.fromisoformat(text)
    return when if when.tzinfo else when.replace(tzinfo=UTC)  # the logger writes UTC


# A PDP action in the guard's words, so one count covers both. "log" let the call go on.
_PDP_VERDICTS = {"allow": "allow", "log": "allow", "ask": "needs_approval", "block": "deny"}


def _decision(record: dict[str, Any], data: dict[str, Any]) -> str | None:
    """The decision a record carries: the PDP's ``action``, or a record's top-level ``action``
    in the guard's words, else (a record without one) the guard's ``verdict`` or the MCP
    gateway's ``allowed``."""
    if record.get("event") == "pdp_decision":
        return _PDP_VERDICTS.get(str(data.get("action")))
    if record.get("action") is not None:
        return act(record)
    verdict, allowed = data.get("verdict"), data.get("allowed")
    if isinstance(verdict, str):
        return verdict
    if isinstance(allowed, bool):
        return "allow" if allowed else "deny"
    return None


_TOP = 10


def _audit_summary(args: argparse.Namespace) -> int:
    events: Counter[str] = Counter()
    decisions: Counter[str] = Counter()
    denied_tools: Counter[str] = Counter()
    denied_actors: Counter[str] = Counter()
    # The guard's last decisions (verdict, actor, tool, session), for the PDP's record of the
    # same call.
    guarded: deque[tuple[str, str, str | None, str | None]] = deque(maxlen=1000)
    total = 0

    def count(decision: str, actor: str, tool: str | None, n: int = 1) -> None:
        decisions[decision] += n
        if decision == "deny":
            denied_actors[actor] += n
            if tool is not None:  # an output validation names no tool
                denied_tools[tool] += n

    def tally(records: Iterator[Any]) -> Iterator[Any]:
        nonlocal total
        for rec in records:
            # Counted only when the verifier asks for the next record, which it does not do
            # after one that fails: nothing at or past the first bad record is summarised.
            yield rec
            total += 1
            if not isinstance(rec, dict):
                continue
            # Log values are untrusted text: bounded and de-fanged before they are kept.
            if args.actor not in (None, rec.get("actor")):  # filters match the raw value
                continue
            if args.event not in (None, rec.get("event")):
                continue
            actor, event = clean(str(rec.get("actor"))), clean(str(rec.get("event")))
            if args.since or args.until:
                try:
                    when = _iso(str(rec.get("ts")))
                except ValueError:
                    continue
                if (args.since and when < args.since) or (args.until and when >= args.until):
                    continue
            events[event] += 1
            data = rec.get("data")
            if not isinstance(data, dict):
                continue
            decision = _decision(rec, data)
            if decision is None:
                continue
            tool = clean(data["tool"]) if isinstance(data.get("tool"), str) else None
            sid = data.get("tool_session")
            session = clean(sid) if isinstance(sid, str) else None
            if rec.get("event") == "pdp_decision" and data.get("check") == "tool-call":
                # The PDP's answer replaces its guard's tool_decision, logged before it: the
                # profile may block what needed approval, or let a denied call go on (monitor).
                # Other calls' records can lie between the two.
                if session is not None:
                    old = next((g for g in reversed(guarded) if g[2:] == (tool, session)), None)
                    if old is not None:
                        guarded.remove(old)  # an equal entry counts the same
                else:  # up to 1.5.0 the PDP's record had no tool and session: the last one
                    old = guarded.pop() if guarded else None
                    tool = old[2] if old is not None else tool
                if old is not None:
                    count(*old[:3], n=-1)
            elif rec.get("event") == "tool_decision":
                guarded.append((clean(decision), actor, tool, session))
            count(clean(decision), actor, tool)

    if args.no_verify and (
        args.checkpoint or args.pubkey or args.require_keyed or args.start_seq is not None
    ):
        print("error: --no-verify cannot be combined with verify options", file=sys.stderr)
        return 2
    chain: str | None = None  # keyed | unkeyed once verified
    if args.no_verify:
        bad: list[str] = []
        for _ in tally(read_records(args.file, bad, exact=False)):
            pass
        if bad:
            print(f"warning: stopped reading: {bad[0]}", file=sys.stderr)
    else:
        # The same checks as `audit verify`, with the same options.
        result, _ = audit_keys._verify(args, tally)
        code = result if isinstance(result, int) else audit_keys.failed(result)
        if not isinstance(result, int):
            chain = result.status
        if code is not None:
            if code == 1:
                print(
                    "No summary: the log failed verification. --no-verify summarises it anyway.",
                    file=sys.stderr,
                )
            return code
        if not total and not args.allow_empty:  # as `audit verify`: an emptied log has none
            print("FAIL: no records to verify; pass --allow-empty if expected", file=sys.stderr)
            return 2
        audit_keys.note_start(args, sys.stderr)

    sections = {
        "events": dict(events.most_common()),
        # +: without the names whose every count the PDP's answer replaced
        "decisions": dict((+decisions).most_common()),
        "denied_tools": dict((+denied_tools).most_common(_TOP)),
        "denied_actors": dict((+denied_actors).most_common(_TOP)),
    }
    matched = sum(events.values())
    if args.json:
        summary = {
            "verified": not args.no_verify,
            "chain": chain,
            "records": total,
            "matched": matched,
        }
        if args.start_seq:
            summary["start_seq"] = args.start_seq  # the records before it were not checked
        print(json.dumps({**summary, **sections}, indent=2))
        return 0
    status = "UNVERIFIED (--no-verify)" if args.no_verify else f"OK: chain intact ({chain})"
    print(f"{status}, {total} record(s), {matched} matched")
    if chain == "unkeyed" and total:
        audit_keys.warn_unkeyed(args.file)
    titles = ("By event", "By decision", f"Top {_TOP} denied tools", f"Top {_TOP} denied actors")
    for title, counts in zip(titles, sections.values(), strict=True):
        if counts:
            width = max(map(len, counts))
            print(f"\n{title}:")
            for name, n in counts.items():
                print(f"  {name:<{width}}  {n}")
    return 0


def register(sub: Any) -> None:
    a = sub.add_parser("audit", help="Audit-log utilities.")
    a_sub = a.add_subparsers(dest="action", required=True)
    av = a_sub.add_parser("verify", help="Verify a hash-chained JSONL audit log.")
    av.add_argument("file", help="the log; its closed segments (<file>.seg-*) are read with it")
    av.add_argument(
        "--allow-empty",
        action="store_true",
        help="exit 0 for a log with zero records (default: exit 2, as a truncated log has none)",
    )
    av.add_argument(
        "--checkpoint",
        help="JSON file from AuditLogger.checkpoint(), kept off the agent host, or a directory "
        "of them (one replica's anchors: every one is checked); the log must still hold each "
        "anchored record unchanged (detects tail truncation and a rebuilt or replaced log)",
    )
    audit_keys.add_verify_args(av)
    asum = a_sub.add_parser(
        "summary",
        help="Count events, decisions and denials in an audit log (verifies the chain first).",
    )
    asum.add_argument("file")
    asum.add_argument("--since", type=_iso, help="ISO timestamp; keep records at or after it")
    asum.add_argument("--until", type=_iso, help="ISO timestamp; keep records before it")
    asum.add_argument("--actor", help="keep records of this actor")
    asum.add_argument("--event", help="keep records of this event type")
    asum.add_argument("--json", action="store_true", help="print JSON instead of a table")
    asum.add_argument(
        "--checkpoint",
        help="anchor file or directory, as for `audit verify`; a log that does not hold every "
        "anchored record is not summarised (exit 1)",
    )
    audit_keys.add_verify_args(asum)
    asum.add_argument(
        "--allow-empty",
        action="store_true",
        help="exit 0 for a log with zero records (default: exit 2, as for `audit verify`)",
    )
    asum.add_argument(
        "--no-verify",
        action="store_true",
        help="summarise a log that fails chain verification; the result is not trustworthy",
    )
    a.set_defaults(func=cmd_audit)
