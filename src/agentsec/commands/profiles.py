"""``agentsec profile``, ``policy-learn`` and ``policy-replay``: profiles, learn mode, replay."""

from __future__ import annotations

import argparse
import itertools
import json
import os
import sys
from typing import Any

import yaml

from agentsec import _files, profiles

ORDER = 120


def register(subparsers: Any) -> None:
    pr = subparsers.add_parser("profile", help="Show the settings a security profile turns on.")
    pr.add_argument("name", nargs="?", choices=profiles.PROFILES, help="default: balanced")
    pr.set_defaults(func=cmd_profile)

    le = subparsers.add_parser(
        "policy-learn", help="Propose an allowlist tool policy from audit logs (review it)."
    )
    le.add_argument("logs", nargs="+", help="JSONL audit logs")
    le.add_argument("-o", "--out", help="write the YAML here instead of stdout")
    le.add_argument("--profile", choices=profiles.PROFILES, default="balanced")
    le.set_defaults(func=cmd_learn)

    rp = subparsers.add_parser(
        "policy-replay", help="Run a tool policy over past audit logs; report what it would block."
    )
    rp.add_argument("policy", help="policy YAML")
    rp.add_argument("logs", nargs="+", help="JSONL audit logs")
    rp.add_argument("--json", help="write the full report here")
    rp.add_argument(
        "--fail-on-block", action="store_true", help="exit 1 if any request would be blocked"
    )
    rp.set_defaults(func=cmd_replay)


def _records(paths: list[str]) -> Any:
    from agentsec.middleware.audit import log_files
    from agentsec.sandbox.replay import read_records

    # Each file once: `audit.jsonl*` names the closed segments that audit.jsonl brings along.
    files = {os.path.realpath(f): f for p in paths for f in log_files(p)}
    return itertools.chain.from_iterable(read_records(f) for f in files.values())


def cmd_profile(args: argparse.Namespace) -> int:
    name = profiles.resolve(args.name)
    print(
        f"# profile: {name}"
        + ("  (never blocks; records would_block)" if name == "monitor" else "")
    )
    print(yaml.safe_dump(profiles.knobs(name), sort_keys=True), end="")
    return 0


def cmd_learn(args: argparse.Namespace) -> int:
    from agentsec.sandbox.replay import learn

    try:
        proposal = learn(_records(args.logs), profile=args.profile)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = (
        "# Proposed by `agentsec policy-learn` from audit logs. Review every tool and argument\n"
        "# before use: it allows what ran, and marks side effects only by the tool's name.\n"
        + yaml.safe_dump(proposal, sort_keys=False)
    )
    if args.out:
        _files.write_file(args.out, text, _files.PUBLIC)
        print(f"wrote {len(proposal['tools'])} tool(s) to {args.out}")
    else:
        print(text, end="")
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    from agentsec.sandbox.policy import Policy, PolicyError
    from agentsec.sandbox.replay import replay

    try:
        policy = Policy.from_yaml(args.policy)
        report = replay(policy, _records(args.logs))
    except (PolicyError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    acts = report["actions"]
    print(
        f"{report['requests']} request(s): {acts.get('allow', 0)} allow, "
        f"{acts.get('ask', 0)} ask, {acts.get('block', 0)} block"
    )
    for code, n in report["reason_codes"].items():
        print(f"  {n:6d}  {code}")
    if args.json:
        _files.write_file(args.json, json.dumps(report, indent=2), _files.PUBLIC)
    return 1 if args.fail_on_block and acts.get("block", 0) else 0
