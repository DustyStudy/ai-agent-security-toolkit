"""``agentsec policy validate|check|migrate``: lint a tool policy, test one call against it,
or rewrite a version 1 policy as version 2."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from agentsec.sandbox import Policy, PolicyError, ToolGuard
from agentsec.types import ToolCall

ORDER = 20


def cmd_policy(args: argparse.Namespace) -> int:
    if args.action == "migrate":
        return cmd_migrate(args)
    try:
        policy = Policy.from_yaml(args.file)
    except (PolicyError, OSError, ValueError) as exc:
        print(f"invalid policy: {exc}", file=sys.stderr)
        return 2
    if args.action == "validate":
        notes = policy.lint()
        print(f"OK: {len(policy.tools)} tool(s) defined")
        for n in notes:
            print(f"  warning: {n}")
        return 1 if (notes and args.strict) else 0
    try:
        call_args: Any = json.loads(args.args or "{}")
    except json.JSONDecodeError as exc:
        print(f"--args is not valid JSON: {exc}", file=sys.stderr)
        return 2
    guard = ToolGuard(policy)
    if args.tainted:
        guard.default_session.mark_untrusted("cli")
    decision = guard.evaluate(ToolCall(name=args.tool, arguments=call_args))
    print(f"{decision.verdict.value.upper()}: {decision.message()}")
    return 0 if decision.allowed else 1


def cmd_migrate(args: argparse.Namespace) -> int:
    from agentsec.policy import migrate_text

    try:
        text = Path(args.file).read_text(encoding="utf-8")
        new = migrate_text(text)
    except (PolicyError, OSError, ValueError) as exc:
        print(f"invalid policy: {exc}", file=sys.stderr)
        return 2
    if args.check:
        if new != text:
            print(f"{args.file}: needs migrating to version 2", file=sys.stderr)
            return 1
        print(f"{args.file}: already version 2")
        return 0
    if args.output:
        # Temp file beside the target, then os.replace: -o FILE (even the input file) is
        # either the old text or the new, never half-written.
        out = Path(args.output)
        fd, tmp = tempfile.mkstemp(dir=out.parent, prefix=f".{out.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(new)
            os.replace(tmp, out)
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(new)
    return 0


def register(sub: Any) -> None:
    pol = sub.add_parser("policy", help="Validate a tool policy or test a call against it.")
    pol_sub = pol.add_subparsers(dest="action", required=True)
    pv = pol_sub.add_parser("validate", help="Load and lint a policy file.")
    pv.add_argument("file")
    pv.add_argument("--strict", action="store_true", help="exit 1 on lint warnings")
    pc = pol_sub.add_parser("check", help="Evaluate one tool call against a policy.")
    pc.add_argument("file")
    pc.add_argument("--tool", required=True)
    pc.add_argument("--args", help="JSON object of arguments")
    pc.add_argument(
        "--tainted", action="store_true", help="evaluate as if untrusted content was read"
    )
    pm = pol_sub.add_parser("migrate", help="Rewrite a version 1 policy as version 2.")
    pm.add_argument("file")
    pm.add_argument("-o", "--output", help="write here (may be the input file); default stdout")
    pm.add_argument(
        "--check", action="store_true", help="write nothing; exit 1 if the file needs migrating"
    )
    pol.set_defaults(func=cmd_policy)
