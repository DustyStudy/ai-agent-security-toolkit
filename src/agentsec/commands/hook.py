"""``agentsec hook``: the Claude Code hook."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agentsec import profiles
from agentsec.policy import load_policy
from agentsec.sandbox import Policy
from agentsec.sandbox.policy import load_yaml_strict

ORDER = 70


def cmd_hook(args: argparse.Namespace) -> int:
    # Every failure must end in exit code 2: any other code lets the tool call through.
    from agentsec.integrations import hook_deadline

    dog: hook_deadline.Watchdog | None = None
    try:
        dog = hook_deadline.Watchdog(hook_deadline.seconds(getattr(args, "deadline", None)), "hook")
        from agentsec.integrations import claude_code
        from agentsec.integrations.claude_code import handle, taint_unread

        cap = claude_code.MAX_EVENT_BYTES
        raw = sys.stdin.buffer.read(cap + 1)
        try:
            if len(raw) > cap:
                raise ValueError(f"hook input over {cap} bytes")
            event = json.loads(raw)
        except (ValueError, RecursionError):
            taint_unread(raw, args.state_dir)  # then blocks, below
            raise
        if not isinstance(event, dict):
            raise ValueError("hook input must be a JSON object")
        policy = Policy.from_yaml(args.policy)
        try:
            profiles.require_allowed(policy.profile, allow=args.allow_monitor, component="hook")
        except profiles.MonitorNotAllowed:
            # Raising here would exit 2 on every call; any other code is "no decision". So
            # monitor without consent enforces under balanced instead, with one warning.
            print(
                "agentsec hook: monitor profile ignored without --allow-monitor or "
                f"{profiles.ALLOW_ENV}=1; enforcing with the balanced profile",
                file=sys.stderr,
            )
            data = load_yaml_strict(Path(args.policy).read_bytes()) or {}
            policy = load_policy({**data, "profile": "balanced"})
        result = handle(
            event,
            policy,
            args.state_dir,
            audit=args.audit,
            block_approvals=args.block_approvals,
            own_remote=args.allow_own_remote_push,
        )
        if not dog.claim():
            return 2  # the deadline passed first: the watchdog is ending the process
        # Written and flushed inside the try: an "ask" that never reaches Claude Code would
        # otherwise read as "no decision", and a flush error at exit is not exit code 2.
        if result.stdout:
            print(result.stdout, flush=True)
        if result.stderr:
            print(result.stderr, file=sys.stderr, flush=True)
        return result.exit_code
    except Exception as exc:
        if dog is not None and not dog.claim():
            return 2
        try:
            print(f"agentsec hook: blocked, {type(exc).__name__}: {exc}", file=sys.stderr)
        except OSError:
            pass  # stderr is gone; the exit code still blocks
        return 2


def register(sub: Any) -> None:
    hk = sub.add_parser(
        "hook",
        help=(
            "Claude Code hook (PreToolUse, UserPromptSubmit): tool policy, taint tracking and "
            "secret checks (reads stdin)."
        ),
        # -h/--help (or --h) would print usage and exit 0 before any policy runs, which Claude
        # Code reads as "no decision": an unknown option exits 2 and blocks instead.
        add_help=False,
    )
    hk.add_argument("--policy", required=True, help="Tool policy (YAML).")
    hk.add_argument(
        "--state-dir", required=True, help="Directory for per-session taint and call counts."
    )
    hk.add_argument("--audit", help="Append decisions to this hash-chained audit log.")
    hk.add_argument(
        "--block-approvals",
        action="store_true",
        help="Block (exit code 2) a call that needs approval instead of answering 'ask'.",
    )
    hk.add_argument(
        "--allow-own-remote-push",
        action="store_true",
        help=(
            "After taint, let a plain 'git push' to a remote the session began with through "
            "without approval (see docs/REFERENCE.md)."
        ),
    )
    add_deadline(hk)
    profiles.add_allow_monitor(hk)
    hk.set_defaults(func=cmd_hook)


def add_deadline(parser: Any) -> None:
    parser.add_argument(
        "--deadline",
        type=float,
        default=None,
        help=(
            "Seconds before the hook blocks (exit 2) whatever it is doing (default "
            "$AGENTSEC_HOOK_DEADLINE_S, else 30). Keep it below the hook timeout in Claude "
            "Code's settings."
        ),
    )
