"""``agentsec hook``: the Claude Code hook."""

from __future__ import annotations

import argparse
import contextlib
import functools
import json
import sys
from collections.abc import Callable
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
    taint: Callable[[], None] | None = None
    try:
        limit = hook_deadline.seconds(getattr(args, "deadline", None))
        dog = hook_deadline.Watchdog(limit, "hook")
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
        sid, state_dir = event.get("session_id"), args.state_dir
        pending: contextlib.AbstractContextManager[None] = contextlib.nullcontext()
        if event.get("hook_event_name") in claude_code.NOT_GATED and isinstance(sid, str) and sid:
            # The tool has run, so a result this hook does not finish reading may already be in
            # the model's context. A marker, not the state file: that needs the lock.
            taint = functools.partial(claude_code.mark_taint, state_dir, sid, "result not checked")
            dog.on_expire = taint
            # The watchdog cannot run during a match (re keeps the GIL), so a hook killed
            # then would leave no trace: this one is on disk before the scan.
            pending = claude_code.pending_scan(state_dir, sid, limit)
        if args.audit is not None and not args.audit.strip():
            raise ValueError("--audit is empty (an unset variable?)")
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
        with pending:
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
        elif result.exit_code == 0 and (unused := _unenforced(policy)):
            print(f"agentsec hook: not enforced here: {unused}", file=sys.stderr, flush=True)
        return result.exit_code
    except Exception as exc:
        if dog is not None and not dog.claim():
            return 2
        line = f"agentsec hook: blocked, {type(exc).__name__}: {exc}"
        if taint is not None:
            try:
                taint()
            except OSError as failed:
                line += f"; the session could not be tainted ({type(failed).__name__})"
        try:
            print(line, file=sys.stderr)
        except OSError:
            pass  # stderr is gone; the exit code still blocks
        return 2


def _unenforced(policy: Policy) -> str:
    """The data-flow rule a policy author wrote that this hook does nothing with, since it
    does not record what tools return. dlp_results and value_labels are left out: the strict
    and balanced profiles set them for everyone (docs/REFERENCE.md says so instead)."""
    rules = [r for r in policy.tools.values() if r.allow]
    pair = any(r.returns_sensitive for r in rules) and any(r.public_sink for r in rules)
    return "returns_sensitive to public_sink (this hook does not record results)" if pair else ""


def not_empty(text: str) -> str:
    """An argparse type. An empty value is an unset shell variable (``--audit "$LOG"``): it must
    not pass for an option left out."""
    if not text.strip():
        raise argparse.ArgumentTypeError("is empty (an unset variable?)")
    return text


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
        "--state-dir",
        required=True,
        type=not_empty,
        help="Directory for per-session taint and call counts.",
    )
    hk.add_argument(
        "--audit", type=not_empty, help="Append decisions to this hash-chained audit log."
    )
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
