"""The ``agentsec`` console script's entry point, outside the ``agentsec`` package.

``agentsec/__init__.py`` runs before :mod:`agentsec.cli` can catch anything, and an exception
there exits 1, which Claude Code reads as "no decision" and lets the tool call through. So the
hook commands start here, where any failure becomes exit 2 (block). Standard library only.
"""

from __future__ import annotations

import sys

HOOK_COMMANDS = ("hook", "hook-remote")  # as agentsec.cli.HOOK_COMMANDS


def main() -> int:
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command not in HOOK_COMMANDS:
        from agentsec.cli import main as cli_main

        return cli_main()
    try:
        from agentsec.cli import main as cli_main

        return cli_main()
    except BaseException as exc:  # noqa: BLE001 - SystemExit included: anything but a decision blocks
        try:
            print(f"agentsec {command}: blocked, {type(exc).__name__}: {exc}", file=sys.stderr)
        except BaseException:  # noqa: BLE001, S110 - stderr is gone; the exit code still blocks
            pass
        return 2
