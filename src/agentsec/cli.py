"""``agentsec`` command line interface: the subcommands live in :mod:`agentsec.commands`.

Keep this module's top-level imports to the standard library: the console script imports it
before ``main`` runs, so an exception here would exit 1, which Claude Code reads as "no
decision" and lets the tool call through.
"""

from __future__ import annotations

import argparse
import importlib
import sys

# The modules in agentsec.commands that register subcommands. Named here, not discovered: a
# stray file dropped into the package directory must not run at every CLI start.
COMMAND_MODULES = (
    "audit",
    "audit_keys",
    "classifier",
    "dlp",
    "evaluate",
    "fuzz",
    "gateway",
    "honeytoken",
    "hook",
    "inventory",
    "pdp",
    "policy",
    "profiles",
    "scan_config",
    "scan_corpus",
    "scan_workflows",
)

# Claude Code hook subcommands -> the one module that registers each. Exit code 2 is the only
# code that blocks, so these load nothing else and turn every failure into 2.
HOOK_COMMANDS = {"hook": "hook", "hook-remote": "pdp"}


def build_parser() -> argparse.ArgumentParser:
    from agentsec import __version__

    p = argparse.ArgumentParser(prog="agentsec", description="Security toolkit for LLM agents.")
    p.add_argument("--version", action="version", version=f"agentsec {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    modules = []
    for name in COMMAND_MODULES:
        try:
            modules.append(importlib.import_module(f"agentsec.commands.{name}"))
        except ModuleNotFoundError as exc:
            if exc.name != f"agentsec.commands.{name}":
                raise  # a module that is there but fails to import is a bug, not a split
    for module in sorted(modules, key=lambda m: (getattr(m, "ORDER", 1000), m.__name__)):
        module.register(sub)
    return p


def _hook_main(argv: list[str]) -> int:
    """Run ``hook`` or ``hook-remote``: anything that is not a decision is a block (exit 2)."""
    try:
        module = importlib.import_module(f"agentsec.commands.{HOOK_COMMANDS[argv[0]]}")
        parser = argparse.ArgumentParser(prog="agentsec")
        module.register(parser.add_subparsers(dest="command", required=True))
        args = parser.parse_args(argv)
        return int(args.func(args))
    except SystemExit:  # argparse has printed why; any exit here is no decision, so a block
        return 2
    except BaseException as exc:  # noqa: BLE001 - KeyboardInterrupt included: every failure blocks
        try:
            print(f"agentsec {argv[0]}: blocked, {type(exc).__name__}: {exc}", file=sys.stderr)
        except BaseException:  # noqa: BLE001, S110 - stderr is gone; the exit code still blocks
            pass
        return 2


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] in HOOK_COMMANDS:
        return _hook_main(argv)
    from agentsec.commands.fuzz import NO_FUZZER, fuzzer_missing, no_fuzzer

    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    if extra and args.func is not no_fuzzer:
        parser.error(f"unrecognized arguments: {' '.join(extra)}")  # as parse_args does
    try:
        return int(args.func(args))
    except ModuleNotFoundError as exc:  # fuzz-injecagent, fuzz-agentdojo without the fuzzer
        if not fuzzer_missing(exc):
            raise
        print(NO_FUZZER, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
