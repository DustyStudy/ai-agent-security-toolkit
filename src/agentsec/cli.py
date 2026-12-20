"""``agentsec`` command line interface: the subcommands live in :mod:`agentsec.commands`."""

from __future__ import annotations

import argparse
import importlib
import sys

from agentsec import __version__
from agentsec.commands.fuzz import NO_FUZZER
from agentsec.commands.fuzz import fuzzer_missing as _fuzzer_missing
from agentsec.commands.fuzz import no_fuzzer as _no_fuzzer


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


def build_parser() -> argparse.ArgumentParser:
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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    if extra and args.func is not _no_fuzzer:
        parser.error(f"unrecognized arguments: {' '.join(extra)}")  # as parse_args does
    try:
        return int(args.func(args))
    except ModuleNotFoundError as exc:  # fuzz-injecagent, fuzz-agentdojo without the fuzzer
        if not _fuzzer_missing(exc):
            raise
        print(NO_FUZZER, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
