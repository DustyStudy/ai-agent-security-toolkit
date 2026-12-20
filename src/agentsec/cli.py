"""``agentsec`` command line interface: the subcommands live in :mod:`agentsec.commands`."""

from __future__ import annotations

import argparse
import importlib
import os
import pkgutil
import sys

import agentsec.commands
from agentsec import __version__
from agentsec.commands.fuzz import NO_FUZZER
from agentsec.commands.fuzz import fuzzer_missing as _fuzzer_missing
from agentsec.commands.fuzz import no_fuzzer as _no_fuzzer


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentsec", description="Security toolkit for LLM agents.")
    p.add_argument("--version", action="version", version=f"agentsec {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    modules = [
        importlib.import_module(f"agentsec.commands.{info.name}")
        for info in pkgutil.iter_modules(agentsec.commands.__path__)
        if not info.name.startswith("_")
    ]
    for module in sorted(modules, key=lambda m: (getattr(m, "ORDER", 1000), m.__name__)):
        module.register(sub)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--allow-monitor" in argv:  # any command: a server may then start without blocking
        argv.remove("--allow-monitor")
        os.environ["AGENTSEC_ALLOW_MONITOR"] = "1"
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
