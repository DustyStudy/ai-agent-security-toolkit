"""``agentsec inventory``: list the AI agents, servers, SDKs and credential names in a tree."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from agentsec.commands.evaluate import write as _write

ORDER = 140


def cmd_inventory(args: argparse.Namespace) -> int:
    from agentsec.commands._scan_shim import need_scan

    if not need_scan("agentsec inventory"):
        return 1
    from agentsec.configscan import show
    from agentsec.inventory import scan_inventory

    try:
        inv = scan_inventory(args.path)
    except (OSError, ValueError) as exc:
        print(f"error: {show(str(exc), 300)}", file=sys.stderr)
        return 2
    _write(args.sarif, json.dumps(inv.to_sarif(), indent=2))
    if args.json:
        print(inv.to_json())
    else:
        for e in inv.entries:
            where = f"{e.path}:{e.line}" if e.line else e.path
            print(f"{e.kind:<15} {show(e.name, 80)}  {show(where, 120)}")
        for f in inv.findings:
            print(f"FINDING {f.kind.upper()} {show(f.item)}: {f.detail}")
        print(f"{len(inv.entries)} item(s), {len(inv.findings)} finding(s)")
    return 1 if args.fail_on_findings and inv.findings else 0


def register(sub: Any) -> None:
    inv = sub.add_parser(
        "inventory",
        help="List AI agents, MCP servers, model servers, AI SDKs and credential names in a tree.",
    )
    inv.add_argument("path", nargs="?", default=".", help="Folder or repository (default: .).")
    inv.add_argument("--json", action="store_true", help="Print the inventory as JSON.")
    inv.add_argument("--sarif", help="Write SARIF 2.1.0 (entries as notes, findings as alerts).")
    inv.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit 1 if a security finding (scan-config or workflow scan) is present.",
    )
    inv.set_defaults(func=cmd_inventory)
