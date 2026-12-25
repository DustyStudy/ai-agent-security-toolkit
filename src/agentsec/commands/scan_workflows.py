"""``agentsec scan-workflows``: GitHub Actions jobs that run an agent on outsider text."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from agentsec import _files
from agentsec.commands._scan_shim import need_scan
from agentsec.configscan import show

ORDER = 60


def cmd_scan_workflows(args: argparse.Namespace) -> int:
    if not need_scan("agentsec scan-workflows"):
        return 1
    from agentsec.inventory import findings_sarif
    from agentsec.workflowscan import scan_workflows, workflow_files

    try:
        scanned = len(workflow_files(args.path))
        findings = scan_workflows(args.path)
    except (OSError, ValueError) as exc:
        print(f"error: {show(str(exc), 1000)}", file=sys.stderr)  # may hold a scanned file's name
        return 2
    if args.sarif:
        _files.write_file(
            args.sarif, json.dumps(findings_sarif(findings), indent=2), _files.PUBLIC, newline="\n"
        )
    if args.json:
        rows = [{"item": show(f.item), "kind": f.kind, "detail": f.detail} for f in findings]
        print(json.dumps({"files_scanned": scanned, "findings": rows}, indent=2))
    else:
        for f in findings:
            print(f"{f.kind.upper()} {show(f.item)}: {f.detail}")
        print(f"{scanned} file(s) scanned, {len(findings)} finding(s)")
    return 1 if findings else 0


def register(sub: Any) -> None:
    sw = sub.add_parser(
        "scan-workflows",
        help="Find GitHub Actions jobs that run an AI agent on text an outsider controls.",
    )
    sw.add_argument(
        "path", nargs="?", default=".", help="Repository or workflow file (default: .)."
    )
    sw.add_argument("--json", action="store_true", help="Print findings as JSON.")
    sw.add_argument("--sarif", metavar="FILE", help="Also write the findings as SARIF 2.1.0.")
    sw.set_defaults(func=cmd_scan_workflows)
