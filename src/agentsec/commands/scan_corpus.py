"""``agentsec corpus scan``: scan RAG documents before ingestion."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from agentsec.configscan import show

ORDER = 50


def cmd_corpus(args: argparse.Namespace) -> int:
    """Exit 0 clean, 1 findings, 2 usage or read errors."""
    from agentsec.corpus import scan_corpus

    try:
        entries, findings = scan_corpus(args.paths)
    except (OSError, ValueError) as exc:
        print(f"error: {show(str(exc), 1000)}", file=sys.stderr)  # may hold a scanned file's name
        return 2
    count = len(entries)
    rows = [{"item": show(f.item), "kind": f.kind, "detail": show(f.detail)} for f in findings]
    if args.json:
        print(json.dumps({"files": count, "findings": rows}, indent=2))
    else:
        for row in rows:
            print(f"{row['kind'].upper():<10} {row['item']}: {row['detail']}")
        print(f"{count} file(s), {len(findings)} finding(s)")
    if findings:
        return 1
    if not count:
        print("error: no files found", file=sys.stderr)  # a wrong path must not pass
        return 2
    return 0


def register(sub: Any) -> None:
    co = sub.add_parser("corpus", help="Scan RAG documents before ingestion.")
    co_sub = co.add_subparsers(dest="action", required=True)
    cp = co_sub.add_parser(
        "scan", help="Exit 1 if a document holds injection signals or hidden characters."
    )
    cp.add_argument("paths", nargs="+", metavar="PATH", help="Document file or folder.")
    cp.add_argument("--json", action="store_true", help="Print findings as JSON.")
    co.set_defaults(func=cmd_corpus)
