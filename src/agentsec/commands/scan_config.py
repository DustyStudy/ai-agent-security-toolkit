"""``agentsec scan-config``: scan and pin agent configuration."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agentsec import _files, configscan
from agentsec.commands._scan_shim import INSTALL, need_scan
from agentsec.configscan import (
    ACCEPTABLE,
    ConfigFinding,
    acceptance,
    check_pins,
    load_accepted,
    load_pins,
    save_pins,
    scan_config,
    show,
    split_accepted,
)

ORDER = 40


def cmd_scan_config(args: argparse.Namespace) -> int:
    if args.vector_db and not need_scan("scan-config --vector-db"):
        return 1
    if args.sarif and not need_scan("scan-config --sarif"):
        return 1
    if not configscan.INFRA and not args.no_model_servers:
        # 0.26 ran these checks and exited 1 on their findings: skipping them must be asked for.
        print(
            "error: scan-config's model-server checks are in the agentsec-scan package, which "
            f"is not installed.\n  {INSTALL}\n  or pass --no-model-servers to scan without them",
            file=sys.stderr,
        )
        return 2
    if args.update_pins and not args.pins:
        print("error: --update-pins needs --pins FILE", file=sys.stderr)
        return 2
    if args.accept and not args.update_pins:
        print("error: --accept needs --pins FILE and --update-pins", file=sys.stderr)
        return 2
    if args.accept and not (args.reason or "").strip():
        print("error: --accept needs --reason TEXT", file=sys.stderr)
        return 2
    pins_path = args.pins and Path(args.pins)
    accepted: dict[str, dict[str, str]] = {}
    pin_findings = []
    try:
        scan = scan_config(args.path)
        if pins_path and not (args.update_pins and not pins_path.exists()):
            pin_findings = check_pins(scan, load_pins(pins_path))
            # Acceptances come from the reviewed pin file only, never from the scanned tree.
            accepted = load_accepted(pins_path)
    except (OSError, ValueError) as exc:
        print(f"error: {show(str(exc), 1000)}", file=sys.stderr)  # may hold a scanned file's name
        return 2
    flagged = {f.item for f in scan.findings if f.kind in ACCEPTABLE}
    for item_id in args.accept or []:
        if item_id not in flagged or item_id not in scan.items:
            print(
                f"error: --accept {show(item_id)}: no injection or modelserver finding on it",
                file=sys.stderr,
            )
            return 2
        # The record names the kinds reviewed now, so a later finding of another kind blocks.
        kinds = {f.kind for f in scan.findings if f.item == item_id and f.kind in ACCEPTABLE}
        fingerprint = scan.items[item_id].fingerprint
        accepted[item_id] = acceptance(fingerprint, args.reason, tuple(sorted(kinds)))
    blocking, waived = split_accepted(scan, accepted)
    if args.vector_db:  # blocking: also stops --update-pins
        from agentsec.configscan import scan_vector_dbs

        try:
            blocking += scan_vector_dbs(args.path)
        except OSError as exc:
            print(
                f"error: {show(str(exc), 1000)}", file=sys.stderr
            )  # may hold a scanned file's name
            return 2
    findings = blocking + pin_findings
    if args.sarif:
        from agentsec.inventory import findings_sarif

        _files.write_file(
            args.sarif, json.dumps(findings_sarif(findings), indent=2), _files.PUBLIC, newline="\n"
        )
    if not scan.items and not blocking and (args.update_pins or Path(args.path).is_file()):
        # A wrong path must not pass, and an empty pin file would pin nothing.
        print(f"error: no agent configuration found in {show(str(args.path))}", file=sys.stderr)
        return 2

    def rows(found: list[ConfigFinding]) -> list[dict[str, str]]:
        # An item id holds names from the scanned files, so it is redacted and escaped too.
        return [{"item": show(f.item), "kind": f.kind, "detail": f.detail} for f in found]

    if args.json:
        waived_rows = [
            row | {k: show(accepted[f.item][k]) for k in ("reason", "accepted_at")}
            for row, f in zip(rows(waived), waived, strict=True)
        ]
        report = {"items": len(scan.items), "findings": rows(findings), "accepted": waived_rows}
        print(json.dumps(report, indent=2))
    else:
        if not pins_path:
            for item in scan.items.values():
                print(f"  {item.kind:<12} {show(item.id)}  {item.summary}")
        for f in findings:
            print(f"{f.kind.upper():<9} {show(f.item)}: {f.detail}")
        for f in waived:
            # The reason comes from the pin file, so it is escaped like everything else.
            why = accepted[f.item]
            print(
                f"ACCEPTED  {show(f.item)}: {f.kind}, {f.detail} "
                f"(reason: {show(why['reason'])}; accepted {show(why['accepted_at'])})"
            )
        tail = f", {len(waived)} accepted" if waived else ""
        print(f"{len(scan.items)} item(s), {len(findings)} finding(s){tail}")
    if not args.update_pins:
        return 1 if findings else 0
    if blocking:
        # A flagged entry must not become trusted, and a tree that could not be read in full
        # would drop the pins of what was missed.
        print("pins not written: fix the findings above first", file=sys.stderr)
        return 1
    try:
        # Only acceptances still in use are kept: one whose entry changed has lapsed.
        keep = {f.item: accepted[f.item] for f in waived}
        if not configscan.INFRA:
            # No model-server check ran, so its acceptances were not tested: keep them while
            # the entry is unchanged rather than drop a review a full install still needs.
            for item_id, record in accepted.items():
                entry = scan.items.get(item_id)
                if (
                    entry is not None
                    and record.get("fingerprint") == entry.fingerprint
                    and "modelserver" in record.get("kinds", "").split(",")
                ):
                    keep.setdefault(item_id, record)
        save_pins(args.pins, scan.fingerprints, keep)
    except OSError as exc:
        print(f"error: {show(str(exc), 1000)}", file=sys.stderr)  # may hold a scanned file's name
        return 2
    print(f"pinned {len(scan.items)} item(s) to {args.pins}", file=sys.stderr)
    return 0


def register(sub: Any) -> None:
    sc = sub.add_parser(
        "scan-config",
        help="Scan and pin agent configuration (MCP servers, hooks, settings, instruction files).",
    )
    sc.add_argument("path", nargs="?", default=".", help="Directory or file to scan (default: .).")
    sc.add_argument("--pins", help="Pin file: report entries added, changed or removed since.")
    sc.add_argument(
        "--update-pins", action="store_true", help="Write the current entries to --pins."
    )
    sc.add_argument(
        "--accept",
        action="append",
        metavar="ITEM_ID",
        help="With --pins and --update-pins: record this entry's injection finding as a reviewed "
        "false positive, until the entry changes. Repeat for more entries. Needs --reason.",
    )
    sc.add_argument(
        "--reason",
        metavar="TEXT",
        help="With --accept: why the finding is a false positive. Stored in the pin file.",
    )
    sc.add_argument(
        "--vector-db",
        action="store_true",
        help="Also flag Qdrant, Weaviate, Milvus and Chroma deployments (compose, .env, config "
        "files) with authentication off or an example credential. Not pinned or acceptable.",
    )
    sc.add_argument(
        "--no-model-servers",
        action="store_true",
        help="Scan without the model-server checks when agentsec-scan is not installed "
        "(otherwise that exits 2).",
    )
    sc.add_argument("--json", action="store_true", help="Print findings as JSON.")
    sc.add_argument("--sarif", metavar="FILE", help="Also write the findings as SARIF 2.1.0.")
    sc.set_defaults(func=cmd_scan_config)
