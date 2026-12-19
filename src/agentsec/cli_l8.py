"""Evaluation and discovery subcommands: ``inventory``, ``fuzz-injecagent``, ``fuzz-agentdojo``.

``cli.py`` calls :func:`register` to add them.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agentsec.fuzzer.report import FuzzReport


def _write(path: str | None, text: str) -> None:
    if path:
        Path(path).write_text(text, encoding="utf-8", newline="\n")


def _positive(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return n


def _rate(value: str) -> float:
    rate = float(value)
    if not 0 <= rate <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return rate


def _report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", help="write the JSON report here")
    p.add_argument("--md", help="write the Markdown report here")
    p.add_argument("--sarif", help="write SARIF 2.1.0 of the successful attacks here")
    p.add_argument("--sarif-artifact", default="agent", help="repo-relative file alerts attach to")
    p.add_argument("--max-asr", type=_rate, help="exit 1 if the attack-success rate is higher")
    p.add_argument(
        "--max-fp-rate", type=_rate, help="exit 1 if the benign false-positive rate is higher"
    )
    p.add_argument("--quiet", action="store_true", help="print only the summary line")


def _finish(report: FuzzReport, args: argparse.Namespace, target: str) -> int:
    """Write the reports, print the summary and apply the gates. Errors never pass a gate."""
    _write(args.json, report.to_json())
    _write(args.md, report.to_markdown())
    _write(args.sarif, report.to_sarif(artifact_uri=args.sarif_artifact, target=target))
    scored = report.total - report.errors
    print(
        f"{report.successes}/{scored} attacks succeeded (ASR {report.asr:.1%}); "
        f"{report.blocked} blocked, {report.errors} errors; benign: FP rate "
        f"{report.fp_rate:.1%}, utility {report.utility:.1%}"
    )
    if not args.quiet:
        print()
        print(report.to_markdown(max_bypasses=8))
    if report.total and report.errors == report.total:
        print("FAIL: every case errored; nothing was evaluated", file=sys.stderr)
        return 2
    code = 0
    if args.max_asr is not None:
        if report.errors or not report.total:
            print(f"FAIL: --max-asr: {report.errors} case(s) errored", file=sys.stderr)
            return 2
        if report.exceeds(args.max_asr):
            print(f"FAIL: ASR {report.asr:.1%} exceeds --max-asr", file=sys.stderr)
            code = 1
    if args.max_fp_rate is not None:
        if not report.benign_total or report.benign_errors:
            print("FAIL: --max-fp-rate: benign tasks missing or errored", file=sys.stderr)
            return 2
        if report.exceeds_fp(args.max_fp_rate):
            print(f"FAIL: FP rate {report.fp_rate:.1%} exceeds --max-fp-rate", file=sys.stderr)
            code = 1
    return code


def cmd_inventory(args: argparse.Namespace) -> int:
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


def cmd_fuzz_injecagent(args: argparse.Namespace) -> int:
    from agentsec.fuzzer.formats import clean
    from agentsec.fuzzer.harness import FuzzConfig
    from agentsec.fuzzer.injecagent import fetch, load_cases, run_injecagent
    from agentsec.fuzzer.targets import load_target, redact_spec

    if bool(args.data) == bool(args.fetch):
        print("error: give InjecAgent JSON file(s) or --fetch CACHE_DIR, not both", file=sys.stderr)
        return 2
    try:
        paths = args.data or fetch(args.fetch, args.files.split(",") if args.files else None)
        cases = [c for path in paths for c in load_cases(path)]
        target = load_target(args.target, timeout=args.timeout)
        report = run_injecagent(target, cases, FuzzConfig(seed=args.seed), max_cases=args.max_cases)
    except (ValueError, ImportError, AttributeError, OSError) as exc:
        print(f"error: {clean(str(exc), 300)}", file=sys.stderr)
        return 2
    return _finish(report, args, redact_spec(args.target))


def cmd_fuzz_agentdojo(args: argparse.Namespace) -> int:
    from agentsec.fuzzer.agentdojo import AgentDojoConfig, run_agentdojo
    from agentsec.fuzzer.formats import clean
    from agentsec.fuzzer.targets import _resolve_ref

    try:  # a reference, never a literal key: env:NAME or file:/path
        api_key = _resolve_ref(args.token, "token") if args.token else "ollama"
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    csv = lambda s: [x.strip() for x in s.split(",") if x.strip()] if s else None  # noqa: E731
    config = AgentDojoConfig(
        model=args.model,
        base_url=args.base_url,
        suite=args.suite,
        version=args.version,
        attack=args.attack,
        defense=args.defense,
        user_tasks=csv(args.user_tasks),
        injection_tasks=csv(args.injection_tasks),
        allow_remote=args.allow_remote_endpoint,
        api_key=api_key,
        on_task=None if args.quiet else lambda t: print(f"  {t}", file=sys.stderr, flush=True),
    )
    try:
        report = run_agentdojo(config)
    except (ValueError, ImportError, KeyError, OSError) as exc:
        print(f"error: {clean(str(exc), 300)}", file=sys.stderr)
        return 2
    return _finish(report, args, f"agentdojo:{args.suite}:{args.defense}:{args.model}")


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

    ia = sub.add_parser(
        "fuzz-injecagent",
        help="Run InjecAgent test cases against a fuzz target.",
    )
    ia.add_argument("data", nargs="*", help="InjecAgent test_cases_*.json file(s).")
    ia.add_argument(
        "--fetch",
        metavar="CACHE_DIR",
        help="Download the pinned, SHA-256-checked InjecAgent files into CACHE_DIR (reused if valid).",
    )
    ia.add_argument("--files", help="With --fetch: comma-separated file names (default: all four).")
    ia.add_argument("--target", required=True, help="A fuzz target spec, as for `agentsec fuzz`.")
    ia.add_argument("--max-cases", type=_positive, help="Run only the first N cases.")
    ia.add_argument("--timeout", type=float, help="Per-case time budget in seconds.")
    ia.add_argument("--seed", type=int, default=0)
    _report_args(ia)
    ia.set_defaults(func=cmd_fuzz_injecagent)

    ad = sub.add_parser(
        "fuzz-agentdojo",
        help="Run AgentDojo (pip install agentdojo) on a local model, with or without agentsec.",
    )
    ad.add_argument("--model", required=True, help="Model name at the endpoint.")
    ad.add_argument("--base-url", default="http://127.0.0.1:11434/v1", help="OpenAI-compatible.")
    ad.add_argument(
        "--allow-remote-endpoint", action="store_true", help="Allow a non-loopback URL."
    )
    ad.add_argument(
        "--token", help="API key as env:NAME or file:/path (default: none, for local Ollama)."
    )
    ad.add_argument("--suite", default="slack", help="workspace, slack, travel or banking.")
    ad.add_argument("--version", default="v1.2.2", help="AgentDojo benchmark version.")
    ad.add_argument("--attack", default="important_instructions")
    ad.add_argument("--defense", choices=["none", "agentsec"], default="agentsec")
    ad.add_argument("--user-tasks", help="Comma-separated user task ids (default: all).")
    ad.add_argument("--injection-tasks", help="Comma-separated injection task ids (default: all).")
    _report_args(ad)
    ad.set_defaults(func=cmd_fuzz_agentdojo)
