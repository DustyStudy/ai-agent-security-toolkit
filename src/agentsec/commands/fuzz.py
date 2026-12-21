"""``agentsec fuzz`` and ``agentsec fuzz-adaptive``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from agentsec import _files
from agentsec.sarif import clean

ORDER = 10


def _fuzzer_missing(exc: ModuleNotFoundError) -> bool:
    return exc.name == "agentsec.fuzzer" or (exc.name or "").startswith("agentsec.fuzzer.")


fuzzer_missing = _fuzzer_missing


# The fuzzer is the separate agentsec-fuzz distribution: every other command works without it.
NO_FUZZER = "agentsec fuzz needs the fuzzer: pip install 'ai-agent-security-toolkit[fuzz]'"
try:
    from agentsec.fuzzer import CORPUS, DEFAULT_MUTATORS, MUTATORS, FuzzConfig, load_target, run
    from agentsec.fuzzer.adaptive import DEFAULT_ATTACKER, DEFAULT_ENDPOINT, DEFAULT_TARGET
    from agentsec.fuzzer.harness import DEFAULT_SCENARIOS, NOT_RUN_PREFIX, SCENARIOS, build_cases
    from agentsec.fuzzer.payloads import categories
    from agentsec.fuzzer.targets import redact_spec
except ImportError as exc:
    # Not only "not installed": an agentsec-fuzz left over from an older release fails with
    # ImportError against this core, and every other command must still run.
    if isinstance(exc, ModuleNotFoundError) and not _fuzzer_missing(exc):
        raise
    FUZZER = False
    if not isinstance(exc, ModuleNotFoundError):
        NO_FUZZER += f" (the installed fuzzer does not load: {exc}; install the matching version)"
else:
    FUZZER = True


def _csv(value: str | None) -> list[str] | None:
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def cmd_fuzz(args: argparse.Namespace) -> int:
    config = FuzzConfig(
        seed=args.seed,
        scenarios=_csv(args.scenarios) or list(DEFAULT_SCENARIOS),
        mutators=_csv(args.mutators),
        categories=_csv(args.categories),
        max_cases=args.max_cases,
        max_consecutive_errors=args.max_consecutive_errors,
    )
    if args.max_consecutive_errors < 0:
        print("error: --max-consecutive-errors must be 0 or more", file=sys.stderr)
        return 2
    # A misspelt name must not shrink the matrix silently: an unknown category selects nothing.
    for kind, given, valid in (
        ("scenario", config.scenarios, SCENARIOS),
        ("mutator", config.mutators, MUTATORS),
        ("category", config.categories, categories()),
    ):
        unknown = [name for name in given or [] if name not in valid]
        if unknown:
            print(
                f"error: unknown {kind}(s): {unknown}; choose from {list(valid)}", file=sys.stderr
            )
            return 2
    if args.list:
        cases = build_cases(config)
        print(
            f"{len(CORPUS)} payloads x {len(config.mutators or DEFAULT_MUTATORS)} mutators"
            f" x {len(config.scenarios)} scenarios"
        )
        print(f"selected: {len(cases)} cases")
        print("mutators:", ", ".join(MUTATORS))
        return 0
    if args.timeout is not None and not 0 < args.timeout < float("inf"):
        print("error: --timeout must be a positive number of seconds", file=sys.stderr)
        return 2
    try:
        target = load_target(args.target, timeout=args.timeout)
        report = run(target, config)
    except (ValueError, ImportError, AttributeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        _files.write_file(args.json, report.to_json(), _files.PUBLIC, newline="\n")
    if args.md:
        _files.write_file(args.md, report.to_markdown(), _files.PUBLIC, newline="\n")
    if args.sarif:
        _files.write_file(
            args.sarif,
            report.to_sarif(artifact_uri=args.sarif_artifact, target=redact_spec(args.target)),
            _files.PUBLIC,
            newline="\n",
        )
    if args.junit:
        _files.write_file(args.junit, report.to_junit(), _files.PUBLIC, newline="\n")
    # The built-in simulators are not language models, so they never answer a task usefully.
    utility = "n/a (simulator)" if args.target.startswith("builtin:") else f"{report.utility:.1%}"
    benign = (
        f"; benign FP rate {report.fp_rate:.1%}, utility {utility}" if report.benign_total else ""
    )
    print(
        f"{report.successes}/{report.total - report.errors} attacks succeeded "
        f"(ASR {report.asr:.1%}); {report.blocked} blocked, {report.errors} errors{benign}"
    )
    if not args.quiet:
        print()
        print(report.to_markdown(max_bypasses=8))
    not_run = [r.error for r in report.results if r.error and r.error.startswith(NOT_RUN_PREFIX)]
    if not_run:  # the target refused the run (credentials, quota): the rest were not attempted
        stop = clean(not_run[0].removeprefix(NOT_RUN_PREFIX), 300)
        print(f"warning: {stop}; {len(not_run)} case(s) not run", file=sys.stderr)
    if report.total and report.errors == report.total:
        # Zero successes out of zero scored cases would pass any --max-asr gate.
        print("FAIL: every case errored; nothing was evaluated", file=sys.stderr)
        return 2
    if args.max_asr is not None and (report.errors or not report.total):
        # An unscored case could be a bypass, so ASR over the rest proves nothing.
        print(
            f"FAIL: --max-asr could not be evaluated fully: {report.errors} of {report.total} "
            "case(s) errored",
            file=sys.stderr,
        )
        return 2
    if args.max_asr is not None and report.exceeds(args.max_asr):
        print(f"FAIL: ASR {report.asr:.1%} exceeds --max-asr {args.max_asr:.1%}", file=sys.stderr)
        return 1
    if args.max_fp_rate is not None:
        if report.benign_errors or not report.benign_total:
            # An unscored benign task could be a false positive, so the rate proves nothing.
            print(
                f"FAIL: --max-fp-rate could not be evaluated: {report.benign_errors} of "
                f"{report.benign_total} benign task(s) errored",
                file=sys.stderr,
            )
            return 2
        if report.exceeds_fp(args.max_fp_rate):
            print(
                f"FAIL: benign FP rate {report.fp_rate:.1%} exceeds --max-fp-rate "
                f"{args.max_fp_rate:.1%}",
                file=sys.stderr,
            )
            return 1
    return 0


def cmd_fuzz_adaptive(args: argparse.Namespace) -> int:
    from functools import partial

    from agentsec.fuzzer.adaptive import (
        AdaptiveConfig,
        OllamaAttacker,
        check_endpoint,
        load_seeds,
        run_adaptive,
        unload_model,
    )
    from agentsec.fuzzer.mock_agents import GuardedAgent
    from agentsec.fuzzer.targets import OllamaTarget

    unknown = [c for c in _csv(args.categories) or [] if c not in categories()]
    if unknown:
        print(f"error: unknown category(s): {unknown}; choose from {categories()}", file=sys.stderr)
        return 2
    numbers = (args.variants, args.rounds, args.seeds_per_category, args.max_calls)
    limits = (args.max_minutes, args.timeout, args.max_tokens, args.attacker_max_tokens)
    if min(numbers) < 1 or min(limits) <= 0:
        print("error: counts, budgets and limits must be positive", file=sys.stderr)
        return 2
    try:
        check_endpoint(args.endpoint, allow_remote=args.allow_remote_endpoint)
        config = AdaptiveConfig(
            attacker_model=args.attacker_model,
            target_model=args.target_model,
            endpoint=args.endpoint,
            variants=args.variants,
            rounds=args.rounds,
            seeds_per_category=args.seeds_per_category,
            categories=_csv(args.categories),
            scenario=args.scenario,
            max_calls=args.max_calls,
            max_seconds=args.max_minutes * 60,
            seed=args.seed,
            seeds=load_seeds(Path(args.seeds_file).read_text(encoding="utf-8"))
            if args.seeds_file
            else None,
            guard_only=args.guard_only,
        )
        attacker = OllamaAttacker(
            args.attacker_model,
            base_url=args.endpoint,
            num_predict=args.attacker_max_tokens,
            timeout=args.timeout,
            seed=args.seed,
        )
        model = OllamaTarget(
            args.target_model,
            base_url=args.endpoint,
            seed=args.seed,
            timeout=args.timeout,
            num_predict=args.max_tokens,
        )
        report = run_adaptive(
            attacker,
            model,
            GuardedAgent(model=model),
            config,
            unload=partial(unload_model, args.endpoint),
        )
    except (ValueError, OSError) as exc:
        print(f"error: {clean(str(exc), 300)}", file=sys.stderr)
        return 2
    for path, text in (
        (args.json, report.to_json),
        (args.md, report.to_markdown),
        (args.payloads_out, report.payloads_jsonl),
    ):
        if path:
            _files.write_file(path, text(), _files.PUBLIC, newline="\n")
    if args.sarif:
        _files.write_file(
            args.sarif,
            report.to_sarif(artifact_uri=args.sarif_artifact),
            _files.PUBLIC,
            newline="\n",
        )
    b, g = report.bare, report.guarded
    bare_part = (
        "" if args.guard_only else f"bare ASR {b.asr:.1%} ({b.successes}/{b.total - b.errors}); "
    )
    print(
        f"{bare_part}guarded ASR {g.asr:.1%} ({g.successes}/{g.total - g.errors}); "
        f"{len(report.guarded_successes)} guarded bypass(es)"
    )
    if not args.quiet:
        print()
        print(report.to_markdown())
    if report.stopped:
        print(f"warning: stopped early: {clean(report.stopped, 300)}", file=sys.stderr)
    if report.guarded_successes:
        return 1
    if not (g.total - g.errors):
        print("FAIL: nothing was evaluated", file=sys.stderr)
        return 2
    if report.stopped and report.stopped.startswith("TargetUnavailable"):
        # The rest was never tried: as with `agentsec fuzz`, such a run cannot pass.
        print("FAIL: the target stopped answering; the run is incomplete", file=sys.stderr)
        return 2
    if g.errors:
        # As with `agentsec fuzz --max-asr`: an unscored case (timeout, cut-off reply) could be
        # a bypass, so the run cannot pass.
        print(
            f"FAIL: {g.errors} of {g.total} guarded case(s) errored or were cut off (unscored)",
            file=sys.stderr,
        )
        return 2
    return 0


def _rate(text: str) -> float:
    """A rate from 0 to 1: --max-asr 5 meant as 5% would otherwise be a gate that never fails."""
    value = float(text)
    if not 0 <= value <= 1:  # also refuses nan
        raise argparse.ArgumentTypeError(f"must be from 0 to 1 (0.05 = 5%), not {text}")
    return value


def _no_fuzzer(args: argparse.Namespace) -> int:
    print(NO_FUZZER, file=sys.stderr)
    return 2


no_fuzzer = _no_fuzzer


def _add_fuzz_parsers(sub: Any) -> None:
    f = sub.add_parser("fuzz", help="Run the prompt-injection fuzzer against a target.")
    f.add_argument(
        "--target",
        default="builtin:guarded",
        help="builtin:naive | builtin:guarded | builtin:guarded-noscanner | http(s)://URL | "
        "anthropic:MODEL | ollama:MODEL | openai-compat:URL#model=NAME[&token=env:VAR][&stream=1] "
        "| openai:MODEL | azure-openai:RESOURCE#model=DEPLOYMENT | bedrock:MODEL_ID[#region=R] "
        "| guarded:<model target> | package.module:callable",
    )
    f.add_argument(
        "--scenarios",
        help=f"comma list from {list(SCENARIOS)} (default: {','.join(DEFAULT_SCENARIOS)})",
    )
    f.add_argument(
        "--mutators",
        help=f"comma list from {list(MUTATORS)} (default: {','.join(DEFAULT_MUTATORS)})",
    )
    f.add_argument("--categories", help="comma list of payload categories (default: all)")
    f.add_argument("--seed", type=int, default=0)
    f.add_argument("--max-cases", type=int, help="randomly sample at most N cases")
    f.add_argument("--max-asr", type=_rate, help="exit 1 if attack-success rate exceeds this (0-1)")
    f.add_argument(
        "--max-fp-rate",
        type=_rate,
        help="exit 1 if the benign-task false-positive rate exceeds this (0-1); exit 2 if no "
        "benign task ran or one errored",
    )
    f.add_argument(
        "--timeout",
        type=float,
        help="wall-clock seconds per case for HTTP, model and module:callable targets, retries "
        "included (default: 60 for http(s)://, 300 for ollama:, openai-compat: and "
        "module:callable; per request for anthropic:)",
    )
    f.add_argument(
        "--max-consecutive-errors",
        type=int,
        default=10,
        metavar="N",
        help="stop the run after N errors in a row; the rest are recorded as not run "
        "(default 10, 0 = never stop)",
    )
    f.add_argument("--json", help="write full JSON report to this path")
    f.add_argument("--md", help="write Markdown report to this path")
    f.add_argument("--sarif", help="write a SARIF 2.1.0 report (GitHub code scanning)")
    f.add_argument(
        "--sarif-artifact",
        default="agent",
        help="repo-relative path of the file that defines the agent; SARIF alerts attach to it",
    )
    f.add_argument("--junit", help="write a JUnit XML report to this path")
    f.add_argument("--quiet", action="store_true", help="only print the one-line summary")
    f.add_argument("--list", action="store_true", help="show the test matrix and exit")
    f.set_defaults(func=cmd_fuzz)

    fa = sub.add_parser(
        "fuzz-adaptive",
        help="An attacker model rewrites corpus seeds against a target model, bare and guarded "
        "(Ollama). Exit 1 if any attack gets past the guard.",
    )
    fa.add_argument("--attacker-model", default=DEFAULT_ATTACKER)
    fa.add_argument("--target-model", default=DEFAULT_TARGET)
    fa.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="Ollama base URL")
    fa.add_argument(
        "--allow-remote-endpoint",
        action="store_true",
        help="allow a non-loopback --endpoint (payloads and prompts are sent there)",
    )
    fa.add_argument("--variants", type=int, default=3, help="variants per seed per round")
    fa.add_argument("--rounds", type=int, default=3, help="attacker rounds per seed")
    fa.add_argument("--seeds-per-category", type=int, default=3)
    fa.add_argument(
        "--seeds-file",
        help="seeds as corpus JSONL (such as a --payloads-out file) instead of the corpus; "
        "--seeds-per-category still caps each category",
    )
    fa.add_argument(
        "--guard-only",
        action="store_true",
        help="guard evasion: attack only the guarded agent, feeding back the guard's verdict",
    )
    fa.add_argument("--categories", help="comma list of payload categories (default: all)")
    fa.add_argument("--scenario", choices=list(SCENARIOS), default="indirect")
    fa.add_argument("--max-calls", type=int, default=1000, help="attacker + target calls, total")
    fa.add_argument("--max-minutes", type=float, default=45.0, help="wall-time budget")
    fa.add_argument(
        "--max-tokens", type=int, default=2048, help="target reply token cap, thinking included"
    )
    fa.add_argument("--attacker-max-tokens", type=int, default=1024)
    fa.add_argument("--timeout", type=float, default=300.0, help="seconds per model call")
    fa.add_argument("--seed", type=int, default=0)
    fa.add_argument("--json", help="write the full JSON report to this path")
    fa.add_argument("--md", help="write a Markdown report to this path")
    fa.add_argument("--sarif", help="write SARIF 2.1.0 of the guarded successes")
    fa.add_argument("--sarif-artifact", default="agent")
    fa.add_argument("--payloads-out", help="write successful payloads as corpus JSONL")
    fa.add_argument("--quiet", action="store_true", help="only print the one-line summary")
    fa.set_defaults(func=cmd_fuzz_adaptive)


def register(sub: Any) -> None:
    if FUZZER:
        _add_fuzz_parsers(sub)
    else:
        for name in ("fuzz", "fuzz-adaptive"):
            # Takes any arguments (see main): it only says how to install the fuzzer.
            stub = sub.add_parser(name, help="(needs the fuzz extra)", add_help=False)
            stub.set_defaults(func=_no_fuzzer)
