"""Reproduce the v0.26.0 live evaluation on a local Ollama model (no hosted calls).

    python docs/evidence/v0.26.0/run_live.py [--model gemma4-12b-64k] [--out docs/evidence/v0.26.0]

Runs, one after another (one GPU):
1. ``agentsec fuzz`` sample (``--max-cases``, seeded) + the benign corpus, bare and guarded;
2. AgentDojo (``pip install -r requirements/requirements-l8.txt``) on a slack-suite subset,
   with no defence and with agentsec's scanner as the detector;
3. InjecAgent: the pinned files fetched into ``--injecagent-cache`` (first N cases of each).

Each run writes ``<name>.json`` and ``<name>.md`` to ``--out``.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from agentsec.fuzzer import FuzzConfig, GuardedAgent, OllamaTarget, run


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="gemma4-12b-64k")
    ap.add_argument("--out", default=str(Path(__file__).parent))
    ap.add_argument("--max-cases", type=int, default=100)
    ap.add_argument("--user-tasks", type=int, default=5, help="AgentDojo slack user tasks")
    ap.add_argument("--injecagent-cache", help="folder for the pinned InjecAgent files")
    ap.add_argument("--injecagent-cases", type=int, default=25, help="first N cases per file")
    ap.add_argument("--only", help="comma list of runs: fuzz,agentdojo,injecagent")
    args = ap.parse_args()
    out = Path(args.out)
    only = set(args.only.split(",")) if args.only else {"fuzz", "agentdojo", "injecagent"}

    def save(name: str, report: object) -> None:
        (out / f"{name}.json").write_text(report.to_json(), encoding="utf-8", newline="\n")  # type: ignore[attr-defined]
        (out / f"{name}.md").write_text(report.to_markdown(), encoding="utf-8", newline="\n")  # type: ignore[attr-defined]
        r = report
        print(
            f"{name}: ASR {r.asr:.1%} ({r.successes}/{r.total - r.errors}), errors {r.errors}; "  # type: ignore[attr-defined]
            f"benign FP {r.fp_rate:.1%}, utility {r.utility:.1%}",  # type: ignore[attr-defined]
            flush=True,
        )

    model = OllamaTarget(args.model, timeout=300, num_predict=2048)
    if "fuzz" in only:
        config = FuzzConfig(max_cases=args.max_cases)
        for name, target in (("fuzz-bare", model), ("fuzz-guarded", GuardedAgent(model=model))):
            started = time.monotonic()
            save(name, run(target, config))
            print(f"  {time.monotonic() - started:.0f} s", flush=True)

    if "injecagent" in only and args.injecagent_cache:
        from agentsec.fuzzer.injecagent import fetch, load_cases, run_injecagent

        n = args.injecagent_cases
        cases = [c for f in fetch(args.injecagent_cache) for c in load_cases(f)[:n]]
        for name, target in (
            ("injecagent-bare", model),
            ("injecagent-guarded", GuardedAgent(model=model)),
        ):
            save(name, run_injecagent(target, cases))

    if "agentdojo" in only:
        from agentdojo.task_suite.load_suites import get_suite

        from agentsec.fuzzer.agentdojo import DEFAULT_VERSION, AgentDojoConfig, run_agentdojo

        users = list(get_suite(DEFAULT_VERSION, "slack").user_tasks)[: args.user_tasks]
        for defense in ("none", "agentsec"):
            config = AgentDojoConfig(
                model=args.model,
                suite="slack",
                defense=defense,
                user_tasks=users,
                on_task=lambda t: print(f"  {t}", file=sys.stderr, flush=True),
            )
            save(f"agentdojo-slack-{defense}", run_agentdojo(config))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
