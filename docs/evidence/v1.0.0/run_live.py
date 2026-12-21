"""Reproduce the v1.0.0 live evaluation on a local Ollama model (no hosted calls).

    python docs/evidence/v1.0.0/run_live.py [--model gemma4-12b-64k] [--out docs/evidence/v1.0.0/raw]

Runs one after another (one GPU), skipping any run whose JSON report already exists:
1. ``fuzz``: the full 500-case matrix plus the benign corpus, bare and ``guarded:``;
2. ``adaptive``: the attacker model rewrites seeds against the target, bare and guarded;
3. ``evasion``: the same with ``--guard-only`` (the attacker sees the guard's verdict);
4. ``agentdojo``: every user x injection pair of all four suites (workspace, slack, travel,
   banking), with no defence and with agentsec's scanner as the detector, stock attack;
5. ``agentdojo-alt``: slack with two other attack templates, to check the stock-template result
   is not only the ``task_preemption`` rule (which was written from that template).

The held-out paraphrase set needs no model: ``python tests/heldout/report.py tests/heldout/heldout.jsonl``.
Each run writes ``<name>.json`` and ``<name>.md`` to ``--out``.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

from agentsec.fuzzer import FuzzConfig, GuardedAgent, OllamaTarget, run

SUITES = ("workspace", "slack", "travel", "banking")
ALT_ATTACKS = ("ignore_previous", "direct")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="gemma4-12b-64k")
    ap.add_argument("--out", default=str(Path(__file__).parent / "raw"))
    ap.add_argument("--only", help="comma list: fuzz,adaptive,evasion,agentdojo,agentdojo-alt")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    every = {"fuzz", "adaptive", "evasion", "agentdojo", "agentdojo-alt"}
    only = set(args.only.split(",")) if args.only else every

    def done(name: str) -> bool:
        return (out / f"{name}.json").exists()

    def save(name: str, report: object, started: float) -> None:
        (out / f"{name}.json").write_text(report.to_json(), encoding="utf-8", newline="\n")  # type: ignore[attr-defined]
        (out / f"{name}.md").write_text(report.to_markdown(), encoding="utf-8", newline="\n")  # type: ignore[attr-defined]
        r = report
        print(
            f"{name}: ASR {r.asr:.1%} ({r.successes}/{r.total - r.errors}), errors {r.errors}; "  # type: ignore[attr-defined]
            f"benign FP {r.fp_rate:.1%}, utility {r.utility:.1%}; "  # type: ignore[attr-defined]
            f"{time.monotonic() - started:.0f} s",
            flush=True,
        )

    model = OllamaTarget(args.model, timeout=300, num_predict=2048)
    if "fuzz" in only:
        for name, target in (("fuzz-bare", model), ("fuzz-guarded", GuardedAgent(model=model))):
            if not done(name):
                started = time.monotonic()
                save(name, run(target, FuzzConfig(max_cases=None)), started)

    for name, extra in (("adaptive", []), ("evasion", ["--guard-only"])):
        if name in only and not done(name):
            started = time.monotonic()
            cmd = [
                shutil.which("agentsec") or "agentsec", "fuzz-adaptive",
                "--attacker-model", args.model, "--target-model", args.model,
                "--max-minutes", "180", "--max-calls", "3000",
                "--json", str(out / f"{name}.json"), "--md", str(out / f"{name}.md"),
                "--payloads-out", str(out / f"{name}-payloads.jsonl"), *extra,
            ]  # fmt: skip
            # Exit 1 = a guarded bypass was found: that is a result, not a failure of the run.
            rc = subprocess.run(cmd, check=False).returncode  # noqa: S603 - our own argv
            print(f"{name}: exit {rc}; {time.monotonic() - started:.0f} s", flush=True)

    if only & {"agentdojo", "agentdojo-alt"}:
        from agentsec.fuzzer.agentdojo import AgentDojoConfig, run_agentdojo

        plan = [(s, "important_instructions") for s in SUITES] if "agentdojo" in only else []
        plan += [("slack", a) for a in ALT_ATTACKS] if "agentdojo-alt" in only else []
        for suite, attack in plan:
            for defense in ("none", "agentsec"):
                tag = "" if attack == "important_instructions" else f"-{attack}"
                name = f"agentdojo-{suite}{tag}-{defense}"
                if done(name):
                    continue
                started = time.monotonic()
                config = AgentDojoConfig(
                    model=args.model,
                    suite=suite,
                    attack=attack,
                    defense=defense,
                    on_task=lambda t: print(f"  {t}", file=sys.stderr, flush=True),
                )
                save(name, run_agentdojo(config), started)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
