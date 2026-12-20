"""Fail when a benchmark metric regresses by more than 15% against a baseline.

    python scripts/bench_gate.py BASELINE CURRENT [--threshold 0.15] [--normalize]

BASELINE and CURRENT are each one scripts/bench_latency.py output file or several, comma-separated
(``base1.json,base2.json,base3.json``). With several, every metric (p99 included) is the median
across the files, so one noisy sample on a shared runner cannot decide the gate; CI alternates the
base and the change for three rounds and passes all three files per side. A latency metric (``better: lower``) regresses
when it grows by more than the threshold; a throughput metric (``better: higher``) when it
falls by more than the threshold. A metric in the baseline but missing from the current run
fails too (a benchmark that silently stopped running is not a pass); a new metric is listed
and passes.

The 15% threshold is the owner-approved decision for agentsec 1.0 (recorded here and in
benchmarks/README.md); change it only with the owner's yes.

``--normalize`` scales the current numbers by the ratio of the two runs' ``calibration_us`` (a
fixed pure-Python loop), for comparing runs from different machines, such as the committed
benchmarks/baseline.json with a laptop. CI does not need it: it measures the base ref and the
change in the same job, on the same runner.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any

THRESHOLD = 0.15  # owner-approved: see the docstring


def merge(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Median of every metric (and of calibration_us) across runs of the same script.

    A metric must be in every run: one missing from some run is dropped, so the gate reports it
    missing from the merged result (a benchmark that stopped running is not a pass).
    """
    if len(results) == 1:
        return results[0]
    names = set.intersection(*(set(r["metrics"]) for r in results))
    metrics = {}
    for name in sorted(names):
        first = results[0]["metrics"][name]
        values = [float(r["metrics"][name]["value"]) for r in results]
        metrics[name] = {**first, "value": statistics.median(values)}
    calibration = statistics.median(float(r["calibration_us"]) for r in results)
    return {"calibration_us": calibration, "metrics": metrics}


def load(spec: str) -> dict[str, Any]:
    """One result file, or the merge of comma-separated ones."""
    return merge([json.loads(Path(p).read_text(encoding="utf-8")) for p in spec.split(",") if p])


def compare(
    baseline: dict[str, Any],
    current: dict[str, Any],
    threshold: float = THRESHOLD,
    normalize: bool = False,
) -> tuple[list[str], list[str]]:
    """Return (failures, report lines)."""
    scale = 1.0
    if normalize:
        scale = float(baseline["calibration_us"]) / float(current["calibration_us"])
    failures: list[str] = []
    lines: list[str] = []
    base_metrics: dict[str, Any] = baseline["metrics"]
    cur_metrics: dict[str, Any] = current["metrics"]
    for name, base in base_metrics.items():
        if name not in cur_metrics:
            failures.append(f"{name}: missing from the current run")
            continue
        lower = base["better"] == "lower"
        b = float(base["value"])
        # A slower machine (larger calibration) makes latency larger and throughput smaller.
        c = float(cur_metrics[name]["value"]) * (scale if lower else 1 / scale)
        if b <= 0:
            failures.append(f"{name}: baseline value {b} is not positive")
            continue
        change = (c - b) / b
        worse = change > threshold if lower else change < -threshold
        lines.append(f"{'FAIL' if worse else 'ok  '} {name}: {b:,.1f} -> {c:,.1f} ({change:+.1%})")
        if worse:
            failures.append(f"{name} regressed {change:+.1%} (limit {threshold:.0%})")
    for name in cur_metrics.keys() - base_metrics.keys():
        lines.append(f"new  {name}: {float(cur_metrics[name]['value']):,.1f}")
    return failures, lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("baseline")
    parser.add_argument("current")
    parser.add_argument("--threshold", type=float, default=THRESHOLD)
    parser.add_argument("--normalize", action="store_true", help="scale by calibration_us")
    args = parser.parse_args(argv)
    baseline = load(args.baseline)
    current = load(args.current)
    failures, lines = compare(baseline, current, args.threshold, args.normalize)
    print("\n".join(lines))
    if failures:
        print("\nBenchmark gate failed:\n  " + "\n  ".join(failures), file=sys.stderr)
        return 1
    print(f"\nBenchmark gate passed (limit {args.threshold:.0%}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
