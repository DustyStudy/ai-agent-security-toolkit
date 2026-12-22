"""scripts/bench_gate.py: the 15% regression gate."""

from __future__ import annotations

import json

from scripts.bench_gate import THRESHOLD, compare, load, main, merge


def run(metrics, calibration=100.0):
    return {
        "calibration_us": calibration,
        "metrics": {
            name: {"value": value, "better": "higher" if name.endswith("ops_s") else "lower"}
            for name, value in metrics.items()
        },
    }


BASE = run({"a.p50_us": 100.0, "a.throughput_ops_s": 1000.0})


def test_threshold_is_the_owner_decision():
    assert THRESHOLD == 0.15


def test_within_limit_passes():
    failures, _ = compare(BASE, run({"a.p50_us": 114.0, "a.throughput_ops_s": 860.0}))
    assert failures == []


def test_latency_growth_over_limit_fails():
    failures, _ = compare(BASE, run({"a.p50_us": 116.0, "a.throughput_ops_s": 1000.0}))
    assert len(failures) == 1 and failures[0].startswith("a.p50_us")


def test_throughput_drop_over_limit_fails():
    failures, _ = compare(BASE, run({"a.p50_us": 100.0, "a.throughput_ops_s": 840.0}))
    assert len(failures) == 1 and failures[0].startswith("a.throughput_ops_s")


def test_improvements_pass():
    assert compare(BASE, run({"a.p50_us": 10.0, "a.throughput_ops_s": 9000.0}))[0] == []


def test_missing_metric_fails_and_new_metric_passes():
    failures, lines = compare(BASE, run({"a.p50_us": 100.0, "b.p50_us": 5.0}))
    assert failures == ["a.throughput_ops_s: missing from the current run"]
    assert any(line.startswith("new  b.p50_us") for line in lines)


def test_normalize_scales_by_calibration():
    # Twice as slow a machine: double latency and half throughput are no regression.
    slow = run({"a.p50_us": 200.0, "a.throughput_ops_s": 500.0}, calibration=200.0)
    assert compare(BASE, slow)[0] != []
    assert compare(BASE, slow, normalize=True)[0] == []


def test_main_exit_codes(tmp_path):
    base = tmp_path / "base.json"
    good = tmp_path / "good.json"
    bad = tmp_path / "bad.json"
    base.write_text(json.dumps(BASE))
    good.write_text(json.dumps(BASE))
    bad.write_text(json.dumps(run({"a.p50_us": 200.0, "a.throughput_ops_s": 1000.0})))
    assert main([str(base), str(good)]) == 0
    assert main([str(base), str(bad)]) == 1


def test_merge_takes_the_median_of_every_metric():
    runs = [
        run({"a.p50_us": 100.0, "a.throughput_ops_s": 1000.0}, calibration=90.0),
        run({"a.p50_us": 500.0, "a.throughput_ops_s": 200.0}, calibration=110.0),  # one noisy round
        run({"a.p50_us": 104.0, "a.throughput_ops_s": 990.0}, calibration=100.0),
    ]
    merged = merge(runs)
    assert merged["metrics"]["a.p50_us"] == {"value": 104.0, "better": "lower"}
    assert merged["metrics"]["a.throughput_ops_s"]["value"] == 990.0
    assert merged["calibration_us"] == 100.0
    assert merge(runs[:1]) is runs[0]


def test_merge_drops_a_metric_missing_from_any_round():
    merged = merge([run({"a.p50_us": 1.0, "b.p50_us": 2.0}), run({"a.p50_us": 1.0})])
    assert set(merged["metrics"]) == {"a.p50_us"}


def test_one_noisy_round_does_not_fail_but_a_real_regression_does(tmp_path):
    def write(name, p99):
        path = tmp_path / name
        path.write_text(json.dumps(run({"a.p99_us": p99})))
        return str(path)

    base = ",".join(write(f"b{i}.json", 100.0) for i in range(3))
    noisy = ",".join(write(f"n{i}.json", v) for i, v in enumerate((100.0, 300.0, 102.0)))
    slow = ",".join(write(f"s{i}.json", v) for i, v in enumerate((130.0, 125.0, 300.0)))
    assert load(noisy)["metrics"]["a.p99_us"]["value"] == 102.0
    assert main([base, noisy]) == 0
    assert main([base, slow]) == 1  # median 130: +30%, still gated
