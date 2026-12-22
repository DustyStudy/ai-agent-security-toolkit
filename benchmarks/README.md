# Benchmarks

`scripts/bench_latency.py` measures p50/p99 latency and throughput under load for three paths:

| Metric prefix | What runs | Load |
|---|---|---|
| `library.toolguard_evaluate` | `ToolGuard.evaluate` on an allowed call, in process | 1 thread |
| `library.injection_scan_1kb` | `InjectionScanner.scan` on 1 KB of benign text, in process | 1 thread |
| `pdp.check_tool_call` | `agentsec pdp serve` (subprocess), `POST /v1/check/tool-call`, one request per connection | 4 client threads |
| `gateway.chat_completion` | `agentsec serve` (subprocess) in front of a stub OpenAI upstream, `POST /v1/chat/completions`, keep-alive | 4 client threads |

Everything stays on loopback; no model is called. Each metric is the median over 5 rounds of 3 s.

```bash
pip install --require-hashes -r requirements/requirements-gateway.txt
PYTHONPATH=src python scripts/bench_latency.py --json bench.json
python scripts/bench_gate.py benchmarks/baseline.json bench.json --normalize
```

## The gate: 15%

`scripts/bench_gate.py` fails when any metric is more than **15%** worse than the baseline:
latency (`*_us`) more than 15% higher, or throughput (`*_ops_s`) more than 15% lower. A metric
missing from the current run fails too. 15% is the owner-approved decision for agentsec 1.0; it
is also recorded in the script's docstring and its `THRESHOLD` constant, which
`tests/test_bench_gate.py` pins.

## How runs are compared

Absolute numbers depend on the machine, so the gate never compares across machines unscaled:

* **CI** (`.github/workflows/bench.yml`, on pull requests): the base ref and the change are both
  measured in the same job on the same runner, with the change's benchmark script, alternating
  base, change, base, change, base, change (three rounds). The gate compares the median of each
  metric (p99 included) per side, so a load change on the shared runner between two runs cannot
  decide it. The limit is still 15% on every metric. To pass several files, comma-separate them:
  `bench_gate.py base-1.json,base-2.json,base-3.json head-1.json,head-2.json,head-3.json`.
  When `src/`, the gateway lock and the two benchmark scripts all match the base ref, the job
  skips measuring and passes: both sides would run the same code, so any difference is noise.
* **Locally against `baseline.json`**: pass `--normalize`. Every result carries `calibration_us`,
  the time of a fixed pure-Python loop; the gate scales the current latencies by
  `baseline.calibration_us / current.calibration_us` (and throughput by the inverse). This is a
  rough correction for CPU speed only; OS and network-stack differences remain, so treat a
  normalized failure as a prompt to compare against the base ref on the same machine.

## baseline.json

Measured with agentsec 0.26.0 on Python 3.12 in a Linux container (`python:3.12-slim`, 4 CPUs,
Docker on WSL2), the closest local match to a hosted `ubuntu-latest` runner. Re-measure it when a
deliberate change moves the numbers, in the same kind of environment:

```bash
docker run --rm --cpus 4 -v "$PWD:/w:ro" -v "$PWD/benchmarks:/out" python:3.12-slim sh -c \
  "pip install -q --require-hashes -r /w/requirements/requirements-gateway.txt && cd /tmp && \
   PYTHONPATH=/w/src python /w/scripts/bench_latency.py --json /out/baseline.json"
```

Do not measure the PDP on Windows for a baseline: its state lock (`msvcrt.locking`) retries once
a second under contention, so p99 there is about 2 s and says nothing about Linux deployments.
