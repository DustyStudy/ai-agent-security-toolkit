"""Latency (p50/p99) and throughput under load for the library, the PDP and the gateway.

    python scripts/bench_latency.py --json bench.json            # full run, about 1-2 minutes
    python scripts/bench_latency.py --json bench.json --quick    # smoke run
    python scripts/bench_gate.py benchmarks/baseline.json bench.json

Three paths, each called in a closed loop for a fixed time per round:

* library: ``ToolGuard.evaluate`` and ``InjectionScanner.scan`` (1 KB) in this process, from one
  thread (more threads would only time the GIL's switch interval);
* pdp (``--threads`` clients): ``agentsec pdp serve`` in a subprocess,
  ``POST /v1/check/tool-call`` over loopback HTTP;
* gateway (``--threads`` clients): ``agentsec serve`` in a subprocess in front of a stub OpenAI
  upstream (a thread in this process), ``POST /v1/chat/completions`` over loopback HTTP.

Nothing leaves loopback and no model is called. Each metric is the median over ``--rounds``
rounds, which damps one noisy round. ``calibration_us`` times a fixed pure-Python loop so a
result can be compared with one taken on a different machine (bench_gate.py --normalize); the
CI gate instead measures the base ref and the change in the same job, which needs no scaling.
"""

from __future__ import annotations

import argparse
import http.client
import itertools
import json
import os
import platform
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

from agentsec import __version__
from agentsec.middleware import InjectionScanner
from agentsec.sandbox import Policy, ToolGuard
from agentsec.types import ToolCall

SCHEMA = 1
BENIGN = (
    "Quarterly operations review: revenue grew in the second half, support tickets fell, and "
    "the migration to the new billing platform finished on schedule. "
)
POLICY = """\
version: 2
taint: {enabled: true, action: deny}
# A plain bearer token is one PDP session per caller (1.0), so lift the session call cap and
# the 120/min rate limit the secure defaults add: a benchmark times the PDP, not throttling.
# null keeps 0.26.0 parsing this policy too.
max_total_calls: null
rate_limit: null
tools:
  search_docs:
    args:
      query: {type: string, required: true, max_length: 200}
"""
TOKEN = "bench-" + "x" * 40  # noqa: S105 - a throwaway loopback token, not a secret
CLI = "import sys; from agentsec.cli import main; sys.exit(main(sys.argv[1:]))"
COMPLETION = json.dumps(
    {
        "id": "chatcmpl-bench",
        "object": "chat.completion",
        "created": 0,
        "model": "bench",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": BENIGN},
                "finish_reason": "stop",
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
    }
).encode()


def calibrate() -> float:
    """Microseconds for a fixed pure-Python workload (string, dict and int work), best of 5."""

    def work() -> int:
        seen: dict[str, int] = {}
        total = 0
        for i in range(20_000):
            key = f"k{i % 997}"
            seen[key] = seen.get(key, 0) + i
            total += len(key) * (i & 7)
        return total + len(seen)

    best = float("inf")
    for _ in range(5):
        start = time.perf_counter_ns()
        work()
        best = min(best, (time.perf_counter_ns() - start) / 1000)
    return best


def load(fn: Callable[[], object], threads: int, seconds: float) -> tuple[list[float], float]:
    """Run ``fn`` from ``threads`` threads for ``seconds``: (latencies in us, ops per second)."""
    samples: list[list[float]] = [[] for _ in range(threads)]
    errors: list[BaseException] = []
    stop = threading.Event()
    barrier = threading.Barrier(threads + 1)

    def worker(out: list[float]) -> None:
        barrier.wait()
        try:
            while not stop.is_set():
                start = time.perf_counter_ns()
                fn()
                out.append((time.perf_counter_ns() - start) / 1000)
        except BaseException as e:  # noqa: BLE001 - reported below, so a broken path fails loudly
            errors.append(e)
            stop.set()

    pool = [threading.Thread(target=worker, args=(s,), daemon=True) for s in samples]
    for t in pool:
        t.start()
    barrier.wait()
    start = time.perf_counter()
    time.sleep(seconds)
    stop.set()
    for t in pool:
        t.join()
    elapsed = time.perf_counter() - start
    if errors:
        raise RuntimeError(f"benchmark call failed: {errors[0]!r}") from errors[0]
    flat = [x for s in samples for x in s]
    return flat, len(flat) / elapsed


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def measure(
    name: str, fn: Callable[[], object], threads: int, seconds: float, rounds: int
) -> dict[str, dict[str, object]]:
    fn()  # warm up caches and connections before timing
    p50s, p99s, rates = [], [], []
    for _ in range(rounds):
        lat, rate = load(fn, threads, seconds)
        p50s.append(percentile(lat, 0.50))
        p99s.append(percentile(lat, 0.99))
        rates.append(rate)
    return {
        f"{name}.p50_us": {"value": statistics.median(p50s), "better": "lower"},
        f"{name}.p99_us": {"value": statistics.median(p99s), "better": "lower"},
        f"{name}.throughput_ops_s": {"value": statistics.median(rates), "better": "higher"},
    }


def _wait_healthy(port: int, proc: subprocess.Popen[bytes], log: Path) -> None:
    host = "127.0.0.1"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early: {log.read_text(errors='replace')[-2000:]}")
        try:
            conn = http.client.HTTPConnection(host, port, timeout=2)
            conn.request("GET", "/healthz", headers={"Host": host})
            if conn.getresponse().status == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError("server did not become healthy within 30 s")


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _spawn(
    args: list[str], cwd: Path, extra_env: dict[str, str] | None = None
) -> tuple[subprocess.Popen[bytes], Path]:
    env = dict(os.environ) | (extra_env or {})
    src = str(Path(__file__).resolve().parent.parent / "src")
    env["PYTHONPATH"] = os.pathsep.join(p for p in (src, env.get("PYTHONPATH", "")) if p)
    # Logs go to a file: an unread pipe fills up and stalls the server's per-request log line.
    log = cwd / "server.log"
    with log.open("wb") as out:
        proc = subprocess.Popen(  # noqa: S603 - our own interpreter and CLI
            [sys.executable, "-c", CLI, *args], cwd=cwd, env=env, stdout=out, stderr=out
        )
    return proc, log


def _stop(proc: subprocess.Popen[bytes]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def bench_library(threads: int, seconds: float, rounds: int) -> dict[str, dict[str, object]]:
    guard = ToolGuard(Policy.from_dict(yaml.safe_load(POLICY)))  # 0.26.0 has no agentsec.policy
    call = ToolCall("search_docs", {"query": "Q3 revenue"})
    scanner = InjectionScanner()
    text = (BENIGN * 8)[:1000]
    out = measure(
        "library.toolguard_evaluate", lambda: guard.evaluate(call), threads, seconds, rounds
    )
    out |= measure(
        "library.injection_scan_1kb", lambda: scanner.scan(text), threads, seconds, rounds
    )
    return out


def bench_pdp(tmp: Path, threads: int, seconds: float, rounds: int) -> dict[str, dict[str, object]]:
    (tmp / "policy.yaml").write_text(POLICY, encoding="utf-8")
    # One caller per client thread, as separate agents are: since 1.0 a bearer token is one
    # session, so threads sharing a token would time one session's queue, not the PDP.
    tokens = [f"{TOKEN}{i}" for i in range(threads)]
    (tmp / "pdp.tokens").write_text(
        "".join(f"bench{i} {t}\n" for i, t in enumerate(tokens)), encoding="utf-8"
    )
    port = _free_port()
    proc, log = _spawn(
        [
            "pdp", "serve", "--policy", "policy.yaml", "--state-dir", "pdp-state",
            "--tokens-file", "pdp.tokens", "--port", str(port),
            "--max-concurrent", str(max(64, threads * 2)),
        ],
        tmp,
    )  # fmt: skip
    try:
        _wait_healthy(port, proc, log)
        clients = itertools.count()
        local = threading.local()
        calls = [itertools.count() for _ in tokens]  # per client, across rounds

        def call() -> None:
            if not hasattr(local, "client"):
                local.client = next(clients) % threads  # distinct within a round
            # 0.26.0 keys state on session_id and its per-session file grows with every call,
            # so a short session per 20 calls keeps base from timing that growth.
            body = json.dumps(
                {
                    "tool": "search_docs",
                    "arguments": {"query": "Q3 revenue"},
                    "session_id": f"bench-{local.client}-{next(calls[local.client]) // 20}",
                }
            )
            headers = {
                "Authorization": f"Bearer {tokens[local.client]}",
                "Content-Type": "application/json",
            }
            # The PDP serves one request per connection, as real clients see it.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("POST", "/v1/check/tool-call", body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
            if resp.status != 200 or b'"allow"' not in data:
                raise RuntimeError(f"PDP answered {resp.status}: {data[:200]!r}")

        return measure("pdp.check_tool_call", call, threads, seconds, rounds)
    finally:
        _stop(proc)


class _Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802 - http.server's name
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(COMPLETION)))
        self.end_headers()
        self.wfile.write(COMPLETION)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - base signature
        pass


def bench_gateway(
    tmp: Path, threads: int, seconds: float, rounds: int
) -> dict[str, dict[str, object]]:
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    upstream.daemon_threads = True
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    port = _free_port()
    (tmp / "policy.yaml").write_text(POLICY, encoding="utf-8")
    (tmp / "gateway.yaml").write_text(
        f"listen: {{host: 127.0.0.1, port: {port}}}\n"
        # 1.0 refuses header mode without a secret; 0.26.0 reads this form too.
        "identity: {mode: header, header_secret: env:AGENTSEC_BENCH_PROXY_SECRET}\n"
        "policy: policy.yaml\n"
        f"upstreams: {{bench: {{url: 'http://127.0.0.1:{upstream.server_port}/v1', model: bench}}}}\n"
        "audit: {file: audit.jsonl}\n"
        # The default 60 requests a minute per user would cap the load, not measure it.
        "limits: {requests_per_min: 100000000, concurrent_requests: 1024}\n",
        encoding="utf-8",
    )
    secret = secrets.token_hex(32)  # throwaway, per run
    proc, log = _spawn(
        ["serve", "--config", "gateway.yaml"], tmp, {"AGENTSEC_BENCH_PROXY_SECRET": secret}
    )
    local = threading.local()
    try:
        _wait_healthy(port, proc, log)
        body = json.dumps({"model": "bench", "messages": [{"role": "user", "content": BENIGN * 4}]})
        headers = {
            "Host": "127.0.0.1",
            "Content-Type": "application/json",
            "X-Auth-Request-User": "bench-user",
            "X-Agentsec-Proxy-Secret": secret,
        }

        def call() -> None:
            conn = getattr(local, "conn", None)
            if conn is None:  # one keep-alive connection per client thread
                conn = local.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("POST", "/v1/chat/completions", body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"gateway answered {resp.status}: {data[:300]!r}")

        return measure("gateway.chat_completion", call, threads, seconds, rounds)
    finally:
        _stop(proc)
        upstream.shutdown()
        upstream.server_close()


def run(threads: int, seconds: float, rounds: int, paths: list[str]) -> dict[str, object]:
    metrics: dict[str, dict[str, object]] = {}
    if "library" in paths:
        metrics |= bench_library(1, seconds, rounds)
    for name, fn in (("pdp", bench_pdp), ("gateway", bench_gateway)):
        if name in paths:
            # ignore_cleanup_errors: on Windows a stopped PDP may still hold its db
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
                metrics |= fn(Path(tmp), threads, seconds, rounds)
    return {
        "schema": SCHEMA,
        "environment": (
            f"agentsec {__version__}, Python {sys.version.split()[0]}, {platform.platform()}, "
            f"{os.cpu_count()} CPUs"
        ),
        "settings": {"threads": threads, "seconds": seconds, "rounds": rounds},
        "calibration_us": calibrate(),
        "metrics": metrics,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", help="write the results to this path")
    parser.add_argument("--threads", type=int, default=4, help="client threads (default 4)")
    parser.add_argument("--seconds", type=float, default=3.0, help="per round (default 3)")
    parser.add_argument("--rounds", type=int, default=5, help="median over rounds (default 5)")
    parser.add_argument("--quick", action="store_true", help="1 round of 0.5 s: a smoke run")
    parser.add_argument(
        "--paths", default="library,pdp,gateway", help="comma list (default: all three)"
    )
    args = parser.parse_args(argv)
    if args.quick:
        args.seconds, args.rounds = 0.5, 1
    result = run(args.threads, args.seconds, args.rounds, args.paths.split(","))
    print(f"Measured on: {result['environment']}\n")
    print("| Metric | value |")
    print("|---|---:|")
    for name, m in result["metrics"].items():  # type: ignore[attr-defined]
        print(f"| {name} | {m['value']:,.1f} |")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
