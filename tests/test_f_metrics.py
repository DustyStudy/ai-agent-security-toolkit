"""Lane F: Prometheus text metrics for the library path and OTel metrics beside spans."""

from __future__ import annotations

import contextlib
import re
import sys
import types

from agentsec import metrics
from agentsec.middleware.otel import OtelSink
from agentsec.sandbox import Policy, ToolGuard
from agentsec.types import ToolCall

LINE = re.compile(r"^(agentsec_\w+)(\{[^}]*\})? (\S+)$")


def sample(text: str, name: str, **labels: str) -> float | None:
    """Sum of every series matching the labels (other labels, e.g. reason_code, may vary)."""
    total = None
    for line in text.splitlines():
        m = LINE.match(line)
        if m and m.group(1) == name:
            got = dict(re.findall(r'(\w+)="([^"]*)"', m.group(2) or ""))
            if all(got.get(k) == v for k, v in labels.items()):
                total = (total or 0.0) + float(m.group(3))
    return total


def test_record_and_render_prometheus_text() -> None:
    reg = metrics.Registry()
    reg.record_decision("pdp", "block", "tool.undeclared", 0.004)
    reg.record_decision("pdp", "block", "tool.undeclared", 0.2)
    out = reg.render()
    assert "# TYPE agentsec_decisions_total counter" in out
    assert sample(out, "agentsec_decisions_total", surface="pdp", action="block") == 2
    assert sample(out, "agentsec_decision_seconds_count", surface="pdp") == 2
    assert sample(out, "agentsec_decision_seconds_bucket", surface="pdp", le="0.005") == 1
    assert sample(out, "agentsec_decision_seconds_bucket", surface="pdp", le="+Inf") == 2


def test_labels_stay_bounded() -> None:
    reg = metrics.Registry()
    for i in range(500):  # attacker-chosen strings must not mint series
        reg.record_decision("pdp", f"act{i}", f'evil"\n{i}', 0.001)
        reg.record_decision(f"surf{i}", "allow", None, 0.001)
    out = reg.render()
    assert len([ln for ln in out.splitlines() if ln.startswith("agentsec_decisions_total{")]) <= 4
    assert "evil" not in out and "\n\n" not in out


def test_toolguard_records_decisions() -> None:
    before = metrics.REGISTRY.render()
    g = ToolGuard(Policy.from_dict({"tools": {"echo": {}}}))
    g.authorize(ToolCall(name="echo", arguments={}))
    with contextlib.suppress(PermissionError):
        g.authorize(ToolCall(name="nope", arguments={}))
    after = metrics.REGISTRY.render()
    for action in ("allow", "block"):
        b = sample(before, "agentsec_decisions_total", surface="toolguard", action=action) or 0
        a = sample(after, "agentsec_decisions_total", surface="toolguard", action=action)
        assert a is not None and a >= b + (1 if action == "block" else 0)


class FakeCounter:
    def __init__(self) -> None:
        self.adds: list[tuple[int, dict]] = []

    def add(self, amount, attributes=None):
        self.adds.append((amount, dict(attributes or {})))


class FakeMeter:
    def __init__(self) -> None:
        self.counter = FakeCounter()

    def create_counter(self, name, **kw):
        assert name == "agentsec.decisions"
        return self.counter


class FakeSpan:
    def set_status(self, *a): ...
    def end(self, **kw): ...


class FakeTracer:
    def start_span(self, *a, **kw):
        return FakeSpan()


def test_otel_sink_counts_decisions_next_to_spans(monkeypatch) -> None:
    # A stand-in for opentelemetry-api, so this runs where the optional extra is absent.
    trace = types.SimpleNamespace(
        SpanKind=types.SimpleNamespace(INTERNAL=1),
        Status=lambda code, msg: (code, msg),
        StatusCode=types.SimpleNamespace(ERROR=2),
    )
    pkg = types.ModuleType("opentelemetry")
    pkg.trace, pkg.metrics = trace, types.SimpleNamespace()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "opentelemetry", pkg)
    meter = FakeMeter()
    sink = OtelSink(tracer=FakeTracer(), meter=meter)
    sink.write({"event": "tool_decision", "ts": "2026-12-20T00:00:00+00:00", "tool": "echo"})
    sink.write({"event": "pdp_decision", "action": "block", "reason_code": "tool.undeclared"})
    assert any(a[1].get("agentsec.action") == "block" for a in meter.counter.adds)
    assert all(
        set(a[1]) <= {"agentsec.action", "agentsec.reason_code", "agentsec.event"}
        for a in meter.counter.adds
    )
