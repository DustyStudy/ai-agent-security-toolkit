"""Prometheus text metrics for the library path, the PDP and the LiteLLM guardrail.

No dependency: the registry renders the Prometheus text format itself (as the gateway's
``/metrics`` does). Every label value comes from a fixed set or a bounded reason-code list,
never from a request, so a client cannot mint series.

* ``agentsec_decisions_total{surface,action,reason_code}``
* ``agentsec_decision_seconds{surface}``: histogram of decision latency
* ``agentsec_audit_anchor_failures_total``: audit checkpoints an anchor did not take
* ``agentsec_audit_storage_low``: audit files running out of room (disk or total limit)

``surface`` is one of :data:`SURFACES`, ``action`` one of :data:`ACTIONS`. A ``reason_code``
is kept only if it looks like a dotted code (``tool.undeclared``) and fewer than
:data:`MAX_REASONREASON_CODES` distinct codes were seen; anything else counts as ``other``.

Callers: ``ToolGuard`` records every decision (surface ``toolguard``); the PDP and the LiteLLM
guardrail call :func:`record_decision` with their own surface and serve :func:`render`.
"""

from __future__ import annotations

import re
import threading
from collections import Counter

__all__ = [
    "ACTIONS",
    "REASON_CODE",
    "REGISTRY",
    "SURFACES",
    "Registry",
    "record_decision",
    "render",
]

SURFACES = frozenset({"toolguard", "pdp", "gateway", "litellm", "middleware"})
ACTIONS = frozenset({"allow", "ask", "block", "log"})
MAX_REASONREASON_CODES = 64
BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
REASON_CODE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+){0,4}$")


class Registry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._count: Counter[tuple[str, str, str]] = Counter()
        self._codes: set[str] = set()
        self._hist: dict[str, list[int]] = {}
        self._sum: dict[str, float] = {}
        self._anchor_failures = 0
        self._audit_low: set[str] = set()

    def audit_anchor_failed(self) -> None:
        """Count one checkpoint that could not be made, signed or stored on an anchor."""
        with self._lock:
            self._anchor_failures += 1

    def audit_storage(self, path: str, low: bool) -> None:
        """Whether room for the audit file at ``path`` is getting short (set by ``FileSink``)."""
        with self._lock:
            (self._audit_low.add if low else self._audit_low.discard)(path)

    def record_decision(
        self, surface: str, action: str, reason_code: str | None, seconds: float
    ) -> None:
        surface = surface if surface in SURFACES else "other"
        action = action if action in ACTIONS else "other"
        with self._lock:
            if reason_code is None:
                code = "none"
            elif isinstance(reason_code, str) and REASON_CODE.match(reason_code):
                code = reason_code
                if code not in self._codes:
                    if len(self._codes) >= MAX_REASONREASON_CODES:
                        code = "other"
                    else:
                        self._codes.add(code)
            else:
                code = "other"
            self._count[(surface, action, code)] += 1
            row = self._hist.setdefault(surface, [0] * (len(BUCKETS) + 1))
            seconds = max(0.0, seconds) if seconds == seconds else 0.0  # NaN -> 0
            for i, edge in enumerate(BUCKETS):
                if seconds <= edge:
                    row[i] += 1
            row[-1] += 1
            self._sum[surface] = self._sum.get(surface, 0.0) + seconds

    def render(self) -> str:
        with self._lock:
            counts, hist, sums, anchor_failures, low = (
                dict(self._count),
                {k: list(v) for k, v in self._hist.items()},
                dict(self._sum),
                self._anchor_failures,
                len(self._audit_low),
            )
        lines = [
            "# HELP agentsec_decisions_total Decisions taken, by surface, action and reason code.",
            "# TYPE agentsec_decisions_total counter",
            *(
                f'agentsec_decisions_total{{surface="{s}",action="{a}",reason_code="{c}"}} {n}'
                for (s, a, c), n in sorted(counts.items())
            ),
            "# HELP agentsec_decision_seconds Time to decide, by surface.",
            "# TYPE agentsec_decision_seconds histogram",
        ]
        for surface, row in sorted(hist.items()):
            for edge, n in zip(BUCKETS, row, strict=False):
                lines.append(
                    f'agentsec_decision_seconds_bucket{{surface="{surface}",le="{edge}"}} {n}'
                )
            lines.append(
                f'agentsec_decision_seconds_bucket{{surface="{surface}",le="+Inf"}} {row[-1]}'
            )
            lines.append(
                f'agentsec_decision_seconds_sum{{surface="{surface}"}} {sums[surface]:.6f}'
            )
            lines.append(f'agentsec_decision_seconds_count{{surface="{surface}"}} {row[-1]}')
        lines += [
            "# HELP agentsec_audit_anchor_failures_total Audit checkpoints an anchor did not take.",
            "# TYPE agentsec_audit_anchor_failures_total counter",
            f"agentsec_audit_anchor_failures_total {anchor_failures}",
            "# HELP agentsec_audit_storage_low Audit files whose disk or total limit is nearly full.",
            "# TYPE agentsec_audit_storage_low gauge",
            f"agentsec_audit_storage_low {low}",
        ]
        return "\n".join(lines) + "\n"


REGISTRY = Registry()
record_decision = REGISTRY.record_decision
render = REGISTRY.render
