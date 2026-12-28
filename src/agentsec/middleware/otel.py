"""Export audit records as OpenTelemetry spans that follow the GenAI semantic conventions.

Put :class:`OtelSink` behind the hash-chained file with
:class:`~agentsec.middleware.audit.TeeSink`; each record becomes one span. Tool events
(``tool_request``, ``tool_decision``, ``tool_result``, MCP calls) are ``execute_tool
{gen_ai.tool.name}`` spans; the rest are ``agentsec {event}``. Decision fields go in
``agentsec.*`` attributes, and a blocked record sets the span status to ERROR. Only names,
ids and decision scalars are exported: prompt, output and argument content never leave the
audit file this way.

Needs ``opentelemetry-api`` (and an SDK with an exporter configured by the application);
nothing is imported until the sink is created.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from agentsec.metrics import REASON_CODE
from agentsec.middleware.cef import outcome
from agentsec.middleware.ocsf import decision

_TOOL_EVENTS = frozenset(
    {"tool_request", "tool_decision", "tool_result", "mcp_call", "mcp_result", "policy_hook"}
)


def _ns(ts: Any) -> int | None:
    try:
        ns = int(datetime.fromisoformat(str(ts)).timestamp() * 1_000_000_000)
    except (ValueError, OverflowError, OSError):  # the last two: out of the platform's range
        return None
    return ns if 0 <= ns < 1 << 64 else None  # OTLP's fixed64 holds no other


def _utf8(text: str) -> str:
    """``text`` with each lone surrogate replaced: OTLP's strings are UTF-8, which cannot hold
    one, and the SDK's exporter would drop every span in the batch with it."""
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def span_name_and_attributes(record: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The span name and attributes for one audit record (no OpenTelemetry import)."""
    event = str(record.get("event", "unknown"))
    data = record.get("data")
    data = data if isinstance(data, dict) else {}
    attrs: dict[str, Any] = {
        "agentsec.event": event,
        "agentsec.audit.seq": record.get("seq"),
        "agentsec.audit.hash": record.get("hash"),
        "gen_ai.conversation.id": record.get("session_id"),
        "enduser.id": record.get("actor"),
    }
    name = f"agentsec {event}"
    tool = data.get("tool")
    if event.removeprefix("gateway_") in _TOOL_EVENTS or event.endswith("_tool_call"):
        attrs["gen_ai.operation.name"] = "execute_tool"
        if isinstance(tool, str):
            attrs["gen_ai.tool.name"] = tool
            name = f"execute_tool {tool}"
        else:
            name = "execute_tool"
        call_id = data.get("tool_call_id") or data.get("call_id")
        if isinstance(call_id, str):
            attrs["gen_ai.tool.call.id"] = call_id
    if record.get("agent_id") is not None:
        attrs["gen_ai.agent.id"] = record["agent_id"]
    verdict = decision(record)
    if verdict is not None:
        attrs["agentsec.action"] = verdict
    fields = {**outcome(record), "replica_id": record.get("replica_id")}
    for field in ("reason_code", "risk", "would_block", "replica_id"):
        if fields.get(field) is not None:
            attrs[f"agentsec.{field}"] = fields[field]
    # OpenTelemetry attributes take only str, bool, int (OTLP: 64 bits), float.
    clean = {
        k: _utf8(v) if isinstance(v, str) else v
        for k, v in attrs.items()
        if isinstance(v, str | bool | int | float)
        and v != ""
        and not (isinstance(v, int) and not -(1 << 63) <= v < 1 << 63)
    }
    return _utf8(name), clean


class OtelSink:
    """An audit sink that emits each record as an OpenTelemetry span.

    Args:
        tracer: An OpenTelemetry tracer; default ``trace.get_tracer("agentsec")``.
        meter: An OpenTelemetry meter; default ``metrics.get_meter("agentsec")``. Each record
            that carries a decision also adds 1 to the ``agentsec.decisions`` counter
            (attributes ``agentsec.action`` and, when it is a dotted code, ``agentsec.reason_code``).
    """

    def __init__(self, tracer: Any = None, meter: Any = None) -> None:
        from opentelemetry import metrics, trace  # optional: pip install opentelemetry-api

        self._trace = trace
        self._tracer = tracer or trace.get_tracer("agentsec")
        self._decisions = (meter or metrics.get_meter("agentsec")).create_counter(
            "agentsec.decisions", unit="1", description="Decisions in the audit trail."
        )

    def write(self, record: dict[str, Any]) -> None:
        name, attrs = span_name_and_attributes(record)
        when = _ns(record.get("ts"))
        span = self._tracer.start_span(
            name, kind=self._trace.SpanKind.INTERNAL, attributes=attrs, start_time=when
        )
        if attrs.get("agentsec.action") == "block":
            span.set_status(self._trace.Status(self._trace.StatusCode.ERROR, "blocked"))
        span.end(end_time=when)
        action = attrs.get("agentsec.action")
        if action is not None:
            counted = {"agentsec.action": action}
            code = attrs.get("agentsec.reason_code")
            if isinstance(code, str) and REASON_CODE.match(code):
                counted["agentsec.reason_code"] = code
            self._decisions.add(1, counted)

    def last_record(self) -> dict[str, Any] | None:
        return None
