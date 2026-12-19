"""L3: OCSF and OpenTelemetry GenAI export of audit records."""

from __future__ import annotations

import json

import pytest

from agentsec.middleware.audit import AuditLogger, MemorySink
from agentsec.middleware.ocsf import decision, to_ocsf
from agentsec.middleware.otel import span_name_and_attributes
from agentsec.middleware.siem import FORMATS, _render


def _rec(**fields):
    lg = AuditLogger(MemorySink(), actor="alice", session_id="s1", agent_id="a1")
    return lg.log(
        "tool_decision", fields or None, tool="send_email", verdict="deny", args="secret body"
    )


def test_ocsf_api_activity_shape():
    ev = to_ocsf(_rec(action="block", reason_code="tool.undeclared", risk=0.9))
    assert (ev["class_uid"], ev["category_uid"], ev["type_uid"]) == (6003, 6, 600399)
    assert ev["action_id"] == 2 and ev["disposition_id"] == 2
    assert ev["actor"]["user"]["name"] == "alice" and ev["actor"]["app_name"] == "a1"
    assert ev["api"]["operation"] == "tool_decision"
    assert ev["resources"] == [{"name": "send_email", "type": "tool"}]
    assert ev["policy"]["uid"] == "tool.undeclared" and ev["risk_score"] == 90
    assert ev["severity_id"] >= 3 and isinstance(ev["time"], int)
    assert ev["metadata"]["uid"] == ev["unmapped"]["hash"]
    for k in ("src_endpoint", "actor", "api"):  # required by the class
        assert ev[k]


def test_ocsf_legacy_records_and_monitor():
    assert decision({"data": {"verdict": "deny"}}) == "block"
    assert decision({"data": {"allowed": True}}) == "allow"
    assert decision({"data": {"verdict": "needs_approval"}}) == "ask"
    assert decision({"data": {}}) is None
    ev = to_ocsf(_rec(action="log", would_block=True))
    assert ev["is_alert"] is True and ev["action_id"] == 3
    assert "action_id" not in to_ocsf({"event": "prompt", "data": {}})


def test_siem_ocsf_format():
    assert "ocsf" in FORMATS
    body = json.loads(_render(_rec(action="block"), "ocsf"))
    assert body["class_uid"] == 6003


def test_otel_attributes_follow_genai_semconv_and_omit_content():
    name, attrs = span_name_and_attributes(
        _rec(action="block", reason_code="tool.undeclared", risk=0.9)
    )
    assert name == "execute_tool send_email"
    assert attrs["gen_ai.operation.name"] == "execute_tool"
    assert attrs["gen_ai.tool.name"] == "send_email"
    assert attrs["gen_ai.agent.id"] == "a1" and attrs["gen_ai.conversation.id"] == "s1"
    assert attrs["agentsec.action"] == "block" and attrs["agentsec.risk"] == 0.9
    assert "secret body" not in json.dumps(attrs)
    name, attrs = span_name_and_attributes({"event": "prompt", "data": {}})
    assert name == "agentsec prompt" and "gen_ai.operation.name" not in attrs


def test_otel_sink_with_sdk():
    pytest.importorskip("opentelemetry.sdk")
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from opentelemetry.trace import StatusCode

    from agentsec.middleware.otel import OtelSink

    exp = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exp))
    OtelSink(tp.get_tracer("t")).write(_rec(action="block"))
    (span,) = exp.get_finished_spans()
    assert span.name == "execute_tool send_email"
    assert span.status.status_code == StatusCode.ERROR
    assert span.attributes["gen_ai.tool.name"] == "send_email"
