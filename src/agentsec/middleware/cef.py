"""Format audit records as ArcSight Common Event Format (CEF) for SIEM ingestion.

CEF is understood by Splunk, Microsoft Sentinel, QRadar, Elastic, ArcSight and most syslog
pipelines. A line looks like::

    CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|key=value key=value ...

Audit records carry attacker-influenceable text (tool arguments, model output, tool results),
so every value is escaped per the CEF rules and bounded. A value cannot end its field, forge a
new ``key=value`` pair or start a new event:

* header fields: ``\\`` and ``|`` are escaped;
* extension values: ``\\`` and ``=`` are escaped, newlines become ``\\n`` and ``\\r``, and other
  control characters are replaced with a space;
* everywhere: lone surrogates (which UTF-8 cannot encode) become a space, so one hostile value
  cannot make a write fail and hold up the records behind it.

Ship the hash-chained JSONL file as the evidence of record and use these lines as the live feed
to your SIEM (see :class:`~agentsec.middleware.audit.TeeSink`). The CEF lines include each
record's hash and its predecessor's, so a receiver can also check the chain.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Callable
from datetime import datetime
from typing import IO, Any

from agentsec import __version__
from agentsec.types import ranked_by_data

CEF_VERSION = 0
MAX_VALUE_CHARS = 1023  # the CEF-recommended cap for free-text extension values


def _header(text: str) -> str:
    return _plain(text).replace("\\", "\\\\").replace("|", "\\|")


# Control characters, line/paragraph separators, and lone surrogates (which UTF-8 cannot
# encode: one in a record would fail every write and stall the feed behind it).
_SPACED = frozenset({"Cc", "Cs", "Zl", "Zp"})


def _plain(text: str) -> str:
    """Replace control characters, lone surrogates and Unicode line breaks with spaces.

    U+2028 and U+2029 are not control characters, but many parsers (Python's ``splitlines``,
    JavaScript, several log shippers) treat them as line breaks.
    """
    return "".join(" " if unicodedata.category(ch) in _SPACED else ch for ch in text)


def _value(value: Any, limit: int = MAX_VALUE_CHARS) -> str:
    """Escape an extension value: backslash, equals and line breaks; bound its length."""
    text = value if isinstance(value, str) else json.dumps(value, default=str, sort_keys=True)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    out: list[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "=":
            out.append("\\=")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif unicodedata.category(ch) in _SPACED:
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


# event name -> human-readable name; severities are computed from the record's data
_EVENTS: dict[str, str] = {
    "prompt": "Prompt screened",
    "model_output": "Model output screened",
    "tool_request": "Tool call requested",
    "tool_decision": "Tool call decision",
    "pdp_decision": "Policy decision point answer",
    "tool_result": "Tool call result",
    "approval": "Human approval",
    "validation": "Output validation",
    "error": "Agent error",
    "mcp_tool_finding": "MCP tool definition finding",
    "mcp_tool_blocked": "MCP tool call blocked",
    "dlp_match": "Sensitive data detected",
    "audit_key_rotation": "Audit chain key rotated",
    "pdp_session_clear_started": "PDP session reset started by operator",
    "pdp_session_cleared": "PDP session reset by operator",
}


# Severity of every other event the toolkit emits, by name with any ``gateway_`` or ``litellm_``
# prefix removed (both front ends name the same finding alike). Routine activity is 1.
_SEVERITY: dict[str, int] = {
    # findings and refusals
    "tool_definition_flagged": 8,
    "output_violation_after_delivery": 8,
    "input_blocked": 7,
    "outbound_blocked": 7,
    "output_blocked": 7,
    "stream_blocked": 7,
    "final_body_blocked": 7,
    "egress_blocked": 7,
    "tool_calls_withheld": 6,
    "tool_call_output_violation": 6,
    "output_withheld": 6,
    "error_withheld": 6,
    "bundle_rejected": 6,
    "tools_removed": 5,
    "outbound_redacted": 5,
    "output_changed": 5,
    "tool_call_malformed": 5,
    "auth_failed": 5,
    "account_refused": 5,
    "input_unscanned": 5,
    "final_body_unchecked": 5,
    "check_timeout": 5,  # gateway_check_timeout: a check stopped at its deadline
    "unguarded": 5,
    "opt_out_ignored": 5,
    "count_withheld": 5,
    "response_headers_failed": 5,
    "blocklist_reload_failed": 5,
    "blocklist_stale": 5,
    "auth_rate_limited": 5,
    "audit_chain_unkeyed": 5,  # AGENTSEC_AUDIT_KEY=none: a deliberate downgrade
    "audit_anchor_failed": 5,
    "profile_downgrade": 5,  # monitor allowed by --allow-monitor / AGENTSEC_ALLOW_MONITOR
    "approval_answered": 3,
    "approval_void": 5,  # as a refused approval: blocked after a person agreed
    "injection_signal": 4,
    "upstream_error": 4,
    "mcp_upstream_error": 4,
    "budget_exceeded": 4,
    "dlp_allow_expired": 4,
    # administration
    "dlp_allow_expiring": 3,
    "mfa_required": 3,
    "sessions_revoked": 3,
    "token_issued": 3,
    "token_revoked": 3,
    "user_provisioned": 3,
    "user_deprovisioned": 3,
    "bundle_loaded": 3,
    "blocklist_loaded": 3,
    # routine
    "prompt": 1,
    "untrusted_input": 1,
    "model_output": 1,
    "tool_request": 1,
    "tool_result": 1,
    "mcp_call_options": 1,
    "request": 1,
    "response": 1,
    "start": 1,
    "call_end": 1,
    "client_disconnected": 1,
    "models_listed": 1,
    "tokens_listed": 1,
    "mcp_request": 1,
    "mcp_list": 1,
    "audit_key_rotation": 3,
    "pdp_session_clear_started": 3,
    "pdp_session_cleared": 3,  # an operator wiped taint: worth seeing, not an attack
}


def severity(event: str, data: dict[str, Any]) -> int:
    """CEF severity 0-10: denials and injection findings rank above routine activity."""
    name = event.removeprefix("gateway_").removeprefix("litellm_")
    if name == "rejected":  # refused at the door: auth failures rank above rate limits
        return 5 if data.get("status") in (401, 403) else 3
    if name == "mcp_call" or event == "policy_hook":
        return 3 if data.get("allowed") is True else 6
    if name == "mcp_result":
        return 6 if data.get("withheld") else 1
    if name == "check_timeout" and data.get("stage") == "delivered":
        return 8  # the client already has text that no check finished on
    if event == "tool_decision":
        return {"deny": 6, "needs_approval": 5}.get(str(data.get("verdict")), 3)
    if event == "pdp_decision":  # same scale as the guard's tool_decision
        return {"block": 6, "ask": 5}.get(str(data.get("action")), 3)
    if event == "approval":
        return 3 if data.get("approved") is True else 5
    if event == "mcp_tool_finding":
        return 8 if data.get("kind") in ("injection", "changed") else 6
    if event == "mcp_tool_blocked":
        return 6
    if event == "dlp_match":
        return {"block": 7, "redact": 5}.get(str(data.get("action")), 3)
    if name in ("validation", "error"):
        return 5
    if data.get("blocked") is True:
        return 7
    return _SEVERITY.get(name, 1)


_OUTCOME: dict[str, Callable[[Any], bool]] = {
    "action": lambda v: isinstance(v, str) and v in ("allow", "log", "ask", "block"),
    "reason_code": lambda v: isinstance(v, str) and v != "",
    "risk": lambda v: isinstance(v, int | float) and not isinstance(v, bool) and 0 <= v <= 1,
    "would_block": lambda v: isinstance(v, bool),
}


def outcome(record: dict[str, Any]) -> dict[str, Any]:
    """The ``action``, ``reason_code``, ``risk`` and ``would_block`` a record carries: its
    top-level fields, else the ones the guard and the PDP put in ``data``. Only for those two
    events: ``action`` in another record's data (``dlp_match``, say) is not a decision."""
    data = record.get("data")
    sources = [record]
    if record.get("event") in ("tool_decision", "pdp_decision") and isinstance(data, dict):
        sources.append(data)
    out: dict[str, Any] = {}
    for name, valid in _OUTCOME.items():
        for source in sources:
            if valid(value := source.get(name)):
                out[name] = value
                break
    return out


def _record_severity(record: dict[str, Any], event: str, data: dict[str, Any]) -> int:
    """``severity``, raised to 6 for a record whose ``action`` is block or that a stricter
    profile would have blocked (monitor mode), as the OCSF export ranks it. The records of
    :func:`~agentsec.types.ranked_by_data` are ranked by their event and data alone."""
    sev = severity(event, data)
    found = outcome({"event": event, "data": data} if ranked_by_data(event, data) else record)
    if found.get("action") == "block" or found.get("would_block"):
        sev = max(sev, 6)
    return sev


record_severity = _record_severity


_ACT = {"allow": "allow", "ask": "needs_approval", "block": "deny"}


def act(record: dict[str, Any]) -> str | None:
    """A record's ``action`` (see :func:`outcome`) in the guard's verdict words. ``log`` with
    ``would_block`` (monitor mode) is ``allow``, since nothing was stopped; any other ``log`` is
    no decision."""
    found = outcome(record)
    if found.get("action") == "log":
        return "allow" if found.get("would_block") else None
    return _ACT.get(found.get("action", ""))


def _epoch_ms(timestamp: Any) -> int | None:
    try:
        return int(datetime.fromisoformat(str(timestamp)).timestamp() * 1000)
    except (ValueError, OverflowError, OSError):  # the last two: out of the platform's range
        return None


def format_cef(
    record: dict[str, Any],
    *,
    vendor: str = "agentsec",
    product: str = "ai-agent-security-toolkit",
    version: str = __version__,
) -> str:
    """Render one audit record (as written by :class:`AuditLogger`) as a single CEF line."""
    event = str(record.get("event", "unknown"))
    data = record.get("data")
    data = data if isinstance(data, dict) else {}
    fields: list[tuple[str, Any]] = []

    epoch = _epoch_ms(record.get("ts"))
    if epoch is not None:
        fields.append(("rt", epoch))
    if "seq" in record:
        fields.append(("externalId", record["seq"]))
    # The chain hashes before any caller-chosen text: a cut datagram (UDP) keeps them.
    if record.get("hash"):
        fields += [("cs3", record["hash"]), ("cs3Label", "recordHash")]
    if record.get("prev_hash"):
        fields += [("cs4", record["prev_hash"]), ("cs4Label", "previousHash")]
    if record.get("actor"):
        fields.append(("suser", record["actor"]))
    if record.get("session_id"):
        fields.append(("deviceExternalId", record["session_id"]))
    if (word := act(record)) is not None:
        fields.append(("act", word))
    elif "verdict" in data:  # a tool_decision from before 0.26, without an action
        fields.append(("act", data["verdict"]))
    if "tool" in data:
        fields += [("cs1", data["tool"]), ("cs1Label", "tool")]
    if reasons := data.get("reasons"):
        if not isinstance(reasons, list | tuple):  # the audit file was edited
            reasons = [reasons]
        fields += [("cs2", "; ".join(map(str, reasons))), ("cs2Label", "reasons")]
    if data.get("tool_session"):
        fields += [("cs5", data["tool_session"]), ("cs5Label", "guardSession")]
    if (code := outcome(record).get("reason_code")) is not None:
        fields += [("cs6", code), ("cs6Label", "reasonCode")]
    fields.append(("msg", data))

    head = "|".join(
        [
            f"CEF:{CEF_VERSION}",
            _header(vendor),
            _header(product),
            _header(version),
            _header(event),
            _header(_EVENTS.get(event, event)),
            str(_record_severity(record, event, data)),
        ]
    )
    return head + "|" + " ".join(f"{key}={_value(value)}" for key, value in fields)


class CefSink:
    """An audit sink that writes each record as a CEF line to a stream or a callback.

    It keeps no chain state (``last_record`` is ``None``), so use it *alongside* a chain-keeping
    sink such as :class:`~agentsec.middleware.audit.FileSink` via
    :class:`~agentsec.middleware.audit.TeeSink`.
    """

    def __init__(self, target: IO[str] | Callable[[str], None], **format_options: str) -> None:
        self._target = target
        self._options = format_options

    def write(self, record: dict[str, Any]) -> None:
        line = format_cef(record, **self._options)
        if callable(self._target):
            self._target(line)
        else:
            self._target.write(line + "\n")
            self._target.flush()

    def last_record(self) -> dict[str, Any] | None:
        return None


__all__ = ["CefSink", "format_cef", "severity"]
