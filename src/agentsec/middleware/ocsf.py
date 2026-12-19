"""Audit records as OCSF events, for SIEMs and data lakes that ingest OCSF
(Amazon Security Lake, Splunk, Sentinel, Elastic, Chronicle).

Each record becomes one OCSF 1.x **API Activity** event (class 6003) with the security-control
profile: what the agent did is the ``api.operation``, what agentsec decided is
``action_id``/``disposition_id``, and the chain fields stay in ``metadata`` and ``unmapped``
so an event can be traced back to the signed audit file. Record content (``data``) goes to
``unmapped.data`` as the audit logger already redacted it.

Use it as ``SyslogSink(format="ocsf")`` / ``HttpSink(format="ocsf")`` or call
:func:`to_ocsf` yourself.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from agentsec import __version__
from agentsec.middleware.cef import severity

OCSF_VERSION = "1.5.0"
CLASS_UID = 6003  # API Activity
CATEGORY_UID = 6  # Application Activity
ACTIVITY_OTHER = 99

# (action_id, action, disposition_id, disposition). 1/2 are Allowed/Denied and
# Allowed/Blocked; 3 is Observed; 99 Other carries our own word.
_DECISIONS: dict[str, tuple[int, str, int, str]] = {
    "allow": (1, "Allowed", 1, "Allowed"),
    "block": (2, "Denied", 2, "Blocked"),
    "log": (3, "Observed", 99, "Logged"),
    "ask": (99, "Ask", 99, "Approval required"),
}


def decision(record: dict[str, Any]) -> str | None:
    """allow | log | ask | block for a record: its ``action`` field, else the guard's
    ``verdict`` or the gateway's ``allowed`` in ``data`` (records from before 0.26)."""
    action = record.get("action")
    if action in _DECISIONS:
        return str(action)
    data = record.get("data")
    data = data if isinstance(data, dict) else {}
    verdict = data.get("verdict")
    if verdict in ("allow", "deny", "needs_approval"):
        return {"allow": "allow", "deny": "block", "needs_approval": "ask"}[verdict]
    if isinstance(data.get("allowed"), bool):
        return "allow" if data["allowed"] else "block"
    if data.get("blocked") is True:
        return "block"
    return None


def severity_id(record: dict[str, Any]) -> int:
    """OCSF severity 1 Informational .. 5 Critical, from the CEF severity of the record."""
    data = record.get("data")
    cef = severity(str(record.get("event", "")), data if isinstance(data, dict) else {})
    if record.get("action") == "block" or record.get("would_block") is True:
        cef = max(cef, 6)
    return 1 if cef <= 1 else 2 if cef <= 3 else 3 if cef <= 6 else 4 if cef <= 8 else 5


def _epoch_ms(ts: Any) -> int | None:
    try:
        return int(datetime.fromisoformat(str(ts)).timestamp() * 1000)
    except ValueError:
        return None


def to_ocsf(record: dict[str, Any]) -> dict[str, Any]:
    """One audit record as an OCSF API Activity event (a JSON-ready dict)."""
    event = str(record.get("event", "unknown"))
    data = record.get("data")
    data = data if isinstance(data, dict) else {}
    out: dict[str, Any] = {
        "category_uid": CATEGORY_UID,
        "class_uid": CLASS_UID,
        "activity_id": ACTIVITY_OTHER,
        "activity_name": event,
        "type_uid": CLASS_UID * 100 + ACTIVITY_OTHER,
        "severity_id": severity_id(record),
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": "agentsec",
                "vendor_name": "agentsec",
                "version": __version__,
            },
            "log_name": "agentsec-audit",
            "uid": record.get("hash"),
            "correlation_uid": record.get("session_id"),
        },
        "actor": {
            "user": {"name": str(record.get("actor", ""))},
            "session": {"uid": str(record.get("session_id", ""))},
        },
        "api": {"operation": event, "service": {"name": "agentsec"}},
        # Required by the class; agentsec runs in-process, so the endpoint is the replica.
        "src_endpoint": {"name": str(record.get("replica_id") or "agentsec")},
        "unmapped": {
            k: record[k]
            for k in ("seq", "prev_hash", "hash", "alg", "key_id", "agent_id", "replica_id")
            if k in record
        },
    }
    when = _epoch_ms(record.get("ts"))
    if when is not None:
        out["time"] = when
    out["unmapped"]["data"] = data
    tool = data.get("tool")
    if isinstance(tool, str):
        out["resources"] = [{"name": tool, "type": "tool"}]
    if isinstance(record.get("agent_id"), str):
        out["actor"]["app_name"] = record["agent_id"]
    verdict = decision(record)
    if verdict is not None:
        action_id, action, disposition_id, disposition = _DECISIONS[verdict]
        out.update(
            action_id=action_id,
            action=action,
            disposition_id=disposition_id,
            disposition=disposition,
        )
    if record.get("would_block") is True:
        # Monitor mode: nothing was stopped, but a stricter profile would have.
        out["is_alert"] = True
        out["unmapped"]["would_block"] = True
    if isinstance(record.get("reason_code"), str):
        out["policy"] = {"uid": record["reason_code"], "name": record["reason_code"]}
        out["message"] = record["reason_code"]
    risk = record.get("risk")
    if isinstance(risk, int | float) and not isinstance(risk, bool):
        out["risk_score"] = round(float(risk) * 100)
    return out
