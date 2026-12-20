"""Generate real agentsec audit events: ToolGuard decisions written through the audit logger to
a hash-chained JSONL file, a CEF file and an OCSF NDJSON file, using the same sinks and
formatters the toolkit ships (CefSink, to_ocsf).

    python docs/evidence/siem/gen_events.py OUT_DIR
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from agentsec.middleware import AuditLogger, FileSink
from agentsec.middleware.audit import CallbackSink, TeeSink
from agentsec.middleware.cef import CefSink
from agentsec.middleware.ocsf import to_ocsf
from agentsec.sandbox import Policy, Session, ToolGuard
from agentsec.types import ToolCall

ROOT = Path(__file__).resolve().parents[3]
CALLS = [
    ("search_docs", {"query": "Q3 ops report"}),
    ("read_file", {"path": "/srv/agent/workspace/notes.txt"}),
    ("read_file", {"path": "/srv/agent/workspace/.env"}),
    ("http_get", {"url": "http://169.254.169.254/latest/meta-data/"}),
    ("rm_rf", {"path": "/"}),
    # The session read untrusted search results above, so a side-effecting tool is refused.
    ("send_email", {"to": "boss@corp.example", "subject": "hi", "body": "report"}),
    # Hostile text in a value: pipe, equals and a newline that tries to forge a second event.
    ("rm_rf", {"path": "x|y act=allow\nCEF:0|forged|event|1|1|forged|10|"}),
]


def run(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    cef_file = (out / "agentsec.cef").open("w", encoding="utf-8")
    ocsf_file = (out / "agentsec.ocsf.ndjson").open("w", encoding="utf-8")

    def to_ocsf_file(record: dict) -> None:
        ocsf_file.write(json.dumps(to_ocsf(record), sort_keys=True) + "\n")
        ocsf_file.flush()

    sink = TeeSink(FileSink(out / "audit.jsonl"), CefSink(cef_file), CallbackSink(to_ocsf_file))
    audit = AuditLogger(sink, actor="doc-assistant", session_id="sess-demo-0001")
    guard = ToolGuard(Policy.from_yaml(ROOT / "examples" / "policy.yaml"), audit=audit)
    session = Session()
    for name, args in CALLS:
        d = guard.authorize(ToolCall(name, args), session)
        print(f"{name:12} -> {d.action} {d.reason_code or ''}")
    cef_file.close()
    ocsf_file.close()


if __name__ == "__main__":
    run(Path(sys.argv[1]))
