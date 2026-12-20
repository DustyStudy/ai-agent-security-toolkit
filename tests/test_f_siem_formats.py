"""CEF and OCSF output for allow and deny decisions, and the sample events and Splunk extraction
rules under examples/deploy and docs/evidence/siem parse by the same rules. No Docker, no SIEM."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agentsec.middleware import AuditLogger
from agentsec.middleware.audit import MemorySink
from agentsec.middleware.cef import format_cef
from agentsec.middleware.ocsf import to_ocsf

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_DIRS = [
    ROOT / "examples" / "deploy" / "splunk" / "samples",
    ROOT / "examples" / "deploy" / "sentinel" / "samples",
    ROOT / "docs" / "evidence" / "siem" / "data",
]
SPLUNK = ROOT / "examples" / "deploy" / "splunk" / "default"

# --------------------------------------------------------------------------- a CEF reader

_KEY_START = re.compile(r"(?:^|(?<=\s))([A-Za-z][A-Za-z0-9]*)=")


def _unescape(text: str, *, header: bool) -> str:
    out, i = [], 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            out.append({"n": "\n", "r": "\r"}.get(nxt, nxt) if not header else nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_cef(line: str) -> tuple[list[str], dict[str, str]]:
    """Header fields (7, unescaped) and extension pairs (unescaped), as a CEF consumer reads
    them: header split at unescaped ``|``; a value ends at the next `` key=``, an escaped
    ``\\=`` is not a key."""
    assert line.startswith("CEF:"), line[:20]
    fields, cur, i = [], [], 0
    while len(fields) < 7:
        ch = line[i]
        if ch == "\\":
            cur.append(line[i : i + 2])
            i += 2
            continue
        i += 1
        if ch == "|":
            fields.append(_unescape("".join(cur), header=True))
            cur = []
        else:
            cur.append(ch)
    ext_text = line[i:]
    starts = list(_KEY_START.finditer(ext_text))
    ext = {}
    for n, m in enumerate(starts):
        end = starts[n + 1].start() - 1 if n + 1 < len(starts) else len(ext_text)
        ext[m.group(1)] = _unescape(ext_text[m.end() : end], header=False)
    return fields, ext


# --------------------------------------------------------------------------- records


def records() -> dict[str, dict]:
    log = AuditLogger(MemorySink(), actor="agent-7", session_id="sess-1")
    return {
        "allow": log.log("tool_decision", {"action": "allow"}, tool="lookup", verdict="allow"),
        "deny": log.log(
            "tool_decision",
            {"action": "block", "reason_code": "tool.undeclared"},
            tool="rm_rf",
            verdict="deny",
            reasons=["tool not in policy (default deny)"],
        ),
    }


# --------------------------------------------------------------------------- CEF


def test_cef_header_fields_for_deny_and_allow():
    for name, severity in (("allow", 3), ("deny", 6)):
        fields, ext = parse_cef(format_cef(records()[name]))
        version, vendor, product, _, sig, label, sev = fields
        assert (version, vendor, product) == ("CEF:0", "agentsec", "ai-agent-security-toolkit")
        assert (sig, label, sev) == ("tool_decision", "Tool call decision", str(severity))
        assert ext["act"] == ("allow" if name == "allow" else "deny")
        assert ext["suser"] == "agent-7" and ext["deviceExternalId"] == "sess-1"
        assert (
            ext["cs1"] == ("lookup" if name == "allow" else "rm_rf") and ext["cs1Label"] == "tool"
        )
        assert re.fullmatch(r"\d{13}", ext["rt"])  # epoch milliseconds
        assert len(ext["cs3"]) == 64 and ext["cs3Label"] == "recordHash"
        assert "cs2" in ext if name == "deny" else "cs2" not in ext


def test_cef_extension_values_are_escaped():
    hostile = "a|b c=d\nCEF:0|forged|e|1|1|forged|10|x=1\r\\end"
    line = format_cef(
        {"event": "tool_request", "ts": "2026-12-20T00:00:00+00:00", "data": {"tool": hostile}}
    )
    assert "\n" not in line and "\r" not in line  # one line, always
    fields, ext = parse_cef(line)
    assert fields[1] == "agentsec"  # the forged header never became the header
    assert ext["cs1"] == hostile  # the value survives the round trip, escapes undone
    assert "\\=" in line.split("cs1=", 1)[1].split(" cs1Label", 1)[0]  # '=' escaped
    assert set(ext) == {"rt", "cs1", "cs1Label", "msg"}  # and forged no key of its own


def test_cef_header_fields_escape_pipe_and_backslash():
    line = format_cef({"event": "e", "data": {}}, vendor="a|b", product="c\\d", version="1|2")
    fields, _ = parse_cef(line)
    assert fields[1:4] == ["a|b", "c\\d", "1|2"]
    assert line.startswith("CEF:0|a\\|b|c\\\\d|1\\|2|")


# --------------------------------------------------------------------------- OCSF


def test_ocsf_for_deny_and_allow():
    allow, deny = to_ocsf(records()["allow"]), to_ocsf(records()["deny"])
    for out in (allow, deny):
        assert (out["class_uid"], out["category_uid"]) == (6003, 6)
        assert out["activity_id"] == 99 and out["type_uid"] == 600399
        assert out["activity_name"] == "tool_decision"
        assert isinstance(out["time"], int) and out["time"] > 10**12  # epoch ms
        assert out["metadata"]["version"] and out["metadata"]["product"]["name"] == "agentsec"
        assert out["actor"]["user"]["name"] == "agent-7"
        assert out["src_endpoint"]["name"]
    assert (allow["action"], allow["action_id"], allow["disposition_id"]) == ("Allowed", 1, 1)
    assert (deny["action"], deny["action_id"], deny["disposition_id"]) == ("Denied", 2, 2)
    assert allow["severity_id"] == 2 and deny["severity_id"] == 3
    assert deny["resources"] == [{"name": "rm_rf", "type": "tool"}]
    json.dumps(deny)  # JSON-ready


# --------------------------------------------------------------------------- samples


def sample_files(name: str) -> list[Path]:
    return [d / name for d in SAMPLE_DIRS]


@pytest.mark.parametrize("path", sample_files("agentsec.cef"), ids=lambda p: p.parent.parent.name)
def test_sample_cef_parses(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 15
    decisions = []
    prev = "0" * 64
    for n, line in enumerate(lines):
        fields, ext = parse_cef(line)
        assert fields[0] == "CEF:0" and fields[1] == "agentsec" and 0 <= int(fields[6]) <= 10
        assert ext["externalId"] == str(n) and ext["cs4"] == prev  # the chain links
        prev = ext["cs3"]
        assert isinstance(json.loads(ext["msg"]), dict)
        if fields[4] == "tool_decision":
            decisions.append((ext["act"], int(fields[6])))
    assert {a for a, _ in decisions} == {"allow", "deny"}
    assert all(s >= 6 for a, s in decisions if a == "deny")
    # the forged value is inside one tool_request's arguments, not an event of its own
    forged = [parse_cef(ln)[1] for ln in lines if "forged" in ln]
    assert len(forged) == 1
    path_arg = json.loads(forged[0]["msg"])["arguments"]["path"]
    assert path_arg == "x|y act=allow\nCEF:0|forged|event|1|1|forged|10|"


@pytest.mark.parametrize(
    "path", sample_files("agentsec.ocsf.ndjson"), ids=lambda p: p.parent.parent.name
)
def test_sample_ocsf_has_required_fields(path):
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(events) == 15
    prev = "0" * 64
    for n, e in enumerate(events):
        assert e["class_uid"] == 6003 and e["activity_id"] == 99
        assert 1 <= e["severity_id"] <= 5 and e["time"] > 10**12
        assert e["metadata"]["version"] and e["actor"]["user"]["name"] == "doc-assistant"
        assert e["unmapped"]["seq"] == n and e["unmapped"]["prev_hash"] == prev
        prev = e["metadata"]["uid"]
    decisions = [e for e in events if e["activity_name"] == "tool_decision"]
    assert {e["action"] for e in decisions} == {"Allowed", "Denied"}
    assert all(e["severity_id"] >= 3 for e in decisions if e["action"] == "Denied")


# --------------------------------------------------------------------------- Splunk rules


def _conf(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.*)$", line)
        if m and not line.startswith("#"):
            out.setdefault(m.group(1), m.group(2))
    return out


def test_splunk_cef_extractions_match_the_samples():
    props = _conf(SPLUNK / "props.conf")
    header = re.compile(_conf(SPLUNK / "transforms.conf")["REGEX"])
    rules = {
        k: re.compile(v.replace("(?<", "(?P<"))
        for k, v in props.items()
        if k.startswith("EXTRACT-agentsec_")
    }
    assert len(rules) >= 10
    lines = (SAMPLE_DIRS[0] / "agentsec.cef").read_text(encoding="utf-8").splitlines()
    for line in lines:
        _, ext = parse_cef(line)
        h = header.search(line)
        assert h and h.group(2) == "agentsec" and h.group(7).isdigit()
        found = {}
        for rule in rules.values():
            m = rule.search(line)
            if m:
                found.update(m.groupdict())
        # Splunk's extraction and the reference parser agree (msg stays escaped in Splunk)
        assert found["seq"] == ext["externalId"] and found["record_hash"] == ext["cs3"]
        assert found["user"] == ext["suser"] and found["session_id"] == ext["deviceExternalId"]
        assert found.get("tool") == ext.get("cs1") or "\\" in ext.get("cs1", "")
        assert found.get("act") == ext.get("act")
