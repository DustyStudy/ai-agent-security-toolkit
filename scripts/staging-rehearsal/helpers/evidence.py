"""Operator-side half of accept.sh. Usage: evidence.py <client.jsonl> <evidence.json>.

Reads what the employee side did (client.py's output), the MCP server's own call log and the audit
records as the log pipeline stored them, and ties each call to a policy revision and an image digest.
Run it where the upstreams are reachable. Exits 1 if any check fails, on either side."""

import json
import os
import re
import socket
import sys
import time
import urllib.request
from urllib.parse import urlsplit

WAIT_S = float(os.environ.get("WAIT_S") or 60)  # how long the log pipeline may lag
checks = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the session or token header to another host."""

    def redirect_request(self, *args):
        return None


OPEN = urllib.request.build_opener(NoRedirect).open


def out(check, ok, **kw):
    checks.append({"check": check, "pass": bool(ok), **kw})
    print(json.dumps(checks[-1]), flush=True)


def fetch(name, default):
    """The log named by setting ``name``: a file, or an http(s) URL (header in ``<name>_HEADER``)."""
    src = os.environ.get(name) or default
    if not src.startswith(("http://", "https://")):
        with open(src, encoding="utf-8") as f:
            return f.read()
    header = os.environ.get(name + "_HEADER") or ""
    headers = dict([[p.strip() for p in header.split(":", 1)]]) if header else {}
    with OPEN(urllib.request.Request(src, headers=headers), timeout=30) as r:  # noqa: S310 (the operator's own log endpoint)
        return r.read().decode()


def records(text):
    """JSON objects: one per line, or one array."""
    if text.lstrip().startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def audit_records():
    """The pipeline delivers at least once: a resent record has the same seq and hash."""
    found = records(fetch("AUDIT_LOG", "/log/siem.jsonl"))
    return list({(r.get("replica_id"), r["seq"], r["hash"]): r for r in found}.values())


def find(audit, call):
    """The call's request and decision records: the only decision of this user between the
    /v1/models requests the client sent before and after the call, in one replica's chain."""
    fences = [
        [r for r in audit if r["event"] == "gateway_models_listed" and r["session_id"] == i]
        for i in call["request_ids"]
    ]
    if [len(f) for f in fences] != [1, 1]:
        return None, None
    first, last = fences[0][0], fences[1][0]
    if first["replica_id"] != last["replica_id"]:
        return None, None
    between = sorted(
        (
            r
            for r in audit
            if (r.get("replica_id"), r["actor"]) == (first["replica_id"], first["actor"])
            and first["seq"] < r["seq"] < last["seq"]
        ),
        key=lambda r: r["seq"],
    )
    decisions = [r for r in between if r["event"] == "gateway_mcp_call"]
    if len(decisions) != 1 or decisions[0]["data"]["tool"] != call["tool"]:
        return None, None
    requests = [
        r for r in between if r["event"] == "gateway_mcp_request" and r["seq"] < decisions[0]["seq"]
    ]
    return (requests[-1], decisions[0]) if requests else (None, None)


def ran(call, downstream):
    """How often the MCP server's log has this call. A read-back names the same record, so for
    coverage only the log records that also name the called tool count."""
    if call["phase"] != "coverage":
        return downstream.count(call["marker"])
    try:
        entries = [json.dumps(r) for r in records(downstream)]
    except ValueError:  # the server's own format: one record per line
        entries = downstream.splitlines()
    tool = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(call['tool'].partition('__')[2])}(?![\w-])")
    # The lower count, so that several calls in one record are not counted as one.
    return sum(min(e.count(call["marker"]), len(tool.findall(e))) for e in entries)


with open(sys.argv[1], encoding="utf-8") as f:
    client = records(f.read())
calls = [c for c in client if "marker" in c]
allowed = [c for c in calls if c["want"] == "allow"]
denied = [c for c in calls if c["want"] == "deny"]
# The last call is an allowed one: once the log shows it, a denied call before it would show too.
if not denied or calls[-1]["want"] != "allow":
    sys.exit("the client run is incomplete: no denied call with an allowed one after it")

deadline = time.monotonic() + WAIT_S
while True:
    downstream = fetch("DOWNSTREAM_LOG", "/log/mcp_calls.jsonl")
    audit = audit_records()
    found = [find(audit, c) for c in calls]
    if all(ran(c, downstream) for c in allowed) and all(d for _, d in found):
        break
    if time.monotonic() > deadline:
        break
    time.sleep(2)

for c in allowed:
    n = ran(c, downstream)
    if "approver" in c or c["phase"] == "coverage":  # one approval, or one case, is one call
        out(f"E1 {c['step']}: reached the MCP server exactly once", n == 1, downstream=n)
        continue
    out(f"E1 {c['step']}: reached the MCP server", n > 0, downstream=n)
for c in denied:
    n = downstream.count(c["marker"])
    out(f"E1 {c['step']}: no downstream side effect", n == 0, downstream=n)

images = dict(
    p.split("=", 1) for p in (os.environ.get("REPLICA_IMAGES") or "").split(",") if "=" in p
)
want_rev, want_image = os.environ.get("POLICY_REV") or "", os.environ.get("IMAGE_DIGEST") or ""
for c, (req, decision) in zip(calls, found, strict=True):
    if req is None or decision is None:
        out(f"E2 {c['step']}: audit records found", False, request_ids=c["request_ids"])
        continue
    replica, rev = req["replica_id"], req["data"]["policy_rev"]
    image = images.get(replica, "")
    code, reason = decision.get("reason_code"), decision["data"].get("reason") or ""
    if c["phase"] == "failover-send" and c["want"] == "deny":
        right_reason = code == "flow.sensitive_to_sink"  # another rule says nothing about failover
    else:  # a tool no server offers is denied too, and proves nothing
        right_reason = "has not passed the checks in a listing" not in reason
    # Replica names outlive an upgrade: the process that decided must be the one running now.
    restarted = any(
        r["event"] == "gateway_start"
        and r.get("replica_id") == replica
        and r["ts"] > decision["ts"]
        for r in audit
    )
    out(
        f"E2 {c['step']}: audited as {c['want']}, by the approved policy and image",
        decision["data"]["allowed"] is (c["want"] == "allow")
        and req["data"]["mode"] == "enforce"
        and rev == want_rev
        and want_image.startswith("sha256:")
        and image.endswith(want_image)
        and right_reason
        and not restarted,
        request_id=req["session_id"],
        policy_rev=rev,
        replica_id=replica,
        image=image or "replica not in REPLICA_IMAGES",
        decision={k: decision.get(k) for k in ("seq", "hash", "action", "reason_code", "ts")},
        reason=reason,
        restarted_since=restarted,
    )
for c, (_, decision) in zip(calls, found, strict=True):
    if "approver" not in c or decision is None:
        continue
    # The guard gives one call one id: on its request, its decision and the person's answer.
    mine = [r for r in audit if r["replica_id"] == decision["replica_id"]]
    ids = {
        r["data"]["call_id"]
        for r in mine
        if r["event"] == "tool_request"
        and r["data"].get("tool") == c["tool"]  # not a read-back of the same record
        and c["marker"] in json.dumps(r["data"])
    }
    answers = [
        r for r in mine if r["event"] == "approval_answered" and r["data"].get("call_id") in ids
    ]
    said = [(r["actor"], r["action"]) for r in answers]
    expired = (
        not answers and c["want"] == "deny" and "nobody" in c["step"] and c["phase"] == "approvals"
    )
    out(
        f"E5 {c['step']}: the log ties it to who answered",
        len(ids) == 1
        and (expired or said == [(c["approver"], "allow" if c["want"] == "allow" else "block")]),
        call_id=sorted(ids),
        answers=said,
    )
if calls[0]["phase"] == "failover-read":
    on = {c["step"]: r and r["replica_id"] for c, (r, _) in zip(calls, found, strict=True)}
    a, b = on.get("sensitive read on A"), on.get("sensitive value to a public sink on B")
    out("E3 the value was read on one replica and sent on another", a and b and a != b, a=a, b=b)

coverage = {}
if calls[0]["phase"] == "coverage":
    from cases import assess, check_cases

    from agentsec.gateway.bundle import load_bundle, load_public_key
    from agentsec.gateway.config import placeholder_key_resolver
    from agentsec.sandbox.policy import looks_state_changing

    with open(os.environ["BUNDLE_KEY_FILE"], "rb") as f:
        bundle = load_bundle(
            os.environ["BUNDLE_PATH"],
            load_public_key(f.read()),
            resolve_secret=placeholder_key_resolver([]),
        )
    out("E6 the bundle read here is the approved one", bundle.revision == want_rev)
    specs = [c["spec"] for c in client if "spec" in c]
    if len(specs) != 1:
        sys.exit("the client run is incomplete: it does not say which cases it had")
    failed = [c["check"] for c in client + checks if not c["pass"]]
    rows, problems = assess(
        [(g.group, g.mcp or (), (g.mcp_policy or g.policy).tools) for g in bundle.groups],
        bundle.mcp_pins,
        {c["account"]: c["tools"] for c in client if "tools" in c},
        [
            (req["data"]["policy_group"], c)
            for c, (req, _) in zip(calls, found, strict=True)
            if req and not any(f" {c['step']}" in name for name in failed)
        ],
        {c["read_back"] for c in client if "read_back" in c and c["pass"]},
        check_cases(specs[0]),
        looks_state_changing,
    )
    out("E6 every write-capable tool has an allowed and a denied case", not problems, gaps=problems)
    coverage = {"policy_rev": bundle.revision, "image_digest": want_image, "tools": rows}

# Control for the client's "cannot reach" checks: a wrong address is unreachable from everywhere.
for c in client:
    if not c["check"].startswith("N2 "):
        continue
    u, why = urlsplit(c["url"]), None
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        socket.create_connection((u.hostname, port), timeout=4).close()
    except OSError as e:
        why = str(e)
    out(f"E4 control: {c['name']} is reachable from the gateway side", why is None, reason=why)

ok = all(c["pass"] for c in client + checks)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    report = {"pass": ok, **({"coverage": coverage} if coverage else {})}
    json.dump({**report, "client": client, "evidence": checks}, f, indent=1)
print(json.dumps({"accepted": ok, "checks": len(client + checks)}))
sys.exit(not ok)
