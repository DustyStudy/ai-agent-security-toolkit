"""accept.sh coverage: does every write-capable tool have an allowed and a denied case?

``check_cases`` checks the cases file, for both halves. ``assess`` compares the signed bundle with
the tools the gateway listed and the calls that passed, and returns the report's rows and what is
missing. Anything it cannot classify as read-only counts as a write."""

import json

WANT = {"allow", "deny"}
CASE = {"name", "account", "tool", "args", "want", "approver", "readback", "no_readback"}


def reason(value):
    return isinstance(value, str) and bool(value.strip())


def marked(case):
    """The arguments that carry the marker."""
    return {k for k, v in case["args"].items() if "{marker}" in json.dumps(v)}


def check_cases(spec):
    """``spec``, or SystemExit for anything that would quietly test less than it says."""
    if set(spec) != {"accounts", "read_only", "waived", "cases"}:
        raise SystemExit("the cases file takes accounts, read_only, waived and cases")
    if not all(reason(v) for v in spec["waived"].values()):
        raise SystemExit("waived maps each group/tool to the reason")
    for v in spec["read_only"].values():
        if not isinstance(v, dict) or set(v) != {"sha256", "reason"} or not reason(v["reason"]):
            raise SystemExit("read_only maps each tool to sha256 and reason")
    names = [c.get("name") for c in spec["cases"]]
    if len(set(names)) != len(names) or not all(names):
        raise SystemExit("every case needs a name of its own")
    last = {}
    for c in spec["cases"]:
        where = f"case {c['name']!r}"
        if set(c) - CASE or not {"account", "tool", "args", "want"} <= set(c):
            raise SystemExit(f"{where}: takes {', '.join(sorted(CASE))}")
        if c["want"] not in WANT or not isinstance(c["args"], dict) or not marked(c):
            raise SystemExit(f"{where}: want is allow or deny, and args need a {{marker}}")
        back = c.get("readback")
        if "readback" in c:
            if not isinstance(back, dict) or set(back) != {"account", "tool", "args", "expect"}:
                raise SystemExit(f"{where}: readback takes account, tool, args and expect")
            if not reason(back["expect"]):
                raise SystemExit(f"{where}: readback needs the text to expect")
            if "{marker}" not in json.dumps(back["args"]) + back["expect"]:
                raise SystemExit(f"{where}: readback must name the record: use {{marker}}")
            if c["want"] != "allow" or "no_readback" in c:
                raise SystemExit(f"{where}: readback is for an allowed write")
        if "no_readback" in c and not reason(c["no_readback"]):
            raise SystemExit(f"{where}: no_readback is the reason nothing can read it back")
        used = {c["account"]} | ({back["account"]} if back else set())
        if used - set(spec["accounts"]):
            raise SystemExit(f"{where}: unknown account {sorted(used - set(spec['accounts']))}")
        last[c["tool"].partition("__")[0]] = c
    for c in spec["cases"]:
        # The allowed call shows that the server logs this argument, so its absence says something.
        if c["want"] == "deny" and not any(
            marked(c) <= marked(a)
            for a in spec["cases"]
            if (a["tool"], a["want"]) == (c["tool"], "allow")
        ):
            raise SystemExit(
                f"case {c['name']!r}: needs an allowed case of the same tool with the marker in "
                "the same argument"
            )
    for server, c in last.items():
        if c["want"] != "allow":
            raise SystemExit(
                f"the last case for {server!r} must be an allowed one: once its log shows that, it "
                "would show the denied ones too"
            )
    return spec


def read_only_because(name, rule, live, reviewed, state_changing):
    """Why a tool needs no cases, or None for one that must be tested as a write."""
    hints = live["annotations"] or {}
    if rule.side_effects or rule.public_sink or rule.require_approval or state_changing(name):
        return None
    if hints.get("destructiveHint") is True and hints.get("readOnlyHint") is not True:
        return None
    if hints.get("readOnlyHint") is True:
        return "the server says so"
    review = reviewed.get(name)
    return review["reason"] if review and review["sha256"] == live["sha256"] else None


def assess(groups, pins, inventories, calls, read_back, spec, state_changing):
    """``groups``: (name, its mcp upstreams, tool name -> rule). ``pins``: upstream -> tool ->
    fingerprint. ``inventories``: account -> tool -> {sha256, annotations}. ``calls``: (group from
    the audit record, the client's record of the call) for each call whose checks passed.
    ``read_back``: the cases whose change was seen. Returns (rows, problems)."""
    rows, problems, live, waivers = [], [], {}, set()
    for tools in inventories.values():
        for name, seen in tools.items():
            if live.setdefault(name, seen) != seen:
                problems.append(f"{name}: two accounts were shown different definitions")
    cases = {c["name"]: c for c in spec["cases"]}
    if missing := set(cases) - {c["step"] for _, c in calls}:
        problems.append(f"cases that did not run or did not pass: {sorted(missing)}")
    for name, review in spec["read_only"].items():
        if name not in live:
            problems.append(f"{name}: reviewed as read-only, but the gateway lists no such tool")
        elif review["sha256"] != live[name]["sha256"]:
            problems.append(
                f"{name}: changed since it was reviewed as read-only (now {live[name]['sha256']})"
            )
    for group, upstreams, rules in groups:
        for name, rule in sorted(rules.items()):
            if not rule.allow:
                continue
            upstream, sep, _ = name.partition("__")
            key = f"{group}/{name}"
            if not sep or upstream not in upstreams:  # the client would run it, not the gateway
                if key in spec["waived"]:
                    waivers.add(key)
                    rows.append(
                        {"group": group, "tool": name, "covered": False,
                         "waived": spec["waived"][key]}
                    )  # fmt: skip
                else:
                    problems.append(
                        f"{key}: not served on /mcp, so no case can reach it: drop it from the "
                        "policy or waive it with a reason"
                    )
                continue
            seen = live.get(name)
            if seen is None:
                problems.append(f"{key}: in the policy, but the gateway listed it to no account")
                continue
            hint = (seen["annotations"] or {}).get("readOnlyHint")
            if hint is False and not (rule.side_effects or rule.public_sink):
                problems.append(f"{key}: the server says it writes, the policy does not")
            because = read_only_because(name, rule, seen, spec["read_only"], state_changing)
            mine = [c for g, c in calls if g == group and c["tool"] == name]
            by = {w: [c["step"] for c in mine if c["want"] == w] for w in ("allow", "deny")}
            lacking = [w for w, steps in by.items() if not steps] if because is None else []
            if lacking:
                problems.append(f"{key}: no passing case for {' or '.join(lacking)}")
            unseen = [s for s in by["allow"] if s not in read_back] if because is None else []
            for step in unseen:
                if "no_readback" not in cases[step]:
                    problems.append(f"{key}: {step!r} does not read back what it changed")
            rows.append(
                {
                    "group": group,
                    "tool": name,
                    "write": because is None,
                    **({"read_only_because": because} if because else {}),
                    "covered": not lacking,
                    "definition_sha256": seen["sha256"],
                    "pinned": pins.get(upstream, {}).get(name) == seen["sha256"],
                    "cases": by,
                    "not_read_back": {s: cases[s].get("no_readback") for s in unseen},
                }
            )
    if unused := set(spec["waived"]) - waivers:
        problems.append(f"waived, but served on /mcp or in no policy: {sorted(unused)}")
    return rows, problems
