"""accept.sh coverage: does every write-capable tool have an allowed and a denied case?

``read_cases`` checks the cases file, for both halves. ``assess`` compares the signed bundle with
the tools the gateway listed and the calls that were made, and returns the report's rows and what
is missing. Anything it cannot classify as read-only counts as a write."""

import json

WANT = {"allow", "deny"}
CASE = {"name", "account", "tool", "args", "want", "approver", "readback", "no_readback"}


def read_cases(path):
    """The cases file, or SystemExit for anything that would quietly test less than it says."""
    with open(path, encoding="utf-8") as f:
        spec = json.load(f)
    if set(spec) != {"accounts", "read_only", "waived", "cases"}:
        raise SystemExit("the cases file takes accounts, read_only, waived and cases")
    for key in ("read_only", "waived"):
        if not all(isinstance(v, str) and v.strip() for v in spec[key].values()):
            raise SystemExit(f"{key} maps each tool to the reason")
    names = [c.get("name") for c in spec["cases"]]
    if len(set(names)) != len(names) or not all(names):
        raise SystemExit("every case needs a name of its own")
    for c in spec["cases"]:
        where = f"case {c['name']!r}"
        if set(c) - CASE or not {"account", "tool", "args", "want"} <= set(c):
            raise SystemExit(f"{where}: takes {', '.join(sorted(CASE))}")
        if c["want"] not in WANT or "{marker}" not in json.dumps(c["args"]):
            raise SystemExit(f"{where}: want is allow or deny, and args need a {{marker}}")
        back = c.get("readback")
        if back is not None:
            if set(back) != {"account", "tool", "args", "expect"} or not back["expect"]:
                raise SystemExit(f"{where}: readback takes account, tool, args and expect")
            if "{marker}" not in json.dumps(back["args"]) + back["expect"]:
                raise SystemExit(f"{where}: readback must name the record: use {{marker}}")
            if c["want"] != "allow" or "no_readback" in c:
                raise SystemExit(f"{where}: readback is for an allowed write")
        used = {c["account"]} | ({back["account"]} if back else set())
        if used - set(spec["accounts"]):
            raise SystemExit(f"{where}: unknown account {sorted(used - set(spec['accounts']))}")
    return spec


def writes(name, rule, live, read_only, state_changing):
    """Whether a tool must be tested as a write. ``live``: its definition as listed, or None."""
    if rule.side_effects or rule.public_sink or state_changing(name):
        return True
    hint = ((live or {}).get("annotations") or {}).get("readOnlyHint")
    return hint is not True and name not in read_only


def assess(groups, pins, inventories, calls, spec, state_changing):
    """``groups``: (name, its mcp upstreams, tool name -> rule). ``pins``: upstream -> tool ->
    fingerprint. ``inventories``: account -> tool -> {sha256, annotations}. ``calls``: (group from
    the audit record, the client's record of the call). Returns (rows, problems)."""
    rows, problems, live, waivers = [], [], {}, set()
    for tools in inventories.values():
        for name, seen in tools.items():
            if live.setdefault(name, seen) != seen:
                problems.append(f"{name}: two accounts were shown different definitions")
    cases = {c["name"]: c for c in spec["cases"]}
    if missing := set(cases) - {c["step"] for _, c in calls}:
        problems.append(f"cases that did not run: {sorted(missing)}")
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
            write = writes(name, rule, seen, spec["read_only"], state_changing)
            mine = [c for g, c in calls if g == group and c["tool"] == name]
            by = {w: [c["step"] for c in mine if c["want"] == w] for w in ("allow", "deny")}
            lacking = [w for w, steps in by.items() if not steps] if write else []
            if lacking:
                problems.append(f"{key}: no case for {' or '.join(lacking)}")
            for step in by["allow"] if write else ():
                if not {"readback", "no_readback"} & set(cases[step]):
                    problems.append(f"{key}: {step!r} does not read back what it changed")
            rows.append(
                {
                    "group": group,
                    "tool": name,
                    "write": write,
                    "covered": not lacking,
                    "definition_sha256": seen["sha256"],
                    "pinned": pins.get(upstream, {}).get(name) == seen["sha256"],
                    "cases": by,
                }
            )
    if unused := set(spec["waived"]) - waivers:
        problems.append(f"waived, but served on /mcp or in no policy: {sorted(unused)}")
    return rows, problems
