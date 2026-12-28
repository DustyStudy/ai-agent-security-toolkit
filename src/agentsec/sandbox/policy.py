"""Declarative, deny-by-default tool policy.

A policy is data (YAML/JSON/dict) so it can be code-reviewed, diffed and
validated in CI separately from the agent code. Loading is strict: unknown keys
are errors, because a typo in a security policy that silently disables a rule
is worse than a crash.
"""

from __future__ import annotations

import dataclasses
import difflib
import math
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

import yaml

from agentsec import profiles

ARG_TYPES = {"string", "integer", "number", "boolean", "path", "url", "any"}


class PolicyError(ValueError):
    """Raised when a policy document is malformed."""


class YamlSyntaxError(PolicyError, yaml.YAMLError):
    """A document that is not valid YAML; still a yaml.YAMLError for callers that catch that."""


class _UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML that refuses duplicate mapping keys (same check as configscan._YamlLoader)."""

    def construct_document(self, node: Any) -> Any:
        # PyYAML keeps the last duplicate, so a second `Bash:` block would silently replace
        # the first and drop its approval and taint gating. Every mapping in the document,
        # including one that appears only as a merge value (`<<: {a: 1, a: 2}`), is checked
        # once before construction folds `<<` merges into node.value (an override of a
        # merged key is not a duplicate).
        merge = "tag:yaml.org,2002:merge"
        seen: set[int] = set()
        stack = [node]
        while stack:
            current = stack.pop()
            if id(current) in seen or isinstance(current, yaml.ScalarNode):
                continue
            seen.add(id(current))
            if isinstance(current, yaml.MappingNode):
                if sum(k.tag == merge for k, _ in current.value) > 1:  # the last `<<` would win
                    line = current.start_mark.line + 1
                    raise PolicyError(f"more than one `<<` merge in the mapping on line {line}")
                keys = [
                    self.construct_object(k, deep=True) for k, _ in current.value if k.tag != merge
                ]
                try:
                    duplicate = len(set(keys)) != len(keys)
                except TypeError:  # an unhashable key: PyYAML's own error follows
                    duplicate = False
                if duplicate:
                    line = current.start_mark.line + 1
                    raise PolicyError(f"duplicate key in the mapping that starts on line {line}")
                stack += [n for pair in current.value for n in pair]
            else:
                stack += current.value
        return super().construct_document(node)


def load_yaml_strict(text: str | bytes | IO[str]) -> Any:
    """``yaml.safe_load`` that raises PolicyError on a duplicate mapping key or bad YAML."""
    try:
        return yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError as exc:
        raise YamlSyntaxError(yaml_error_text(exc)) from exc


def yaml_error_text(exc: yaml.YAMLError) -> str:
    """Error class and position only: YAML's own message quotes the file, which may hold a secret."""
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
    where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
    return f"invalid YAML ({type(exc).__name__}){where}"


@dataclass
class ArgRule:
    type: str = "string"
    required: bool = False
    enum: list[Any] | None = None
    pattern: str | None = None  # must fully match (strings)
    deny_patterns: list[str] = field(default_factory=list)  # must not match (search)
    max_length: int | None = None
    minimum: float | None = None
    maximum: float | None = None
    # path
    roots: list[str] = field(default_factory=list)
    # url
    schemes: list[str] = field(default_factory=lambda: ["https"])
    hosts: list[str] = field(default_factory=list)
    block_private: bool = True
    # None = automatic: resolve when block_private is on and there is no host allowlist, since
    # then any name (e.g. 127.0.0.1.nip.io) could point at a private address.
    resolve_dns: bool | None = None
    # Set from the policy's ``files`` section, not by a policy key: the folder rules, checked
    # again on every call. ``roots`` is only checked against them at load, so a symlink on a
    # tool's own root, retargeted later, would otherwise move the root out of them.
    # Keyword-only and in __init__, so dataclasses.replace() keeps it; never a policy-file key.
    files_roots: list[str] = field(default_factory=list, kw_only=True, repr=False)


@dataclass
class ToolRule:
    name: str = ""
    allow: bool = True
    description: str = ""
    side_effects: bool = False  # writes, sends, deletes, spends money, egresses data
    returns_untrusted: bool = False  # output contains attacker-influenceable text
    require_approval: bool = False
    max_calls: int | None = None  # per session
    allow_extra_args: bool = False
    args: dict[str, ArgRule] = field(default_factory=dict)
    # Write-back data flow: what this tool returns is internal; a public_sink tool must not
    # repeat it (see agentsec.sandbox.argchecks).
    returns_sensitive: bool = False
    public_sink: bool = False  # its arguments reach people outside (comment, form, issue)
    # Overrides of the policy's arg_checks for this tool, e.g. {"sql": "off"} for a SQL tool.
    arg_checks: dict[str, str] = field(default_factory=dict)
    # Arguments of a side_effects tool that may carry untrusted data (an email body, not its
    # recipient): value labels (flow.value_labels) do not refuse untrusted data in them.
    accepts_untrusted: list[str] = field(default_factory=list)


@dataclass
class TaintPolicy:
    enabled: bool = True
    # What to do with a side-effecting tool once the session has touched untrusted content.
    action: str = "deny"  # "deny" | "approve"


@dataclass
class DataflowPolicy:
    # What to do with a public_sink call that repeats a returns_sensitive tool's output.
    action: str = "deny"  # "deny" | "approve"
    # Also record what DLP finds (but emails) in any tool's result, and refuse a side_effects
    # call (a file write, a request, a message) that repeats it. Off: it stops an agent that
    # files PII into a CRM as its job.
    dlp_results: bool = False


@dataclass
class FlowPolicy:
    """Per-value information flow (agentsec.flow) inside ToolGuard."""

    # Label what returns_untrusted / returns_sensitive tools return, and refuse a side_effects
    # call whose argument repeats untrusted data (outside accepts_untrusted).
    value_labels: bool = False
    action: str = "deny"  # "deny" | "approve"
    # A call that fits the session's fixed plan (Session.plan), with untrusted data only in
    # accepts_untrusted arguments, is not refused for session taint.
    plan_waives_taint: bool = False


@dataclass
class RateLimit:
    """At most ``max_calls`` tool calls per session in any ``window_s`` seconds."""

    max_calls: int = 60
    window_s: float = 60.0


@dataclass
class FilesPolicy:
    """Folders the agent may touch, for every ``type: path`` argument of every tool.

    A path argument of a ``side_effects`` tool is a write and gets ``write_roots`` (or, when
    that is empty, ``read_roots``); any other path argument is a read and gets ``read_roots``.
    An argument without its own ``roots`` inherits them; one with its own must sit inside
    them. ``deny_patterns`` are added to every path argument.
    """

    read_roots: list[str] = field(default_factory=list)
    write_roots: list[str] = field(default_factory=list)
    deny_patterns: list[str] = field(default_factory=list)


@dataclass
class Policy:
    tools: dict[str, ToolRule] = field(default_factory=dict)
    taint: TaintPolicy = field(default_factory=TaintPolicy)
    max_total_calls: int | None = None
    version: int = 1
    files: FilesPolicy = field(default_factory=FilesPolicy)
    # Content checks on every string argument: check name -> "off" | "approve" | "deny".
    arg_checks: dict[str, str] = field(default_factory=dict)
    # Policy-wide checks applied only to fetch targets (see argchecks.is_fetch_target); a
    # tool's own arg_checks entry for the check applies to all its arguments.
    arg_checks_targets_only: list[str] = field(default_factory=list)
    # Policy-wide checks skipped on tools whose job is that syntax (argchecks.is_native).
    arg_checks_native_off: list[str] = field(default_factory=list)
    dataflow: DataflowPolicy = field(default_factory=DataflowPolicy)
    rate_limit: RateLimit | None = None
    flow: FlowPolicy = field(default_factory=FlowPolicy)
    # The profile from_dict applied (agentsec.profiles); None for a Policy built in code.
    # "monitor": ToolGuard allows every call and records what it would have blocked.
    profile: str | None = None

    @property
    def monitor(self) -> bool:
        return self.profile == "monitor"

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        if not isinstance(data, dict):
            raise PolicyError("policy must be a mapping")
        data = dict(data)
        _reject_unknown(
            data,
            {
                "version", "tools", "taint", "max_total_calls", "files", "arg_checks",
                "dataflow", "rate_limit", "profile", "flow",
                "arg_checks_targets_only", "arg_checks_native_off",
            },
            "policy",
        )  # fmt: skip
        profile = data.get("profile")
        if profile is not None and not isinstance(profile, str):
            raise PolicyError("profile must be a string")
        try:
            profile = profiles.resolve(profile)
        except ValueError as exc:
            raise PolicyError(str(exc)) from exc
        if "arg_checks" in data and data["arg_checks"] is None:
            # A YAML key left with only comments under it: it would turn every check off.
            raise PolicyError("arg_checks is empty (null); write arg_checks: {} to turn all off")
        # Settings the policy leaves out come from the profile; an explicit one always wins
        # (`arg_checks: {}` or `max_total_calls: null` turn them off).
        for scope in ("arg_checks_targets_only", "arg_checks_native_off"):
            if scope not in data:
                # From the profile only with the profile's own checks: explicit arg_checks
                # apply as written.
                default = "arg_checks" not in data
                data[scope] = profiles.value("tools." + scope, profile) if default else []
        for name in ("arg_checks", "max_total_calls", "rate_limit"):
            if name not in data:
                data[name] = profiles.value("tools." + name, profile)
        for section, keys in (
            ("dataflow", ("dlp_results",)),
            ("flow", ("value_labels", "plan_waives_taint", "action")),
        ):
            raw = data.get(section)
            raw = {} if raw is None else raw  # `flow: false` is a mistake, refused below
            if isinstance(raw, dict):
                data[section] = {
                    **{k: profiles.value(f"tools.{section}.{k}", profile) for k in keys},
                    **raw,
                }  # fmt: skip
        tools_raw = data.get("tools")
        tools_raw = {} if tools_raw is None else tools_raw
        if not isinstance(tools_raw, dict):
            raise PolicyError("'tools' must be a mapping of tool name -> rule")
        if not all(isinstance(name, str) for name in tools_raw):
            raise PolicyError("tool names must be strings")
        tools = {name: _build_tool(name, raw) for name, raw in tools_raw.items()}
        # A blank `files:` (every entry commented out) is an error: it would drop the folder rules.
        files = _build(FilesPolicy, data.get("files", {}), "files")
        _apply_files(files, tools)
        taint_raw = data.get("taint")
        taint = _build(TaintPolicy, {} if taint_raw is None else taint_raw, "taint")
        if taint.action not in ("deny", "approve"):
            raise PolicyError("taint.action must be 'deny' or 'approve'")
        arg_checks = _build_arg_checks(data.get("arg_checks"), "arg_checks")
        from agentsec.sandbox.argchecks import CHECKS

        for scope in ("arg_checks_targets_only", "arg_checks_native_off"):
            listed = data[scope]
            if not (isinstance(listed, list) and all(c in CHECKS for c in listed)):
                raise PolicyError(f"{scope} must be a list of {', '.join(CHECKS)}")
        dataflow = _build(DataflowPolicy, data["dataflow"], "dataflow")
        if dataflow.action not in ("deny", "approve"):
            raise PolicyError("dataflow.action must be 'deny' or 'approve'")
        rate_raw = data.get("rate_limit")
        rate = None if rate_raw is None else _build(RateLimit, rate_raw, "rate_limit")
        if rate is not None and not (rate.max_calls >= 1 and rate.window_s > 0):
            raise PolicyError("rate_limit needs max_calls >= 1 and window_s > 0")
        flow = _build(FlowPolicy, data["flow"], "flow")
        if flow.action not in ("deny", "approve"):
            raise PolicyError("flow.action must be 'deny' or 'approve'")
        max_total = data.get("max_total_calls")
        if max_total is not None and not (_is_int(max_total) and max_total >= 0):
            raise PolicyError("max_total_calls must be a non-negative integer")
        from agentsec.policy import check_version

        version = check_version(data)  # 1 or 2; a newer version needs a newer agentsec
        return cls(
            tools=tools,
            taint=taint,
            max_total_calls=max_total,
            version=version,
            files=files,
            arg_checks=arg_checks,
            arg_checks_targets_only=list(data["arg_checks_targets_only"]),
            arg_checks_native_off=list(data["arg_checks_native_off"]),
            dataflow=dataflow,
            rate_limit=rate,
            flow=flow,
            profile=profile,
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> Policy:
        """Same as :func:`agentsec.policy.load_policy` (v1 files migrate with a warning)."""
        from agentsec.policy import load_policy

        return load_policy(path)

    # --------------------------------------------------------------- inspection
    def lint(self) -> list[str]:
        """Non-fatal advice about risky-looking rules."""
        notes: list[str] = []
        from agentsec.sandbox.argchecks import CHECKS

        missing = [c for c in CHECKS if c not in self.arg_checks]
        if self.profile and self.arg_checks and missing:
            notes.append(
                f"arg_checks lists some checks: {', '.join(missing)} are off (an explicit "
                "arg_checks replaces the profile's; list them to keep them)"
            )
        sources = [n for n, r in self.tools.items() if r.allow and r.returns_sensitive]
        sinks = [n for n, r in self.tools.items() if r.allow and r.public_sink]
        if sources and not sinks:
            notes.append("returns_sensitive tools but no public_sink tool: data flow is unchecked")
        if sinks and not sources and not self.dataflow.dlp_results:
            notes.append("public_sink tools but no returns_sensitive tool: data flow is unchecked")
        if (self.files.read_roots or self.files.write_roots) and not any(
            arg.type == "path" for r in self.tools.values() if r.allow for arg in r.args.values()
        ):
            notes.append("files has roots but no allowed tool has a type: path argument")
        for name, rule in self.tools.items():
            if not rule.allow:
                continue
            gated = rule.require_approval or (rule.side_effects and self.taint.enabled)
            if not gated and _HOST_CONTROL.search(_snake(name)):
                notes.append(
                    f"{name}: runs commands or writes the registry with neither "
                    "require_approval nor taint gating"
                )
            if not rule.side_effects and looks_state_changing(name):
                notes.append(
                    f"{name}: name looks state-changing but side_effects is false, so taint "
                    "does not gate it"
                )
            if rule.side_effects and not rule.args and not rule.allow_extra_args:
                notes.append(f"{name}: side-effecting tool with no argument constraints")
            if rule.side_effects and not rule.require_approval and not self.taint.enabled:
                notes.append(f"{name}: side-effecting, no approval, and taint tracking is off")
            if rule.allow_extra_args:
                notes.append(f"{name}: allow_extra_args passes unchecked arguments to the tool")
            for arg_name, arg in rule.args.items():
                if arg.type == "any":
                    notes.append(f"{name}.{arg_name}: type 'any' is not validated")
                if arg.type == "url" and not arg.hosts:
                    notes.append(f"{name}.{arg_name}: url argument without a host allowlist")
                    if arg.resolve_dns is False and arg.block_private:
                        notes.append(
                            f"{name}.{arg_name}: resolve_dns is off, so hostnames that resolve "
                            "to private addresses are allowed"
                        )
                if arg.type == "url" and not arg.block_private:
                    notes.append(f"{name}.{arg_name}: block_private is off (SSRF exposure)")
                if arg.type == "path" and not arg.roots:
                    notes.append(f"{name}.{arg_name}: path argument without roots")
                bounds = (arg.max_length, arg.pattern, arg.enum)
                if arg.type == "string" and all(b is None for b in bounds):
                    notes.append(f"{name}.{arg_name}: unbounded string argument")
        return notes


# Verbs that name a write, send or delete; a tool so named without side_effects escapes taint.
_STATE_CHANGING = re.compile(
    r"(?:^|[_\-.])(?:create|delete|remove|update|set|change|modify|edit|write|send|post|"
    r"forward|reply|publish|upload|transfer|pay|grant|revoke|invite|add|reset|disable|enable|"
    r"approve|execute|exec|run|deploy|merge|push|submit|purchase|refund|"
    r"subscribe|unsubscribe|move|rename|drop|insert)(?:$|[_\-.])",
    re.IGNORECASE,
)


# Tools that hand the model the host: a shell, a command runner, the Windows registry.
_HOST_CONTROL = re.compile(
    r"shell|command|registry|powershell"
    r"|(?:^|[_\-.])(?:bash|pwsh|cmd|exec|execute|terminal|reg)(?:$|[_\-.])",
    re.IGNORECASE,
)


def looks_state_changing(name: str) -> bool:
    """Whether a tool name has a write/send/delete verb as a word (snake, kebab or camel case)."""
    return bool(_STATE_CHANGING.search(_snake(name)))


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)


def dns_check_enabled(rule: ArgRule) -> bool:
    """Whether a URL rule resolves hostnames to check for private addresses."""
    if rule.resolve_dns is not None:
        return rule.resolve_dns
    return rule.block_private and not rule.hosts


def _reject_unknown(data: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(data) - allowed
    if unknown:
        hints = [
            f"{key!r} -> {close[0]!r}"
            for key in sorted(unknown, key=str)
            if (close := difflib.get_close_matches(str(key), sorted(allowed), n=1))
        ]
        hint = f"; did you mean {', '.join(hints)}?" if hints else ""
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}{hint}")


reject_unknown = _reject_unknown


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


is_int = _is_int


# kind -> (predicate, description). A quoted "false" is a truthy string, so a wrongly typed
# flag such as `allow: "false"` would otherwise *enable* a tool; reject it instead.
_KINDS: dict[str, tuple[Callable[[Any], bool], str]] = {
    "bool": (lambda v: isinstance(v, bool), "true or false"),
    "bool?": (lambda v: v is None or isinstance(v, bool), "true or false"),
    "str": (lambda v: isinstance(v, str), "a string"),
    "int": (lambda v: _is_int(v) and v >= 0, "a non-negative integer"),
    "pos": (
        lambda v: (
            isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v) and v > 0
        ),
        "a positive number",
    ),
    "int?": (lambda v: v is None or (_is_int(v) and v >= 0), "a non-negative integer"),
    "num": (
        lambda v: isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v),
        "a finite number",
    ),
    "list": (lambda v: isinstance(v, list), "a list"),
    "strs": (
        lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v),
        "a list of strings",
    ),
}
_FIELD_KINDS: dict[str, dict[str, str]] = {
    "TaintPolicy": {"enabled": "bool", "action": "str"},
    "RateLimit": {"max_calls": "int", "window_s": "pos"},
    "FlowPolicy": {"value_labels": "bool", "action": "str", "plan_waives_taint": "bool"},
    "DataflowPolicy": {"action": "str", "dlp_results": "bool"},
    "FilesPolicy": {"read_roots": "strs", "write_roots": "strs", "deny_patterns": "strs"},
    "ToolRule": {
        "name": "str",
        "allow": "bool",
        "description": "str",
        "side_effects": "bool",
        "returns_untrusted": "bool",
        "require_approval": "bool",
        "max_calls": "int?",
        "allow_extra_args": "bool",
        "returns_sensitive": "bool",
        "public_sink": "bool",
        "accepts_untrusted": "strs",
    },
    # A blank key (null, every entry under it commented out) is refused: the check would be gone.
    "ArgRule": {
        "type": "str",
        "required": "bool",
        "enum": "list",
        "pattern": "str",
        "deny_patterns": "strs",
        "max_length": "int",
        "minimum": "num",
        "maximum": "num",
        "roots": "strs",
        "schemes": "strs",
        "hosts": "strs",
        "block_private": "bool",
        "resolve_dns": "bool?",
    },
}


# The argument types whose check reads the key (validators.check_arg); other keys fit every type.
_TEXT_TYPES = ("string", "path", "url", "any")
_KEY_TYPES: dict[str, tuple[str, ...]] = {
    "roots": ("path",),
    "schemes": ("url",),
    "hosts": ("url",),
    "block_private": ("url",),
    "resolve_dns": ("url",),
    "minimum": ("integer", "number", "any"),
    "maximum": ("integer", "number", "any"),
    "pattern": _TEXT_TYPES,
    "deny_patterns": _TEXT_TYPES,
    "max_length": _TEXT_TYPES,
}


# Set by the loader, never read from a policy file.
_INTERNAL_FIELDS = frozenset({"files_roots"})


def _build(cls: type, raw: Any, where: str) -> Any:
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be a mapping")
    names = {f.name for f in dataclasses.fields(cls) if f.init} - _INTERNAL_FIELDS
    _reject_unknown(raw, names, where)
    for key, kind in _FIELD_KINDS.get(cls.__name__, {}).items():
        if key in raw and not _KINDS[kind][0](raw[key]):
            raise PolicyError(f"{where}.{key} must be {_KINDS[kind][1]}")
    return cls(**raw)


build = _build


def _inside(path: str, roots: list[str]) -> bool:
    real = os.path.normcase(os.path.realpath(path))
    for root in roots:
        top = os.path.normcase(os.path.realpath(root))
        try:
            if os.path.commonpath([real, top]) == top:
                return True
        except ValueError:  # different drives on Windows
            continue
    return False


def _apply_files(files: FilesPolicy, tools: dict[str, ToolRule]) -> None:
    for root in (*files.read_roots, *files.write_roots):
        if not os.path.isabs(root):
            raise PolicyError(f"files: root {root!r} must be an absolute path")
    for pat in files.deny_patterns:
        try:
            re.compile(pat)
        except re.error as exc:
            raise PolicyError(f"files.deny_patterns: bad regex {pat!r}: {exc}") from exc
    for name, rule in tools.items():
        ceiling = (files.write_roots or files.read_roots) if rule.side_effects else files.read_roots
        for arg_name, arg in rule.args.items():
            if arg.type != "path":
                continue
            where = f"tools.{name}.args.{arg_name}"
            if ceiling:
                arg.files_roots = list(ceiling)
                if not arg.roots:
                    arg.roots = list(ceiling)
                for root in arg.roots:
                    if not _inside(root, ceiling):
                        kind = "write" if rule.side_effects and files.write_roots else "read"
                        raise PolicyError(f"{where}: root {root!r} is outside files.{kind}_roots")
            arg.deny_patterns = list(dict.fromkeys([*arg.deny_patterns, *files.deny_patterns]))


def _build_arg_checks(raw: Any, where: str) -> dict[str, str]:
    from agentsec.sandbox.argchecks import ACTIONS, CHECKS

    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be a mapping of check -> off|approve|deny")
    _reject_unknown(raw, set(CHECKS), where)
    # YAML 1.1 reads a bare `off` as False.
    checks = {key: "off" if action is False else action for key, action in raw.items()}
    for key, action in checks.items():
        if action not in ACTIONS:
            raise PolicyError(f"{where}.{key} must be one of {', '.join(ACTIONS)}")
    return checks


def _build_tool(name: str, raw: Any) -> ToolRule:
    if not isinstance(raw, dict):
        raise PolicyError(f"tools.{name} must be a mapping")
    raw = dict(raw)
    args_raw = raw.pop("args", None)
    args_raw = {} if args_raw is None else args_raw
    if not isinstance(args_raw, dict):
        raise PolicyError(f"tools.{name}.args must be a mapping")
    raw.setdefault("name", name)
    checks = _build_arg_checks(raw.pop("arg_checks", None), f"tools.{name}.arg_checks")
    rule: ToolRule = _build(ToolRule, {**raw, "args": {}}, f"tools.{name}")
    rule.arg_checks = checks
    for arg_name, arg_raw in args_raw.items():
        if not isinstance(arg_name, str):
            # YAML 1.1 reads on/off/yes/no as bools, null/~ as None and 1 as an int: such a rule
            # never matches a (string) argument name, so allow_extra_args would let it run free.
            raise PolicyError(
                f"tools.{name}.args: argument names must be strings, got {arg_name!r}; quote it"
            )
        where = f"tools.{name}.args.{arg_name}"
        arg_raw = {} if arg_raw is None else arg_raw  # `path: false` is a mistake, not a rule
        arg: ArgRule = _build(ArgRule, arg_raw, where)
        if arg.type not in ARG_TYPES:
            raise PolicyError(f"{where}: unknown type {arg.type!r}")
        for key, value in arg_raw.items():
            types = _KEY_TYPES.get(key)
            if types and arg.type not in types and value is not None:
                raise PolicyError(
                    f"{where}: {key} needs type: {' or '.join(types)}; it does nothing on "
                    f"type: {arg.type}"
                )
        for pat in [arg.pattern, *arg.deny_patterns]:
            if pat is not None:
                try:
                    re.compile(pat)
                except re.error as exc:
                    raise PolicyError(
                        f"tools.{name}.args.{arg_name}: bad regex {pat!r}: {exc}"
                    ) from exc
        rule.args[arg_name] = arg
    for arg_name in rule.accepts_untrusted:
        if arg_name not in rule.args and not rule.allow_extra_args:
            raise PolicyError(f"tools.{name}.accepts_untrusted: {arg_name!r} is not in args")
    return rule
