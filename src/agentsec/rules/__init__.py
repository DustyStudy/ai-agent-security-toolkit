"""Versioned detection and DLP rule data, loaded from YAML and validated at load.

Each file under ``rules/<kind>/<name>.yaml`` holds::

    schema_version: 1          # the file format, checked against schemas/rules.schema.json
    ruleset_version: "1.0.0"   # bumped whenever a pattern changes
    rules:
      - id: <unique id>
        pattern: <regex source, exactly as the code used it>
        flags: [IGNORECASE, ...]   # optional, names from the re module

Callers use ``load(kind, name)``; each file is parsed, validated and compiled once.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

import yaml

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: str
    flags: int = 0
    description: str = ""

    def compile(self) -> re.Pattern[str]:
        return re.compile(self.pattern, self.flags)


@dataclass(frozen=True)
class Ruleset:
    kind: str
    name: str
    ruleset_version: str
    rules: tuple[Rule, ...]

    def get(self, rule_id: str) -> Rule:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        raise KeyError(f"no rule {rule_id!r} in {self.kind}/{self.name}")

    def pattern(self, rule_id: str) -> str:
        return self.get(rule_id).pattern

    def compile(self, rule_id: str) -> re.Pattern[str]:
        return self.get(rule_id).compile()

    def patterns(self, prefix: str = "") -> tuple[str, ...]:
        """Pattern sources whose id starts with ``prefix``, in file order."""
        return tuple(r.pattern for r in self.rules if r.id.startswith(prefix))


_TOP_KEYS = {"schema_version", "ruleset_version", "description", "rules"}
_RULE_KEYS = {"id", "pattern", "flags", "description"}
_FLAGS = {"IGNORECASE", "MULTILINE", "DOTALL", "VERBOSE", "ASCII", "UNICODE"}
_ID = re.compile(r"[a-z0-9_.-]+")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def _validate(data: Any, where: str) -> None:
    """The checks of schemas/rules.schema.json, by hand: jsonschema costs ~0.2 s of import
    time in every short-lived process (one per hook call). A test runs the real schema too."""

    def bad(why: str) -> ValueError:
        return ValueError(f"{where}: {why}")

    if not isinstance(data, dict):
        raise bad("must be a mapping")
    if unknown := set(data) - _TOP_KEYS:
        raise bad(f"unknown key(s) {sorted(unknown)}")
    for key in ("schema_version", "ruleset_version", "rules"):
        if key not in data:
            raise bad(f"{key!r} is required")
    version = data["schema_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise bad("schema_version must be a positive integer")
    if not isinstance(data["ruleset_version"], str) or not _VERSION.fullmatch(
        data["ruleset_version"]
    ):
        raise bad("ruleset_version must look like 1.2.3")
    if not isinstance(data.get("description", ""), str):
        raise bad("description must be a string")
    if not isinstance(data["rules"], list):
        raise bad("rules must be a list")
    for i, raw in enumerate(data["rules"]):
        if not isinstance(raw, dict):
            raise bad(f"rules[{i}] must be a mapping")
        if unknown := set(raw) - _RULE_KEYS:
            raise bad(f"rules[{i}]: unknown key(s) {sorted(unknown)}")
        if not isinstance(raw.get("id"), str) or not _ID.fullmatch(raw["id"]):
            raise bad(f"rules[{i}]: id must match ^[a-z0-9_.-]+$")
        if not isinstance(raw.get("pattern"), str):
            raise bad(f"rules[{i}] ({raw['id']}): pattern must be a string")
        flags = raw.get("flags", [])
        if (
            not isinstance(flags, list)
            or len(set(map(str, flags))) != len(flags)
            or not set(flags) <= _FLAGS
        ):
            raise bad(f"rules[{i}] ({raw['id']}): flags must be unique names from {sorted(_FLAGS)}")
        if not isinstance(raw.get("description", ""), str):
            raise bad(f"rules[{i}] ({raw['id']}): description must be a string")


@cache
def load(kind: str, name: str) -> Ruleset:
    """Load and validate ``rules/<kind>/<name>.yaml``; raises ValueError on a bad file."""
    where = f"rules/{kind}/{name}.yaml"
    data = yaml.safe_load(
        resources.files("agentsec.rules").joinpath(kind, f"{name}.yaml").read_text("utf-8")
    )
    _validate(data, where)
    if data["schema_version"] != SCHEMA_VERSION:
        raise ValueError(
            f"{where}: schema_version {data['schema_version']} is not {SCHEMA_VERSION}"
        )
    rules = []
    seen: set[str] = set()
    for raw in data["rules"]:
        if raw["id"] in seen:
            raise ValueError(f"{where}: duplicate rule id {raw['id']!r}")
        seen.add(raw["id"])
        flags = 0
        for flag in raw.get("flags", []):
            flags |= getattr(re, flag)
        rule = Rule(raw["id"], raw["pattern"], flags, raw.get("description", ""))
        try:
            rule.compile()  # a broken pattern fails at load, not at first match
        except re.error as exc:
            raise ValueError(f"{where}: rule {rule.id!r} does not compile: {exc}") from exc
        rules.append(rule)
    return Ruleset(kind, name, data["ruleset_version"], tuple(rules))
