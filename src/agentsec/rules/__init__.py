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

import json
import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

import jsonschema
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


@cache
def _schema() -> dict[str, Any]:
    text = resources.files("agentsec.schemas").joinpath("rules.schema.json").read_text("utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


@cache
def load(kind: str, name: str) -> Ruleset:
    """Load and validate ``rules/<kind>/<name>.yaml``; raises ValueError on a bad file."""
    where = f"rules/{kind}/{name}.yaml"
    data = yaml.safe_load(
        resources.files("agentsec.rules").joinpath(kind, f"{name}.yaml").read_text("utf-8")
    )
    try:
        jsonschema.validate(data, _schema())
    except jsonschema.ValidationError as exc:
        raise ValueError(f"{where}: {exc.message}") from exc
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
