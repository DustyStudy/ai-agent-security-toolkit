"""Validator result types: actions, violations, the validator protocol."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol


class Action(StrEnum):
    BLOCK = "block"  # withhold the whole output
    REDACT = "redact"  # remove the offending span, deliver the rest
    WARN = "warn"  # report only


@dataclass(frozen=True)
class Violation:
    validator: str
    message: str
    action: Action
    # Structured, value-free description (DLP matches: kind, offset, fingerprint, ...).
    detail: dict[str, Any] | None = field(default=None, compare=False)


class OutputValidator(Protocol):
    name: str

    def check(self, text: str) -> list[Violation]: ...

    def sanitize(self, text: str) -> str: ...


@dataclass
class GuardResult:
    text: str
    allowed: bool
    violations: list[Violation] = field(default_factory=list)

    @property
    def redacted(self) -> bool:
        return any(v.action == Action.REDACT for v in self.violations)
