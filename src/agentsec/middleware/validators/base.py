"""Validator result types: actions, violations, the validator protocol."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

REDACT_LABEL = b"agentsec-redact-v1"


def redact_key(fingerprint_key: bytes | None) -> bytes | None:
    """The key for value fingerprints in violation details, derived from ``dlp.fingerprint_key``
    so these never equal a DLP match fingerprint of the same value."""
    if fingerprint_key is None:
        return None
    return hmac.new(fingerprint_key, REDACT_LABEL, hashlib.sha256).digest()


def redact_hmac(key: bytes, value: str) -> str:
    """Keyed, so a low-entropy value (an enum member, a domain) is not reversed from a list."""
    return hmac.new(key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:16]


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
    delivered: bool = False  # refused, but the client already had it (screen_output's ``sent``)

    @property
    def redacted(self) -> bool:
        return any(v.action == Action.REDACT for v in self.violations)
