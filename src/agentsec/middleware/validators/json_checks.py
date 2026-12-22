"""JSON output checks: strict parsing, depth limits and schema validation."""

from __future__ import annotations

import json
import math
from typing import Any

import jsonschema

from agentsec.middleware.validators.base import Action, Violation, redact_hmac, redact_key


def _not_json(constant: str) -> Any:
    raise ValueError(f"{constant} is not a JSON value")


def _finite_float(text: str) -> float:
    # "1e400" is valid JSON syntax but parses to inf, which then passes a schema with no
    # maximum and re-serialises as the non-JSON token Infinity.
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range (parses to Infinity)")
    return value


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Parsers disagree on {"role": "user", "role": "admin"}: this one keeps the last, others
    # keep the first or reject it. A consumer could act on a value the schema never saw.
    doc: dict[str, Any] = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError("duplicate key in an object")
        doc[key] = value
    return doc


unique_keys = _unique_keys


# Deeper documents are refused whatever the Python version: before 3.14 the json module
# raised RecursionError on deep nesting, 3.14 parses it, and the consumer's parser may not.
MAX_JSON_DEPTH = 256
MAX_JSON_CHARS = 1_000_000


def _too_deep(doc: Any, limit: int = MAX_JSON_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(doc, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict | list):
            if depth > limit:
                return True
            children = value.values() if isinstance(value, dict) else value
            stack.extend((child, depth + 1) for child in children)
    return False


class JsonSchemaValidator:
    """For agents whose output feeds a parser: require valid JSON matching a schema.

    ``fingerprint_key`` (the policy's ``dlp.fingerprint_key``) adds ``value_hmac`` to each
    violation's detail; without it the detail holds only the failing keyword."""

    name = "json_schema"

    def __init__(
        self,
        schema: dict[str, Any],
        action: Action = Action.BLOCK,
        *,
        max_chars: int = MAX_JSON_CHARS,
        fingerprint_key: bytes | None = None,
    ) -> None:
        jsonschema.Draft202012Validator.check_schema(schema)
        self._validator = jsonschema.Draft202012Validator(schema)
        self.action = action
        self.max_chars = max_chars
        self._redact_key = redact_key(fingerprint_key)

    def _error_detail(self, err: jsonschema.ValidationError) -> dict[str, Any]:
        """The failing value is withheld output: only a keyed fingerprint of it, if any."""
        detail: dict[str, Any] = {"keyword": err.validator}
        if self._redact_key is not None:
            value = json.dumps(err.instance, sort_keys=True, ensure_ascii=False, default=str)
            detail["value_hmac"] = redact_hmac(self._redact_key, value)
        return detail

    def check(self, text: str) -> list[Violation]:
        if len(text) > self.max_chars:
            # Parsing and validating is unbounded work on attacker-sized model output.
            return [Violation(self.name, f"output exceeds {self.max_chars} chars", self.action)]
        try:
            # NaN and Infinity are not JSON, and NaN passes every minimum and maximum.
            doc = json.loads(
                text,
                parse_constant=_not_json,
                parse_float=_finite_float,
                object_pairs_hook=_unique_keys,
            )
        except ValueError as exc:
            reason = getattr(exc, "msg", exc)
            return [Violation(self.name, f"output is not valid JSON: {reason}", self.action)]
        except RecursionError:
            # "[[[[...": deep nesting exhausts the stack. Report it; raising would crash the
            # caller's pipeline instead of withholding the output.
            return [
                Violation(self.name, "output is not valid JSON: nested too deeply", self.action)
            ]
        if _too_deep(doc):
            return [
                Violation(self.name, "output is not valid JSON: nested too deeply", self.action)
            ]
        try:
            errors = sorted(self._validator.iter_errors(doc), key=lambda e: list(e.path))
        except RecursionError:
            return [Violation(self.name, "output is nested too deeply to validate", self.action)]
        # Name the schema path, not err.message or the instance path: both quote model output
        # (the failing value, or an unexpected key), and the message reaches the audit log.
        return [
            Violation(
                self.name,
                f"{'/'.join(str(p) for p in err.absolute_schema_path) or '<root>'}: "
                f"fails {err.validator!r}",
                self.action,
                detail=self._error_detail(err),
            )
            for err in errors
        ]

    def sanitize(self, text: str) -> str:
        return text  # schema violations cannot be repaired by editing
