"""Data-loss prevention: one policy for credentials, non-human identities and PII.

The detectors are the ones in :mod:`agentsec.middleware.redact`; this module groups them into
categories and decides, per surface, whether a finding is monitored, redacted or blocked.
Design: docs/design/DATA_LOSS_PREVENTION.md.

Nothing here records a matched value. A match is described by its kind, position, length and,
when a key is configured, a keyed fingerprint.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import json
import os
import re
import re._compiler as _sre_compiler
import re._constants as _sre  # a pattern's parsed form, for ReDoS probes
import re._parser as _sre_parser
import subprocess  # noqa: S404 - a custom pattern's ReDoS check runs in a killable child
import sys
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from enum import Enum
from pathlib import Path
from types import MemberDescriptorType, ModuleType
from typing import Any

from agentsec import rules
from agentsec.middleware.audit import (
    KEY_WORDS as _KEY_WORDS,
)
from agentsec.middleware.audit import (
    argv_only as _argv_only,
)
from agentsec.middleware.audit import (
    argv_runs as _argv_runs,
)
from agentsec.middleware.audit import (
    credential_key as _credential_key,
)
from agentsec.middleware.audit import (
    named_credential_key as _named_credential_key,
)
from agentsec.middleware.audit import (
    nv_labels as _nv_labels,
)
from agentsec.middleware.audit import (
    nv_value_key as _nv_value_key,
)
from agentsec.middleware.audit import (
    ssn_key as _ssn_key,
)
from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.redact import (
    DEFAULT_MAX_SCAN_CHARS,
    Finding,
    find_sensitive,
    fold,
)
from agentsec.middleware.redact import (
    EMAIL as _EMAIL,
)
from agentsec.middleware.redact import REFERENCE as _TEXT_REFERENCE
from agentsec.middleware.redact import (
    RULES as _RULES,
)
from agentsec.middleware.redact import (
    Rule as _Rule,
)

SURFACES = ("output", "tool_args", "tool_results", "upstream")
CATEGORIES = ("credentials", "nhi", "pii")
MODES = ("monitor", "redact", "block")
_RANK = {"monitor": 0, "redact": 1, "block": 2}
RANK = _RANK

# Secrets recognised by their context; everything else in the secret category is recognised
# by its issuer's own format (a non-human identity).
_CREDENTIAL_KINDS = frozenset(
    {
        "password_assignment",
        "secret_assignment",
        "cli_credential",
        "url_credentials",
        "authorization_header",
        "basic_auth",
        "bearer_token",
        "cookie_header",
        "jwt",
        "private_key_block",
        "password_hash",
    }
)
CATEGORY_OF: dict[str, str] = {
    r.kind: (
        "pii" if r.category == "pii" else "credentials" if r.kind in _CREDENTIAL_KINDS else "nhi"
    )
    for r in (*_RULES, _EMAIL)
}

_DEFAULT_MODES: dict[str, dict[str, str]] = {
    "credentials": {
        "output": "redact",
        "tool_args": "block",
        "tool_results": "redact",
        "upstream": "monitor",
    },
    "nhi": {
        "output": "redact",
        "tool_args": "block",
        "tool_results": "redact",
        "upstream": "monitor",
    },
    "pii": {
        "output": "redact",
        "tool_args": "monitor",
        "tool_results": "monitor",
        "upstream": "monitor",
    },
}
_DEFAULT_KIND_MODES: dict[str, dict[str, str]] = {"email": dict.fromkeys(SURFACES, "monitor")}

MAX_ALLOW_DAYS = 180
EXPIRY_WARN_DAYS = 14  # warn this far ahead of an allowlist entry's expiry
MAX_UNIT_CHARS = 1_000_000  # all strings in one tool call
MAX_UNIT_STRINGS = 10_000
MAX_ARG_DEPTH = 64  # nesting in one tool call; deeper fails closed
MAX_MATCH_RECORDS = 50  # per unit; the rest are counted, not described
MAX_PATTERN_CHARS = 512  # custom detector or allowlist pattern
# An allowlist pattern sees one matched value at a time; a longer value is never allowed.
MAX_ALLOW_VALUE_CHARS = 1024
REDOS_PROBE_CHARS = 64 * 1024
REDOS_BUDGET_MS = 50.0  # CPU time per adversarial probe (Windows ticks are ~15.6 ms)
REDOS_WALL_S = 2.0  # wall time per probe before the child is stopped (a catastrophic pattern)
REDOS_TIMEOUT_S = 30.0  # the whole check (wall, so loose for a loaded host), then the kill
# CPU time one scan may spend matching allow patterns. The load check cannot try every input, so
# past it the rest of the scan's matches are not allowed by a pattern.
ALLOW_BUDGET_S = 1.0
_MAX_SAMPLES = 16  # strings tried per group of a pattern (see _repeat_units)
_KIND_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_RESERVED_KINDS = frozenset({"scan_limit", "unscanned"})

# $TOKEN, ${TOKEN}, %TOKEN%, {{ secrets.X }}: a reference to a secret, not the secret. Upper
# case only, as text redaction reads one: $uperS3cretPw and %Pa55word% are passwords.
# Built from redact's REFERENCE, so it stays in code; the literal patterns are in rules/dlp/dlp.yaml.
_REFERENCE = re.compile(_TEXT_REFERENCE.pattern + r"|%[A-Z_][A-Z0-9_]*+%|\{\{[^{}]{1,200}\}\}")

# Published example values that are never real credentials or people. Matches are still
# recorded (allowed_by="builtin"), so a real value next to an example one is still caught.
_BUILTIN_VALUES = frozenset(
    {
        "AKIA" + "IOSFODNN7EXAMPLE",  # AWS documentation access key id
        "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",  # its documented secret key
        # The api_key an OpenAI client needs for a local server that checks none, as vLLM,
        # Ollama, llama.cpp and LM Studio document it.
        "EMPTY",
        "ollama",
        "not-needed",
        "sk-no-key-required",
        "lm-studio",
        # Card networks' and processors' published test numbers.
        "4242424242424242",
        "4000056655665556",
        "4111111111111111",
        "5555555555554444",
        "2223003122003222",
        "5200828282828210",
        "5105105105105100",
        "378282246310005",
        "371449635398431",
        "6011111111111117",
        "6011000990139424",
        "3056930009020004",
        "36227206271667",
        "3566002020360505",
        "6200000000000005",
        "078051120",  # SSN printed on a 1938 wallet insert, voided
    }
)
_BUILTIN_EMAIL_DOMAINS = ("example.com", "example.org", "example.net")
_BUILTIN_EMAIL_TLDS = (".test", ".invalid", ".example", ".localhost")


class DlpConfigError(ValueError):
    """Raised when a ``dlp`` section is malformed."""


@dataclass(frozen=True)
class DlpMatch:
    """One finding, described without its value."""

    kind: str
    category: str
    surface: str
    offset: int
    length: int
    action: str  # monitor | redact | block | allowed
    fingerprint: str | None = None
    allowed_by: str | None = None
    location: str | None = None  # JSON path inside tool arguments
    tool: str | None = None

    def audit(self) -> dict[str, Any]:
        """Fields for a ``dlp_match`` audit record. Never the value or any part of it."""
        return {k: v for k, v in self.__dict__.items() if v is not None}


@dataclass(frozen=True)
class DlpResult:
    text: str  # redacted text (for tool arguments: unchanged; they are never rewritten)
    action: str | None  # strictest action taken, None when nothing matched
    matches: tuple[DlpMatch, ...] = ()
    overflow: int = 0  # matches past MAX_MATCH_RECORDS

    @property
    def blocked(self) -> bool:
        return self.action == "block"


@dataclass(frozen=True)
class AllowEntry:
    id: str
    reason: str
    owner: str
    expires: date
    kinds: frozenset[str]
    surfaces: frozenset[str] = frozenset(SURFACES)
    tools: frozenset[str] | None = None
    email_domain: str | None = None
    hmac_sha256: str | None = None  # under the policy's fingerprint_key
    pattern: re.Pattern[str] | None = None

    def matches(
        self, value: str, kind: str, surface: str, tool: str | None, today: date, key: bytes
    ) -> bool:
        if today > self.expires or kind not in self.kinds or surface not in self.surfaces:
            return False
        if self.tools is not None and tool not in self.tools:
            return False
        if self.email_domain is not None:
            return value.rpartition("@")[2].lower() == self.email_domain
        if self.hmac_sha256 is not None:
            # No key, no match: an empty key would make the digest as weak as a plain hash.
            return bool(key) and hmac.compare_digest(allow_digest(key, value), self.hmac_sha256)
        # The load check timed the pattern on values up to this long: a longer one is not run.
        return (
            self.pattern is not None
            and len(value) <= MAX_ALLOW_VALUE_CHARS
            and self.pattern.fullmatch(value) is not None
        )


@dataclass(frozen=True)
class DlpPolicy:
    """Modes per category and surface, per-kind overrides, allowlist, fingerprint key.

    ``DlpPolicy()`` is the default policy: secrets redacted in answers and blocked in tool
    arguments, SSNs and cards redacted in answers, everything else monitored.
    """

    modes: dict[str, dict[str, str]] = field(default_factory=lambda: _copy(_DEFAULT_MODES))
    kind_modes: dict[str, dict[str, str]] = field(
        default_factory=lambda: _copy(_DEFAULT_KIND_MODES)
    )
    allow: tuple[AllowEntry, ...] = ()
    fingerprint_key: bytes | None = None
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC), compare=False)
    detectors: tuple[_Rule, ...] = ()  # custom detectors, run after the built-in ones
    custom_categories: dict[str, str] = field(default_factory=dict)  # their kind -> category

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any] | None,
        *,
        resolve_secret: Callable[[str], str] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> DlpPolicy:
        """Strict: unknown keys, categories, surfaces, kinds or modes are errors.

        ``fingerprint_key`` is a reference (``env:NAME`` or ``file:/path``), resolved with
        ``resolve_secret`` (default: environment variable or file contents).
        """
        clock = clock or (lambda: datetime.now(UTC))
        data = data or {}
        _only(data, {"categories", "detectors", "allow", "fingerprint_key"}, "dlp")
        detectors, custom = _detectors(data.get("detectors"))
        category_of = {**CATEGORY_OF, **custom}
        modes, kind_modes = _copy(_DEFAULT_MODES), _copy(_DEFAULT_KIND_MODES)
        cats = data.get("categories") or {}
        if not isinstance(cats, dict):
            raise DlpConfigError("dlp.categories must be a mapping")
        for cat, section in cats.items():
            where = f"dlp.categories.{cat}"
            if cat not in CATEGORIES:
                raise DlpConfigError(f"{where}: category must be one of {', '.join(CATEGORIES)}")
            if not isinstance(section, dict):
                raise DlpConfigError(f"{where} must be a mapping")
            _only(section, {*SURFACES, "kinds"}, where)
            explicit = _surface_modes({k: v for k, v in section.items() if k != "kinds"}, where)
            modes[cat].update(explicit)
            # A category mode set here beats a built-in per-kind default (email: monitor).
            for kind in _DEFAULT_KIND_MODES:
                if CATEGORY_OF[kind] == cat:
                    for surface in explicit:
                        kind_modes[kind].pop(surface, None)
            kinds = section.get("kinds") or {}
            if not isinstance(kinds, dict):
                raise DlpConfigError(f"{where}.kinds must be a mapping")
            for kind, override in kinds.items():
                if category_of.get(kind) != cat:
                    raise DlpConfigError(f"{where}.kinds: {kind!r} is not a {cat} kind")
                if not isinstance(override, dict):
                    raise DlpConfigError(f"{where}.kinds.{kind} must be a mapping")
                kind_modes.setdefault(kind, {}).update(
                    _surface_modes(override, f"{where}.kinds.{kind}")
                )
        raw_allow = data.get("allow") or []
        if not isinstance(raw_allow, list):
            raise DlpConfigError("dlp.allow must be a list")
        today = clock().date()
        allow = tuple(_allow_entry(e, i, today, category_of) for i, e in enumerate(raw_allow))
        ids = [e.id for e in allow]
        if len(set(ids)) != len(ids):
            raise DlpConfigError("dlp.allow: entry ids must be unique")
        key = None
        ref = data.get("fingerprint_key")
        if ref is not None:
            if not isinstance(ref, str):
                raise DlpConfigError("dlp.fingerprint_key must be 'env:NAME' or 'file:/path'")
            key = resolve_key(ref, resolve_secret)
        if key is None and any(e.hmac_sha256 for e in allow):
            raise DlpConfigError("dlp.allow: match.hmac_sha256 needs dlp.fingerprint_key")
        return cls(modes, kind_modes, allow, key, clock, detectors, custom)

    def allow_expiry(self) -> tuple[list[AllowEntry], list[AllowEntry]]:
        """Allowlist entries that have expired (they no longer match) and those that expire
        within EXPIRY_WARN_DAYS."""
        today = self.clock().date()
        soon = today + timedelta(days=EXPIRY_WARN_DAYS)
        expired = [e for e in self.allow if e.expires < today]
        return expired, [e for e in self.allow if today <= e.expires <= soon]

    # ------------------------------------------------------------------ checks
    def category(self, kind: str) -> str:
        return self.custom_categories.get(kind) or CATEGORY_OF.get(kind, "credentials")

    def mode(self, kind: str, surface: str) -> str:
        category = self.category(kind)
        mode = self.kind_modes.get(kind, {}).get(surface) or self.modes[category][surface]
        # A rewritten argument changes the action (a payment to "[REDACTED:...]"), so redact
        # in tool arguments means block.
        return "block" if surface == "tool_args" and mode == "redact" else mode

    def strictest(self, surface: str) -> str:
        """The strictest mode any kind can get on ``surface``."""
        kinds = (*CATEGORY_OF, *self.custom_categories)
        return max((self.mode(k, surface) for k in kinds), key=_RANK.__getitem__)

    def scan(
        self, text: str, surface: str, *, tool: str | None = None, cap: bool = True
    ) -> DlpResult:
        """Find, decide and (for ``redact``) rewrite. One pass over the detectors. ``cap=False``
        keeps every match record (for callers that need every acted span, not an audit)."""
        if surface not in SURFACES:
            raise ValueError(f"unknown surface {surface!r}")
        if len(text) > DEFAULT_MAX_SCAN_CHARS:
            return self._too_big(surface, text, tool)
        return self._result(text, list(self._matches(text, surface, tool, None)), cap)

    def find(self, text: str, surface: str) -> list[DlpMatch]:
        """Every match :meth:`scan` decides in ``text``, without the MAX_MATCH_RECORDS cap.
        The caller bounds ``text`` (scan() refuses past DEFAULT_MAX_SCAN_CHARS)."""
        return list(self._matches(text, surface, None, None))

    def scan_args(self, arguments: Any, tool: str | None) -> DlpResult:
        """Every string (keys included) in a tool call's arguments. Never rewrites them."""
        matches: list[DlpMatch] = []
        spent = [0.0]
        total = count = joined = 0  # joined: argv lines, counted in total but not reported
        try:
            for path, text in _json_strings(arguments, "arguments", self.detectors):
                total += len(text)
                if isinstance(text, _Argv):  # its parts were scanned already; the line costs too
                    joined += len(text)
                    if total > MAX_UNIT_CHARS:
                        return self._too_big("tool_args", "", tool, total - joined)
                    matches += self._argv(text, path, tool, spent)
                    continue
                count += 1
                if (
                    total > MAX_UNIT_CHARS
                    or count > MAX_UNIT_STRINGS
                    or len(text) > DEFAULT_MAX_SCAN_CHARS
                ):
                    return self._too_big("tool_args", "", tool, total - joined)
                matches += self._matches(text, "tool_args", tool, path, spent)
        except Exception:  # _TooDeep, or an argument that raises when read: fail closed
            return self._too_big("tool_args", "", tool, total - joined)
        return DlpResult("", _strictest(matches), *_cap(matches))

    def keyed_texts(self, value: Any) -> list[str] | None:
        """Every string :meth:`scan_args` scans in ``value``: each scalar under a credential key
        with the key's name ("password: x"). None past ``MAX_ARG_DEPTH`` (fail closed)."""
        try:
            texts = [
                self._argv_text(text) if isinstance(text, _Argv) else text
                for _, text in _strings(value, "", self.detectors)
            ]
        except Exception:  # _TooDeep, or a value that raises when read: fail closed
            return None
        return [t for t in texts if t is not None]

    def _argv_text(self, argv: _Argv) -> str | None:
        """An argv list's command line with each part's own matches masked, so a scan of it finds
        only what the line shows (the caller scanned the parts already). None: nothing there."""
        if not self._argv(argv, "", None):
            return None
        parts = []
        for part in argv.parts:
            for m in sorted(self._matches(part, "tool_args", None, None), key=lambda m: -m.offset):
                part = f"{part[: m.offset]}[REDACTED:{m.kind}]{part[m.offset + m.length :]}"
            parts.append(part)
        return " ".join(parts)

    # ------------------------------------------------------------------ internals
    def _argv(
        self, argv: _Argv, path: str, tool: str | None, spent: list[float] | None = None
    ) -> list[DlpMatch]:
        """Matches only the command line of an argv list shows (a flag's value in the next
        element), at offsets in the line joined with spaces."""

        def find(text: str) -> list[tuple[int, int, DlpMatch]]:
            found = self._matches(text, "tool_args", tool, path, spent)
            return [(m.offset, m.offset + m.length, m) for m in found]

        return [replace(m, offset=a) for a, _, m in _argv_only(argv.parts, find)]

    def _matches(
        self,
        text: str,
        surface: str,
        tool: str | None,
        location: str | None,
        spent: list[float] | None = None,
    ) -> Iterator[DlpMatch]:
        """``spent``: the CPU time allow patterns took so far (see ALLOW_BUDGET_S), shared by the
        strings of one tool call."""
        spent = [0.0] if spent is None else spent
        today = self.clock().date()
        found = find_sensitive(
            text,
            max_scan_chars=len(text),
            include_email=True,
            extra=self.detectors,
            # Overlaps keep the kind with the strictest mode here, so a monitor-only or
            # allowlisted match (an email) cannot swallow a redact or block one inside it.
            rank=lambda f: self._rank(text, f, surface, tool, today, spent),
            # Per finding, before the merge: "token=$ghp_..." is a reference-shaped assignment
            # around a real token, and the token must survive it.
            # In an answer prose is redacted: its recheck also reads the text without the marks.
            skip=lambda f: _is_reference(text, f) or (surface != "output" and _is_prose(text, f)),
            # The unfolded text too: folding glues a key to a letter after a zero-width space,
            # or turns a trailing superscript into a digit, and the value's end guard fails.
            raw=True,
        )
        for f in found:
            # Folded: an allowlisted value or fingerprint must not change with a zero-width space.
            value = fold(text[f.start : f.end])
            allowed_by = self._allowed_by(value, f.kind, surface, tool, today, spent)
            yield DlpMatch(
                kind=f.kind,
                category=self.category(f.kind),
                surface=surface,
                offset=f.start,
                length=f.end - f.start,
                action="allowed" if allowed_by else self.mode(f.kind, surface),
                fingerprint=self._fingerprint(value),
                allowed_by=allowed_by,
                location=location,
                tool=tool,
            )

    def _rank(
        self,
        text: str,
        f: Finding,
        surface: str,
        tool: str | None,
        today: date,
        spent: list[float],
    ) -> int:
        value = fold(text[f.start : f.end])
        if self._allowed_by(value, f.kind, surface, tool, today, spent):
            return -1  # passes anyway: it must not decide the kind of an overlap
        return _RANK[self.mode(f.kind, surface)]

    def _allowed_by(
        self,
        value: str,
        kind: str,
        surface: str,
        tool: str | None,
        today: date,
        spent: list[float],
    ) -> str | None:
        if _builtin(value, kind):
            return "builtin"
        for entry in self.allow:
            if entry.pattern is not None and spent[0] > ALLOW_BUDGET_S:
                continue
            checkpoint()
            start = time.thread_time()
            allowed = entry.matches(value, kind, surface, tool, today, self.fingerprint_key or b"")
            spent[0] += time.thread_time() - start
            if allowed:
                return entry.id
        return None

    def _fingerprint(self, value: str) -> str | None:
        if self.fingerprint_key is None:
            return None
        digest = hmac.new(self.fingerprint_key, value.encode(), hashlib.sha256).hexdigest()
        return "hmac-sha256:" + digest[:16]

    def _too_big(
        self, surface: str, text: str, tool: str | None, length: int | None = None
    ) -> DlpResult:
        # Fail closed: a secret can sit past any limit. Only an all-monitor surface delivers.
        action = "block" if self.strictest(surface) != "monitor" else "monitor"
        size = len(text) if length is None else length
        match = DlpMatch("scan_limit", "unscanned", surface, 0, size, action, tool=tool)
        return DlpResult("[REDACTED:scan_limit]" if action == "block" else text, action, (match,))

    def _result(self, text: str, matches: list[DlpMatch], cap: bool = True) -> DlpResult:
        action = _strictest(matches)
        out: list[str] = []
        cursor = 0
        for m in matches:
            if m.action != "redact":
                continue
            out.append(text[cursor : m.offset])
            out.append(f"[REDACTED:{m.kind}]")
            cursor = m.offset + m.length
        out.append(text[cursor:])
        return DlpResult("".join(out), action, *(_cap(matches) if cap else (tuple(matches), 0)))


# ---------------------------------------------------------------------- helpers
def _copy(modes: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    return {k: dict(v) for k, v in modes.items()}


def _strictest(matches: list[DlpMatch]) -> str | None:
    acted = [m.action for m in matches if m.action in _RANK]
    return max(acted, key=_RANK.__getitem__) if acted else None


def _cap(matches: list[DlpMatch]) -> tuple[tuple[DlpMatch, ...], int]:
    if len(matches) <= MAX_MATCH_RECORDS:
        return tuple(matches), 0
    # Keep the strictest records (in text order): callers act on .matches, so 50 monitor-only
    # matches in front must not push a redact or block match out of them.
    order = sorted(range(len(matches)), key=lambda i: -_RANK.get(matches[i].action, -1))
    kept = sorted(order[:MAX_MATCH_RECORDS])
    return tuple(matches[i] for i in kept), len(matches) - MAX_MATCH_RECORDS


def _only(section: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(section) - allowed
    if unknown:
        raise DlpConfigError(f"{where}: unknown keys {sorted(map(str, unknown))}")


def _surface_modes(section: dict[str, Any], where: str) -> dict[str, str]:
    _only(section, set(SURFACES), where)
    for surface, mode in section.items():
        if mode not in MODES:
            raise DlpConfigError(f"{where}.{surface} must be monitor, redact or block")
    return dict(section)


def _text(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise DlpConfigError(f"{where}.{key} is required")
    return value


def _names(value: Any, where: str, allowed: Any = None) -> frozenset[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise DlpConfigError(f"{where} must be a non-empty list of names")
    if allowed is not None and set(value) - set(allowed):
        raise DlpConfigError(f"{where}: unknown {sorted(set(value) - set(allowed))}")
    return frozenset(value)


def _allow_entry(entry: Any, i: int, today: date, category_of: dict[str, str]) -> AllowEntry:
    where = f"dlp.allow[{i}]"
    if not isinstance(entry, dict):
        raise DlpConfigError(f"{where} must be a mapping")
    _only(entry, {"id", "reason", "owner", "expires", "kinds", "surfaces", "tools", "match"}, where)
    expires = entry.get("expires")
    if isinstance(expires, str):
        try:
            expires = date.fromisoformat(expires)
        except ValueError:
            raise DlpConfigError(f"{where}.expires must be a date (YYYY-MM-DD)") from None
    if not isinstance(expires, date) or isinstance(expires, datetime):
        raise DlpConfigError(f"{where}.expires must be a date (YYYY-MM-DD)")
    if expires > today + timedelta(days=MAX_ALLOW_DAYS):
        # A forgotten exception must not become a permanent hole.
        raise DlpConfigError(f"{where}.expires is more than {MAX_ALLOW_DAYS} days away")
    kinds = _names(entry.get("kinds"), f"{where}.kinds", category_of)
    surfaces = _names(entry.get("surfaces", list(SURFACES)), f"{where}.surfaces", SURFACES)
    tools = None if entry.get("tools") is None else _names(entry["tools"], f"{where}.tools")
    match = entry.get("match")
    if not isinstance(match, dict) or len(match) != 1:
        raise DlpConfigError(
            f"{where}.match takes exactly one of email_domain, hmac_sha256, pattern"
        )
    ((how, value),) = match.items()
    if not isinstance(value, str) or not value:
        raise DlpConfigError(f"{where}.match.{how} must be a non-empty string")
    fields: dict[str, Any] = {}
    if how == "email_domain":
        if kinds != {"email"}:
            raise DlpConfigError(f"{where}: email_domain only applies to kinds [email]")
        fields["email_domain"] = value.lower().rstrip(".")
    elif how == "sha256":
        # A plain hash of a password, SSN or card number is reversed by trying every value.
        raise DlpConfigError(
            f"{where}.match.sha256 is not accepted: use hmac_sha256 from "
            "'agentsec dlp hash --key <fingerprint_key>'"
        )
    elif how == "hmac_sha256":
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise DlpConfigError(f"{where}.match.hmac_sha256 must be 64 lowercase hex characters")
        fields["hmac_sha256"] = value
    elif how == "pattern":
        # A pattern broad enough to be useful for a credential is an off switch.
        if any(category_of[k] != "pii" for k in kinds):
            raise DlpConfigError(f"{where}: pattern is for pii kinds only; use hmac_sha256")
        if len(value) > MAX_PATTERN_CHARS:
            raise DlpConfigError(
                f"{where}.match.pattern is longer than {MAX_PATTERN_CHARS} characters"
            )
        try:
            fields["pattern"] = re.compile(value)
        except re.error as e:
            raise DlpConfigError(f"{where}.match.pattern: {e}") from None
        _redos_check(value, f"{where}.match", whole=True)
    else:
        raise DlpConfigError(
            f"{where}.match takes exactly one of email_domain, hmac_sha256, pattern"
        )
    return AllowEntry(
        id=_text(entry, "id", where),
        reason=_text(entry, "reason", where),
        owner=_text(entry, "owner", where),
        expires=expires,
        kinds=kinds,
        surfaces=surfaces,
        tools=tools,
        **fields,
    )


def allow_digest(key: bytes, value: str) -> str:
    """What ``match.hmac_sha256`` holds: the full HMAC-SHA256 of the matched span, folded
    (``redact.fold``) as the DLP scan folds it."""
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def resolve_key(ref: str, resolve_secret: Callable[[str], str] | None = None) -> bytes:
    """``fingerprint_key``: an ``env:NAME`` or ``file:/path`` reference, at least 32 bytes."""
    key = (resolve_secret or _resolve)(ref).encode()
    if len(key) < 32:
        raise DlpConfigError("dlp.fingerprint_key must be at least 32 bytes")
    return key


def _builtin(value: str, kind: str) -> bool:
    if kind == "email":
        domain = value.rpartition("@")[2].lower()
        return domain in _BUILTIN_EMAIL_DOMAINS or domain.endswith(_BUILTIN_EMAIL_TLDS)
    if kind in ("payment_card", "us_ssn"):
        value = "".join(c for c in value if c.isdigit())
    return value in _BUILTIN_VALUES


builtin = _builtin


class _TooDeep(Exception):
    """Arguments nested past ``MAX_ARG_DEPTH``: not scanned, so the call fails closed."""


class _Argv(str):
    """A list of strings read as one command line (joined with spaces), as the audit logger
    reads it: in ["mysql", "--password", x] the flag's value is the next element."""

    parts: tuple[str, ...]

    def __new__(cls, parts: Sequence[str]) -> _Argv:
        self = super().__new__(cls, " ".join(parts))
        self.parts = tuple(parts)
        return self


def _plain(value: Any) -> Any:
    """``value`` as the JSON-like types the walks read, so no argument type is skipped."""
    if value is None or isinstance(value, str | int | float | dict | list | tuple):
        return value
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, Collection):  # set, frozenset, deque; not an iterator, used up if read
        return list(value)
    if isinstance(value, Iterator):  # iterator or generator: reading it would use it up
        raise _TooDeep
    if isinstance(value, Enum):
        return [str(value), value.value]  # str(E.K) is "E.K": the value is what is sent
    cls = type(value)
    # Objects reach here only from in-process callers (tool-call JSON cannot make one), so
    # their attributes are read best effort: a walk that fails or overflows scans the text.
    try:
        own = _own_attrs(value)
        plain = cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__
        # An object with its own text has its plain data read, not the objects it links to (a
        # Logger's manager reaches every logger): those are read as their text.
        attrs = None if own is None else _attr_dict(own, {id(value)}, 0, [_ATTR_NODES], plain)
    except Exception:  # noqa: BLE001 - best effort: fall back to the text, as before the walk
        own, attrs = {}, None
    if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__:
        # The default text is "<O object at 0x...>": walk the attributes, or fail closed
        # (its text says nothing, so a walk that overflowed or failed is not scanned at all)
        if own is None or attrs is None:
            raise _TooDeep
        return attrs
    try:
        text = str(value)  # any other object is scanned as its text: unknown types fail closed
    except Exception:  # an object whose __str__/__repr__ raises is not scanned: fail closed
        raise _TooDeep from None
    # A custom __str__ or repr=False can hide attributes the tool still reads: scan both
    return [text, attrs] if attrs else text


_ATTR_DEPTH = 16  # bounds of the best-effort attribute walk
_ATTR_NODES = 2000


def _own_attrs(value: Any) -> dict[str, Any] | None:
    """An object's stored attributes: its instance __dict__ and its set __slots__ members (a
    dataclass's fields are one or the other). Properties and __getattr__ are not called: they
    run code. None: it stores none (a builtin such as a datetime or a Path)."""
    if isinstance(value, type | ModuleType):
        return None  # a class or module namespace is code, not an argument's data
    found: dict[str, Any] | None = None
    try:
        d = object.__getattribute__(value, "__dict__")
    except AttributeError:
        d = None
    if type(d) is dict:
        found = dict(d)
    for klass in type(value).__mro__:
        slots = vars(klass).get("__slots__", ())
        for name in [slots] if isinstance(slots, str) else slots:
            if name.startswith("__") and not name.endswith("__"):
                name = f"_{klass.__name__.lstrip('_')}{name}"  # a private slot's mangled name
            desc = vars(klass).get(name)
            if type(desc) is not MemberDescriptorType:
                continue
            try:
                item = desc.__get__(value, klass)  # the slot's raw read: no user code runs
            except AttributeError:
                continue  # an unset slot
            found = {} if found is None else found
            found.setdefault(name, item)
    return found


def _attr_tree(value: Any, seen: set[int], depth: int, budget: list[int], objects: bool) -> Any:
    """``value`` as plain data, reading objects' stored attributes. A value already seen (a
    cycle) is skipped; past the depth or node bounds this raises, and the caller scans text."""
    budget[0] -= 1
    if depth > _ATTR_DEPTH or budget[0] < 0:
        raise _TooDeep
    if value is None or isinstance(value, str | int | float):
        return value
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, Iterator) or id(value) in seen:
        return None  # an iterator is used up if read; a cycle is read already
    seen.add(id(value))
    if isinstance(value, dict):
        return {k: _attr_tree(v, seen, depth + 1, budget, objects) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_attr_tree(v, seen, depth + 1, budget, objects) for v in value]
    if isinstance(value, Enum):
        return [str(value), _attr_tree(value.value, seen, depth + 1, budget, objects)]
    own = _own_attrs(value)
    cls = type(value)
    text = None if cls.__str__ is object.__str__ and cls.__repr__ is object.__repr__ else str(value)
    if own is None or text is not None or not objects:
        # A nested object with its own text is read as that text: walking every one (a Logger's
        # manager, its handlers...) reaches global registries and other code's data.
        return text
    return _attr_dict(own, seen, depth, budget, objects)  # one level per object, not two


def _attr_dict(
    own: dict[str, Any], seen: set[int], depth: int, budget: list[int], objects: bool = True
) -> Any:
    # ``own`` is a fresh copy, so its id is not added to ``seen`` (a later copy may reuse it)
    return {k: _attr_tree(v, seen, depth + 1, budget, objects) for k, v in own.items()}


def _strings(
    value: Any, path: str, extra: tuple[_Rule, ...] = (), depth: int = 0
) -> Iterator[tuple[str, str]]:
    """(path, string) for every string and key, depth-first. Raises ``_TooDeep`` past
    ``MAX_ARG_DEPTH``: a repr() of the subtree escapes "\\n" to text that hides a token."""
    if depth > MAX_ARG_DEPTH:
        raise _TooDeep
    value = _plain(value)
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield path, json.dumps(value)  # a JSON number, as its decimal text (as LiteLLM's path)
    elif isinstance(value, dict):
        for k, v in value.items():
            key = str(k)
            yield f"{path}.<key>", key
            yield from _keyed(key, v, f"{path}.{_safe_key(key, extra)}", extra, depth + 1)
        # {"name": "Authorization", "value": ...}: HAR and Postman headers, k8s and ECS env
        # entries, SSM parameters. The value is read under its name too, as a pair's is, and
        # as the audit logger reads it (one helper, so the two cannot drift).
        labels = _nv_labels(value.items())
        for k, v in value.items() if labels else ():
            if _nv_value_key(k):
                for label in labels:
                    yield from _keyed(label, v, f"{path}.{k}", extra, depth + 1)
    elif isinstance(value, list | tuple):
        # A list of (name, value) pairs, as in httpx/aiohttp header lists. Only a list of
        # pairs: a bare ["password", "email"] is two column names, not an assignment.
        pairs = all(
            isinstance(v, list | tuple) and len(v) == 2 and isinstance(v[0], str) for v in value
        )
        for i, v in enumerate(value):
            if pairs:  # keyed by its name: a credential or an SSN label
                yield from _strings(v[0], f"{path}[{i}][0]", extra, depth + 2)
                yield from _keyed(v[0], v[1], f"{path}[{i}][1]", extra, depth + 2)
            else:
                yield from _strings(v, f"{path}[{i}]", extra, depth + 1)
        for run in [] if pairs else _argv_runs(value):
            yield f"{path}.(joined)", _Argv([t for _, t in run])


def _all_pairs(pairs: list[tuple[str, Any]]) -> Any:
    """A JSON object with every pair kept: json.loads keeps only a duplicate key's last value,
    so {"note": x, "note": "ok"} hid x. Unique keys give the dict; duplicates give that dict
    then each shadowed pair as its own {key: value}, so every value is read under its key."""
    last = {k: i for i, (k, _) in enumerate(pairs)}
    if len(last) == len(pairs):
        return dict(pairs)
    return [dict(pairs), *({k: v} for i, (k, v) in enumerate(pairs) if last[k] != i)]


_NOT_JSON = object()
_JSON_DECODER = json.JSONDecoder(strict=False, object_pairs_hook=_all_pairs)
_SPACE = re.compile(r"\s*")


def _json_value(text: str) -> Any:
    """``text`` as JSON, read as leniently as an API that gets it may: a leading BOM, raw
    control characters in strings, NDJSON or trailing data (the values before it, as a list),
    and a JSON string whose text is JSON (returned as that text: the caller decodes it as one
    more level). ``_NOT_JSON``: not JSON. Lets RecursionError through."""
    body = text.lstrip().lstrip("\ufeff").lstrip()
    if body[:1] not in ("{", "[", '"'):
        return _NOT_JSON
    values: list[Any] = []
    end = 0
    try:
        # shortcut: values past MAX_UNIT_STRINGS are read as text only (the raw text and its
        # escape view are still scanned); scan_args fails closed past that many strings anyway.
        while end < len(body) and len(values) < MAX_UNIT_STRINGS:
            value, end = _JSON_DECODER.raw_decode(body, end)
            values.append(value)
            end = _SPACE.match(body, end).end()  # type: ignore[union-attr]  # \s* always matches
    except ValueError:
        if not values:
            return _NOT_JSON  # trailing data that is not JSON: the values before it are read
    if len(values) > 1:
        return values
    (value,) = values
    if isinstance(value, str) and value.lstrip().lstrip("\ufeff").lstrip()[:1] not in ("{", "["):
        return _NOT_JSON  # a quoted string of plain text: read as the text it is
    return value


# A JSON string escape: a surrogate pair, one \uXXXX, or a one-character escape.
_JSON_ESCAPE = re.compile(
    r"\\(?:u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})"
    r"|u([0-9a-fA-F]{4})|([\"\\/bfnrt]))"
)
_ONE_CHAR_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


def _unescape_one(m: re.Match[str]) -> str:
    high, low, one, char = m.groups()
    if high:
        return chr(0x10000 + ((int(high, 16) - 0xD800) << 10) + int(low, 16) - 0xDC00)
    if one:
        code = int(one, 16)
        # A lone surrogate is left as is: it cannot be encoded (fingerprints, logs).
        return m.group() if 0xD800 <= code <= 0xDFFF else chr(code)
    return _ONE_CHAR_ESCAPES[char]


def _unescaped(text: str) -> str | None:
    """``text`` with its JSON string escapes decoded, in one linear pass, whether or not it
    parses as JSON ("\\u0067hp_" in NDJSON or a cut body is "ghp_" to the API that decodes
    it). Invalid escapes stay as they are; an escaped escape ("gh\\\\u0070_") gets a second
    round, no more. None: nothing to decode."""
    if "\\" not in text:
        return None
    view = _JSON_ESCAPE.sub(_unescape_one, text)
    if "\\\\u" in text:
        view = _JSON_ESCAPE.sub(_unescape_one, view)
    return None if view == text else view


_PAGING = frozenset({"next", "page", "pagination", "continuation", "starting"})


def _json_strings(
    value: Any, path: str, extra: tuple[_Rule, ...], inside: int = 0
) -> Iterator[tuple[str, str]]:
    """:func:`_strings`, plus every string and key of each string that is JSON (a body or
    payload argument), ``_JSON_DEPTH`` strings deep: the API that gets it decodes it,
    "\\u0067hp_" to "ghp_". The decoded JSON is walked as the native value would be, keys
    and all, so {"password": {"v": x}} as a JSON string is read as the dict is."""
    for p, text in _strings(value, path, extra):
        yield p, text
        if isinstance(text, _Argv):
            continue
        view = _unescaped(text)
        if view is not None:
            yield f"{p}.(unescaped)", view
        try:
            decoded = _json_value(text)
        except RecursionError:
            raise _TooDeep from None  # valid JSON nested past the parser's limit: fail closed
        if decoded is _NOT_JSON:
            continue  # not JSON: read as the text it is, at any depth
        if inside >= _JSON_DEPTH:
            raise _TooDeep  # JSON still to decode past the cap is not scanned: fail closed
        yield from _json_strings(decoded, f"{p}.(json)", extra, inside + 1)


def _keyed(
    key: str, value: Any, path: str, extra: tuple[_Rule, ...], depth: int
) -> Iterator[tuple[str, str]]:
    """``value`` under dict key or header name ``key``. Under a credential key (by the audit
    logger's rule) every scalar, nested or not, is scanned with its name: {"password": x} is
    "password: x", so the assignment and header rules, which need the name, see it."""
    kind = None if _auth_type(key, value) else _credential_key(key[-200:])
    words = _KEY_WORDS.findall(key[-200:])
    if (
        kind == "secret_assignment"
        and len(words) > 1
        and words[-1].lower() == "token"
        and words[-2].lower() in _PAGING
    ):
        kind = None  # a paging cursor (NextToken, pageToken, ContinuationToken), not a secret
    if kind is None:
        yield from _strings(value, path, extra, depth)
        if _ssn_key(key[-200:]):
            # {"ssn": "123456789"}: a bare 9-digit SSN is only found after its label. Its
            # leaves are read both ways: a credential key under it keeps its own name too.
            yield from _ssn_leaves(value, path, extra, depth)
        return
    if _pin_key(key):  # it takes only 4-12 digits, so a number under it is one: {"pin": 4821}
        value = _plain(value)
        if isinstance(value, int) and not isinstance(value, bool):
            yield path, f"pin: {json.dumps(value)}"
            return
        if isinstance(value, list | tuple):
            for i, v in enumerate(value):
                yield from _keyed(key, v, f"{path}[{i}]", extra, depth + 1)
            return
    # A header keeps its name (Authorization, Cookie). Any other key gets the word its kind
    # is named for: the text rules miss names (auth, sessionToken) the audit logger decides.
    name = (
        key
        if kind == "credential_header"
        else "password"
        if kind == "password_assignment"
        else "secret"
    )
    yield from _named(name, value, path, extra, depth)


def _pin_key(key: str) -> bool:
    """The key names a credential only for its digits (pin, user_pin), as the audit log reads it."""
    key = key[-200:]
    return _credential_key(key) is not None and _named_credential_key(key) is None


# A bare scheme name ({"Authorization": {"enum": ["Bearer"]}} in a tool schema) carries no
# credential.
_AUTH_SCHEMES = frozenset({"bearer", "basic", "digest", "token", "negotiate", "ntlm"})
# Nor does an auth type name under a type field ({"auth": {"type": "oauth2"}}); under a value
# key ({"password": "oauth2"}) the same word is the credential itself.
_AUTH_TYPES = _AUTH_SCHEMES | {"oauth", "oauth1", "oauth2", "apikey", "api_key", "jwt"}
_AUTH_TYPE_FIELDS = frozenset(
    {"type", "auth_type", "scheme", "grant_type", "token_type", "kind", "method"}
)


def _auth_type(key: str, value: Any) -> bool:
    return (
        key.lower() in _AUTH_TYPE_FIELDS
        and isinstance(value, str)
        and fold(value.strip()).lower() in _AUTH_TYPES
    )


# After a scheme only a plain variable is a placeholder: the full _REFERENCE also takes
# "$(...)", "{{...}}" and "%...%", whose insides can be the credential itself.
# Only after Bearer or Token, and only an UPPER_SNAKE name: "$hunter2" reads as a password.
_PLACEHOLDER_SCHEMES = frozenset({"bearer", "token"})
_PATTERNS = rules.load("dlp", "dlp")
_SCHEME_VAR = _PATTERNS.compile("named.scheme_var")
# Letters and digits alternating twice in one word ("TR0UB4DOR", "Q8ZR2"): a secret, not a
# variable name (OAUTH2_TOKEN, S3_KEY, SHA256 alternate once).
_RANDOM_NAME = _PATTERNS.compile("named.random_name")


def _scheme_placeholder(scheme: str, rest: str) -> bool:
    """ "Bearer $TOKEN" or "Bearer ${API_TOKEN}", unless the name reads as a secret itself."""
    return (
        scheme.lower() in _PLACEHOLDER_SCHEMES
        and bool(_SCHEME_VAR.fullmatch(rest))
        and not _RANDOM_NAME.search(rest)
    )


def _named(
    name: str, value: Any, path: str, extra: tuple[_Rule, ...], depth: int
) -> Iterator[tuple[str, str]]:
    # The audit logger redacts the whole value under a credential key, so every leaf of
    # auth=("user", "pw") or {"Authorization": ["Basic ..."]} keeps the key's name.
    if depth > MAX_ARG_DEPTH:
        raise _TooDeep
    value = _plain(value)
    if isinstance(value, dict):
        for k, v in value.items():
            key, sub = str(k), f"{path}.{_safe_key(str(k), extra)}"
            yield f"{path}.<key>", key
            # A password key under another credential key ({"pin": {"db_password": 1234}})
            # keeps its own name: a number is scanned with it only under a password name.
            inner = "password" if _credential_key(key[-200:]) == "password_assignment" else name
            if _auth_type(key, v):
                yield sub, v  # {"auth": {"type": "oauth2"}}: a type name, scanned bare
            elif name == "secret" and _pin_key(key):  # {"auth": {"pin": 4821}}
                yield from _keyed(key, v, sub, extra, depth + 1)
            else:
                yield from _named(inner, v, sub, extra, depth + 1)
            if name != "ssn" and _ssn_key(key[-200:]):  # {"auth": {"ssn": 123456789}}
                yield from _ssn_leaves(v, sub, extra, depth + 1)
    elif isinstance(value, list | tuple):
        for i, v in enumerate(value):
            yield from _named(name, v, f"{path}[{i}]", extra, depth + 1)
            # A (name, value) pair, as _strings reads one: {"auth": [["ssn", 123456789]]}.
            # Any pair, not only in a list of pairs: a superset, which fails closed.
            if (
                name != "ssn"
                and isinstance(v, list | tuple)
                and len(v) == 2
                and isinstance(v[0], str)
                and _ssn_key(v[0][-200:])
            ):
                yield from _ssn_leaves(v[1], f"{path}[{i}][1]", extra, depth + 2)
    elif isinstance(value, str):
        bare = fold(value.strip())
        # A bare scheme name is scanned bare: "secret: bearer" reads as a password
        text = value if bare.lower() in _AUTH_SCHEMES else f"{name}: {value}"
        scheme, rest = (re.split(r"\s+", bare, maxsplit=1) + [""])[:2]
        if (
            name != "ssn"
            and len(value.strip()) >= 4
            and not _REFERENCE.fullmatch(bare)
            # "Bearer $TOKEN": a scheme then a reference is a placeholder, not a credential
            and not _scheme_placeholder(scheme, rest.strip())
            and bare.lower() not in _AUTH_SCHEMES
            and not find_sensitive(
                text, include_pii=False, raw=True, skip=lambda f: _is_reference(text, f)
            )
        ):
            # No rule takes it unquoted ("red fox ate pie" has no 4-character run, a bare
            # "Authorization: none" no scheme): quoted, the assignment rule takes it whole.
            # References are skipped as DLP skips them: "$HOME my pass" is not a reference.
            label = "password" if name == "password" else "secret"
            text = f"{label}: {json.dumps(value, ensure_ascii=False)}"
        yield path, text
    elif isinstance(value, int | float) and not isinstance(value, bool):
        # As text redaction: a number under a token or secret key is not a secret (a TTL, a
        # count), so it is scanned bare, as _strings does (card and SSN rules still see it);
        # under a password key it is scanned with its name.
        yield path, json.dumps(value) if name == "secret" else f"{name}: {json.dumps(value)}"


def _ssn_leaves(
    value: Any, path: str, extra: tuple[_Rule, ...], depth: int
) -> Iterator[tuple[str, str]]:
    """The leaves under an SSN label, as "ssn: x": a bare 9-digit SSN is found only after it."""
    return ((p, t) for p, t in _named("ssn", value, path, extra, depth) if not p.endswith(".<key>"))


def _is_reference(text: str, f: Finding) -> bool:
    value = fold(text[f.start : f.end])
    # A value after a flag in Markdown can hold the marks around it, and a sentence's end.
    marked = value.lstrip("*`").rstrip("*`.:)")
    return bool(_REFERENCE.fullmatch(value) or _REFERENCE.fullmatch(marked))


# "The `--password` option", "an `Authorization: Bearer` header": a plain word after the mark that
# closes a flag or a scheme is prose. shortcut: a password that is one is missed there.
_PROSE_WORD = re.compile(r"[(*]*[a-z]{1,20}(?:[-/][a-z]{1,20})?[*.,;:!?)]*")
_CLOSED_MARK = re.compile(r"[*`]\s+\Z")


def _is_prose(text: str, f: Finding) -> bool:
    return (
        f.kind in ("cli_credential", "authorization_header")
        and _PROSE_WORD.fullmatch(text, f.start, f.end) is not None
        and _CLOSED_MARK.search(text, max(f.start - 8, 0), f.start) is not None
    )


def ssn_labelled(node: Any) -> Iterator[tuple[tuple[Any, ...], str]]:
    """Every string or number under an SSN label key ({"ssn": 123456789} in a tool_use input)
    anywhere in ``node``, as "ssn: <value>" with its path: the us_ssn rule takes a bare 9-digit
    value only after its label, and a body walk scans keys and values apart. A JSON string
    (OpenAI ``function.arguments``) is read decoded, up to ``_SSN_JSON_DEPTH`` strings deep;
    JSON still to decode past that raises ``_TooDeep``."""

    def full(link: Any) -> tuple[Any, ...]:
        keys = []
        while link is not None:
            link, key = link
            keys.append(key)
        return tuple(reversed(keys))

    # The path as a parent link, built only for a yield: a copy per level is quadratic in depth.
    stack: list[tuple[Any, Any, bool, int, int]] = [(None, node, False, 0, 0)]
    while stack:
        link, value, under, inside, depth = stack.pop()
        if depth > _SSN_NEST_DEPTH:
            raise _TooDeep  # decoded JSON this deep: one cap on every platform, not each parser's
        value = _plain(value)
        if isinstance(value, Mapping):
            stack += [
                ((link, k), v, under or _ssn_key(str(k)[-200:]), inside, depth + (inside > 0))
                for k, v in value.items()
            ]
        elif isinstance(value, list | tuple):
            stack += [
                ((link, i), v, under, inside, depth + (inside > 0)) for i, v in enumerate(value)
            ]
        elif isinstance(value, str):
            try:
                decoded = _json_value(value)
            except RecursionError:
                raise _TooDeep from None  # nested past the parser's limit: fail closed
            if decoded is not _NOT_JSON:
                if inside >= _SSN_JSON_DEPTH:
                    raise _TooDeep  # JSON past the cap is not read: ssn_late fails closed
                stack.append(((link, "(json)"), decoded, under, inside + 1, depth))
                continue
            if under:
                yield full(link), f"ssn: {value}"
        elif under and isinstance(value, int | float) and not isinstance(value, bool):
            yield full(link), f"ssn: {json.dumps(value)}"


_JSON_DEPTH = 4  # JSON inside JSON strings, decoded this deep (as the LiteLLM final-body gate)
# ssn_labelled reads as deep as the gateway decodes escapes (outbound.MAX_DECODE_LEVELS), so a
# body that gate forwards is never blocked here only for its depth.
_SSN_JSON_DEPTH = 8
_SSN_NEST_DEPTH = 1000  # nesting read in one body: about where CPython's JSON parser stops


def ssn_late(policy: DlpPolicy, node: Any) -> Iterator[tuple[tuple[Any, ...], DlpMatch]]:
    """Redact or block matches :func:`ssn_labelled` texts show that their value alone does not
    (a bare 123456789): those only the label finds, which a per-string scan cannot redact in
    place. One the value shows by itself (123-45-6789) is left to that scan's own mode.
    JSON strings nested past ``_SSN_JSON_DEPTH`` give one scan_limit block (fail closed)."""
    try:
        for path, text in ssn_labelled(node):
            found = [m for m in policy.scan(text, "upstream").matches if m.action in _ACTS]
            if not found:
                continue
            cut = len("ssn: ")
            seen = [
                (m.offset + cut, m.offset + cut + m.length)
                for m in policy.scan(text[cut:], "upstream").matches
                if m.action in _ACTS
            ]
            for m in found:
                if not any(a <= m.offset and m.offset + m.length <= b for a, b in seen):
                    yield path, m
    except Exception:  # _TooDeep, or a value that raises when read: fail closed
        if policy.strictest("upstream") in _ACTS:
            yield (), DlpMatch("scan_limit", "unscanned", "upstream", 0, 0, "block")


_ACTS = ("redact", "block")


def _safe_key(key: str, extra: tuple[_Rule, ...] = ()) -> str:
    # The path is audited: a key that is itself a secret must not be copied into it.
    find = find_sensitive(key, include_email=True, extra=extra, raw=True)
    return f"[REDACTED:{find[0].kind}]" if find else key


def _detectors(raw: Any) -> tuple[tuple[_Rule, ...], dict[str, str]]:
    """Custom detectors, each checked at load: it compiles, is short, matches its examples and
    none of its counter-examples, and stays fast on adversarial input."""
    if raw is None:
        return (), {}
    if not isinstance(raw, list):
        raise DlpConfigError("dlp.detectors must be a list")
    rules: list[_Rule] = []
    custom: dict[str, str] = {}
    for i, entry in enumerate(raw):
        where = f"dlp.detectors[{i}]"
        if not isinstance(entry, dict):
            raise DlpConfigError(f"{where} must be a mapping")
        _only(entry, {"kind", "category", "pattern", "examples", "counter_examples"}, where)
        kind = _text(entry, "kind", where)
        if not _KIND_NAME.fullmatch(kind):
            raise DlpConfigError(f"{where}.kind must be lowercase letters, digits and _")
        if kind in CATEGORY_OF or kind in _RESERVED_KINDS:
            raise DlpConfigError(f"{where}.kind {kind!r} is a built-in kind")
        if kind in custom:
            raise DlpConfigError(f"{where}.kind {kind!r} is defined twice")
        category = entry.get("category")
        if category not in CATEGORIES:
            raise DlpConfigError(f"{where}.category must be one of {', '.join(CATEGORIES)}")
        source = _text(entry, "pattern", where)
        if len(source) > MAX_PATTERN_CHARS:
            raise DlpConfigError(f"{where}.pattern is longer than {MAX_PATTERN_CHARS} characters")
        try:
            pattern = re.compile(source)
        except re.error as e:
            raise DlpConfigError(f"{where}.pattern: {e}") from None
        if pattern.search("") is not None:
            raise DlpConfigError(f"{where}.pattern matches the empty string")
        for ex in _names(entry.get("examples"), f"{where}.examples"):
            m = pattern.search(ex)
            if m is None or m.end() == m.start():
                raise DlpConfigError(f"{where}: pattern does not match example {ex!r}")
        counter = entry.get("counter_examples")
        for ex in () if counter in (None, []) else _names(counter, f"{where}.counter_examples"):
            if pattern.search(ex) is not None:
                raise DlpConfigError(f"{where}: pattern matches counter-example {ex!r}")
        _redos_check(source, where, sorted(_names(entry.get("examples"), f"{where}.examples")))
        rules.append(_Rule(kind, "pii" if category == "pii" else "secret", pattern))
        custom[kind] = category
    return tuple(rules), custom


def _probe_chars(source: str) -> list[str]:
    """The characters the parsed pattern names (each literal, and each range's ends and
    middle, so an escaped [\\u4e00-\\u9fff] is probed too), plus a letter, a digit and a
    space for classes like \\w and \\d. Long runs of these, with and without a tail that
    cannot match, are the shapes that make a backtracking pattern explode."""
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, _sre_parser.SubPattern | list):
            for item in node:
                walk(item)
        elif isinstance(node, tuple):
            if len(node) == 2 and node[0] is _sre.LITERAL:
                found.append(chr(node[1]))
            elif len(node) == 2 and node[0] is _sre.RANGE:
                lo, hi = node[1]
                found.extend(map(chr, (lo, (lo + hi) // 2, hi)))
            else:
                for item in node:
                    walk(item)

    walk(_sre_parser.parse(source))
    return list(dict.fromkeys([*found, *"a0 "]))[:48]


# faulthandler's watchdog is a C thread that needs no GIL, so it ends a probe stuck inside re;
# it runs on wall time, so its limit is loose. The budget is the probe's own CPU time: a loaded
# host stretches wall time, not this thread's CPU time, so a valid pattern is not refused.
_REDOS_CHILD = """
import faulthandler, json, re, sys, time
job = json.load(sys.stdin)
pattern, n, chars = re.compile(job["pattern"]), job["n"], job["chars"]
bases = [c * n for c in chars] + [("".join(chars) * (n // len(chars) + 1))[:n]]
bases += [(u * (n // len(u) + 1))[:n] for u in job["units"]]
bases += [(h + u * (n // len(u) + 1))[:n] for h, u in job["heads"]]
for probe in (p for b in bases for p in (b, b[:-1] + "\\x00")):
    faulthandler.dump_traceback_later(job["wall_s"], exit=True)
    start = time.thread_time()
    if job["whole"]:
        pattern.fullmatch(probe)
    else:
        for _ in pattern.finditer(probe):
            pass
    faulthandler.cancel_dump_traceback_later()
    if (time.thread_time() - start) * 1000 > job["budget_ms"]:
        sys.exit(3)
"""


def _repeat_units(
    source: str, examples: Sequence[str] = (), heads: list[tuple[str, str]] | None = None
) -> list[str]:
    """Short strings each repeated group matches once (the "000-" of (?:[0-9]{3}-)+), and the
    examples: a run of one, with or without a tail that fails, is the slow input for a
    pattern whose blowup needs a multi-character unit, which single-character runs miss. After
    them, the group's other alternatives and pairs of them: (?:g1|g1g|g)+ is slow only on g1g,
    which is g1 then g. ``heads`` collects (text before it, unit) per repeated group: fullmatch
    reaches the group in "staff-(\\w+\\.?)+@" only after its prefix."""
    parsed = _sre_parser.parse(source)
    units: list[str] = []
    more: list[str] = []
    candidates = [*_probe_chars(source), *"aA0 -_.:/x\u00e9\u4e2d"]
    flags = parsed.state.flags

    def one_char(node: Any) -> str:
        test = _sre_compiler.compile(_sre_parser.SubPattern(parsed.state, [node]), flags)
        return next((c for c in candidates if test.fullmatch(c)), "")

    def samples(nodes: Any, before: str = "") -> list[str]:
        """Up to _MAX_SAMPLES strings ``nodes`` matches; the first takes each first branch."""
        out = [""]
        for op, av in nodes:
            parts = [""]
            if op is _sre.LITERAL:
                parts = [chr(av)]
            elif op in (_sre.IN, _sre.NOT_LITERAL, _sre.ANY):
                parts = [one_char((op, av))]
            elif op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT, _sre.POSSESSIVE_REPEAT):
                inner = [u for u in samples(av[2], before + out[0]) if u] or [""]
                if inner[0] and av[1] > 1:
                    index = sorted(itertools.permutations(range(len(inner)), 2), key=sum)
                    pairs = [inner[i] + inner[j] for i, j in index[: 4 * _MAX_SAMPLES]]
                    units.append(inner[0])
                    more.extend([*inner[1:], *pairs[:_MAX_SAMPLES]])
                    if heads is not None:
                        heads.extend((before + out[0], u) for u in [*inner, *pairs])
                least = min(av[0], 64)
                parts = [inner[0] * least, *(u * max(least, 1) for u in inner)]
            elif op is _sre.SUBPATTERN:
                parts = samples(av[-1], before + out[0])
            elif op is _sre.ATOMIC_GROUP:
                parts = samples(av, before + out[0])
            elif op is _sre.BRANCH:
                each = [samples(branch, before + out[0]) for branch in av[1]]
                # Every branch's first sample before any branch's second.
                parts = [u for row in itertools.zip_longest(*each) for u in row if u is not None]
            # [:256]: nested counts ((?:a{999}){999}) stay small.
            joined = dict.fromkeys((o + p)[:256] for p in parts for o in out)
            out = list(joined)[:_MAX_SAMPLES]
        return out

    samples(parsed)
    first = list(dict.fromkeys(u for u in [*units, *examples] if len(u) > 1))[:16]
    return list(dict.fromkeys([*first, *[u for u in more if len(u) > 1][:32]]))


def _redos_check(
    source: str, where: str, examples: Sequence[str] = (), *, whole: bool = False
) -> None:
    """``whole``: an allowlist pattern, run with fullmatch on one value, so probed that way."""
    # A catastrophic pattern cannot be interrupted in-process, so it runs in a child we can kill.
    heads: list[tuple[str, str]] = []
    units = _repeat_units(source, examples, heads)
    size = MAX_ALLOW_VALUE_CHARS if whole else REDOS_PROBE_CHARS
    job = json.dumps(
        {
            "pattern": source,
            "chars": _probe_chars(source),
            "units": units,
            "heads": list(dict.fromkeys(heads)) if whole else [],
            "whole": whole,
            "n": size,
            "budget_ms": REDOS_BUDGET_MS,
            "wall_s": REDOS_WALL_S,
        }
    )
    try:
        done = subprocess.run(  # noqa: S603 - our own interpreter, fixed code, data on stdin
            [sys.executable, "-I", "-c", _REDOS_CHILD],
            input=job,
            capture_output=True,
            text=True,
            timeout=REDOS_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise DlpConfigError(f"{where}.pattern is too slow on adversarial input") from None
    if done.returncode != 0:
        raise DlpConfigError(
            f"{where}.pattern takes over {REDOS_BUDGET_MS:.0f} ms on a "
            f"{size // 1024} KB adversarial input"
        )


def _resolve(ref: str) -> str:
    kind, _, value = ref.partition(":")
    if kind == "env":
        secret = os.environ.get(value)
        if not secret:
            raise DlpConfigError(f"environment variable {value!r} is not set")
        return secret
    if kind == "file":
        return Path(value).read_text(encoding="utf-8").strip()
    raise DlpConfigError("dlp.fingerprint_key must be 'env:NAME' or 'file:/path'")


resolve = _resolve


DEFAULT_DLP = DlpPolicy()
