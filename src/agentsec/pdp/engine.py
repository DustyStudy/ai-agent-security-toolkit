"""The PDP's decisions: the same checks the in-process guards run, behind one JSON shape.

Every check returns ``{action, reason_code, remediation, risk, reasons}`` (plus ``redacted``
for output, ``credential`` for an allowed tool call when a signing key is set, and
``would_block`` in the ``monitor`` profile). Actions: ``allow | log | ask | block``. A client
treats ``ask`` as ``block`` unless it has an approver.

Tool calls and results go through the Claude Code hook's own handler
(:func:`agentsec.integrations.claude_code.handle`), so taint, call limits, DLP and DNS checks
behave exactly as they do locally. Session state lives in a state store on the PDP side, where
the agent cannot edit it: ``AGENTSEC_STATE_URL`` (``redis://`` for replicas on several hosts),
else a SQLite file in ``state_dir``. A restart or a second replica keeps taint.

A session is the authenticated caller, plus the session its credential is bound to when it
has one (Envoy's identity header, a per-session credential). The ``session_id`` in a request
body never picks the session: a client that sent a fresh one would start with no taint and
fresh call limits.

Tenancy: ``tenants`` gives a caller its own policy and profile (and the server its quotas).
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentsec import profiles
from agentsec.flow.check import ValueLabels
from agentsec.flow.labels import Label
from agentsec.integrations.claude_code import BLOCK, handle
from agentsec.integrations.claude_code_git import prompt_secrets
from agentsec.integrations.mcp import record_view
from agentsec.middleware.audit import AuditLogger, FileSink
from agentsec.middleware.classifier import build_scanner
from agentsec.middleware.injection import InjectionScanner
from agentsec.middleware.validators import OutputGuard
from agentsec.pdp.credentials import DEFAULT_AUDIENCE, DEFAULT_TTL_S, mint_credential
from agentsec.pdp.sessions import StoreSessions, session_key
from agentsec.sandbox import Policy, Session, ToolGuard
from agentsec.state import ENV as STATE_ENV
from agentsec.state import StateError, StateStore, open_store, redis_url
from agentsec.types import Action, Outcome

_LOG = logging.getLogger("agentsec.pdp")

ACTIONS = ("allow", "log", "ask", "block")
RISK = {"allow": 0.0, "log": 0.45, "ask": 0.7, "block": 1.0}

REMEDIATION = {
    "tool.undeclared": "Add the tool to the PDP policy if the agent should use it.",
    "tool.disabled": "The policy disables this tool; enable it in the PDP policy if intended.",
    "tool.args_denied": "Change the arguments to fit the policy's argument rules.",
    "tool.approval_required": "A person must approve this call.",
    "tool.secret_in_args": "Remove the credential or sensitive data from the arguments.",
    "budget.exceeded": "The session reached a tool-call limit; start a new session.",
    "budget.rate_limited": "The session reached the policy's rate limit; wait and retry.",
    "flow.untrusted_to_sink": "The session read untrusted content; a person must approve side effects.",
    "flow.sensitive_to_sink": "The call would send data a sensitive tool returned to a public sink.",
    "input.secret": "Remove the credential from the input and rotate it if it is real.",
    "injection.pattern": "Treat the content as data; do not pass it to the model as instructions.",
    "injection.truncated": "The input is too large to scan; split it or shorten it.",
    "injection.tool_result": "The tool result reads as a prompt injection and was withheld.",
    "output.blocked": "The output broke the output policy and was withheld.",
    "output.redacted": "Sensitive parts of the output were redacted.",
    "pdp.bad_request": "Fix the request to match the PDP's OpenAPI spec.",
}


def _flow_state(session: Session) -> tuple[int, int, bool, int, int]:
    return (
        len(session.sensitive),
        len(session.dlp_sensitive),
        session.sensitive_overflow,
        len(session.sensitive_sources),
        session.sensitive_windows,
    )


def _tool_reason_code(reasons: list[str]) -> str:
    text = " ".join(reasons)
    for needle, code in (
        ("not in policy", "tool.undeclared"),
        ("explicitly disabled", "tool.disabled"),
        ("session rate limit of", "budget.rate_limited"),
        ("limit of", "budget.exceeded"),
        ("sensitive data in arguments", "tool.secret_in_args"),
        ("git commit", "tool.secret_in_args"),
        ("untrusted content", "flow.untrusted_to_sink"),
        ("(flow.untrusted_to_sink)", "flow.untrusted_to_sink"),  # value labels
        ("(flow.sensitive_to_sink)", "flow.sensitive_to_sink"),  # arguments nobody could read
        ("repeat sensitive data", "flow.sensitive_to_sink"),
        ("requires human approval", "tool.approval_required"),
    ):
        if needle in text:
            return code
    return "tool.args_denied"


def response(outcome: Outcome, reasons: list[str], **extra: Any) -> dict[str, Any]:
    """The JSON answer: the shared :class:`~agentsec.types.Outcome` fields, plus ``reasons``
    and any check-specific ones (``redacted``, ``credential``)."""
    out = {"remediation": "", **outcome.to_dict(), "reasons": reasons}
    out.update(extra)
    return out


def decision(
    action: str, reason_code: str | None, reasons: list[str], **extra: Any
) -> dict[str, Any]:
    code = reason_code or ""
    outcome = Outcome(Action(action), code, REMEDIATION.get(code, ""), RISK[action])
    return response(outcome, reasons, **extra)


def outcome_of(out: dict[str, Any]) -> Outcome:
    return Outcome(
        Action(out["action"]),
        out["reason_code"],
        out.get("remediation", ""),
        out["risk"],
        out.get("would_block", False),
    )


@dataclass
class _Results(Session):
    """Collects what :meth:`ToolGuard.record_result` would record. Fingerprinting a large result
    takes seconds, so it runs into one of these, with no session lease held."""

    found: list[tuple[str, set[bytes] | None, set[bytes], bool]] = field(default_factory=list)

    def record_fingerprints(
        self, source: str, found: set[bytes] | None, windows: set[bytes], *, any_sink: bool = False
    ) -> None:
        self.found.append((source, found, windows, any_sink))


class _ResultLabels(ValueLabels):
    """The same for ``flow.value_labels``: untrusted data only (:class:`_Results` has the
    sensitive), and none if ``wanted`` is false."""

    def __init__(self, wanted: bool) -> None:
        super().__init__()
        self.wanted = wanted
        self.found: list[tuple[Label, set[bytes] | None, set[bytes], set[bytes] | None]] = []

    def record(
        self,
        source: str,
        value: Any,
        *,
        untrusted: bool = True,
        sensitive: bool = False,
        strict: bool = False,
    ) -> None:
        if untrusted and self.wanted:
            super().record(source, value, strict=strict)

    def record_fingerprints(
        self, label: Label, found: set[bytes] | None, windows: set[bytes], urls: set[bytes] | None
    ) -> None:
        if found is None or found or windows or urls:
            self.found.append((label, found, windows, urls))


@dataclass(frozen=True)
class Tenant:
    """One caller's own settings. ``None``: the server's.

    ``profile`` alone sets the answers, the output check and the classifier. It cannot change the
    limits and argument checks of a ``policy`` already built under another profile: build both
    under the same one, as :func:`load_tenants` does."""

    policy: Policy | None = None
    profile: str | None = None
    max_concurrent: int | None = None  # requests in flight
    requests_per_minute: int | None = None


@dataclass(frozen=True)
class Rules:
    """What one caller is checked under."""

    policy: Policy
    profile: str
    block_approvals: bool
    output_guard: OutputGuard
    scanner: InjectionScanner
    label_sinks: frozenset[str]


TENANTS_VERSION = 1
_TENANT_KEYS = {"policy", "profile", "max_concurrent", "requests_per_minute"}


def load_tenants(
    path: str | Path,
    *,
    server_policy: Mapping[str, Any] | None = None,
    server_profile: str | None = None,
) -> dict[str, Tenant]:
    """Read a tenants file (schema ``agentsec/schemas/tenants-v1.json``)::

        version: 1
        tenants:
          <caller>: {policy, profile, max_concurrent, requests_per_minute}

    Every setting is optional; a ``policy`` path is relative to the file. A caller not listed
    gets the server's policy, profile and quotas. Any mistake raises ValueError, naming it: a
    typo must not leave a caller on the default policy without anyone noticing.

    ``server_policy`` (the server's policy mapping, as parsed) and ``server_profile``: with
    them every tenant's tool policy is built under the tenant's own profile, else the
    server's. An explicit setting in a policy file still wins. A tenant's ``profile`` and
    another one named in its policy file are a mistake."""
    from agentsec.policy import load_policy
    from agentsec.sandbox.policy import load_yaml_strict

    path = Path(path)
    data = load_yaml_strict(path.read_bytes()) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping with 'version' and 'tenants'")
    version = data.get("version")
    if type(version) is not int:
        raise ValueError(f"{path}: 'version: {TENANTS_VERSION}' is required")
    if version > TENANTS_VERSION:
        raise ValueError(
            f"{path}: tenants file version {version} needs a newer agentsec "
            f"(this one reads version {TENANTS_VERSION}); upgrade agentsec"
        )
    if version < 1:
        raise ValueError(f"{path}: version must be {TENANTS_VERSION}")
    if unknown := sorted(set(data) - {"version", "tenants"}, key=str):
        raise ValueError(f"{path}: unknown top-level key(s) {unknown}; use version, tenants")
    entries = data.get("tenants") or {}
    if not isinstance(entries, dict):
        raise ValueError(f"{path}: 'tenants' must map caller names to settings")
    out: dict[str, Tenant] = {}
    for caller, raw in entries.items():
        where = f"{path}: tenants.{caller}"
        raw = raw or {}
        if not isinstance(caller, str) or not isinstance(raw, dict):
            raise ValueError(f"{where}: must be a caller name mapping to settings")
        if unknown := sorted(set(raw) - _TENANT_KEYS):
            raise ValueError(f"{where}: unknown key(s) {unknown}; use {sorted(_TENANT_KEYS)}")
        for key in ("max_concurrent", "requests_per_minute"):
            n = raw.get(key)
            if n is not None and (type(n) is not int or n < 1):
                raise ValueError(f"{where}.{key}: must be a whole number of at least 1")
        profile = raw.get("profile")
        if profile is not None:
            profile = profiles.resolve(profile)  # raises on an unknown profile
        policy = raw.get("policy")
        if policy is not None and not isinstance(policy, str):
            raise ValueError(f"{where}.policy: must be a file path")
        built: Policy | None = None
        if policy:
            built = load_policy(path.parent / policy, profile=profile or server_profile)
            if profile is not None and built.profile != profile:
                raise ValueError(
                    f"{where}: profile is {profile!r} but {policy} says {built.profile!r}; "
                    "make them agree, or name it in one place"
                )
        elif profile is not None and server_policy is not None:
            built = load_policy({**server_policy, "profile": profile})
        out[caller] = Tenant(
            policy=built,
            profile=profile,
            max_concurrent=raw.get("max_concurrent"),
            requests_per_minute=raw.get("requests_per_minute"),
        )
    return out


def state_url(
    state_dir: str | Path | None, *, url: str | None = None, allow_plaintext_redis: bool = False
) -> str:
    """``url``, else ``AGENTSEC_STATE_URL``, else a SQLite file in ``state_dir`` (one host, any
    processes). A redis URL gets the gateway's checks (:func:`agentsec.state.redis_url`):
    plain redis:// off the host, or a query that can turn TLS checks off, raises StateError
    unless ``allow_plaintext_redis``."""
    chosen = url or os.environ.get(STATE_ENV)
    if not chosen:
        if state_dir is None:
            raise StateError("give a state directory or a state URL")
        return f"sqlite:///{(Path(state_dir) / 'pdp-state.db').as_posix()}"
    if chosen.partition("://")[0].lower() in ("redis", "rediss"):
        redis_url(chosen, allow_plaintext_redis, "state url", "--allow-plaintext-redis")
    return chosen


_V026_SESSION = re.compile(r"^[0-9a-f]{32}\.jsonl$")


def _warn_v026_sessions(state_dir: Path) -> None:
    """0.26 kept sessions as ``<hash>.jsonl`` files in the state dir; 1.0 ignores them."""
    try:
        found = [p for p in state_dir.iterdir() if _V026_SESSION.match(p.name)]
    except OSError:
        return  # no directory yet: nothing left over
    if found:
        _LOG.warning(
            "pdp: %d 0.26 session file(s) (*.jsonl) in %s are IGNORED: their taint and call "
            "counts are not in the state store. Drain 0.26 sessions before upgrading, then "
            "delete the files.",
            len(found),
            state_dir,
        )


def _label_sinks(policy: Policy, block_approvals: bool) -> frozenset[str]:
    """The tools ``flow.value_labels`` can refuse a call to that session taint does not refuse as
    firmly. Only for these are labels kept and read: they cost more than the rest of a check."""
    if not policy.flow.value_labels:
        return frozenset()
    # Taint may only ask where flow.action denies, unless asking blocks here anyway.
    only_asks = policy.taint.action != "deny" and not block_approvals
    taint = policy.taint.enabled and not (only_asks and policy.flow.action == "deny")
    return frozenset(
        name
        for name, r in policy.tools.items()
        if r.allow and (r.public_sink or r.side_effects) and not (r.side_effects and taint)
    )


@contextmanager
def _own_faults() -> Iterator[None]:
    """Raise a ValueError that is not the caller's (a damaged audit log or session record) as a
    RuntimeError: the server answers a ValueError with a 400 that quotes it to the caller."""
    try:
        yield
    except BadRequest:
        raise
    except ValueError as exc:
        raise RuntimeError(f"{type(exc).__name__}: {exc}") from exc


class Engine:
    """Answers the four checks for authenticated callers. Thread-safe, and safe across
    processes and replicas that share its state store."""

    def __init__(
        self,
        policy: Policy,
        state_dir: str | Path,
        *,
        profile: str | None = None,
        audit: str | Path | None = None,
        signing_key: Any = None,
        credential_ttl_s: int = DEFAULT_TTL_S,
        audience: str = DEFAULT_AUDIENCE,
        output_guard: OutputGuard | None = None,
        block_approvals: bool | None = None,
        store: StateStore | None = None,
        tenants: Mapping[str, Tenant] | None = None,
        allow_plaintext_redis: bool = False,
    ) -> None:
        self.policy = policy
        self.state_dir = Path(state_dir)
        # None: the policy's profile (its file's own, else $AGENTSEC_PROFILE, else balanced), so
        # an explicit profile in the policy file wins over the environment.
        self.profile = profiles.resolve(profile if profile is not None else policy.profile)
        if store is None:
            url = state_url(state_dir, allow_plaintext_redis=allow_plaintext_redis)
            store = open_store(url, "pdp")
            _warn_v026_sessions(self.state_dir)
        self.store = store
        self.sessions = StoreSessions(self.store)
        self.tenants: dict[str, Tenant] = dict(tenants or {})
        self.audit = audit
        self._chain_head: Any = None
        self.signing_key = signing_key
        self.credential_ttl_s = credential_ttl_s
        self.audience = audience
        # None: the profile decides (strict and monitor block, balanced asks).
        self._block_approvals = block_approvals
        self.block_approvals = self._approvals(self.profile)
        # One output guard and one scanner per profile in use, built now: a request must not load
        # a model, and a classifier that cannot start must stop the server. An explicit
        # ``output_guard`` serves every caller.
        self._explicit_guard = output_guard
        self._checks: dict[str, tuple[OutputGuard, InjectionScanner]] = {}
        self._default = self._rules_for(self.policy, self.profile)
        self._rules = {caller: self._resolve(t) for caller, t in self.tenants.items()}
        self.output_guard = self._default.output_guard
        self.scanner = self._default.scanner

    def _approvals(self, profile: str) -> bool:
        if self._block_approvals is not None:
            return self._block_approvals
        return bool(profiles.value("pdp.block_approvals", profile))

    def _resolve(self, tenant: Tenant) -> Rules:
        if tenant.profile is not None:
            profile = profiles.resolve(tenant.profile)
        elif tenant.policy is not None:
            profile = profiles.resolve(tenant.policy.profile)
        else:
            profile = self.profile
        return self._rules_for(tenant.policy or self.policy, profile)

    def _rules_for(self, policy: Policy, profile: str) -> Rules:
        if profile not in self._checks:
            # Enforcing in monitor too: check_output then reports what would have been done.
            guard = self._explicit_guard or OutputGuard.default(profile=profile, report_only=False)
            self._checks[profile] = (guard, build_scanner(profile=profile))
        block = self._approvals(profile)
        return Rules(policy, profile, block, *self._checks[profile], _label_sinks(policy, block))

    def rules(self, caller: str) -> Rules:
        """The policy, profile and approval setting ``caller`` is checked under."""
        return self._rules.get(caller, self._default)

    @staticmethod
    def _session(caller: str, session: str | None) -> str:
        # The session is the caller itself unless its credential (or Envoy) bound one.
        return session_key(caller, session)

    @staticmethod
    def _bound(body: dict[str, Any], session: str | None) -> None:
        """Refuse a body ``session_id`` that disagrees with the session the credential holds."""
        claimed = _opt_str(body, "session_id")
        if session is not None and claimed is not None and claimed != session:
            raise BadRequest("'session_id' is not the session this credential is bound to")

    def _finish(self, caller: str, check: str, out: dict[str, Any], **call: str) -> dict[str, Any]:
        """``call``: a tool check's ``tool`` and ``tool_session``, as its guard logs them."""
        if not profiles.enforcing(self.rules(caller).profile):
            out = {**out, **outcome_of(out).monitored().to_dict()}
        if self.audit:
            # AuditLogger serialises appends to one file within a process; across processes
            # each needs its own audit file.
            log = AuditLogger(FileSink(self.audit), actor=caller)
            # Kept alive between requests: the retry of a block no anchor took waits for it. Not
            # the logger, which would hold the log to its key after a rotation.
            self._chain_head = log._head
            log.log(
                "pdp_decision",
                check=check,
                action=out["action"],
                reason_code=out["reason_code"],
                risk=out["risk"],
                would_block=out.get("would_block", False),
                **call,
            )
        return out

    @_own_faults()
    def check_input(
        self, caller: str, body: dict[str, Any], *, session: str | None = None
    ) -> dict[str, Any]:
        text = _req_str(body, "text")
        self._bound(body, session)
        untrusted = body.get("untrusted", False)
        if not isinstance(untrusted, bool):
            raise BadRequest("'untrusted' must be true or false")
        source = _opt_str(body, "source") or ("untrusted" if untrusted else "user")
        if untrusted:
            self._taint(caller, session, f"{source} input")
        secret = None if untrusted else prompt_secrets(text)
        if secret is not None:
            return self._finish(caller, "input", decision("block", "input.secret", [secret]))
        scan = self.rules(caller).scanner.scan(text)
        if scan.flagged or scan.truncated:
            code = "injection.pattern" if scan.flagged else "injection.truncated"
            why = (
                [f"injection signals: {', '.join(scan.signals)}"]
                if scan.flagged
                else ["too large to scan"]
            )
            out = decision("block", code, why)
            out["risk"] = 1.0 if scan.truncated else max(0.85, min(1.0, scan.score))
            return self._finish(caller, "input", out)
        out = decision("allow", None, [])
        out["risk"] = round(min(0.29, scan.score), 2)
        return self._finish(caller, "input", out)

    def _taint(self, caller: str, session: str | None, source: str) -> None:
        key = self._session(caller, session)
        with self.sessions.locked(key):
            self.sessions.taint(key, source)

    @_own_faults()
    def check_tool_call(
        self, caller: str, body: dict[str, Any], *, session: str | None = None
    ) -> dict[str, Any]:
        tool = _tool_name(body)
        session_id = _req_str(body, "session_id")
        self._bound(body, session)
        arguments = body.get("arguments", {})
        if not isinstance(arguments, dict):
            raise BadRequest("'arguments' must be an object")
        rules = self.rules(caller)
        key = self._session(caller, session)
        call = {"tool": tool, "tool_session": key}
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": key,
            "tool_name": tool,
            "tool_input": arguments,
            "tool_use_id": _opt_str(body, "call_id") or "",
        }
        labeled = tool in rules.label_sinks
        with self.sessions.labels_turn(key) if labeled else nullcontext():
            result = handle(
                event,
                rules.policy,
                self.state_dir,
                audit=self.audit,
                block_approvals=rules.block_approvals,
                local_checks=False,
                sessions=self.sessions.with_labels() if labeled else self.sessions,
                report_only=not profiles.enforcing(rules.profile),  # as _finish answers
            )
        if result.exit_code == BLOCK:
            reason = result.stderr.removeprefix("agentsec policy: ")
            reasons = [r for r in reason.split("; ") if r]
            return self._finish(
                caller, "tool-call", decision("block", _tool_reason_code(reasons), reasons), **call
            )
        if result.stdout:
            reason = json.loads(result.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
            reasons = [r for r in reason.removeprefix("agentsec policy: ").split("; ") if r]
            return self._finish(
                caller, "tool-call", decision("ask", _tool_reason_code(reasons), reasons), **call
            )
        out = decision("allow", None, [])
        if self.signing_key is not None:
            try:
                out["credential"] = mint_credential(
                    self.signing_key,
                    tool,
                    arguments,
                    ttl_s=self.credential_ttl_s,
                    audience=self.audience,
                    subject=caller,
                    session=session_id,
                )
            except ValueError as exc:
                # Allowed, but nothing to bind: a tool server that requires credentials refuses.
                out["reasons"] = [f"no credential: {exc}"]
        return self._finish(caller, "tool-call", out, **call)

    @_own_faults()
    def check_tool_result(
        self, caller: str, body: dict[str, Any], *, session: str | None = None
    ) -> dict[str, Any]:
        tool = _tool_name(body)
        _req_str(body, "session_id")
        self._bound(body, session)
        if "result" not in body:
            raise BadRequest("'result' is required")
        key = self._session(caller, session)
        call = {"tool": tool, "tool_session": key}
        event = {
            "hook_event_name": "PostToolUse",
            "session_id": key,
            "tool_name": tool,
            "tool_response": body["result"],
        }
        rules = self.rules(caller)
        result = handle(
            event,
            rules.policy,
            self.state_dir,
            audit=self.audit,
            local_checks=False,
            sessions=self.sessions,
            profile=rules.profile,
        )
        # Write-back data flow, as ToolGuard.record_result does in process: a later call that
        # sends this result to a public sink is refused, on any replica. So are the value labels
        # of an untrusted one. Only the merge holds the session lease: fingerprinting a large
        # result can outlast it.
        fresh = _ResultLabels(bool(rules.label_sinks))
        results = _Results(flow=fresh)
        ToolGuard(rules.policy).record_result(tool, record_view(body["result"]), results)
        # Taint, as the call does when it is let through: the client may not have had it checked,
        # or the policy may not know the tool (a search the model provider runs).
        rule = rules.policy.tools.get(tool)
        untrusted = rule is None or rule.returns_untrusted
        if untrusted or results.found or fresh.found:
            turn = self.sessions.labels_turn(key) if fresh.found else nullcontext()
            with turn, self.sessions.locked(key):
                if untrusted:
                    self.sessions.taint(key, tool)
                if results.found:
                    state = self.sessions.load(key)
                    before = _flow_state(state)
                    for source, found, windows, any_sink in results.found:
                        state.record_fingerprints(source, found, windows, any_sink=any_sink)
                    if _flow_state(state) != before:
                        self.sessions.save_flow(key, state)
                if fresh.found:
                    labels = self.sessions.load_labels(key)
                    known = labels.state
                    for one in fresh.found:
                        labels.record_fingerprints(*one)
                    if labels.state != known:
                        self.sessions.save_labels(key, labels)
        if result.stdout:
            context = json.loads(result.stdout)["hookSpecificOutput"]["additionalContext"]
            return self._finish(
                caller, "tool-result", decision("block", "injection.tool_result", [context]), **call
            )
        return self._finish(caller, "tool-result", decision("allow", None, []), **call)

    @_own_faults()
    def check_output(
        self, caller: str, body: dict[str, Any], *, session: str | None = None
    ) -> dict[str, Any]:
        text = _req_str(body, "text")
        rules = self.rules(caller)
        result = rules.output_guard.process(text)
        reasons = [f"{v.validator}: {v.message}" for v in result.violations]
        if not result.allowed:
            return self._finish(caller, "output", decision("block", "output.blocked", reasons))
        if result.text != text:
            out = decision("log", "output.redacted", reasons)
            if profiles.enforcing(rules.profile):
                out["redacted"] = result.text
            else:  # monitor reports and changes nothing: no rewritten text to deliver
                out["would_block"] = True
                out["remediation"] = "Reported only (monitor profile): deliver the text as it is."
            return self._finish(caller, "output", out)
        return self._finish(caller, "output", decision("allow", None, reasons))


class BadRequest(ValueError):
    """The request body does not match the API; answered with 400."""


def _req_str(body: dict[str, Any], key: str) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value:
        raise BadRequest(f"'{key}' must be a non-empty string")
    return value


# Longer than any real tool name. It goes into the audit log and the session record.
MAX_TOOL_CHARS = 1024


def _tool_name(body: dict[str, Any]) -> str:
    tool = _req_str(body, "tool")
    if len(tool) > MAX_TOOL_CHARS:
        raise BadRequest(f"'tool' is longer than {MAX_TOOL_CHARS} characters")
    return tool


def _opt_str(body: dict[str, Any], key: str) -> str | None:
    value = body.get(key)
    if value is not None and not isinstance(value, str):
        raise BadRequest(f"'{key}' must be a string")
    return value
