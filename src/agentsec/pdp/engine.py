"""The PDP's decisions: the same checks the in-process guards run, behind one JSON shape.

Every check returns ``{action, reason_code, remediation, risk, reasons}`` (plus ``redacted``
for output, ``credential`` for an allowed tool call when a signing key is set, and
``would_block`` in the ``monitor`` profile). Actions: ``allow | log | ask | block``. A client
treats ``ask`` as ``block`` unless it has an approver.

Tool calls and results go through the Claude Code hook's own handler
(:func:`agentsec.integrations.claude_code.handle`), so taint, call limits, DLP and DNS checks
behave exactly as they do locally, with per-session state kept in ``state_dir`` on the PDP
host, where the agent cannot edit it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from agentsec import profiles
from agentsec.integrations.claude_code import (
    BLOCK,
    handle,
)
from agentsec.integrations.claude_code import (
    locked as _locked,
)
from agentsec.integrations.claude_code import (
    state_file as _state_file,
)
from agentsec.integrations.claude_code_git import prompt_secrets
from agentsec.middleware.audit import AuditLogger, FileSink
from agentsec.middleware.injection import InjectionScanner
from agentsec.middleware.validators import OutputGuard
from agentsec.pdp.credentials import DEFAULT_AUDIENCE, DEFAULT_TTL_S, mint_credential
from agentsec.sandbox import Policy
from agentsec.types import Action, Outcome

ACTIONS = ("allow", "log", "ask", "block")
RISK = {"allow": 0.0, "log": 0.45, "ask": 0.7, "block": 1.0}

REMEDIATION = {
    "tool.undeclared": "Add the tool to the PDP policy if the agent should use it.",
    "tool.disabled": "The policy disables this tool; enable it in the PDP policy if intended.",
    "tool.args_denied": "Change the arguments to fit the policy's argument rules.",
    "tool.approval_required": "A person must approve this call.",
    "tool.secret_in_args": "Remove the credential or sensitive data from the arguments.",
    "budget.exceeded": "The session reached a tool-call limit; start a new session.",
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


def _tool_reason_code(reasons: list[str]) -> str:
    text = " ".join(reasons)
    for needle, code in (
        ("not in policy", "tool.undeclared"),
        ("explicitly disabled", "tool.disabled"),
        ("limit of", "budget.exceeded"),
        ("sensitive data in arguments", "tool.secret_in_args"),
        ("git commit", "tool.secret_in_args"),
        ("untrusted content", "flow.untrusted_to_sink"),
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


class Engine:
    """Answers the four checks for authenticated callers. Thread-safe: state is on disk under
    a file lock, as for the hook."""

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
    ) -> None:
        self.policy = policy
        self.state_dir = Path(state_dir)
        # None: the policy's profile (its file's own, else $AGENTSEC_PROFILE, else balanced), so
        # an explicit profile in the policy file wins over the environment.
        self.profile = profiles.resolve(profile if profile is not None else policy.profile)
        self.audit = audit
        self.signing_key = signing_key
        self.credential_ttl_s = credential_ttl_s
        self.audience = audience
        self.output_guard = output_guard or OutputGuard.default()
        self.scanner = InjectionScanner()
        # None: the profile decides (strict and monitor block, balanced asks).
        self.block_approvals = (
            profiles.value("pdp.block_approvals", self.profile)
            if block_approvals is None
            else block_approvals
        )

    @staticmethod
    def _session(caller: str, session_id: str) -> str:
        # Callers share no state: one caller cannot taint, or reset, another's session.
        return hashlib.sha256(f"{caller}\0{session_id}".encode()).hexdigest()

    def _finish(self, caller: str, check: str, out: dict[str, Any]) -> dict[str, Any]:
        if not profiles.enforcing(self.profile):
            out = {**out, **outcome_of(out).monitored().to_dict()}
        if self.audit:
            with _locked(self.state_dir / ".lock"):
                AuditLogger(FileSink(self.audit), actor=caller).log(
                    "pdp_decision",
                    check=check,
                    action=out["action"],
                    reason_code=out["reason_code"],
                    risk=out["risk"],
                    would_block=out.get("would_block", False),
                )
        return out

    def check_input(self, caller: str, body: dict[str, Any]) -> dict[str, Any]:
        text = _req_str(body, "text")
        session_id = _opt_str(body, "session_id")
        untrusted = body.get("untrusted", False)
        if not isinstance(untrusted, bool):
            raise BadRequest("'untrusted' must be true or false")
        source = _opt_str(body, "source") or ("untrusted" if untrusted else "user")
        if untrusted and session_id:
            self._taint(caller, session_id, f"{source} input")
        secret = None if untrusted else prompt_secrets(text)
        if secret is not None:
            return self._finish(caller, "input", decision("block", "input.secret", [secret]))
        scan = self.scanner.scan(text)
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

    def _taint(self, caller: str, session_id: str, source: str) -> None:
        with _locked(self.state_dir / ".lock"):
            path = _state_file(self.state_dir, self._session(caller, session_id))
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({"taint": source}) + "\n")

    def check_tool_call(self, caller: str, body: dict[str, Any]) -> dict[str, Any]:
        tool = _req_str(body, "tool")
        session_id = _req_str(body, "session_id")
        arguments = body.get("arguments", {})
        if not isinstance(arguments, dict):
            raise BadRequest("'arguments' must be an object")
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": self._session(caller, session_id),
            "tool_name": tool,
            "tool_input": arguments,
            "tool_use_id": _opt_str(body, "call_id") or "",
        }
        result = handle(
            event,
            self.policy,
            self.state_dir,
            audit=self.audit,
            block_approvals=self.block_approvals,
            local_checks=False,
        )
        if result.exit_code == BLOCK:
            reason = result.stderr.removeprefix("agentsec policy: ")
            reasons = [r for r in reason.split("; ") if r]
            return self._finish(
                caller, "tool-call", decision("block", _tool_reason_code(reasons), reasons)
            )
        if result.stdout:
            reason = json.loads(result.stdout)["hookSpecificOutput"]["permissionDecisionReason"]
            reasons = [r for r in reason.removeprefix("agentsec policy: ").split("; ") if r]
            return self._finish(
                caller, "tool-call", decision("ask", _tool_reason_code(reasons), reasons)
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
        return self._finish(caller, "tool-call", out)

    def check_tool_result(self, caller: str, body: dict[str, Any]) -> dict[str, Any]:
        tool = _req_str(body, "tool")
        session_id = _req_str(body, "session_id")
        if "result" not in body:
            raise BadRequest("'result' is required")
        event = {
            "hook_event_name": "PostToolUse",
            "session_id": self._session(caller, session_id),
            "tool_name": tool,
            "tool_response": body["result"],
        }
        result = handle(event, self.policy, self.state_dir, audit=self.audit, local_checks=False)
        if result.stdout:
            context = json.loads(result.stdout)["hookSpecificOutput"]["additionalContext"]
            return self._finish(
                caller, "tool-result", decision("block", "injection.tool_result", [context])
            )
        return self._finish(caller, "tool-result", decision("allow", None, []))

    def check_output(self, caller: str, body: dict[str, Any]) -> dict[str, Any]:
        text = _req_str(body, "text")
        result = self.output_guard.process(text)
        reasons = [f"{v.validator}: {v.message}" for v in result.violations]
        if not result.allowed:
            return self._finish(caller, "output", decision("block", "output.blocked", reasons))
        if result.text != text:
            out = decision("log", "output.redacted", reasons, redacted=result.text)
            return self._finish(caller, "output", out)
        return self._finish(caller, "output", decision("allow", None, reasons))


class BadRequest(ValueError):
    """The request body does not match the API; answered with 400."""


def _req_str(body: dict[str, Any], key: str) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value:
        raise BadRequest(f"'{key}' must be a non-empty string")
    return value


def _opt_str(body: dict[str, Any], key: str) -> str | None:
    value = body.get(key)
    if value is not None and not isinstance(value, str):
        raise BadRequest(f"'{key}' must be a string")
    return value
