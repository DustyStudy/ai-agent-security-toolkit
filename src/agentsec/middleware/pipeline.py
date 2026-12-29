"""One object that wires scanner + tool guard + output guard + audit log together."""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from agentsec import plugins as _plugins
from agentsec.middleware import audit as ev
from agentsec.middleware.audit import AuditLogger
from agentsec.middleware.cancel import uncancelled
from agentsec.middleware.classifier import scan_outcome
from agentsec.middleware.injection import InjectionScanner, ScanResult, spotlight
from agentsec.middleware.risk import refused
from agentsec.middleware.validators import Action, GuardResult, OutputGuard, Violation
from agentsec.sandbox.guard import Decision, Session, ToolGuard
from agentsec.types import Action as OutcomeAction
from agentsec.types import Outcome, ToolCall, decided, log_with_fields

_LOG = logging.getLogger(__name__)


@dataclass
class InputScreen:
    text: str
    scan: ScanResult
    blocked: bool = False
    reasons: list[str] = field(default_factory=list)
    # reason_code / remediation / risk in the shared shape; with block_on_injection off, a
    # result that would have blocked is recorded as log + would_block.
    outcome: Outcome = field(default_factory=lambda: Outcome(OutcomeAction.ALLOW))


class _PluginRedactor:
    """A redactor plugin as an output validator: what it changes counts as a REDACT."""

    def __init__(self, name: str, redactor: object) -> None:
        self.name = f"plugin:{name}"
        fn = getattr(redactor, "redact", redactor)
        if not callable(fn):
            raise _plugins.PluginError(f"redactor plugin {name!r} has no redact(text)")
        self._fn: Callable[[str], str] = fn

    def check(self, text: str) -> list[Violation]:
        if self._fn(text) == text:
            return []
        return [Violation(self.name, "redacted by plugin", Action.REDACT)]

    def sanitize(self, text: str) -> str:
        return self._fn(text)


def _blocking(result: GuardResult) -> Counter[Violation]:
    return Counter(v for v in result.violations if v.action == Action.BLOCK)


class AgentMiddleware:
    """The three hook points an agent loop needs.

    * :meth:`screen_input` - before text reaches the model. Untrusted content
      taints the session and (optionally) is wrapped by :func:`spotlight`.
    * :meth:`authorize_tool` - before a tool runs.
    * :meth:`screen_output` - before model text reaches a user or downstream system.

    Every hook writes to the audit log when one is configured.

    ``plugins``: the config's ``plugins.allow`` list (``<group>:<name>`` entries, see
    :mod:`agentsec.plugins`). Allowed scanners run on input beside ``scanner``; allowed
    validators and redactors run on output after ``output_guard``'s own validators.

    ``report_only``: the caller delivers what :meth:`screen_output` refuses (monitor mode), so
    its ``validation`` record is ``log`` with ``would_block``, not ``block``.
    """

    def __init__(
        self,
        *,
        guard: ToolGuard | None = None,
        output_guard: OutputGuard | None = None,
        scanner: InjectionScanner | None = None,
        audit: AuditLogger | None = None,
        block_on_injection: bool = True,
        spotlight_untrusted: bool = True,
        plugins: Sequence[str] = (),
        report_only: bool = False,
    ) -> None:
        self.guard = guard
        self.report_only = report_only
        # Policy checks run inside ToolGuard: an allowed one the guard did not load would
        # otherwise be skipped without a word.
        loaded = guard.policy_checks if guard is not None else {}
        checks = [
            p
            for p in plugins
            if isinstance(p, str)
            and p.startswith("agentsec.policy_checks:")
            and p.split(":", 1)[1] not in loaded
        ]
        if checks:
            raise _plugins.PluginError(
                f"AgentMiddleware(plugins=) does not load policy checks {checks}: build the guard "
                "with ToolGuard.from_config(policy, config) and pass it as guard="
            )
        self.plugin_scanners = [
            (name, _plugins.instance(obj))
            for name, obj in _plugins.load("agentsec.scanners", plugins).items()
        ]
        for name, obj in self.plugin_scanners:
            if not callable(getattr(obj, "scan", None)):
                raise _plugins.PluginError(f"scanner plugin {name!r} has no scan(text)")
        extra: list[Any] = [
            _plugins.instance(obj) for obj in _plugins.load("agentsec.validators", plugins).values()
        ]
        extra += [
            _PluginRedactor(name, _plugins.instance(obj))
            for name, obj in _plugins.load("agentsec.redactors", plugins).items()
        ]
        if extra:
            # A new guard: the caller's may be shared with code that did not allow these plugins.
            base = output_guard or OutputGuard([])
            output_guard = OutputGuard(
                [*base.validators, *extra], blocked_message=base.blocked_message
            )
        self.output_guard = output_guard
        self.scanner = scanner
        self.audit = audit
        self.block_on_injection = block_on_injection
        self.spotlight_untrusted = spotlight_untrusted
        if guard is not None and guard.audit is None:
            guard.audit = audit

    def screen_input(
        self,
        text: str,
        *,
        source: str = "user",
        untrusted: bool = False,
        session: Session | None = None,
        audit_text: str | None = None,
    ) -> InputScreen:
        """``audit_text``: what the audit record holds instead of ``text`` (one part of a
        message, with what the joined parts show cut out)."""
        base = self.scanner.scan(text) if self.scanner else ScanResult(score=0.0)
        scan, plugin_flags = self._plugin_scan(text, base) if self.plugin_scanners else (base, [])
        if untrusted:
            # ToolGuard falls back to its default session when none is passed, so taint must
            # land there too. Skipping it silently would leave side-effecting tools available
            # after the agent read attacker-controlled content.
            target = session
            if target is None and self.guard is not None:
                target = self.guard.default_session
            if target is not None:
                target.mark_untrusted(source)
        self._log(
            ev.UNTRUSTED_INPUT if untrusted else ev.PROMPT,
            source=source,
            text=text if audit_text is None else audit_text,
        )
        # Truncated fails closed: only a prefix was screened, so padding would hide a payload.
        blocked = bool((scan.flagged or scan.truncated) and self.block_on_injection)
        outcome = self._outcome(base, scan, plugin_flags)
        if not (scan.flagged or scan.truncated):
            # A score in the ask or block tier but under the scanner's own threshold: enforcing
            # passes it too, so nothing "would block".
            if outcome.blocks or outcome.would_block:
                outcome = replace(outcome, action=OutcomeAction.LOG, would_block=False)
        elif outcome.blocks and not blocked:
            outcome = outcome.monitored()
        if scan.signals or scan.truncated:
            # Logged even with no signals when truncated: an oversized input is worth seeing
            # in the audit trail on its own, since only a prefix of it was ever screened.
            self._log(
                ev.INJECTION_SIGNAL,
                source=source,
                score=round(scan.score, 2),
                signals=scan.signals,
                blocked=blocked,
                truncated=scan.truncated,
                **outcome.to_dict(),
            )
        out = spotlight(text, source=source) if untrusted and self.spotlight_untrusted else text
        reasons = []
        if blocked and scan.flagged:
            reasons.append(f"injection signals: {', '.join(scan.signals)}")
        if blocked and scan.truncated:
            reasons.append("too large to scan")
        return InputScreen(text=out, scan=scan, blocked=blocked, reasons=reasons, outcome=outcome)

    @staticmethod
    def _outcome(base: ScanResult, scan: ScanResult, plugin_flags: list[str]) -> Outcome:
        """The input check's result: the built-in scanner's own verdict first, then a plugin's
        flag, then an input too large to screen."""
        if base.flagged or not (plugin_flags or scan.truncated):
            return scan_outcome(base)
        if plugin_flags:
            return Outcome(
                OutcomeAction.BLOCK,
                "injection.plugin",
                f"{', '.join(plugin_flags)} flagged this input; remove it from plugins.allow if it is wrong",
                scan.score,
            )
        return Outcome(
            OutcomeAction.BLOCK,
            "input.too_large",
            "only a prefix was screened; split the input or raise max_scan_chars (or the limit of "
            "the scanner plugin that cut it)",
            1.0,
        )

    def authorize_tool(
        self, call: ToolCall, session: Session | None = None, refuse: str | None = None
    ) -> Decision:
        if self.guard is None:
            raise RuntimeError("AgentMiddleware was created without a ToolGuard")
        return self.guard.authorize(call, session, refuse)

    def screen_output(self, text: str, sent: str = "") -> GuardResult:
        """``sent``: the start of ``text`` the client already has (a stream). A refusal only for
        what is in it blocked nothing: recorded as ``log``, and ``delivered`` in the result."""
        if self.output_guard is None:
            return GuardResult(text=text, allowed=True)
        result = self.output_guard.process(text)
        if sent and not result.allowed:
            # Still under the deadline, and never in the way of the refusal: this only labels it.
            try:
                alone = result if sent == text else self.output_guard.process(sent)
                result.delivered = not (_blocking(result) - _blocking(alone))
            except Exception as e:  # noqa: BLE001 - Cancelled too: still a refusal, so ``block``
                _LOG.warning("could not check what a stream already sent: %s", type(e).__name__)
        # The check is over: a deadline that passes from here on must not cut its records short.
        with uncancelled():
            self._log_output(text, result)
        return result

    def _log_output(self, text: str, result: GuardResult) -> None:
        # result.text, never the original: what a validator blocked or redacted (a protected
        # string, say, which the audit log's own secret masking does not know) stays out.
        self._log(
            ev.MODEL_OUTPUT,
            text=result.text,
            delivered=result.allowed,
            **({"refusal": True} if refused(text) else {}),
        )
        for v in result.violations:
            if v.detail is not None and v.detail.get("surface") is not None:
                self._log(ev.DLP_MATCH, **v.detail)
        if result.violations:
            top: dict[str, Any] = {"action": "allow"}
            if result.delivered:
                top = {"action": "log", "reason_code": "output.blocked"}
            elif not result.allowed:
                top = decided("output.blocked", not self.report_only)
            self._log(
                ev.VALIDATION,
                top,
                violations=[
                    {"validator": v.validator, "message": v.message, "action": v.action.value}
                    for v in result.violations
                ],
                allowed=result.allowed,
            )

    def _plugin_scan(self, text: str, scan: ScanResult) -> tuple[ScanResult, list[str]]:
        """``scan`` with every plugin scanner's findings added (a plugin that flags, flags), and
        the names of the plugins that flagged.

        A plugin that raises is not caught: the input was not screened, so it must not pass.
        """
        score, signals, flagged = scan.score, list(scan.signals), scan.flagged
        truncated = scan.truncated
        names: list[str] = []
        for name, plugin in self.plugin_scanners:
            r = plugin.scan(text)  # type: ignore[attr-defined]
            # A result the pipeline cannot read is an error, never a clean pass.
            r_flagged, r_score = getattr(r, "flagged", None), getattr(r, "score", None)
            if not isinstance(r_flagged, bool) or not isinstance(r_score, int | float):
                raise _plugins.PluginError(
                    f"scanner plugin {name!r} returned {type(r).__name__}, not a ScanResult"
                )
            score = max(score, float(r_score))
            signals += [f"{name}:{s}" for s in getattr(r, "signals", ())]
            flagged = flagged or r_flagged
            truncated = truncated or bool(getattr(r, "truncated", False))
            if r_flagged:
                names.append(name)
        merged = ScanResult(
            score=score,
            signals=signals,
            flagged=flagged,
            truncated=truncated,
            by_classifier=scan.by_classifier and score == scan.score,
        )
        return merged, names

    def _log(self, event: str, top: dict[str, Any] | None = None, /, **data: object) -> None:
        if self.audit is not None:
            log_with_fields(self.audit, event, top, data)
