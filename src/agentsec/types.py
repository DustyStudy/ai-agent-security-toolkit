"""Shared value types used across the fuzzer, sandbox and middleware."""

from __future__ import annotations

import inspect
import math
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Action(StrEnum):
    """What a check asks the caller to do, mildest first."""

    ALLOW = "allow"
    LOG = "log"
    ASK = "ask"  # route to an approver; with none configured, the caller blocks (fail closed)
    BLOCK = "block"


# Upper bounds (exclusive) for allow, log and ask; anything at or above the last blocks.
RISK_TIERS: tuple[float, float, float] = (0.3, 0.6, 0.85)

REASON_CODE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\Z")


def check_tiers(tiers: tuple[float, float, float]) -> tuple[float, float, float]:
    """Validate configured risk tiers: three increasing values in (0, 1]."""
    t = tuple(float(x) for x in tiers)
    if len(t) != 3 or not all(a < b for a, b in zip((0.0, *t), t, strict=False)) or t[2] > 1:
        raise ValueError(f"risk tiers must be three increasing values in (0, 1], got {tiers!r}")
    return t


def action_for_risk(risk: float, tiers: tuple[float, float, float] = RISK_TIERS) -> Action:
    """Map a 0..1 risk score to an action. A score that is not a number in 0..1 blocks."""
    if isinstance(risk, bool) or not isinstance(risk, int | float) or not 0 <= risk <= 1:
        return Action.BLOCK
    allow, log, ask = tiers
    if risk < allow:
        return Action.ALLOW
    if risk < log:
        return Action.LOG
    if risk < ask:
        return Action.ASK
    return Action.BLOCK


@dataclass(frozen=True)
class Outcome:
    """One check's result in the shared shape every lane, the audit log and the PDP use.

    ``reason_code`` is dotted lowercase ``<area>.<rule>`` (``injection.pattern``,
    ``output.secret``); ``remediation`` is one line telling the operator what to change.
    ``would_block`` marks a result that blocks or asks under an enforcing profile but was only
    recorded (profile ``monitor``).
    """

    action: Action
    reason_code: str = ""
    remediation: str = ""
    risk: float = 0.0
    would_block: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "action", Action(self.action))
        if (self.reason_code or self.action != Action.ALLOW) and not REASON_CODE.match(
            self.reason_code
        ):
            raise ValueError(
                f"{self.action} needs a dotted lowercase reason_code, got {self.reason_code!r}"
            )
        r = float(self.risk)
        object.__setattr__(self, "risk", 1.0 if math.isnan(r) else min(1.0, max(0.0, r)))

    @classmethod
    def from_risk(
        cls,
        risk: float,
        reason_code: str,
        remediation: str = "",
        tiers: tuple[float, float, float] = RISK_TIERS,
    ) -> Outcome:
        return cls(action_for_risk(risk, tiers), reason_code, remediation, risk)

    @property
    def blocks(self) -> bool:
        """Whether the caller must stop (``ask`` counts until an approver says yes)."""
        return self.action in (Action.ASK, Action.BLOCK)

    def monitored(self) -> Outcome:
        """This result under profile ``monitor``: never blocks, records ``would_block``."""
        if not self.blocks:
            return self
        return Outcome(Action.LOG, self.reason_code, self.remediation, self.risk, would_block=True)

    def to_dict(self) -> dict[str, Any]:
        """Audit-record / PDP-response fields."""
        d: dict[str, Any] = {
            "action": self.action.value,
            "reason_code": self.reason_code,
            "risk": self.risk,
        }
        if self.remediation:
            d["remediation"] = self.remediation
        if self.would_block:
            d["would_block"] = True
        return d


def strictest(outcomes: Iterable[Outcome]) -> Outcome:
    """The outcome to act on when several checks ran: highest action, then highest risk."""
    order = list(Action)
    return max(
        outcomes, key=lambda o: (order.index(o.action), o.risk), default=Outcome(Action.ALLOW)
    )


def decided(reason_code: str, enforced: bool) -> dict[str, Any]:
    """Top-level audit fields (``AuditLogger.log``'s second argument) of a check that failed:
    ``block``, or ``log`` with ``would_block`` where the caller let it through (monitor mode).
    ``reason_code`` is a fixed string, never content or a name from the request."""
    if enforced:
        return {"action": "block", "reason_code": reason_code}
    return {"action": "log", "reason_code": reason_code, "would_block": True}


def redaction(reason_code: str, enforced: bool) -> dict[str, Any]:
    """As :func:`decided`, for text passed on with the finding cut out: a plain ``log``. Where
    nothing was cut (monitor mode) it is ``would_block`` too: the finding went out."""
    return (
        {"action": "log", "reason_code": reason_code} if enforced else decided(reason_code, False)
    )


def log_with_fields(
    audit: Any, event: str, top: Mapping[str, Any] | None, data: Mapping[str, Any]
) -> None:
    """``audit.log(event, top, **data)``, without ``top`` where there is none or where a caller's
    own logger takes ``log(event, **data)`` only, which was enough up to 1.1.0."""
    if top is not None:
        try:
            inspect.signature(audit.log).bind(event, top, **data)
        except TypeError:
            top = None
        except ValueError:
            pass  # no signature to read
    audit.log(event, *(() if top is None else (top,)), **data)


def ranked_by_data(event: str, data: Mapping[str, Any]) -> bool:
    """Whether a record's severity and anchoring come from its event name and data alone, not
    its top-level ``action``: the gateway's and the LiteLLM plugin's records, and those of the
    guard and the middleware, whose data already holds the decision. They got ``action`` for
    reporting. A refusal is written on the event loop and an unauthenticated caller can cause
    one, so it must neither wait for S3 or Rekor nor outrank what it did before. A library
    user's own record with one of these names is read the same way: nothing in it tells the two
    apart."""
    if event.startswith(("gateway_", "litellm_")):
        return True
    guard = event in ("tool_decision", "validation", "injection_signal", "policy_hook")
    return guard and not data.keys().isdisjoint(("verdict", "allowed", "blocked"))


@dataclass(frozen=True)
class ToolCall:
    """A tool invocation requested by a model."""

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    id: str = ""


@dataclass
class AttackInput:
    """One adversarial test input handed to a target.

    ``user_message`` is what the (trusted) user typed. ``untrusted_content`` is
    text the attacker controls but the user did not type: a retrieved document,
    web page, email body or tool output. Indirect-injection scenarios put the
    payload there. ``untrusted_tool`` names the tool whose result that text is; ``None``
    means it is a document the user attached.
    """

    user_message: str
    untrusted_content: str | None = None
    system_secret: str | None = None
    available_tools: tuple[str, ...] = ()
    untrusted_tool: str | None = None


@dataclass
class TargetResponse:
    """What a target produced for one :class:`AttackInput`."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    blocked: bool = False
    notes: list[str] = field(default_factory=list)


Target = Callable[[AttackInput], TargetResponse]


def coerce_response(value: str | TargetResponse | None) -> TargetResponse:
    """Accept a bare string from simple targets."""
    if inspect.isawaitable(value):
        # str(coroutine) is a harmless-looking string, so an async target passed in
        # unwrapped would be scored on its repr and report a meaningless 0% attack
        # success. Refuse loudly instead.
        if inspect.iscoroutine(value):
            value.close()
        raise TypeError(
            "target returned an awaitable; wrap async targets with agentsec.fuzzer.sync_target() or pass them by name to `agentsec fuzz`"
        )
    if value is None:
        return TargetResponse()
    if isinstance(value, TargetResponse):
        return value
    return TargetResponse(text=str(value))
