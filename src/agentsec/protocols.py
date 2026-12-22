"""What a plugin in each ``agentsec.*`` entry-point group must provide.

One :class:`typing.Protocol` per group (see :mod:`agentsec.plugins`); all are
``runtime_checkable``, and :func:`agentsec.plugins.load` refuses an object that does not fit
its group. The data types are the ones the built-in components already use.

========================  ==================================================================
group                     protocol
========================  ==================================================================
``agentsec.scanners``     :class:`Scanner` - ``scan(text) -> ScanResult``
``agentsec.validators``   :class:`Validator` - ``name``, ``check(text) -> list[Violation]``,
                          ``sanitize(text) -> str`` (the built-in ``OutputValidator``)
``agentsec.redactors``    :class:`Redactor` - ``redact(text) -> str``, or a plain callable
``agentsec.sinks``        :class:`Sink` - ``write(record) -> None`` (the audit sink shape)
``agentsec.approvers``    :class:`Approver` - ``(call, decision) -> bool``; the entry point
                          is a factory: ``factory(**settings) -> Approver``
``agentsec.targets``      :class:`Target` - ``(AttackInput) -> TargetResponse``
``agentsec.policy_checks``  :class:`PolicyCheck` - ``check(call, ctx) -> Decision | None``
========================  ==================================================================
"""

from __future__ import annotations

from collections.abc import Awaitable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from agentsec.middleware.injection import ScanResult
    from agentsec.middleware.validators import Violation
    from agentsec.sandbox.guard import Decision
    from agentsec.sandbox.policy import Policy
    from agentsec.types import AttackInput, TargetResponse, ToolCall

__all__ = [
    "Approver",
    "CheckContext",
    "PolicyCheck",
    "Redactor",
    "Scanner",
    "Sink",
    "Target",
    "Validator",
]


@runtime_checkable
class Scanner(Protocol):
    """Scores input text for prompt injection (``agentsec.scanners``)."""

    def scan(self, text: str) -> ScanResult: ...


@runtime_checkable
class Validator(Protocol):
    """Checks and cleans model output (``agentsec.validators``)."""

    name: str

    def check(self, text: str) -> list[Violation]: ...

    def sanitize(self, text: str) -> str: ...


@runtime_checkable
class Redactor(Protocol):
    """Removes sensitive data from output (``agentsec.redactors``); a plain
    ``(text) -> str`` callable is accepted too."""

    def redact(self, text: str) -> str: ...


@runtime_checkable
class Sink(Protocol):
    """Receives a copy of every audit record (``agentsec.sinks``). The chained audit file
    stays the record of truth; a sink is a delivery channel."""

    def write(self, record: dict[str, Any]) -> None: ...


@runtime_checkable
class Approver(Protocol):
    """Answers a tool call that needs a human (``agentsec.approvers``): True approves.
    May be async (return an awaitable) when the guard is used through its async API."""

    def __call__(self, call: ToolCall, decision: Decision) -> bool | Awaitable[bool]: ...


@runtime_checkable
class Target(Protocol):
    """An agent under test for the fuzzer (``agentsec.targets``)."""

    def __call__(self, case: AttackInput) -> TargetResponse: ...


@dataclass(frozen=True)
class CheckContext:
    """What a :class:`PolicyCheck` may look at besides the call itself."""

    policy: Policy
    session_id: str = ""
    # Session facts a check may use: tainted, calls made so far, value labels, ...
    facts: Mapping[str, Any] = field(default_factory=dict)


@runtime_checkable
class PolicyCheck(Protocol):
    """An extra policy decision in ToolGuard (``agentsec.policy_checks``).

    Runs after the built-in checks. Return ``None`` for no opinion, or a Decision; a deny
    from any check wins, and a check can never turn a built-in deny into an allow.
    """

    def check(self, call: ToolCall, ctx: CheckContext) -> Decision | None: ...
