"""External policy backends for ``ToolGuard(policy_hook=...)``: OPA over HTTP and Cedar.

Both are asked only about calls the local policy does not deny, and both fail closed: an
error, a timeout or anything but an explicit allow refuses the call (see ``ToolGuard``).

OPA::

    ToolGuard(policy, policy_hook=OpaPolicyHook("http://127.0.0.1:8181/v1/data/agentsec/allow"))

posts ``{"input": {"tool", "arguments", "verdict", "reason_codes", "agent"}}`` and allows only
on ``{"result": true}``.

Cedar (``pip install cedarpy``)::

    ToolGuard(policy, policy_hook=CedarPolicyHook(policies_text, agent="support-bot"))

asks for principal ``Agent::"<agent>"``, action ``Action::"call"``, resource
``Tool::"<tool>"``, with context ``{"verdict", "reason_codes", "arguments"}``. Arguments
must be top-level strings, 64-bit integers or booleans: a call with any other argument is
refused, and so is a request on which a policy errors (use ``has`` for optional arguments).
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Mapping
from typing import Any

from agentsec.sandbox.policy_hook import MAX_ANSWER_BYTES, HttpPolicyHook
from agentsec.sandbox.policy_hook import unique_keys as _unique_keys
from agentsec.types import ToolCall


def _codes(decision: Any) -> list[str]:
    from agentsec.sandbox.guard import reason_code

    return [reason_code(r) for r in getattr(decision, "reasons", ())]


def _verdict(decision: Any) -> Any:
    return getattr(getattr(decision, "verdict", None), "value", None)


class OpaPolicyHook(HttpPolicyHook):
    """Ask an Open Policy Agent data API; ``{"result": true}`` allows, anything else refuses.

    Same transport rules as :class:`HttpPolicyHook`: https, or plain http to loopback only (an
    OPA sidecar), no redirects, a size cap on the answer.
    """

    def __init__(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        agent: str | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        super().__init__(url, headers=headers, actor=agent, timeout_s=timeout_s)

    def __call__(self, call: ToolCall, decision: Any) -> bool:
        body = {
            "input": {
                "tool": call.name,
                "arguments": call.arguments,
                "verdict": _verdict(decision),
                "reason_codes": _codes(decision),
                "agent": self.actor,
            }
        }
        request = urllib.request.Request(  # noqa: S310 - scheme checked in __init__
            self.url, data=json.dumps(body, default=str).encode(), headers=self._headers
        )
        with self._opener.open(request, timeout=self.timeout_s) as response:
            if response.status != 200:
                return False
            raw = response.read(MAX_ANSWER_BYTES + 1)
        if len(raw) > MAX_ANSWER_BYTES:
            return False
        try:
            answer = json.loads(raw, object_pairs_hook=_unique_keys)
        except ValueError:
            return False
        return isinstance(answer, dict) and answer.get("result") is True


class CedarPolicyHook:
    """Evaluate Cedar policies in process with ``cedarpy`` (the ``cedar`` extra)."""

    def __init__(
        self,
        policies: str,
        *,
        agent: str = "default",
        entities: list[dict[str, Any]] | None = None,
        schema: str | dict[str, Any] | None = None,
    ) -> None:
        try:
            import cedarpy
        except ImportError as exc:  # pragma: no cover - depends on the extra
            raise ImportError("CedarPolicyHook needs cedarpy: pip install cedarpy") from exc
        self._cedar = cedarpy
        self._policies = policies
        self._entities = entities or []
        self._schema = schema
        self.agent = agent
        # Fail at construction, not on the first call: a policy that does not parse.
        probe = cedarpy.format_policies(policies)
        if not isinstance(probe, str):  # pragma: no cover - defensive
            raise ValueError("Cedar policies did not parse")

    def __call__(self, call: ToolCall, decision: Any) -> bool:
        args = call.arguments if isinstance(call.arguments, dict) else {}
        # Cedar longs are 64-bit, and it has no floats or nulls: a value it cannot hold would be
        # missing from context, so a forbid rule on it would be skipped. Refuse instead.
        scalars = {
            k: v
            for k, v in args.items()
            if isinstance(k, str)
            and (isinstance(v, str | bool) or (isinstance(v, int) and abs(v) < 2**63))
        }
        if len(scalars) != len(args):
            return False
        request = {
            "principal": {"type": "Agent", "id": self.agent},
            "action": {"type": "Action", "id": "call"},
            "resource": {"type": "Tool", "id": str(call.name)},
            "context": {
                "verdict": str(_verdict(decision)),
                "reason_codes": _codes(decision),
                "arguments": scalars,
            },
        }
        result = self._cedar.is_authorized(request, self._policies, self._entities, self._schema)
        # A policy that errored on this request was skipped; it may have been a forbid.
        if result.diagnostics.errors:
            return False
        return result.decision == self._cedar.Decision.Allow
