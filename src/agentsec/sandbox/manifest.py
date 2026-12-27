"""Least-privilege capability manifests: which of the policy's tools one agent may call.

One tool policy often serves several agents. A manifest narrows it per agent, and can only
narrow it: a tool the policy does not allow cannot be granted, a limit can only go down, and
approval can only be added::

    agent: support-bot
    tools:
      search_docs: {}
      send_email: {max_calls: 3, require_approval: true}
    max_total_calls: 50
    rate_limit: {max_calls: 10, window_s: 60}

``ToolGuard(CapabilityManifest.from_yaml(path).apply(policy))``. A call to a tool outside the
manifest is denied as ``tool.undeclared``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentsec.sandbox.policy import (
    Policy,
    PolicyError,
    RateLimit,
    load_yaml_strict,
)
from agentsec.sandbox.policy import (
    build as _build,
)
from agentsec.sandbox.policy import (
    is_int as _is_int,
)
from agentsec.sandbox.policy import (
    reject_unknown as _reject_unknown,
)


@dataclass
class ToolGrant:
    max_calls: int | None = None
    require_approval: bool = False


@dataclass
class CapabilityManifest:
    agent: str
    tools: dict[str, ToolGrant] = field(default_factory=dict)
    max_total_calls: int | None = None
    rate_limit: RateLimit | None = None

    @classmethod
    def from_dict(cls, data: Any) -> CapabilityManifest:
        if not isinstance(data, dict):
            raise PolicyError("manifest must be a mapping")
        _reject_unknown(data, {"agent", "tools", "max_total_calls", "rate_limit"}, "manifest")
        agent = data.get("agent")
        if not isinstance(agent, str) or not agent:
            raise PolicyError("manifest.agent must be a non-empty string")
        raw = data.get("tools")
        raw = {} if raw is None else raw
        if isinstance(raw, list):
            raw = dict.fromkeys(raw, {})
        if not isinstance(raw, dict) or not all(isinstance(k, str) for k in raw):
            raise PolicyError("manifest.tools must be a list of names or a mapping")
        grants: dict[str, ToolGrant] = {}
        for name, grant in raw.items():
            g = {} if grant is None else grant  # `tool: false` is not a grant
            if not isinstance(g, dict):
                raise PolicyError(f"manifest.tools.{name} must be a mapping")
            _reject_unknown(g, {"max_calls", "require_approval"}, f"manifest.tools.{name}")
            if g.get("max_calls") is not None and not (
                _is_int(g["max_calls"]) and g["max_calls"] >= 0
            ):
                raise PolicyError(f"manifest.tools.{name}.max_calls must be a non-negative int")
            if not isinstance(g.get("require_approval", False), bool):
                raise PolicyError(f"manifest.tools.{name}.require_approval must be true or false")
            grants[name] = ToolGrant(**g)
        total = data.get("max_total_calls")
        if total is not None and not (_is_int(total) and total >= 0):
            raise PolicyError("manifest.max_total_calls must be a non-negative integer")
        rate_raw = data.get("rate_limit")
        rate = None if rate_raw is None else _build(RateLimit, rate_raw, "manifest.rate_limit")
        if rate is not None and rate.max_calls < 1:
            raise PolicyError("manifest.rate_limit.max_calls must be at least 1")
        return cls(
            agent=agent,
            tools=grants,
            max_total_calls=total,
            rate_limit=rate,
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> CapabilityManifest:
        with Path(path).open(encoding="utf-8") as fh:
            return cls.from_dict(load_yaml_strict(fh))

    def apply(self, policy: Policy) -> Policy:
        """A copy of ``policy`` with only this agent's tools, its limits never raised."""
        for name in self.tools:
            rule = policy.tools.get(name)
            if rule is None or not rule.allow:
                raise PolicyError(
                    f"manifest {self.agent!r} grants {name!r}, which the policy does not allow"
                )
        out = copy.deepcopy(policy)
        out.tools = {n: r for n, r in out.tools.items() if n in self.tools}
        for name, grant in self.tools.items():
            rule = out.tools[name]
            rule.max_calls = _lower(rule.max_calls, grant.max_calls)
            rule.require_approval = rule.require_approval or grant.require_approval
        out.max_total_calls = _lower(out.max_total_calls, self.max_total_calls)
        if self.rate_limit is not None:
            mine, theirs = self.rate_limit, out.rate_limit
            if theirs is not None and (
                mine.max_calls > theirs.max_calls or mine.window_s < theirs.window_s
            ):
                # 3 per 120 s has a lower average than 2 per 60 s but a bigger burst.
                raise PolicyError(
                    f"manifest {self.agent!r}: rate_limit must not raise max_calls or shorten "
                    "window_s of the policy's rate_limit"
                )
            out.rate_limit = copy.copy(mine)
        return out


def _lower(current: int | None, wanted: int | None) -> int | None:
    if wanted is None:
        return current
    return wanted if current is None else min(current, wanted)
