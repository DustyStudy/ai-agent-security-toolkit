"""agentsec (ai-agent-security-toolkit): contain, validate and audit LLM agents.

The names in ``__all__`` are the stable API (see docs/API.md). They load on first use, so
``import agentsec`` stays light.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

__version__ = "0.26.0"

# name -> the module it lives in
_EXPORTS = {
    # Tool-call containment
    "ToolGuard": "agentsec.sandbox",
    "Session": "agentsec.sandbox",
    "Policy": "agentsec.sandbox",
    "PolicyError": "agentsec.sandbox",
    "Decision": "agentsec.sandbox.guard",
    "Verdict": "agentsec.sandbox.guard",
    "ToolDenied": "agentsec.sandbox",
    "load_policy": "agentsec.policy",
    # Input and output screening, audit
    "AgentMiddleware": "agentsec.middleware",
    "InjectionScanner": "agentsec.middleware",
    "ScanResult": "agentsec.middleware.injection",
    "OutputGuard": "agentsec.middleware",
    "AuditLogger": "agentsec.middleware",
    "FileSink": "agentsec.middleware",
    # Shared data types
    "ToolCall": "agentsec.types",
    "AttackInput": "agentsec.types",
    "TargetResponse": "agentsec.types",
    # Shared state
    "StateStore": "agentsec.state",
    "open_store": "agentsec.state",
}

# A literal list, so linters and type checkers see it; a test keeps it equal to _EXPORTS.
__all__ = [
    "AgentMiddleware",
    "AttackInput",
    "AuditLogger",
    "Decision",
    "FileSink",
    "InjectionScanner",
    "OutputGuard",
    "Policy",
    "PolicyError",
    "ScanResult",
    "Session",
    "StateStore",
    "TargetResponse",
    "ToolCall",
    "ToolDenied",
    "ToolGuard",
    "Verdict",
    "__version__",
    "load_policy",
    "open_store",
]

if TYPE_CHECKING:
    from agentsec.middleware import (
        AgentMiddleware,
        AuditLogger,
        FileSink,
        InjectionScanner,
        OutputGuard,
    )
    from agentsec.middleware.injection import ScanResult
    from agentsec.policy import load_policy
    from agentsec.sandbox import Policy, PolicyError, Session, ToolDenied, ToolGuard
    from agentsec.sandbox.guard import Decision, Verdict
    from agentsec.state import StateStore, open_store
    from agentsec.types import AttackInput, TargetResponse, ToolCall


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module 'agentsec' has no attribute {name!r}")
    value = getattr(importlib.import_module(module), name)
    globals()[name] = value  # later lookups skip __getattr__
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_EXPORTS})
