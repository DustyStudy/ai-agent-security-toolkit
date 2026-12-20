"""Security profiles: one switch for how strict every agentsec component is.

``strict``
    Every check on, and the ones prone to false positives block too.
``balanced`` (the default)
    Every check on; the ones ordinary text can trip ask a human (``ask``), which is a block
    when no approver is configured (fail closed).
``monitor``
    The ``strict`` checks, but nothing is blocked: what would have been blocked or sent for
    approval is allowed and recorded with ``would_block=true``. For a first rollout, then switch
    to ``balanced``.

A component reads its setting with :func:`value`; an explicit setting in its own config always
wins over the profile. Pick the profile with the component's ``profile`` key or the
``AGENTSEC_PROFILE`` environment variable.

Under ``monitor`` (:func:`enforcing` is False) a component must not change what passes either:
redacting output validators report instead (``OutputGuard.default(report_only=True)``), and
decisions become ``log`` with ``would_block`` (``Outcome.monitored()``).
"""

from __future__ import annotations

import copy
import os
from typing import Any

PROFILES = ("strict", "balanced", "monitor")
DEFAULT = "balanced"
ENV = "AGENTSEC_PROFILE"

# key -> (strict, balanced). monitor uses the strict value and never blocks.
_KNOBS: dict[str, tuple[Any, Any]] = {
    # Tool policy (agentsec.sandbox): the checks 0.25.0 shipped off by default.
    "tools.arg_checks": (
        {"traversal": "deny", "ssrf": "deny", "sql": "deny", "shell": "deny"},
        {"traversal": "approve", "ssrf": "approve", "sql": "approve", "shell": "approve"},
    ),
    # Checks that look only at fetch targets (url-typed or url-named arguments, fetch-like
    # tools): a localhost URL a coding agent writes into a file is not SSRF.
    "tools.arg_checks_targets_only": ([], ["ssrf"]),
    # Checks not run on a tool whose job is that syntax: shell on a shell or command tool,
    # sql on a SQL or query tool (taint and approval gate those tools instead).
    "tools.arg_checks_native_off": ([], ["shell", "sql"]),
    "tools.dataflow.dlp_results": (True, True),
    # Per-value taint labels (agentsec.flow) and whether a fixed plan waives session taint.
    "tools.flow.value_labels": (True, True),
    "tools.flow.plan_waives_taint": (False, True),
    # A side effect that repeats untrusted data: read-then-write is normal for a coding agent.
    "tools.flow.action": ("deny", "approve"),
    # Per-session budgets: total tool calls, and calls per sliding window.
    "tools.max_total_calls": (200, 1000),
    "tools.rate_limit": ({"max_calls": 30, "window_s": 60}, {"max_calls": 120, "window_s": 60}),
    # Seconds an approver (``ask``) has before the call is refused.
    "tools.approval_timeout_s": (120, 300),
    # LiteLLM guardrail parameters (agentsec.integrations.litellm_policy check_params).
    "litellm.agentsec_mode": ("enforce", "enforce"),
    "litellm.agentsec_reject_assistant_prefill": (True, True),
    "litellm.agentsec_block_on_injection": (True, True),
    # Detection (L2): risk tiers (agentsec.types.check_tiers), the ML classifier, egress.
    "risk.tiers": ([0.2, 0.5, 0.75], [0.3, 0.6, 0.85]),
    "classifier.enabled": (False, False),  # needs the classifier extra and a local model
    "classifier.threshold": (0.8, 0.9),
    "classifier.fail_closed": (True, False),
    "output.egress_allowlist": ([], None),  # None: the markup-based link validator
    "honeytokens.action": ("block", "block"),
    # Policy decision point (L5): refuse calls that would ask, instead of asking.
    "pdp.block_approvals": (True, False),
}


def resolve(name: str | None = None) -> str:
    """``name``, else ``$AGENTSEC_PROFILE``, else ``balanced``. ValueError for an unknown one."""
    chosen = name if name is not None else (os.environ.get(ENV) or DEFAULT)
    if chosen not in PROFILES:
        raise ValueError(f"unknown profile {chosen!r}; use one of {', '.join(PROFILES)}")
    return chosen


def value(key: str, profile: str | None = None) -> Any:
    """The setting ``key`` takes under ``profile`` (a copy: callers may change it)."""
    strict, balanced = _KNOBS[key]
    return copy.deepcopy(balanced if resolve(profile) == "balanced" else strict)


def enforcing(profile: str | None = None) -> bool:
    """False under ``monitor``: record ``would_block`` instead of blocking."""
    return resolve(profile) != "monitor"


ALLOW_ENV = "AGENTSEC_ALLOW_MONITOR"
ALLOW_FLAG = "--allow-monitor"
_flag_given = False  # set by `serve --allow-monitor` / `pdp serve --allow-monitor` for this process


def allow_monitor_flag() -> None:
    """Record that this process was started with ``--allow-monitor``."""
    global _flag_given
    _flag_given = True


def add_allow_monitor(parser: Any) -> None:
    """The ``--allow-monitor`` option, for commands that start a server."""
    parser.add_argument(
        ALLOW_FLAG,
        action="store_true",
        help=f"start even in monitor (nothing blocked); containers: {ALLOW_ENV}=1",
    )


class MonitorNotAllowed(ValueError):
    """A server would start without blocking, and nobody said that was intended."""


def require_allowed(
    profile: str | None,
    *,
    modes: Any = (),
    allow: bool = False,
    audit: Any = None,
    component: str = "",
) -> None:
    """Refuse to start a server that would not block (the ``monitor`` profile, or a ``monitor``
    mode in ``modes``) unless ``--allow-monitor`` (``allow``) or ``AGENTSEC_ALLOW_MONITOR=1``.
    An allowed downgrade is written to ``audit`` as ``profile_downgrade``."""
    name = resolve(profile)
    if name != "monitor" and "monitor" not in set(modes):
        return
    by = "flag" if allow or _flag_given else "env" if os.environ.get(ALLOW_ENV) == "1" else None
    if by is None:
        raise MonitorNotAllowed(
            f"{component or 'agentsec'} would run in monitor (profile {name!r}, modes "
            f"{sorted(set(modes)) or '-'}): nothing is blocked. Pass --allow-monitor, or set "
            f"{ALLOW_ENV}=1 in a container, if that is intended (new in 1.0)"
        )
    if audit is not None:
        audit.log(
            "profile_downgrade",
            {"action": "log"},
            component=component,
            profile=name,
            modes=sorted(set(modes)),
            allowed_by=by,
        )


def knobs(profile: str | None = None) -> dict[str, Any]:
    """Every known setting under ``profile``, for docs and ``agentsec profile show``."""
    return {key: value(key, profile) for key in sorted(_KNOBS)}
