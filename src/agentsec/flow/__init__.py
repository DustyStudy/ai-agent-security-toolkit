"""Information flow: per-value provenance labels and plan-then-execute. See docs/FLOW.md.

Import from the submodules (``agentsec.flow.check``, ``agentsec.flow.plan``) inside
``agentsec.sandbox``; this package is safe to import from anywhere else.
"""

from agentsec.flow.check import (
    SENSITIVE_TO_SINK,
    UNTRUSTED_TO_SINK,
    FlowFinding,
    ValueLabels,
    check_args,
)
from agentsec.flow.labels import (
    TRUSTED,
    Label,
    Labeled,
    derive,
    label_of,
    sensitive,
    trusted,
    untrusted,
    unwrap,
)
from agentsec.flow.plan import (
    BAD_PLAN,
    OFF_PLAN,
    PLAN_ARG_CHANGED,
    UNTRUSTED_PLAN_INPUT,
    Executor,
    FlowViolation,
    Plan,
    PlanState,
    Ref,
    Step,
    ToolSpec,
    make_plan,
    validate,
)

__all__ = [
    "BAD_PLAN",
    "OFF_PLAN",
    "PLAN_ARG_CHANGED",
    "SENSITIVE_TO_SINK",
    "TRUSTED",
    "UNTRUSTED_PLAN_INPUT",
    "UNTRUSTED_TO_SINK",
    "Executor",
    "FlowFinding",
    "FlowViolation",
    "Label",
    "Labeled",
    "Plan",
    "PlanState",
    "Ref",
    "Step",
    "ToolSpec",
    "ValueLabels",
    "check_args",
    "derive",
    "label_of",
    "make_plan",
    "sensitive",
    "trusted",
    "untrusted",
    "unwrap",
    "validate",
]
