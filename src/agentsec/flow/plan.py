"""Plan-then-execute: the tools that run are fixed from trusted input before any untrusted
data is read (the CaMeL pattern). Untrusted data can fill arguments; it cannot add, drop,
reorder or retarget a step."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from agentsec.flow.check import FlowFinding, check_args
from agentsec.flow.labels import Label, Labeled, label_of, unwrap

_MAX_DEPTH = 64

UNTRUSTED_PLAN_INPUT = "flow.untrusted_plan_input"
OFF_PLAN = "flow.off_plan"
PLAN_ARG_CHANGED = "flow.plan_arg_changed"
BAD_PLAN = "flow.bad_plan"


class FlowViolation(PermissionError):
    def __init__(self, finding: FlowFinding) -> None:
        super().__init__(f"{finding.reason_code}: {finding.reason}")
        self.finding = finding


@dataclass(frozen=True)
class Ref:
    """An argument filled at run time from an earlier step's result (``path`` indexes into
    it). The value keeps that result's label."""

    step: str
    path: tuple[str | int, ...] = ()


@dataclass(frozen=True)
class Step:
    id: str
    tool: str
    # Constants written by the planner, or Ref. A constant is pinned: in a model-driven loop
    # (PlanState) the call must repeat it exactly.
    args: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Copied and frozen all the way down: the planner can't change a constant later.
        object.__setattr__(self, "args", _freeze(dict(self.args), 0))


def _freeze(v: Any, depth: int) -> Any:
    # shortcut: a constant whose sub-lists are shared is copied once per path (exponential);
    # constants come from the in-process planner, so upgrade only if a planner builds DAGs.
    if depth > _MAX_DEPTH:
        raise _bad("a constant is nested too deep")
    if isinstance(v, Mapping):
        return MappingProxyType({k: _freeze(x, depth + 1) for k, x in v.items()})
    if isinstance(v, list | tuple):
        return tuple(_freeze(x, depth + 1) for x in v)
    if isinstance(v, set | frozenset):
        if any(isinstance(x, Ref) for x in v):
            raise _bad("a Ref inside a set")
        return frozenset(v)
    return copy.deepcopy(v)


@dataclass(frozen=True)
class ToolSpec:
    fn: Callable[..., Any]
    side_effects: bool = False
    public_sink: bool = False
    returns_untrusted: bool = False  # a web page, an email, a quarantined model's answer
    returns_sensitive: bool = False
    # Arguments of a side_effects tool that may carry untrusted data (an email body).
    accepts_untrusted: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Plan:
    steps: tuple[Step, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "steps", tuple(self.steps))

    @property
    def digest(self) -> str:
        """SHA-256 of the tools and pinned arguments, for the audit log."""
        body = [[s.id, s.tool, _pinned(s.args)] for s in self.steps]
        try:
            text = json.dumps(body, sort_keys=True, default=repr, ensure_ascii=False)
        except TypeError:  # keys of mixed types can't be sorted
            text = repr(body)
        return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _pinned(v: Any) -> Any:
    if isinstance(v, Ref):
        return {"$ref": [v.step, list(v.path)]}
    if isinstance(v, Mapping):
        return {k: _pinned(x) for k, x in v.items()}
    if isinstance(v, tuple):
        return [_pinned(x) for x in v]
    return v


def _bad(why: str) -> FlowViolation:
    return FlowViolation(FlowFinding("", BAD_PLAN, why, "fix the planner's output"))


def validate(steps: Sequence[Step], tools: Collection[str]) -> Plan:
    """A :class:`Plan` of ``steps``, or :class:`FlowViolation` when a tool is unknown, a step
    id repeats, a constant carries a label, or a Ref points at a later or unknown step."""
    seen: set[str] = set()
    for s in steps:
        if not isinstance(s, Step):
            raise _bad(f"not a Step: {s!r}")
        if s.tool not in tools:
            raise _bad(f"step {s.id!r} uses unknown tool {s.tool!r}")
        if s.id in seen:
            raise _bad(f"step id {s.id!r} repeats")
        for name, v in s.args.items():
            for ref in _refs(v):
                if ref.step not in seen:
                    raise _bad(f"step {s.id!r} argument {name!r} refers to {ref.step!r} first")
            label = label_of(_pinned(v))  # a Ref is not a value yet
            if label.untrusted or label.sensitive:
                raise _bad(
                    f"step {s.id!r} argument {name!r} is a labeled value (untrusted or "
                    "sensitive) or an unreadable object, not a constant"
                )
        seen.add(s.id)
    return Plan(tuple(steps))


def _refs(v: Any, depth: int = 0) -> list[Ref]:
    if depth > _MAX_DEPTH:
        raise _bad("a constant is nested too deep")
    if isinstance(v, Ref):
        return [v]
    if isinstance(v, Mapping):
        return [r for x in v.values() for r in _refs(x, depth + 1)]
    if isinstance(v, list | tuple):
        return [r for x in v for r in _refs(x, depth + 1)]
    return []


def make_plan(
    planner: Callable[[Any, Sequence[str]], Sequence[Step]],
    request: Any,
    tools: Collection[str],
) -> Plan:
    """Ask ``planner`` (the privileged model, or code) for the steps, from ``request`` and the
    tool names only. Refuses a request that carries an untrusted label: the planner must
    never see tool output, retrieved text or anything else an attacker may have written."""
    label = label_of(request)
    if label.untrusted:
        raise FlowViolation(
            FlowFinding(
                "",
                UNTRUSTED_PLAN_INPUT,
                "the planner was given untrusted data (" + ", ".join(sorted(label.sources)) + ")",
                "plan from the user's request only; read untrusted data in a step",
            )
        )
    return validate(planner(unwrap(request), sorted(tools)), tools)


class Executor:
    """Runs a :class:`Plan` step by step. Each result is labeled (untrusted if the tool
    returns untrusted data or any input was untrusted; sensitive likewise), and each step's
    arguments must pass :func:`~agentsec.flow.check.check_args` before its tool runs.

    ``mode="monitor"`` records findings in :attr:`findings` and runs the step anyway.
    """

    def __init__(self, tools: Mapping[str, ToolSpec], *, mode: str = "enforce") -> None:
        if mode not in ("enforce", "monitor"):
            raise ValueError("mode must be 'enforce' or 'monitor'")
        self.tools = dict(tools)
        self.mode = mode
        self.findings: list[FlowFinding] = []

    def run(self, plan: Plan) -> dict[str, Labeled]:
        validate(plan.steps, self.tools)  # a Plan built by hand gets the same checks
        results: dict[str, Labeled] = {}
        for step in plan.steps:
            spec = self.tools[step.tool]
            args = {k: _resolve(v, results) for k, v in step.args.items()}
            labels = {k: label_of(v) for k, v in args.items()}
            finding = check_args(
                step.tool,
                labels,
                side_effects=spec.side_effects,
                public_sink=spec.public_sink,
                accepts_untrusted=spec.accepts_untrusted,
            )
            if finding is not None:
                self.findings.append(finding)
                if self.mode == "enforce":
                    raise FlowViolation(finding)
            flagged = spec.returns_untrusted or spec.returns_sensitive
            out = Label(
                frozenset({step.tool}) if flagged else frozenset(),
                spec.returns_untrusted,
                spec.returns_sensitive,
            )
            for label in labels.values():
                out = out | label
            value = spec.fn(**unwrap(args))
            out = out | label_of(value)  # a tool may return labeled values itself
            results[step.id] = Labeled(unwrap(value), out)
        return results


def _resolve(v: Any, results: Mapping[str, Labeled]) -> Any:
    if isinstance(v, Ref):
        got = results[v.step]
        value = got.value
        for key in v.path:
            value = value[key]
        return Labeled(value, got.label)
    if isinstance(v, Mapping):
        return {k: _resolve(x, results) for k, x in v.items()}
    if isinstance(v, list | tuple):
        return [_resolve(x, results) for x in v]
    return v


_MISSING = object()


class PlanState:
    """A fixed plan enforced over a model-driven loop (a ToolGuard session): each call must
    be the plan's next step (any remaining step with ``ordered=False``) and repeat that
    step's pinned constants exactly. Arguments the plan fills with a :class:`Ref` are free
    here; check what they carry with :class:`~agentsec.flow.check.ValueLabels`.

    :meth:`check` is pure; :meth:`consume` checks and, if the call fits, marks the step done,
    atomically.
    """

    def __init__(self, plan: Plan, *, ordered: bool = True) -> None:
        self.plan = plan
        self.ordered = ordered
        self._done: set[int] = set()
        # Per session: its taint at the first taint_exempt call for it.
        self._tainted_first: dict[str | None, bool] = {}
        self._lock = threading.Lock()

    @property
    def finished(self) -> bool:
        return len(self._done) == len(self.plan.steps)

    def check(self, tool: str, arguments: Mapping[str, Any]) -> FlowFinding | None:
        with self._lock:
            return self._match(tool, arguments)[1]

    def consume(self, tool: str, arguments: Mapping[str, Any]) -> FlowFinding | None:
        with self._lock:
            index, finding = self._match(tool, arguments)
            if finding is None and index is not None:
                self._done.add(index)
            return finding

    def release(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        """Undo :meth:`consume` for a call refused after it (by a later check), so the step
        can run again. Returns whether a consumed step matched."""
        if not isinstance(arguments, Mapping):
            return False
        with self._lock:
            done = sorted(self._done, key=lambda i: -_pin_count(self.plan.steps[i]))
            for i in done:
                step = self.plan.steps[i]
                if step.tool == tool and _pinned_mismatch(step, arguments) is None:
                    self._done.discard(i)
                    return True
            return False

    def taint_exempt(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        accepts_untrusted: Collection[str],
        *,
        public_sink: bool = False,
        tainted: bool = False,
        session: str | None = None,
    ) -> bool:
        """Whether a session-wide taint may be waived for this call: it fits the plan, so
        trusted input chose the tool and its pinned arguments, and every argument the plan
        left free (a Ref) is one the tool accepts untrusted data in. A free argument outside
        ``accepts_untrusted`` keeps the taint rule: in a model-driven loop its label is known
        only if every untrusted result was recorded in ValueLabels.

        Never for a ``public_sink``: there the free argument could carry sensitive data that
        only a copied-value fingerprint would catch. ``tainted`` is the session's taint now;
        if it was already set at the first call, the plan was fixed after untrusted data was
        read (and maybe from it), so it never waives in that ``session`` (an id; each session's
        first call decides for it). Limit: a plan detached and re-attached to the same session
        cannot see what happened in between, so attach a fresh PlanState instead."""
        with self._lock:
            first = self._tainted_first.setdefault(session, tainted)
            if public_sink or first:
                return False
            index, finding = self._match(tool, arguments)
            if finding is not None or index is None:
                return False
            step = self.plan.steps[index]
            free = {name for name, v in step.args.items() if _refs(v)}
            return free <= set(accepts_untrusted)

    def _match(
        self, tool: str, arguments: Mapping[str, Any]
    ) -> tuple[int | None, FlowFinding | None]:
        if not isinstance(arguments, Mapping):
            return None, FlowFinding(
                str(tool), PLAN_ARG_CHANGED, "arguments must be an object", "send an object"
            )
        left = [i for i in range(len(self.plan.steps)) if i not in self._done]
        candidates = left[:1] if self.ordered else left
        # The step that pins the most arguments goes first, so a call that fits it doesn't
        # use up a looser step that a later call needs.
        candidates.sort(key=lambda i: -_pin_count(self.plan.steps[i]))
        changed: FlowFinding | None = None
        for i in candidates:
            step = self.plan.steps[i]
            if step.tool != tool:
                continue
            why = _pinned_mismatch(step, arguments)
            if why is None:
                return i, None
            changed = changed or FlowFinding(
                tool, PLAN_ARG_CHANGED, f"step {step.id!r}: {why}", "the plan fixed this value"
            )
        if changed is not None:
            return None, changed
        expected = ", ".join(repr(self.plan.steps[i].tool) for i in candidates) or "nothing"
        return None, FlowFinding(
            tool,
            OFF_PLAN,
            f"tool {tool!r} is not in the plan here (expected {expected})",
            "plan again from the user's request if the task needs this tool",
        )


def _pin_count(step: Step) -> int:
    return sum(not _refs(v) for v in step.args.values())


def _pinned_mismatch(step: Step, arguments: Mapping[str, Any]) -> str | None:
    for name in arguments:
        if name not in step.args:
            return f"argument {name!r} is not in the plan"
    for name, want in step.args.items():
        got = arguments.get(name, _MISSING)
        if got is _MISSING:
            return f"argument {name!r} is missing"
        if not _matches(want, got):
            return f"argument {name!r} differs from the planned value"
    return None


def _matches(want: Any, got: Any, depth: int = 0) -> bool:
    """``got`` equals the pinned ``want``, where a Ref inside ``want`` matches anything."""
    if isinstance(want, Ref):
        return True
    if depth > 64:
        return False
    if isinstance(want, Mapping):
        return (
            isinstance(got, Mapping)
            and set(got) == set(want)
            and all(_matches(want[k], got[k], depth + 1) for k in want)
        )
    if isinstance(want, list | tuple):
        return (
            isinstance(got, list | tuple)
            and len(got) == len(want)
            and all(_matches(w, g, depth + 1) for w, g in zip(want, got, strict=True))
        )
    if isinstance(want, bool) or isinstance(got, bool):
        return type(want) is type(got) and want == got  # True must not pass for 1
    return bool(want == got)
