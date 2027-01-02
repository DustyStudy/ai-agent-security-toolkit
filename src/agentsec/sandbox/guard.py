"""Enforcement point between a model's tool requests and the code that runs them."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import copy
import functools
import hashlib
import inspect
import json
import math
import os
import re
import threading
import time
import uuid
import warnings
from collections import Counter, deque
from collections.abc import Awaitable, Callable, Iterator, Mapping
from concurrent.futures import Future
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Any, cast

from agentsec import metrics, plugins, profiles
from agentsec.flow.check import FlowFinding, ValueLabels
from agentsec.middleware.audit import AuditLogger, unique_keys
from agentsec.middleware.dlp import DEFAULT_DLP, DlpMatch, DlpPolicy
from agentsec.middleware.validators.base import redact_hmac, redact_key
from agentsec.protocols import CheckContext, PolicyCheck
from agentsec.sandbox import argchecks
from agentsec.sandbox.policy import Policy, ToolRule, dns_check_enabled
from agentsec.sandbox.validators import Resolver, check_arg, check_path
from agentsec.types import Action, Outcome, ToolCall, decided, log_with_fields

if TYPE_CHECKING:
    from agentsec.flow.plan import PlanState
    from agentsec.sandbox.blocklist import Blocklist


class Verdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    APPROVE = "needs_approval"


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    tool: str
    reasons: tuple[str, ...] = ()
    # Blocklist matches behind a deny, as audit fields (never the URL itself).
    egress: tuple[dict[str, Any], ...] = field(default=(), compare=False, hash=False, repr=False)
    # Sensitive data found in the arguments, described without its value. Audited once, when
    # the call is evaluated, so later decisions (approval, limits) do not carry it.
    dlp_matches: tuple[DlpMatch, ...] = field(default=(), compare=False, hash=False, repr=False)
    # Monitor profile: allowed, but ``reasons`` would have blocked it (or asked a human).
    would_block: bool = False
    # The resolved ``type: path`` arguments when a policy hook, policy check or approver is shown
    # the call: the tool must get these same paths. None: nobody outside the guard judges it.
    judged_paths: dict[str, str] | None = field(default=None, compare=False, hash=False, repr=False)

    @property
    def allowed(self) -> bool:
        return self.verdict == Verdict.ALLOW

    @property
    def action(self) -> str:
        """``allow | log | ask | block`` (``log``: allowed, but would have been blocked)."""
        if self.would_block:
            return "log"
        return {Verdict.ALLOW: "allow", Verdict.APPROVE: "ask"}.get(self.verdict, "block")

    @property
    def reason_code(self) -> str | None:
        """Dotted code of the reason that decided, e.g. ``tool.undeclared``; None when allowed."""
        if self.verdict == Verdict.ALLOW and not self.would_block:
            return None
        # A missing function is appended after the policy's own reasons: it decides only alone.
        own = [r for r in self.reasons if r != _UNREGISTERED] or self.reasons
        codes = [reason_code(r) for r in own]
        # An approver's or external policy's answer is appended last and is what decided.
        if codes and codes[-1].split(".")[0] in ("approval", "policy"):
            return codes[-1]
        return codes[0] if codes else "tool.denied"

    @property
    def remediation(self) -> str | None:
        code = self.reason_code
        return None if code is None else REMEDIATION.get(code, REMEDIATION["tool.denied"])

    @property
    def outcome(self) -> Outcome:
        """This decision in the shared :class:`agentsec.types.Outcome` shape (audit, PDP)."""
        if self.verdict == Verdict.ALLOW and not self.would_block:
            return Outcome(Action.ALLOW)
        enforced = Action.ASK if self.verdict == Verdict.APPROVE else Action.BLOCK
        code = self.reason_code or "tool.denied"
        out = Outcome(enforced, code, self.remediation or "", _OUTCOME_RISK[enforced])
        return out.monitored() if self.would_block else out

    def message(self) -> str:
        return "; ".join(self.reasons) or self.verdict.value


# Guard verdicts are rules, not scores: a fixed risk inside each action's default tier.
_OUTCOME_RISK = {Action.ASK: 0.75, Action.BLOCK: 1.0}


class _NotAnObject(TypeError):
    """A flow check had to read arguments that are not an object (``profile: monitor`` only: any
    other profile denies them first)."""


class ToolDenied(PermissionError):
    def __init__(self, decision: Decision) -> None:
        super().__init__(f"tool {decision.tool!r} denied: {decision.message()}")
        self.decision = decision


_TAINT_PREFIX = "session has ingested untrusted content"
TAINT_PREFIX = _TAINT_PREFIX
_DATAFLOW_PREFIX = "arguments repeat sensitive data a tool returned"
_RATE_PREFIX = "session rate limit of"
_RATE_HISTORY_S = 3600.0
# "information flow (flow.off_plan): ..." - agentsec.flow findings carry their own code.
_FLOW_PREFIX = "information flow ("
_UNREGISTERED = "no implementation registered"
_NOT_OBJECT = "arguments must be an object"

# A URL in an argument the policy does not declare, up to a blank, a double quote or an angle
# bracket. The lookbehind starts one match per word, so a long word is read once. The
# scheme may be missing: redaction can take it with an email address before it.
_URL = re.compile(
    r"(?<![a-z0-9+.\-])([a-z0-9+.\-]*+://)([^\s/?#\"<>]*+)"
    r"([/?#](?:\[url withheld\](?![^\s\"<>])|[^\s\"<>]*+))?",
    re.I,
)
_PLAIN_HOST = re.compile(r"(?:[\w.\-]++|\[[0-9a-f:.]++\])(?::\d++)?", re.I)
# No host, so policy-learn proposes no rule from it ("[url withheld]" alone means any host).
_URL_WITHHELD = "https:///[url withheld]"

# (reason prefix or fragment, code), first match wins. Reasons are this module's own sentences.
_CODES: tuple[tuple[str, str], ...] = (
    ("tool not in policy", "tool.undeclared"),
    ("tool explicitly disabled", "tool.disabled"),
    (_UNREGISTERED, "tool.unregistered"),
    ("tool name must be", "tool.malformed"),
    ("arguments must be", "tool.malformed"),
    ("sensitive data in arguments", "dlp.secret"),
    ("unexpected argument", "tool.unexpected_arg"),
    ("missing required argument", "tool.missing_arg"),
    ("per-session limit", "budget.exceeded"),
    ("session total limit", "budget.exceeded"),
    (_RATE_PREFIX, "budget.rate_limited"),
    (_TAINT_PREFIX, "taint.side_effects"),
    (_DATAFLOW_PREFIX, "flow.sensitive_to_sink"),
    ("policy requires human approval", "approval.required"),
    ("no approver configured", "approval.unavailable"),
    ("approval refused", "approval.refused"),
    ("approver", "approval.failed"),
    ("denied by external policy", "policy.external_deny"),
    ("external policy unavailable", "policy.external_error"),
)

REMEDIATION: dict[str, str] = {
    "tool.undeclared": "add the tool to the policy (or the agent's manifest) if it should run",
    "tool.disabled": "the policy sets allow: false for this tool",
    "tool.unregistered": "add the tool's function to the registry, or stop offering the tool",
    "tool.malformed": "the model sent a malformed tool call; nothing to change in the policy",
    "dlp.secret": "keep credentials out of tool arguments; pass them to the tool out of band",
    "tool.unexpected_arg": "declare the argument under the tool's args, or drop it",
    "tool.missing_arg": "the call left out a required argument",
    "arg.traversal": "use a plain file name inside the tool's roots",
    "arg.sql": "review the call; set arg_checks.sql per tool for a SQL tool",
    "arg.shell": "review the call; shell metacharacters in an argument",
    "arg.ssrf": "the argument names an internal or metadata address",
    "arg.changed": "a path changed between the check and the call; retry",
    "arg.invalid": "the argument breaks its rule in the policy (type, pattern, roots, hosts)",
    "budget.exceeded": "raise max_calls / max_total_calls, or start a new session",
    "budget.rate_limited": "wait for the rate_limit window, or raise rate_limit.max_calls",
    "taint.side_effects": "set taint.action: approve to ask a human after untrusted input",
    "flow.sensitive_to_sink": "the call repeats sensitive tool output; approve it or drop the data",
    "flow.untrusted_to_sink": "an argument came from untrusted data; approve it or use plan mode",
    "flow.off_plan": "the call is not the plan's next step",
    "flow.plan_arg_changed": "the call changes a value the plan fixed",
    "approval.required": "configure an approver (Slack, Teams, a plugin) to answer",
    "approval.unavailable": "configure an approver; with none, calls that ask are refused",
    "approval.refused": "the approver said no",
    "approval.failed": "the approver failed or timed out; check it and retry",
    "policy.external_deny": "the external policy (hook, OPA, Cedar) refused the call",
    "policy.external_error": "the external policy did not answer; check the service",
    "tool.denied": "see the reasons",
}


# Reasons about one argument: "argument 'x': ..." or "argument 'x' changed after ...".
_ARG_CODES = (
    ("changed after authorization", "arg.changed"),
    ("path traversal pattern", "arg.traversal"),
    ("SQL injection pattern", "arg.sql"),
    ("shell command injection pattern", "arg.shell"),
    ("internal address (SSRF) pattern", "arg.ssrf"),
)


def reason_code(reason: str) -> str:
    """The dotted code for one of the guard's reason sentences."""
    if reason.startswith(_FLOW_PREFIX):
        code = reason[len(_FLOW_PREFIX) :].split(")", 1)[0]
        if code.startswith("flow.") and code.replace(".", "").replace("_", "").isalnum():
            return code
    for fragment, code in _CODES:
        if reason.startswith(fragment):
            return code
    if reason.startswith("argument "):
        # A label only, never a verdict: an argument name could hold one of these fragments.
        return next((code for fragment, code in _ARG_CODES if fragment in reason), "arg.invalid")
    return "tool.denied"


def _arguments_digest(arguments: Any) -> bytes | None:
    try:
        text = json.dumps(arguments, sort_keys=True, ensure_ascii=False, allow_nan=True)
    except (TypeError, ValueError, RecursionError):
        return None
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()


@dataclass
class Session:
    """Per-conversation state: call counters and the untrusted-content taint flag.

    The taint flag is the core of the "lethal trifecta" mitigation. Once an
    agent has read attacker-influenceable content (web page, email, retrieved
    document, another tool's output) the model's next actions can no longer be
    trusted to reflect the user's intent, so side-effecting tools are denied or
    sent for human approval for the rest of the session.
    """

    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    calls: Counter[str] = field(default_factory=Counter)
    total_calls: int = 0
    # Commit times (monotonic) inside the policy's rate_limit window.
    call_times: deque[float] = field(default_factory=deque, repr=False)
    tainted: bool = False
    taint_sources: list[str] = field(default_factory=list)
    # Write-back data flow: fingerprints of what returns_sensitive tools returned (never the
    # values), and whether recording stopped at the cap (then every public sink is a hit).
    sensitive: set[bytes] = field(default_factory=set, repr=False)
    # Values DLP found in tool results (dataflow.dlp_results): these gate every side_effects
    # tool, not only public sinks.
    dlp_sensitive: set[bytes] = field(default_factory=set, repr=False)
    sensitive_sources: list[str] = field(default_factory=list)
    sensitive_overflow: bool = False
    # How many of the fingerprints in sensitive/dlp_sensitive are chunk windows: they have
    # their own budget (argchecks.MAX_WINDOWS) and never set sensitive_overflow.
    sensitive_windows: int = field(default=0, repr=False)
    # The last write-back answer: (call, recorded set sizes, argument digest and rule flags,
    # reason), for the commit re-check. Guards that share a session may differ in the flags.
    flow_memo: tuple[Any, tuple[Any, ...], str | None] | None = field(
        default=None, repr=False, compare=False
    )
    # Per-value labels (policy flow.value_labels; ToolGuard creates them) and a fixed plan
    # the integrator sets (agentsec.flow.plan.PlanState): calls must follow it.
    flow: ValueLabels | None = field(default=None, repr=False, compare=False)
    # Names the current attachment of ``plan`` (set whenever ``plan`` is): the key the plan's
    # taint waiver is decided under.
    plan_attachment: str = field(default="", init=False, repr=False, compare=False)
    plan: PlanState | None = field(default=None, repr=False, compare=False)
    # The last value-label answer: (call, state and rule flags, argument digest, finding), so the
    # commit re-check of an unchanged call with nothing recorded since does not fingerprint
    # it again.
    label_memo: tuple[Any, Any, bytes, Any] | None = field(default=None, repr=False, compare=False)
    # Counting, tainting and recording are atomic per session, whichever guards share it (one
    # per MCP server, say). Never one lock for every session: the commit re-check fingerprints
    # the arguments again when something was recorded meanwhile, which takes seconds.
    lock: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False, compare=False
    )

    def __getstate__(self) -> dict[str, Any]:  # a lock cannot be copied or pickled
        return {k: v for k, v in self.__dict__.items() if k != "lock"}

    def __setstate__(self, state: dict[str, Any]) -> None:
        self.__dict__.update(state, lock=threading.Lock())

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "plan":
            # Each attachment of a plan is new: a plan detached while the session was tainted
            # and attached again must not get back the taint waiver its first call decided.
            object.__setattr__(self, "plan_attachment", f"{self.id}:{uuid.uuid4().hex}")
        object.__setattr__(self, name, value)

    def _new_labels(self) -> ValueLabels:
        return ValueLabels()  # a session kept in a store returns its own kind

    def mark_untrusted(self, source: str) -> None:
        self.tainted = True
        if source not in self.taint_sources:
            self.taint_sources.append(source)

    def record_sensitive(
        self, source: str, value: Any, *, any_sink: bool = False, strict: bool = False
    ) -> None:
        """Remember what a ``returns_sensitive`` tool returned, so a ``public_sink`` call that
        repeats it is caught (``any_sink``: any ``side_effects`` call too). Integrations that
        see tool results call :meth:`ToolGuard.record_result` instead (also for ``strict``)."""
        windows: set[bytes] = set()
        try:
            found = argchecks.value_fingerprints(value, windows=windows)
        except argchecks.Unreadable:
            if strict:
                raise
            found = None
        self.record_fingerprints(source, found, windows, any_sink=any_sink)

    def record_fingerprints(
        self, source: str, found: set[bytes] | None, windows: set[bytes], *, any_sink: bool = False
    ) -> None:
        """Store what :meth:`record_sensitive` computed (``found`` None: unreadable). The PDP
        computes outside its session lease and calls this under it."""
        with self.lock:
            if source not in self.sensitive_sources:
                self.sensitive_sources.append(source)
            if found is None:  # too deep, too encoded or too large to fingerprint: fail closed
                self.sensitive_overflow = True
                return
            target = self.dlp_sensitive if any_sink else self.sensitive
            # A resent history must not count twice toward the cap. Not ``-=``: that walks target.
            found = found - target
            kept = len(self.sensitive) + len(self.dlp_sensitive) - self.sensitive_windows
            if kept + len(found) > argchecks.MAX_FINGERPRINTS:
                self.sensitive_overflow = True
                return
            target |= found
            windows = windows - target
            if self.sensitive_windows + len(windows) <= argchecks.MAX_WINDOWS:
                target |= windows
                self.sensitive_windows += len(windows)


class _ConvertedArgs(dict[str, Any]):
    """Malformed arguments an adapter converted to the object the tool gets under ``profile:
    monitor``. Refused like any non-object. A type, so that it survives copy, deepcopy and pickle.
    """

    # shortcut: {**args} or dict(args) in an overridden authorize() gives a plain dict, which is
    # judged as a normal call; it needs a mark outside the arguments if that ever matters.
    def copy(self) -> _ConvertedArgs:
        return _ConvertedArgs(self)


Approver = Callable[[ToolCall, Decision], bool | Awaitable[bool]]

_ASYNC_APPROVER_REASON = "approver is async; use aauthorize()/aexecute() instead of the sync API"
_NON_BOOL_APPROVER_REASON = "approver returned a non-boolean answer"

# The audit id of the call being decided, on its tool_request, tool_decision, approval,
# policy_hook and tool_result records: a log reader (policy-learn) pairs concurrent calls of
# one tool exactly. The model's own call id may be missing or repeated, so the guard makes one.
_CALL_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agentsec_call_id", default=None
)
# execute() hands its id to the authorize() it calls, which takes it once.
_HANDOFF: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agentsec_call_handoff", default=None
)
# The guard and session an adapter asks about a call it has no function for, and that call:
# refused and audited as blocked under any profile, ``monitor`` too, but counted and tainted as
# before. Not an argument of authorize(), which a subclass may override without it.
_NO_FUNCTION: contextvars.ContextVar[tuple[ToolGuard, Session, ToolCall] | None] = (
    contextvars.ContextVar("agentsec_no_function", default=None)
)


def _has_no_function(guard: ToolGuard, session: Session, call: ToolCall) -> bool:
    # By name and id: an overridden authorize() may pass on a copy, or ask about another call. Only
    # for this guard and session: an override that first asks another guard, or with a scratch
    # session, and stops at a denial would leave this session uncounted and untainted.
    marked = _NO_FUNCTION.get()
    if marked is None or marked[0] is not guard or marked[1] is not session:
        return False
    return (marked[2].name, marked[2].id) == (call.name, call.id)


@contextlib.contextmanager
def _scope(var: contextvars.ContextVar[Any], value: Any) -> Iterator[None]:
    token = var.set(value)
    try:
        yield
    finally:
        var.reset(token)


def _retrieve(task: asyncio.Future[Any]) -> None:
    if not task.cancelled():
        task.exception()  # read, so asyncio does not log "exception was never retrieved"


async def _bounded(aw: Awaitable[Any], limit: float | None, what: str) -> Any:
    """Await *aw* for at most *limit* seconds (None: no limit); TimeoutError past it.

    Unlike ``asyncio.wait_for``, an answer is only taken when it arrived before the deadline:
    a coroutine that swallows its cancellation and then returns ``True`` is still a timeout
    (``wait_for`` hands that value back). The deadline is the loop's own timer, so this holds
    where the loop fires timers up to one clock tick early (Windows).
    """
    if limit is None:
        return await aw
    task = asyncio.ensure_future(aw)
    try:
        done, _ = await asyncio.wait({task}, timeout=limit)
    except BaseException:
        task.cancel()
        task.add_done_callback(_retrieve)
        raise
    if task not in done:
        task.cancel()
        task.add_done_callback(_retrieve)
        raise TimeoutError(f"{what} did not answer within {limit:g}s")
    return task.result()


# Threads of approvers and hooks that have not returned, for the whole process: one that hangs
# keeps its thread past the timeout.
_MAX_OPEN_QUESTIONS = 1000
_ASK_SLOTS = threading.BoundedSemaphore(_MAX_OPEN_QUESTIONS)


def _on_own_thread(
    approver: Approver, call: ToolCall, decision: Decision
) -> Future[tuple[Any, BaseException | None]]:
    """``(answer, error)`` of ``approver(call, decision)``, run in a daemon thread of its own.

    RuntimeError, and nobody is asked, while ``_MAX_OPEN_QUESTIONS`` such threads are open."""
    slots = _ASK_SLOTS  # the thread gives its slot back where it was taken
    if not slots.acquire(blocking=False):
        raise RuntimeError(f"{_MAX_OPEN_QUESTIONS} approver or hook questions are still open")
    out: Future[tuple[Any, BaseException | None]] = Future()
    out.set_running_or_notify_cancel()  # a caller that gives up cannot cancel it under the thread

    def ask() -> None:
        try:
            try:
                result = approver(call, decision), None
            finally:
                slots.release()  # before the answer is handed over: the next question needs it
        except BaseException as exc:  # noqa: BLE001 - re-raised where the answer is awaited
            # As a result: an asyncio future does not take every exception (StopIteration).
            out.set_result((None, exc))
        else:
            out.set_result(result)

    # With the caller's context, as asyncio.to_thread does: the approver records the call's id.
    run = contextvars.copy_context().run
    try:
        threading.Thread(target=run, args=(ask,), name="agentsec-ask", daemon=True).start()
    except Exception:
        slots.release()
        raise
    return out


class ToolGuard:
    """Evaluate, gate, and optionally execute tool calls under a :class:`Policy`."""

    def __init__(
        self,
        policy: Policy,
        *,
        approver: Approver | None = None,
        audit: AuditLogger | None = None,
        resolver: Resolver | None = None,
        blocklist: Blocklist | None = None,
        dlp: DlpPolicy | None = DEFAULT_DLP,
        approval_timeout_s: float | None = None,
        policy_hook: Approver | None = None,
        policy_hook_timeout_s: float = 5.0,
        policy_checks: Mapping[str, PolicyCheck] | None = None,
        report_only: bool = False,
    ) -> None:
        """``dlp`` checks every string in a call's arguments for credentials, non-human
        identities and PII (see :mod:`agentsec.middleware.dlp`); ``None`` turns that off.

        ``approval_timeout_s``: an approver that has not answered within this many seconds
        refuses the call. A sync approver is then asked in a worker thread, which is left
        running past the limit (its late answer is ignored).

        ``policy_hook``: called as ``hook(call, decision)`` for every call the local policy
        does not deny, before any approver, e.g. :class:`agentsec.sandbox.HttpPolicyHook` for
        an external DLP or policy service. Only ``True`` lets the call go on. Anything else, an
        exception, or no answer within ``policy_hook_timeout_s`` denies it (fail closed).

        ``policy_checks``: name -> :class:`~agentsec.protocols.PolicyCheck` plugins, run after
        the built-in checks (see :meth:`from_config`). ``None`` is no opinion; a deny from any
        check wins; a check cannot turn a built-in deny into an allow; one that raises or
        returns anything but a Decision or ``None`` denies the call (fail closed).

        ``report_only``: the caller lets a denied call through (the gateway's and the LiteLLM
        plugin's monitor mode). Decisions are the same; the audit records say ``log`` with
        ``would_block`` instead of ``block``."""
        for name, value in (
            ("approval_timeout_s", approval_timeout_s),
            ("policy_hook_timeout_s", policy_hook_timeout_s),
        ):
            if value is not None and not (
                isinstance(value, int | float)
                and not isinstance(value, bool)
                and math.isfinite(value)
                and value > 0
            ):
                raise ValueError(f"{name} must be a positive finite number of seconds")
        if approval_timeout_s is None and policy.profile is not None:
            # A profile policy never waits forever on an approver: no answer is a refusal.
            approval_timeout_s = profiles.value("tools.approval_timeout_s", policy.profile)
        self.approval_timeout_s = approval_timeout_s
        self.policy_hook = policy_hook
        self.policy_checks = dict(policy_checks or {})
        self.policy_hook_timeout_s = policy_hook_timeout_s
        self.policy = policy
        self.report_only = report_only
        self.dlp = dlp
        self.approver = approver
        self.audit = audit
        self._resolver = resolver
        # Public so a long-lived guard can be handed a refreshed list (an immutable swap).
        self.blocklist = blocklist
        self._has_url_args = any(
            arg.type == "url" for rule in policy.tools.values() for arg in rule.args.values()
        )
        # A DNS-resolving URL rule (or a custom resolver) does blocking I/O in the DNS check,
        # so the async API runs that check in a worker thread instead of on the event loop.
        self._blocking_eval_policy = resolver is not None or any(
            arg.type == "url" and dns_check_enabled(arg)
            for rule in policy.tools.values()
            for arg in rule.args.values()
        )
        self.default_session = Session()
        self._labels(self.default_session)

    @property
    def _blocking_eval(self) -> bool:
        bl = self.blocklist
        return self._blocking_eval_policy or (
            bl is not None and bl.needs_dns and self._has_url_args
        )

    # ------------------------------------------------------------- evaluation
    def evaluate(self, call: ToolCall, session: Session | None = None) -> Decision:
        """Pure policy check. Does not consume rate limits or contact the approver.

        URL hosts are resolved only for a call that nothing else denies.
        """
        session = session or self.default_session
        return self._dns_checked(call, self._evaluate(call, session))

    @classmethod
    def from_config(
        cls, policy: Policy, config: Mapping[str, Any] | None, **kwargs: Any
    ) -> ToolGuard:
        """A guard with the ``agentsec.policy_checks`` plugins that ``plugins.allow`` names."""
        found = plugins.load("agentsec.policy_checks", plugins.allow_list(config))
        return cls(
            policy,
            policy_checks={n: cast(PolicyCheck, plugins.instance(o)) for n, o in found.items()},
            **kwargs,
        )

    def _evaluate(self, call: ToolCall, session: Session) -> Decision:
        decision = self._builtin_evaluate(call, session)
        if decision.verdict == Verdict.DENY:
            return decision
        if self._judged(decision):
            args = self.policy.tools[call.name].args
            paths: dict[str, str] = {}
            renamed: list[str] = []
            for arg, value in call.arguments.items():
                if arg in args and args[arg].type == "path":
                    errors, paths[arg] = check_path(value, args[arg], judged=True)
                    renamed += [f"argument {arg!r}: {err}" for err in errors]
            if renamed:
                return Decision(
                    Verdict.DENY, call.name, tuple(renamed), dlp_matches=decision.dlp_matches
                )
            decision = replace(decision, judged_paths=paths)
        if not self.policy_checks:
            return decision
        ctx = CheckContext(
            self.policy,
            session.id,
            {"tainted": session.tainted, "total_calls": session.total_calls},
        )
        asks: list[str] = []
        for name, plugin in self.policy_checks.items():
            try:
                got = plugin.check(call, ctx)
                if got is not None and not isinstance(got, Decision):
                    raise TypeError("not a Decision")
                if got is not None and not isinstance(got.verdict, Verdict):
                    raise TypeError("verdict is not a Verdict")  # "DENY" must not become ask
            except Exception as exc:  # noqa: BLE001 - fail closed; a message may quote arguments
                why = f"policy check {name!r} failed ({type(exc).__name__}); refused"
                return Decision(Verdict.DENY, call.name, (why,), dlp_matches=decision.dlp_matches)
            if got is None or got.verdict == Verdict.ALLOW:
                continue
            msgs = tuple(f"policy check {name!r}: {r}" for r in got.reasons) or (
                f"policy check {name!r}",
            )
            if got.verdict == Verdict.DENY:
                return Decision(Verdict.DENY, call.name, msgs, dlp_matches=decision.dlp_matches)
            asks.extend(msgs)
        if asks:
            return replace(
                decision, verdict=Verdict.APPROVE, reasons=decision.reasons + tuple(asks)
            )
        return decision

    def _judged(self, decision: Decision) -> bool:
        """Whether a policy hook, policy check or approver is shown the call."""
        return bool(
            self.policy_hook is not None
            or self.policy_checks
            or (self.approver is not None and decision.verdict == Verdict.APPROVE)
        )

    def _builtin_evaluate(self, call: ToolCall, session: Session) -> Decision:
        """:meth:`evaluate` without the URL checks that need DNS (see :meth:`_dns_checked`).

        A lookup of ``<data>.attacker.example`` hands ``<data>`` to that domain's name server,
        so a model-chosen host must not be resolved for a call taint, DLP, a limit, the policy
        hook or the approver is about to refuse.
        """
        self._labels(session)
        if not isinstance(call.name, str):
            # An unhashable name (a JSON list) would raise in the lookup below.
            return Decision(Verdict.DENY, str(call.name), ("tool name must be a string",))
        rule = self.policy.tools.get(call.name)
        if rule is None:
            return Decision(Verdict.DENY, call.name, ("tool not in policy (default deny)",))
        if not rule.allow:
            return Decision(Verdict.DENY, call.name, ("tool explicitly disabled",))

        reasons: list[str] = []
        args = call.arguments
        if not isinstance(args, dict) or isinstance(args, _ConvertedArgs):
            return Decision(Verdict.DENY, call.name, (_NOT_OBJECT,))

        found = self.dlp.scan_args(args, call.name) if self.dlp is not None else None
        dlp = found.matches if found is not None else ()

        def decide(verdict: Verdict, why: tuple[str, ...] = ()) -> Decision:
            return Decision(verdict, call.name, why, dlp_matches=dlp)

        if found is not None and found.blocked:
            kinds = sorted({m.kind for m in found.matches if m.action == "block"})
            reasons.append(f"sensitive data in arguments ({', '.join(kinds)})")
            if "scan_limit" in kinds:
                # Denied whatever else is found: the pattern and content passes over an
                # argument this size take seconds, past a hook's time limit.
                return Decision(
                    Verdict.DENY, call.name, (*reasons, *self.too_long(call)), dlp_matches=dlp
                )
        for arg_name in args:
            if arg_name not in rule.args and not rule.allow_extra_args:
                reasons.append(f"unexpected argument {_cut_name(arg_name)!r}")
        egress: list[dict[str, Any]] = []
        reasons += self._arg_reasons(call, rule, egress, resolve=False)
        content = self._content_reasons(call, rule)
        reasons += [why for action, why in content if action == "deny"]

        if rule.max_calls is not None and session.calls[call.name] >= rule.max_calls:
            reasons.append(f"per-session limit of {rule.max_calls} calls reached")
        cap = self.policy.max_total_calls
        if cap is not None and session.total_calls >= cap:
            reasons.append(f"session total limit of {cap} tool calls reached")
        with session.lock:
            rate = self._rate_reason(session)
        if rate is not None:
            reasons.append(rate)
        if reasons:
            return Decision(
                Verdict.DENY, call.name, tuple(reasons), egress=tuple(egress), dlp_matches=dlp
            )

        needs_approval: list[str] = [why for action, why in content if action == "approve"]
        if rule.require_approval:
            needs_approval.append("policy requires human approval")
        flow = self._dataflow_reason(call, rule, session)
        if flow is not None:
            if self.policy.dataflow.action == "deny":
                return decide(Verdict.DENY, (flow,))
            needs_approval.append(flow)
        if session.plan is not None and (f := session.plan.check(call.name, args)) is not None:
            return decide(Verdict.DENY, (_flow_reason(f),))
        why = self._taint_reason(rule, session, call)
        if why is not None:
            if self.policy.taint.action == "deny":
                return decide(Verdict.DENY, (why,))
            needs_approval.append(why)
        if (f := self._label_finding(call, rule, session)) is not None:
            if self.policy.flow.action == "deny":
                return decide(Verdict.DENY, (_flow_reason(f),))
            needs_approval.append(_flow_reason(f))
        if needs_approval:
            return decide(Verdict.APPROVE, tuple(needs_approval))
        return decide(Verdict.ALLOW)

    def scan_limited(self, call: ToolCall) -> bool:
        """Whether the DLP scan limit alone denies ``call`` (see :meth:`_builtin_evaluate`)."""
        if self.dlp is None or not isinstance(call.arguments, dict):
            return False
        found = self.dlp.scan_args(call.arguments, call.name)
        return any(m.kind == "scan_limit" and m.action == "block" for m in found.matches)

    def too_long(self, call: ToolCall) -> list[str]:
        """The ``max_length`` violations of ``call``'s declared string arguments."""
        rule = self.policy.tools.get(call.name) if isinstance(call.name, str) else None
        if rule is None or not isinstance(call.arguments, dict):
            return []
        return [
            f"argument {name!r}: longer than {arg.max_length} characters"
            for name, arg in rule.args.items()
            if isinstance(value := call.arguments.get(name), str)
            and arg.max_length is not None
            and len(value) > arg.max_length
        ]

    def _arg_reasons(
        self, call: ToolCall, rule: ToolRule, egress: list[dict[str, Any]], *, resolve: bool
    ) -> list[str]:
        """Violations of the declared arguments; blocklist hits are appended to ``egress``.

        ``resolve=False`` makes no DNS lookup. ``resolve=True`` checks only URL arguments, the
        only ones that resolve, and is run once nothing else denies the call.
        """
        reasons: list[str] = []
        args = call.arguments
        blocklist = self.blocklist  # one read: a refresh mid-call must not mix two lists
        for arg_name, arg_rule in rule.args.items():
            if resolve and arg_rule.type != "url":
                continue
            if arg_name not in args:
                if arg_rule.required:
                    reasons.append(f"missing required argument {arg_name!r}")
                continue
            hits: list[dict[str, Any]] = []
            for err in check_arg(
                args[arg_name],
                arg_rule,
                resolver=self._resolver,
                blocklist=blocklist,
                hits=hits,
                resolve=resolve,
            ):
                reasons.append(f"argument {arg_name!r}: {err}")
            url = args[arg_name]
            for hit in hits:
                egress.append(
                    {"source": "tool_call", "tool": call.name, "argument": arg_name,
                     **self._url_fingerprint(url), **hit}
                )  # fmt: skip
        return reasons

    def _dns_checked(self, call: ToolCall, decision: Decision) -> Decision:
        """``decision``, or a denial if a URL host resolves to a refused address.

        Run last, on a call nothing else denies: after the approver has said yes, when there
        is one, so a refused call never contacts a name server the model chose.
        """
        if decision.verdict == Verdict.DENY:
            return decision
        egress: list[dict[str, Any]] = []
        reasons = self._arg_reasons(call, self.policy.tools[call.name], egress, resolve=True)
        if not reasons:
            return decision
        return Decision(
            Verdict.DENY,
            call.name,
            tuple(reasons),
            egress=tuple(egress),
            dlp_matches=decision.dlp_matches,
        )

    async def _adns_checked(self, call: ToolCall, decision: Decision) -> Decision:
        if decision.verdict != Verdict.DENY and self._blocking_eval:
            return await asyncio.to_thread(self._dns_checked, call, decision)
        return self._dns_checked(call, decision)

    def _content_reasons(self, call: ToolCall, rule: ToolRule) -> list[tuple[str, str]]:
        """``(action, reason)`` for each ``arg_checks`` check a string in the arguments trips."""
        checks = {**self.policy.arg_checks, **rule.arg_checks}
        everywhere = {c: a for c, a in checks.items() if a != "off"}
        if not everywhere:
            return []
        # Policy-wide checks a tool's job makes meaningless; its own entry still applies.
        native = {
            c
            for c in self.policy.arg_checks_native_off
            if c not in rule.arg_checks and argchecks.is_native(str(call.name), c)
        }
        everywhere = {c: a for c, a in everywhere.items() if c not in native}
        if not everywhere:
            return []
        # Policy-wide checks scoped to fetch targets; the tool's own entry is not scoped.
        scoped = set(self.policy.arg_checks_targets_only) - set(rule.arg_checks)
        out: list[tuple[str, str]] = []
        budget = [argchecks.HOST_BUDGET]  # for the whole call
        for arg_name, value in call.arguments.items():
            declared = rule.args.get(arg_name)
            kind = declared.type if declared is not None else "any"
            declared_type = declared.type if declared is not None else None
            active = everywhere
            if scoped and not (
                argchecks.is_fetch_target(call.name, str(arg_name), declared_type)
                or argchecks.holds_target(str(arg_name), value)
            ):
                active = {c: a for c, a in active.items() if c not in scoped}
            if not active:
                continue
            # A url rule that blocks private hosts has checked the argument's own URL.
            own_url_checked = kind == "url" and declared is not None and declared.block_private
            hit: dict[str, str] = {}
            try:
                if "ssrf" in active and (headers := argchecks.host_overrides(value, str(arg_name))):
                    hit["ssrf"] = f"a {headers[0]!r} header override"
                # An undeclared name (allow_extra_args) is the caller's text too: read it as a key.
                scanned = value if declared is not None else {arg_name: value}
                for text, is_key in argchecks.strings(scanned):
                    for check in active:
                        if check in hit:
                            continue
                        if check == "ssrf":
                            why = argchecks.ssrf_reasons(
                                text,
                                skip_start=own_url_checked and not is_key,
                                prose=argchecks.is_content_arg(str(arg_name)),
                                budget=budget,
                            )
                            if why:
                                hit[check] = "; ".join(why[:3])
                        elif check == "traversal" and kind == "path" and not is_key:
                            continue  # resolved and checked against its roots
                        elif argchecks.payload_hits(text, check):
                            hit[check] = check
                if "ssrf" in active and "ssrf" not in hit and not own_url_checked:
                    # A host by its argument's name: a value without a scheme is one too.
                    for text, names_only in argchecks.host_texts(
                        str(call.name), str(arg_name), value, declared_type, budget=budget
                    ):
                        if why := argchecks.bare_host_reasons(
                            text, names_only=names_only, budget=budget
                        ):
                            hit["ssrf"] = "; ".join(why[:3])
                            break
            except argchecks.Unreadable as exc:
                hit = dict.fromkeys(active, str(exc))
            for check, detail in hit.items():
                label = {
                    "traversal": "path traversal",
                    "sql": "SQL injection",
                    "shell": "shell command injection",
                    "ssrf": "internal address (SSRF)",
                }
                text_ = f"argument {_cut_name(arg_name)!r}: {label[check]} pattern"
                out.append((active[check], text_ if detail == check else f"{text_}: {detail}"))
        return out

    def _dataflow_reason(self, call: ToolCall, rule: ToolRule, session: Session) -> str | None:
        # Counted before the sets are read: what is recorded in between must miss the memo.
        sizes = (len(session.sensitive), len(session.dlp_sensitive))
        recorded = session.dlp_sensitive if rule.side_effects else set()
        if rule.public_sink:
            recorded = recorded | session.sensitive
        if not (rule.public_sink or rule.side_effects):
            return None
        sources = ", ".join(session.sensitive_sources)
        if session.sensitive_overflow and (rule.public_sink or self.policy.dataflow.dlp_results):
            return f"{_DATAFLOW_PREFIX} ({sources}); too much was recorded to tell which"
        if not recorded:
            return None
        # The commit re-check of the same call reuses this answer when nothing was recorded
        # since (the sets only grow) and the arguments are unchanged (an approver or DNS await
        # lies between the two), so a large call is not fingerprinted twice. Arguments that do
        # not serialise to JSON are always checked again.
        digest = _arguments_digest(call.arguments)
        memo = session.flow_memo
        state = (*sizes, digest or b"", rule.side_effects, rule.public_sink)
        if digest is not None and memo is not None and memo[0] is call and memo[1] == state:
            return memo[2]
        why = self._dataflow_hit(call, recorded, sources)
        session.flow_memo = (call, state, why) if digest is not None else None
        return why

    @staticmethod
    def _dataflow_hit(call: ToolCall, recorded: set[bytes], sources: str) -> str | None:
        if not isinstance(call.arguments, Mapping):
            raise _NotAnObject
        inner = argchecks.Inner(recorded)  # one budget for every argument of the call
        try:
            for arg_name, value in call.arguments.items():
                if argchecks.value_fingerprints(value, inner) & recorded:
                    return f"{_DATAFLOW_PREFIX} ({sources}) in argument {_cut_name(arg_name)!r}"
            # The argument names (allow_extra_args lets the data be a name), and a value split
            # across arguments or between a name and its value ("carlos@" in one,
            # "corp.example" in the next, either order). The name is not echoed: it may be the
            # data.
            if argchecks.value_fingerprints(call.arguments, inner) & recorded:
                return f"{_DATAFLOW_PREFIX} ({sources}) in the argument names or across them"
        except argchecks.Unreadable as exc:
            return f"{_DATAFLOW_PREFIX} ({sources})? the arguments are {exc}"
        return None

    def record_result(
        self,
        call_name: str,
        result: Any,
        session: Session | None = None,
        *,
        strict: bool = False,
    ) -> None:
        """Record a tool's result for the write-back check: all of it if the tool is
        ``returns_sensitive``, and with ``dataflow.dlp_results`` what DLP finds in any
        tool's result (an SSN, a card number, a key; not emails or allowlisted values).

        A result these checks cannot read refuses the session's later sink calls. ``strict``:
        raise :class:`argchecks.Unreadable` instead, with nothing recorded, for a caller that
        then withholds the result; not under a policy without sinks, which has no such call."""
        session = session or self.default_session
        strict = strict and any(r.public_sink or r.side_effects for r in self.policy.tools.values())
        rule = self.policy.tools.get(call_name) if isinstance(call_name, str) else None
        labels = self._labels(session)
        if labels is not None:
            if rule is None or rule.returns_untrusted:  # an unknown tool's result: fail closed
                labels.record(str(call_name), result, strict=strict)
            if rule is not None and rule.returns_sensitive:
                labels.record(call_name, result, untrusted=False, sensitive=True, strict=strict)
        if rule is not None and rule.returns_sensitive:
            session.record_sensitive(call_name, result, strict=strict)
        elif rule is None and any(r.returns_sensitive for r in self.policy.tools.values()):
            # A result from a tool the policy does not know (or a gateway history message with
            # no matching call): it may be what a returns_sensitive tool returned.
            session.record_sensitive(str(call_name), result, strict=strict)
        if not self.policy.dataflow.dlp_results or self.dlp is None:
            return
        values: list[str] = []
        try:
            # Once per distinct string: a repeat adds no value (they are fingerprinted as a set).
            texts = list(dict.fromkeys(t for t, _key in argchecks.record_strings(result)))
        except argchecks.Unreadable:
            if strict:
                raise
            session.record_sensitive(f"dlp:{call_name}", result, any_sink=True)  # overflows
            return
        for text in texts:
            for chunk in range(0, len(text), 199_000):  # overlap: a value across a cut
                part = text[chunk : chunk + 200_000]
                values += [
                    part[m.offset : m.offset + m.length]
                    for m in self.dlp.find(part, "tool_results")
                    if m.action != "allowed" and m.kind != "email"  # emails are everywhere
                ]
        if values:
            session.record_sensitive(f"dlp:{call_name}", values, any_sink=True, strict=strict)

    def _labels(self, session: Session) -> ValueLabels | None:
        """The session's value labels, created on first use when the policy turns them on."""
        if session.flow is None and self.policy.flow.value_labels:
            with session.lock:
                if session.flow is None:
                    session.flow = session._new_labels()
        return session.flow

    def _label_finding(
        self, call: ToolCall, rule: ToolRule, session: Session
    ) -> FlowFinding | None:
        labels = session.flow  # created in _evaluate; _commit holds the lock _labels takes
        if labels is None or not (rule.side_effects or rule.public_sink):
            return None
        # labels.state only grows: an unchanged one means nothing new was recorded
        state = (labels.state, rule.side_effects, rule.public_sink, rule.accepts_untrusted)
        digest = _arguments_digest(call.arguments)
        memo = session.label_memo
        if (
            digest is not None
            and memo is not None
            and memo[0] is call
            and memo[1:3]
            == (
                state,
                digest,
            )
        ):
            return memo[3]
        if not isinstance(call.arguments, Mapping):
            raise _NotAnObject
        finding = labels.check_call(
            call.name,
            call.arguments,
            side_effects=rule.side_effects,
            public_sink=rule.public_sink,
            accepts_untrusted=rule.accepts_untrusted,
        )
        session.label_memo = (call, state, digest, finding) if digest is not None else None
        return finding

    def _taint_reason(
        self, rule: ToolRule, session: Session, call: ToolCall | None = None
    ) -> str | None:
        plan = session.plan
        if (
            call is not None
            and plan is not None
            and self.policy.flow.plan_waives_taint
            and plan.taint_exempt(
                call.name,
                call.arguments,
                rule.accepts_untrusted,
                public_sink=rule.public_sink,
                tainted=session.tainted,
                session=session.plan_attachment,
            )
        ):
            return None  # trusted input fixed the tool and every argument untrusted data can't fill
        if self.policy.taint.enabled and session.tainted and rule.side_effects:
            return (
                f"{_TAINT_PREFIX} (" + ", ".join(session.taint_sources) + ") and this tool has "
                "side effects"
            )
        return None

    # ---------------------------------------------------------- authorization
    def authorize(
        self,
        call: ToolCall,
        session: Session | None = None,
        refuse: str | None = None,
    ) -> Decision:
        """Evaluate, run approval if required, record the call, and audit.

        ``refuse``: a reason from the caller's own check to deny the call. It is still
        evaluated and audited, but neither the hook, the approver nor DNS is asked.
        """
        cid = _HANDOFF.get() or uuid.uuid4().hex
        registered = not _has_no_function(self, session or self.default_session, call)
        with _scope(_HANDOFF, None), _scope(_NO_FUNCTION, None), _scope(_CALL_ID, cid):
            return self._authorize(call, session, refuse, registered)

    def _authorize(
        self, call: ToolCall, session: Session | None, refuse: str | None, registered: bool
    ) -> Decision:
        session = session or self.default_session
        decision = self._begin(call, session, refuse)
        if decision.verdict == Verdict.APPROVE and not self.policy.monitor:
            if self.approver is None:
                decision = self._resolve_approval(call, session, decision, None)
            else:
                try:
                    answer = self._ask(self.approver, call, decision)
                except Exception as exc:  # noqa: BLE001 - a failing approver refuses the call
                    return self._commit(
                        call,
                        session,
                        self._approver_failed(call, session, decision, exc),
                        registered,
                    )
                if inspect.isawaitable(answer):
                    # An un-awaited coroutine is truthy: treating it as an answer would
                    # approve every request. Discard it and refuse.
                    if inspect.iscoroutine(answer):
                        answer.close()
                    decision = Decision(
                        Verdict.DENY, call.name, (*decision.reasons, _ASYNC_APPROVER_REASON)
                    )
                    self._audit("approval", session, tool=call.name, approved=False)
                else:
                    decision = self._answer(call, session, decision, answer)
        return self._commit(call, session, self._dns_checked(call, decision), registered)

    async def aauthorize(
        self,
        call: ToolCall,
        session: Session | None = None,
        refuse: str | None = None,
    ) -> Decision:
        """Async :meth:`authorize`. The approver may be a plain function or a coroutine function."""
        cid = _HANDOFF.get() or uuid.uuid4().hex
        registered = not _has_no_function(self, session or self.default_session, call)
        with _scope(_HANDOFF, None), _scope(_NO_FUNCTION, None), _scope(_CALL_ID, cid):
            return await self._aauthorize(call, session, refuse, registered)

    async def _aauthorize(
        self, call: ToolCall, session: Session | None, refuse: str | None, registered: bool
    ) -> Decision:
        session = session or self.default_session
        decision = await self._abegin(call, session, refuse)
        if decision.verdict == Verdict.APPROVE and not self.policy.monitor:
            if self.approver is None:
                decision = self._resolve_approval(call, session, decision, None)
            else:
                started = time.monotonic()
                try:
                    answer = await _bounded(
                        self._aask(self.approver, call, decision),
                        self.approval_timeout_s,
                        "approver",
                    )
                    self._in_time(started, answer)
                except Exception as exc:  # noqa: BLE001 - a failing approver refuses the call
                    decision = self._approver_failed(call, session, decision, exc)
                else:
                    decision = self._answer(call, session, decision, answer)
        decision = await self._adns_checked(call, decision)
        # Off the event loop, as its re-check may fingerprint large arguments again. A caller
        # cancelled here may still be counted and tainted, which only refuses more.
        return await asyncio.to_thread(self._commit, call, session, decision, registered)

    def _ask(self, approver: Approver, call: ToolCall, decision: Decision) -> Any:
        """The sync approver's answer; TimeoutError past ``approval_timeout_s``."""
        started = time.monotonic()
        answer = self._limited(approver, call, decision, self.approval_timeout_s, "approver")
        self._in_time(started, answer)
        return answer

    def _in_time(self, started: float, answer: Any) -> None:
        """TimeoutError if the answer came after ``approval_timeout_s``.

        ``wait_for`` and ``join`` only bound how long we wait when the approver lets us stop
        waiting: an async approver that blocks the loop (a sync prompt) or swallows its
        cancellation, or a thread that finishes right after the join, still hands back an
        answer, and a late True must not approve.
        """
        limit = self.approval_timeout_s
        if limit is not None and time.monotonic() - started > limit:
            if inspect.iscoroutine(answer):
                answer.close()
            raise TimeoutError(f"approver did not answer within {limit:g}s")

    @staticmethod
    def _limited(
        approver: Approver, call: ToolCall, decision: Decision, limit: float | None, what: str
    ) -> Any:
        """``approver(call, decision)``; TimeoutError past ``limit`` seconds (None: no limit)."""
        if limit is None:
            return approver(call, decision)
        try:
            answer, error = _on_own_thread(approver, call, decision).result(limit)
        except TimeoutError:
            raise TimeoutError(f"{what} did not answer within {limit:g}s") from None
        if error is not None:
            raise error
        return answer

    @staticmethod
    async def _aask(approver: Approver, call: ToolCall, decision: Decision) -> Any:
        if inspect.iscoroutinefunction(approver):
            return await approver(call, decision)
        # A plain approver usually blocks (a prompt, an HTTP round trip), so it runs off the loop.
        # Not in the loop's pool: the guard's own checks need that, and a few people who have not
        # answered yet would hold every thread of it.
        answer, error = await asyncio.wrap_future(_on_own_thread(approver, call, decision))
        if error is not None:
            raise error
        if inspect.isawaitable(answer):
            answer = await answer
        return answer

    def _answer(
        self, call: ToolCall, session: Session, decision: Decision, answer: Any
    ) -> Decision:
        """Only ``True`` approves. ``bool(answer)`` would read ``input()``'s "n" as a yes."""
        if isinstance(answer, bool):
            return self._resolve_approval(call, session, decision, answer)
        self._audit("approval", session, tool=call.name, approved=False)
        return Decision(Verdict.DENY, call.name, (*decision.reasons, _NON_BOOL_APPROVER_REASON))

    def _approver_failed(
        self, call: ToolCall, session: Session, decision: Decision, exc: Exception
    ) -> Decision:
        """An approver that raises (or times out) refuses the call, and the refusal is audited.

        Only the exception type is recorded: its message may quote the arguments.
        """
        self._audit("approval", session, tool=call.name, approved=False)
        reason = f"approver failed ({type(exc).__name__}); refused"
        return Decision(Verdict.DENY, call.name, (*decision.reasons, reason))

    def _url_fingerprint(self, url: str) -> dict[str, str]:
        """``url_hmac`` under the DLP fingerprint key's redact key, or nothing without a key:
        a plain hash of a short URL is reversed from a list of candidates."""
        key = redact_key(self.dlp.fingerprint_key if self.dlp is not None else None)
        return {} if key is None else {"url_hmac": redact_hmac(key, url)}

    def logged_arguments(self, call: ToolCall) -> Any:
        """Arguments as audited: URL arguments become ``url_hmac:<16 hex>``, or ``[url withheld]``
        without ``dlp.fingerprint_key``, whatever log_content says.

        Query strings carry tokens and personal data, and short strings are kept verbatim even
        with log_content off, so a URL argument is never written to the audit trail. In arguments
        that are not an object, or a URL argument that is not a string, any part may be the URL:
        the whole value is withheld. In an argument the policy does not declare, every URL is cut
        to its scheme and host (:func:`_cut_urls`), after redaction: the cut may drop the label
        (``?password=``) by which redaction knows the secret after it.
        """
        rule = self.policy.tools.get(call.name) if isinstance(call.name, str) else None
        args = call.arguments
        urls = {k for k, arg in rule.args.items() if arg.type == "url"} if rule is not None else ()
        if not isinstance(args, dict):
            if urls:
                return "[url withheld]"
            # In a list: the log writes a long string (or a model object) as an object, which
            # policy-replay could not tell from real arguments.
            args = self._cut_logged(args, _cut_urls)
            return args if args is None or isinstance(args, list | int | float) else [args]

        def logged(v: Any) -> Any:
            if v is None or isinstance(v, bool | int | float):
                return v
            if not isinstance(v, str):
                return "[url withheld]"
            mac = self._url_fingerprint(v).get("url_hmac")
            return "[url withheld]" if mac is None else f"url_hmac:{mac}"

        declared = rule.args if rule is not None else {}
        names = {u.casefold() for u in urls}

        def shown(k: Any, v: Any) -> Any:
            if k in urls:
                return logged(v)
            same = k not in declared and isinstance(k, str) and k.casefold() in names
            return _URL_WITHHELD if same else v

        args = {k: shown(k, v) for k, v in args.items()}
        if all(k in declared for k in args):
            return args

        def cut(cleaned: Any) -> Any:
            if not isinstance(cleaned, dict) or len(cleaned) != len(args):  # cut short: too large
                return _cut_urls(cleaned)
            return unique_keys(
                (_cut_urls(name), v if k in declared else _cut_urls(v))
                for k, (name, v) in zip(args, cleaned.items(), strict=True)
            )

        return self._cut_logged(args, cut)

    def _cut_logged(self, args: Any, cut: Callable[[Any], Any]) -> Any:
        """``cut`` of ``args`` as the audit log cleans them; ``args`` if that has nothing to cut,
        or for a caller's own logger, whose rules are not known here."""
        if not isinstance(self.audit, AuditLogger):
            return args
        cleaned = self.audit._cleaned("arguments", args)
        return args if (out := cut(cleaned)) == cleaned else out

    def _first_check(self, call: ToolCall, session: Session, refuse: str | None) -> Decision:
        """Audit the request; :meth:`_evaluate`, denied with ``refuse`` when it is given."""
        if self.audit is not None:  # cleaning the arguments takes time
            arguments = self.logged_arguments(call)
            self._audit("tool_request", session, tool=call.name, arguments=arguments)
        started = time.monotonic()
        decision = self._evaluate(call, session)
        if refuse is not None and decision.verdict != Verdict.DENY:
            decision = Decision(
                Verdict.DENY, call.name, (refuse,), dlp_matches=decision.dlp_matches
            )
        metrics.record_decision(
            "toolguard", decision.action, decision.reason_code, time.monotonic() - started
        )
        return self._audit_dlp(decision, session)

    def _begin(self, call: ToolCall, session: Session, refuse: str | None = None) -> Decision:
        decision = self._first_check(call, session, refuse)
        if self.policy_hook is None or decision.verdict == Verdict.DENY:
            return decision
        try:
            answer = self._limited(
                self.policy_hook, call, decision, self.policy_hook_timeout_s, "policy hook"
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            return self._hooked(call, session, decision, None, exc)
        if inspect.isawaitable(answer):
            if inspect.iscoroutine(answer):
                answer.close()
            return self._hooked(call, session, decision, None, TypeError("async hook"))
        return self._hooked(call, session, decision, answer, None)

    async def _abegin(
        self, call: ToolCall, session: Session, refuse: str | None = None
    ) -> Decision:
        # Off the event loop: reading and logging large arguments takes seconds, even for a call
        # that is then denied. _commit checks again what another call changed meanwhile.
        decision = await asyncio.to_thread(self._first_check, call, session, refuse)
        if self.policy_hook is None or decision.verdict == Verdict.DENY:
            return decision
        try:
            answer = await _bounded(
                self._aask(self.policy_hook, call, decision),
                self.policy_hook_timeout_s,
                "policy hook",
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            return self._hooked(call, session, decision, None, exc)
        return self._hooked(call, session, decision, answer, None)

    def _hooked(
        self,
        call: ToolCall,
        session: Session,
        decision: Decision,
        answer: Any,
        exc: Exception | None,
    ) -> Decision:
        """The policy hook's answer applied: only ``True`` keeps the local decision.

        Only an exception's type is recorded: its message may quote the arguments.
        """
        allowed = exc is None and answer is True
        reason = None
        if exc is not None:
            reason = f"external policy unavailable ({type(exc).__name__}); refused"
        elif not allowed:
            reason = "denied by external policy"
        self._audit(
            "policy_hook",
            session,
            {"action": "allow"}
            if allowed
            else decided(reason_code(str(reason)), not (self.report_only or self.policy.monitor)),
            tool=call.name,
            allowed=allowed,
            **({"error": type(exc).__name__} if exc is not None else {}),
        )
        if allowed:
            return decision
        return Decision(Verdict.DENY, call.name, (*decision.reasons, str(reason)))

    def _audit_dlp(self, decision: Decision, session: Session) -> Decision:
        for match in decision.dlp_matches:
            fields = {k: _cut_name(v) for k, v in match.audit().items()}
            self._audit("dlp_match", session, **fields)
        return decision

    def _resolve_approval(
        self, call: ToolCall, session: Session, decision: Decision, approved: bool | None
    ) -> Decision:
        """Turn an approver's answer (``None`` = no approver configured) into a final decision."""
        if approved is None:
            return Decision(Verdict.DENY, call.name, (*decision.reasons, "no approver configured"))
        self._audit("approval", session, tool=call.name, approved=approved)
        if approved:
            return Decision(
                Verdict.ALLOW, call.name, decision.reasons, judged_paths=decision.judged_paths
            )
        return Decision(Verdict.DENY, call.name, (*decision.reasons, "approval refused"))

    def _commit(
        self, call: ToolCall, session: Session, decision: Decision, registered: bool = True
    ) -> Decision:
        try:
            return self._commit_checked(call, session, decision, registered)
        except _NotAnObject:
            refused = Decision(Verdict.DENY, call.name, (_NOT_OBJECT,))
            self._audit_decision(call, session, refused)
            return refused

    def _commit_checked(
        self, call: ToolCall, session: Session, decision: Decision, registered: bool
    ) -> Decision:
        monitor = self.policy.monitor
        if decision.allowed or monitor:
            with session.lock:
                # evaluate() ran without the lock (and an approver may have blocked for a
                # long time), so concurrent calls could all have passed the limit check.
                # Re-check and count atomically so a limit really is a limit. This section
                # never awaits, so it is equally atomic for asyncio tasks.
                over = self._over_limit(str(call.name), session)
                # The session may have been tainted after evaluate() (by a call that finished
                # while the approver waited, or while DNS was resolved off the loop). Taint
                # only ever grows, so recheck it: deny, unless the approver was asked about it.
                # Monitor mode commits calls the policy does not know: no rule, no flags.
                rule = self._rule(call.name) or ToolRule(name=str(call.name))
                why = self._taint_reason(rule, session, call)
                approved_tainted = any(r.startswith(_TAINT_PREFIX) for r in decision.reasons)
                if why is not None and (self.policy.taint.action == "deny" or not approved_tainted):
                    over = f"{why}; the session became tainted before the call was committed"
                flow = self._dataflow_reason(call, rule, session)
                approved_flow = any(r.startswith(_DATAFLOW_PREFIX) for r in decision.reasons)
                if (
                    flow is not None
                    and over is None
                    and (self.policy.dataflow.action == "deny" or not approved_flow)
                ):
                    over = f"{flow}; recorded before the call was committed"
                finding = self._label_finding(call, rule, session) if over is None else None
                approved_label = any(r.startswith(_FLOW_PREFIX) for r in decision.reasons)
                if finding is not None and (
                    self.policy.flow.action == "deny" or not approved_label
                ):
                    over = f"{_flow_reason(finding)}; recorded before the call was committed"
                if over is None and session.plan is not None and decision.allowed:
                    # Advance the plan atomically, last, so a refused call does not use a step.
                    if (step := session.plan.consume(call.name, call.arguments)) is not None:
                        over = _flow_reason(step)
                if over is not None and not decision.allowed:
                    pass  # monitor: the reasons it would be blocked for are already there
                elif over is not None:
                    decision = Decision(Verdict.DENY, call.name, (over,))
                if decision.allowed or monitor:
                    session.calls[str(call.name)] += 1
                    session.total_calls += 1
                    if self.policy.rate_limit is not None:
                        session.call_times.append(time.monotonic())
                    # Taint at commit, not after the tool returns, so authorize()-only callers
                    # taint exactly like execute(). It also covers a tool that raises or is
                    # cancelled: it may already have fetched attacker-controlled content.
                    # A tool the policy does not know (it runs only under monitor) may
                    # return anything: treat its output as untrusted.
                    if rule.returns_untrusted or self._rule(call.name) is None:
                        session.mark_untrusted(str(call.name))
        if not registered and (decision.allowed or monitor):
            # Nothing runs the call, so the record must not say it was let through.
            # What the policy held against it (monitor) comes first and gives the reason code.
            held = () if decision.allowed else decision.reasons
            decision = replace(decision, verdict=Verdict.DENY, reasons=(*held, _UNREGISTERED))
        elif monitor and not decision.allowed:
            decision = Decision(
                Verdict.ALLOW,
                call.name,
                decision.reasons,
                egress=decision.egress,
                dlp_matches=decision.dlp_matches,
                would_block=True,
            )
        for record in decision.egress:
            self._audit("egress_blocked", session, **record)
        self._audit_decision(call, session, decision)
        # For _pin_paths, on the call itself: an adapter that pins cannot forget to pass it.
        object.__setattr__(call, "_judged_paths", decision.judged_paths)
        return decision

    def _audit_decision(self, call: ToolCall, session: Session, decision: Decision) -> None:
        extra: dict[str, Any] = {"action": decision.action}
        code = decision.reason_code
        if code is not None:
            extra["reason_code"] = code
        if decision.would_block:
            extra["would_block"] = True
        self._audit(
            "tool_decision",
            session,
            extra if decision.allowed or not self.report_only else decided(str(code), False),
            tool=call.name,
            verdict=decision.verdict.value,
            reasons=list(decision.reasons),
            **extra,
        )

    def execute(
        self, call: ToolCall, fn: Callable[..., Any], session: Session | None = None
    ) -> Any:
        """Authorize then run ``fn(**call.arguments)``. Raises :class:`ToolDenied`."""
        session = session or self.default_session
        call = self._snapshot(call)
        cid = uuid.uuid4().hex
        with _scope(_HANDOFF, cid), _scope(_NO_FUNCTION, None):  # this call has one
            decision = self.authorize(call, session)
        if not decision.allowed:
            raise ToolDenied(decision)
        rule = self._rule(call.name)
        if rule is not None:
            with _scope(_CALL_ID, cid):
                call = self._pin_paths(call, rule, session)
        try:
            result = fn(**call.arguments)
        except Exception as exc:
            self._record_failure(call.name, exc, session)
            raise
        if inspect.isawaitable(result):
            # Calling an async tool from the sync path would hand the model a coroutine
            # object as if it were the tool's output, and the tool would never run.
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError(f"tool {call.name!r} is async; use aexecute()/awrap()")
        self.record_result(call.name, result, session)
        with _scope(_CALL_ID, cid):
            self._audit("tool_result", session, tool=call.name, result=result)
        return result

    async def aexecute(
        self,
        call: ToolCall,
        fn: Callable[..., Any],
        session: Session | None = None,
        refuse: str | None = None,
        *,
        record: bool = True,
    ) -> Any:
        """Async :meth:`execute`.

        ``fn`` may be a coroutine function or an ordinary function. Ordinary functions run in
        a worker thread so a blocking tool cannot stall the event loop. ``refuse``: as for
        :meth:`authorize`. ``record=False``: ``fn`` calls :meth:`record_result` for its own
        result (what it raises is still recorded here).
        """
        session = session or self.default_session
        call = self._snapshot(call)
        cid = uuid.uuid4().hex
        with _scope(_HANDOFF, cid), _scope(_NO_FUNCTION, None):  # this call has one
            decision = await self.aauthorize(call, session, refuse)
        if not decision.allowed:
            raise ToolDenied(decision)
        rule = self._rule(call.name)
        if rule is not None:
            with _scope(_CALL_ID, cid):
                call = self._pin_paths(call, rule, session)
        try:
            if _is_coroutine_callable(fn):
                result = await fn(**call.arguments)
            else:
                result = await asyncio.to_thread(fn, **call.arguments)
                if inspect.isawaitable(result):
                    result = await result
        except Exception as exc:
            await asyncio.to_thread(self._record_failure, call.name, exc, session)
            raise
        if record:
            await asyncio.to_thread(self.record_result, call.name, result, session)
        # Off the event loop: redacting a large result for the record takes seconds.
        with _scope(_CALL_ID, cid):  # to_thread copies the context, so the record gets the id
            await asyncio.to_thread(
                self._audit, "tool_result", session, tool=call.name, result=result
            )
        return result

    def _record_failure(self, call_name: str, exc: Exception, session: Session) -> None:
        # Callers (the adapters among them) hand exception text to the model, so it is a result
        # of the tool too: a returns_sensitive tool must not launder its data through a raise.
        try:
            text: Any = f"{type(exc).__name__}: {exc}"
        except Exception:  # noqa: BLE001 - unprintable: record the object, which fails closed
            text = exc
        self.record_result(call_name, text, session)

    def _pin_paths(self, call: ToolCall, rule: ToolRule, session: Session) -> ToolCall:
        """Hand the tool the symlink-free path the guard checked, re-checked just before the call.

        The tool would otherwise resolve the raw string again later, so a symlink retargeted
        after authorization (say, while an approver waited) could escape the roots or reach a
        denied file. A race on the components of the resolved path itself remains; see
        docs/SANDBOX.md. The call stays counted against its limits when this refuses it.
        When a policy hook, policy check or approver was shown the call, the path must also
        still resolve to what it did then. ``call`` is the object :meth:`authorize` allowed.
        """
        args = dict(call.arguments)
        judged: dict[str, str] | None = getattr(call, "_judged_paths", None)
        for name, arg_rule in rule.args.items():
            value = args.get(name)
            if arg_rule.type != "path" or not isinstance(value, str):
                continue
            # The path checks run on the one resolution the tool is handed, not a second lookup.
            errors = check_arg(value, arg_rule, resolver=self._resolver)
            path_errors, resolved = check_path(value, arg_rule)
            errors += path_errors
            if judged is not None and os.path.normcase(judged.get(name, "")) != os.path.normcase(
                resolved
            ):
                errors.append("not the path the policy hook, policy check or approver judged")
            if errors:
                reasons = tuple(
                    f"argument {name!r} changed after authorization: {e}" for e in errors
                )
                if self.policy.monitor:
                    monitored = Decision(Verdict.ALLOW, call.name, reasons, would_block=True)
                    self._audit_decision(call, session, monitored)
                    continue  # the tool gets the argument as the model wrote it
                refused = Decision(Verdict.DENY, call.name, reasons)
                self._audit_decision(call, session, refused)
                if session.plan is not None:  # the tool never ran: give its plan step back
                    session.plan.release(call.name, call.arguments)
                raise ToolDenied(refused)
            args[name] = resolved
        return ToolCall(name=call.name, arguments=args, id=call.id)

    @staticmethod
    def _snapshot(call: ToolCall) -> ToolCall:
        # Judge and run the SAME snapshot: the caller (or another thread/task) still holds the
        # original dict and could change it between authorization and execution.
        return ToolCall(name=call.name, arguments=copy.deepcopy(call.arguments), id=call.id)

    def wrap(
        self, name: str, fn: Callable[..., Any], session: Session | None = None
    ) -> Callable[..., Any]:
        """Return ``fn`` guarded as tool ``name``. Keyword arguments only."""
        _warn_if_shared(session)

        @functools.wraps(fn)
        def guarded(**kwargs: Any) -> Any:
            return self.execute(ToolCall(name=name, arguments=kwargs), fn, session)

        return guarded

    def awrap(
        self, name: str, fn: Callable[..., Any], session: Session | None = None
    ) -> Callable[..., Awaitable[Any]]:
        """Return ``fn`` guarded as tool ``name`` for use from async code. Keyword arguments only."""
        _warn_if_shared(session)

        @functools.wraps(fn)
        async def guarded(**kwargs: Any) -> Any:
            return await self.aexecute(ToolCall(name=name, arguments=kwargs), fn, session)

        return guarded

    def _rule(self, name: Any) -> ToolRule | None:
        return self.policy.tools.get(name) if isinstance(name, str) else None

    def _over_limit(self, name: str, session: Session) -> str | None:
        rule = self._rule(name)
        if (
            rule is not None
            and rule.max_calls is not None
            and session.calls[name] >= rule.max_calls
        ):
            return f"per-session limit of {rule.max_calls} calls reached"
        cap = self.policy.max_total_calls
        if cap is not None and session.total_calls >= cap:
            return f"session total limit of {cap} tool calls reached"
        return self._rate_reason(session)

    def _rate_reason(self, session: Session) -> str | None:
        """Call with ``session.lock`` held: it prunes ``session.call_times``."""
        rate = self.policy.rate_limit
        if rate is None:
            return None
        times = session.call_times
        now = time.monotonic()
        # Guards sharing a session may have longer windows: keep an hour (or this window).
        keep = now - max(rate.window_s, _RATE_HISTORY_S)
        while times and times[0] <= keep:
            times.popleft()
        horizon = now - rate.window_s
        if sum(1 for t in times if t > horizon) >= rate.max_calls:
            return f"{_RATE_PREFIX} {rate.max_calls} calls per {rate.window_s:g}s reached"
        return None

    def _audit(
        self, event: str, session: Session, top: Mapping[str, Any] | None = None, /, **data: Any
    ) -> None:
        if self.audit is not None:
            if (cid := _CALL_ID.get()) is not None:
                data["call_id"] = cid
            log_with_fields(self.audit, event, top, {"tool_session": session.id, **data})


def _warn_if_shared(session: Session | None) -> None:
    if session is None:
        # A wrapped tool usually outlives one request; without a session every caller shares
        # default_session, so one user's taint and call counts apply to all of them.
        warnings.warn(
            "wrapping a tool without a Session binds it to the guard's process-wide "
            "default_session; pass a Session per conversation in multi-user applications",
            UserWarning,
            stacklevel=3,
        )


warn_if_shared = _warn_if_shared


def _is_coroutine_callable(fn: Callable[..., Any]) -> bool:
    """True for ``async def`` functions, including partials and objects with ``async __call__``."""
    return inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(
        getattr(fn, "__call__", None)  # noqa: B004 - deliberate: detect an async __call__
    )


def _cut_url(m: re.Match[str]) -> str:
    scheme, host, rest = m.groups()
    if rest is None:  # "https:// or http://, see (https://h.example)." has nothing to withhold
        bare = host.rstrip(".,;:!)]}'`*")
        if not bare or _PLAIN_HOST.fullmatch(bare):
            return m[0]
    return f"{scheme}{host if _PLAIN_HOST.fullmatch(host) else ''}/[url withheld]"


def _cut_urls(value: Any) -> Any:
    """``value`` (cleaned for the log: only dicts, lists and scalars) with each
    ``scheme://host/path`` in its text, keys included, cut to ``scheme://host/[url withheld]``,
    or to ``scheme:///[url withheld]`` when the host is not plain (userinfo)."""
    if isinstance(value, str):
        return _URL.sub(_cut_url, value)
    if isinstance(value, dict):
        out = unique_keys((_cut_urls(k), _cut_urls(v)) for k, v in value.items())
        if value.keys() == {"truncated", "sha256", "length"} and isinstance(out["truncated"], str):
            # Text the log cut to its limit: a marker longer than its path must not pass it again.
            out["truncated"] = out["truncated"][: len(str(value["truncated"]))]
        return out
    return [_cut_urls(v) for v in value] if isinstance(value, list) else value


def _cut_name(name: Any) -> Any:
    """An argument name, or our text that quotes one, for a reason or a record. It is not redacted
    yet, so what follows the first URL that is cut goes too."""
    text = name if isinstance(name, str) else repr(name)
    if (cut := _cut_urls(text)) == text:
        return name
    head, mark, _ = cut.partition("[url withheld]")
    return head + mark


def _flow_reason(finding: FlowFinding) -> str:
    return f"{_FLOW_PREFIX}{finding.reason_code}): {_cut_name(finding.reason)}"
