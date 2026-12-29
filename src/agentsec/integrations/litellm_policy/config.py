"""The guardrail's errors, edit and mark types, runtime gate and parameters (check_params)."""

from __future__ import annotations

import hashlib
import math
import os
import re
from collections.abc import (
    Callable,
    Iterable,
    Mapping,
)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from agentsec import profiles
from agentsec.integrations.litellm_policy.constants import (
    _BUCKETS,
    _CLIENT_METADATA,
    _KEYS,
    _RUST_ENV,
    COVERED,
    KEEP_FIELDS,
    TESTED_LITELLM,
    Path_,
)
from agentsec.middleware.audit import AuditLogger, FileSink
from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.dlp import (
    DEFAULT_DLP,
    DlpPolicy,
)
from agentsec.middleware.dlp import (
    builtin as _builtin,
)
from agentsec.middleware.pipeline import AgentMiddleware
from agentsec.middleware.rag import RetrievalPolicy
from agentsec.middleware.redact import find_sensitive, fold
from agentsec.middleware.risk import RiskWindow
from agentsec.middleware.validators import (
    ACTIVE_CONTENT,
    MARKDOWN_RENDERERS,
    Action,
    OutputGuard,
    SecretLeakValidator,
    Violation,
)
from agentsec.policy import load_policy
from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.sandbox.policy import Policy, PolicyError, load_yaml_strict


def check_runtime(version: str, environ: Mapping[str, str]) -> None:
    """Refuse a LiteLLM the final-body gate was not tested with, or its Rust gateway."""
    if version not in TESTED_LITELLM:
        raise AgentsecConfigError(
            f"agentsec: LiteLLM {version} is not a tested version "
            f"({', '.join(sorted(TESTED_LITELLM))}); see docs/LITELLM.md"
        )
    for key in _RUST_ENV:
        if key in environ:
            raise AgentsecConfigError(
                f"agentsec: {key} is set: LiteLLM's Rust gateway serves requests the guardrail "
                "cannot check; unset it"
            )


# CANCEL is set by the glue for a check run in a worker thread: once the hook gave up on it
# (timeout), the check stops at its next audit write or checkpoint instead of running on.
_live = checkpoint
live = _live
_MAX_LISTED = 20  # per-request audit lists (flagged sources, reasons) keep this many
MAX_LISTED = _MAX_LISTED


class _LiveSink:
    """An audit sink that refuses writes once the check was abandoned: no record may claim
    a decision the client never got."""

    def __init__(self, sink: Any) -> None:
        self.sink = sink

    def write(self, record: dict[str, Any]) -> None:
        _live()
        self.sink.write(record)

    def last_record(self) -> dict[str, Any] | None:
        return self.sink.last_record()


class AgentsecConfigError(RuntimeError):
    """Bad plugin configuration. A RuntimeError on purpose: LiteLLM starts the proxy without a
    guardrail whose init raises ValueError or TypeError, and this must stop it instead."""


class Blocked(Exception):
    """Raised by :class:`Checker` in enforce mode only. ``code`` is stable (``[agentsec:code]``)."""

    def __init__(
        self, code: str, message: str, *, status: int = 400, passthrough: bool = False
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.passthrough = passthrough  # 200 with the notice instead of an error (non-stream)


class WriteBackError(RuntimeError):
    """A checked value could not be written back onto the live object: fail closed."""


class _Mark(tuple[str, ...]):
    """``(call_type, *taint sources)`` of one request, kept in its metadata for the answer
    check. A client can put JSON in the request metadata but cannot create this type.
    ``offered``: the tool names the client declared, before the policy removed any."""

    offered: frozenset[str] = frozenset()

    def __new__(cls, items: Iterable[str], offered: Iterable[str] = ()) -> _Mark:
        mark = super().__new__(cls, items)
        mark.offered = frozenset(offered)
        return mark

    @property
    def call_type(self) -> str:
        return self[0]

    @property
    def sources(self) -> tuple[str, ...]:
        return self[1:]


Mark = _Mark


REMOVE: Any = object()  # Edit value: delete the list element or dict key at the path


class Edit(NamedTuple):
    path: Path_
    old: Any  # a str is compared with the live value before the write
    new: Any


class _ArgSecrets(SecretLeakValidator):
    """Secrets in tool arguments, less the published example values DLP's builtin list allows
    (AWS's documentation key pair): a README edit that writes one leaks nothing."""

    def _check(self, text: str) -> list[Violation]:
        found = find_sensitive(text, include_pii=False, max_scan_chars=len(text), raw=True)
        return [
            Violation(self.name, f"{f.kind} detected in output", self.action)
            for f in found
            if not _builtin(fold(text[f.start : f.end]), f.kind)
        ]


@dataclass(frozen=True)
class PluginConfig:
    mode: str  # "enforce" | "monitor"
    policy: Policy
    team_policies: Mapping[str, Policy]
    dlp: DlpPolicy
    output_guard: OutputGuard
    argument_guard: OutputGuard
    block_on_injection: bool
    audit: AuditLogger
    unguarded: frozenset[str] = frozenset()
    timeout_s: float = 10.0
    max_stream_bytes: int = 8 * 1024 * 1024
    risk: RiskWindow | None = None  # flagged requests per actor (alert only)
    reject_prefill: bool = True  # refuse a request whose last turn is the assistant's
    retrieval: RetrievalPolicy | None = None  # vector-store context: ACL, caps, fences
    profile: str = profiles.DEFAULT
    # policy name ("default", "team:<id>") -> its file's revision, in the gateway's format.
    policy_revs: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def from_params(cls, params: Mapping[str, Any]) -> PluginConfig:
        """Build from the ``agentsec_*`` guardrail params. Every error is AgentsecConfigError."""
        kw, files, log_content = check_params(params)
        policy, team_policies, dlp = kw["policy"], kw["team_policies"], kw["dlp"]
        # One hash chain per worker process: AuditLogger forbids several processes on one file.
        log_path = params["agentsec_audit_log"].replace("{pid}", str(os.getpid()))
        try:
            sink = FileSink(log_path)
            sink.check_writable()
            audit = AuditLogger(
                sink,
                actor="litellm",
                log_content=log_content,
                keep_fields=KEEP_FIELDS,
                email_key=dlp.fingerprint_key,
                detectors=dlp.detectors,
            )
            audit.log(
                "litellm_start",
                mode=kw["mode"],
                policy_rev=kw["policy_revs"]["default"],
                files=files,
                warnings=[
                    *policy.lint(),
                    *(f"{t}: {w}" for t, p in team_policies.items() for w in p.lint()),
                ],
            )
        except (OSError, ValueError) as exc:
            raise AgentsecConfigError(f"agentsec: agentsec_audit_log: {exc}") from exc
        _require_allowed(kw, audit)  # check_params refused it without consent; record it once
        return cls(audit=audit, **kw)


def _require_allowed(kw: Mapping[str, Any], audit: AuditLogger | None) -> None:
    """Refuse monitor (profile, agentsec_mode or a policy file's ``profile: monitor``) without
    ``AGENTSEC_ALLOW_MONITOR=1``, as the gateway and PDP do; with it, log ``profile_downgrade``."""
    policies = [kw["policy"], *kw["team_policies"].values()]
    modes = [kw["mode"], *(p.profile for p in policies if p.profile == "monitor")]
    try:
        profiles.require_allowed(kw["profile"], modes=modes, audit=audit, component="litellm")
    except profiles.MonitorNotAllowed as exc:
        raise AgentsecConfigError(f"agentsec: {exc}") from None


def check_params(params: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, str], bool]:
    """Validate the ``agentsec_*`` params and load their files, without opening the audit log:
    ``(PluginConfig fields but audit, {file: sha256}, log_content)``. For a preflight too."""
    unknown = sorted(set(params) - _KEYS)
    if unknown:
        raise AgentsecConfigError(f"agentsec: unknown parameter(s): {', '.join(unknown)}")
    for key in ("agentsec_policy", "agentsec_audit_log"):
        if not isinstance(params.get(key), str) or not params[key]:
            raise AgentsecConfigError(f"agentsec: {key} is required (a file path)")
    # The profile (agentsec_profile, else $AGENTSEC_PROFILE, else balanced) fills in what the
    # params leave out; an explicit param always wins.
    profile = params.get("agentsec_profile")
    if profile is not None and not isinstance(profile, str):
        raise AgentsecConfigError("agentsec: agentsec_profile must be a profile name")
    try:
        profile = profiles.resolve(profile)
    except ValueError as exc:
        raise AgentsecConfigError(f"agentsec: agentsec_profile: {exc}") from None
    default_mode = (
        profiles.value("litellm.agentsec_mode", profile)
        if profiles.enforcing(profile)
        else "monitor"
    )
    mode = params.get("agentsec_mode", default_mode)
    if mode not in ("enforce", "monitor"):
        raise AgentsecConfigError("agentsec: agentsec_mode must be 'enforce' or 'monitor'")
    flags = {}
    for key, default in (
        (
            "agentsec_block_on_injection",
            profiles.value("litellm.agentsec_block_on_injection", profile),
        ),
        ("agentsec_log_content", False),
        ("agentsec_single_worker", False),
        (
            "agentsec_reject_assistant_prefill",
            profiles.value("litellm.agentsec_reject_assistant_prefill", profile),
        ),
    ):
        flags[key] = params.get(key, default)
        if not isinstance(flags[key], bool):
            raise AgentsecConfigError(f"agentsec: {key} must be true or false")
    hosts = _str_list(params, "agentsec_allowed_hosts")
    active = params.get("agentsec_active_content", "block")
    if not isinstance(active, str) or active not in ACTIVE_CONTENT:
        raise AgentsecConfigError(
            f"agentsec: agentsec_active_content must be one of {', '.join(ACTIVE_CONTENT)}"
        )
    renderer = params.get("agentsec_markdown_renderer", "commonmark")
    if not isinstance(renderer, str) or renderer not in MARKDOWN_RENDERERS:
        raise AgentsecConfigError(
            "agentsec: agentsec_markdown_renderer must be one of " + ", ".join(MARKDOWN_RENDERERS)
        )
    # Either spelling: the request hook gets the proxy's name (transcription), the gate
    # LiteLLM's async one (atranscription).
    listed = {
        n: {n, "a" + n, n.removeprefix("a")}
        for n in _str_list(params, "agentsec_unguarded_call_types")
    }
    unguarded = frozenset().union(*listed.values())
    if unguarded & COVERED:
        raise AgentsecConfigError(
            "agentsec: agentsec_unguarded_call_types cannot exempt a checked call type: "
            + ", ".join(sorted(n for n, names in listed.items() if names & COVERED))
        )
    timeout = params.get("agentsec_check_timeout_s", 10)
    if isinstance(timeout, bool) or not isinstance(timeout, int | float) or not 0 < timeout <= 120:
        raise AgentsecConfigError("agentsec: agentsec_check_timeout_s must be a number in (0, 120]")
    risk = None
    if params.get("agentsec_risk_threshold") is not None:
        threshold = params["agentsec_risk_threshold"]
        window = params.get("agentsec_risk_window_s", 3600)
        if (
            not isinstance(threshold, int)
            or isinstance(threshold, bool)
            or not isinstance(window, int | float)
            or isinstance(window, bool)
            or not math.isfinite(window)
        ):
            raise AgentsecConfigError(
                "agentsec: agentsec_risk_threshold must be an integer and "
                "agentsec_risk_window_s a number"
            )
        try:
            risk = RiskWindow(threshold, float(window))
        except ValueError as e:
            raise AgentsecConfigError(f"agentsec: {e}") from None
    elif "agentsec_risk_window_s" in params:
        raise AgentsecConfigError("agentsec: agentsec_risk_window_s needs agentsec_risk_threshold")
    cap = params.get("agentsec_max_stream_bytes", 8 * 1024 * 1024)
    if isinstance(cap, bool) or not isinstance(cap, int) or cap <= 0:
        raise AgentsecConfigError("agentsec: agentsec_max_stream_bytes must be a positive integer")
    teams = params.get("agentsec_team_policies", {})
    if not isinstance(teams, Mapping) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in teams.items()
    ):
        raise AgentsecConfigError(
            "agentsec: agentsec_team_policies must map team ids to policy file paths"
        )
    if "{pid}" not in params["agentsec_audit_log"] and not flags["agentsec_single_worker"]:
        # Workers writing one file break each other's hash chain.
        raise AgentsecConfigError(
            "agentsec: agentsec_audit_log needs {pid} in the path (one file per worker), "
            "or agentsec_single_worker: true"
        )

    files: dict[str, str] = {}
    policy = _policy(params["agentsec_policy"], "agentsec_policy", files, profile)
    # As the gateway's: short enough that log_content: false never cuts it.
    policy_revs = {"default": f"sha256:{files[params['agentsec_policy']][:32]}"}
    team_policies = {}
    for t, p in teams.items():
        team_policies[t] = _policy(p, f"agentsec_team_policies.{t}", files, profile)
        policy_revs[f"team:{t}"] = f"sha256:{files[p][:32]}"
    # A monitor profile makes the tool policies allow every call, so an explicit enforce would
    # withhold nothing while claiming to: refuse the contradiction rather than guess (G-M4).
    if params.get("agentsec_mode") == "enforce":
        monitored = [
            key
            for key, p in (("agentsec_policy", policy), *team_policies.items())
            if p.profile == "monitor"
        ]
        if monitored:
            raise AgentsecConfigError(
                "agentsec: agentsec_mode: enforce, but the tool policy runs under the monitor "
                f"profile ({', '.join(monitored)}; from agentsec_profile, $AGENTSEC_PROFILE or "
                "the policy file's profile:), which enforces no tool call. Unset the monitor "
                "profile, or set agentsec_mode: monitor"
            )
    dlp = DEFAULT_DLP
    retrieval = None
    if params.get("agentsec_retrieval_policy") is not None:
        path = params["agentsec_retrieval_policy"]
        if not isinstance(path, str):
            raise AgentsecConfigError("agentsec: agentsec_retrieval_policy must be a file path")
        retrieval = _load(path, "agentsec_retrieval_policy", files, RetrievalPolicy.from_dict)
    if params.get("agentsec_dlp") is not None:
        path = params["agentsec_dlp"]
        if not isinstance(path, str):
            raise AgentsecConfigError("agentsec: agentsec_dlp must be a file path")
        dlp = _load(path, "agentsec_dlp", files, DlpPolicy.from_dict)
    kw = {
        "mode": mode,
        "policy": policy,
        "team_policies": team_policies,
        "dlp": dlp,
        # A link is audited, not removed: coding answers cite hosts no list can name. An
        # image or other URL a client fetches unasked, or a link holding a key, still is.
        "output_guard": OutputGuard.default(
            allowed_hosts=hosts,
            dlp=dlp,
            links_action=Action.WARN,
            active_content=ACTIVE_CONTENT[active],
            markdown_renderer=renderer,
            # As in the gateway: ``mode`` decides what is delivered. Left out, the guard would
            # read $AGENTSEC_PROFILE again, and monitor there would switch off an explicit enforce.
            report_only=False,
            profile=profile if mode == "monitor" or profiles.enforcing(profile) else "balanced",
        ),
        # Tool arguments: secrets only, as in the gateway (PII and links are normal).
        "argument_guard": OutputGuard([_ArgSecrets()]),
        "block_on_injection": flags["agentsec_block_on_injection"],
        "unguarded": unguarded,
        "timeout_s": float(timeout),
        "max_stream_bytes": cap,
        "risk": risk,
        "reject_prefill": flags["agentsec_reject_assistant_prefill"],
        "retrieval": retrieval,
        "profile": profile,
        "policy_revs": policy_revs,
    }
    _require_allowed(kw, None)
    return kw, files, flags["agentsec_log_content"]


def _str_list(params: Mapping[str, Any], key: str) -> list[str]:
    value = params.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise AgentsecConfigError(f"agentsec: {key} must be a list of strings")
    return value


_QUOTED = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")


def _load(path: str, key: str, files: dict[str, str], build: Callable[[Any], Any]) -> Any:
    # Never the YAML error text or a chained exception: both quote the file, which may hold a
    # pasted secret. Parameter, file, error class and position only.
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise AgentsecConfigError(f"agentsec: {key}: cannot read {path} ({exc.strerror})") from None
    try:
        doc = load_yaml_strict(raw)
    except PolicyError as exc:  # a duplicate key: the message names the line only
        raise AgentsecConfigError(f"agentsec: {key}: {path}: {exc}") from None
    except Exception as exc:  # noqa: BLE001 - YAML errors
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise AgentsecConfigError(f"agentsec: {key}: {path}: {type(exc).__name__}{where}") from None
    if not isinstance(doc, dict):  # `false`, a list or an empty file: never the defaults
        raise AgentsecConfigError(f"agentsec: {key}: {path} must hold a YAML mapping")
    try:
        value = build(doc)
    except Exception as exc:  # PolicyError, DlpConfigError, wrong types
        # The validators quote file values with repr (a type, regex, root, example): redacted.
        message = _QUOTED.sub("'<redacted>'", str(exc))
        raise AgentsecConfigError(f"agentsec: {key}: {message}") from None
    files[path] = hashlib.sha256(raw).hexdigest()
    return value


def _policy(path: str, key: str, files: dict[str, str], profile: str) -> Policy:
    """A tool policy with the plugin's profile filled in when the file names none, as the
    gateway's ``tool_policy`` does, so its argument checks and budgets apply (the key wins)."""
    policy: Policy = _load(path, key, files, lambda doc: load_policy(doc, profile=profile))
    return policy


def _fresh(data: Mapping[str, Any], unseen: Mapping[Any, list[bool]], path: Path_) -> bool:
    """Whether a request string is new this turn: not in a ``messages`` (or Responses
    ``input``) item at or before the last assistant one, which the client re-sends, unless
    this actor never sent that item (``unseen``: :meth:`RiskWindow.novel` per list)."""
    if len(path) < 2 or not isinstance(path[1], int):
        return True
    items, flags = data.get(str(path[0])), unseen.get(path[0], [])
    if not isinstance(items, list) or path[1] >= len(flags) or flags[path[1]]:
        return True
    last = max(
        (i for i, m in enumerate(items) if isinstance(m, dict) and m.get("role") == "assistant"),
        default=-1,
    )
    return path[1] > last


def _prefilled(data: Mapping[str, Any]) -> bool:
    """Whether the conversation ends in an assistant turn (chat and Anthropic ``messages``,
    Responses ``input``): the model would continue text the caller wrote (sockpuppeting).
    System and developer items after it do not count: providers such as Anthropic move them
    out of the list, which then ends in the assistant turn."""
    for key in ("messages", "input"):
        items = data.get(key)
        if isinstance(items, list):
            turns = [
                m
                for m in items
                if not (isinstance(m, dict) and m.get("role") in ("system", "developer"))
            ]
            if turns and isinstance(turns[-1], dict) and turns[-1].get("role") == "assistant":
                return True
    return False


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def identity(
    user_id: Any = None,
    team_id: Any = None,
    key_alias: Any = None,
    api_key: Any = None,
    end_user_id: Any = None,
    user_role: Any = None,
) -> dict[str, Any]:
    """Who made the call, from the proxy's authenticated key only. ``end_user`` is client-set:
    recorded, never used for a decision. The key is a hash prefix, never the key: always hashed,
    as a 64-hex value may be LiteLLM's hashed token or a raw custom_auth token."""
    key_hash = _sha256(api_key)[:12] if _text(api_key) else None
    return {
        "actor": _text(user_id)
        or _text(key_alias)
        or (f"key:{key_hash}" if key_hash else "anonymous"),
        "team": _text(team_id),
        "key_hash": key_hash,
        "user": _text(user_id),  # the authenticated user id alone, for per-user access checks
        "end_user": _text(end_user_id),
        "role": _text(user_role),
    }


def stamped(data: Mapping[str, Any], call_type: str) -> dict[str, Any]:
    """Identity from the key fields the proxy stamps into its own metadata bucket (replacing any
    client value there), for a call the request hook did not see. On call types whose
    ``metadata`` is the client's, the proxy's bucket is ``litellm_metadata``: the other bucket
    is never read when the proxy's is there."""
    order = ("litellm_metadata", "metadata") if call_type in _CLIENT_METADATA else _BUCKETS
    meta: Mapping[str, Any] = next((data[k] for k in order if isinstance(data.get(k), Mapping)), {})
    return identity(
        user_id=meta.get("user_api_key_user_id"),
        team_id=meta.get("user_api_key_team_id"),
        key_alias=meta.get("user_api_key_alias"),
        api_key=meta.get("user_api_key_hash"),
    )


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


class _Stop(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


Stop = _Stop


@dataclass
class _Ctx:
    log: AuditLogger
    mw: AgentMiddleware
    guard: ToolGuard
    session: Session
    policy_name: str
