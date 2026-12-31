"""What the gateway enforces for one request: the policy of the first group that matches."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from agentsec import profiles
from agentsec.middleware.dlp import CATEGORY_OF, DEFAULT_DLP, DlpPolicy
from agentsec.middleware.validators import (
    ACTIVE_CONTENT,
    MARKDOWN_RENDERERS,
    DlpValidator,
    OutputGuard,
    OutputValidator,
    ProtectedStringValidator,
    SecretLeakValidator,
)
from agentsec.sandbox.policy import Policy, load_yaml_strict

ANY_GROUP = "*"


def default_mode(profile: str) -> str:
    """A policy group's ``mode`` when config leaves it out: ``monitor`` under that profile."""
    return "enforce" if profiles.enforcing(profile) else "monitor"


def enforced_profile(profile: str, mode: str) -> str:
    """The profile a group's checks take: ``profile``, but ``balanced`` where ``mode: enforce``
    (always explicit under the monitor profile) wins over ``monitor``."""
    if mode == "enforce" and not profiles.enforcing(profile):
        return profiles.DEFAULT
    return profile


def tool_policy(raw: bytes | str, profile: str) -> Policy:
    """A tool policy YAML file, with ``profile`` filled in when the file names none, so the
    profile's argument checks, budgets and approval timeout apply (an explicit key wins)."""
    from agentsec.policy import load_policy

    data = load_yaml_strict(raw)
    if not isinstance(data, dict):
        return Policy.from_dict(data)  # its own "must be a mapping" error, as before
    return load_policy(data, profile=profile)


def mcp_tool_policy(raw: bytes | str, policy: Policy, profile: str) -> Policy | None:
    """The enforcing copy of a monitor-profile ``policy`` for ``/mcp``, where the gateway itself
    would run a call the policy refuses. None when ``policy`` enforces already.

    Loaded again, not copied: the monitor profile filled in the ``strict`` limits."""
    if not policy.monitor:
        return None
    from agentsec.policy import load_policy

    return load_policy({**load_yaml_strict(raw), "profile": enforced_profile(profile, "enforce")})


STREAM_MODES = {"buffer", "holdback"}
HOLDBACK_MIN, HOLDBACK_MAX = 32, 8192


@dataclass(frozen=True)
class GroupPolicy:
    group: str  # a group name, or "*" for every authenticated user
    policy: Policy
    mode: str  # enforce | monitor
    models: frozenset[str] | None  # upstream names this group may use; None: all of them
    output_guard: OutputGuard
    argument_guard: OutputGuard
    block_on_injection: bool
    spotlight_tool_results: bool
    reject_assistant_prefill: bool = True  # a last message from the assistant: 400
    stream_mode: str = "buffer"  # holdback: stream text that is held_chars behind and checked
    holdback_chars: int = 256
    mcp: frozenset[str] | None = frozenset()  # MCP upstreams this group may reach; None: all
    dlp: DlpPolicy = DEFAULT_DLP  # credentials, NHI and PII: answers here, arguments in ToolGuard
    # MCP tool results: DLP on the tool_results surface, and protected strings.
    result_guard: OutputGuard = field(
        default_factory=lambda: OutputGuard([DlpValidator(DEFAULT_DLP, "tool_results")])
    )
    # What /mcp calls are checked under when ``policy`` runs under the monitor profile.
    mcp_policy: Policy | None = None


def stream_settings(output: dict[str, Any], where: str) -> tuple[str, int]:
    """``stream_mode`` and ``holdback_chars`` from an ``output`` section. Raises ValueError."""
    mode = output.get("stream_mode", "buffer")
    if not isinstance(mode, str) or mode not in STREAM_MODES:
        raise ValueError(f"{where}.stream_mode must be 'buffer' or 'holdback'")
    chars = output.get("holdback_chars", 256)
    if (
        not isinstance(chars, int)
        or isinstance(chars, bool)
        or not HOLDBACK_MIN <= chars <= HOLDBACK_MAX
    ):
        raise ValueError(
            f"{where}.holdback_chars must be an integer from {HOLDBACK_MIN} to {HOLDBACK_MAX}"
        )
    return mode, chars


def group_policy(
    group: str,
    policy: Policy,
    *,
    mode: str = "enforce",
    models: Iterable[str] | None = None,
    allowed_hosts: Iterable[str] = (),
    protected: Iterable[str] = (),
    block_on_injection: bool = True,
    spotlight_tool_results: bool = False,
    reject_assistant_prefill: bool = True,
    stream_mode: str = "buffer",
    holdback_chars: int = 256,
    mcp: Iterable[str] | None = (),
    dlp: DlpPolicy = DEFAULT_DLP,
    active_content: str = "block",
    markdown_renderer: str = "commonmark",
    profile: str | None = None,
    mcp_policy: Policy | None = None,
) -> GroupPolicy:
    """``profile``: the gateway's resolved profile (None: the environment's, else balanced)."""
    protected = tuple(protected)
    if not isinstance(active_content, str) or active_content not in ACTIVE_CONTENT:
        raise ValueError(f"output.active_content must be one of {', '.join(ACTIVE_CONTENT)}")
    if not isinstance(markdown_renderer, str) or markdown_renderer not in MARKDOWN_RENDERERS:
        raise ValueError(f"output.markdown_renderer must be one of {', '.join(MARKDOWN_RENDERERS)}")
    # An address can be 254 characters, a credential rule reads up to ~470 characters of
    # context before its value (the window keeps 2 * hold of it), and a custom detector's
    # longest match is unknown: a shorter window could release a value before it matches.
    # The other PII kinds fit in the 32-character minimum.
    long_kinds = (
        "email",
        *dlp.custom_categories,
        *(k for k in CATEGORY_OF if dlp.category(k) != "pii"),
    )
    if (
        stream_mode == "holdback"
        and holdback_chars < 256
        and any(dlp.mode(k, "output") != "monitor" for k in long_kinds)
    ):
        raise ValueError(
            "holdback_chars must be at least 256 when email, a credentials or nhi kind (redacted "
            "by default) or a custom detector is redacted or blocked in answers"
        )
    # Protected strings are always blocked in answers; a shorter window releases their start.
    # Sized by the matched (folded, decomposed) form too: "é" can stream as "e" + U+0301.
    longest = max(
        (max(len(p), len(ProtectedStringValidator._norm(p)[0])) for p in protected), default=0
    )
    if stream_mode == "holdback" and longest and holdback_chars < max(256, longest):
        raise ValueError(
            f"holdback_chars must be at least {max(256, longest)} when protected strings are "
            f"set (at least 256 and the longest protected string, {longest} characters)"
        )
    # Tool arguments: secrets and protected strings only. PII and links are normal in
    # arguments (an email address for send_email); the policy's argument rules cover those.
    arg_validators: list[OutputValidator] = [SecretLeakValidator()]
    result_validators: list[OutputValidator] = [DlpValidator(dlp, "tool_results")]
    if protected:
        arg_validators.append(ProtectedStringValidator(protected))
        result_validators.append(ProtectedStringValidator(protected))
    return GroupPolicy(
        group=group,
        policy=policy,
        mode=mode,
        models=None if models is None else frozenset(models),
        output_guard=OutputGuard.default(
            allowed_hosts=tuple(allowed_hosts),
            protected=protected,
            dlp=dlp,
            active_content=ACTIVE_CONTENT[active_content],
            markdown_renderer=markdown_renderer,
            # ``mode`` decides what is delivered. Left out, the guard would read the environment's
            # profile again, and AGENTSEC_PROFILE=monitor would switch off an enforcing group.
            report_only=False,
            profile=enforced_profile(profiles.resolve(profile), mode),
        ),
        argument_guard=OutputGuard(arg_validators),
        block_on_injection=block_on_injection,
        spotlight_tool_results=spotlight_tool_results,
        reject_assistant_prefill=reject_assistant_prefill,
        stream_mode=stream_mode,
        holdback_chars=holdback_chars,
        mcp=None if mcp is None else frozenset(mcp),
        dlp=dlp,
        result_guard=OutputGuard(result_validators),
        mcp_policy=mcp_policy,
    )


@dataclass(frozen=True)
class PolicySet:
    """Immutable, so a reload swaps one reference and in-flight requests keep their revision."""

    revision: str  # recorded as policy_rev on every request
    groups: tuple[GroupPolicy, ...]
    expires: datetime | None = None
    numeric_revision: int | None = None  # bundles only: refuses rollbacks on reload
    # MCP upstream name -> {namespaced tool: fingerprint}. An upstream with pins only offers
    # tools whose definition matches its pin; without pins, the gateway pins each tool on first use.
    mcp_pins: Mapping[str, Mapping[str, str]] = field(default_factory=dict)

    @property
    def monitor_groups(self) -> list[str]:
        """Groups with ``mode: monitor``, or whose tool policy runs under the monitor profile
        (ToolGuard then allows every call outside ``/mcp``; the other checks follow ``mode``)."""
        return [g.group for g in self.groups if g.mode == "monitor" or g.policy.monitor]

    def resolve(self, user_groups: Iterable[str]) -> GroupPolicy | None:
        """First entry that names one of the user's groups, or "*". None means 403."""
        mine = set(user_groups)
        for entry in self.groups:
            if entry.group == ANY_GROUP or entry.group in mine:
                return entry
        return None
