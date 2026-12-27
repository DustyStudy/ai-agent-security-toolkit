"""The start-up checks of ``agentsec serve --check``."""

from __future__ import annotations

import os

from agentsec import profiles
from agentsec.gateway.config import (
    ConfigError,
    GatewayConfig,
)
from agentsec.gateway.identity import check_identity
from agentsec.gateway.policyset import PolicySet
from agentsec.middleware import audit as _ev


def monitor_modes(policies: PolicySet) -> list[str]:
    """What the monitor gate reads: each group's mode, and ``monitor`` for each group whose tool
    policy runs under the monitor profile (ToolGuard then allows every call)."""
    groups = policies.groups
    return [g.mode for g in groups] + ["monitor" for g in groups if g.policy.monitor]


def check_startup(config: GatewayConfig) -> None:
    """The start-up checks :class:`Gateway` makes, without opening the audit file or connecting
    to Redis, for ``agentsec serve --check``: the header secret, the Redis URL, the audit chain
    key (``AGENTSEC_AUDIT_KEY``; a ``kms:`` key is fetched), the audit file's size limits and the
    anchoring variables.
    ConfigError for any that ``serve`` would refuse."""
    from agentsec.middleware.anchor import anchoring_from_env, load_chain_key

    check_identity(config)
    try:
        profiles.require_allowed(
            config.profile, modes=monitor_modes(config.policies), component="gateway"
        )
    except profiles.MonitorNotAllowed as e:
        raise ConfigError(str(e)) from None
    if config.shared_state is not None:
        config.shared_state.url()
    try:
        spec = os.environ.get("AGENTSEC_AUDIT_KEY") or ""
        key = None if spec.lower() == "none" else load_chain_key(spec)  # "": the default key
        if key is not None and len(key) < _ev.MIN_CHAIN_KEY_BYTES:
            raise ValueError(f"chain_key must be at least {_ev.MIN_CHAIN_KEY_BYTES} bytes")
        _ev.size_limits(config.audit_max_bytes, config.audit_max_total_bytes)
        anchoring_from_env()
    except (ValueError, OSError, ImportError) as e:
        raise ConfigError(f"audit ({config.audit_file}): {e}") from None
