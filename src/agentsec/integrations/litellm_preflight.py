"""Refuse to start the LiteLLM proxy unless its config loads the agentsec guardrail.

LiteLLM skips a guardrail entry that fails its own validation (no ``mode``, for example) and
serves traffic without it. Run this first; it exits non-zero on any doubt::

    python -m agentsec.integrations.litellm_preflight --config config.yaml [litellm args...]

It finds the config as LiteLLM does (its own Click command, then ``CONFIG_FILE_PATH``) and
validates each entry with LiteLLM's own ``litellm_params`` parser, never LiteLLM's startup.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agentsec.integrations.litellm_policy import AgentsecConfigError, check_params, check_runtime
from agentsec.sandbox.policy import load_yaml_strict

GUARDRAIL = "agentsec.integrations.litellm.AgentsecGuardrail"


def check_config(path: str) -> int:
    """Raise AgentsecConfigError unless every agentsec guardrail entry in the LiteLLM config at
    ``path`` will load, and there is at least one. Returns how many there are."""
    try:
        config = load_yaml_strict(Path(path).read_bytes())
    except Exception as exc:  # noqa: BLE001 - never the YAML excerpt: it may hold a secret
        raise AgentsecConfigError(
            f"agentsec preflight: cannot read {path}: {type(exc).__name__}"
        ) from None
    if isinstance(config, dict) and "include" in config:
        # LiteLLM merges included files over this one (a null guardrails replaces the list).
        raise AgentsecConfigError("agentsec preflight: include is not checked; inline it")
    entries = config.get("guardrails") if isinstance(config, dict) else None
    ours: list[dict[str, Any]] = [
        e
        for e in entries or []
        if isinstance(e, dict)
        and isinstance(e.get("litellm_params"), dict)
        and e["litellm_params"].get("guardrail") == GUARDRAIL
    ]
    if not ours:
        raise AgentsecConfigError(f"agentsec preflight: no {GUARDRAIL} guardrail in {path}")
    # LiteLLM resolves os.environ/ references before it registers guardrails: a value checked
    # here as written may become another entry's id or name, or agentsec's class, at startup.
    named = [
        v
        for e in entries or []
        if isinstance(e, dict)
        for v in (
            e.get("guardrail_id"),
            e.get("guardrail_name"),
            (e.get("litellm_params") or {}).get("guardrail")
            if isinstance(e.get("litellm_params"), dict)
            else None,
        )
    ]
    if any(_env_ref(v) for v in (*named, *_strings(config.get("policies")))):
        raise AgentsecConfigError(
            "agentsec preflight: guardrail names, ids, classes and policies may not use os.environ/"
        )
    # LiteLLM keeps the first entry registered under an id and never builds a later one.
    for key in ("guardrail_id", "guardrail_name"):
        values = [e.get(key) for e in entries or [] if isinstance(e, dict) and e.get(key)]
        if any(values.count(e.get(key)) > 1 for e in ours if e.get(key)):
            raise AgentsecConfigError(f"agentsec preflight: another guardrail shares its {key}")
    # A policy pipeline step runs agentsec on a shallow copy (its top-level edits, tool removal
    # among them, are lost), and a policy may remove it; a client may name a policy in its body.
    names = {e.get("guardrail_name") for e in ours}
    if names & set(_strings(config.get("policies"))):
        raise AgentsecConfigError("agentsec preflight: LiteLLM policies may not name agentsec")
    _check_routes(config.get("general_settings"))
    for entry in ours:
        params = entry["litellm_params"]
        _litellm_accepts(entry)
        mode = params.get("mode")
        modes = {mode} if isinstance(mode, str) else set(mode) if isinstance(mode, list) else set()
        if not {"pre_call", "post_call"} <= modes:
            raise AgentsecConfigError(
                "agentsec preflight: mode must include pre_call and post_call"
            )
        if params.get("default_on") is not True:
            raise AgentsecConfigError("agentsec preflight: default_on must be true")
        check_params({k: v for k, v in params.items() if k.startswith("agentsec_")})
    return len(ours)


# Routes whose requests never reach the guardrail (docs/LITELLM.md, "Routes").
_UNGUARDED_ROUTES = (
    "/v1/assistants", "/assistants", "/v1/threads", "/threads", "/v1/rag", "/rag",
    "/queue/", "/v1/messages/count_tokens", "/v1/responses/input_tokens", "/utils/", "/mcp",
)  # fmt: skip


def _check_routes(settings: Any) -> None:
    """Secure by default: ``general_settings.allowed_routes`` must be set (other routes get
    403), and may not open a route the guardrail never sees."""
    routes = settings.get("allowed_routes") if isinstance(settings, dict) else None
    if not isinstance(routes, list) or not routes or not all(isinstance(r, str) for r in routes):
        raise AgentsecConfigError(
            "agentsec preflight: general_settings.allowed_routes is required: list the exact "
            "routes clients use (docs/LITELLM.md, Routes); others then get 403"
        )
    opened = sorted(r for r in routes if r.lower().startswith(_UNGUARDED_ROUTES))
    if opened:
        raise AgentsecConfigError(
            "agentsec preflight: allowed_routes opens routes the guardrail never sees: "
            + ", ".join(opened)
        )


def _env_ref(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("os.environ/")


def _strings(node: Any) -> list[str]:
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (*_strings(k), *_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in _strings(v)]
    return [node] if isinstance(node, str) else []


def _litellm_accepts(entry: dict[str, Any]) -> None:
    """Parse the entry as LiteLLM's ``initialize_guardrail`` does: an entry it rejects there is
    skipped and the proxy starts without it. Field names only: a value may be a secret."""
    from litellm.proxy.guardrails.guardrail_registry import parse_tolerant_litellm_params
    from litellm.types.guardrails import with_tolerated_stream_scope

    name = entry.get("guardrail_name")
    if not isinstance(name, str) or not name:
        raise AgentsecConfigError("agentsec preflight: guardrail_name is required")
    try:
        parse_tolerant_litellm_params(with_tolerated_stream_scope(entry["litellm_params"]), name)
    except (ValueError, TypeError) as exc:
        errors = getattr(exc, "errors", None)
        where = sorted({".".join(map(str, e["loc"])) for e in errors()}) if errors else []
        raise AgentsecConfigError(
            f"agentsec preflight: LiteLLM rejects litellm_params ({type(exc).__name__}"
            + (f": {', '.join(where)}" if where else "")
            + ") and would start without this guardrail"
        ) from None


def _config_path(argv: Sequence[str]) -> str:
    """The one config LiteLLM loads: ``CONFIG_FILE_PATH`` (only a .yaml/.yml file) wins at
    startup, else ``--config`` as LiteLLM's own Click command parses it (attached values, last
    occurrence). Both set to different files is ambiguous: refused."""
    from litellm.proxy.proxy_cli import run_server

    ctx = run_server.make_context("litellm", list(argv), resilient_parsing=True)
    flag = ctx.params.get("config")
    env = os.environ.get("CONFIG_FILE_PATH")
    if env is not None:  # LiteLLM's own test: an empty value still hides --config
        if not os.path.isfile(env) or not env.lower().endswith((".yaml", ".yml")):
            raise AgentsecConfigError("agentsec preflight: LiteLLM loads no CONFIG_FILE_PATH")
        if flag and os.path.realpath(flag) != os.path.realpath(env):
            raise AgentsecConfigError(
                "agentsec preflight: CONFIG_FILE_PATH and --config name different files"
            )
        return env
    if not flag:
        raise AgentsecConfigError("agentsec preflight: no --config given")
    return str(flag)


def check_litellm() -> None:
    """The guardrail's own startup refusals, before the proxy starts: an untested LiteLLM
    version, or LiteLLM's Rust gateway (``LITELLM_RUST_FIRST``)."""
    from litellm._version import version

    check_runtime(version, os.environ)


def main(argv: Sequence[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        check_litellm()
        if os.environ.get("LITELLM_CONFIG_BUCKET_NAME"):
            raise AgentsecConfigError("agentsec preflight: a config from a bucket is not checked")
        check_config(_config_path(argv))
    except AgentsecConfigError as exc:
        print(f"AgentsecConfigError: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
