"""Glue for the two common tool-calling wire formats.

Both helpers are duck-typed on plain dicts, so they work with the raw API
responses and add no SDK dependency. They implement the loop body of "model
asked for tools -> run them -> hand results back", with the guard in the middle.

Each has a sync form and an ``arun_*`` async form. The async forms run the calls
of one model turn **one after another, in the order the model gave them**, so
their audit trail and taint effects match the sync forms exactly. If you want
concurrency, call :meth:`ToolGuard.aexecute` yourself.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable, Iterator, Mapping
from typing import Any

from agentsec import metrics
from agentsec.middleware.redact import redact_text
from agentsec.sandbox.guard import (
    _CALL_ID,
    _NO_FUNCTION,
    _NOT_OBJECT,
    Decision,
    Session,
    ToolDenied,
    ToolGuard,
    Verdict,
    _ConvertedArgs,
    _scope,
)
from agentsec.types import ToolCall

ToolRegistry = Mapping[str, Callable[..., Any]]


def _to_text(result: Any) -> str:
    return result if isinstance(result, str) else json.dumps(result, default=str)


def _refusal(exc: ToolDenied) -> tuple[str, bool]:
    return f"Tool call refused by security policy: {exc.decision.message()}", True


def _failure(exc: Exception) -> tuple[str, bool]:
    # The model (and so anything that can steer it) reads this text: an exception message
    # can carry connection strings, tokens or internal paths. Redact and bound it.
    try:
        text = str(exc)
    except Exception:  # noqa: BLE001 - a __str__ that raises must not crash the agent loop
        text = "(message could not be read)"
    detail, _ = redact_text(text)
    return f"Tool raised {type(exc).__name__}: {detail[:300]}", True


def _unregistered(decision: Decision) -> tuple[str, bool]:
    missing = "no implementation registered"
    reason = missing if decision.allowed or missing in decision.reasons else decision.message()
    return f"Tool call refused: {reason}", True


def _tool_name(value: Any) -> str:
    # A missing or non-string name (a JSON list, say) would raise in registry lookup and crash
    # the agent loop. "" is refused as malformed (see _malformed).
    return value if isinstance(value, str) else ""


_NO_NAME = "tool name must be a non-empty string"


def _as_object(guard: ToolGuard, registry: ToolRegistry, call: ToolCall) -> ToolCall:
    """``profile: monitor`` never blocks, so arguments ``dict()`` accepts (``""``, ``[]``, pairs)
    become the object the tool gets, which the guard's data-flow checks can read. The guard still
    records the call as malformed. Any other ``call`` is returned as it is."""
    if (
        isinstance(call.arguments, Mapping)
        or not guard.policy.monitor
        or call.name not in guard.policy.tools
        or registry.get(call.name) is None
    ):
        return call
    try:
        arguments = _ConvertedArgs(call.arguments)
    except Exception:  # noqa: BLE001 - not JSON but an object whose iteration raises: refused
        return call
    if not all(isinstance(key, str) for key in arguments):
        return call
    return ToolCall(name=call.name, arguments=arguments, id=call.id)


def _malformed(registry: ToolRegistry, call: ToolCall) -> str | None:
    """Why ``call`` cannot run whatever the policy says, or ``None``."""
    if not isinstance(call.arguments, Mapping):
        return _NOT_OBJECT
    return _NO_NAME if not call.name and call.name not in registry else None


def _refuse(guard: ToolGuard, session: Session, call: ToolCall, reason: str) -> Decision:
    """Record a malformed call, which never runs, as one ``block`` decision.

    The guard is not asked: under ``profile: monitor`` it would record the call as let through.
    There is no ``tool_request`` either, as ``policy-replay`` would judge it as a real call; the
    decision carries the arguments instead.
    """
    session = session or guard.default_session
    decision = Decision(Verdict.DENY, call.name, (reason,))
    metrics.record_decision("toolguard", decision.action, decision.reason_code, 0.0)
    if guard.audit is None:
        return decision
    fields = {"action": decision.action, "reason_code": decision.reason_code}
    with _scope(_CALL_ID, uuid.uuid4().hex):  # not the id of a call whose approver runs this one
        guard._audit(
            "tool_decision",
            session,
            fields,
            tool=call.name,
            verdict=decision.verdict.value,
            reasons=[reason],
            arguments=guard.logged_arguments(call),
            **fields,
        )
    return decision


def _run(
    guard: ToolGuard,
    session: Session,
    registry: ToolRegistry,
    call: ToolCall,
) -> tuple[str, bool]:
    """Return ``(content, is_error)``. Denials become error text the model can read."""
    session = session or guard.default_session
    call = _as_object(guard, registry, call)
    why = _malformed(registry, call)
    fn = registry.get(call.name)
    if fn is None:
        if why is not None:
            return _refusal(ToolDenied(_refuse(guard, session, call, why)))
        # Still authorize so unknown tools are audited and denied by policy.
        with _scope(_NO_FUNCTION, (guard, session, call)):
            return _unregistered(guard.authorize(call, session))
    try:
        if why is not None:
            raise ToolDenied(_refuse(guard, session, call, why))
        return _to_text(guard.execute(call, fn, session)), False
    except ToolDenied as exc:
        return _refusal(exc)
    except Exception as exc:  # noqa: BLE001 - tool failures are reported to the model, not raised
        return _failure(exc)


async def _arun(
    guard: ToolGuard,
    session: Session,
    registry: ToolRegistry,
    call: ToolCall,
) -> tuple[str, bool]:
    """Async form of :func:`_run`."""
    session = session or guard.default_session
    call = _as_object(guard, registry, call)
    why = _malformed(registry, call)
    fn = registry.get(call.name)
    if fn is None:
        if why is not None:
            return _refusal(ToolDenied(await asyncio.to_thread(_refuse, guard, session, call, why)))
        with _scope(_NO_FUNCTION, (guard, session, call)):
            return _unregistered(await guard.aauthorize(call, session))
    try:
        if why is not None:
            raise ToolDenied(await asyncio.to_thread(_refuse, guard, session, call, why))
        return _to_text(await guard.aexecute(call, fn, session)), False
    except ToolDenied as exc:
        return _refusal(exc)
    except Exception as exc:  # noqa: BLE001 - tool failures are reported to the model, not raised
        return _failure(exc)


def _dict_entries(
    guard: ToolGuard, session: Session, entries: list[dict[str, Any]]
) -> Iterator[dict[str, Any]]:
    """Yield the well-formed entries; audit each non-dict one as a denial and drop it."""
    for entry in entries:
        if isinstance(entry, dict):
            yield entry
        else:
            # .get() would raise and crash the agent loop. The entry has no id, and a result
            # with an empty call id would be rejected, so none is made.
            _refuse(guard, session, ToolCall(name="", arguments={}, id=""), _NO_NAME)


# ------------------------------------------------------------------------ Anthropic


# Blocks the model writes itself. Anything else (web_search_tool_result, web_fetch_tool_result,
# mcp_tool_result, code execution results, server_tool_use, a type added later) is, or reports,
# a server-run tool's output, so it taints the session: fail closed on types we do not know.
_MODEL_BLOCKS = frozenset({"text", "thinking", "redacted_thinking", "tool_use"})


def _anthropic_calls(
    guard: ToolGuard, session: Session, content_blocks: list[dict[str, Any]]
) -> Iterator[ToolCall]:
    entries = list(content_blocks)
    # An SDK object (not a dict) next to dict tool_use blocks is dropped below unread: it may be
    # a server tool result, so it taints like an unknown block type.
    if any(not isinstance(entry, dict) for entry in entries):
        session.mark_untrusted("anthropic:non-dict block")
    blocks = list(_dict_entries(guard, session, entries))
    # Taint before any tool_use runs: a search result after the tool_use still came first.
    for block in blocks:
        kind = block.get("type")
        if not (isinstance(kind, str) and kind in _MODEL_BLOCKS):
            source = f"anthropic:{kind if isinstance(kind, str) else 'unknown'}"
            session.mark_untrusted(source)
            guard._audit("untrusted_input", session, source=source, content=block)
    for block in blocks:
        if block.get("type") != "tool_use":
            continue
        raw_input: Any = block.get("input")
        # dict() on a malformed (non-object) input would raise and crash the whole agent loop.
        # Pass it through instead: _run refuses non-object arguments and audits the attempt.
        arguments: Any = dict(raw_input) if isinstance(raw_input, dict) else raw_input
        yield ToolCall(
            name=_tool_name(block.get("name")),
            arguments={} if arguments is None else arguments,
            id=block.get("id", ""),
        )


def _anthropic_result(call: ToolCall, content: str, is_error: bool) -> dict[str, Any]:
    item: dict[str, Any] = {"type": "tool_result", "tool_use_id": call.id, "content": content}
    if is_error:
        item["is_error"] = True
    return item


def run_anthropic_tool_uses(
    guard: ToolGuard,
    session: Session,
    content_blocks: list[dict[str, Any]],
    registry: ToolRegistry,
) -> list[dict[str, Any]]:
    """Turn ``tool_use`` content blocks into ``tool_result`` blocks for the next user turn.

    Pass the whole assistant ``content``: any block other than ``text``, ``thinking``,
    ``redacted_thinking`` and ``tool_use`` (server tool results such as web search, web fetch
    and MCP connector output) taints the session and is audited before any tool runs."""
    return [
        _anthropic_result(call, *_run(guard, session, registry, call))
        for call in _anthropic_calls(guard, session, content_blocks)
    ]


async def arun_anthropic_tool_uses(
    guard: ToolGuard,
    session: Session,
    content_blocks: list[dict[str, Any]],
    registry: ToolRegistry,
) -> list[dict[str, Any]]:
    """Async :func:`run_anthropic_tool_uses`. Registry functions may be sync or ``async def``."""
    results: list[dict[str, Any]] = []
    for call in _anthropic_calls(guard, session, content_blocks):
        results.append(_anthropic_result(call, *await _arun(guard, session, registry, call)))
    return results


# --------------------------------------------------------------------------- OpenAI


def parse_openai_tool_call(tc: dict[str, Any]) -> tuple[ToolCall, str | None]:
    """Parse one ``tool_calls`` entry. The second item is a refusal message, or ``None``."""
    if not isinstance(tc, dict):
        tc = {}  # direct callers only (run_* drop these first): no name, so the guard denies
    fn = tc.get("function")
    if not isinstance(fn, dict):
        fn = {}
    raw = fn.get("arguments") or "{}"
    refusal = None
    try:
        args: Any = json.loads(raw)
    # TypeError: arguments was not a string. ValueError: invalid JSON (JSONDecodeError) or an
    # integer past the digit limit. RecursionError: deep nesting. All are model-supplied.
    except (ValueError, TypeError, RecursionError):
        args = raw
        refusal = "Tool call refused: arguments were not valid JSON"
    if refusal is None and not isinstance(args, dict):
        refusal = "Tool call refused: arguments must be a JSON object"
    # Keep a malformed value as-is (like the Anthropic path) so the audit log can show it.
    call = ToolCall(name=_tool_name(fn.get("name")), arguments=args, id=tc.get("id", ""))
    return call, refusal


def _openai_message(call: ToolCall, content: str) -> dict[str, Any]:
    return {"role": "tool", "tool_call_id": call.id, "content": content}


def run_openai_tool_calls(
    guard: ToolGuard,
    session: Session,
    tool_calls: list[dict[str, Any]],
    registry: ToolRegistry,
) -> list[dict[str, Any]]:
    """Turn chat-completions ``tool_calls`` into ``role: tool`` messages.

    Only ``tool_calls`` reach this helper. If the model searched the web itself (a search
    model, ``web_search_options``, ``url_citation`` annotations on the message), call
    ``session.mark_untrusted("openai:web_search")`` before running the calls."""
    messages: list[dict[str, Any]] = []
    for tc in _dict_entries(guard, session, tool_calls):
        call, refusal = parse_openai_tool_call(tc)
        if refusal is not None:
            _refuse(guard, session, call, _NOT_OBJECT)
            content = refusal
        else:
            content = _run(guard, session, registry, call)[0]
        messages.append(_openai_message(call, content))
    return messages


async def arun_openai_tool_calls(
    guard: ToolGuard,
    session: Session,
    tool_calls: list[dict[str, Any]],
    registry: ToolRegistry,
) -> list[dict[str, Any]]:
    """Async :func:`run_openai_tool_calls`. Registry functions may be sync or ``async def``."""
    messages: list[dict[str, Any]] = []
    for tc in _dict_entries(guard, session, tool_calls):
        call, refusal = parse_openai_tool_call(tc)
        if refusal is not None:
            await asyncio.to_thread(_refuse, guard, session, call, _NOT_OBJECT)
            content = refusal
        else:
            content = (await _arun(guard, session, registry, call))[0]
        messages.append(_openai_message(call, content))
    return messages


__all__ = [
    "ToolRegistry",
    "arun_anthropic_tool_uses",
    "arun_openai_tool_calls",
    "parse_openai_tool_call",
    "run_anthropic_tool_uses",
    "run_openai_tool_calls",
]
