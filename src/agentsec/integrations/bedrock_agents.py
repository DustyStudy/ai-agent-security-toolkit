"""Guard an Amazon Bedrock Agents action group Lambda with a :class:`~agentsec.sandbox.ToolGuard`.

Decorate the action group's Lambda handler. Each invocation is checked by the guard (allowlist,
argument checks, limits, approval, taint, audit) before your handler runs; a refused call
returns a ``REPROMPT`` (function details) or HTTP 403 (OpenAPI schema) response that tells the
agent why, and your handler never runs::

    from agentsec.integrations.bedrock_agents import guard_action_group

    @guard_action_group(guard, session_for=load_session)
    def handler(event, context):
        ...

Policy tool names: ``"<actionGroup>.<function>"`` for function-details action groups,
``"<actionGroup>.<METHOD> <apiPath>"`` (``"orders.POST /orders"``) for OpenAPI ones; pass
``name=`` to choose your own. Arguments are the event's ``parameters`` and JSON
``requestBody`` properties, as the strings Bedrock sends. A body in any other media type is
refused, since the guard could not check it.

``session_for(event) -> Session`` is required. Each Lambda invocation is a separate process
moment, often in a different container or a different action group's Lambda, so taint from one
tool (a web fetch) only stops a later side-effecting tool if the session lives somewhere all of
them share: a store keyed by the event's ``sessionId``. :func:`agentsec.flow.handoff.shared_session`
is that session::

    store = open_store("redis://cache:6379/0", "flow")
    session_for = lambda event: shared_session(store, event["sessionId"])

``sessionId`` is chosen by whoever calls ``InvokeAgent``. Key on it only when your server
issued it (generated and stored server side, never taken from the end user's request): a
client that picks a fresh ``sessionId`` gets a fresh, untainted session.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

from agentsec.integrations import refusal
from agentsec.sandbox.guard import Session, ToolDenied, ToolGuard
from agentsec.types import ToolCall

__all__ = ["guard_action_group"]


def _body_props(event: dict[str, Any]) -> list[dict[str, Any]]:
    content = (event.get("requestBody") or {}).get("content") or {}
    if set(content) - {"application/json"}:
        raise ValueError(f"request body media types {sorted(content)} are not checked")
    return (content.get("application/json") or {}).get("properties") or []


def _arguments(event: dict[str, Any]) -> dict[str, Any]:
    args: dict[str, Any] = {}
    for p in [*(event.get("parameters") or []), *_body_props(event)]:
        if p["name"] in args:
            raise ValueError(f"argument {p['name']!r} given twice")
        args[p["name"]] = p.get("value")
    return args


def _with_arguments(event: dict[str, Any], arguments: dict[str, Any]) -> dict[str, Any]:
    event = copy.deepcopy(event)
    for p in [*(event.get("parameters") or []), *_body_props(event)]:
        p["value"] = arguments[p["name"]]
    return event


def _default_name(event: dict[str, Any]) -> str:
    group = event.get("actionGroup", "")
    if event.get("function"):
        return f"{group}.{event['function']}"
    return f"{group}.{event.get('httpMethod', '')} {event.get('apiPath', '')}"


def _refused(event: dict[str, Any], message: str) -> dict[str, Any]:
    response: dict[str, Any] = {"actionGroup": event.get("actionGroup")}
    if event.get("function"):
        response["function"] = event["function"]
        response["functionResponse"] = {
            "responseState": "REPROMPT",
            "responseBody": {"TEXT": {"body": message}},
        }
    else:
        response.update(
            apiPath=event.get("apiPath"),
            httpMethod=event.get("httpMethod"),
            httpStatusCode=403,
            responseBody={"application/json": {"body": json.dumps({"error": message})}},
        )
    return {
        "messageVersion": "1.0",
        "response": response,
        "sessionAttributes": event.get("sessionAttributes") or {},
        "promptSessionAttributes": event.get("promptSessionAttributes") or {},
    }


def guard_action_group(
    guard: ToolGuard,
    *,
    session_for: Callable[[dict[str, Any]], Session],
    name: Callable[[dict[str, Any]], str] = _default_name,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator for an action group Lambda handler ``handler(event, context)``."""

    def decorate(handler: Callable[..., Any]) -> Callable[..., Any]:
        def wrapped(event: dict[str, Any], context: Any) -> Any:
            try:
                arguments = _arguments(event)
            except (KeyError, TypeError, ValueError) as exc:
                return _refused(event, f"Tool call refused: unreadable arguments ({exc})")

            def run(**allowed: Any) -> Any:
                return handler(_with_arguments(event, allowed), context)

            try:
                return guard.execute(ToolCall(name(event), arguments), run, session_for(event))
            except ToolDenied as exc:
                return _refused(event, refusal(exc))

        return wrapped

    return decorate
