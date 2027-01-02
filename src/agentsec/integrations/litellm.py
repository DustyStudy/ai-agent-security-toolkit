"""agentsec as a LiteLLM proxy guardrail. Usage and limits: docs/LITELLM.md.

Glue only: the checks live in :mod:`agentsec.integrations.litellm_policy`. This module uses
LiteLLM's public guardrail API (``CustomGuardrail`` and its native pre-call, post-call and
stream hooks) and never its unified ``apply_guardrail`` translation, so the checks see the
whole request body and the whole answer. Tested with LiteLLM 1.113.7.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import json
import os
import re
import threading
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Collection, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from types import MappingProxyType
from typing import Any, TypeVar

try:
    import httpx
    import litellm
    from fastapi import HTTPException
    from litellm.integrations.custom_guardrail import CustomGuardrail
    from litellm.litellm_core_utils.add_retry_fallback_headers import get_hidden_params_dict
    from pydantic import BaseModel
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "agentsec.integrations.litellm needs the LiteLLM proxy: "
        'pip install "ai-agent-security-toolkit[litellm]"'
    ) from exc

from agentsec.integrations import litellm_gate
from agentsec.integrations.litellm_policy import (
    CALLER,
    CANCEL,
    TAINT_KEY,
    AgentsecConfigError,
    Blocked,
    Checker,
    PluginConfig,
    apply_edits,
    identity,
    operator_maps,
    remember,
)
from agentsec.integrations.litellm_policy import (
    Mark as _Mark,
)
from agentsec.integrations.litellm_policy import (
    mark as _mark,
)
from agentsec.integrations.litellm_rag import fence_retrieved, retrieval_taint, uses_vector_store
from agentsec.middleware import redact as redact_rules
from agentsec.types import decided

try:  # core metrics (agentsec >= 1.0); an older core runs without them
    from agentsec import metrics
except ImportError:  # pragma: no cover
    metrics = None  # type: ignore[assignment,unused-ignore]

__all__ = ["AgentsecConfigError", "AgentsecGuardrail"]

T = TypeVar("T")

# LiteLLM params that would hide content from the guardrail or discard what it returns.
_WEAKENING = (
    "mask_request_content",
    "mask_response_content",
    "skip_system_message_in_guardrail",
    "skip_tool_message_in_guardrail",
    "scan_only_tool_results",
    "scan_tool_calls_as_text",
    "scan_tool_descriptions_as_text",
    "disable_exception_on_block",
    "run_in_parallel",  # its returned data is discarded
    "scan_raw_request",  # same
    "only_scan_new_messages",
    "experimental_use_latest_role_message_only",
)
_REQUIRED_HOOKS = {"pre_call", "post_call"}
# Concurrent checks per guardrail: its own threads, so abandoned checks never queue other work.
_WORKERS = min(32, (os.cpu_count() or 1) + 4)
_ERROR_WRITERS = 4  # error records written at once, each in its own short-lived thread
_INTERNAL = {"error": "agentsec: policy check failed [agentsec:internal_error]"}
# Error fields LiteLLM may build the client's error from, besides str(exception).
_ERROR_CODES = ("code", "openai_code")
_ERROR_FIELDS = (
    "message",
    "detail",
    "body",
    "provider_error_body",  # relayed when `body` is unset (401, 403, 404, 502, 503)
    "provider_specific_fields",
    "param",
    "type",
    *_ERROR_CODES,
)
_HTTP_STATUS = re.compile(r"[1-5][0-9]{2}")


class ChecksBusy(RuntimeError):
    """Every check thread is busy (timed-out checks still finishing): refused, not queued."""


def _hooks(value: Any) -> set[str]:
    value = [value] if isinstance(value, str) else value
    return {str(getattr(h, "value", h)) for h in value} if isinstance(value, list) else set()


def _refuse_weakening(kwargs: dict[str, Any]) -> None:
    if not _REQUIRED_HOOKS <= _hooks(kwargs.get("event_hook")):
        raise AgentsecConfigError("agentsec: mode must include pre_call and post_call")
    if kwargs.get("default_on") is not True:
        raise AgentsecConfigError("agentsec: default_on must be true")
    for key, value in kwargs.items():
        if key.startswith("streaming_") or (key in _WEAKENING and value):
            raise AgentsecConfigError(f"agentsec: {key} would weaken the guardrail; remove it")


def _pinned_off(name: str) -> property:
    # LiteLLM sets these after __init__ (None when unset, which defers to a global setting).
    # A RuntimeError there aborts startup; LiteLLM's own ValueError would drop the guardrail.
    def setter(self: Any, value: Any) -> None:
        if value:
            raise AgentsecConfigError(f"agentsec: {name} would weaken the guardrail; remove it")

    return property(lambda self: False, setter)


def _who(user_api_key_dict: Any) -> dict[str, Any]:
    """Identity from the proxy's authenticated key object only, never from the request body."""

    def get(name: str) -> Any:
        value = getattr(user_api_key_dict, name, None)
        return getattr(value, "value", value)  # user_role is an enum

    names = ("user_id", "team_id", "key_alias", "api_key", "end_user_id", "user_role")
    return identity(**{n: get(n) for n in names})


def _pipelined(data: Any, name: Any) -> bool:
    """Whether a LiteLLM policy pipeline runs this guardrail (any doubt counts as yes)."""
    for key in ("metadata", "litellm_metadata"):
        bucket = data.get(key)
        managed = bucket.get("_pipeline_managed_guardrails") if isinstance(bucket, dict) else None
        if managed is not None and (not isinstance(managed, Collection) or name in managed):
            return True
    return False


def _plain(value: Any) -> Any:
    """A JSON-like copy of an answer (LiteLLM's pydantic objects, or dicts holding them).
    TypeError for any other object: its repr() can hide what the client would be sent."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(v) for v in value]
    if value is None or isinstance(value, str | int | float | bool):
        return value
    raise TypeError(f"unreadable {type(value).__name__} in an answer")


def _view(item: Any) -> Any:
    """A stream item as the engine reads it: bytes for SSE, a dict otherwise, None if unknown."""
    try:
        if isinstance(item, bytes | bytearray):
            return bytes(item)
        if isinstance(item, str):
            return item.encode("utf-8")
        if isinstance(item, BaseModel | dict):
            return _plain(item)
    except Exception:  # noqa: BLE001 - an item that cannot be read is blocked by the engine
        return None
    return None


def _error_headers(exc: Any) -> list[tuple[Any, str, Any]]:
    """(owner, attribute, map) of every header map LiteLLM may build the client's error from:
    it takes the first one that is not empty."""
    response = getattr(exc, "response", None)
    slots = ((exc, "headers"), (response, "headers"), (exc, "litellm_response_headers"))
    return [(owner, name, m) for owner, name in slots if (m := getattr(owner, name, None))]


def _drop_error_headers(exc: Any) -> None:
    for owner, name, _ in _error_headers(exc):
        setattr(owner, name, httpx.Headers())


async def _items(response: Any) -> AsyncGenerator[Any, None]:
    if hasattr(response, "__aiter__"):
        async for item in response:
            yield item
    else:  # not a stream after all (LiteLLM fallback): one item, checked as unreadable
        yield response


def _chars(node: Any) -> int:
    """Characters in every string under ``node``, dict keys too: about what a check reads."""
    total, stack, seen = 0, [node], set()
    while stack:
        n = stack.pop()
        if isinstance(n, str):
            total += len(n)
        elif isinstance(n, Mapping | list | tuple) and id(n) not in seen:
            seen.add(id(n))
            stack.extend([*n.keys(), *n.values()] if isinstance(n, Mapping) else n)
    return total


def _split_finding(
    check: Callable[..., Any], whole: dict[str, Any], joined: str, who: dict[str, Any]
) -> bool:
    """True when the joined kept chunks still need an edit after each chunk is redacted on its
    own: a value split across chunks. The chunks are read from the filtered search results
    (enforce mode leaves only the kept ones there); ones that do not rebuild ``joined`` count."""
    call = whole.get("litellm_logging_obj")
    details = getattr(call, "model_call_details", None)
    stores = details.get("search_results") if isinstance(details, dict) else None
    chunks = [
        "\n\n".join(parts)
        for store in (stores if isinstance(stores, list) else [])
        for r in (store.get("data") if isinstance(store, dict) else None) or []
        if isinstance(r, dict)
        and isinstance(content := r.get("content"), list)
        and (
            parts := [
                t
                for c in content
                if isinstance(c, dict) and isinstance(t := c.get("text"), str) and t
            ]
        )
    ]
    if "\n\n".join(chunks) != joined:
        return True
    texts: list[str] = []
    for chunk in chunks:  # one check each: the check joins adjacent messages itself
        one = {**whole, "messages": [{"role": "user", "content": chunk}]}
        edits, _ = check(one, "acompletion", who)
        apply_edits(one, edits)
        if not isinstance(text := one["messages"][0].get("content"), str):
            return True
        texts.append(text)
    again = {**whole, "messages": [{"role": "user", "content": "\n\n".join(texts)}]}
    return bool(check(again, "acompletion", who)[0])


def _size(view: Any) -> int:
    return len(view) if isinstance(view, bytes) else len(json.dumps(view, default=str))


class AgentsecGuardrail(CustomGuardrail):
    """Prompt-injection screening, DLP, ToolGuard, OutputGuard and a hash-chained audit log
    for every call through the LiteLLM proxy. Configure with ``agentsec_*`` params."""

    _agentsec_final_body_guard = True  # litellm_gate.GUARD: how the final-body gate finds it
    skip_system_message_in_guardrail = _pinned_off("skip_system_message_in_guardrail")
    skip_tool_message_in_guardrail = _pinned_off("skip_tool_message_in_guardrail")
    scan_only_tool_results = _pinned_off("scan_only_tool_results")
    scan_tool_calls_as_text = _pinned_off("scan_tool_calls_as_text")
    scan_tool_descriptions_as_text = _pinned_off("scan_tool_descriptions_as_text")
    run_in_parallel = _pinned_off("run_in_parallel")
    scan_raw_request = _pinned_off("scan_raw_request")
    mask_request_content = _pinned_off("mask_request_content")
    mask_response_content = _pinned_off("mask_response_content")
    only_scan_new_messages = _pinned_off("only_scan_new_messages")

    def __init__(self, **kwargs: Any) -> None:
        ours = {k: kwargs.pop(k) for k in list(kwargs) if k.startswith("agentsec_")}
        _refuse_weakening(kwargs)
        try:
            # Inside the try: a ValueError or TypeError from either would let LiteLLM start
            # without the guardrail.
            redact_rules.warm()  # once, before any call's check deadline starts
            litellm_gate.install()  # checks the body as sent, after LiteLLM's mappers
            # LiteLLM's own checks first: no litellm_start record for a guardrail it rejects.
            super().__init__(**kwargs)
            # LiteLLM load-balances guardrails that share a name, so a second one (a monitor-mode
            # canary, a copy-paste) would take a random share of the requests.
            if any(
                cb is not self and getattr(cb, "guardrail_name", None) == self.guardrail_name
                for cb in litellm.callbacks
            ):
                raise AgentsecConfigError(
                    f"agentsec: another guardrail is already named {self.guardrail_name!r}; "
                    "each guardrail_name must be unique"
                )
            config = PluginConfig.from_params(ours)
            self._checker = Checker(config)  # builds the scanner: a broken classifier stops here
        except AgentsecConfigError:
            raise
        except Exception as exc:  # never ValueError/TypeError: LiteLLM would start unguarded
            raise AgentsecConfigError(f"agentsec: {exc}") from exc
        self._pool = ThreadPoolExecutor(max(_WORKERS, 1), thread_name_prefix="agentsec")
        self._slots = threading.Semaphore(_WORKERS)
        self._error_slots = threading.Semaphore(_ERROR_WRITERS)

    def apply_stream_scope(self, stream_scope: object) -> None:
        if stream_scope not in (None, "both"):
            raise AgentsecConfigError("agentsec: stream_scope must be 'both' (or unset)")
        super().apply_stream_scope(stream_scope)

    def should_run_guardrail(self, data: Any, event_type: Any) -> bool:
        """Always run on requests and answers: a key or team opt-out does not turn it off (the
        request hook audits it)."""
        if str(getattr(event_type, "value", event_type)) not in _REQUIRED_HOOKS:
            return bool(super().should_run_guardrail(data, event_type))
        return True

    # ------------------------------------------------------------------ hooks
    async def async_pre_call_hook(
        self, user_api_key_dict: Any, cache: Any, data: dict[str, Any], call_type: Any
    ) -> dict[str, Any]:
        who = _who(user_api_key_dict)
        kind = str(getattr(call_type, "value", call_type))
        try:
            opted_out = self.get_disable_global_guardrail(data) is True or (
                self.guardrail_name in self.get_opted_out_global_guardrails_from_metadata(data)
            )
            if opted_out:
                call_id = data.get("litellm_call_id")
                self._off_loop(
                    lambda: self._checker.record(
                        "litellm_opt_out_ignored", data, who, litellm_call_id=call_id
                    )
                )
        except Exception:  # noqa: BLE001, S110 - the hook itself fails closed on audit
            pass

        async def work() -> None:
            if _pipelined(data, self.guardrail_name):
                # A LiteLLM policy pipeline step gets a shallow copy: top-level edits are lost.
                raise RuntimeError("agentsec cannot run as a LiteLLM policy pipeline step")
            check = functools.partial(self._checker.check_request, data, kind, who)
            edits, mark = await self._thread(check, size=_chars(data))
            apply_edits(data, edits)
            remember(data, mark)

        await self._guarded(data, "request", work, who)
        return data

    async def async_pre_call_deployment_hook(self, kwargs: Any, call_type: Any) -> Any:
        """Once LiteLLM has picked a deployment, and again for a retry or fallback: a client's
        header or ``extra_body`` map adds to the operator's instead of replacing it. A call that
        uses a vector store skips LiteLLM's response cache (looked up after this hook): a cache
        hit retrieves nothing, so neither the chunks' access check nor the taint would run."""
        kwargs = await super().async_pre_call_deployment_hook(kwargs, call_type) or kwargs
        if uses_vector_store(kwargs):
            kwargs = {**kwargs, "cache": {"no-cache": True, "no-store": True}}
        return {**kwargs, **operator_maps(kwargs)} if self._checker.enforce else kwargs

    async def async_pre_call_hook_on_messages(
        self, request_data: Mapping[str, Any], messages: Sequence[Any]
    ) -> tuple[Any, ...]:
        """Context a LiteLLM vector store (a Bedrock Knowledge Base) retrieved for a request
        the request hook already passed: LiteLLM's vector-store hook is this method's only
        caller, so no client field selects it. Its ``request_data`` merges in the deployment's
        own params (its AWS keys), so only the retrieved messages are checked, as client input
        for the caller the request hook recorded, and they taint the request like tool results."""
        call = request_data.get("litellm_logging_obj")
        who = getattr(call, CALLER, None)  # set by the request hook; JSON cannot carry it
        call_id = request_data.get("litellm_call_id")
        data: dict[str, Any] = {"messages": list(messages), "litellm_logging_obj": call}
        if isinstance(call_id, str):
            data["litellm_call_id"] = call_id

        async def work() -> None:
            if not isinstance(who, dict):
                raise RuntimeError("retrieved context for a request the request hook never saw")
            if (policy := self._checker.config.retrieval) is not None:
                checker = self._checker

                def record(event: str, **fields: Any) -> None:
                    checker.record(event, data, who, **fields)

                fenced = functools.partial(
                    fence_retrieved, policy, data["messages"], call, who, enforce=checker.enforce
                )
                data["messages"], joined = await self._thread(fenced, record, size=_chars(data))
                if joined:  # every kept chunk as one text: a split instruction is seen whole
                    whole = {**data, "messages": [{"role": "user", "content": joined}]}
                    check = functools.partial(self._checker.check_request, source="retrieved")
                    found, _ = await self._thread(
                        check, whole, "acompletion", who, size=len(joined)
                    )
                    # Edits come in enforce mode only (monitor mode's check recorded the finding).
                    # One that the chunks' own redactions do not cover is a value split across
                    # chunks: it maps to no one chunk, so the context is refused.
                    uncovered = functools.partial(_split_finding, check, whole, joined, who)
                    split = bool(found) and await self._thread(uncovered, size=2 * len(joined))
                    if split:
                        code = "retrieved_split_finding"
                        top = decided("retrieval.split_finding", True)
                        event = "litellm_input_blocked"
                        rec = functools.partial(record, event, top=top, code=code, enforced=True)
                        await self._thread(rec)
                        msg = "retrieved context holds a value split across chunks"
                        raise Blocked(code, msg)
            check = functools.partial(self._checker.check_request, source="retrieved")
            edits, _ = await self._thread(check, data, "acompletion", who, size=_chars(data))
            apply_edits(data, edits)
            # The proxy's own metadata dict, which the answer check reads the mark from.
            for key in ("litellm_metadata", "metadata"):
                bucket = request_data.get(key)
                if isinstance(bucket, dict) and isinstance(mark := bucket.get(TAINT_KEY), _Mark):
                    sources = ("retrieved:vector_store", *retrieval_taint(call))
                    bucket[TAINT_KEY] = _Mark((*mark, *sources), mark.offered)
                    return
            raise RuntimeError("retrieved context for a request with no agentsec mark")

        await self._guarded(data, "request", work, who if isinstance(who, dict) else {})
        return tuple(data["messages"])

    async def async_post_call_success_hook(
        self, data: dict[str, Any], user_api_key_dict: Any, response: Any
    ) -> Any:
        who = _who(user_api_key_dict)

        async def work() -> None:
            # LiteLLM reads the forwarded provider headers from here after this hook (streams
            # send theirs before the iterator hook runs: not checkable, see docs).
            hidden = get_hidden_params_dict(response)
            headers = hidden.get("additional_headers") if isinstance(response, BaseModel) else None
            if isinstance(headers, dict) and hidden is not getattr(
                response, "_hidden_params", None
            ):
                headers = MappingProxyType(headers)  # a copy: removing a header would not stick
            await self._thread(self._final_checked, data, response, who)
            check = functools.partial(
                self._checker.check_answer,
                headers=headers if isinstance(headers, Mapping) else None,
                hidden_params=hidden if isinstance(hidden, Mapping) else None,
            )
            try:
                view = _plain(response)
            except TypeError:
                view = None  # refused as an answer of unknown shape
            edits = await self._thread(check, view, data, who, size=_chars(view))
            apply_edits(response, edits)

        await self._guarded(data, "response", work, who, response)
        return response

    async def async_post_call_streaming_iterator_hook(
        self, user_api_key_dict: Any, response: Any, request_data: dict[str, Any]
    ) -> AsyncGenerator[Any, None]:
        """Buffer the whole stream, check it as one answer, then replay the original items
        unchanged, or refuse before the first item goes out."""
        who = _who(user_api_key_dict)
        cap = self._checker.config.max_stream_bytes
        items: list[Any] = []
        views: list[Any] = []
        size = 0
        source = _items(response)
        whole = not hasattr(response, "__aiter__")  # its view is None: fails closed
        async for item in source:
            items.append(item)
            views.append(None if whole else _view(item))
            if views[-1] is not None:
                size += _size(views[-1])
            elif self._checker.enforce:
                break  # the check refuses the stream for this item: no more is held in memory
            else:
                size = cap + 1  # unknown size: counted as over the cap
            if size > cap:
                break
        if size > cap:  # monitor mode: audited, then streamed on unchecked
            check = self._checker.stream_too_large
            await self._guarded(
                request_data, "stream", lambda: self._thread(check, request_data, who, size), who
            )
            for item in items:
                yield item
            async for item in source:
                yield item
            return

        async def work() -> None:
            await self._thread(self._final_checked, request_data, response, who)
            await self._thread(self._checker.check_stream, views, request_data, who, size=size)

        await self._guarded(request_data, "stream", work, who)
        for item in items:
            yield item

    async def async_post_call_failure_hook(
        self,
        request_data: dict[str, Any],
        original_exception: Exception,
        user_api_key_dict: Any,
        traceback_str: str | None = None,
    ) -> None:
        """The error LiteLLM is about to send the client: a provider's error body, an
        eventstream exception, or LiteLLM's own error quoting an answer it could not parse.
        Output DLP on its text; in enforce mode a failing one is replaced by agentsec's error.
        Provider response headers that fail the output check are removed from the error.
        LiteLLM ignores any exception but HTTPException from this hook, so a failed check
        raises that too (500 internal_error) in enforce mode."""
        who = _who(user_api_key_dict)
        exc = original_exception
        status = getattr(exc, "status_code", None)
        status = status if isinstance(status, int) and 400 <= status <= 599 else 500

        async def work() -> None:
            parts = [str(exc), *(getattr(exc, k, None) for k in _ERROR_FIELDS)]
            text = "\n".join(
                json.dumps(p, default=str) if not isinstance(p, str) else p
                for p in parts
                if p is not None
            )
            await self._thread(self._checker.check_error, text, request_data, who, status)
            try:
                await clean_headers()
            except Exception as fault:
                if not self._checker.enforce:
                    raise  # audited, sent as is
                # Unchecked headers never go out; the provider's error does, without them.
                self._record_error(request_data, "error", fault, who)
                try:
                    _drop_error_headers(exc)
                except Exception:  # noqa: BLE001 - they cannot be taken off: replaced whole
                    msg = "provider error withheld: its headers could not be checked"
                    raise Blocked("error_withheld", msg, status=status) from None

        async def clean_headers() -> None:
            slots = _error_headers(exc)
            maps = [headers for *_, headers in slots]
            check = functools.partial(self._checker.check_error_headers, maps, request_data, who)
            failed = await self._thread(check, size=sum(map(_chars, maps)))
            for (owner, name, headers), names in zip(slots, failed, strict=True):
                if not names:
                    continue
                try:
                    for k in names:
                        if k in headers:  # two slots may hold one map
                            del headers[k]
                    # Not a copy made on each read, nor a map that kept a value of the name.
                    live = getattr(owner, name) is headers and not any(k in headers for k in names)
                except Exception:  # noqa: BLE001 - a read-only map
                    live = False
                if not live:
                    setattr(owner, name, httpx.Headers())

        try:
            await self._guarded(request_data, "error", work, who)
        except HTTPException as replaced:
            # /v1/messages and /v1/completions drop what this hook raises and render the
            # error from this exception's own fields: overwritten in place too.
            detail: Any = replaced.detail  # always agentsec's {"error": ...}
            new = {"message": detail["error"], "detail": detail}
            for k in _ERROR_FIELDS:
                with contextlib.suppress(Exception):  # a read-only field: the others still go
                    value = getattr(exc, k, None)
                    if k in _ERROR_CODES and value is not None:
                        # LiteLLM's ProxyException keeps the client's HTTP status in `code`.
                        if not _HTTP_STATUS.fullmatch(str(value)):
                            setattr(exc, k, str(status))
                    elif value is not None:
                        setattr(exc, k, new.get(k))
            with contextlib.suppress(Exception):
                exc.args = (new["message"],)
            with contextlib.suppress(Exception):
                _drop_error_headers(exc)
            raise

    async def async_log_success_event(
        self, kwargs: Any, response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        await asyncio.to_thread(self._checker.record_call_end, kwargs, "success")

    async def async_log_failure_event(
        self, kwargs: Any, response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        await asyncio.to_thread(self._checker.record_call_end, kwargs, "failure")

    # ------------------------------------------------------------------ final body
    def final_body(
        self,
        body: Any,
        who: dict[str, Any],
        call_id: Any,
        call_type: str,
        screened: Collection[str] = (),
        found: tuple[str, str] | None = None,
        model: Any = None,
    ) -> bool:
        """This guardrail's verdict on the body LiteLLM is about to send (from
        :mod:`~agentsec.integrations.litellm_gate`): True refuses it (enforce mode). Runs
        where LiteLLM sends, maybe on the event loop: synchronous and bounded, its audit
        record written off the loop. A body that cannot be read or checked is refused, and
        so is a call with a problem the gate ``found`` itself (reason, audit path)."""
        try:
            problem = self._checker.final_body_problem(
                body, who, call_type, screened=screened, found=found, model=model
            )
        except Exception:  # noqa: BLE001 - a check that fails refuses
            problem = ("error", "")
        if problem is None:
            return False
        reason, where = problem
        call_id = call_id if isinstance(call_id, str) else None
        enforced = self._checker.enforce
        self._off_loop(
            functools.partial(
                self._checker.record,
                "litellm_final_body_blocked",
                {"litellm_call_id": call_id},
                who,
                decided(f"final_body.{reason}", enforced),  # reason: a fixed set of names
                reason=reason,
                paths=[where] if where else [],
                litellm_call_id=call_id,
                enforced=enforced,
            )
        )
        return enforced

    def _final_checked(self, data: dict[str, Any], response: Any, who: dict[str, Any]) -> None:
        """Tripwire for paths with no final-body gate (no pre_call): the answer to a call that
        went upstream unchecked is withheld in enforce mode. Cache hits and calls that sent
        nothing pass, audited. An operator-exempted call type passes: unchecked by design."""
        mark = _mark(data)  # set by the request hook; a client cannot forge one
        if mark is not None and mark.call_type in self._checker.config.unguarded:
            return
        reason = litellm_gate.unchecked(data, response)
        if reason is None:
            return
        withheld = reason == "unchecked" and self._checker.enforce
        call_id = data.get("litellm_call_id")
        self._checker.record(
            "litellm_final_body_unchecked",
            data,
            who,
            decided("final_body.unchecked", withheld)
            if reason == "unchecked"
            else {"action": "log", "reason_code": f"final_body.{reason}"},
            reason=reason,
            litellm_call_id=call_id if isinstance(call_id, str) else None,
            withheld=withheld,
        )
        if withheld:
            msg = "answer withheld: the request was not checked as sent"
            raise Blocked("final_body_unchecked", msg, status=500)

    # ------------------------------------------------------------------ helpers
    async def _thread(self, fn: Callable[..., T], *args: Any, size: int = 0) -> T:
        """A check in one of this guardrail's threads, bounded (:meth:`Checker.timeout` for
        ``size`` characters): LiteLLM puts no time limit on hooks. A check that times out is
        told to stop and keeps its thread until it does, so when every thread is taken the next
        check is refused at once, never queued behind."""
        if not self._slots.acquire(blocking=False):
            raise ChecksBusy
        stop = threading.Event()
        context = contextvars.copy_context()
        context.run(CANCEL.set, stop)

        def job() -> T:
            try:
                return context.run(fn, *args)
            finally:
                self._slots.release()

        try:
            queued = self._pool.submit(job)
        except BaseException:
            self._slots.release()
            raise

        # A check cancelled (timeout, client gone) before a thread picks it up never runs job():
        # its slot is released here, or every slot leaks away and every check is ChecksBusy.
        def unrun(f: Future[T]) -> None:
            if f.cancelled():
                self._slots.release()

        queued.add_done_callback(unrun)
        future = asyncio.wrap_future(queued)
        try:
            return await asyncio.wait_for(future, self._checker.timeout(size))
        except BaseException:
            stop.set()
            raise

    def _record_error(
        self, data: dict[str, Any], stage: str, exc: Exception, who: dict[str, Any]
    ) -> None:
        """Best effort, off the event loop and never waited for: a stalled check may hold the
        audit lock. At most _ERROR_WRITERS at once; past that the record is dropped, never the
        refusal."""
        self._off_loop(lambda: self._checker.record_error(data, stage, exc, who))

    def _off_loop(self, write: Callable[[], None]) -> None:
        """Run an audit write in its own short-lived thread, never waited for."""
        if not self._error_slots.acquire(blocking=False):
            return

        def job() -> None:
            try:
                write()
            except Exception:  # noqa: BLE001, S110 - best effort
                pass
            finally:
                self._error_slots.release()

        try:
            threading.Thread(target=job, name="agentsec-error", daemon=True).start()
        except Exception:  # noqa: BLE001 - no thread: no record
            self._error_slots.release()

    @staticmethod
    def _decided(action: str, code: str | None, started: float) -> None:
        """One check decision into agentsec.metrics (labels are bounded there, no user text)."""
        if metrics is not None:
            with contextlib.suppress(Exception):
                metrics.record_decision("litellm", action, code, time.perf_counter() - started)

    async def _guarded(
        self,
        data: dict[str, Any],
        stage: str,
        work: Callable[[], Awaitable[Any]],
        who: dict[str, Any],
        response: Any = None,
    ) -> None:
        """Run a check: a block becomes LiteLLM's error or notice, any failure fails closed in
        enforce mode with no exception text for the client (monitor mode lets it through)."""
        started = time.perf_counter()
        try:
            await work()
            self._decided("allow", None, started)
        except Blocked as b:
            self._decided("block", b.code, started)
            if b.passthrough and not data.get("stream"):
                self.raise_passthrough_exception(
                    violation_message=b.message, request_data=data, original_response=response
                )
            detail = {"error": f"agentsec: {b.message} [agentsec:{b.code}]"}
            raise HTTPException(status_code=b.status, detail=detail) from None
        except Exception as exc:  # incl. TimeoutError and a failed write-back or audit write
            self._decided("block" if self._checker.enforce else "log", "internal_error", started)
            self._record_error(data, stage, exc, who)
            if self._checker.enforce:
                raise HTTPException(status_code=500, detail=dict(_INTERNAL)) from None
