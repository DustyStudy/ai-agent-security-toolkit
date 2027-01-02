"""The final-body gate: a check of the body LiteLLM actually sends to the model provider.

The guardrail's request hook runs before LiteLLM's provider mappers rewrite the body (they
join text parts, decode tool arguments, add hosted tools), and LiteLLM has no supported hook
that sees the final body and can refuse it. So this wraps ``Logging.pre_call`` on the class,
which every Python provider handler calls after the body is built and signed and before it
is sent (``llm_http_handler.py``, ``openai.py``, the Rust Messages bridge), and refuses the
call there with a 400, before the original method's own exception-swallowing ``try``. Ollama
embeddings, Replicate chat and SageMaker TGI streams send without ``pre_call``: they are
wrapped to call it on the same body. Petals, vLLM and Vertex AI's non-Gemini handlers pass
``pre_call`` the sampling parameters only: their prompt (``pre_call``'s ``input``) is checked
with them; SageMaker TGI passes it no messages: the gate reads them from its caller. Cache
hits and the Messages and Responses mocks, which send nothing, are marked for the tripwire.
Bedrock CountTokens, which no guardrail hook sees, is checked by its handlers before they send,
and its error text after.

Allow or refuse only: edits and redaction stay in the request hook. Pinned to the LiteLLM
versions in :data:`~agentsec.integrations.litellm_policy.TESTED_LITELLM`.
"""

from __future__ import annotations

import contextlib
import functools
import importlib
import inspect
import os
import re
import sys
from collections.abc import Callable, Mapping
from types import FrameType
from typing import Any

import httpx
import litellm
from fastapi import HTTPException
from litellm._version import version as LITELLM_VERSION
from litellm.caching.caching_handler import LLMCachingHandler
from litellm.constants import LITELLM_LOGGING_NO_UPSTREAM_LLM_CALL
from litellm.litellm_core_utils.add_retry_fallback_headers import get_hidden_params_dict
from litellm.litellm_core_utils.classifier_logging import classifier_input_snapshot
from litellm.litellm_core_utils.litellm_logging import Logging
from litellm.litellm_core_utils.prompt_templates.common_utils import extract_search_results_text
from litellm.llms.bedrock.common_utils import BedrockError, BedrockModelInfo
from litellm.llms.bedrock.count_tokens.handler import (
    BedrockCountTokensCredentialsError,
    BedrockCountTokensHandler,
    BedrockCountTokensRequestError,
)
from litellm.llms.bedrock.count_tokens.mantle_handler import BedrockMantleCountTokensHandler
from litellm.llms.ollama.completion import handler as ollama
from litellm.llms.replicate.chat import handler as replicate
from litellm.llms.sagemaker.completion import handler as sagemaker
from litellm.rust_bridge.host import cache as rust_cache

from agentsec.integrations.litellm_policy import (
    ATTEMPT,
    CALLER,
    PASSTHROUGH,
    RETRIEVED,
    SCREENED,
    TAINT_KEY,
    AgentsecConfigError,
    Mark,
    check_runtime,
    stamped,
)
from agentsec.integrations.litellm_policy import (
    fmt as _fmt,
)
from agentsec.middleware.injection import SIGNALS
from agentsec.types import decided


class _Checked(str):
    """A value only agentsec sets. LiteLLM copies a request body's unknown top-level keys into
    model_call_details, so a client can put any JSON value there under any key, never this type."""


CHECKED = "agentsec_final_checked"  # model_call_details key, holding a _Checked
PASSED = _Checked("passed")  # its value once the body passed
NO_UPSTREAM = _Checked("no_upstream")  # for a call that sends nothing (a mock, a proxy failure)
CACHE_HIT = _Checked("cache_hit")  # for an answer from LiteLLM's cache
# The one LiteLLM function that sets LITELLM_LOGGING_NO_UPSTREAM_LLM_CALL before its pre_call.
_PROXY_FAILURE = ("_handle_logging_proxy_only_error", "litellm.proxy.utils")
# The native Responses WebSocket's connect (openai/, azure/): it then forwards every frame but
# response.create to the provider with no hook or pre_call, so the connection itself is refused.
_NATIVE_SOCKET = ("async_responses_websocket", "litellm.llms.custom_httpx.llm_http_handler")
MESSAGE = "[agentsec:final_body] request refused by policy"
COUNT_MESSAGE = "[agentsec:unscannable_output] token count reply withheld by policy"
ROUTE = "unsupported_route"
ROUTE_MESSAGE = "[agentsec:unsupported_route] this provider route is not covered by agentsec"
# Bedrock Agents and AgentCore runtimes run tools at AWS (action groups, knowledge bases, runtime
# code) that ToolGuard never sees, and LiteLLM drops their trace and returnControl events.
_AGENT_ROUTES = frozenset({"agent", "agentcore"})
# Where LiteLLM's Rust Messages bridge (/v1/messages to anthropic/) delivers a cache hit.
_RUST_HITS = ("restore_hit", "stream_hit")
_MARK = "_agentsec_final_body_gate"
# Marks an agentsec guardrail class. Not isinstance: LiteLLM loads the class from a file next to
# config.yaml when one is there, a second class the gate's import never sees.
GUARD = "_agentsec_final_body_guard"
_OLLAMA = ("ollama_aembeddings", "ollama_embeddings")
# SageMaker's TGI (sagemaker/) stream senders, called with the signed body and no pre_call.
_SAGEMAKER_SENDS = ("make_async_call", "make_sync_call")
# LiteLLM's mocks for /v1/responses and /v1/messages, which answer with no pre_call, with the
# name of their caller's logging object. import_module: ``litellm.responses`` is also a function.
_MOCKS = (
    (
        importlib.import_module("litellm.responses.main"),
        "mock_responses_api_response",
        "litellm_logging_obj",
    ),
    (
        importlib.import_module("litellm.llms.anthropic.messages.native.handler"),
        "mock_response",
        "litellm_logging_obj",
    ),
    (
        importlib.import_module("litellm.rust_bridge.host.routes.messages"),
        "_mock_response",
        "logger",
    ),
)
# Bedrock CountTokens senders: /v1/messages/count_tokens, /v1/responses/input_tokens,
# /utils/token_counter?call_endpoint=true and the /bedrock count pass-through reach them with no
# guardrail hook and no pre_call.
_COUNTERS = (BedrockCountTokensHandler, BedrockMantleCountTokensHandler)
# Handlers whose pre_call gets the sampling parameters as complete_input_dict and its input (the
# prompt, built with a chat template) apart: they send both.
_PROMPT_APART = frozenset(
    {
        "litellm.llms.petals.completion.handler",
        "litellm.llms.vllm.completion.handler",
        "litellm.llms.vertex_ai.vertex_ai_non_gemini",
        "litellm.llms.vertex_ai.image_generation.image_generation_handler",
    }
)
# A chat template's own delimiters ([INST], <|im_start|>, <|eot_id|>, ### System):
# the injection screen would flag every templated prompt. A delimiter split across two messages
# is the request hook's: it screens a run of one role's messages joined.
_DELIMITER = re.compile(
    "|".join(s.pattern.pattern for s in SIGNALS if s.name in ("fake_delimiter", "system_markup"))
    # Template text glues an opening token to a closing one ([/SYSTEM_PROMPT][INST]), which
    # fake_delimiter reads as a subscript in a message and skips: its own tokens all the same.
    + r"|\[(?:system|inst)\]|(?-i:\[(?:AVAILABLE_TOOLS|TOOL_RESULTS|SYSTEM_PROMPT|TOOL_CALLS"
    r"|TOOL_CONTENT)\])",
    re.IGNORECASE | re.DOTALL,
)
# Titan's turn labels and system wrapper as its template writes them. Transcripts, few-shot
# prompts and XML on every other model, so not fake_delimiter signals: screened in Titan only.
_TITAN_TURN = re.compile(r"\n\n(?:User|Bot):|(?i:</?admin>)")


def install() -> None:
    """Wrap ``Logging.pre_call`` once per process (idempotent). Raises AgentsecConfigError
    (never ValueError/TypeError, which LiteLLM swallows) on an untested LiteLLM, its Rust
    gateway, or when the wrapper is not in place afterwards."""
    check_runtime(LITELLM_VERSION, os.environ)
    if not getattr(Logging.pre_call, _MARK, False):
        original = Logging.pre_call

        def pre_call(
            self: Any,
            input: Any,  # noqa: A002 - LiteLLM's parameter name (callers pass it by keyword)
            api_key: object,
            model: object = None,
            additional_args: Any = {},  # noqa: B006 - LiteLLM's signature and default
        ) -> Any:
            # Raises here, outside the original's exception-swallowing try.
            _gate(self, input, model, additional_args, sys._getframe(1))
            return original(self, input, api_key, model=model, additional_args=additional_args)

        setattr(pre_call, _MARK, True)
        Logging.pre_call = pre_call  # type: ignore[method-assign,unused-ignore]
    for name in _OLLAMA:
        if not getattr(getattr(ollama, name), _MARK, False):
            setattr(ollama, name, _with_pre_call(getattr(ollama, name)))
    for name in _SAGEMAKER_SENDS:
        if not getattr(getattr(sagemaker.SagemakerLLM, name), _MARK, False):
            setattr(
                sagemaker.SagemakerLLM, name, _sends_checked(getattr(sagemaker.SagemakerLLM, name))
            )
    config = replicate.replicate_config  # its handler's own instance, used there only
    if not getattr(config.transform_request, _MARK, False):
        setattr(config, "transform_request", _then_pre_call(config.transform_request))  # noqa: B010
    for module, name, local in _MOCKS:
        if not getattr(getattr(module, name), _MARK, False):
            setattr(module, name, _sends_nothing(getattr(module, name), local))
    for counter in _COUNTERS:
        if not getattr(counter.handle_count_tokens_request, _MARK, False):
            counter.handle_count_tokens_request = _count_checked(  # type: ignore[method-assign,unused-ignore]
                counter.handle_count_tokens_request
            )
    runtime = BedrockCountTokensHandler.transform_bedrock_response_to_anthropic
    if not getattr(runtime, _MARK, False):
        setattr(BedrockCountTokensHandler, runtime.__name__, _count_read(runtime))
    convert = LLMCachingHandler._convert_cached_result_to_model_response
    if not getattr(convert, _MARK, False):
        setattr(LLMCachingHandler, convert.__name__, _cache_hit(convert))
    embedded = LLMCachingHandler._process_async_embedding_cached_response
    if not getattr(embedded, _MARK, False):
        setattr(LLMCachingHandler, embedded.__name__, _embedding_hit(embedded))
    for name in _RUST_HITS:
        if not getattr(getattr(rust_cache, name), _MARK, False):
            setattr(rust_cache, name, _rust_hit(getattr(rust_cache, name)))
    reads = LLMCachingHandler.reads_cache
    if not getattr(reads, _MARK, False):
        setattr(LLMCachingHandler, reads.__name__, _hook_cache_controls(reads))
    wrapped = [
        Logging.pre_call,
        *(getattr(ollama, name) for name in _OLLAMA),
        *(getattr(sagemaker.SagemakerLLM, name) for name in _SAGEMAKER_SENDS),
        config.transform_request,
        *(getattr(module, name) for module, name, _ in _MOCKS),
        LLMCachingHandler._convert_cached_result_to_model_response,
        LLMCachingHandler._process_async_embedding_cached_response,
        LLMCachingHandler.reads_cache,
        *(getattr(rust_cache, name) for name in _RUST_HITS),
        *(counter.handle_count_tokens_request for counter in _COUNTERS),
        BedrockCountTokensHandler.transform_bedrock_response_to_anthropic,
    ]
    if not all(getattr(f, _MARK, False) for f in wrapped):
        raise AgentsecConfigError("agentsec: the final-body gate could not be installed")


def _with_pre_call(send: Callable[..., Any]) -> Callable[..., Any]:
    """An Ollama embedding handler that calls ``pre_call`` (so the gate) on the body it sends,
    built by the same function, as every other handler does before it sends."""
    signature = inspect.signature(send)

    def checked(*args: Any, **kwargs: Any) -> Any:
        a = signature.bind(*args, **kwargs).arguments
        body = ollama._prepare_ollama_embedding_payload(
            a["model"], a["prompts"], a["optional_params"]
        )
        a["logging_obj"].pre_call(
            input=a["prompts"],
            api_key="",
            additional_args={"complete_input_dict": body, "api_base": a["api_base"]},
        )
        return send(*args, **kwargs)  # the async one returns its coroutine

    setattr(checked, _MARK, True)
    return checked


def _sends_checked(send: Callable[..., Any]) -> Callable[..., Any]:
    """A SageMaker TGI stream sender that calls ``pre_call`` (so the gate) on the signed body it
    sends, with the messages its caller (the stream handler) wrote the prompt from."""
    signature = inspect.signature(send)

    def checked(*args: Any, **kwargs: Any) -> Any:
        a = signature.bind(*args, **kwargs).arguments
        a["logging_obj"].pre_call(
            input=sys._getframe(1).f_locals.get("messages"),
            api_key="",
            additional_args={"complete_input_dict": a["data"], "api_base": a["api_base"]},
        )
        return send(*args, **kwargs)  # the async one returns its coroutine

    setattr(checked, _MARK, True)
    return checked


def _then_pre_call(build: Callable[..., Any]) -> Callable[..., Any]:
    """Replicate's request builder, then ``pre_call`` (so the gate) on the body it built: its
    handler sends that body with no ``pre_call`` of its own."""

    def built(*args: Any, **kwargs: Any) -> Any:
        body = build(*args, **kwargs)
        handler = sys._getframe(1).f_locals  # Replicate's completion(); no logging_obj: fails
        handler["logging_obj"].pre_call(
            input=kwargs.get("messages"),
            api_key="",
            additional_args={"complete_input_dict": body, "api_base": handler.get("api_base")},
        )
        return body

    setattr(built, _MARK, True)
    return built


def _sends_nothing(mock: Callable[..., Any], local: str) -> Callable[..., Any]:
    """A LiteLLM mock that answers without sending: marks its caller's call (that function's
    logging object, its local ``local``) for the tripwire, once the mock answered."""

    def mocked(*args: Any, **kwargs: Any) -> Any:
        caller = sys._getframe(1).f_locals
        answer = mock(*args, **kwargs)
        _mark(caller.get(local), NO_UPSTREAM)
        return answer

    setattr(mocked, _MARK, True)
    return mocked


def _cache_hit(convert: Callable[..., Any]) -> Callable[..., Any]:
    """LiteLLM's cache hit conversion, which also marks the call for the tripwire: a streamed
    hit logs its cache_hit only once the stream ends, after the stream hook ran."""

    def converted(self: Any, *args: Any, **kwargs: Any) -> Any:
        answer = convert(self, *args, **kwargs)
        _mark(kwargs.get("logging_obj"), CACHE_HIT)
        return answer

    setattr(converted, _MARK, True)
    return converted


def _rust_hit(deliver: Callable[..., Any]) -> Callable[..., Any]:
    """The Rust Messages bridge's delivery of a cache hit, which also marks the call for the
    tripwire: only when this call read a stored answer and that answer is what goes back."""

    def delivered(*args: Any) -> Any:  # (response, logger), or (logger) for a stream
        read = args[-1] in rust_cache._HITS
        stream = deliver(*args)
        if read and (stream is not None or isinstance(args[0], dict)):
            _mark(args[-1], CACHE_HIT)
        return stream

    setattr(delivered, _MARK, True)
    return delivered


def _embedding_hit(merge: Callable[..., Any]) -> Callable[..., Any]:
    """LiteLLM's cache lookup for a list of embedding inputs, which also marks the call for the
    tripwire when every input was cached: on a partial hit LiteLLM sends the rest."""

    def merged(self: Any, *args: Any, **kwargs: Any) -> Any:
        answer, every_input = merge(self, *args, **kwargs)
        if every_input is True:
            _mark(kwargs.get("logging_obj"), CACHE_HIT)
        return answer, every_input

    setattr(merged, _MARK, True)
    return merged


def _hook_cache_controls(reads: Callable[..., Any]) -> Callable[..., Any]:
    """LiteLLM stores a streamed answer by the call's params from before its deployment hooks
    ran: the ``cache`` controls those hooks set (no-store) are carried over to them."""

    def checked(self: Any, model: Any, kwargs: Any) -> Any:
        if "cache" in kwargs:
            self.request_kwargs = {**self.request_kwargs, "cache": kwargs["cache"]}
        return reads(self, model=model, kwargs=kwargs)

    setattr(checked, _MARK, True)
    return checked


def _count_checked(count: Callable[..., Any]) -> Callable[..., Any]:
    """A Bedrock CountTokens handler that checks its request first. Its ``request_data`` is all
    it builds the body from: the InvokeModel form sends it base64-encoded, unreadable as sent."""

    async def checked(
        self: Any,
        request_data: Any,
        litellm_params: Any,
        resolved_model: Any,
        client: Any = None,
    ) -> Any:
        try:
            refuse = _count_refused(request_data, litellm_params)
        except Exception:  # noqa: BLE001 - any doubt refuses
            refuse = True
        if refuse:  # LiteLLM's own invalid-count error: a 400 on every count route
            raise BedrockCountTokensRequestError(MESSAGE)
        try:
            answer = await count(self, request_data, litellm_params, resolved_model, client)
        except BedrockError as error:
            # No failure hook runs on the count routes: the provider's error text is checked
            # here. A withheld one comes back with agentsec's text written over it.
            for guard in _guards():
                with contextlib.suppress(HTTPException):
                    await guard.async_post_call_failure_hook({}, error, None)
            if isinstance(
                error, (BedrockCountTokensRequestError, BedrockCountTokensCredentialsError)
            ):
                raise  # LiteLLM's own, built from a status and a message only
            if not _count_enforced("error", litellm_params):
                raise  # monitor mode: audited, sent as is
            # The /bedrock pass-through forwards the upstream's response headers to the client
            # (llm_provider-*), which no check reads: only the checked text and status go on.
            raise BedrockError(status_code=error.status_code, message=error.message) from None
        return _count_reply(answer, litellm_params)

    setattr(checked, _MARK, True)
    return checked


class _NoCount(dict[str, Any]):
    """Runtime's reply to an upstream answer whose inputTokens is no int: LiteLLM writes a
    missing one as 0."""


def _count_read(transform: Callable[..., Any]) -> Callable[..., Any]:
    """Runtime's reply transform, marking a reply built from no count in the upstream's."""

    def read(self: Any, bedrock_response: Any) -> Any:
        answer = transform(self, bedrock_response)
        raw = bedrock_response.get("inputTokens") if isinstance(bedrock_response, Mapping) else None
        return _NoCount(answer) if type(raw) is not int and isinstance(answer, dict) else answer

    setattr(read, _MARK, True)
    return read


def _count_enforced(part: str, litellm_params: Any) -> bool:
    """Whether a count reply or error ``part`` is withheld: audited by every agentsec guardrail,
    withheld if one enforces (monitor mode sends it as is, as the rest of the gate does)."""
    try:
        guards = _guards()
        enforced = not guards  # none registered: withheld, as before monitor mode applied here
        params = litellm_params if isinstance(litellm_params, Mapping) else {}
        who = stamped(params, "anthropic_messages")
        for guard in guards:
            checker = guard._checker
            enforced |= checker.enforce
            top = decided("output.unscannable", checker.enforce)
            record = functools.partial(checker.record, "litellm_count_withheld", {}, who, top)
            guard._off_loop(functools.partial(record, part=part, enforced=checker.enforce))
    except Exception:  # noqa: BLE001 - any doubt withholds
        return True
    return enforced


def _count_reply(answer: Any, litellm_params: Any = None) -> Any:
    """Only a count goes back. Mantle's reply is the upstream's JSON as is and Runtime's copies
    its inputTokens unchecked, and the count routes return both with no guardrail hook."""
    tokens = answer.get("input_tokens") if isinstance(answer, Mapping) else None
    if isinstance(answer, _NoCount) or type(tokens) is not int or tokens < 0:
        if _count_enforced("reply", litellm_params):
            raise BedrockError(status_code=502, message=COUNT_MESSAGE)
        return dict(answer) if isinstance(answer, _NoCount) else answer
    reply: dict[str, Any] = {"input_tokens": tokens}
    # Anthropic's context_management count, which /v1/messages/count_tokens passes on as is.
    managed = answer.get("context_management")
    if isinstance(managed, Mapping) and managed.keys() == {"original_input_tokens"}:
        original = managed["original_input_tokens"]
        if type(original) is int and original >= 0:
            reply["context_management"] = {"original_input_tokens": original}
    return reply


def _count_refused(request_data: Any, litellm_params: Any) -> bool:
    guards = _guards()
    if not guards:
        return False
    body = classifier_input_snapshot(request_data)  # tuples become lists; not JSON: refused
    # The pass-through stamps its caller into litellm_params. The count routes pass none: their
    # counts get the default policy, which decides only hosted tools here.
    params = litellm_params if isinstance(litellm_params, Mapping) else {}
    who = stamped(params, "anthropic_messages")
    refuse = False
    for guard in guards:
        refuse |= guard.final_body(body, who, None, "anthropic_messages")
    return refuse


def _guards() -> list[Any]:
    return [cb for cb in litellm.callbacks if getattr(cb, GUARD, False) is True]


def _mark(logging_obj: Any, value: str) -> None:
    """Mark a call that sent nothing, unless the gate already passed it."""
    details = getattr(logging_obj, "model_call_details", None)
    if isinstance(details, dict) and not isinstance(details.get(CHECKED), _Checked):
        details[CHECKED] = value


def new_attempt(kwargs: Mapping[str, Any]) -> None:
    """Forget what the request's last attempt left on its logging object, which LiteLLM's retries
    and fallbacks share: the final-body mark and the retrieval taint are about the answer to one
    attempt, and LiteLLM dropped that one. Not so for a streamed Responses call, which keeps its
    taint: LiteLLM sends the text of a stream that broke to the next deployment to continue, and
    no longer says so when this runs. Called for each deployment LiteLLM tries, and again
    inside an attempt (a /v1/messages call sent over chat), where the router's stamps are the
    same. They are read next to agentsec's own mark, so never from a client's metadata."""
    call = kwargs.get("litellm_logging_obj")
    for key in ("litellm_metadata", "metadata"):
        stamps = kwargs.get(key)
        if isinstance(stamps, Mapping) and isinstance(stamps.get(TAINT_KEY), Mark):
            break
    else:
        return
    if call is None or not hasattr(call, ATTEMPT):
        return  # parallel attempts: every answer is delivered, so nothing is forgotten
    info = stamps.get("model_info")
    deployment = info.get("id") if isinstance(info, Mapping) else None
    attempt = (stamps.get("attempted_fallbacks"), stamps.get("attempted_retries"), deployment)
    if getattr(call, ATTEMPT) != attempt:
        setattr(call, ATTEMPT, attempt)
        if not (
            kwargs.get("stream") and stamps[TAINT_KEY].call_type in ("aresponses", "responses")
        ):
            setattr(call, RETRIEVED, ())
        call.model_call_details.pop(CHECKED, None)


def _gate(
    logging_obj: Any,
    input: Any,  # noqa: A002 - pre_call's
    model: object,
    additional_args: Any,
    caller: FrameType,
) -> None:
    try:
        refuse = _decide(logging_obj, input, additional_args, caller, model)
    except Exception:  # noqa: BLE001 - any doubt refuses
        refuse = True
    if refuse == ROUTE:  # a 403 like the request hook's; LiteLLM's router cools no deployment
        forbidden = httpx.Response(403, request=httpx.Request("POST", "https://agentsec.invalid"))
        raise litellm.PermissionDeniedError(
            ROUTE_MESSAGE, llm_provider="agentsec", model=str(model or ""), response=forbidden
        )
    if refuse:
        raise litellm.BadRequestError(
            message=MESSAGE, model=str(model or ""), llm_provider="agentsec"
        )


def _decide(
    logging_obj: Any,
    input: Any,  # noqa: A002 - pre_call's
    additional_args: Any,
    caller: FrameType,
    model: object = None,
) -> bool | str:
    """Whether to refuse (:data:`ROUTE` for the provider route). Every agentsec guardrail
    registered with LiteLLM applies to every call (agentsec requires default_on and ignores
    opt-outs); none registered: not applied."""
    details = logging_obj.model_call_details
    module = caller.f_globals.get("__name__")
    # A proxy-side failure logged as a call: nothing is sent. Trusted only from the LiteLLM
    # function that sets the key: a client's body key of that name lands in details too.
    if (caller.f_code.co_name, module) == _PROXY_FAILURE:
        if details.get(LITELLM_LOGGING_NO_UPSTREAM_LLM_CALL) is True:
            return False
    mock = (caller.f_code.co_name, module) == ("mock_completion", "litellm.main")
    if mock and "complete_input_dict" not in (additional_args or {}):
        # LiteLLM's mock_completion answers mock_response and sends nothing (no body either).
        details[CHECKED] = NO_UPSTREAM
        return False
    guards = _guards()
    if not guards:
        return False
    if module == sagemaker.__name__ and not input:
        # Its TGI pre_call gets no messages: the ones its chat template wrote the prompt from.
        input = caller.f_locals.get("messages")  # noqa: A001 - pre_call's
    args = additional_args if isinstance(additional_args, Mapping) else {}
    body: Any = classifier_input_snapshot(
        args.get("complete_input_dict"), openai_sdk=args.get("openai_sdk") is True
    )
    body = _without_sent_token(body, args.get("headers"))
    if module in _PROMPT_APART:
        # Their handlers template the prompt from the local `messages`: split per message.
        messages = _texts(caller.f_locals.get("messages"))
        body = _untemplated({"prompt": input, "parameters": body}, messages)
    elif _templated(input, body):
        body = _untemplated(body, _texts(input))
    call_id = getattr(logging_obj, "litellm_call_id", None) or details.get("litellm_call_id")
    call_type = getattr(logging_obj, "call_type", None)
    # The request hook's authenticated key; else (a call it did not see) the proxy's stamp.
    who = getattr(logging_obj, CALLER, None)
    if not isinstance(who, Mapping):
        params = details.get("litellm_params")
        who = stamped(params if isinstance(params, Mapping) else {}, str(call_type or ""))
    screened = getattr(logging_obj, SCREENED, ())
    route = _agent_route(details) or (caller.f_code.co_name, module) == _NATIVE_SOCKET
    found = (ROUTE, "") if route else _titan_turn(details, input)
    refuse = False
    # Whose family's tokens count: the model, and the provider and host that serve it.
    params = details.get("litellm_params")
    model = {
        "model": model or getattr(logging_obj, "model", None),
        "custom_llm_provider": details.get("custom_llm_provider"),
        "api_base": args.get("api_base")
        or (params.get("api_base") if isinstance(params, Mapping) else None),
    }
    for guard in guards:
        refuse |= guard.final_body(body, who, call_id, str(call_type or ""), screened, found, model)
    if not refuse:
        details[CHECKED] = PASSED
    return ROUTE if refuse and (route or call_type in PASSTHROUGH) else refuse


def _agent_route(details: Mapping[str, Any]) -> str | None:
    """The Bedrock Agents or AgentCore route of the deployment LiteLLM picked (a wildcard's
    model included), by LiteLLM's own route choice."""
    if details.get("custom_llm_provider") != "bedrock":
        return None
    route = BedrockModelInfo.get_bedrock_route(str(details.get("model") or ""))
    return route if route in _AGENT_ROUTES else None


def _titan_turn(details: Mapping[str, Any], messages: Any) -> tuple[str, str] | None:
    """``("injection", path)`` for a message that forges a turn in LiteLLM's Titan template
    (amazon_titan_pt, which LiteLLM applies to bedrock ``amazon.titan-text`` models), else None."""
    model = str(details.get("model") or "")
    if details.get("custom_llm_provider") != "bedrock" or "amazon.titan-text" not in model:
        return None
    for i, m in enumerate(messages if isinstance(messages, list) else ()):
        content = m.get("content") if isinstance(m, Mapping) else None
        parts = content if isinstance(content, list) else [content]
        texts = [p.get("text") if isinstance(p, Mapping) else p for p in parts]
        if _TITAN_TURN.search("".join(t for t in texts if isinstance(t, str))):
            return "injection", _fmt(("messages", i, "content"))
    return None


def _without_sent_token(body: Any, headers: Any) -> Any:
    """The body without a ``token`` or ``watsonx_token`` that is this call's own bearer
    credential. LiteLLM's watsonx mappers copy the deployment's IAM token into the body (beside
    the messages; into ``parameters`` for watsonx_text) as well as the Authorization header:
    the provider's auth, never text the model reads. Any other value there is still checked."""
    auth = [
        v for k, v in (headers.items() if isinstance(headers, Mapping) else ()) if
        str(k).lower() == "authorization" and isinstance(v, str) and v.startswith("Bearer ")
    ]  # fmt: skip
    if not auth or not isinstance(body, Mapping):
        return body
    token = auth[0].removeprefix("Bearer ")

    def drop(node: Mapping[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in node.items() if k not in _TOKEN_KEYS or v != token}

    out = drop(body)
    if isinstance(out.get("parameters"), Mapping):
        out["parameters"] = drop(out["parameters"])
    return out


_TOKEN_KEYS = frozenset({"token", "watsonx_token"})


def _templated(messages: Any, body: Any) -> bool:
    """A chat call whose body holds no message: LiteLLM built its prompt from the messages with
    a chat template (Ollama generate, Bedrock invoke, SageMaker, watsonx text, Replicate, an
    operator's custom template)."""
    chat = isinstance(messages, list) and any(
        isinstance(m, Mapping) and "role" in m for m in messages
    )
    return chat and not _has_role(body)


def _has_role(node: Any) -> bool:
    """A message: an object whose ``role`` is a string (a JSON schema property named "role",
    such as Ollama's ``format``, maps to an object)."""
    if isinstance(node, Mapping):
        role = isinstance(node.get("role"), str)
        return role or any(_has_role(v) for v in node.values())
    return isinstance(node, list) and any(_has_role(v) for v in node)


def _texts(messages: Any) -> list[str]:
    """Each message's text, in order, as a chat template writes it (text parts joined, then its
    search_results text, as LiteLLM's convert_content_list_to_str writes AgentCore's prompt)."""
    out: list[str] = []
    for m in messages if isinstance(messages, list) else ():
        if not isinstance(m, Mapping):
            continue
        content = m.get("content")
        if isinstance(content, list):
            parts = [p.get("text") for p in content if isinstance(p, Mapping)]
            content = "".join(p for p in parts if isinstance(p, str))
        text = content if isinstance(content, str) else ""
        text += extract_search_results_text(m.get("search_results"))
        if text.strip():
            out.append(text.strip())
    return out


def _untemplated(node: Any, messages: list[str] | None = None) -> Any:
    """A body with its chat template delimiters replaced by spaces (never joining text). A
    string that holds ``messages`` (in order) becomes ``{"text": ...}`` segments, each message
    and each run of template text apart: screened one at a time, as a chat body's messages are,
    and their delimiters kept; DLP still reads the segments joined."""
    if isinstance(node, str):
        segments: list[str] = []
        at = 0
        for text in messages or ():
            found = node.find(text, at)
            if found < 0:
                continue  # rewritten by the template: left in the template text around it
            segments += [_DELIMITER.sub(" ", node[at:found]), text]
            at = found + len(text)
        if not segments:
            return _DELIMITER.sub(" ", node)
        segments.append(_DELIMITER.sub(" ", node[at:]))
        return [{"text": s} for s in segments if s]
    if isinstance(node, Mapping):
        return {k: _untemplated(v, messages) for k, v in node.items()}
    if isinstance(node, list):
        return [_untemplated(v, messages) for v in node]
    return node


def unchecked(data: Mapping[str, Any], response: Any) -> str | None:
    """None when the final-body gate passed the call, else why it did not: ``no_upstream``
    and ``cache_hit`` (nothing was sent), or ``unchecked`` (sent by a path with no gate)."""
    details = getattr(data.get("litellm_logging_obj"), "model_call_details", None)
    details = details if isinstance(details, Mapping) else {}
    # Only agentsec's own marks and the response's hidden params count: a client can copy any
    # key (agentsec_final_checked, cache_hit, litellm_no_upstream_llm_call) into details.
    mark = details.get(CHECKED)
    mark = mark if isinstance(mark, _Checked) else None
    if mark == PASSED:
        return None
    if mark == NO_UPSTREAM:
        return "no_upstream"
    # LiteLLM also sets cache_hit on an embeddings answer it cached only in part and sent the
    # rest of: there only agentsec's own mark counts.
    partial = isinstance(response, litellm.EmbeddingResponse)
    hidden = get_hidden_params_dict(response) if response is not None else {}
    if mark == CACHE_HIT or (hidden.get("cache_hit") is True and not partial):
        return "cache_hit"
    return "unchecked"
