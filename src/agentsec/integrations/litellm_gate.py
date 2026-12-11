"""The final-body gate: a check of the body LiteLLM actually sends to the model provider.

The guardrail's request hook runs before LiteLLM's provider mappers rewrite the body (they
join text parts, decode tool arguments, add hosted tools), and LiteLLM has no supported hook
that sees the final body and can refuse it. So this wraps ``Logging.pre_call`` on the class,
which every Python provider handler calls after the body is built and signed and before it
is sent (``llm_http_handler.py``, ``openai.py``, the Rust Messages bridge), and refuses the
call there with a 400, before the original method's own exception-swallowing ``try``. Ollama
embeddings and Replicate chat send without ``pre_call``: they are wrapped to call it on the
same body. Petals, vLLM and Vertex AI's non-Gemini handlers pass ``pre_call`` the sampling
parameters only: their prompt (``pre_call``'s ``input``) is checked with them. Cache hits and
the Messages and Responses mocks, which send nothing, are marked for the tripwire.

Allow or refuse only: edits and redaction stay in the request hook. Pinned to the LiteLLM
versions in :data:`~agentsec.integrations.litellm_policy.TESTED_LITELLM`.
"""

from __future__ import annotations

import importlib
import inspect
import os
import sys
from collections.abc import Callable, Mapping
from types import FrameType
from typing import Any

import litellm
from litellm._version import version as LITELLM_VERSION
from litellm.caching.caching_handler import LLMCachingHandler
from litellm.constants import LITELLM_LOGGING_NO_UPSTREAM_LLM_CALL
from litellm.litellm_core_utils.add_retry_fallback_headers import get_hidden_params_dict
from litellm.litellm_core_utils.classifier_logging import classifier_input_snapshot
from litellm.litellm_core_utils.litellm_logging import Logging
from litellm.llms.ollama.completion import handler as ollama
from litellm.llms.replicate.chat import handler as replicate

from agentsec.integrations.litellm_policy import (
    CALLER,
    SCREENED,
    AgentsecConfigError,
    check_runtime,
    stamped,
)
from agentsec.middleware.injection import SIGNALS


class _Checked(str):
    """A value only agentsec sets. LiteLLM copies a request body's unknown top-level keys into
    model_call_details, so a client can put any JSON value there under any key, never this type."""


CHECKED = "agentsec_final_checked"  # model_call_details key, holding a _Checked
PASSED = _Checked("passed")  # its value once the body passed
NO_UPSTREAM = _Checked("no_upstream")  # for a call that sends nothing (a mock, a proxy failure)
CACHE_HIT = _Checked("cache_hit")  # for an answer from LiteLLM's cache
# The one LiteLLM function that sets LITELLM_LOGGING_NO_UPSTREAM_LLM_CALL before its pre_call.
_PROXY_FAILURE = ("_handle_logging_proxy_only_error", "litellm.proxy.utils")
MESSAGE = "[agentsec:final_body] request refused by policy"
_MARK = "_agentsec_final_body_gate"
# Marks an agentsec guardrail class. Not isinstance: LiteLLM loads the class from a file next to
# config.yaml when one is there, a second class the gate's import never sees.
GUARD = "_agentsec_final_body_guard"
_OLLAMA = ("ollama_aembeddings", "ollama_embeddings")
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
# A chat template's own delimiters ([INST], <|im_start|>, ### System): the injection screen would
# flag every templated prompt. shortcut: a delimiter split across two content parts goes
# unscreened in a templated prompt; screen delimiters in the request instead if one is ever needed.
_DELIMITER = next(s.pattern for s in SIGNALS if s.name == "fake_delimiter")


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
    config = replicate.replicate_config  # its handler's own instance, used there only
    if not getattr(config.transform_request, _MARK, False):
        setattr(config, "transform_request", _then_pre_call(config.transform_request))  # noqa: B010
    for module, name, local in _MOCKS:
        if not getattr(getattr(module, name), _MARK, False):
            setattr(module, name, _sends_nothing(getattr(module, name), local))
    convert = LLMCachingHandler._convert_cached_result_to_model_response
    if not getattr(convert, _MARK, False):
        setattr(LLMCachingHandler, convert.__name__, _cache_hit(convert))
    wrapped = [
        Logging.pre_call,
        *(getattr(ollama, name) for name in _OLLAMA),
        config.transform_request,
        *(getattr(module, name) for module, name, _ in _MOCKS),
        LLMCachingHandler._convert_cached_result_to_model_response,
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


def _mark(logging_obj: Any, value: str) -> None:
    """Mark a call that sent nothing, unless the gate already passed it."""
    details = getattr(logging_obj, "model_call_details", None)
    if isinstance(details, dict) and not isinstance(details.get(CHECKED), _Checked):
        details[CHECKED] = value


def _gate(
    logging_obj: Any,
    input: Any,  # noqa: A002 - pre_call's
    model: object,
    additional_args: Any,
    caller: FrameType,
) -> None:
    try:
        refuse = _decide(logging_obj, input, additional_args, caller)
    except Exception:  # noqa: BLE001 - any doubt refuses
        refuse = True
    if refuse:
        raise litellm.BadRequestError(
            message=MESSAGE, model=str(model or ""), llm_provider="agentsec"
        )


def _decide(logging_obj: Any, input: Any, additional_args: Any, caller: FrameType) -> bool:  # noqa: A002
    """Whether to refuse. Every agentsec guardrail registered with LiteLLM applies to every
    call (agentsec requires default_on and ignores opt-outs); none registered: not applied."""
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
    guards: list[Any] = [cb for cb in litellm.callbacks if getattr(cb, GUARD, False) is True]
    if not guards:
        return False
    args = additional_args if isinstance(additional_args, Mapping) else {}
    body: Any = classifier_input_snapshot(
        args.get("complete_input_dict"), openai_sdk=args.get("openai_sdk") is True
    )
    body = _without_sent_token(body, args.get("headers"))
    if module in _PROMPT_APART:
        body = _untemplated({"prompt": input, "parameters": body})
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
    refuse = False
    for guard in guards:
        refuse |= guard.final_body(body, who, call_id, str(call_type or ""), screened)
    if not refuse:
        details[CHECKED] = PASSED
    return refuse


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
    """Each message's text, in order, as a chat template writes it (text parts joined)."""
    out: list[str] = []
    for m in messages if isinstance(messages, list) else ():
        content = m.get("content") if isinstance(m, Mapping) else None
        if isinstance(content, list):
            parts = [p.get("text") for p in content if isinstance(p, Mapping)]
            content = "".join(p for p in parts if isinstance(p, str))
        if isinstance(content, str) and content.strip():
            out.append(content.strip())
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
    hidden = get_hidden_params_dict(response) if response is not None else {}
    if mark == CACHE_HIT or hidden.get("cache_hit") is True:
        return "cache_hit"
    return "unchecked"
