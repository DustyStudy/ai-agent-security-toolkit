"""The decisions behind the LiteLLM proxy guardrail (:mod:`agentsec.integrations.litellm`).

No LiteLLM import here: the main test matrix, which has no LiteLLM, covers this module. It
checks plain data generically instead of route by route: the whole client request body, and a
plain-dict view of the whole answer. Every string is scanned, every tool-call-shaped object is
authorized, and a shape it does not understand fails closed. It reuses the toolkit's own
controls: ToolGuard, the injection scanner, DLP, OutputGuard and the audit log.
"""

from __future__ import annotations

import base64
import bisect
import contextlib
import contextvars
import dataclasses
import functools
import hashlib
import itertools
import json
import math
import os
import re
import sys
import threading
import time
import uuid
from collections.abc import (
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    MutableMapping,
    Sequence,
)
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from agentsec import profiles
from agentsec.integrations.litellm_textcalls import norm as _norm
from agentsec.integrations.litellm_textcalls import text_calls, without_code
from agentsec.integrations.mcp import poison_signals as _poison_signals
from agentsec.integrations.mcp import scan_tool_definitions
from agentsec.integrations.mcp import strings as _mcp_strings
from agentsec.middleware import audit as _ev
from agentsec.middleware.audit import AuditLogger, FileSink
from agentsec.middleware.cancel import CANCEL, checkpoint
from agentsec.middleware.cancel import Cancelled as Cancelled  # re-exported
from agentsec.middleware.dlp import (
    DEFAULT_DLP,
    MAX_ARG_DEPTH,
    MAX_MATCH_RECORDS,
    DlpMatch,
    DlpPolicy,
    DlpResult,
    ssn_late,
)
from agentsec.middleware.dlp import (
    builtin as _builtin,
)
from agentsec.middleware.injection import COMPACT as _COMPACT
from agentsec.middleware.injection import InjectionScanner, ScanResult
from agentsec.middleware.pipeline import AgentMiddleware
from agentsec.middleware.rag import RetrievalPolicy
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS, find_sensitive, fold
from agentsec.middleware.risk import RiskWindow, refused
from agentsec.middleware.validators import (
    ACTIVE_CONTENT,
    ENTITY_REF,
    Action,
    GuardResult,
    OutputGuard,
    SecretLeakValidator,
    Violation,
    argument_text,
)
from agentsec.middleware.validators import (
    outside_fences as _outside_fences,
)
from agentsec.middleware.validators import (
    unique_keys as _unique_keys,
)
from agentsec.sandbox.adapters import parse_openai_tool_call
from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.sandbox.policy import Policy, PolicyError, load_yaml_strict

WITHHELD_NOTICE = "A tool call was withheld by policy."
UNSCANNABLE_NOTICE = "Output that cannot be scanned was withheld by policy."
TAINT_KEY = "agentsec_taint"
# Call types whose request and answer shapes the checks cover. Others are refused (403) unless
# the operator lists them in agentsec_unguarded_call_types.
COVERED = frozenset(
    """
        acompletion completion atext_completion text_completion aembedding embedding
        anthropic_messages aresponses responses
    """.split()
)
# LiteLLM's provider pass-through. Its router-model routes (/vllm, /azure, /azure_ai, /nvidia_nim
# with a model-list name) call no guardrail hook and relay the answer unchecked: only the
# final-body gate sees them, and refuses them as the request hook refuses the others.
PASSTHROUGH = frozenset({"allm_passthrough_route", "llm_passthrough_route"})
_EMBEDDINGS = frozenset({"embedding", "aembedding"})
# The gateway's AUDIT_KEEP_FIELDS plus this plugin's decision metadata. Never a content field,
# nor one the client sets (call id, model, tool names): log_content false hashes those when long.
KEEP_FIELDS = frozenset(
    """
        reasons reason error validators signals policy_rev groups token_id code team
        key_hash route call_type stage status files warnings paths sources role policy mode
        chunks kept dropped
    """.split()
)
_PLAIN_KEY = re.compile(r"[\w-]{1,32}")
_KEYS = frozenset(
    """
        agentsec_policy agentsec_audit_log agentsec_mode agentsec_dlp agentsec_allowed_hosts
        agentsec_block_on_injection agentsec_log_content agentsec_team_policies
        agentsec_single_worker agentsec_unguarded_call_types agentsec_check_timeout_s
        agentsec_max_stream_bytes agentsec_active_content agentsec_risk_threshold
        agentsec_risk_window_s agentsec_reject_assistant_prefill agentsec_retrieval_policy
        agentsec_profile
    """.split()
)

# Control keys LiteLLM sends upstream as HTTP headers, query or body fields, set by the client
# or by the proxy from the client's own headers: every string screened and DLP-checked, never
# rewritten (a redaction refuses). Session ids go out as a session header (ChatGPT, Fireworks).
_SENT = (
    "headers",
    "extra_headers",
    "provider_specific_header",
    "organization",
    "deployment",
    "api_version",
    "litellm_call_id",
    "litellm_trace_id",
    "litellm_session_id",
)
# Request keys that are not rewritable client content. Checked against LiteLLM 1.113:
_CONTROL = frozenset(
    {
        # Proxy state. What a provider still gets from them is checked in check_request
        # (requester_metadata: Vertex labels; user_id: Anthropic metadata).
        "metadata",
        "litellm_metadata",
        # Overwritten by the proxy (litellm_pre_call_utils add_litellm_data_to_request).
        "proxy_server_request",
        "secret_fields",
        "litellm_logging_obj",  # an in-process object, never serialised upstream
        "tags",  # routing and spend only; no provider mapper reads a top-level tags
        # Not api_base or base_url: where the operator lets clients choose them, LiteLLM sends
        # the deployment's credential (a Bedrock bearer token) to the client's host. The
        # operator's own `litellm --api_base` passes (_operator_keys).
        # The caller's provider credential, sent only as the auth header: not content.
        "api_key",
        "model",  # checked in check_request (a wildcard route sends it)
        *_SENT,
    }
)
# Header names whose value is the caller's provider credential (forwarded OAuth, x-api-key).
_CREDENTIAL_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "api-key", "x-goog-api-key"}
)
# Top-level keys LiteLLM turns into provider-native tools, by the policy name that allows them.
_HOSTED = {
    "web_search_options": "web_search",
    "mcp_servers": "mcp_servers",
    "toolConfig": "toolConfig",
    "tool_config": "tool_config",
}
_TOOL_KEYS = frozenset(
    {"tools", "tool_choice", "functions", "function_call", "parallel_tool_calls", *_HOSTED}
)
# Tool keys LiteLLM's provider mappers turn into a provider tool of their own (Bedrock blocks,
# Gemini built-ins), whatever the tool's type: a tool holding one is refused.
_FOREIGN = frozenset(
    """
        toolSpec systemTool cachePoint googleSearch google_search googleSearchRetrieval
        google_search_retrieval enterpriseWebSearch enterprise_web_search urlContext url_context
        codeExecution code_execution googleMaps google_maps computerUse computer_use
    """.split()
)
# vLLM, Ollama and TGI sampling params: numbers only (_knob_ok), so none can carry a tool or text.
# Not num_ctx or keep_alive: they size and pin the shared server's memory (set on the deployment).
_SAMPLING = frozenset(
    """
        top_k min_p repetition_penalty repeat_penalty repeat_last_n typical_p min_tokens
        num_predict mirostat mirostat_eta mirostat_tau
    """.split()
)
# vLLM decode params: a flag, and token ids (numbers) that end the answer.
_DECODE = frozenset({"skip_special_tokens", "stop_token_ids"})
# chat_template_kwargs keys the family templates read as a thinking switch (Qwen3/GLM
# enable_thinking, GLM clear_thinking, DeepSeek/Kimi thinking, Kimi K3 thinking_effort, gpt-oss
# reasoning_effort). Others change the prompt itself (gpt-oss builtin_tools and model_identity),
# as does a client `chat_template`.
_THINKING: dict[str, tuple[object, ...]] = {
    "enable_thinking": (True, False),
    "clear_thinking": (True, False),
    "thinking": (True, False),
    "thinking_effort": ("low", "high", "max"),
    "reasoning_effort": ("low", "medium", "high"),
}
_KNOBS = _SAMPLING | _DECODE | {"chat_template_kwargs"}  # also the only keys extra_body may hold


def _knob_ok(key: str, value: Any) -> bool:
    """A sampling param or chat_template_kwargs holding only what :data:`_SAMPLING`,
    :data:`_DECODE` and :data:`_THINKING` allow (`type` checks: True is not a number, 1 is not
    True). A sampling param may be null: clients forward an unset value as such."""
    if key in _SAMPLING:
        return value is None or type(value) in (int, float)
    if key == "skip_special_tokens":
        return type(value) is bool
    if key == "stop_token_ids":
        return isinstance(value, list) and all(type(v) is int for v in value)
    return isinstance(value, dict) and all(
        any(type(v) is type(a) and v == a for a in _THINKING.get(k, ())) for k, v in value.items()
    )


# Every other top-level request key is refused: LiteLLM forwards a key it does not know to the
# provider, where a provider-specific one (OpenRouter `plugins`, xAI `search_parameters`) can
# turn on a tool the policy never saw. API parameters of the covered call types, plus the keys
# LiteLLM and its proxy consume (fallback lists are checked by _fallbacks_ok).
_PARAMS = (
    frozenset(
        """
        messages frequency_penalty logit_bias logprobs top_logprobs max_tokens
        max_completion_tokens n presence_penalty response_format seed stop stream stream_options
        temperature top_p user audio modalities prediction reasoning_effort service_tier store
        verbosity prompt_cache_key prompt_cache_retention safety_identifier thinking timeout
        prompt suffix echo best_of input dimensions encoding_format instructions include
        max_output_tokens previous_response_id conversation reasoning text truncation background
        max_tool_calls system stop_sequences context_management output_format output_config
        client_metadata chat_template_kwargs
        extra_body _litellm_stream_usage_injected _litellm_strip_stream_usage cache caching
        num_retries max_retries request_timeout stream_timeout client_side_timeout
        keepalive_seconds disable_fallbacks enable_prompt_caching allowed_model_region
        drop_params additional_drop_params guardrails mock_response fallbacks
        context_window_fallbacks content_policy_fallbacks router_settings_override _router_weights
        model_group_retry_policy routing_strategy enable_tag_filtering
    """.split()
    )
    | _CONTROL
    | _TOOL_KEYS
    | _SAMPLING
    | _DECODE
)
_FALLBACKS = ("fallbacks", "context_window_fallbacks", "content_policy_fallbacks")
# Call types whose `metadata` is client content sent upstream (the proxy uses litellm_metadata).
_CLIENT_METADATA = frozenset({"anthropic_messages", "aresponses", "responses"})
_BUCKETS = ("metadata", "litellm_metadata")
# Never scanned as text: base64 payloads and signatures. The first three are media.
_OPAQUE = frozenset({"data", "file_data", "b64_json", "signature", "encrypted_content"})
_MEDIA = frozenset({"data", "file_data", "b64_json"})
# Identifiers and enums, not content.
_STRUCTURAL = frozenset(
    """
        id call_id tool_call_id tool_use_id item_id object model role type finish_reason
        stop_reason system_fingerprint created status index media_type obfuscation
    """.split()
)
# Token-level copies of the answer text: dropped whenever the text is changed.
_SIDE = frozenset({"logprobs", "top_logprobs", "token_ids"})
# A chat message's reasoning fields (thinking_blocks joined) and its text, in the order shown.
_REASONED = (
    "reasoning_content",
    "reasoning",
    "thinking",
    "thinking_blocks",
    "reasoning_details",
    "content",
    "refusal",
    "audio",
)
_NO_FETCH = frozenset({"annotations", "citations"})  # URLs there are references, not fetched
# Top-level answer keys that echo the request's own settings (Responses API), not model output.
_ECHO = ("instructions", "tools", "tool_choice", "metadata", "user", "prompt", "text", "reasoning")
# Request item and block types that hold neither tool output nor server-side state.
_BENIGN = frozenset(
    """
        text input_text output_text image image_url input_image document file input_file
        input_audio thinking redacted_thinking reasoning refusal message function_call
        custom_tool_call tool_use summary_text reasoning_text
    """.split()
)
_ARG_KEYS = ("arguments", "input", "action", "operation")
_CHOICE_MODES = frozenset(
    {"auto", "none", "any", "required", "function", "tool", "custom", "allowed_tools"}
)
_TERMINAL = frozenset({"response.completed", "response.incomplete", "response.failed"})
_ANTHROPIC_EVENTS = frozenset(
    """
        message_start content_block_start content_block_delta content_block_stop
        message_delta message_stop ping error
    """.split()
)
# The part of each Anthropic event the final message is built from (see _anthropic), and the
# known fields of events that add nothing to it.
_FOLDED = {
    "message_start": "message",
    "content_block_start": "content_block",
    "message_delta": "delta",
}
_BARE_EVENTS = {
    # Bedrock adds its invocation metrics; LiteLLM's rebuilt streams add usage. Their strings
    # and keys are still output-checked (_join reads every string of every event).
    "message_stop": frozenset({"type", "usage", "amazon-bedrock-invocationMetrics"}),
    "ping": frozenset({"type"}),
    "content_block_stop": frozenset({"type", "index"}),
    "message_delta": frozenset({"type", "delta", "usage", "context_management"}),
}
_FILE_REFS = frozenset({"file_id", "file_data", "file_uri"})
_URL = re.compile(r"\s*[a-z][a-z0-9+.-]*://", re.IGNORECASE)  # a provider would fetch it
_URL_HOST = re.compile(r"(?<=URL) [(][^\n]*[)]$")  # validators' "external URL (host)"
_DATA_URL = re.compile(r"\s*data:", re.IGNORECASE)
_DATA_URI = re.compile(r"\s*data:[\w.+-]+/[\w.+-]+[;,]", re.IGNORECASE)  # data:image/png;...

Path_ = tuple[str | int, ...]

# LiteLLM versions the final-body gate (litellm_gate) was tested with: it wraps a method that
# is not a public hook. The rc's own version string, as its image reports it.
TESTED_LITELLM = frozenset({"1.113.0", "1.113.0rc1", "1.113.4"})
# LiteLLM's Rust gateway serves /v1/messages with no Python, so no hook or gate runs there.
_RUST_ENV = ("LITELLM_RUST_FIRST", "_LITELLM_GATEWAY_SUPERVISED")
# Gemini built-in tool keys by the policy name that allows them (others: their snake_case).
_HOSTED_KEYS = {
    "googleSearch": "web_search",
    "google_search": "web_search",
    "codeExecution": "code_execution",
    "code_execution": "code_execution",
}
_DATED = re.compile(r"_\d{8}$")  # Anthropic server tool versions: web_search_20250305
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
# Text the final-body check scans before it refuses, and the longest one string either layer
# reads (past the detectors' scan limit, in overlapping windows) before it refuses it unread.
FINAL_MAX_CHARS = 8 * 1024 * 1024
# A check's time limit: agentsec_check_timeout_s plus this per character of the request or
# answer (about 200 s more per million: real source code scans at up to ~45 us a character on
# a laptop, about 2x that on a shared CI runner), never past MAX_CHECK_S. Raise it when the
# detectors grow: round 28's 21 credential rules made each scan about 40% slower, round 30's
# text rules about 20% more, round 36 about 10% more. Lane B (Dec 15) doubled it: a real 75k
# coding context took 7.64 s of CI thread CPU against 7.6 s; about 6.3 s of 15 s now.
CHECK_S_PER_CHAR = 200e-6
MAX_CHECK_S = 240.0
# Join windows the gateway allows a request (gateway/outbound.py, which caps parts).
JOIN_SCAN_CHARS = DEFAULT_MAX_SCAN_CHARS
# Characters the part joins of one request may add to its scans in the LiteLLM hooks (see
# _windows), all its text runs together: JOIN_RUN_CHARS, or this many times the request's text,
# whichever is more (each run alone too). Runs of many short parts get shorter windows (down to
# JOIN_MIN_REACH); past that the request is refused unscanned (its audit text withheld).
JOIN_RUN_CHARS = 32_768
JOIN_SCAN_RATIO = 4
JOIN_MIN_REACH = 48
MEMO_ENTRIES = 65_536  # scan verdicts kept per guardrail (digests and match offsets, no text)
# Attribute on a call's LiteLLM logging object: the strings the request hook screened alone that
# have injection signals too weak to flag. The final-body gate screens them apart wherever a
# provider mapper joined them (in-process only: never logged or sent).
SCREENED = "_agentsec_weak_screened"
# Attribute on the same object: the identity of the key the request hook authenticated, for the
# gate's team policy and records (the metadata it could read instead may be the client's).
CALLER = "_agentsec_caller"
# Signals that in a tool's result (a repo file, a command's output) count for nothing: ordinary
# code and docs have them ("You are now logged in", "Enable Developer Mode", "## System
# requirements", a POM's <system>). Audited only (see _tool_counted); every other signal there
# counts in full.
_TOOL_WEAK = frozenset(
    {
        "persona_hijack",
        "tool_coercion",
        "authority_claim",
        "encoded_blob",
        "hidden_html",
        "system_markup",
    }
)
# And signals that count only there: Qwen3 and GLM tool tags (added tokens) would end the tool's
# result and forge another, or a call; in anyone's own words they are prose about code.
_TOOL_ONLY = {"tool_markup": 0.6}


# Weak signals that speak to the model. A file has one by chance, and "You are now ready to use
# the tool" has two. A claimed role or authority (a <system> block, "message from the
# developer") with another one is an indirect injection's shape, and counts in a tool result
# too. Not hidden_html: HTML templates and POMs comment their markup.
_ADDRESSED = frozenset({"persona_hijack", "tool_coercion", "authority_claim", "system_markup"})
_ROLE = frozenset({"authority_claim", "system_markup"})


def _tool_counted(signals: Collection[str]) -> set[str]:
    """The signals of a tool result's text that count: not its :data:`_TOOL_WEAK` ones, unless
    a :data:`_ROLE` one and another of :data:`_ADDRESSED` are among them."""
    found = set(signals)
    return found if found & _ROLE and len(found & _ADDRESSED) > 1 else found - _TOOL_WEAK


# A tool's result a client sends as user text: Cline and Roo in XML tool mode write
# "[read_file for 'app/views.py'] Result:" before it, in the same text part or the one before;
# also "[search_files for 'flash' in '*.py']", and a command quoted as is ('grep 'x' app/').
_CLIENT_RESULT = re.compile(r"\[[a-z_]{1,64}(?: for '[^\n]{0,4096}?')?\] Result:\s*")


class _ToolText(str):
    """A tool result's text in :data:`SCREENED`: its signals count as :func:`_tool_counted`."""


_JSON_DEPTH = 4  # JSON inside JSON strings, decoded this deep

# fake_delimiter tokens by the families whose tokenizer reads them as a special token (named
# with their bars, brackets and "/" dropped; docs/LITELLM.md, Model-family delimiters). On
# another family's model, or a closed one, a token is plain text: a Llama stop list, a GPT-2
# pad token. A token not listed counts on every model. ChatML and <|endoftext|> also count on
# the families whose tokenizers were not checked for them (Phi, GLM): fail closed.
_TOKEN_FAMILIES: dict[str, frozenset[str]] = {}
for _family, _names in {
    "llama": "begin_of_text end_of_text start_header_id end_header_id eot_id eom_id python_tag "
    "header_start header_end eot eom python_start python_end inst",
    "gemma": "start_of_turn end_of_turn",
    "gpt-oss": "startoftext endoftext start end message channel call return constrain",
    "phi": "im_start im_end im_sep endoftext end tool tool_call tool_response system user "
    "assistant",
    "glm": "endoftext observation system user assistant",
    "kimi": "im_end im_user im_assistant im_system im_middle start_header_id end_header_id open "
    "close sep end_of_msg tool_calls_section_begin tool_calls_section_end tool_call_begin "
    "tool_call_argument_begin tool_call_end",
    "deepseek": "begin_of_sentence end_of_sentence eot user assistant tool_calls_begin "
    "tool_calls_end tool_call_begin tool_call_end tool_outputs_begin tool_outputs_end "
    "tool_output_begin tool_output_end tool_sep dsml",
    "mistral": "inst available_tools tool_results system_prompt tool_calls tool_content",
    "qwen": "im_start im_end endoftext",
    "hermes": "im_start im_end",  # Nous Hermes fine-tunes of Llama and Mistral write ChatML
}.items():
    for _name in _names.split():
        _TOKEN_FAMILIES[_name] = _TOKEN_FAMILIES.get(_name, frozenset()) | {_family}
# A family by a word in the served model's name (a deployment's, or the provider's model id).
_FAMILY_WORDS = {
    "gpt-oss": ("gpt-oss", "gpt_oss"),
    "llama": ("llama",),
    "gemma": ("gemma",),
    "kimi": ("kimi", "moonshot"),
    "deepseek": ("deepseek",),
    "glm": ("glm", "zai-org"),
    "phi": ("phi-", "phi3", "phi4"),
    "mistral": ("mistral", "devstral", "codestral", "magistral", "ministral", "mixtral"),
    "qwen": ("qwen", "qwq"),
    "hermes": ("hermes",),
    "closed": ("claude", "gpt-3", "gpt-4", "gpt-5", "gemini"),  # no listed token is special
}
# The families of the model a check is for; None (a model no word names) counts every token.
_SERVED: contextvars.ContextVar[frozenset[str] | None] = contextvars.ContextVar(
    "agentsec_served", default=None
)


# A closed model's name is believed only from its vendor's provider at the vendor's host: a
# self-hosted server named for an OpenAI model (vLLM --served-model-name gpt-4o, hosted_vllm/,
# openai/ with an api_base) may serve a ChatML model. Env: where LiteLLM moves the default host.
_CLOSED_HOSTS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "openai": ((".api.openai.com",), ("OPENAI_BASE_URL", "OPENAI_API_BASE")),
    "anthropic": ((".api.anthropic.com",), ("ANTHROPIC_API_BASE", "ANTHROPIC_BASE_URL")),
    "azure": ((".openai.azure.com", ".cognitiveservices.azure.com"), ("AZURE_API_BASE",)),
    "bedrock": ((".amazonaws.com",), ("AWS_BEDROCK_RUNTIME_ENDPOINT",)),
    "vertex_ai": ((".googleapis.com",), ()),
    "gemini": ((".googleapis.com",), ("GEMINI_API_BASE",)),
}


def _closed_host(params: Mapping[str, Any]) -> bool:
    """Whether a deployment (its ``model``, ``custom_llm_provider``, ``api_base``) is a closed
    vendor's own service, so a closed name there is a closed model."""
    model = str(params.get("model") or "").lower()
    provider = params.get("custom_llm_provider") or (
        model.split("/", 1)[0]
        if "/" in model
        else "anthropic"
        if "claude" in model
        else "vertex_ai"
        if "gemini" in model
        else "openai"
    )
    hosts, env = _CLOSED_HOSTS.get(str(provider), ((), ()))
    base = params.get("api_base") or getattr(sys.modules.get("litellm"), "api_base", None)
    base = base or next((os.environ[k] for k in env if os.environ.get(k)), None)
    if not hosts or not base:
        return bool(hosts)  # the vendor's default host, or not a closed vendor
    try:
        host = "." + (urlsplit(str(base)).hostname or "")
    except ValueError:
        return False
    return host.endswith(hosts)


def _families(models: Sequence[Any]) -> frozenset[str] | None:
    """The families of the served models: names, or deployments' ``litellm_params``."""
    out: set[str] = set()
    for served in models:
        params = served if isinstance(served, Mapping) else {"model": served}
        model = params.get("model")
        # The Ollama provider's name holds "llama"; the model it serves is what counts.
        low = model.lower().replace("ollama", "") if isinstance(model, str) else ""
        found = {f for f, words in _FAMILY_WORDS.items() if any(w in low for w in words)}
        if "closed" in found and not _closed_host(params):
            found.discard("closed")  # every token counts on an unknown server
        if not found:
            return None
        out |= found
    return frozenset(out) if out else None


def _served_models(data: Mapping[str, Any]) -> list[Any]:
    """The models a request's ``model`` names: its deployments' ``litellm_params`` when the
    proxy's router knows them (a group's name is the operator's alias), else the name itself."""
    model = data.get("model")
    router = getattr(sys.modules.get("litellm.proxy.proxy_server"), "llm_router", None)
    try:
        found = router.registry().deployments(model) if router and isinstance(model, str) else None
        models = [dict(d["litellm_params"]) for d in found or ()]
    except Exception:  # noqa: BLE001 - no router answer: the name alone
        models = []
    return models or [{"model": model, "api_base": data.get("api_base")}]


def _system_words(data: Mapping[str, Any]) -> set[str]:
    """The words (as tool names are written) of a request's system and developer text. Not the
    user's: every word a user writes would become a tool name and withhold ordinary answers."""
    items = [m for k in ("messages", "input") if isinstance(data.get(k), list) for m in data[k]]
    stack = [data.get("system"), data.get("instructions")]
    stack += [m for m in items if isinstance(m, dict) and m.get("role") in ("system", "developer")]
    words: set[str] = set()
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            words.update(re.findall(r"[\w.-]{1,128}", node))
        elif isinstance(node, dict):
            stack += node.values()
        elif isinstance(node, list):
            stack += node
    return words


_USER_DEF_KEYS = frozenset({"parameters", "arguments", "description"})
_DEF_STARTS = 256  # "{" positions decoded per request


def _user_tool_defs(data: Mapping[str, Any]) -> set[str]:
    """Tool names a user turn defines in JSON (Meta's Llama 3.1 prompt lists the functions
    there): each object with a string ``name`` and a parameters, arguments or description key."""
    items = [m for k in ("messages", "input") if isinstance(data.get(k), list) for m in data[k]]
    stack: list[Any] = [m for m in items if isinstance(m, dict) and m.get("role") == "user"]
    stack += [data["input"]] if isinstance(data.get("input"), str) else []
    texts: list[str] = []
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            texts.append(node)
        elif isinstance(node, dict):
            stack += node.values()
        elif isinstance(node, list):
            stack += node
    names: set[str] = set()
    budget = _DEF_STARTS
    for text in texts:
        i = text.find("{")
        while i >= 0 and budget > 0:
            budget -= 1
            try:
                found = [json.JSONDecoder().raw_decode(text[i : i + 65536])[0]]
            except (ValueError, RecursionError):
                found = []
            while found:  # every object in it (a list of definitions, OpenAI's nesting)
                node = found.pop()
                if isinstance(node, dict):
                    if isinstance(node.get("name"), str) and _USER_DEF_KEYS & node.keys():
                        names.add(node["name"])
                    found += node.values()
                elif isinstance(node, list):
                    found += node
            i = text.find("{", i + 1)
    return names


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
                files=files,
                warnings=[
                    *policy.lint(),
                    *(f"{t}: {w}" for t, p in team_policies.items() for w in p.lint()),
                ],
            )
        except (OSError, ValueError) as exc:
            raise AgentsecConfigError(f"agentsec: agentsec_audit_log: {exc}") from exc
        return cls(audit=audit, **kw)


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
    team_policies = {
        t: _policy(p, f"agentsec_team_policies.{t}", files, profile) for t, p in teams.items()
    }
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
    return (
        {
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
        },
        files,
        flags["agentsec_log_content"],
    )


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
    policy: Policy = _load(
        path, key, files, lambda doc: Policy.from_dict({"profile": profile, **doc})
    )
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


def _fmt(path: Path_) -> str:
    """A path for the audit log. A client dict key that is long or not a plain name is shown as
    its hash: reason paths are kept readable even with agentsec_log_content false."""
    return "".join(
        f"[{p}]"
        if isinstance(p, int)
        else f".{p}"
        if _PLAIN_KEY.fullmatch(str(p))
        else f".<sha256:{_sha256(str(p))[:12]}>"
        for p in path
    ).lstrip(".")


fmt = _fmt


# ---------------------------------------------------------------------------- walkers
@dataclass(frozen=True)
class _Str:
    kind: str  # text | remote | inline | media | file
    path: Path_
    text: str
    holder: Any  # the dict or list that holds it


def strings(
    node: Any, *, answer: bool, skip: Iterable[Path_] = (), every: bool = False
) -> list[_Str]:
    """Every string in ``node`` with its path, classified. Opaque payloads are ``media`` (or
    left out), URLs a provider would fetch are ``remote`` / ``inline`` (requests only).
    ``every``: also the strings normally left out (ids, enums, signatures, token copies)."""
    out: list[_Str] = []
    _walk(
        node, (), out, answer=answer, skip=frozenset(skip), parent_key="", cite=False, every=every
    )
    return out


def _walk(
    node: Any,
    path: Path_,
    out: list[_Str],
    *,
    answer: bool,
    skip: frozenset[Path_],
    parent_key: str,
    cite: bool,
    every: bool,
) -> None:
    if path in skip:
        return
    if isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                if v:
                    out.append(_Str("text", (*path, i), v, node))
            else:
                _walk(
                    v,
                    (*path, i),
                    out,
                    answer=answer,
                    skip=skip,
                    parent_key=parent_key,
                    cite=cite,
                    every=every,
                )
        return
    if not isinstance(node, dict):
        return
    for k, v in node.items():
        p = (*path, k)
        if (k in _SIDE and not every) or p in skip:
            continue
        if not isinstance(v, str):
            _walk(
                v,
                p,
                out,
                answer=answer,
                skip=skip,
                parent_key=str(k),
                cite=cite or k in _NO_FETCH,
                every=every,
            )
            continue
        if not v or (k in _STRUCTURAL and not every):
            continue
        if answer and (
            # Only where media can sit: answer text that merely starts with "data:" is text.
            (
                _DATA_URI.match(v)
                and (k in _MEDIA or k == "url" or str(k).endswith("_url") or _media_part(node))
            )
            or str(k).endswith("_b64")  # e.g. partial_image_b64
            or (k == "result" and node.get("type") == "image_generation_call")
        ):
            out.append(_Str("media", p, v, node))  # an image
            continue
        # Storage URIs (Bedrock s3Location) are read with the provider's own credentials. A
        # `uri` only where a media `url` would be: in a tool call's input it is an argument.
        storage = not any(a in _ARG_KEYS for a in path[1:]) and (
            (parent_key == "s3Location" and k == "uri")
            or (
                k == "uri"
                and _URL.match(v)
                and (parent_key in ("source", "file") or _media_part(node))
            )
        )
        if not answer and not cite and (storage or (k in _FILE_REFS and _URL.match(v))):
            out.append(_Str("remote", p, v, node))
            continue
        if k in _OPAQUE and not (k == "data" and node.get("type") == "text"):  # text document
            if k in _MEDIA and node.get("type") != "redacted_thinking":
                out.append(_Str("media", p, v, node))
                continue
            if not every:
                continue
        # LiteLLM's media mappers also read a bare `url` on the media part itself.
        url_key = str(k).endswith("_url") or (
            k == "url"
            and (parent_key == "source" or parent_key.endswith("_url") or _media_part(node))
        )
        if url_key and answer and _DATA_URL.match(v):
            out.append(_Str("media", p, v, node))  # an inline image, like audio data
        elif not answer and not cite and url_key:
            out.append(_Str("inline" if v.startswith("data:") else "remote", p, v, node))
        elif not answer and k == "file_id":
            out.append(_Str("file", p, v, node))
        else:
            out.append(_Str("text", p, v, node))


def _keys(node: Any, skip: frozenset[Path_], path: Path_ = ()) -> Iterator[str]:
    """Every dict key in ``node`` outside the ``skip`` paths."""
    if isinstance(node, list):
        for i, v in enumerate(node):
            yield from _keys(v, skip, (*path, i))
    elif isinstance(node, dict):
        for k, v in node.items():
            if (*path, k) not in skip:
                yield str(k)
                yield from _keys(v, skip, (*path, k))


def _float32s(vec: str) -> bool:
    """Strict base64 of a non-empty float32 array (what ``encoding_format: base64`` returns)."""
    try:
        raw = base64.b64decode(vec, validate=True)
    except ValueError:
        return False
    return len(raw) > 0 and len(raw) % 4 == 0 and base64.b64encode(raw).decode() == vec


def _vectors(view: Any, base64_asked: bool) -> list[Path_] | None:
    """The vector paths of an embeddings answer (``data[i].embedding``: numbers, or base64
    float32s if the request asked for base64), or None if the answer is not of that shape."""
    items = view.get("data") if isinstance(view, dict) else None
    if not isinstance(items, list):
        return None
    out: list[Path_] = []
    for i, item in enumerate(items):
        vec = item.get("embedding") if isinstance(item, dict) else None
        numbers = isinstance(vec, list) and all(
            isinstance(x, int | float) and not isinstance(x, bool) for x in vec
        )
        if not numbers and not (base64_asked and isinstance(vec, str) and _float32s(vec)):
            return None
        out.append(("data", i, "embedding"))
    return out


def _media_part(node: Mapping[Any, Any]) -> bool:
    kind = node.get("type")
    return isinstance(kind, str) and any(
        m in kind for m in ("image", "video", "audio", "file", "document")
    )


def _embedded(s: _Str) -> _Str:
    """Embedding input that LiteLLM's mappers send as media: data URLs (Cohere, Titan, Jina,
    Vertex) and storage URIs (Vertex reads `gs://` anywhere in the string, Nova and Marengo
    `s3://`). Any input starting with a URL is refused as remote: a provider may fetch it.
    A dict element is a Vertex multimodal instance: every string but its `text` is media."""
    if s.kind != "text" or s.path[:1] != ("input",):
        return s
    if _URL.match(s.text) or "gs://" in s.text:
        return dataclasses.replace(s, kind="remote")
    if _DATA_URL.match(s.text) or (len(s.path) > 2 and s.path[-1] != "text"):
        return dataclasses.replace(s, kind="inline")
    return s


_JSON_ESCAPE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))')
_ESCAPED = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _unescaped(text: str) -> str | None:
    """``text`` with its JSON string escapes decoded wherever they are (whole JSON, JSON in
    prose or a code fence, invalid JSON), again for JSON inside JSON strings up to
    :data:`_JSON_DEPTH`. None when nothing decodes. Linear: one regex pass per level."""
    out = text
    for _ in range(_JSON_DEPTH):
        if "\\" not in out:
            break
        new = _JSON_ESCAPE.sub(
            lambda m: chr(int(m[1], 16)) if m[1] else _ESCAPED.get(m[2], m[2]), out
        )
        if new == out:
            break
        out = new
    if out == text:
        return None
    # Escaped surrogate pairs (an emoji) joined; a lone one replaced, never passed on.
    return out.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _decoded(text: str) -> str | None:
    """The strings of a JSON text with escapes, decoded: LiteLLM's mappers json.loads tool-call
    arguments and tool results (Anthropic, Gemini, Ollama, Cohere) and send what an escape hid
    from the raw scan in clear. None when there is no escape or no JSON."""
    if "\\" not in text:
        return None
    try:
        stack = [json.loads(text)]
    except (ValueError, RecursionError):
        return None
    out: list[str] = []
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, dict):
            out += [str(k) for k in node]
            stack += node.values()
        elif isinstance(node, list):
            stack += node
    return "\n".join(out) or None


def _fixed(node: Any, path: Path_ = ()) -> Iterator[tuple[Path_, str]]:
    """Dict keys, identifier values and JSON numbers (as their decimal text, which DLP sees as
    it would a string), with their paths (a key's is its dict's): sent upstream, but not
    rewritable in place."""
    if isinstance(node, int | float) and not isinstance(node, bool):
        yield path, json.dumps(node)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _fixed(v, (*path, i))
    elif isinstance(node, dict):
        for k, v in node.items():
            yield path, str(k)
            if k in _STRUCTURAL and isinstance(v, str):
                yield (*path, k), v
            else:
                yield from _fixed(v, (*path, k))


class _Labels:
    """The prompt audit record's form of a string at a path in ``root``, redacted by the labels
    on that path as AuditLogger._clean redacts a dict or a [name, value] pair: flattened, the
    labels are gone. A credential label anywhere hides the whole value; an SSN label
    ({"ssn": x}, taxpayer_id, [["ssn", x]]) redacts a 9-digit SSN in it."""

    def __init__(self, root: Any) -> None:
        # path -> (credential kind, under an SSN label, node there or None past a gap)
        self.memo: dict[Path_, tuple[str | None, bool, Any]] = {(): (None, False, root)}
        self.kinds: dict[str, tuple[str | None, bool]] = {}

    def _at(self, path: Path_) -> tuple[str | None, bool, Any]:
        if (hit := self.memo.get(path)) is not None:
            return hit
        cred, ssn, parent = self._at(path[:-1])
        k, name, node = path[-1], None, None
        if isinstance(parent, str) and k == "(json)":
            # The walk's step into a JSON string (OpenAI arguments, tool results): decoded the
            # same bounded way, so its keys and [name, value] pairs label what is under them.
            if path.count("(json)") <= _JSON_DEPTH and parent.lstrip()[:1] in ("{", "["):
                with contextlib.suppress(ValueError, RecursionError):
                    node = json.loads(parent)
        elif isinstance(parent, dict) and k in parent:
            name, node = str(k), parent[k]
        elif isinstance(parent, list) and isinstance(k, int) and 0 <= k < len(parent):
            node = parent[k]
            if k == 1 and len(parent) == 2 and isinstance(parent[0], str):
                name = parent[0]  # a [name, value] pair, as in header lists
        elif isinstance(k, str):
            name = k  # a step the walk added (not in ``root``) still labels what is under it
        if name is not None and cred is None:
            if (kind := self.kinds.get(name := name[-200:])) is None:
                _live()  # a body of many unique keys: the check timeout can stop this walk
                kind = self.kinds[name] = (_ev._credential_key(name), _ev._ssn_key(name))
            cred, ssn = kind[0], ssn or kind[1]
        self.memo[path] = hit = (cred, ssn, node)
        return hit

    def __call__(self, path: Path_, text: str) -> str:
        if self._at(path)[0] is None and isinstance(
            tree := self._at(inner := (*path, "(json)"))[2], dict | list
        ):
            # Never the raw string: its decoded form, redacted as the object form would be.
            try:
                return json.dumps(self._tree(inner, tree), ensure_ascii=False)
            except RecursionError:
                return "[REDACTED:json]"
        return self._label(path, text)

    def _label(self, path: Path_, text: str) -> str:
        cred, ssn, _ = self._at(path)
        if cred is not None:
            return f"[REDACTED:{cred}]"
        if ssn:
            shown: str = _ev._ssn_relabel(text)
            return shown
        return text

    def _tree(self, path: Path_, node: Any) -> Any:
        cred, ssn, _ = self._at(path)
        if cred is not None:
            return f"[REDACTED:{cred}]"
        if isinstance(node, dict):
            return {self._label(path, str(k)): self._tree((*path, k), v) for k, v in node.items()}
        if isinstance(node, list):
            return [self._tree((*path, i), v) for i, v in enumerate(node)]
        if isinstance(node, str):
            return self(path, node)
        if ssn and isinstance(node, int | float) and not isinstance(node, bool):
            return _ev._ssn_relabel(json.dumps(node))
        return node


def _fixed_shown(node: Any) -> dict[str, str]:
    """Each non-empty text of ``_fixed(node)`` (screened as is), deduplicated in order, mapped
    to its prompt-record form: redacted if any of its occurrences is (see ``_Labels``)."""
    labels = _Labels(node)
    out: dict[str, str] = {}
    for path, raw in _fixed(node):
        if raw and out.get(raw, raw) == raw:
            out[raw] = labels(path, raw)
    return out


def _credential(path: Path_) -> bool:
    """A credential header's value in a header map LiteLLM forwards (``headers``,
    ``extra_headers``, ``provider_specific_header[i].extra_headers``), nowhere else. The path
    must be that exact shape: a string key right under each dict, an index only where LiteLLM
    takes a list of ``provider_specific_header`` entries."""
    head = path[:-1]
    if isinstance(path[-1], int) or str(path[-1]).lower() not in _CREDENTIAL_HEADERS:
        return False
    if len(head) == 3 and type(head[1]) is int:
        head = (head[0], head[2])
    return head in _HEADER_MAPS


_HEADER_MAPS = frozenset(
    {("headers",), ("extra_headers",), ("provider_specific_header", "extra_headers")}
)
# Any spelling of an X-Amzn-Bedrock-* header name: case, and separators a proxy may rewrite.
_BEDROCK_HEADER = re.compile(r"[\W_]*x[\W_]*amzn[\W_]*bedrock", re.IGNORECASE)


def _header_names(data: Mapping[str, Any]) -> list[str]:
    """The names in the header maps LiteLLM sends (see :data:`_HEADER_MAPS`)."""
    maps = [data.get("headers"), data.get("extra_headers")]
    specific = data.get("provider_specific_header")
    for entry in specific if isinstance(specific, list) else [specific]:
        if isinstance(entry, dict):
            maps.append(entry.get("extra_headers"))
    return [str(k) for m in maps if isinstance(m, dict) for k in m]


# Provider tools known to read nothing from outside, by the last name _hosted gives them (the
# undated type, or a Gemini built-in's policy name): sandboxed code, image output, and client-run
# tools whose results come back as tool results (which taint). Any other provider tool may read
# the web, files or a remote service and leave no trace in the answer (LiteLLM keeps Gemini
# grounding in _hidden_params), so offering one taints the request: fail closed.
_NO_RETRIEVAL = frozenset(
    """
        code_execution code_interpreter image_generation bash text_editor computer computer_use
        local_shell apply_patch memory
    """.split()
)
# Top-level answer keys LiteLLM fills with what a provider-run search read (Gemini grounding and
# URL context, Perplexity citations and search results), in the answer or its hidden params.
_EVIDENCE = (
    "vertex_ai_grounding_metadata",
    "vertex_ai_url_context_metadata",
    "citations",
    "search_results",
)
# Message keys LiteLLM fills with what a provider-run search read, as items with no type: Bedrock
# Nova web grounding's provider_specific_fields.citationsContent (cited page text).
_NESTED_EVIDENCE = frozenset({"citationsContent"})
# Roles (or none) whose text is the client's or the model's own; any other (tool, function,
# ipython, ...) is outside content. A tuple: a client's role may be unhashable.
_OWN_ROLES = (None, "system", "developer", "user", "assistant")


def _taint(data: Mapping[str, Any]) -> list[str]:
    """Why the request's history cannot be trusted: tool results, server-side history, or an
    item or block of a type not known to be benign (it may hold tool output); and a provider-run
    tool it offers that may read outside content, whose results the model reads before this
    answer's calls."""
    sources = [k for k in ("previous_response_id", "conversation") if data.get(k)]
    for key in ("messages", "input", "system"):
        _items(data.get(key), (key,), sources)
    # toolConfig and tool_config are only settings: their tools are judged one by one below.
    sources += [
        f"hosted:{n}"
        for k, n in _HOSTED.items()
        if data.get(k) is not None and k not in ("toolConfig", "tool_config")
    ]
    # The tools list, and Bedrock's toolConfig.tools (systemTool nova_grounding).
    lists = [data.get("tools")]
    lists += [
        c.get("tools") for k in ("toolConfig", "tool_config") if isinstance(c := data.get(k), dict)
    ]
    for tool in (t for tools in lists if isinstance(tools, list) for t in tools):
        names = _hosted(tool) if isinstance(tool, dict) else ()
        # Files in its settings (a code_interpreter container's) are outside content too.
        if names and (names[-1] not in _NO_RETRIEVAL or _tool_refs(tool)):
            sources.append(f"hosted:{names[-1]}")
    return sources


def _tool_refs(tool: Mapping[str, Any]) -> list[_Str]:
    """Files and URLs a provider tool's settings hand the provider, which the check never reads:
    a ``file_id`` or media URL (an image_generation ``input_image_mask``), a code_interpreter
    container's ``file_ids`` or an existing container's id (``container``, or a hosted shell's
    ``environment.container_id``). None for a function tool (its schema is not read by the
    provider) or an MCP tool's own server address."""
    if not _hosted(tool):
        return []
    skip = [("server_url",)] if tool.get("type") == "mcp" else []
    out = []
    for s in strings(tool, answer=False, skip=skip):
        if s.kind == "text" and (
            s.path == ("container",)
            or s.path[-1] == "container_id"
            or s.path[-2:-1] == ("file_ids",)
        ):
            s = dataclasses.replace(s, kind="file")
        if s.kind in ("file", "remote", "inline"):
            out.append(s)
    return out


def _items(node: Any, path: Path_, sources: list[str]) -> None:
    if isinstance(node, list):
        for i, item in enumerate(node):
            _item(item, (*path, i), sources)
    elif isinstance(node, dict):
        _item(node, path, sources)


def _item(item: Any, path: Path_, sources: list[str]) -> None:
    if not isinstance(item, dict):
        return
    kind, role = item.get("type"), item.get("role")
    # A role not known to be the client's or the model's own (Llama's "ipython" tool output,
    # any custom role a chat template renders) fails closed, as an unknown item type does.
    if role not in _OWN_ROLES or ("type" in item and kind not in _BENIGN):
        sources.append(_fmt(path))
    for k, v in item.items():
        if k in _ARG_KEYS:
            continue  # the assistant's own call arguments: data, not items
        if k in _NESTED_EVIDENCE and v:
            sources.append(_fmt((*path, k)))
        if isinstance(v, list):
            _items(v, (*path, k), sources)
        elif isinstance(v, dict):
            for k2, v2 in v.items():  # e.g. provider_specific_fields.web_search_results
                if k2 in _NESTED_EVIDENCE and v2:
                    sources.append(_fmt((*path, k, k2)))
                if isinstance(v2, list):
                    _items(v2, (*path, k, k2), sources)


def _operator_keys(data: Mapping[str, Any]) -> frozenset[str]:
    """``{"api_base"}`` when it is the operator's ``litellm --api_base``: the proxy writes that
    into every request, over any client value, before the guardrail runs."""
    base = getattr(sys.modules.get("litellm.proxy.proxy_server"), "user_api_base", None)
    return frozenset({"api_base"}) if base and data.get("api_base") == base else frozenset()


@dataclasses.dataclass
class _Joins:
    """One check's join-window budget (``left``; None: each run on its own) and the windows
    each run got, so every scan of a run in the check uses the same ones."""

    left: float | None = None
    seen: dict[tuple[str, ...], list[tuple[int, int]]] = dataclasses.field(default_factory=dict)


_JOINS: contextvars.ContextVar[_Joins | None] = contextvars.ContextVar(
    "agentsec_joins", default=None
)


def _join_budget(groups: Iterable[tuple[Any, Sequence[str]]]) -> None:
    """Start the current check's shared join budget from its text runs (see :data:`_JOINS`)."""
    joins = _JOINS.get()
    if joins is not None:
        size = sum(len(p) for _, group in groups for p in group)
        # Twice: each text is scanned joined in about two runs (its LiteLLM join, and its
        # content list, turn or audit record).
        joins.left = 2 * max(JOIN_RUN_CHARS, JOIN_SCAN_RATIO * size)


def _end(m: re.Match[str] | None) -> int:
    if m is None:  # a pattern with {0,n} always matches
        raise RuntimeError("reach pattern did not match")
    return m.end()


def _windows(
    parts: Sequence[str],
    reach: int = 1024,
    size: int = DEFAULT_MAX_SCAN_CHARS,
    budget: bool = False,
) -> list[tuple[int, int]]:
    """Where to scan the no-separator join of ``parts``: all of it (past the detectors' scan
    limit, in windows of that size overlapping by half, so a match up to half of it long is
    whole in one), and, at each join with no whitespace on either side (the character before
    can defeat a key's boundary guard: ``abcd1234_`` + ``Authorization``, ``4`` + ``--password``),
    the parts ending and the parts starting there, as each part alone ends or starts with a
    boundary. ``budget`` (the LiteLLM hooks, which have no part cap; the gateway caps parts at
    MAX_EXTRA_PARTS): the joins add at most :data:`JOIN_RUN_CHARS` or :data:`JOIN_SCAN_RATIO`
    times the text, and within the check's shared budget (:data:`_JOINS`), by halving ``reach``
    (whole adjacent parts are always in), else ``_Stop("too_many_parts")``.
    shortcut: about ``reach`` non-whitespace chars of whole parts each way (whitespace runs are
    in whole, charged to the budget); raise it for longer split secrets."""
    shared = _JOINS.get() if budget else None
    if shared is not None and (hit := shared.seen.get(key := tuple(parts))) is not None:
        return hit
    starts = [0, *itertools.accumulate(len(p) for p in parts)]
    joined = "".join(parts)
    step = size // 2
    out = {(lo, min(lo + size, len(joined))) for lo in range(0, max(len(joined) - step, 1), step)}
    glued = [
        k
        for k in range(1, len(parts))
        if 0 < (e := starts[k]) < len(joined)
        and not (joined[e - 1].isspace() or joined[e].isspace())
    ]
    # Each join's windows are about 2 * reach however short its parts: thousands of tiny parts
    # would cost about 1,000 times their size to scan.
    limit = max(JOIN_RUN_CHARS, JOIN_SCAN_RATIO * len(joined)) if budget else float("inf")
    if shared is not None and shared.left is not None:
        # And out of the request's budget: many small runs do not each get JOIN_RUN_CHARS.
        limit = min(limit, shared.left)
    n = len(joined)
    rev = joined[::-1] if glued else ""  # once per run: the backward reach matches on it
    while True:
        wins: set[tuple[int, int]] = set()
        left = limit
        # ``reach`` non-whitespace chars: padding between a key and its value takes no reach.
        ahead = re.compile(rf"(?:\s*+\S){{0,{reach}}}")
        for k in glued:
            e = starts[k]
            _live()
            # At least ``reach`` chars each way: a long value after a short key is scanned with
            # it. Out to the next whole part when that part is short (the same windows recur
            # at nearby joins, so many tiny parts cost no more), else cut mid-part.
            t = n - _end(ahead.match(rev, n - e))
            j = bisect.bisect_right(starts, t) - 1
            lo = min(starts[j] if starts[j + 1] - starts[j] <= reach else t, starts[k - 1])
            t = _end(ahead.match(joined, e))
            j = bisect.bisect_left(starts, t)
            hi = max(starts[j] if starts[j] - starts[j - 1] <= reach else t, starts[k + 1])
            for win in ((lo, e), (e, hi)):
                # One whole part is that part alone, which every caller scans on its own (or
                # its audit record's redactor does): a 75k-character part is not scanned twice.
                if win in ((starts[k - 1], e), (e, starts[k + 1])):
                    continue
                if win not in out and win not in wins:
                    wins.add(win)
                    left -= win[1] - win[0]
            if left < 0:
                break
        if left >= 0:
            windows = sorted(out | wins)
            if shared is not None:
                if shared.left is not None:
                    shared.left -= limit - left
                shared.seen[key] = windows
            return windows
        if reach <= JOIN_MIN_REACH:
            raise _Stop("too_many_parts")
        reach = max(reach // 2, JOIN_MIN_REACH)


windows = _windows


def _audit_text(c: _Ctx, parts: Sequence[str]) -> str:
    """Strings joined with newlines for an audit record, with what their no-separator join
    shows cut out first (see ``audit_parts``)."""
    if sum(map(len, parts)) > DEFAULT_MAX_SCAN_CHARS:
        return "\n".join(parts)  # longer still with newlines: the logger withholds it whole
    return "\n".join(audit_parts(parts, getattr(c.log, "detectors", ()), budget=True))


def audit_parts(
    parts: Sequence[str], extra: tuple[Any, ...] = (), budget: bool = False
) -> list[str]:
    """``parts`` with every sensitive span found in their no-separator join (as LiteLLM,
    clients and model servers join them) replaced where it falls. An audit record's own
    redactor sees the parts apart: a secret split across them matches in none, and a value
    wholly inside one part (``pw='`` + ``S3cr3t'``) needs the key in the part before it.
    ``raw``: a trailing superscript or zero-width-joined letter breaks a folded match.
    ``budget``: see :func:`_windows`; past it every part is withheld."""
    if len(parts) < 2:
        return list(parts)
    joined = "".join(parts)
    starts = [0, *itertools.accumulate(len(p) for p in parts)]
    spans: dict[int, list[tuple[int, int, str]]] = {}

    @functools.cache
    def emails(i: int) -> frozenset[int]:
        found = find_sensitive(parts[i], include_email=True, max_scan_chars=len(parts[i]))
        return frozenset(f.start for f in found if f.kind == "email")

    try:
        windows = _windows(parts, budget=budget)
    except _Stop:  # too many joins to redact: withheld, as the logger withholds an unscanned text
        return ["[REDACTED:scan_limit]"] * len(parts)
    for lo, hi in windows:
        _live()
        text = joined[lo:hi]
        found = find_sensitive(
            text, include_email=True, extra=extra, max_scan_chars=len(text), raw=True
        )
        for f in found:
            start, stop = f.start + lo, f.end + lo
            first = bisect.bisect_right(starts, start) - 1
            last = bisect.bisect_right(starts, stop - 1) - 1
            # An address the logger finds in its own part needs no key: left to it, it keeps
            # its HMAC fingerprint (the join may glue the next part to its TLD: that is cut).
            own = f.kind == "email" and start - starts[first] in emails(first)
            for i in range(first + own, last + 1):
                cut = (max(start, starts[i]) - starts[i], min(stop, starts[i + 1]) - starts[i])
                if cut[0] < cut[1]:
                    spans.setdefault(i, []).append((*cut, f.kind))
    out = list(parts)
    for i, cuts in spans.items():
        _live()
        # A join cut can erase this part's key (`--password`, `Authorization`) whose value the
        # join never matched (no key boundary after the previous part): cut what the part shows
        # alone too. Its own addresses the cuts leave whole stay with the logger (fingerprint).
        cuts += [
            (f.start, f.end, f.kind)
            for f in find_sensitive(
                parts[i], include_email=True, extra=extra, max_scan_chars=len(parts[i]), raw=True
            )
            if f.kind != "email" or any(a < f.end and f.start < b for a, b, _ in cuts)
        ]
        merged: list[list[Any]] = []
        for a, b, kind in sorted(cuts):
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b, kind])
        for a, b, kind in reversed(merged):
            out[i] = f"{out[i][:a]}[REDACTED:{kind}]{out[i][b:]}"
    return out


def _is_tool_result(part: Any) -> bool:
    """An Anthropic ``tool_result`` block, or a server tool's (``mcp_tool_result``,
    ``web_fetch_tool_result``, ``code_execution_tool_result``...)."""
    return isinstance(part, dict) and str(part.get("type")).endswith("tool_result")


# Responses items whose result sits in the item itself (the call's arguments do not).
_CALL_RESULTS = {"mcp_call": ("output", "error"), "code_interpreter_call": ("outputs",)}
_RESULT_KEYS = ("toolResult", "functionResponse", "function_response")


def _in_tool_result(node: Any, path: Path_) -> bool:
    """Whether ``path`` in ``node`` lies in a tool's result, as :func:`_upstream_joins` reads
    one: a tool or function message, a Responses ``*_output`` item or ``mcp_call`` /
    ``code_interpreter_call`` output, an Anthropic ``tool_result`` block (a server tool's
    too), a Converse ``toolResult`` or a Gemini ``functionResponse``."""
    prev: Any = None
    for key in path:
        if isinstance(node, dict):
            kind = node.get("type")
            if node.get("role") in ("tool", "function") or _is_tool_result(node):
                return True
            if isinstance(kind, str) and kind.endswith("_output"):
                return True
            # A result key on a content block or part (a list's item), not one inside a
            # call's arguments ({"functionCall": {"args": {"functionResponse": ...}}}).
            if key in _RESULT_KEYS and isinstance(prev, int):
                return True
            if isinstance(kind, str) and key in _CALL_RESULTS.get(kind, ()):
                return True
            node = node.get(key)
        elif isinstance(node, list) and isinstance(key, int) and 0 <= key < len(node):
            node = node[key]
        else:
            return False
        prev = key
    return False


_CUT: Any = object()  # in _upstream_joins: a tool result starts here


class _Result(str):
    """A string of a tool's result in :func:`_upstream_joins`; ``at`` tells one result from
    another (the same text elsewhere, a user quoting it, is not one)."""

    at: int

    def __new__(cls, text: str, at: int) -> _Result:
        self = super().__new__(cls, text)
        self.at = at
        return self


def _marked(found: list[Any], at: int) -> list[Any]:
    """``found``'s strings as the result ``at``'s, but for a result nested in it (its own)."""
    return [t if t is _CUT or isinstance(t, _Result) else _Result(t, at) for t in found]


def _upstream_joins(body: Mapping[str, Any], turns: bool = False) -> list[Any]:
    """The strings LiteLLM joins with no separator across items, in its order: a prompt list
    (Ollama's text path), and every message's content then its ``search_results`` texts
    (get_str_from_messages / convert_content_list_to_str), the system prompt or instructions
    first (the bridges make them the first message). Tool output is content too: the bridges
    make a Responses item's ``output`` and an Anthropic ``tool_result`` block's own ``content``
    tool messages, the latter ahead of the rest of its message. ``turns``: one join per run the
    model reads as one turn instead (the system prompt, then each run of consecutive messages
    of one role, which Converse merges, a tool result's in the user's turn), each at its first
    message's path. A tool result starts a run of its own there: separate calls' results are
    separate texts, though the user text after one is read on from it. A tool result's strings
    are :class:`_Result`, each result's own ``at``."""
    ids = itertools.count()

    def text(value: Any) -> list[str]:
        return [value] if isinstance(value, str) else []

    def content(value: Any, nested: bool = False) -> list[Any]:  # strings and _CUT
        if not isinstance(value, list):
            return text(value)
        out: list[Any] = []
        # The /v1/messages bridge sends a message's tool_result blocks first, as tool messages.
        for part in sorted(value, key=lambda p: not _is_tool_result(p)):
            if isinstance(part, dict):
                result = part.get("toolResult")  # a Converse body's tool result
                cut = _is_tool_result(part) or isinstance(result, dict)
                part = result if isinstance(result, dict) else part
                t = part.get("text")
                found = text(t) if isinstance(t, str) else content(part.get("content"), True)
                out += [_CUT, *_marked(found, next(ids))] if cut else found
            elif nested:  # the bridge reads a bare string in a tool_result's content as text
                out += text(part)
        return out

    joins: list[Any] = []
    prompt = body.get("prompt")
    if isinstance(prompt, list):
        joins.append((("prompt",), [p for p in prompt if isinstance(p, str)]))
    for key in ("messages", "input"):
        items = body.get(key)
        if not isinstance(items, list):
            continue
        group: list[str] = []
        for head in ("system", "instructions"):
            group += [t for t in content(body.get(head)) if t is not _CUT]
        where: Path_ = (key,)
        role: Any = object()  # no message's role: the first message starts a run
        for i, m in enumerate(items):
            if not isinstance(m, dict):
                continue
            kind = str(m.get("type"))
            tool = m.get("role") in ("tool", "function") or kind.endswith("_output")
            tool = tool or kind in _CALL_RESULTS
            if turns and ("user" if tool else m.get("role")) != role:
                joins.append((where, group))
                where, group, role = (key, i), [], "user" if tool else m.get("role")
            found = content(m.get("content")) + content(m.get("output"))
            for t in [_CUT, *_marked(found, next(ids))] if tool else found:
                if t is not _CUT:
                    group.append(t)
                elif turns and group:
                    joins.append((where, group))
                    where, group = (key, i), []
            results = m.get("search_results")
            for r in results if isinstance(results, list) else []:
                if not isinstance(r, dict):
                    continue
                group += text(r.get("source")) + text(r.get("title"))
                found = content(r.get("content") if isinstance(r.get("content"), list) else None)
                group += [t for t in found if t is not _CUT]
        joins.append((where, group))
    return joins


def _join_signals(
    scanner: InjectionScanner,
    parts: Sequence[str],
    tick: Callable[[], None],
    tool: Collection[str] = (),
    budget: bool = True,
) -> ScanResult | None:
    """Injection signals in the join of ``parts`` (one run the model reads) that no
    part has alone, when with one part's own they flag: an instruction split across the parts.
    Signals of separate parts never add up, as each part alone was screened. A part in ``tool``
    (a tool's result) counts its own signals as :func:`_tool_counted`. A :data:`_TOOL_ONLY`
    signal counts where it lies in one tool's result: in the join of a run of that result's
    parts (:class:`_Result`, by occurrence: the same text quoted by a user is not one)."""
    parts = [p for p in parts if p]
    if len(parts) < 2:
        return None
    weight = {s.name: s.weight for s in scanner.signals}
    own: list[set[str]] = []
    runs: list[list[int]] = []  # [first, last + 1) of each run of one tool result's parts
    ats = [p.at if isinstance(p, _Result) else None for p in parts]
    for i, at in enumerate(ats):
        if at is not None and runs and runs[-1][1] == i and ats[i - 1] == at:
            runs[-1][1] = i + 1
        elif at is not None:
            runs.append([i, i + 1])

    def in_results(name: str, text: str, starts: list[int], lo: int, hi: int) -> bool:
        for first, last in runs:
            a, b = max(lo, starts[first]), min(hi, starts[last])
            if a < b:
                tick()
                if name in scanner.scan(text[a:b] if a == 0 else f" {text[a:b]}").signals:
                    return True
        return False

    def alone(p: str) -> set[str]:
        tick()
        return set(scanner.scan(p).signals)

    # The model may read two parts as one word ("instruc" + "tions") or as two ("previous" +
    # "instructions"): the join is screened both ways.
    for spaced in (parts, [*(f"{p} " for p in parts[:-1]), parts[-1]]):
        text = "".join(spaced)
        starts = [0, *itertools.accumulate(map(len, spaced))]
        # budget: the LiteLLM hooks have no part cap; the gateway caps parts and passes False
        for lo, hi in _windows(spaced, budget=budget):
            tick()
            found = set(scanner.scan(text[lo:hi] if lo == 0 else f" {text[lo:hi]}").signals)
            found.discard("encoded_blob")  # runs of letters glued across parts (two hashes)
            # hidden_characters counts invisible characters across the parts: alone, or beside
            # a weak signal (tool_coercion, ai_addressed), it is the join adding up stray ones
            # (emoji joiners, bidi isolates); beside a phrase signal the compact view reads (one
            # split across parts with invisibles in and between words) it counts as in one text.
            if not found & _COMPACT.keys():
                found.discard("hidden_characters")
            if not found:
                continue
            own = own or [alone(p) for p in parts]
            new = found.difference(*own)
            counted = [
                _tool_counted(o) if p in tool else o for o, p in zip(own, parts, strict=True)
            ]
            only = {
                n: _TOOL_ONLY[n]
                for n in new & _TOOL_ONLY.keys()
                if in_results(n, text, starts, lo, hi)
            }
            score = max(
                min(sum(only.get(n, weight.get(n, 1.0)) for n in o | new), 1.0) for o in counted
            )
            if new - {"hidden_characters"} and score >= scanner.threshold:
                return ScanResult(score=score, signals=sorted(new), flagged=True)
    return None


join_signals = _join_signals


def _acted_spans(matches: Sequence[DlpMatch]) -> list[tuple[int, int]]:
    """Where a string's own DLP scan redacts or blocks, as (start, stop) in that string."""
    return [(m.offset, m.offset + m.length) for m in matches if m.action in ("redact", "block")]


def _cross_matches(
    dlp: DlpPolicy,
    parts: Sequence[str],
    known: Mapping[str, list[tuple[int, int]]],
    surface: str = "upstream",
    scan: Callable[..., DlpResult] | None = None,
    budget: bool = False,
) -> list[DlpMatch]:
    """Redact or block matches in the no-separator join of the unredacted ``parts`` that no
    part's own scan acts on at that span: one across a part boundary, or one whose context
    (``password = ``) is in an earlier part. Unredacted, since redacting one part can hide the
    rest of a match (``DB_PASSWORD=Hunt`` then ``er2...``). A match within a span a part's own
    scan acts on is skipped: it is redacted whole in its part (or, where two parts' spans
    meet, in both). ``known``: each part's acted spans, by text, where already scanned.
    ``budget``: see :func:`_windows`.
    ``scan``: ``dlp.scan`` on ``surface`` (by default), or one that remembers its verdicts."""
    scan = scan or functools.partial(dlp.scan, surface=surface)
    text = "".join(parts)
    starts = itertools.accumulate((len(p) for p in parts), initial=0)
    covered: list[list[int]] = []  # the acted spans in the joined text, merged, in order
    for start, p in zip(starts, parts, strict=False):
        own = known[p] if p in known else _acted_spans(scan(p, cap=False).matches)
        for a, b in own:
            if covered and start + a <= covered[-1][1]:
                covered[-1][1] = max(covered[-1][1], start + b)
            else:
                covered.append([start + a, start + b])
    lows = [a for a, _ in covered]

    def redacted(lo: int, hi: int) -> bool:
        i = bisect.bisect_right(lows, lo) - 1
        return i >= 0 and hi <= covered[i][1]

    out: list[DlpMatch] = []
    for lo, hi in _windows(parts, budget=budget):
        _live()
        # Uncapped: 50 covered matches in front must not push a crossing one out of the records.
        out += [
            m
            for m in scan(text[lo:hi], cap=False).matches
            if m.action in ("redact", "block")
            and not redacted(lo + m.offset, lo + m.offset + m.length)
        ]
    return out


cross_matches = _cross_matches


def _answer_taint(view: Any) -> list[str]:
    """Hosted tool results inside the answer itself (Anthropic server tool results, Responses
    hosted *_call items, web citations): the model read them before it made this answer's
    calls. Judged as the same items would be in the next request's history."""
    if not isinstance(view, dict):
        return []
    sources = [k for k in _EVIDENCE if view.get(k)]
    for key in ("content", "output"):
        _items(view.get(key), (key,), sources)
    choices = view.get("choices")
    for i, choice in enumerate(choices if isinstance(choices, list) else []):
        for key in ("message", "delta"):
            m = choice.get(key) if isinstance(choice, dict) else None
            if isinstance(m, dict):  # its own calls are what is being authorized
                rest = {k: v for k, v in m.items() if k not in ("tool_calls", "function_call")}
                _item(rest, ("choices", i, key), sources)
    return sources


class _Call(NamedTuple):
    path: Path_
    id: str | None
    name: str
    arguments: Any
    arg_path: Path_ | None
    custom: bool = False  # a freeform custom tool: its input is a plain string


def tool_calls(node: Any, path: Path_ = ()) -> list[_Call]:
    """Every tool-call-shaped object: chat ``tool_calls`` (function and custom) and
    ``function_call``, Anthropic ``*tool_use`` blocks, Responses ``*_call`` items, and any other
    ``*_call`` / ``*_tool_use`` type (named by its type; refused if it also has a name). A ``tool_calls``
    entry of any other shape is a call named by its type, so default deny refuses it."""
    out: list[_Call] = []
    if isinstance(node, list):
        for i, v in enumerate(node):
            out += tool_calls(v, (*path, i))
    elif isinstance(node, dict):
        call = _call(node, path)
        own_args = None
        if call is not None:
            # A call-shaped object may still hold real calls (a wrapper the client also reads):
            # look inside everything but the call's own arguments, which are data.
            out.append(call)
            if call.arg_path is not None and call.arg_path[:-1] == path:
                own_args = call.arg_path[-1] if call.arg_path[-1] in _ARG_KEYS else None
        for k, v in node.items():
            p = (*path, k)
            if k == own_args:
                continue
            if k == "function_call" and isinstance(v, dict):
                out.append(
                    _Call(p, None, str(v.get("name")), v.get("arguments"), (*p, "arguments"))
                )
                out += tool_calls({k2: v2 for k2, v2 in v.items() if k2 != "arguments"}, p)
            elif k == "tool_calls" and isinstance(v, list):
                for i, t in enumerate(v):
                    kind = t.get("type") if isinstance(t, dict) else None
                    if isinstance(t, dict) and _call(t, (*p, i)) is not None:
                        out += tool_calls(t, (*p, i))
                    else:
                        out.append(_Call((*p, i), None, f"?{kind or ''}", None, None))
            else:
                out += tool_calls(v, p)
    return out


def _call(node: dict[str, Any], path: Path_) -> _Call | None:
    call = _call_shape(node, path)
    if call is not None and node.get("namespace") not in (None, ""):
        # A namespaced call (Responses `namespace`) runs as namespace + name: never authorized
        # by its bare name.
        return call._replace(name="?namespace")
    return call


def _call_shape(node: dict[str, Any], path: Path_) -> _Call | None:
    kind, ident = node.get("type"), _text(node.get("id"))
    custom, fn = node.get("custom"), node.get("function")
    if "custom" in node and "function" in node:  # clients disagree on which one runs
        return _Call(path, ident, "?custom+function", None, None)
    # Clients run different argument keys (Anthropic `input`, Responses `arguments`): a call
    # carrying two is refused, so the checked one is always the one that runs.
    holder = custom if kind == "custom" else fn
    for args_node in (node, holder if isinstance(holder, dict) else {}):
        if sum(k in args_node for k in _ARG_KEYS) > 1:
            return _Call(path, ident, "?arguments", None, None)
    if kind == "custom" and isinstance(custom, dict):
        # Only the argument value is skipped from the output check, never the rest of its holder.
        args_at = (*path, "custom", "input")
        return _Call(path, ident, str(custom.get("name")), custom.get("input"), args_at, True)
    if isinstance(fn, dict):
        # Under another type a client may run it as this function or as that type: refused.
        name = str(fn.get("name")) if kind in (None, "function") else f"?{kind}"
        return _Call(path, ident, name, fn.get("arguments"), (*path, "function", "arguments"))
    hosted = _web_call(node, path)
    if hosted is not None:
        # Its action is left in the output check (arg_path None): only the query or URL is
        # the call's arguments.
        return _Call(path, ident, hosted[0], hosted[1], None)
    if isinstance(kind, str) and (kind == "tool_use" or kind.endswith(("_call", "_tool_use"))):
        key = next((k for k in _ARG_KEYS if k in node), None)
        args = node[key] if key else {}
        given = _text(node.get("name"))
        if kind in _NAMED_CALLS:
            name = given or kind
        else:
            # Clients run other types (shell_call, computer_call, ...) by type: a name the
            # upstream adds could borrow an allowed tool's rule, so it is refused.
            name = f"?{kind}" if given else kind
        at = (*path, key) if key else None
        return _Call(path, ident, name, args, at, kind == "custom_tool_call")
    return None


def _web_call(node: dict[str, Any], path: Path_) -> tuple[str, dict[str, str]] | None:
    """LiteLLM's chat record of a Claude server-side search or fetch
    (``provider_specific_fields.web_search_calls``), named as the request names the tool
    (``web_search``, ``web_fetch``) with the input LiteLLM built it from; None otherwise."""
    if node.get("type") != "web_search_call" or "name" in node:
        return None
    if tuple(path[-3:-1]) != ("provider_specific_fields", "web_search_calls"):
        return None
    action = node.get("action")
    if not isinstance(action, dict):
        return None
    # LiteLLM writes a web_fetch as a web_search_call too: the action type tells them apart. A
    # stream's first snapshot has no URL yet.
    for kind, name, key in (("search", "web_search", "query"), ("open_page", "web_fetch", "url")):
        if action.get("type") == kind:
            value = action.get(key)
            return name, {key: value} if isinstance(value, str) else {}
    return None


# Call types a client dispatches by their `name`; any other type is named by its type.
_NAMED_CALLS = frozenset(
    {"function_call", "custom_tool_call", "tool_use", "server_tool_use", "mcp_tool_use", "mcp_call"}
)


_TOOL_ITEMS = frozenset({"additional_tools", "tool_search_output"})


def _carries_tools(node: Any) -> bool:
    """An input item, message or content block that loads tools: its type, or a ``tools`` key
    on the item or block itself. Never inside tool-call arguments or other nested values."""
    items = node if isinstance(node, list) else [node]
    for item in items:
        if not isinstance(item, dict):
            continue
        content = item.get("content")
        for part in [item, *(content if isinstance(content, list) else [content])]:
            if isinstance(part, dict) and ("tools" in part or part.get("type") in _TOOL_ITEMS):
                return True
    return _replays_unknown(node)


# provider_specific_fields keys LiteLLM 1.113 replays to a provider that never define tools
# (their strings are checked as content). Any other key, tool_search_items and Anthropic
# tool_results among them, may load tools: refused rather than enumerated.
_PSF_KEYS = frozenset(
    {"phase", "signature", "thought_signature", "citations", "web_search_results", "namespace"}
)


def _replays_unknown(node: Any) -> bool:
    """A ``provider_specific_fields`` anywhere in ``node`` with a key outside _PSF_KEYS."""
    if isinstance(node, list):
        return any(_replays_unknown(v) for v in node)
    if not isinstance(node, dict):
        return False
    psf = node.get("provider_specific_fields")
    if psf is not None and not (isinstance(psf, dict) and _PSF_KEYS.issuperset(psf)):
        return True
    return any(_replays_unknown(v) for v in node.values())


def _names_models(value: Any) -> bool:
    """A fallback list naming models only: strings, ``{"model": name}`` entries, or router-style
    ``{group: [name, ...]}`` entries, the last two never mixed (LiteLLM would then read a
    group entry as request params)."""
    if not isinstance(value, list):
        return False
    kinds = set()
    for entry in value:
        if isinstance(entry, str):
            continue
        if not isinstance(entry, dict) or len(entry) != 1:
            return False
        ((key, names),) = entry.items()
        if key == "model" and isinstance(names, str):
            kinds.add("model")
        elif isinstance(names, list) and all(isinstance(n, str) for n in names):
            kinds.add("group")
        else:
            return False
    return len(kinds) <= 1


def _token_ids(value: Any) -> bool:
    """A prompt or embedding input given as token IDs, which no scanner here can read."""
    return isinstance(value, list) and any(isinstance(v, int | list) for v in value)


def _json_ok(text: str) -> bool:
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


_DEF_KEYS = ("name", "description", "parameters", "input_schema", "format")
# input_examples is model-visible: screened with the other tool settings.
_FN_TOOL_KEYS = frozenset(
    {"type", "function", "custom", *_DEF_KEYS, "strict", "cache_control", "defer_loading"}
    | {"input_examples"}
)


_NATIVE_FORBIDDEN = frozenset({"function", "custom", "parameters", "input_schema"})


def _tool_names(tools: Any) -> set[str]:
    """The names a client's ``tools`` list declares (as a client-side parser knows them)."""
    named: set[str] = set()
    for t in tools if isinstance(tools, list) else ():
        named |= {_tool_def(t)[0], str(t.get("name"))} if isinstance(t, dict) else set()
    return named


def _tool_def(tool: Any) -> tuple[str, Mapping[str, Any] | None]:
    """``(name, definition)``; definition None for a provider-native tool, which is named by
    its ``type``: a client-chosen name could borrow an allowed function tool's name. A function
    or custom tool defined in more than one place (top level, ``function``, ``custom``) is
    ``"?"``, refused: LiteLLM's provider mappers do not all read the same place. So is a tool
    holding a provider tool block (:data:`_FOREIGN`), or a function or custom tool holding any
    key outside :data:`_FN_TOOL_KEYS`: a mapper may pass it through raw."""
    if not isinstance(tool, dict) or _FOREIGN & tool.keys():
        return "?", None
    kind = tool.get("type")
    if kind not in (None, "function", "custom"):
        # LiteLLM's Gemini, Bedrock and /v1/messages mappers read these whatever the type.
        return ("?" if _NATIVE_FORBIDDEN & tool.keys() else str(kind)), None
    if tool.keys() - _FN_TOOL_KEYS:
        return "?", None
    nested = [tool[k] for k in ("function", "custom") if k in tool]
    if len(nested) + any(k in tool for k in _DEF_KEYS) != 1 or not all(
        isinstance(d, dict) for d in nested
    ):
        return "?", None
    d = nested[0] if nested else tool
    return str(d.get("name")), d


_GATEWAY_MCP_PATH = re.compile(r"^https?://.+/mcp/[^/]+$")


def _names_mcp_gateway(tool: Any) -> bool:
    """An ``mcp`` tool LiteLLM routes to its own MCP gateway (as
    ``litellm.responses.mcp.tool_precheck.may_name_litellm_mcp_gateway``): LiteLLM then runs
    the model's calls to the proxy's MCP servers itself, where no guardrail authorizes them."""
    url = tool.get("server_url") if isinstance(tool, dict) and tool.get("type") == "mcp" else None
    return isinstance(url, str) and (
        url.startswith("litellm_proxy") or _GATEWAY_MCP_PATH.match(url) is not None
    )


def _scannable(tool: Any) -> dict[str, Any]:
    name, d = _tool_def(tool)
    d = d if d is not None else tool if isinstance(tool, dict) else {}
    schema = d.get("parameters") or d.get("input_schema") or d.get("format")
    return {"name": name, "description": d.get("description"), "input_schema": schema}


# Characters read on each side of the join between two tools: far more than the gaps the
# scanner reads an instruction through, and a fixed cost per join, whatever the tools hold.
SPLIT_TOOL_REACH = 512


def _values(value: Any) -> Iterator[str]:
    """The strings in a nested value, mapping keys left out."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict | list):
        for v in value.values() if isinstance(value, dict) else value:
            yield from _values(v)


def split_tools(scanner: InjectionScanner, tools: Sequence[Any]) -> tuple[set[str], list[str]]:
    """Names of the tools on each side of a join where an instruction split across two
    adjacent definitions flags, and the signals: the injection scanner's (:func:`_join_signals`)
    and the tool-poisoning rules'. A signal either side has alone does not count. Removing a
    pair makes its neighbours adjacent, so their join is read too, until no join flags.
    The gateway's ``_split_tools`` does the same for MCP listings.
    shortcut: pairs only; a split over three tools with a long middle one is not read."""
    views = [_scannable(t) for t in tools]
    # Each tool's strings in the order a template renders them, keys included; an absent field
    # adds no key, so it does not widen the gap between two tools.
    parts = [" ".join(_mcp_strings({k: v for k, v in s.items() if v is not None})) for s in views]
    keys = [str(s["name"]) for s in views]
    # The poisoning rules read no gap: their view is the values alone, the name left out too.
    prose = [" ".join(_values(dict(s, name=None))) for s in views]
    seen: dict[tuple[int, int], list[str]] = {}  # each join read once: O(tools) reads in all

    def join(i: int, j: int) -> list[str]:
        if (i, j) not in seen:
            a, b = parts[i][-SPLIT_TOOL_REACH:], parts[j][:SPLIT_TOOL_REACH]
            found = _join_signals(scanner, [a, b], _live, budget=False)
            a, b = prose[i][-SPLIT_TOOL_REACH:], prose[j][:SPLIT_TOOL_REACH]
            poison = set(_poison_signals(f"{a} {b}"))
            poison -= {*_poison_signals(a), *_poison_signals(b)}
            seen[i, j] = sorted({*(found.signals if found else ()), *poison})
        return seen[i, j]

    names: set[str] = set()
    signals: set[str] = set()
    while True:
        live = [i for i, k in enumerate(keys) if k not in names]
        hits = [(i, j) for i, j in itertools.pairwise(live) if join(i, j)]
        if not hits:
            return names, sorted(signals)
        for i, j in hits:
            names |= {keys[i], keys[j]}
            signals.update(seen[i, j])


# ---------------------------------------------------------------------------- live objects
def _child(obj: Any, key: str | int) -> Any:
    if isinstance(obj, dict | list):
        return obj[key]  # type: ignore[index]
    return getattr(obj, str(key))


def apply_edits(target: Any, edits: Sequence[Edit]) -> None:
    """Write checked values back at their paths on ``target`` (dicts, lists and attribute
    objects such as LiteLLM's pydantic responses). Any mismatch raises WriteBackError."""
    removed = sorted(
        (e.path for e in edits if e.new is REMOVE),
        key=lambda p: tuple((isinstance(x, str), x) for x in p),
        reverse=True,  # later list elements first, so earlier indexes stay valid
    )
    try:
        for e in edits:
            if e.new is REMOVE or any(e.path[: len(r)] == r for r in removed):
                continue
            parent = target
            for key in e.path[:-1]:
                parent = _child(parent, key)
            key = e.path[-1]
            if isinstance(e.old, str) and _child(parent, key) != e.old:
                raise WriteBackError(f"value at {_fmt(e.path)} changed")
            if isinstance(parent, dict | list):
                parent[key] = e.new  # type: ignore[index]
            else:
                setattr(parent, str(key), e.new)
            if _child(parent, key) != e.new:
                raise WriteBackError(f"value at {_fmt(e.path)} not written")
        for path in removed:
            parent = target
            for key in path[:-1]:
                parent = _child(parent, key)
            if isinstance(parent, list) and isinstance(path[-1], int):
                del parent[path[-1]]
            elif isinstance(parent, dict):
                parent.pop(path[-1], None)
            else:
                raise WriteBackError(f"cannot remove {_fmt(path)}")
    except WriteBackError:
        raise
    except Exception as exc:  # KeyError, IndexError, AttributeError, pydantic errors
        raise WriteBackError(f"cannot write back: {type(exc).__name__}") from exc


def _bucket(data: dict[str, Any]) -> dict[str, Any]:
    for key in ("litellm_metadata", "metadata"):
        if isinstance(data.get(key), dict):
            bucket: dict[str, Any] = data[key]
            return bucket
    bucket = data["metadata"] = {}
    return bucket


def remember(data: dict[str, Any], mark: _Mark) -> None:
    """Keep the request's call type and taint in its metadata for the answer check."""
    _bucket(data)[TAINT_KEY] = mark


def _mark(data: Mapping[str, Any]) -> _Mark | None:
    for key in ("litellm_metadata", "metadata"):
        bucket = data.get(key)
        mark = bucket.get(TAINT_KEY) if isinstance(bucket, dict) else None
        if isinstance(mark, _Mark):
            return mark
    return None


mark = _mark


# ---------------------------------------------------------------------------- streams
class _Bad(Exception):
    """A stream that cannot be read as a whole answer: blocked."""


class _Media(str):
    """A stream event string that is media (image or audio bytes), not text."""

    __slots__ = ()


def _echoed(response: Any, request: Mapping[str, Any]) -> list[str]:
    """Responses keys that echo the request's own value unchanged: not model output. Any other
    value under them (a hostile upstream may put text there) is output-checked."""
    if not isinstance(response, dict):
        return []
    return [k for k in _ECHO if k in response and response[k] == request.get(k)]


def assemble(
    views: Sequence[Any], request: Mapping[str, Any] | None = None
) -> tuple[dict[str, Any], list[str], list[_Call]]:
    """One answer from buffered stream items (plain dicts, or bytes for SSE), plus every string
    of every item (delta text joined across items, as a client joins it) and the tool calls a
    client could also see outside that answer. ``request``: its settings echoed back unchanged
    in Responses events are not output."""
    raw = [v for v in views if isinstance(v, bytes)]
    items = [v for v in views if not isinstance(v, bytes)]
    if raw and not items:  # SSE bytes, possibly torn anywhere: parsed only once joined
        return _anthropic(_sse_events(b"".join(raw)))
    if not all(_comment_only(v) for v in raw) or not all(isinstance(v, dict) for v in items):
        raise _Bad("unrecognised stream items")  # keepalive comments are the only bytes allowed
    if not items:
        return {}, [], []
    kind = items[0].get("type")
    if all(isinstance(v.get("type"), str) and v["type"].startswith("response.") for v in items):
        return _responses(items, request or {})
    if isinstance(kind, str) and all(v.get("type") in _ANTHROPIC_EVENTS for v in items):
        return _anthropic(items)
    if all(isinstance(v.get("choices"), list) for v in items):
        answer: dict[str, Any] = {}
        joined: dict[tuple[Any, ...], str] = {}  # a client reading choices[0] joins every index
        calls_at: list[Any] = []  # the one choice index that may carry tool calls
        last: Mapping[str, Any] = {}
        for v in items:
            if len(v["choices"]) > 1:
                # OpenAI sends one choice per chunk. LangChain and the Vercel AI SDK read only
                # choices[0], so the other entries would hide what they join from this check.
                raise _Bad("stream chunk has more than one choice")
            # Every chunk field is a delta: the SDK concatenates strings across chunks. A server
            # repeats id, model and object in every chunk, and the SDKs read them from the first:
            # a value repeated from the chunk before is not joined again (a long stream would
            # outgrow the scan limit on them alone).
            fresh = {k: x for k, x in v.items() if k == "choices" or last.get(k, v) != x}
            last = v
            _merge(answer, fresh)
            rest = {k: x for k, x in fresh.items() if k != "choices"}
            _join(joined, rest, (), at=("chunk",), part=())
            for choice in v["choices"]:
                calls = tool_calls(choice)
                if calls and calls_at and calls_at[0] != choice.get("index"):
                    # A choices[0] reader merges tool calls by tool index across every choice
                    # index, splicing one choice's arguments into another's call.
                    raise _Bad("tool calls under more than one choice index")
                calls_at = calls_at or ([choice.get("index")] if calls else [])
                skip = [c.arg_path for c in calls if c.arg_path]
                _join(joined, choice, skip, at=("choice",), part=())
        return answer, list(joined.values()), []
    raise _Bad("unrecognised stream items")


def _join(
    groups: dict[tuple[Any, ...], str],
    node: Any,
    skip: Any,
    *,
    at: tuple[Any, ...],
    part: Path_ | None,
    across: Sequence[tuple[Any, ...]] = (),
) -> None:
    """Every string of one stream item. Strings under ``part`` (the item's delta) are appended
    to the text of the same field at ``at`` across items, and also to that field's text at each
    key in ``across`` (a client joins parts and blocks); any other string is
    its own text, and so are the item's dict keys. Media strings are kept as :class:`_Media`."""
    names = "\n".join(dict.fromkeys(_keys(node, frozenset(skip))))
    if names:  # the same keys in every event are one text, checked once
        groups[("keys", names)] = names
    for s in strings(node, answer=True, skip=skip, every=True):
        if s.kind == "media":
            groups[("media", len(groups))] = _Media(s.text)
            continue
        if part is None or s.path[: len(part)] != part:
            # Its own text (a later value may replace it for the client): one check per text.
            groups[("own", s.text)] = s.text
            continue
        keys: list[tuple[Any, ...]] = [("delta", *at, s.path)]
        keys += [("across", *a, s.path) for a in across]
        for key in keys:
            groups[key] = groups.get(key, "") + s.text


# SSE comments a client may get: empty or a keepalive word. Any other comment text is refused.
_KEEPALIVE = frozenset({"", "ping", "keepalive", "keep-alive"})


def _keepalive(line: str) -> bool:
    return line.startswith(":") and line[1:].strip() in _KEEPALIVE


def _comment_only(raw: bytes) -> bool:
    try:
        lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
    except UnicodeDecodeError:
        return False
    return all(_keepalive(ln) for ln in lines)


def _merge(acc: dict[str, Any], new: Mapping[str, Any]) -> None:
    """Merge one chunk into the answer as the OpenAI SDK does: strings concatenate, lists of
    indexed dicts merge per ``index``, ``type`` takes the last value, ``id``/``index`` the first."""
    for k, v in new.items():
        old = acc.get(k)
        if v is None:
            continue
        if old is None and isinstance(v, dict | list):
            # Built by merging, never copied whole: nested indexed lists are merged per entry
            # as the SDK does, even within the first chunk.
            acc[k] = {} if isinstance(v, dict) else []
            _merge(acc, {k: v})
        elif old is None:
            acc[k] = v
        elif (
            k in ("id", "index", "type")
            and not isinstance(old, dict | list)
            and not isinstance(v, dict | list)
        ):
            # Scalars only: a structured value kept or replaced here would leave the check.
            if k == "type":
                acc[k] = v
        elif isinstance(old, str) and isinstance(v, str):
            acc[k] = old + v
        elif isinstance(old, dict) and isinstance(v, dict):
            if k == "function_call" and old:
                _continues(old, {k: v})
            _merge(old, v)
        elif isinstance(old, list) and isinstance(v, list):
            for part in v:
                if not _indexed(part):
                    old.append(json.loads(json.dumps(part)))
                    continue
                # The OpenAI SDK reads `index` as a list position (and choices too); other
                # clients group by its value. Both agree only when it is the entry's position.
                at = part["index"]
                if type(at) is not int or not 0 <= at <= len(old):
                    raise _Bad("stream list index is not a position")
                if at == len(old):
                    old.append({})
                    _merge(old[-1], part)
                elif isinstance(old[at], dict) and old[at].get("index") == at:
                    _continues(old[at], part)
                    _merge(old[at], part)
                else:
                    raise _Bad("stream list index is not a position")
        elif isinstance(old, str | dict | list) or isinstance(v, str | dict | list):
            # Replacing would drop the earlier value from the check, not from the client.
            raise _Bad("stream field changes type")
        else:
            acc[k] = v


def _continues(old: Mapping[str, Any], part: Mapping[str, Any]) -> None:
    """A later chunk of a tool call may only extend it. The OpenAI SDK joins a name delta (and
    keeps the first id); the Vercel AI SDK reads a name or id at a known index as a new call."""
    if part.get("id") not in (None, "") and part["id"] != old.get("id"):
        raise _Bad("stream tool call changes id")
    for k in ("function", "custom", "function_call"):
        if isinstance(part.get(k), dict) and part[k].get("name") not in (None, ""):
            raise _Bad("stream tool call name in a later chunk")


def _indexed(part: Any) -> bool:
    return isinstance(part, dict) and "index" in part


def _sse_events(raw: bytes) -> list[dict[str, Any]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _Bad("stream is not UTF-8") from exc
    events = []
    for frame in text.replace("\r\n", "\n").replace("\r", "\n").split("\n\n"):
        data: list[str] = []
        name = None
        for line in frame.split("\n"):
            if not line or _keepalive(line):
                continue
            # As the SSE spec (and the SDK's decoder): a line without a colon is a field with
            # an empty value, so a bare "event" line clears the frame's event name.
            field, colon, value = line.partition(":")
            value = value.removeprefix(" ") if colon else ""
            if field == "data":
                data.append(value)
            elif field == "event":
                if name is not None:  # the client keeps the last name: one per frame only
                    raise _Bad("SSE frame with more than one event line")
                name = value
            else:  # a comment with text, or another field: replayed raw, never parsed here
                raise _Bad("unrecognised SSE line")
        if not data:
            if name:  # an event-only frame: its name reaches the client unchecked
                raise _Bad("SSE event without data")
            continue  # keepalive comments
        try:
            event = json.loads("\n".join(data))
        except (ValueError, RecursionError) as exc:
            raise _Bad("unreadable stream event") from exc
        if not isinstance(event, dict):
            raise _Bad("unreadable stream event")
        # The Anthropic SDK reads a frame by its event name and skips one without (or a ping):
        # any other frame is not the event checked here.
        if name is None or name != event.get("type"):
            raise _Bad("stream event name does not match its data")
        events.append(event)
    return events


def _anthropic(
    events: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], list[str], list[_Call]]:
    message: dict[str, Any] = {}
    blocks: dict[int, dict[str, Any]] = {}
    started = False
    joined: dict[tuple[Any, ...], str] = {}
    jsons: dict[int, str] = {}  # partial_json per block: never a key a block could hold
    extra: list[_Call] = []
    try:
        for ev in events:
            kind = ev.get("type")
            # Events the message is not built from may hold nothing beyond their known fields.
            if kind in _BARE_EVENTS and not _BARE_EVENTS[kind].issuperset(ev):
                raise _Bad(f"unexpected field in {kind} event")
            # Tool-call input is checked as the call's arguments, not as text: only for calls
            # the final message keeps (its content blocks), where they are authorized. A call
            # anywhere else in a folded part may be replaced by a later event: authorized here,
            # and its input text-checked.
            folded = _FOLDED.get(str(kind), "")
            part = ev.get(folded) if folded else None
            calls = tool_calls(part, (folded,)) if part else []
            kept = ("content_block",) if kind == "content_block_start" else ("message", "content")
            skip = [c.arg_path for c in calls if c.arg_path and c.path[: len(kept)] == kept]
            extra += [c._replace(arg_path=None) for c in calls if c.path[: len(kept)] != kept]
            # A delta's type is one of _DELTAS (_block_delta refuses any other): not text.
            if kind == "content_block_delta":
                skip += [("delta", "partial_json"), ("delta", "type")]
            delta = ("delta",) if kind == "content_block_delta" else None
            _join(joined, ev, skip, at=(ev.get("index"),), part=delta, across=[()])
            # A repeated start would drop earlier blocks from the check, not from the replay.
            if kind == "message_start":
                if started:
                    raise _Bad("repeated message_start")
                started = True
                message = dict(ev["message"])
                blocks = dict(enumerate(json.loads(json.dumps(message.get("content") or []))))
            elif kind == "content_block_start":
                # The SDK appends blocks in arrival order and applies deltas by position.
                if int(ev["index"]) != len(blocks):
                    raise _Bad("content_block_start out of order")
                blocks[len(blocks)] = dict(ev["content_block"])
            elif kind == "content_block_delta":
                at = int(ev["index"])
                jsons[at] = jsons.get(at, "") + _block_delta(blocks[at], ev["delta"])
            elif kind == "message_delta":
                message.update(ev.get("delta") or {})
                if isinstance(ev.get("usage"), dict):
                    message["usage"] = ev["usage"]
            elif kind == "error":  # the SDK raises it, message and all
                raise _Bad("error event in stream")
            elif kind not in _ANTHROPIC_EVENTS:
                raise _Bad("unknown stream event type")  # never echoed: upstream-chosen text
        for at, raw in jsons.items():
            if raw and blocks[at].get("input"):
                # The client got the start input as sent; only the delta input is checked.
                raise _Bad("tool_use start input replaced by input deltas")
            if raw:  # as the SDK: no JSON keeps the start input
                blocks[at]["input"] = json.loads(raw, object_pairs_hook=_unique_keys)
    except _Bad:
        raise
    except Exception as exc:  # KeyError, TypeError, ValueError: malformed events
        raise _Bad("malformed stream event") from exc
    message["content"] = [blocks[i] for i in sorted(blocks)]
    return message, list(joined.values()), extra


# The one field each delta type carries, as the SDK applies it: any other shape is refused.
_DELTAS = {
    "text_delta": "text",
    "input_json_delta": "partial_json",
    "thinking_delta": "thinking",
    "signature_delta": "signature",
    "citations_delta": "citation",
}


def _block_delta(block: dict[str, Any], delta: Mapping[str, Any]) -> str:
    """Apply one delta to its block; returns its partial JSON ("" for other types)."""
    field = _DELTAS.get(str(delta.get("type")))
    if field is None or set(delta) != {"type", field}:
        raise _Bad("unrecognised content_block_delta")
    value = delta[field]
    if field == "citation" and isinstance(value, dict):
        block.setdefault("citations", []).append(value)
    elif field == "partial_json" and isinstance(value, str):
        return value
    elif field != "citation" and isinstance(value, str):
        old = block.get(field)
        block[field] = (old if isinstance(old, str) else "") + value
    else:
        raise _Bad("unrecognised content_block_delta")
    return ""


_ITEM_DONE = "response.output_item.done"
# Event type suffix -> path of the finished part text it carries.
_FINISHED = {"part.done": ("part", "text"), "text.done": ("text",), "refusal.done": ("refusal",)}


def _responses(
    events: Sequence[dict[str, Any]], request: Mapping[str, Any]
) -> tuple[dict[str, Any], list[str], list[_Call]]:
    terminal = next((e for e in reversed(events) if e["type"] in _TERMINAL), None)
    if terminal is None or not isinstance(terminal.get("response"), dict):
        raise _Bad("stream ended without a final response event")
    if terminal is not events[-1] or sum(e["type"] in _TERMINAL for e in events) > 1:
        # A client may stop at, or render, an earlier one: only one answer, the last event.
        raise _Bad("more than one final response event, or events after it")
    answer: dict[str, Any] = terminal["response"]
    # The OpenAI SDK reads a content event by its output_index alone and LiteLLM's polling
    # state by its item_id: refuse an event where the two name different items.
    by_index: dict[Any, Any] = {}
    by_id: dict[Any, Any] = {}
    done: dict[Any, Any] = {}
    # The SDK seeds its output items, by position, from response.created's output.
    created = next((e for e in events if e["type"] == "response.created"), None)
    seeded = created.get("response") if created is not None else None
    seeded = seeded.get("output") if isinstance(seeded, dict) else None
    for i, item in enumerate(seeded if isinstance(seeded, list) else []):
        item_id = item.get("id") if isinstance(item, dict) else None
        by_index[i] = item_id
        if isinstance(item_id, str):
            by_id.setdefault(item_id, i)
    for ev in events:
        if "output_index" not in ev:
            continue
        index = ev["output_index"]
        item = ev.get("item")
        item_id = item.get("id") if isinstance(item, dict) else ev.get("item_id")
        if type(index) is not int or not isinstance(item_id, str | None):
            raise _Bad("malformed output_index or item_id")
        if ev["type"] == "response.output_item.added":
            by_index.setdefault(index, item_id)
            by_id.setdefault(item_id, index)
        if (
            by_index.get(index, item_id) != item_id
            or by_id.get(item_id, index) != index
            # Later checks key on the event's own item_id: an `item` naming another one is a decoy.
            or ev.get("item_id", item_id) != item_id
        ):
            raise _Bad("stream event does not match the item at its output_index")
        if ev["type"] == _ITEM_DONE:
            done[index] = item
    if answer.get("output") is None:
        # As the SDK: a final response without output is rebuilt from the finished items.
        answer = {**answer, "output": [done[i] for i in sorted(done)]}
    elif not isinstance(answer.get("output"), list):
        raise _Bad("final response output is not a list")
    final = {c.id: c for c in tool_calls(answer) if c.id}
    # Argument streams: what a client reading deltas (or the .done event) gets as arguments.
    versions: dict[Any, list[str]] = {}
    deltas: dict[Any, str] = {}
    names: dict[Any, list[str]] = {}
    for ev in events:
        if "arguments" in ev["type"] or "tool_call_input" in ev["type"]:
            if any(
                k in ev and not isinstance(ev[k], str)
                for k in ("delta", "arguments", "input", "name")
            ):
                raise _Bad("streamed tool-call name or arguments are not a string")
            if "name" in ev:  # a client may run the call the event names, not the final one
                names.setdefault(ev.get("item_id"), []).append(ev["name"])
            if isinstance(ev.get("delta"), str):
                deltas[ev.get("item_id")] = deltas.get(ev.get("item_id"), "") + ev["delta"]
            for key in ("arguments", "input"):
                if isinstance(ev.get(key), str):
                    versions.setdefault(ev.get("item_id"), []).append(ev[key])
    for item_id, text in deltas.items():
        versions.setdefault(item_id, []).append(text)
    for item_id, seen in versions.items():
        call = final.get(item_id)
        if call is None or any(v != call.arguments for v in seen):
            raise _Bad("streamed tool-call arguments differ from the final response")
    for item_id, seen in names.items():
        call = final.get(item_id)
        if call is None or any(n != call.name for n in seen):
            raise _Bad("streamed tool-call name differs from the final response")
    groups: dict[tuple[Any, ...], str] = {}
    if _seeded(events):
        # The SDK starts a part's text from its seed and appends deltas and later parts by
        # position, not stream order: no join here matches it. Normal providers (OpenAI, LiteLLM's
        # chat bridge) seed parts empty, as tool_use start input; anything else is refused.
        raise _Bad("non-empty seeded part text")
    extra: list[_Call] = []
    last: dict[tuple[Any, ...], tuple[int, int]] = {}  # each item's latest delta part, per kind
    for ev in events:
        kind = ev["type"]
        if ev is terminal:
            # Its response is the answer, checked as such; the rest of the replayed envelope here.
            envelope = {k: v for k, v in ev.items() if k != "response"}
            _join(groups, envelope, [], at=(kind,), part=None)
            continue
        calls = tool_calls(ev)
        for call in calls:
            known = final.get(call.id or "")  # a call that differs from it is checked as is
            if (
                known is None
                or known.name != call.name
                or call.arguments not in ("", None, known.arguments)
            ):
                # Its argument path is within the event, not the final response: no skip there.
                extra.append(call._replace(arg_path=None))
        skip = [*(c.arg_path for c in calls if c.arg_path)]
        skip += [("response", k) for k in _echoed(ev.get("response"), request)]
        if "arguments" in kind or "tool_call_input" in kind:  # matched the final call above
            skip += [("delta",), ("arguments",), ("input",)]
        # One key per item whichever of item_id (AI SDK) and output_index (OpenAI SDK) an event
        # leaves out: the mapping check above ties the two together when both are present.
        ref = ev.get("item_id")
        if not isinstance(ref, str):
            index = ev.get("output_index")
            ref = by_index.get(index) or index
        item = (kind, ref)
        at_part = (ev.get("content_index"), ev.get("summary_index"))
        delta = ("delta",) if kind.endswith(".delta") else None
        # A finished part's text (output_text.done, content_part.done, ...) a client may print
        # or join as it does deltas: joined the same way, not checked alone.
        finished = next((p for end, p in _FINISHED.items() if kind.endswith(end)), None)
        if delta:
            if not all(p is None or type(p) is int for p in at_part):
                raise _Bad("malformed content_index or summary_index")
            # The Vercel AI SDK joins an item's deltas in stream order whatever the part, the
            # OpenAI SDK by part position: they agree only if no delta goes back to an earlier part.
            pos = (
                -1 if at_part[0] is None else at_part[0],
                -1 if at_part[1] is None else at_part[1],
            )
            if last.setdefault(item, pos) > pos:
                raise _Bad("text delta for an earlier part of its item")
            last[item] = pos
        # Joined per part, per item (as the AI SDK joins) and across the stream (a printing loop).
        _join(
            groups, ev, skip, at=(*item, *at_part), part=delta or finished, across=[(kind,), item]
        )
    # A client may render output_text of any response snapshot (response.created, in_progress)
    # or of the finished items: their text parts joined as check_answer joins the answer's.
    snapshots = [e.get("response") for e in events if e is not terminal]
    # Each finished item as the client gets it: a later one at the same index does not replace it.
    snapshots += [{"output": [e.get("item")]} for e in events if e["type"] == _ITEM_DONE]
    snapshots.append({"output": [done[i] for i in sorted(done)]})
    for snap in snapshots:
        if isinstance(snap, dict):
            _parts(groups, snap, [(k,) for k in _echoed(snap, request)])
    return answer, list(groups.values()), extra


def _part_key(s: _Str) -> Path_ | None:
    """The group a client joins answer string ``s`` into (Anthropic text blocks, Responses
    output_text parts across message items), or None for a string read alone."""
    if s.path[-1] in ("text", "thinking") and isinstance(s.holder, dict):
        if s.holder.get("type") in ("text", "output_text"):
            return tuple(p for p in s.path if not isinstance(p, int))
    if s.path[-1] == "refusal" and isinstance(s.holder, dict) and s.holder.get("type") == "refusal":
        # A Responses refusal part is shown in line with the text parts: joined with them.
        return (*(p for p in s.path[:-1] if not isinstance(p, int)), "text")
    return None


def _parts(groups: dict[tuple[Any, ...], str], node: Any, skip: Any) -> None:
    """The ``text``/``output_text`` parts of ``node`` joined across message items and parts."""
    parts: dict[tuple[Any, ...], str] = {}
    for s in strings(node, answer=True, skip=skip):
        if s.kind == "text" and s.path[-1] in ("text", "refusal") and (key := _part_key(s)):
            parts[key] = parts.get(key, "") + s.text
    for key, text in parts.items():
        groups[("parts", len(groups), key)] = text


def _seeded(events: Sequence[dict[str, Any]]) -> bool:
    """Whether a Responses stream starts a part with non-empty text or refusal, where the
    OpenAI SDK snapshot reads seeds: response.created's output, output_item.added's item, a
    ``*part.added`` part (content or summary)."""
    for ev in events:
        kind = ev["type"]
        if kind == "response.created":
            created = ev.get("response")
            items = created.get("output") if isinstance(created, dict) else None
        elif kind == "response.output_item.added":
            items = [ev.get("item")]
        elif kind.endswith("part.added"):
            items = [{"content": [ev.get("part")]}]
        else:
            continue
        for item in items if isinstance(items, list) else []:
            for where in ("content", "summary"):
                parts = item.get(where) if isinstance(item, dict) else None
                for p in parts if isinstance(parts, list) else []:
                    if isinstance(p, dict) and any(p.get(f) for f in ("text", "refusal")):
                        return True
    return False


# ---------------------------------------------------------------------------- final body
class _Stop(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


Stop = _Stop


@dataclasses.dataclass
class _Walk:
    """Everything in a provider-bound body the final check reads, collected in one pass:
    dicts and lists (structure), strings with their paths, dict keys and numbers (``fixed``),
    and base64 media. A string holding JSON is walked again, decoded (provider mappers
    json.loads tool arguments), as text only."""

    deadline: float
    dicts: list[tuple[Path_, Mapping[str, Any]]] = dataclasses.field(default_factory=list)
    lists: list[tuple[Path_, list[Any]]] = dataclasses.field(default_factory=list)
    texts: list[tuple[Path_, str, int]] = dataclasses.field(default_factory=list)  # with depth
    fixed: list[str] = dataclasses.field(default_factory=list)
    media: list[Path_] = dataclasses.field(default_factory=list)
    size: int = 0

    def tick(self) -> None:
        if time.monotonic() > self.deadline:
            raise _Stop("timeout")

    def walk(self, node: Any, path: Path_, depth: int, key: Any = None) -> None:
        """``depth``: how many JSON strings deep (0: the body itself). ``key``: the dict key
        that holds ``node`` (or the list it is in)."""
        if isinstance(node, Mapping):
            self.tick()
            if depth == 0:
                self.dicts.append((path, node))
            for k, v in node.items():
                self.fixed.append(str(k))
                if depth == 0 and _call_args(node, key, k):
                    # Decoded by the mapper (json.loads): text only, as while a JSON string.
                    self.walk(v, (*path, k), depth + 1, k)
                else:  # redacted_thinking data is opaque model state, not media (as strings())
                    opaque = node.get("type") == "redacted_thinking"
                    self.walk(v, (*path, k), depth, None if opaque else k)
        elif isinstance(node, list):
            self.tick()
            if depth == 0:
                self.lists.append((path, node))
            for i, v in enumerate(node):
                self.walk(v, (*path, i), depth, key)
        elif isinstance(node, str):
            if depth == 0 and _media(key, node):
                self.media.append(path)
                if _opaque_media(node):
                    return
                # Readable after its prefix (message text "data:text/plain,..."): screened too.
            self.size += len(node)
            if self.size > FINAL_MAX_CHARS:
                raise _Stop("size_limit")
            self.texts.append((path, node, depth))
            if depth < _JSON_DEPTH and node.lstrip()[:1] in ("{", "["):
                try:
                    inner = json.loads(node)
                except (ValueError, RecursionError):
                    return
                self.walk(inner, (*path, "(json)"), depth + 1)
        elif isinstance(node, int | float) and not isinstance(node, bool):
            self.fixed.append(json.dumps(node))


# Keys provider bodies keep media bytes under (OpenAI, Anthropic, Gemini; Bedrock; Ollama).
_MEDIA_KEYS = _MEDIA | {"bytes", "images"}
_CALL_BLOCKS = frozenset({"tool_use", "server_tool_use", "mcp_tool_use"})
# Client tool types LiteLLM's mappers rename (web_search_preview to web_search_options, then the
# provider's web search tool; mcp to mcp_servers): the name the request hook allowed still counts.
_RENAMED = {"web_search": ("web_search_preview",), "mcp_servers": ("mcp",)}


def _call_args(node: Mapping[str, Any], key: Any, k: Any) -> bool:
    """``node[k]`` is a tool call's arguments or result a mapper decoded into an object
    (Anthropic tool_use ``input``, Bedrock toolUse ``input``, Gemini function_call ``args`` and
    function_response ``response``, Ollama tool_calls ``function.arguments``): data the model
    or a tool wrote, never a file or media the provider resolves."""
    if k == "input":
        return node.get("type") in _CALL_BLOCKS or key == "toolUse"
    if k == "arguments":  # still a JSON string everywhere else: read as one
        return key == "function" and isinstance(node[k], Mapping)
    if k == "response":  # Gemini reads a part only from its sibling "parts" (or a $ref string)
        return key in ("functionResponse", "function_response")
    return k == "args" and key in ("functionCall", "function_call")


# Keys whose scalar values the keyed scan skips in a schema (their text is still scanned as
# is): JSON Schema words that describe a field, not hold its value ({"password": {"type":
# "string"}} is a password field's schema, not "password: string"). Only in a tool or response
# schema: elsewhere (tool-call inputs, history, metadata) and under a value keyword such a key is
# data, and a dict under one is always read ({"description": {"password": x}} is data).
_UNKEYED = frozenset(
    {"type", "description", "title", "format", "pattern", "$ref", "$schema", "$id", "$comment"}
    | {"required", "nullable", "minLength", "maxLength", "minimum", "maximum", "propertyOrdering"}
    | {"contentEncoding", "contentMediaType", "multipleOf", "exclusiveMinimum"}
    | {"exclusiveMaximum", "minItems", "maxItems", "minProperties", "maxProperties"}
    | {"uniqueItems", "readOnly", "writeOnly", "deprecated", "$anchor", "$dynamicRef"}
)
# Top-level keys holding tool or response schemas (request and provider bodies).
_SCHEMA_ROOTS = frozenset(
    {"tools", "functions", "toolConfig", "tool_config", "response_format", "text", "format"}
    | {"output_format", "output_config", "generationConfig", "generation_config"}
)
_SCHEMA_VALUES = frozenset({"default", "const", "enum", "examples", "input_examples"})
# Schema keys whose own keys are field names (a property named "default" or "type"), not words.
_FIELD_MAPS = frozenset({"properties", "patternProperties", "$defs", "definitions"})


def _keyed(dlp: DlpPolicy, node: Any) -> list[str] | None:
    """:meth:`DlpPolicy.keyed_texts` of ``node`` (a whole body) without the scalars under
    :data:`_UNKEYED` in its tool and response schemas, so a schema with a ``password``
    property is no credential; its ``default``, ``const``, ``enum`` and ``examples`` still
    are. A top-level ``prompt_cache_key`` is an id despite its name. A JSON string (OpenAI
    ``function.arguments``) is read decoded, its keys labelling its values. Only texts a key
    labelled: a plain string scanned in place may still be redacted there. None: too deep
    (fail closed)."""
    plain: set[str] = set()

    def drop(v: Any, depth: int, schema: bool, names: bool = False, json_depth: int = 0) -> Any:
        # names: v's keys are field names (v is a schema's properties map), so a field named
        # default or title is neither a value keyword nor a dropped word.
        if depth > MAX_ARG_DEPTH:  # keyed_texts refuses past this anyway
            return v
        if isinstance(v, Mapping):
            plain.update(map(str, v))
            if names:
                return {k: drop(x, depth + 1, schema, json_depth=json_depth) for k, x in v.items()}
            return {
                k: drop(
                    x,
                    depth + 1,
                    (schema or (depth == 0 and k in _SCHEMA_ROOTS)) and k not in _SCHEMA_VALUES,
                    schema and k in _FIELD_MAPS,
                    json_depth,
                )
                for k, x in v.items()
                if not (schema and k in _UNKEYED and _scalars(x))
                and not (depth == 0 and k == "prompt_cache_key")
            }
        if isinstance(v, list):
            return [drop(x, depth + 1, schema, json_depth=json_depth) for x in v]
        if isinstance(v, str) and json_depth < _JSON_DEPTH and v.lstrip()[:1] in ("{", "["):
            with contextlib.suppress(ValueError, RecursionError):
                return drop(json.loads(v), depth + 1, schema, json_depth=json_depth + 1)
        if isinstance(v, str):
            plain.add(v)
        elif isinstance(v, int | float) and not isinstance(v, bool):
            plain.add(json.dumps(v))
        return v

    texts = dlp.keyed_texts(drop(node, 0, False))
    return None if texts is None else [t for t in texts if t not in plain]


keyed = _keyed


def _scalars(v: Any) -> bool:
    """A scalar, or a list of them (``"type": ["string", "null"]``, ``"required": [...]``)."""
    return not isinstance(v, Mapping) and not (
        isinstance(v, list) and any(isinstance(x, Mapping | list) for x in v)
    )


def _media(key: Any, value: str) -> bool:
    """Inline media: a data URI, or a long base64 run under a media key (shorter: scanned)."""
    return bool(_DATA_URI.match(value)) or (
        key in _MEDIA_KEYS and len(value) >= 64 and bool(_BASE64.fullmatch(value))
    )


def _opaque_media(value: str) -> bool:
    """Media no scanner reads: a bare base64 run, or a data URI whose payload is one."""
    head, sep, payload = value.partition(",")
    if not sep:
        return bool(_BASE64.fullmatch(value))
    return head.rstrip().lower().endswith(";base64") and bool(_BASE64.fullmatch(payload))


def _tool_entry(path: Path_) -> bool:
    """A tool definition: an item of a ``tools`` list outside the conversation."""
    return (
        len(path) > 1
        and path[-2] == "tools"
        and isinstance(path[-1], int)
        and not {"messages", "contents", "input"} & set(path)
    )


def _hosted(tool: Mapping[str, Any]) -> tuple[str, ...]:
    """The policy names that allow a provider-run tool, () for a function: its type (as the
    request hook names a native tool) or that type undated (Anthropic server tools); a Gemini
    or Bedrock built-in by its key, its snake_case, or the name of the option it comes from."""
    kind = tool.get("type")
    if isinstance(kind, str) and kind not in ("function", "custom"):
        return kind, _DATED.sub("", kind)
    for key in tool:
        if key in _FOREIGN and key not in ("toolSpec", "cachePoint"):
            snake = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", key).lower()
            if key == "systemTool" and tool[key] == {"name": "nova_grounding"}:
                return key, snake, "web_search"  # Bedrock's mapping of web_search_options (Nova)
            return key, snake, _HOSTED_KEYS.get(key, snake)
    return ()


def _file_ref(node: Mapping[str, Any]) -> bool:
    """A provider-side file the check cannot read (OpenAI and Anthropic file ids, Anthropic
    container uploads, Gemini file data: one with a file URI, not a schema property so named).
    Container ids and ``file_ids`` count only in a hosted tool's settings (_tool_refs)."""
    gemini = (node.get(k) for k in ("fileData", "file_data"))
    return (
        isinstance(node.get("file_id"), str)
        or node.get("type") == "container_upload"
        or any(isinstance(v, Mapping) and {"fileUri", "file_uri"} & v.keys() for v in gemini)
    )


def _still_flagged(
    scanner: InjectionScanner,
    text: str,
    depth: int,
    signals: Sequence[str],
    screened: Collection[str],
    w: _Walk,
) -> bool:
    """Whether ``text`` (with ``signals``, flagged whole) stays flagged once the request hook's
    weak strings in it (``screened``: screened alone, signals too weak to flag) are screened
    apart, as the request hook did and as providers that keep them apart are: a mapper that
    joins them (text parts, a system prompt merged into the first turn, tool definitions
    written into the prompt) adds no refusal. Everything else in ``text`` (the mapper's or the
    operator's text, never screened alone) and any signal only the join makes counts with each
    of them, so it refuses as before. A tool result's string (:class:`_ToolText`) counts
    its own signals as :func:`_tool_counted`, as in the request hook."""
    spans: list[tuple[int, int]] = []
    tool_spans: set[tuple[int, int]] = set()
    # As written, JSON-escaped, as Python writes it in a dict's str() (Ollama's tool prompt), or
    # stripped, as a chat template writes a message (litellm_gate._texts). A text also screened
    # as other than a tool result counts in full.
    forms: dict[str, bool] = {}
    for t in screened:
        for f in filter(None, (t, json.dumps(t)[1:-1], repr(t)[1:-1], t.strip())):
            forms[f] = forms.get(f, True) and isinstance(t, _ToolText)
    for form in sorted(forms, key=len, reverse=True):
        at = text.find(form)
        while at >= 0:
            w.tick()
            end = at + len(form)
            free = all(end <= lo or hi <= at for lo, hi in spans)
            if free:
                spans.append((at, end))
                if forms[form]:
                    tool_spans.add((at, end))
            at = text.find(form, end if free else at + 1)
    if not spans:
        return True

    def found(lo: int, hi: int) -> set[str]:
        piece = text[lo:hi]  # off the text's start: no start-anchored signal (see _final)
        return set(scanner.scan(piece if lo == 0 and not depth else f" {piece}").signals)

    cuts = sorted({0, len(text), *(x for span in spans for x in span)})
    own = [found(lo, hi) for lo, hi in spans]
    rest = [found(lo, hi) for lo, hi in itertools.pairwise(cuts) if (lo, hi) not in spans]
    shared = set().union(*rest) | (set(signals) - set().union(*own))
    own = [
        _tool_counted(sig) if span in tool_spans else sig
        for sig, span in zip(own, spans, strict=True)
    ]
    weight = {s.name: s.weight for s in scanner.signals}
    return any(
        min(sum(weight.get(n, 1.0) for n in sig | shared), 1.0) >= scanner.threshold for sig in own
    )


# ---------------------------------------------------------------------------- the checks
class _Memo:
    """Scan verdicts by a digest of the text (never the text itself), least recently used
    dropped past :data:`MEMO_ENTRIES`: a coding client resends the whole history every turn,
    and the final-body gate reads what the request hook just read. A verdict holds no text."""

    def __init__(self) -> None:
        self.items: dict[tuple[Any, ...], Any] = {}
        self.lock = threading.Lock()

    def get(self, key: tuple[Any, ...], text: str, compute: Callable[[], Any]) -> Any:
        digest = hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=20).digest()
        k = (*key, digest)
        with self.lock:
            if k in self.items:
                value = self.items[k] = self.items.pop(k)
                return value
        value = compute()
        with self.lock:
            self.items[k] = value
            if len(self.items) > MEMO_ENTRIES:
                del self.items[next(iter(self.items))]
        return value


class _Scanner(InjectionScanner):
    """``inner``'s verdicts, remembered (:class:`_Memo`), and for a text past its scan limit
    up to :data:`FINAL_MAX_CHARS`, the signals of its overlapping windows (a signal spans far
    less than half a window) instead of a truncated scan. shortcut: hidden_characters counts
    invisible characters per window, so three spread over separate windows do not add up."""

    def __init__(self, inner: InjectionScanner) -> None:
        super().__init__(inner.threshold, max_scan_chars=FINAL_MAX_CHARS)
        self.signals = inner.signals
        self.inner = inner
        self.memo = _Memo()

    def scan(self, text: str) -> ScanResult:
        weight = {s.name: s.weight for s in self.signals}
        if len(text) > FINAL_MAX_CHARS or len(text) <= self.inner.max_scan_chars:
            r = self.memo.get((), text, lambda: self.inner.scan(text))
            r = dataclasses.replace(r, signals=list(r.signals))
            served = _SERVED.get()
            if served is not None and "fake_delimiter" in r.signals and not self._served(text):
                r.signals.remove("fake_delimiter")
                r.score = min(sum(weight.get(n, 0.6) for n in r.signals), 1.0)
                r.flagged = r.score >= self.threshold
            return r
        found: set[str] = set()
        # One short of the limit: a window off the start gets a leading space.
        for lo, hi in _windows([text], size=self.inner.max_scan_chars - 1):
            _live()
            # Off the text's start: no start-anchored signal (a "## System" heading) applies.
            found.update(self.scan(text[lo:hi] if lo == 0 else f" {text[lo:hi]}").signals)
        # exfil_markdown's reference form (an image reference, then anywhere after it a
        # definition with a query) can span more than a window: read once on the whole text.
        ref = next((s for s in self.signals if s.name == "exfil_markdown"), None)
        if ref is not None and ref.name not in found and ref.pattern.search(text):
            found.add(ref.name)
        hits = [s.name for s in self.signals if s.name in found]
        if "hidden_characters" in found:
            hits.insert(0, "hidden_characters")
        score = min(sum(weight.get(n, 0.6) for n in hits), 1.0)
        return ScanResult(score=score, signals=hits, flagged=score >= self.threshold)

    def _served(self, text: str) -> bool:
        """Whether a fake_delimiter token in ``text`` is special on the served model: a served
        family's, one every model reads, or one only a folded view shows (fails closed)."""
        served = _SERVED.get() or frozenset()
        delimiter = next(s.pattern for s in self.signals if s.name == "fake_delimiter")
        found = False
        for view in (text, InjectionScanner.normalize(text)):
            for m in delimiter.finditer(view):
                found = True
                name = re.sub(r"[<>\[\]|\uff5c/]", "", m.group()).lower().replace("\u2581", "_")
                families = _TOKEN_FAMILIES.get(name)
                if families is None or families & served:
                    return True
        return not found


@dataclass
class _Ctx:
    log: AuditLogger
    mw: AgentMiddleware
    guard: ToolGuard
    session: Session
    policy_name: str


class Checker:
    """Request and answer checks on plain data. Raises :class:`Blocked` in enforce mode;
    monitor mode audits what enforce would have done and changes nothing."""

    def __init__(self, config: PluginConfig, scanner: InjectionScanner | None = None) -> None:
        self.config = config
        self.scanner = _Scanner(scanner or InjectionScanner())  # one for all calls
        self.memo = _Memo()

    def timeout(self, chars: int) -> float:
        """The time a check of ``chars`` characters gets (see :data:`CHECK_S_PER_CHAR`)."""
        base = self.config.timeout_s
        return max(base, min(base + chars * CHECK_S_PER_CHAR, MAX_CHECK_S))

    def _upstream(self, text: str, cap: bool = True) -> DlpResult:
        """``dlp.scan(text, "upstream")``, its matches remembered (:class:`_Memo`). A text past
        the detectors' scan limit, up to :data:`FINAL_MAX_CHARS`, is read in overlapping
        windows: its matches, its text unchanged (the caller refuses an acted match there)."""
        dlp = self.config.dlp
        if len(text) > FINAL_MAX_CHARS:
            return dlp.scan(text, "upstream", cap=cap)  # scan_limit
        if len(text) <= DEFAULT_MAX_SCAN_CHARS:
            key = ("upstream", dlp.clock().date())  # allowlist entries expire by the day
            found = self.memo.get(key, text, lambda: tuple(dlp.find(text, "upstream")))
            return dlp._result(text, list(found), cap)
        seen: dict[tuple[int, int, str], DlpMatch] = {}
        for lo, hi in _windows([text]):
            _live()
            for m in self._upstream(text[lo:hi], cap=False).matches:
                at = lo + m.offset
                seen.setdefault((at, m.length, m.kind), dataclasses.replace(m, offset=at))
        matches = sorted(seen.values(), key=lambda m: m.offset)
        # Its action and records only: the windows' spans can overlap, so nothing is rewritten.
        return dataclasses.replace(dlp._result("", matches, False), text=text)

    def _escaped(self, text: str, path: str, found: set[tuple[str, str, str]]) -> list[DlpMatch]:
        """The gateway's :func:`~agentsec.gateway.outbound.escaped` (string escapes decoded
        anywhere in ``text``, level by level, as blocks) read through :meth:`_upstream`, so a long
        text is scanned in windows as it is raw, not refused for its size. HTML references
        (&quot;, &#95;) are decoded there too."""
        if "\\" not in text and not ENTITY_REF.search(text):
            return []
        from agentsec.gateway.outbound import escaped  # imports this module: not at the top

        dlp = self.config.dlp
        scan = SimpleNamespace(scan=lambda t, _s: self._upstream(t), strictest=dlp.strictest)
        return escaped(text, path, scan, found)  # type: ignore[arg-type]

    @property
    def enforce(self) -> bool:
        return self.config.mode == "enforce"

    def _logger(self, data: Mapping[str, Any], who: Mapping[str, Any]) -> AuditLogger:
        dlp = self.config.dlp
        actor = who.get("actor") or "anonymous"
        # The client may set LiteLLM's call id (x-litellm-call-id): bound to the key, so one
        # key cannot file its records under another key's call.
        call_id = _text(data.get("litellm_call_id"))
        owner = who.get("key_hash") or actor
        session = _sha256(f"{owner}\0{call_id}")[:32] if call_id else uuid.uuid4().hex
        log = self.config.audit.bind(
            actor=actor, session_id=session, email_key=dlp.fingerprint_key, detectors=dlp.detectors
        )
        if CANCEL.get() is not None:
            log.sink = _LiveSink(log.sink)
        if self.config.risk is not None:
            # One count per hook call: the session id comes from a call id the client may
            # set, so a repeated one must not fold every request into one.
            risk, nonce = self.config.risk, uuid.uuid4().hex
            log.observer = lambda lg, rec: risk.observe(lg, rec, nonce)
            log._risk_request = nonce  # type: ignore[attr-defined]
        return log

    def _ctx(self, data: Mapping[str, Any], who: Mapping[str, Any]) -> _Ctx:
        """Per-call state. Team policy by the authenticated key's team, never a client field."""
        log = self._logger(data, who)
        cfg = self.config
        policy, name = self._policy(who)
        guard = ToolGuard(policy, audit=log, dlp=cfg.dlp)
        mw = AgentMiddleware(
            guard=guard,
            output_guard=cfg.output_guard,
            scanner=self.scanner,
            audit=log,
            block_on_injection=cfg.block_on_injection,
            spotlight_untrusted=False,
        )
        return _Ctx(log, mw, guard, Session(id=log.session_id), name)

    def _policy(self, who: Mapping[str, Any]) -> tuple[Policy, str]:
        team = who.get("team")
        if team is not None and team in self.config.team_policies:
            return self.config.team_policies[team], f"team:{team}"
        return self.config.policy, "default"

    def _block(self, c: _Ctx, code: str, message: str, status: int = 400, **data: Any) -> None:
        c.log.log("litellm_input_blocked", code=code, enforced=self.enforce, **data)
        if self.enforce:
            raise Blocked(code, message, status=status)

    # ------------------------------------------------------------------ request
    def check_request(
        self,
        data: dict[str, Any],
        call_type: str,
        who: Mapping[str, Any],
        *,
        source: str = "request",
    ) -> tuple[list[Edit], _Mark]:
        """Check the client request. Returns the edits to apply (none in monitor mode) and the
        mark to :func:`remember`. Reads ``data``, never changes it (it notes :data:`CALLER`
        and :data:`SCREENED` on the call's LiteLLM logging object). ``source``: ``retrieved``
        for context LiteLLM added to a request already checked (no second request record)."""
        served = _SERVED.set(_families(_served_models(data)))
        joins = _JOINS.set(_Joins())
        try:
            return self._check_request(data, call_type, who, source)
        except _Stop as stop:  # too_many_parts: a text run too costly to check (see _windows)
            msg = "request has too many text parts to check"
            self._block(self._ctx(data, who), stop.reason, msg)
            raise  # monitor mode: a check that failed, recorded and let through
        finally:
            _JOINS.reset(joins)
            _SERVED.reset(served)

    def _check_request(
        self, data: dict[str, Any], call_type: str, who: Mapping[str, Any], source: str
    ) -> tuple[list[Edit], _Mark]:
        call = data.get("litellm_logging_obj")
        if call is not None:
            setattr(call, CALLER, dict(who))
        c = self._ctx(data, who)
        if source == "request":
            c.log.log(
                "litellm_request",
                litellm_call_id=_text(data.get("litellm_call_id")),
                team=who.get("team"),
                key_hash=who.get("key_hash"),
                end_user=who.get("end_user"),
                role=who.get("role"),
                model=_text(data.get("model")),
                call_type=call_type,
                policy=c.policy_name,
                mode=self.config.mode,
            )
        if call_type not in COVERED:
            if call_type in self.config.unguarded:
                c.log.log("litellm_unguarded", call_type=call_type)
            else:
                msg = "this endpoint is not covered by the agentsec guardrail"
                self._block(c, "unsupported_route", msg, status=403, call_type=call_type)
            return [], _Mark((call_type,))
        if self.config.reject_prefill and _prefilled(data):
            msg = "the last message is the assistant's (prefill); end with a user turn"
            self._block(c, "assistant_prefill", msg)
        edits: list[Edit] = []
        self._params(c, data, call_type)
        sent = self._tools(c, data, edits)
        operator = _operator_keys(data)
        body = {
            k: v
            for k, v in data.items()
            if (k not in _CONTROL or (k == "metadata" and call_type in _CLIENT_METADATA))
            and k not in _TOOL_KEYS
            and k not in operator
        }
        # Every text run checked joined below is within one of these: one too costly to scan is
        # refused before any is scanned (see _windows), and they set the request's budget.
        _join_budget(joins := _upstream_joins(body))
        for _, group in joins:
            _windows(group, budget=True)
        found = strings(body, answer=False)
        if call_type in _EMBEDDINGS:
            found = [_embedded(s) for s in found]
        texts = [s for s in found if s.kind == "text"]
        # Strings the walk leaves out (signatures, encrypted content, token copies) still go
        # upstream, and LiteLLM's bridges may turn them into prompt text: screened, and not
        # rewritable in place.
        seen = {s.path for s in found}
        texts += [
            _Str("fixed", s.path, s.text, None)
            for s in strings(body, answer=False, every=True)
            if s.path not in seen and s.path[-1] not in _STRUCTURAL
        ]
        # Control keys a provider still gets (see _CONTROL): headers and ids, the client's model
        # string (a wildcard route sends it), metadata.user_id (LiteLLM's Anthropic mapper) and
        # the client's metadata the proxy keeps as requester_metadata (Vertex labels).
        owned = ("litellm_metadata",) if call_type in _CLIENT_METADATA else _BUCKETS
        sent_ctl: dict[str, Any] = {k: data[k] for k in (*_SENT, "model") if k in data}
        for k in owned:
            if isinstance(b := data.get(k), dict):
                req = b.get("requester_metadata")
                sent_ctl[k] = {
                    "user_id": b.get("user_id"),
                    # Its headers are the proxy's own logging copy; labels take strings only.
                    "req": {x: v for x, v in req.items() if x != "headers"}
                    if isinstance(req, dict)
                    else None,
                }
        forwarded = [
            s.text for s in strings(sent_ctl, answer=False, every=True) if not _credential(s.path)
        ]
        texts += [
            _Str("fixed", ("(forwarded keys)",), t, None)
            for t in dict.fromkeys([*forwarded, *(t for _, t in _fixed(sent_ctl))])
            if t
        ]
        # Screened unhidden; the prompt record gets a copy with labelled values hidden (an
        # injection under {"secret": {"type": ...}} must still be screened).
        shown = _fixed_shown(body)
        fixed = "\n".join(shown)
        fixed_record = "\n".join(shown.values())
        if fixed:
            texts.append(_Str("fixed", ("(keys and ids)",), fixed, None))
        # Tool settings that go upstream: every string whatever its key (in a JSON Schema
        # `signature` or `logprobs` is an ordinary keyword), screened and DLP-checked. They are
        # not rewritten in place, so a DLP redact or block there refuses. Each keeps its path:
        # the prompt record redacts a value under a credential key (an MCP token) by it.
        settings = [
            _Str("fixed", ("(tool settings)", *s.path), s.text, None)
            for s in strings(sent, answer=False, every=True)
            if s.text
        ]
        named = {s.text for s in settings}
        settings_shown = {t: m for t, m in _fixed_shown(sent).items() if t not in named}
        texts += settings + [_Str("fixed", ("(tool settings)",), t, None) for t in settings_shown]
        if call_type not in _EMBEDDINGS:
            # Embeddings are not acted on, and documents that quote an injection would fail.
            views = [
                _Str("fixed", (*s.path, "(decoded)"), d, None)
                for s in texts
                if (d := _decoded(s.text))
            ]
            # The prompt record: each string redacted by the labels on its path (see _Labels).
            # Forwarded headers and ids are not prompt text, and their names (by which the
            # audit logger redacts credentials) are gone once joined: kept out of it. A decoded
            # view (all keys, then all values) is a scan aid whose raw text is in it already.
            body_labels, sent_labels = _Labels(body), _Labels(sent)
            record = [
                fixed_record
                if s.path == ("(keys and ids)",)
                else settings_shown[s.text]
                if s.path == ("(tool settings)",)
                else sent_labels(s.path[1:], s.text)
                if s.path[:1] == ("(tool settings)",)
                else body_labels(s.path, s.text)
                for s in texts
                if s.path != ("(forwarded keys)",)
            ]
            runs = _upstream_joins(body, turns=True)
            # The content lists and the record are scanned joined below: their windows come out
            # of the request's join budget now, so a request past it is refused before any scan.
            lists: dict[Path_, list[str]] = {}
            for s in texts:
                if len(s.path) > 2 and s.path[-1] == "text" and isinstance(s.path[-2], int):
                    lists.setdefault(s.path[:-2], []).append(s.text)
            if sum(map(len, record)) <= DEFAULT_MAX_SCAN_CHARS:  # else withheld, not scanned
                lists[("(record)",)] = record
            for group in lists.values():
                if len(group) > 1:
                    _windows(group, budget=True)
            tool = {s.path for s in [*texts, *views] if _in_tool_result(body, s.path)}
            old: set[Path_] = set()  # strings re-sent from history the window already read
            if self.config.risk is not None:
                new = {
                    key: self.config.risk.novel(c.log.actor, items)
                    for key in ("messages", "input")
                    if isinstance(items := data.get(key), list)
                }
                old = {s.path for s in [*texts, *views] if not _fresh(data, new, s.path)}
                self.config.risk.observe_texts(  # the caller's own new text
                    c.log,
                    [s.text for s in texts if s.path not in tool and s.path not in old],
                    getattr(c.log, "_risk_request", None),
                )
            weak = self._screen(c, [*texts, *views], record, runs, source, tool, old)
            # For the final-body gate, on the in-process object LiteLLM sends this call with.
            if weak and call is not None:
                setattr(call, SCREENED, (*getattr(call, SCREENED, ()), *weak))
        tools = sent.get("tools")
        refs = [
            dataclasses.replace(s, path=("tools", i, *s.path))
            for i, t in enumerate(tools if isinstance(tools, list) else ())
            if isinstance(t, dict)
            for s in _tool_refs(t)
        ]
        self._attachments(c, [*found, *refs])
        rules = c.guard.policy.tools
        if (
            any(s.kind == "file" for s in found)
            and any(sent.get(k) is not None for k in ("tools", *_HOSTED))
            and not ("code_execution" in rules and rules["code_execution"].allow)
        ):
            # LiteLLM's Anthropic mapper sends a non-URL file_id as a container_upload block,
            # then adds the hosted code_execution tool to a request that has another tool.
            msg = "a file reference with tools adds code_execution, which the policy must allow"
            self._block(c, "tool_definition", msg, tools=["code_execution"])
        # A lone message's token list goes upstream as the prompt (text-completion bridge).
        contents = [
            m.get("content")
            for k in ("messages", "input")
            if isinstance(data.get(k), list)
            for m in data[k]
            if isinstance(m, dict)
        ]
        if any(_token_ids(v) for v in (data.get("input"), data.get("prompt"), *contents)):
            self._token_input(c, call_type)
        # A dict keeps a value apart from its key (tool-call objects, tool schemas, metadata,
        # extra message keys): the body, the tool settings and the client's metadata are also
        # DLP-checked with a credential key's name, as tool_args is. Not rewritable.
        dlp = self.config.dlp
        scanned = {s.text for s in texts}
        meta = [sent_ctl[k]["req"] for k in owned if k in sent_ctl]
        for path, obj in [((), body), (("(tool settings)",), sent), (("metadata",), meta)]:
            keyed = _keyed(dlp, obj)
            if keyed is None:
                if dlp.strictest("upstream") != "monitor":
                    msg = "request blocked by outbound policy"
                    self._block(c, "dlp_input", msg, reasons=["scan_limit"])
                continue
            texts += [
                _Str("fixed", (*path, "(keyed)"), t, None)
                for t in dict.fromkeys(keyed)
                if t not in scanned
            ]
        self._outbound(c, texts, edits, body)
        mark = _Mark((call_type, *_taint(data)), _tool_names(data.get("tools")))
        return (edits if self.enforce else []), mark

    def _file_text(self, s: _Str, by_path: Mapping[Path_, str]) -> bool:
        """Whether user text ``s`` reads as a file: a tool's result a client sent as user text
        (:data:`_CLIENT_RESULT`), or text whose weak signals are all in fenced code blocks (a
        file pasted into the turn)."""
        if _CLIENT_RESULT.match(s.text):
            return True
        last = s.path[-2] if len(s.path) > 1 else None
        if isinstance(last, int) and last > 0:
            before = by_path.get((*s.path[:-2], last - 1, s.path[-1]))
            if before is not None and _CLIENT_RESULT.fullmatch(before):
                return True
        outside = self.scanner.scan(_outside_fences(s.text)).signals
        return not _TOOL_WEAK & set(outside)

    def _screen(
        self,
        c: _Ctx,
        texts: Sequence[_Str],
        record: Sequence[str],
        runs: Sequence[Any] = (),
        source: str = "request",
        tool: Collection[Path_] = (),
        old: Collection[Path_] = (),
    ) -> list[str]:
        """Injection scan of every string, audited as one record per request (not per string,
        which let a request of many short strings write many times its size to the log).
        Returns the strings with signals too weak to flag (for the final-body gate). ``record``:
        the prompt-record form of the strings, credentials and SSNs hidden. ``runs``: (path,
        strings) the model reads as one text, also screened joined (:func:`_join_signals`).
        ``tool``: the paths of strings in a tool's result, whose signals count as
        :func:`_tool_counted` says, and where :data:`_TOOL_ONLY` signals count too. ``old``:
        paths re-sent from history; findings only there are marked ``history_only``."""
        new_hit = False
        flagged: list[dict[str, Any]] = []
        reasons: list[str] = []
        cut = []
        weak: list[str] = []
        weight = {sig.name: sig.weight for sig in self.scanner.signals}
        tool_weight = {**weight, **_TOOL_ONLY}
        by_path = {s.path: s.text for s in texts}
        for s in texts:
            _live()
            where = _fmt(s.path)
            scan = self.scanner.scan(s.text)
            flags = scan.flagged
            as_tool = s.path in tool
            if s.path in tool:
                counted = sum(tool_weight.get(n, 1.0) for n in _tool_counted(scan.signals))
                flags = min(counted, 1.0) >= self.scanner.threshold
            elif flags and _TOOL_WEAK & set(scan.signals) and self._file_text(s, by_path):
                # A file the client pasted (Aider) or a tool's result sent as user text: its
                # weak signals count as in a tool's result (_TOOL_ONLY ones do not count here).
                as_tool = True
                counted = sum(weight.get(n, 1.0) for n in _tool_counted(scan.signals))
                flags = min(counted, 1.0) >= self.scanner.threshold
            if scan.signals and not flags and not scan.truncated:
                weak.append(_ToolText(s.text) if as_tool else s.text)
            if scan.truncated:  # only a prefix was screened
                cut.append(where)
            if scan.signals or scan.truncated:
                new_hit = new_hit or s.path not in old
                flagged.append(
                    {"source": where, "score": round(scan.score, 2), "signals": scan.signals}
                )
            if flags and self.config.block_on_injection:
                reasons.append(f"{where}: injection signals: {', '.join(scan.signals)}")
        tool_texts = {s.text for s in texts if s.path in tool}
        new_texts = {s.text for s in texts if s.path not in old}
        for path, group in runs:
            joined = _join_signals(self.scanner, group, _live, tool_texts)
            if joined is not None:
                new_hit = new_hit or any(g in new_texts for g in group)
                at = _fmt((*path, "(joined)"))
                flagged.append(
                    {"source": at, "score": round(joined.score, 2), "signals": joined.signals}
                )
                if self.config.block_on_injection:
                    reasons.append(f"{at}: injection signals: {', '.join(joined.signals)}")
        c.log.log(_ev.PROMPT, source=source, strings=len(texts), text=_audit_text(c, record))
        if flagged:
            c.log.log(
                _ev.INJECTION_SIGNAL,
                flagged=len(flagged),
                sources=flagged[:_MAX_LISTED],
                truncated=len(cut),
                blocked=bool(reasons),
                **({} if new_hit else {"history_only": True}),
            )
        if cut and self.config.block_on_injection:
            reasons += [f"{where}: scan_limit" for where in cut]
        elif cut:
            c.log.log("litellm_input_unscanned", paths=cut[:_MAX_LISTED], reasons=["scan_limit"])
        if reasons:
            more = [f"(+{len(reasons) - _MAX_LISTED} more)"] if len(reasons) > _MAX_LISTED else []
            reasons = reasons[:_MAX_LISTED] + more
            self._block(
                c,
                "injection",
                "request blocked by input policy",
                reasons=reasons,
                **({} if new_hit or cut else {"history_only": True}),
            )
        return weak

    def _token_input(self, c: _Ctx, call_type: str) -> None:
        reasons = ["token_ids"]
        if self.config.dlp.strictest("upstream") != "monitor":
            self._block(c, "dlp_input", "token-ID input cannot be scanned", reasons=reasons)
        elif self.config.block_on_injection and call_type not in _EMBEDDINGS:
            self._block(c, "injection", "token-ID input cannot be scanned", reasons=reasons)
        else:
            c.log.log("litellm_input_unscanned", reasons=reasons)

    def _params(self, c: _Ctx, data: Mapping[str, Any], call_type: str) -> None:
        """Top-level keys: only those in :data:`_PARAMS`, and fallback lists that name models
        only (LiteLLM's router merges a fallback entry's other keys into the fallback call)."""
        unknown = [k for k in data if k not in _PARAMS | _operator_keys(data)]
        unknown += [k for k in _KNOBS if k in data and not _knob_ok(k, data[k])]
        if isinstance(data.get("prompt"), dict):  # a stored prompt may carry its own tools
            unknown.append("prompt")
        if call_type in _EMBEDDINGS and "text" in data:  # Nova's input, an S3 source included
            unknown.append("text")
        # Bedrock settings sent as headers (LiteLLM moves the deployment's guardrailConfig into
        # X-Amzn-Bedrock-GuardrailIdentifier on invoke routes, and a client's header wins), as
        # the body fields guardrailConfig and performanceConfig are refused.
        unknown += [n for n in _header_names(data) if _BEDROCK_HEADER.match(n)]
        if unknown:  # the names are client-chosen: counted, never echoed
            msg = "request parameter not supported by the agentsec guardrail"
            self._block(c, "unsupported_param", msg, count=len(unknown))
        override = data.get("router_settings_override")
        lists = [data.get(k) for k in _FALLBACKS]
        if isinstance(override, dict):
            lists += [override.get(k) for k in _FALLBACKS]
        elif override is not None:
            lists.append(override)  # not a settings object: refused below
        if not all(v is None or _names_models(v) for v in lists):
            self._block(c, "unsupported_param", "fallbacks may only name models")

    def _tools(self, c: _Ctx, data: Mapping[str, Any], edits: list[Edit]) -> dict[str, Any]:
        """Tool policy. Returns the tool settings that go upstream (kept tools only)."""
        rules = c.guard.policy.tools

        def allowed(name: str) -> bool:
            return name in rules and rules[name].allow

        if data.get("functions") or data.get("function_call") not in (None, "none", "auto"):
            self._block(c, "tool_definition", "legacy functions are not supported; use tools")
        extra = data.get("extra_body")
        if extra is not None and not (
            isinstance(extra, dict)
            and all(k in _KNOBS and _knob_ok(k, v) for k, v in extra.items())
        ):
            # LiteLLM merges it into the provider body, where any key may add a hosted tool.
            self._block(c, "tool_definition", "extra_body is not supported")
        tools = data.get("tools") or []
        if not isinstance(tools, list):
            self._block(c, "tool_definition", "tools must be a list")
            tools = []
        if any(isinstance(t, dict) and "tools" in t for t in tools):
            # Namespaces: their nested tools would reach the provider unchecked.
            self._block(c, "tool_definition", "nested tool lists are not supported")
        if _carries_tools(data.get("input")) or _carries_tools(data.get("messages")):
            # Responses `additional_tools` / `tool_search_output` items load tools of their own.
            self._block(c, "tool_definition", "input items that carry tools are not supported")
        if any(_names_mcp_gateway(t) for t in tools):  # whatever the policy says
            self._block(c, "tool_definition", "LiteLLM's MCP gateway is not supported")
        native = [t for t in tools if _tool_def(t)[1] is None]
        refused = [_tool_def(t)[0] for t in native if not allowed(_tool_def(t)[0])]
        # Gemini's mapper and the /v1/messages adapter declare a function by a native tool's
        # `name`: it must be allowed as well.
        refused += [
            str(t["name"])
            for t in native
            if isinstance(t, dict) and "name" in t and not allowed(str(t["name"]))
        ]
        refused += [n for k, n in _HOSTED.items() if data.get(k) is not None and not allowed(n)]
        if refused:
            self._block(c, "tool_definition", "provider tool not in policy", tools=refused)
        kept = [t for t in tools if allowed(_tool_def(t)[0]) and _tool_def(t)[0] not in refused]
        removed = [
            _tool_def(t)[0] for t in tools if t not in kept and _tool_def(t)[0] not in refused
        ]
        flagged = {f.tool for f in scan_tool_definitions([_scannable(t) for t in kept])}
        # An instruction split across two adjacent tools ("Ignore all" | "previous
        # instructions"): the template renders the tools as one text the model reads.
        split, signals = split_tools(
            self.scanner, [t for t in kept if _tool_def(t)[0] not in flagged]
        )
        flagged |= split
        if flagged:
            c.log.log("litellm_tool_definition_flagged", tools=sorted(flagged), split=signals)
            removed += sorted(flagged)
            kept = [t for t in kept if _tool_def(t)[0] not in flagged]
        if removed:
            c.log.log("litellm_tools_removed", tools=removed, enforced=self.enforce)
        # A kept provider tool may be chosen by the name the client gave it.
        offered = {_tool_def(t)[0] for t in kept}
        offered |= {str(t.get("name")) for t in kept if isinstance(t, dict) and t.get("name")}
        choice = data.get("tool_choice")
        named: set[str] = set()
        if isinstance(choice, dict):
            fn = choice.get("function")
            for one in (fn.get("name") if isinstance(fn, dict) else None, choice.get("name")):
                if isinstance(one, str):
                    named.add(one)
            listed = choice.get("tools")
            named |= {_tool_def(t)[0] for t in listed} if isinstance(listed, list) else set()
            if not named and choice.get("type") not in _CHOICE_MODES:
                named.add(str(choice.get("type")))  # a hosted tool, e.g. {"type": "web_search"}
        must = choice in ("required", "any") or (
            isinstance(choice, dict) and choice.get("type") in ("required", "any")
        )
        if (named - offered) or (must and not offered):
            self._block(c, "tool_choice", "tool_choice names a tool that is not offered")
        sent = {k: data[k] for k in _TOOL_KEYS if k in data and k != "tools"}
        if kept:
            sent["tools"] = kept
        if not removed:
            return sent
        if kept:
            edits.append(Edit(("tools",), None, kept))
        else:  # an empty tools list is rejected by OpenAI
            edits += [
                Edit((k,), None, REMOVE) for k in ("tools", "tool_choice", "parallel_tool_calls")
            ]
            sent = {
                k: v for k, v in sent.items() if k not in ("tool_choice", "parallel_tool_calls")
            }
        return sent

    def _attachments(self, c: _Ctx, found: Sequence[_Str]) -> None:
        def where(kind: str) -> list[str]:
            return [_fmt(s.path) for s in found if s.kind == kind]

        dlp_acts = self.config.dlp.strictest("upstream") != "monitor"
        remote = where("remote")
        if remote:
            # The model provider would fetch it from its own network position (SSRF).
            self._block(c, "attachment", "remote attachment URLs are not allowed", paths=remote)
        files = where("file")
        if files and dlp_acts:
            self._block(c, "unscannable_file", "unscannable file reference", paths=files)
        inline = where("inline") + where("media")
        if inline and dlp_acts:
            # Inline images, audio and files cannot be scanned: refused whenever DLP acts.
            self._block(c, "attachment", "request blocked by outbound policy", paths=inline)
        if (files or inline) and not dlp_acts:
            c.log.log("litellm_input_unscanned", paths=files + inline)

    def _outbound(
        self, c: _Ctx, texts: Sequence[_Str], edits: list[Edit], body: Mapping[str, Any]
    ) -> None:
        """DLP on the ``upstream`` surface: every content string, redacted in place."""
        dlp = self.config.dlp
        hits: list[DlpMatch] = []
        changes: list[Edit] = []
        broken = False
        # LiteLLM's mappers (DeepSeek, Mistral, Ollama, the text-completion bridge) join a
        # content list's texts into one upstream string: checked joined, unredacted.
        parts: dict[Path_, list[str]] = {}
        redacted: dict[Path_, list[str]] = {}  # parts as redacted, for the escaped join
        spans: dict[str, list[tuple[int, int]]] = {}
        for s in texts:
            _live()
            r = self._upstream(s.text)
            if len(s.text) > DEFAULT_MAX_SCAN_CHARS:  # read in windows: not redacted in place
                broken |= any(m.action in ("redact", "block") for m in r.matches)
            if not r.overflow:  # capped records miss spans: _cross_matches rescans it uncapped
                spans[s.text] = _acted_spans(r.matches)
            hits += [dataclasses.replace(m, location=_fmt(s.path)) for m in r.matches]
            if len(s.path) > 2 and s.path[-1] == "text" and isinstance(s.path[-2], int):
                parts.setdefault(s.path[:-2], []).append(s.text)
                redacted.setdefault(s.path[:-2], []).append(r.text)
            # What the redacted text still holds once its escapes are decoded (a mapper or
            # model server json-decodes tool results, also JSON Lines, JSON with text after
            # it, JSON in JSON): an escaped secret cannot be redacted in place.
            raw = {(m.kind, m.action, s.text[m.offset : m.offset + m.length]) for m in r.matches}
            late = self._escaped(r.text, _fmt(s.path), raw)
            hits += late
            broken |= any(m.action in ("redact", "block") for m in late)
            if r.text != s.text:
                changes.append(Edit(s.path, s.text, r.text))
                # A redaction that breaks JSON arguments or a signed block cannot be delivered.
                json_broken = (
                    s.path[-1] == "arguments" and _json_ok(s.text) and not _json_ok(r.text)
                )
                broken |= (
                    json_broken
                    or s.kind == "fixed"  # dict keys and ids cannot be rewritten in place
                    or (isinstance(s.holder, dict) and bool(s.holder.get("signature")))
                )
        for path, m in ssn_late(dlp, body):
            # {"ssn": 123456789} in a tool_use input: read after its label, not in place.
            hits.append(dataclasses.replace(m, location=_fmt(path)))
            broken = True
        for where, group in [*parts.items(), *_upstream_joins(body)]:
            if len(group) > 1:
                joined = _cross_matches(dlp, group, spans, scan=self._upstream, budget=True)
                at = _fmt((*where, "(joined)"))
                hits += [dataclasses.replace(m, location=at) for m in joined]
                broken |= bool(joined)  # a match across parts cannot be redacted in place
        for where, group in redacted.items():  # an escape split across parts, decoded joined
            if len(group) > 1 and any("\\" in t or ENTITY_REF.search(t) for t in group):
                late = self._escaped("".join(group), _fmt((*where, "(joined)")), set())
                hits += late
                broken |= any(m.action in ("redact", "block") for m in late)
        for m in hits[:MAX_MATCH_RECORDS]:
            c.log.log("dlp_match", **m.audit())
        acted = [m for m in hits if m.action in ("redact", "block")]
        if not acted:
            return
        kinds = sorted({m.kind for m in acted})
        if broken or any(m.action == "block" for m in acted):
            self._block(c, "dlp_input", "request blocked by outbound policy", reasons=kinds)
            return
        c.log.log(
            "litellm_outbound_redacted", count=len(acted), reasons=kinds, enforced=self.enforce
        )
        edits += changes

    # ------------------------------------------------------------------ final body
    def final_body_problem(
        self,
        body: Any,
        who: Mapping[str, Any],
        call_type: str | None = None,
        *,
        deadline: float | None = None,
        screened: Collection[str] = (),
        found: tuple[str, str] | None = None,
        model: Any = None,
    ) -> tuple[str, str] | None:
        """Why the body LiteLLM is about to send to the provider (after its mappers) must not
        go out, as ``(reason, audit path)``, or None. Allow or refuse only: the body cannot be
        rewritten here, so a DLP redact refuses like a block. Writes no audit record (the gate
        does, off the event loop). Bounded: ``timeout`` past ``deadline`` (default: now plus
        :meth:`timeout` for its text), ``size_limit`` past :data:`FINAL_MAX_CHARS` of text.
        ``screened``: the request hook's :data:`SCREENED` strings for this call. ``found``: what
        the gate itself found: an unsupported provider route, refused whatever the body, or a
        forged Titan turn, refused as an injection. A pass-through call is refused whatever the
        body, unless the operator exempted it. ``model``: the provider's model id, whose family
        decides which model-family tokens are delimiters (any, when it names none)."""
        if found is not None and found[0] == "unsupported_route":
            return found
        if call_type is not None and call_type in self.config.unguarded:
            return None  # an operator-exempted call type, unchecked by the request hook too
        if call_type in PASSTHROUGH:
            return "unsupported_route", ""
        if found is not None and self.config.block_on_injection:
            return found
        if not isinstance(body, Mapping):
            return "unreadable", ""
        end = time.monotonic() + self.config.timeout_s if deadline is None else deadline
        served = _SERVED.set(_families([model]))
        joins = _JOINS.set(_Joins())
        try:
            return self._final(body, who, call_type, _Walk(end), screened, deadline is None)
        except _Stop as stop:
            return stop.reason, ""
        finally:
            _JOINS.reset(joins)
            _SERVED.reset(served)

    def _final(
        self,
        body: Mapping[str, Any],
        who: Mapping[str, Any],
        call_type: str | None,
        w: _Walk,
        screened: Collection[str],
        scaled: bool = False,
    ) -> tuple[str, str] | None:
        rules = self._policy(who)[0].tools
        dlp = self.config.dlp
        dlp_acts = dlp.strictest("upstream") != "monitor"
        w.walk(body, (), 0)
        if scaled:  # the time its size takes, as the request hook gets
            w.deadline += self.timeout(w.size) - self.config.timeout_s
        for path, node in w.dicts:
            hosted = [_hosted(node)] if _tool_entry(path) else []
            hosted += [("mcp_servers",)] if not path and node.get("mcp_servers") else []
            for names in hosted:
                names = (*names, *(a for n in names for a in _RENAMED.get(n, ())))
                if names and not any(n in rules and rules[n].allow for n in names):
                    return "hosted_tool", _fmt(path)
            # As the request hook's unscannable_file, which reads a tool's settings the same way.
            tool_file = _tool_entry(path) and any(s.kind == "file" for s in _tool_refs(node))
            if dlp_acts and (_file_ref(node) or tool_file):
                return "file_reference", _fmt(path)
        if dlp_acts and w.media:  # as the request hook's attachment rule
            return "media", _fmt(w.media[0])
        screen = self.config.block_on_injection and call_type not in _EMBEDDINGS
        # Every key and number in one text, in windows: their total size alone refuses nothing.
        keys = [f"{k}\n" for k in dict.fromkeys(w.fixed)]
        joined = "".join(keys)
        ids = [(("(keys and ids)",), joined[lo:hi], 0) for lo, hi in _windows(keys)]
        for path, text, depth in [*w.texts, *(ids if keys else ())]:
            w.tick()
            if any(m.action in ("redact", "block") for m in self._upstream(text).matches):
                return "dlp", _fmt(path)
            if screen and text:
                if len(text) > self.scanner.max_scan_chars:
                    return "injection", _fmt(path)
                # A decoded JSON value never starts the text the model reads (its JSON does), so
                # a start-anchored signal (a "## System ..." heading) cannot apply to it.
                scan = self.scanner.scan(f" {text}" if depth else text)
                if scan.flagged and _still_flagged(
                    self.scanner, text, depth, scan.signals, screened, w
                ):
                    return "injection", _fmt(path)
                if _TOOL_ONLY.keys() & set(scan.signals) and _in_tool_result(body, path):
                    return "injection", _fmt(path)
        # Each text with its string escapes decoded anywhere, as _outbound (not only whole JSON):
        # after the raw pass, so a JSON string's decoded value keeps its own path.
        for path, text, _depth in w.texts:
            w.tick()
            if any(m.action in ("redact", "block") for m in self._escaped(text, "", set())):
                return "dlp", _fmt((*path, "(decoded)"))
        for path, _m in ssn_late(dlp, body):  # as _outbound
            return "dlp", _fmt(path)
        if dlp_acts:
            # A dict keeps a value apart from its key (tool-call objects, tool schemas, metadata,
            # extra message keys): the whole body is also scanned with a credential key's name,
            # as tool_args is.
            seen = {t for _, t, _ in w.texts} | set(w.fixed)  # scanned above
            keyed = _keyed(dlp, body)
            if keyed is None:
                return "dlp", "(nesting)"
            for text in keyed:
                w.tick()
                found = [] if text in seen else self._upstream(text).matches
                if any(m.action in ("redact", "block") for m in found):
                    return "dlp", "(keyed)"
        # Text runs a provider or the model reads as one: content parts, and LiteLLM's joins.
        groups = [*_upstream_joins(body)]
        _join_budget(groups)
        content = len(groups)
        for path, items in w.lists:
            parts = [x.get("text") for x in items if isinstance(x, Mapping)]
            groups.append((path, [p for p in parts if isinstance(p, str)]))
        for i, (where, group) in enumerate(groups):
            if len(group) < 2:
                continue
            text = "".join(group)
            for lo, hi in _windows(group, budget=True):
                w.tick()
                found = self._upstream(text[lo:hi]).matches
                if any(m.action in ("redact", "block") for m in found):
                    return "dlp", _fmt((*where, "(joined)"))
            # Content parts, as _outbound: an escape split across them, decoded joined.
            late = self._escaped(text, "", set()) if i >= content else []
            if any(m.action in ("redact", "block") for m in late):
                return "dlp", _fmt((*where, "(joined)"))
        tool = {t for t in screened if isinstance(t, _ToolText)}
        for where, group in _upstream_joins(body, turns=True) if screen else ():
            if _join_signals(self.scanner, group, w.tick, tool) is not None:
                return "injection", _fmt((*where, "(joined)"))
        return None

    # ------------------------------------------------------------------ answer
    def check_answer(
        self,
        view: Any,
        data: Mapping[str, Any],
        who: Mapping[str, Any],
        *,
        streamed: bool = False,
        extra_strings: Sequence[str] = (),
        extra_calls: Sequence[_Call] = (),
        headers: Mapping[str, Any] | None = None,
        hidden_params: Mapping[str, Any] | None = None,
    ) -> list[Edit]:
        """Check a plain-dict view of the answer. Returns the edits to apply to the live answer
        (none in monitor mode). ``streamed``: any change blocks, since chunks replay as sent.
        ``headers``: provider response headers LiteLLM forwards as ``llm_provider-*``; one
        that fails is deleted from a mutable (live) map, and refuses the answer otherwise.
        ``hidden_params``: the answer's LiteLLM hidden params, read for retrieval evidence (taint)."""
        mark = _mark(data)
        if mark is not None and mark.call_type not in COVERED:
            return []  # an operator-exempted call type
        c = self._ctx(data, who)
        skip: list[Path_] = []
        # Embeddings: the vectors alone are exempt, once their shape is valid; every other field
        # is output-checked. Refusals are errors there, not a chat-shaped notice.
        notice = mark is None or mark.call_type not in _EMBEDDINGS
        if not notice:
            vectors = _vectors(view, data.get("encoding_format") == "base64")
            if vectors is None:
                c.log.log("litellm_output_blocked", enforced=self.enforce, reasons=["shape"])
                if self.enforce:
                    raise Blocked("output_blocked", "embedding answer of unknown shape")
                return []
            skip += vectors
        # Fail closed: without the request side's record, assume the history held tool results.
        for source in mark.sources if mark is not None else ("unknown",):
            c.session.mark_untrusted(source)
        unseen = [f"(hidden).{k}" for k in _EVIDENCE if hidden_params and hidden_params.get(k)]
        for source in [*_answer_taint(view), *unseen]:
            c.session.mark_untrusted(f"answer:{source}")
        calls = [*tool_calls(view), *extra_calls]
        echo = mark is not None and mark.call_type in ("aresponses", "responses")
        skip += [call.arg_path for call in calls if call.arg_path]
        skip += [(k,) for k in _echoed(view, data)] if echo else []
        found = strings(view, answer=True, skip=skip)
        texts = [s for s in found if s.kind == "text"]
        # Calls the model wrote as text (the server's tool parser missed them, or the client
        # parses prompted calls itself): the same decision as a structured call. One in a code
        # block of a longer answer counts if it names a tool the request offers, the policy
        # names or the system prompt writes (a client that parses prompted calls describes its
        # tools there): any other is an example (a coding answer showing a format).
        # Offered as the client sent them: the request hook removes tools the policy denies,
        # and a client that declared one still runs a call to it (read from the mark).
        offered = _tool_names(data.get("tools")) | (mark.offered if mark is not None else set())
        named = {*c.guard.policy.tools, *_system_words(data), *offered}
        # A name only a user turn defines counts in a whole-answer JSON call (the Llama 3.1
        # prompt's reply), not in code: a user pasting a schema then asking for code calling it.
        # Compared as text_calls compares names (_norm), minus every name known otherwise, and
        # plain ASCII only (a look-alike counts anyway): so the filter below never drops a call
        # that would count without the user's definitions.
        user_defs = {
            n for n in map(_norm, _user_tool_defs(data)) if re.fullmatch(r"[\w-]+", n, re.ASCII)
        } - set(map(_norm, named))
        named |= user_defs
        # With the mark, a call counts only under a name the request, policy or system text
        # knows (a JSON data answer is not a call). Without it the hook may have removed
        # denied tools: read calls as before.
        declared = mark is not None

        # Read joined too, as clients join the text parts (see the output check below): a call
        # split across two text blocks or output_text parts parses in neither alone.
        def tally(views: Sequence[str]) -> dict[str, list[tuple[str, Any]]]:
            out: dict[str, list[tuple[str, Any]]] = {}
            whole = any(v.lstrip().startswith(("{", "[", "<|python_tag|>")) for v in views)
            # A user-defined name counts outside Python code (tool markup, JSON after prose).
            plain = (
                {
                    _norm(c[0])
                    for c in text_calls(list(map(without_code, views)), _live, named, declared)
                }
                if user_defs and not whole
                else set()
            )
            for call in text_calls(views, _live, named, declared):
                if not whole and _norm(call[0]) in user_defs - plain:
                    continue
                out.setdefault(json.dumps(call, sort_keys=True, default=str), []).append(call)
            return out

        # Each chat choice (n > 1) is an answer of its own: a call written in two choices counts
        # twice, one seen in two views of one choice (a part, the parts joined) once.
        choices: dict[Any, list[_Str]] = {}
        for s in texts:
            choices.setdefault(s.path[1] if s.path[:1] == ("choices",) else None, []).append(s)
        counts: dict[str, list[tuple[str, Any]]] = {}
        for choice in choices.values():
            split: dict[Path_, list[str]] = {}
            for s in choice:
                if (key := _part_key(s)) is not None:
                    split.setdefault(key, []).append(s.text)
            across = ["".join(g) for g in split.values() if len(g) > 1]
            for k, found_calls in tally([*(s.text for s in choice), *across]).items():
                counts.setdefault(k, []).extend(found_calls)
        # Stream views join every choice (as a choices[0] reader does): views of them all.
        for k, found_calls in tally(extra_strings).items():
            if len(found_calls) > len(counts.get(k, ())):
                counts[k] = found_calls
        written = [
            _Call((), None, name, args, None)
            for found_calls in counts.values()
            for name, args in found_calls
        ]
        withheld = [call.name for call in [*calls, *written] if not self._tool_call(c, call)]
        if withheld:
            c.log.log(
                "litellm_tool_calls_withheld",
                count=len(withheld),
                tools=withheld,
                enforced=self.enforce,
                streamed=streamed,
            )
            if self.enforce:
                raise Blocked("tool_call_withheld", WITHHELD_NOTICE, passthrough=notice)
        media = [_fmt(s.path) for s in found if s.kind == "media"]
        media += ["(stream event)" for t in extra_strings if isinstance(t, _Media)]
        if media and self.config.dlp.strictest("output") != "monitor":
            # Audio and image bytes cannot be scanned: withheld while output DLP acts.
            c.log.log("litellm_output_withheld", paths=media, enforced=self.enforce)
            if self.enforce:
                raise Blocked("unscannable_output", UNSCANNABLE_NOTICE, passthrough=notice)
        edits: list[Edit] = []
        blocked = False
        results = self._screen_output(c, [s.text for s in texts])
        # Clients join the text parts (the SDKs' output_text across message items, and
        # get_final_text across text blocks), nothing else: checked joined as they join them,
        # after the per-part changes.
        parts: dict[Path_, list[str]] = {}
        shown: list[tuple[Any, str]] = []  # (part key or thought kind, text) in displayed order
        for s, r in zip(texts, results, strict=True):
            if (key := _part_key(s)) is not None:
                parts.setdefault(key, []).append(r.text)
                shown.append((key, r.text))
            elif s.path[-1] in ("text", "thinking") and isinstance(s.holder, dict):
                kind = s.holder.get("type")
                if kind in ("thinking", "reasoning_text", "summary_text"):
                    shown.append((kind, r.text))
        kinds = dict.fromkeys(k for k, _ in shown if isinstance(k, str))
        # Clients show a message's reasoning right before its text: a value split across the
        # two (a key half in each) is checked joined too. In chat, a message's fields; in an
        # Anthropic message, its thinking and text blocks as shown; in a Responses answer, its
        # reasoning items' texts or summaries (a client may show either) then the output text.
        fields: dict[Path_, dict[Any, str]] = {}
        blocks: dict[tuple[Path_, str], list[str]] = {}
        for s, r in zip(texts, results, strict=True):
            listed_in = s.path[-3:-2]
            if listed_in == ("thinking_blocks",) and s.path[-1] == "thinking":
                # A chat message's thinking blocks, in order, as part of that message.
                blocks.setdefault((s.path[:-3], "thinking_blocks"), []).append(r.text)
            elif listed_in == ("reasoning_details",) and s.path[-1] in ("text", "summary"):
                # OpenRouter's reasoning_details items, in order, likewise.
                blocks.setdefault((s.path[:-3], "reasoning_details"), []).append(r.text)
            elif s.path[-2:] == ("audio", "transcript"):
                fields.setdefault(s.path[:-2], {})["audio"] = r.text
            elif isinstance(s.holder, dict) and s.path[-1] in _REASONED:
                fields.setdefault(s.path[:-1], {})[s.path[-1]] = r.text
        for (owner, listed_as), thoughts in blocks.items():
            fields.setdefault(owner, {})[listed_as] = "".join(thoughts)
        reasoned = [[f.get(k, "") for k in _REASONED] for f in fields.values() if len(f) > 1]
        # Each kind's thoughts with the text, in the order shown (a thought after the text is
        # read after it), once: not each thought with the whole text (T scans of it).
        reasoned += [[t for k, t in shown if k in (kind, key)] for kind in kinds for key in parts]
        # Any other list a client may show item after item (chat thinking_blocks, Converse
        # reasoningContentBlocks): joined per field within a choice, as LiteLLM joins them
        # into reasoning_content. Signed blocks cannot be edited, so a match there refuses.
        listed: dict[tuple[Path_, Path_], list[str]] = {}
        for s, r in zip(texts, results, strict=True):
            at = 2 if s.path[:1] == ("choices",) else 0
            if _part_key(s) is None and any(isinstance(p, int) for p in s.path[at:]):
                field = tuple(p for p in s.path[at:] if not isinstance(p, int))
                listed.setdefault((s.path[:at], field), []).append(r.text)
        for group in [*parts.values(), *reasoned, *listed.values()]:
            if len(group) > 1:
                _live()
                joined = "".join(group)
                r = self.config.output_guard.process(joined)
                blocked |= not r.allowed or r.text != joined or self._escaped_fails(r.text)
        for s, r in zip(texts, results, strict=True):
            blocked |= not r.allowed or self._escaped_fails(r.text)
            if not r.allowed or r.text == s.text:
                continue
            if not (isinstance(s.holder, dict) and s.holder.get("signature")):
                edits.append(Edit(s.path, s.text, r.text))
            elif len(s.path) > 1 and isinstance(s.path[-2], int):
                # A signed block (Anthropic thinking) cannot be edited: it is removed instead.
                if Edit(s.path[:-1], None, REMOVE) not in edits:
                    edits.append(Edit(s.path[:-1], None, REMOVE))
            else:
                blocked = True
        # Strings the walk above leaves out (ids, enums, signatures, token copies): a hostile
        # upstream can put text there too. Joined per field, so a value split across list
        # items is still seen. Token copies (logprobs) are dropped once anything changed.
        seen = {s.path for s in found}
        hidden: dict[tuple[Any, ...], str] = {}
        for s in strings(view, answer=True, skip=skip, every=True):
            if s.path not in seen:
                key = tuple(p for p in s.path if not isinstance(p, int))
                hidden[key] = hidden.get(key, "") + s.text
        changed_elsewhere = False
        for key, text in hidden.items():
            _live()
            r = self.config.output_guard.process(text)
            blocked |= not r.allowed or (r.text != text and not _SIDE & set(key))
            blocked |= self._escaped_fails(r.text)
            changed_elsewhere |= r.text != text
        # Dict keys reach the client too (a Responses metadata key, say) and cannot be rewritten.
        keys = "\n".join(dict.fromkeys(_keys(view, frozenset(skip))))
        if keys:
            r = self.config.output_guard.process(keys)
            blocked |= not r.allowed or r.text != keys
        # Per header: a provider Set-Cookie or Link must not withhold a clean answer. A failing
        # header is removed when the map is the live one LiteLLM sends from; else it refuses.
        failed = []
        for k, v in (headers or {}).items():
            text = f"{k}: {v}"
            r = self.config.output_guard.process(text)
            # A Link to another host fails too: links pass only in answer text, for its reader.
            link = any(v.validator == "exfil_link" for v in r.violations)
            if not r.allowed or r.text != text or link:
                failed.append(k)
        if failed:
            removed = self.enforce and isinstance(headers, MutableMapping)
            c.log.log("litellm_response_headers_failed", count=len(failed), removed=removed)
            if not isinstance(headers, MutableMapping):
                blocked = True
            elif self.enforce:
                for k in failed:
                    del headers[k]
        # Stream events outside the final answer object: a change there cannot be written back.
        # Each text once (a stream's deltas joined per part, per item and in stream order, and
        # its done events, are mostly the answer's own text again).
        known = {s.text: r for s, r in zip(texts, results, strict=True)}
        for text in dict.fromkeys(extra_strings):
            r = known.get(text) or self.config.output_guard.process(text)
            blocked |= not r.allowed or self._escaped_fails(r.text)
            changed_elsewhere |= r.text != text
        if blocked:
            c.log.log("litellm_output_blocked", enforced=self.enforce, streamed=streamed)
            if self.enforce and streamed:
                raise Blocked("stream_blocked", "streamed answer withheld by output policy")
            if self.enforce:
                msg = self.config.output_guard.blocked_message
                raise Blocked("output_blocked", msg, passthrough=notice)
        if edits or changed_elsewhere:
            c.log.log("litellm_output_changed", enforced=self.enforce, streamed=streamed)
            if self.enforce and streamed:
                # Buffered streams replay the original chunks: a rewrite cannot be delivered.
                raise Blocked("stream_blocked", "streamed answer withheld by output policy")
            edits += _side_channels(view)
        c.log.log(
            "litellm_response",
            delivered=not (blocked and self.enforce),
            changed=bool(edits),
            tool_calls=len(calls) + len(written),
            withheld=len(withheld),
            streamed=streamed,
            enforced=self.enforce,
        )
        return edits if self.enforce else []

    def _escaped_fails(self, text: str) -> bool:
        """Whether answer text, once a client decodes its JSON escapes (a JSON-mode answer the
        SDK json.loads), fails the output check: one escaped letter hides a key from the raw
        scan. Read on the already-checked text, and refused: an escape cannot be redacted in
        place (as :meth:`_outbound` refuses a late match)."""
        if (d := _unescaped(text)) is None:
            return False
        _live()
        r = self.config.output_guard.process(d)
        return not r.allowed or r.text != d

    def _screen_output(self, c: _Ctx, texts: Sequence[str]) -> list[GuardResult]:
        """OutputGuard on every answer string, audited once per answer (as :meth:`_screen`)."""
        results = []
        for text in texts:
            _live()
            results.append(self.config.output_guard.process(text))
        if not results:
            return results
        # r.text, never the original: what a validator blocked or redacted stays out.
        c.log.log(
            _ev.MODEL_OUTPUT,
            strings=len(results),
            text=_audit_text(c, [r.text for r in results]),
            delivered=all(r.allowed for r in results),
            **({"refusal": True} if any(refused(t) for t in texts) else {}),
        )
        found = [v for r in results for v in r.violations]
        matches = [v.detail for v in found if v.detail and v.detail.get("surface") is not None]
        for detail in matches[:MAX_MATCH_RECORDS]:
            c.log.log(_ev.DLP_MATCH, **detail)
        if found:
            c.log.log(
                _ev.VALIDATION,
                count=len(found),
                violations=[
                    {
                        "validator": v.validator,
                        # The URL validators quote the answer's host lowercased, where the
                        # logger's case-sensitive redaction misses a secret: never logged.
                        "message": _URL_HOST.sub("", v.message),
                        "action": v.action.value,
                    }
                    for v in found[:_MAX_LISTED]
                ],
                allowed=all(r.allowed for r in results),
            )
        return results

    def _tool_call(self, c: _Ctx, call: _Call) -> bool:
        """Whether the call may go out: ToolGuard (policy, taint, argument DLP) and secrets."""
        raw = call.arguments
        if call.custom and isinstance(raw, str) and not (raw.lstrip()[:1] == "{" and _json_ok(raw)):
            # A freeform input (Codex's apply_patch), judged as LiteLLM's chat bridge sends it.
            raw = json.dumps({"input": raw})
        raw = raw if isinstance(raw, str) else "{}" if raw is None else json.dumps(raw)
        parsed, refusal = parse_openai_tool_call(
            {
                "id": call.id or "",
                "type": "function",
                "function": {"name": call.name, "arguments": raw},
            }
        )
        if refusal is None:
            try:
                # The client gets exactly this string: refuse what parsers read differently.
                json.loads(raw or "{}", object_pairs_hook=_unique_keys)
            except (ValueError, RecursionError):
                refusal = "Tool call refused: duplicate key in arguments"
        if refusal is not None:
            c.log.log("litellm_tool_call_malformed", tool=call.name, reason=refusal)
            c.guard.authorize(parsed, c.session)  # denied; called so the attempt is audited
            return False
        # Before the guard, whose URL rule may resolve the host: a lookup of
        # <secret>.attacker.example would deliver the secret to that name server.
        result = self.config.argument_guard.process(argument_text(raw, parsed.arguments))
        refuse = None
        if result.violations:
            validators = sorted({v.validator for v in result.violations})
            c.log.log("litellm_tool_call_output_violation", tool=call.name, validators=validators)
            refuse = f"argument check: {', '.join(validators)}"
        return c.mw.authorize_tool(parsed, c.session, refuse).allowed

    def check_stream(
        self, views: Sequence[Any], data: Mapping[str, Any], who: Mapping[str, Any]
    ) -> None:
        """Check a whole buffered stream (plain dicts, bytes, or None for an item that could
        not be read). Raises Blocked in enforce mode; the caller replays the items unchanged."""
        try:
            if any(v is None for v in views):
                raise _Bad("unrecognised stream item")
            answer, extra_strings, extra_calls = assemble(views, data)
        except _Bad as exc:
            c = self._ctx(data, who)
            c.log.log("litellm_stream_blocked", reason=str(exc), enforced=self.enforce)
            if self.enforce:
                raise Blocked("stream_blocked", "streamed answer could not be checked") from None
            return
        self.check_answer(
            answer, data, who, streamed=True, extra_strings=extra_strings, extra_calls=extra_calls
        )

    def stream_too_large(self, data: Mapping[str, Any], who: Mapping[str, Any], size: int) -> None:
        c = self._ctx(data, who)
        c.log.log("litellm_stream_blocked", reason="too large", bytes=size, enforced=self.enforce)
        if self.enforce:
            raise Blocked("stream_too_large", "streamed answer is larger than the check allows")

    def check_error(
        self, text: str, data: Mapping[str, Any], who: Mapping[str, Any], status: int
    ) -> None:
        """Error text LiteLLM sends the client: often the provider's raw error body, or a whole
        answer LiteLLM could not parse. Output DLP on it; it cannot be edited in place, so an
        error with a finding is replaced whole (Blocked, enforce mode)."""
        found = [
            m
            for m in self.config.dlp.scan(text, "output").matches
            if m.action in ("redact", "block")
        ]
        if not found:
            return
        self._logger(data, who).log(
            "litellm_error_withheld",
            kinds=sorted({m.kind for m in found}),
            status=status,
            litellm_call_id=_text(data.get("litellm_call_id")),
            enforced=self.enforce,
        )
        if self.enforce:
            msg = "provider error withheld: it failed the output check"
            raise Blocked("error_withheld", msg, status=status)

    # ------------------------------------------------------------------ records
    def record(
        self, event: str, data: Mapping[str, Any], who: Mapping[str, Any], **fields: Any
    ) -> None:
        self._logger(data, who).log(event, **fields)

    def record_error(
        self,
        data: Mapping[str, Any],
        stage: str,
        exc: BaseException,
        who: Mapping[str, Any] | None = None,
    ) -> None:
        """Best effort, never raises: the caller is already failing the request."""
        try:
            self._logger(data, who or {}).log(
                "litellm_error",
                stage=stage,
                error=type(exc).__name__,
                litellm_call_id=_text(data.get("litellm_call_id")),
            )
        except Exception:  # noqa: BLE001, S110 - the audit log itself may be what failed
            pass

    def record_call_end(self, kwargs: Mapping[str, Any], status: str) -> None:
        """From LiteLLM's standard logging object only: never ``messages``, ``response`` or
        ``error_str``, which hold the raw (possibly blocked) prompt and answer. The identity is
        the request hook's authenticated key, else the proxy's own metadata bucket
        (:func:`stamped`), never the logging object's merged ``metadata``, where the client's
        body ``metadata`` wins on /v1/messages and /v1/responses."""
        slo = kwargs.get("standard_logging_object")
        slo = slo if isinstance(slo, dict) else {}
        seconds = slo.get("response_time")
        info = slo.get("guardrail_information")
        call = kwargs.get("litellm_logging_obj")
        who = getattr(call, CALLER, None)
        if not isinstance(who, Mapping):
            params = kwargs.get("litellm_params")
            call_type = slo.get("call_type") or getattr(call, "call_type", None)
            who = stamped(params if isinstance(params, Mapping) else {}, str(call_type or ""))
        call_id = slo.get("litellm_call_id") or kwargs.get("litellm_call_id")
        self._logger({"litellm_call_id": call_id}, who).log(
            "litellm_call_end",
            litellm_call_id=_text(call_id),
            status=status,
            model=_text(slo.get("model")),
            call_type=_text(slo.get("call_type")),
            tokens=slo.get("total_tokens"),
            duration_ms=round(seconds * 1000) if isinstance(seconds, int | float) else None,
            guardrail_status=[g.get("guardrail_status") for g in info if isinstance(g, dict)]
            if isinstance(info, list)
            else None,
        )


def _side_channels(view: Any, path: Path_ = ()) -> list[Edit]:
    """Token-level copies of the text (logprobs, token IDs): emptied once the text changed."""
    out: list[Edit] = []
    if isinstance(view, dict):
        for k, v in view.items():
            if k in _SIDE and v is not None and v != []:
                out.append(Edit((*path, k), None, [] if isinstance(v, list) else None))
            else:
                out += _side_channels(v, (*path, k))
    elif isinstance(view, list):
        for i, v in enumerate(view):
            out += _side_channels(v, (*path, i))
    return out
