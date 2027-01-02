"""Constants of the LiteLLM guardrail: covered call types, request keys, limits, signals."""

from __future__ import annotations

import re
from collections.abc import (
    Collection,
)
from typing import Any

from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS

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
# Blocked.code -> the audit record's top-level reason_code (the gateway's codes where it makes
# the same check), where the call to _block names no other.
INPUT_CODES = {
    "assistant_prefill": "input.assistant_prefill",
    "attachment": "input.attachment",
    "dlp_input": "dlp.outbound",
    "injection": "injection.pattern",
    "too_many_parts": "input.too_many_parts",
    "tool_choice": "tool.choice",
    "tool_definition": "tool.definition",
    "unscannable_file": "input.unscannable",
    "unsupported_param": "input.unsupported_param",
    "unsupported_route": "input.unsupported_route",
}
_PLAIN_KEY = re.compile(r"[\w-]{1,32}")
_KEYS = frozenset(
    """
        agentsec_policy agentsec_audit_log agentsec_mode agentsec_dlp agentsec_allowed_hosts
        agentsec_block_on_injection agentsec_log_content agentsec_team_policies
        agentsec_single_worker agentsec_unguarded_call_types agentsec_check_timeout_s
        agentsec_max_stream_bytes agentsec_active_content agentsec_risk_threshold
        agentsec_risk_window_s agentsec_reject_assistant_prefill agentsec_retrieval_policy
        agentsec_profile agentsec_markdown_renderer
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
        drop_params guardrails mock_response fallbacks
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
TESTED_LITELLM = frozenset({"1.113.7"})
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
# Attribute on the same object: the taint of the context a vector store retrieved for the current
# attempt. Not in the request's metadata: LiteLLM gives a fallback a copy, never read again.
RETRIEVED = "_agentsec_retrieved"
# Attribute on the same object: the router's stamps of the current attempt (litellm_gate's
# new_attempt). Absent when the request's attempts run in parallel.
ATTEMPT = "_agentsec_attempt"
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
