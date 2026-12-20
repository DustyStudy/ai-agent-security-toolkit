"""The gateway's ASGI app: an OpenAI-compatible chat-completions proxy that enforces policy.

It controls what reaches and leaves the model, not what the client runs (docs/design/GATEWAY.md).
Requests are rebuilt from an allowlist of fields, never forwarded as bytes. Streaming is served
in ``buffer`` mode: the upstream is always called without streaming, the whole answer is checked,
and only then sent to the client as SSE chunks.

The code lives in this package's modules (and :mod:`agentsec.gateway.identity`); every name
the single ``app`` module had is re-exported here. A test that patches a name patches it in
the module that reads it.
"""

from __future__ import annotations

from agentsec import plugins as plugins
from agentsec.gateway.app.common import (
    _AMBIGUOUS,
    _FINISH,
    _LOG,
    _MESSAGE_FIELDS,
    _REQUEST_FIELDS,
    _ROLES,
    ANCHOR_AT_EXIT_S,
    AUDIT_KEEP_FIELDS,
    MAX_CONCURRENT_AUTH,
    MAX_CONCURRENT_UPSTREAM,
    MAX_EXTRA_PARTS,
    MAX_RETRY_AFTER_S,
    MAX_STREAM_TOOL_CALLS,
    PREAUTH_AUDIT_BURST,
    PREAUTH_AUDIT_MAX_PEERS,
    PREAUTH_AUDIT_PER_MIN,
    PREAUTH_AUDIT_TOTAL_BURST,
    PREAUTH_AUDIT_TOTAL_PER_MIN,
    WITHHELD_NOTICE,
    HttpError,
    Receive,
    Scope,
    Send,
    StreamTransport,
    T,
    Transport,
    UpstreamError,
    UpstreamRateLimited,
    _retry_after,
    _upstream_http_error,
)
from agentsec.gateway.app.core import _HOST, _check_origin_host, _LeasedSink
from agentsec.gateway.app.limits import (
    HOLDBACK_CHECK_FACTOR,
    WALL_FACTOR,
    _AuditBudget,
    _budget_key,
    _CheckBudget,
    _Limiter,
    _SharedBudget,
    _TokenBudget,
    _tokens_used,
)
from agentsec.gateway.app.routing import Gateway
from agentsec.gateway.app.screening import (
    _TOOL_CHOICES,
    _content_part,
    _field_strings,
    _replace_texts,
    _scannable,
    _texts,
    _tool_fields,
    _tool_findings,
)
from agentsec.gateway.app.startup import check_startup
from agentsec.gateway.app.streaming import _merge_tool_call
from agentsec.gateway.app.upstream import (
    _DEADLINE,
    _KEY_CHARS,
    _OPENER,
    _connect_within_deadline,
    _Deadline,
    _HTTPHandler,
    _HTTPSHandler,
    _NoRedirect,
    _open,
    _shut,
    _upstream_failure,
    _upstream_request,
    _watch,
    _WatchedHTTPConnection,
    _WatchedHTTPSConnection,
    http_stream_transport,
    http_transport,
)
from agentsec.gateway.bundle import MANIFEST as MANIFEST
from agentsec.gateway.bundle import MAX_FILE_BYTES as MAX_FILE_BYTES
from agentsec.gateway.bundle import SIGNATURE as SIGNATURE
from agentsec.gateway.bundle import BundleError as BundleError
from agentsec.gateway.bundle import load_bundle as load_bundle
from agentsec.gateway.bundle import write_state as write_state
from agentsec.gateway.config import ConfigError as ConfigError
from agentsec.gateway.config import GatewayConfig as GatewayConfig
from agentsec.gateway.config import Upstream as Upstream
from agentsec.gateway.config import loopback_hosts as loopback_hosts
from agentsec.gateway.config import resolve_secret as resolve_secret
from agentsec.gateway.config import siem_headers as siem_headers
from agentsec.gateway.config import siem_sink as siem_sink
from agentsec.gateway.config import startup_secret as startup_secret
from agentsec.gateway.config import unpinned as unpinned
from agentsec.gateway.feeds import FeedSet as FeedSet
from agentsec.gateway.holdback import Holdback as Holdback
from agentsec.gateway.identity import (
    MIN_HEADER_SECRET_BITS,
    MIN_HEADER_SECRET_CHARS,
    MIN_HEADER_SECRET_DISTINCT,
    PROXY_SECRET_HEADER,
    header_secret,
)
from agentsec.gateway.identity import (
    client_allowed as _client_allowed,
)
from agentsec.gateway.identity import (
    peer as _peer,
)
from agentsec.gateway.metrics import CountingSink as CountingSink
from agentsec.gateway.metrics import Metrics as Metrics
from agentsec.gateway.names import owner_key as owner_key
from agentsec.gateway.outbound import attachments as attachments
from agentsec.gateway.outbound import join_budget as join_budget
from agentsec.gateway.outbound import joined as joined
from agentsec.gateway.outbound import keyed as keyed
from agentsec.gateway.outbound import labelled as labelled
from agentsec.gateway.outbound import screen as screen
from agentsec.gateway.outbound import turn as _turn
from agentsec.gateway.outbound import upstream_policy as upstream_policy
from agentsec.gateway.policyset import GroupPolicy as GroupPolicy
from agentsec.gateway.policyset import PolicySet as PolicySet
from agentsec.gateway.proxy_jwt import ProxyJwtVerifier as ProxyJwtVerifier
from agentsec.gateway.proxy_jwt import TokenRejected as TokenRejected
from agentsec.gateway.proxy_jwt import fetch_jwks as fetch_jwks
from agentsec.gateway.shared import Limited as Limited
from agentsec.gateway.shared import SharedState as SharedState
from agentsec.gateway.shared import SharedStateError as SharedStateError
from agentsec.integrations.litellm_policy import MAX_CHECK_S as MAX_CHECK_S
from agentsec.integrations.litellm_policy import MAX_LISTED as _MAX_LISTED
from agentsec.integrations.litellm_policy import Stop as _Stop
from agentsec.integrations.litellm_policy import audit_parts as audit_parts
from agentsec.integrations.litellm_policy import join_signals as _join_signals
from agentsec.integrations.litellm_policy import live as _live
from agentsec.integrations.mcp import scan_tool_definitions as scan_tool_definitions
from agentsec.integrations.mcp import split_tool_names as split_tool_names
from agentsec.middleware import audit as _ev
from agentsec.middleware import redact as redact_rules
from agentsec.middleware.audit import AuditLogger as AuditLogger
from agentsec.middleware.audit import AuditSink as AuditSink
from agentsec.middleware.audit import FileSink as FileSink
from agentsec.middleware.audit import RetrySink as RetrySink
from agentsec.middleware.audit import TeeSink as TeeSink
from agentsec.middleware.cancel import CANCEL as CANCEL
from agentsec.middleware.cancel import Cancelled as Cancelled
from agentsec.middleware.cancel import checkpoint as checkpoint
from agentsec.middleware.cef import CefSink as CefSink
from agentsec.middleware.dlp import MAX_MATCH_RECORDS as MAX_MATCH_RECORDS
from agentsec.middleware.dlp import DlpMatch as DlpMatch
from agentsec.middleware.injection import InjectionScanner as InjectionScanner
from agentsec.middleware.injection import spotlight as spotlight
from agentsec.middleware.pipeline import AgentMiddleware as AgentMiddleware
from agentsec.middleware.risk import RiskWindow as RiskWindow
from agentsec.middleware.siem import BackgroundSink as BackgroundSink
from agentsec.middleware.validators import BlocklistLinkValidator as BlocklistLinkValidator
from agentsec.middleware.validators import OutputGuard as OutputGuard
from agentsec.middleware.validators import argument_text as argument_text
from agentsec.sandbox.adapters import parse_openai_tool_call as parse_openai_tool_call
from agentsec.sandbox.blocklist import Blocklist as Blocklist
from agentsec.sandbox.guard import Session as Session
from agentsec.sandbox.guard import ToolGuard as ToolGuard
from agentsec.sandbox.policy import Policy as Policy
from agentsec.sandbox.policy_hook import HttpPolicyHook as HttpPolicyHook

__all__ = [
    "ANCHOR_AT_EXIT_S",
    "AUDIT_KEEP_FIELDS",
    "AgentMiddleware",
    "AuditLogger",
    "AuditSink",
    "BackgroundSink",
    "Blocklist",
    "BlocklistLinkValidator",
    "BundleError",
    "CANCEL",
    "Cancelled",
    "CefSink",
    "ConfigError",
    "CountingSink",
    "DlpMatch",
    "FeedSet",
    "FileSink",
    "Gateway",
    "GatewayConfig",
    "GroupPolicy",
    "HOLDBACK_CHECK_FACTOR",
    "Holdback",
    "HttpError",
    "HttpPolicyHook",
    "InjectionScanner",
    "Limited",
    "MANIFEST",
    "MAX_CHECK_S",
    "MAX_CONCURRENT_AUTH",
    "MAX_CONCURRENT_UPSTREAM",
    "MAX_EXTRA_PARTS",
    "MAX_FILE_BYTES",
    "MAX_MATCH_RECORDS",
    "MAX_RETRY_AFTER_S",
    "MAX_STREAM_TOOL_CALLS",
    "MIN_HEADER_SECRET_BITS",
    "MIN_HEADER_SECRET_CHARS",
    "MIN_HEADER_SECRET_DISTINCT",
    "Metrics",
    "OutputGuard",
    "PREAUTH_AUDIT_BURST",
    "PREAUTH_AUDIT_MAX_PEERS",
    "PREAUTH_AUDIT_PER_MIN",
    "PREAUTH_AUDIT_TOTAL_BURST",
    "PREAUTH_AUDIT_TOTAL_PER_MIN",
    "PROXY_SECRET_HEADER",
    "Policy",
    "PolicySet",
    "ProxyJwtVerifier",
    "Receive",
    "RetrySink",
    "RiskWindow",
    "SIGNATURE",
    "Scope",
    "Send",
    "Session",
    "SharedState",
    "SharedStateError",
    "StreamTransport",
    "T",
    "TeeSink",
    "TokenRejected",
    "ToolGuard",
    "Transport",
    "Upstream",
    "UpstreamError",
    "UpstreamRateLimited",
    "WALL_FACTOR",
    "WITHHELD_NOTICE",
    "_AMBIGUOUS",
    "_AuditBudget",
    "_CheckBudget",
    "_DEADLINE",
    "_Deadline",
    "_FINISH",
    "_HOST",
    "_HTTPHandler",
    "_HTTPSHandler",
    "_KEY_CHARS",
    "_LOG",
    "_LeasedSink",
    "_Limiter",
    "_MAX_LISTED",
    "_MESSAGE_FIELDS",
    "_NoRedirect",
    "_OPENER",
    "_REQUEST_FIELDS",
    "_ROLES",
    "_SharedBudget",
    "_Stop",
    "_TOOL_CHOICES",
    "_TokenBudget",
    "_WatchedHTTPConnection",
    "_WatchedHTTPSConnection",
    "_budget_key",
    "_check_origin_host",
    "_client_allowed",
    "_connect_within_deadline",
    "_content_part",
    "_ev",
    "_field_strings",
    "_join_signals",
    "_live",
    "_merge_tool_call",
    "_open",
    "_peer",
    "_replace_texts",
    "_retry_after",
    "_scannable",
    "_shut",
    "_texts",
    "_tokens_used",
    "_tool_fields",
    "_tool_findings",
    "_turn",
    "_upstream_failure",
    "_upstream_http_error",
    "_upstream_request",
    "_watch",
    "argument_text",
    "attachments",
    "audit_parts",
    "check_startup",
    "checkpoint",
    "fetch_jwks",
    "header_secret",
    "http_stream_transport",
    "http_transport",
    "join_budget",
    "joined",
    "keyed",
    "labelled",
    "load_bundle",
    "loopback_hosts",
    "owner_key",
    "parse_openai_tool_call",
    "plugins",
    "redact_rules",
    "resolve_secret",
    "scan_tool_definitions",
    "screen",
    "siem_headers",
    "siem_sink",
    "split_tool_names",
    "spotlight",
    "startup_secret",
    "unpinned",
    "upstream_policy",
    "write_state",
]
