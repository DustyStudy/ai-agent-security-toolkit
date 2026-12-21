"""Output validators: treat model output as untrusted input to whatever consumes it.

(OWASP LLM05 *Improper Output Handling*, plus the data-exfiltration channel
that markdown rendering opens up for LLM01/LLM02.)
"""

# ruff: noqa: F401  (re-exports)

from __future__ import annotations

from agentsec.middleware.validators.base import Action, GuardResult, OutputValidator, Violation
from agentsec.middleware.validators.bidi import BidiControlValidator, _bidi_line, _bidi_shown
from agentsec.middleware.validators.content import (
    ACTIVE_CONTENT,
    BlockedPatternValidator,
    DangerousContentValidator,
    MaxLengthValidator,
)
from agentsec.middleware.validators.css import css_decoded
from agentsec.middleware.validators.decoding import (
    ENTITY_REF,
    _percent_views,
    pct_rounds,
    string_levels,
    unescape,
)
from agentsec.middleware.validators.exfil import (
    FROM_PROFILE,
    BlocklistLinkValidator,
    EgressAllowlistValidator,
    ExfilLinkValidator,
    _browser_host,
    browser_host,
)
from agentsec.middleware.validators.guard import OutputGuard, argument_text
from agentsec.middleware.validators.json_checks import (
    MAX_JSON_CHARS,
    MAX_JSON_DEPTH,
    JsonSchemaValidator,
    _unique_keys,
    unique_keys,
)
from agentsec.middleware.validators.leaks import (
    DlpValidator,
    PIIValidator,
    ProtectedStringValidator,
    SecretLeakValidator,
    skips,
)
from agentsec.middleware.validators.markdown import (
    _BLANK_LINE,
    _SPAN_BREAK,
    MARKDOWN_RENDERERS,
    _md_images,
    _outside_fences,
    code_spans,
    outside_fences,
    parens,
)
from agentsec.middleware.validators.readings import bare, variants
from agentsec.middleware.validators.rendering import TAG_NAME, VOID_TAGS, _rendered, hides
from agentsec.middleware.validators.tags import html_tags
from agentsec.middleware.validators.urls import (
    SRCSET_COMMA,
    STYLE_END,
    STYLE_START,
    URL_TRIM,
    _linked_urls,
    attr_urls,
    fetched_urls,
)
