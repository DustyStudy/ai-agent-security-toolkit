"""Secret and PII detection/redaction used by both audit logging and output validation.

The code lives in the submodules; this package re-exports the names callers and tests use.
Module state (the prefilter switches, the fold caches) stays in the submodule that owns it:
patch ``agentsec.middleware.redact.scan`` to change ``_PREFILTER_ON`` or ``checkpoint``.
"""

from __future__ import annotations

from agentsec.middleware.redact.fold import _LOWER as _LOWER
from agentsec.middleware.redact.fold import DEFAULT_MAX_SCAN_CHARS as DEFAULT_MAX_SCAN_CHARS
from agentsec.middleware.redact.fold import MAX_FOLD_CHARS as MAX_FOLD_CHARS
from agentsec.middleware.redact.fold import _fold_char as _fold_char
from agentsec.middleware.redact.fold import _folded as _folded
from agentsec.middleware.redact.fold import _strip_char as _strip_char
from agentsec.middleware.redact.fold import fold as fold
from agentsec.middleware.redact.fold import fold_char as fold_char
from agentsec.middleware.redact.fold import folded as folded
from agentsec.middleware.redact.fragments import _RMAN_CLAUSE as _RMAN_CLAUSE
from agentsec.middleware.redact.rule import Finding as Finding
from agentsec.middleware.redact.rule import Rule as Rule
from agentsec.middleware.redact.rule import _Rule as _Rule
from agentsec.middleware.redact.rules_vendor import _EMAIL as _EMAIL
from agentsec.middleware.redact.rules_vendor import _RAW_RULES as _RAW_RULES
from agentsec.middleware.redact.rules_vendor import _RULES as _RULES
from agentsec.middleware.redact.rules_vendor import EMAIL as EMAIL
from agentsec.middleware.redact.rules_vendor import RULES as RULES
from agentsec.middleware.redact.scan import _AFTER as _AFTER
from agentsec.middleware.redact.scan import _AT_0 as _AT_0
from agentsec.middleware.redact.scan import _PREFILTER_MIN as _PREFILTER_MIN
from agentsec.middleware.redact.scan import _PREFILTER_ON as _PREFILTER_ON
from agentsec.middleware.redact.scan import _analyze as _analyze
from agentsec.middleware.redact.scan import _builtin_analysis as _builtin_analysis
from agentsec.middleware.redact.scan import _builtin_keys as _builtin_keys
from agentsec.middleware.redact.scan import _gate as _gate
from agentsec.middleware.redact.scan import _search_at as _search_at
from agentsec.middleware.redact.scan import analysis_key as analysis_key
from agentsec.middleware.redact.scan import checkpoint as checkpoint
from agentsec.middleware.redact.scan import (
    computed_builtin_analysis as computed_builtin_analysis,
)
from agentsec.middleware.redact.scan import computed_heads as computed_heads
from agentsec.middleware.redact.scan import find_sensitive as find_sensitive
from agentsec.middleware.redact.scan import redact_text as redact_text
from agentsec.middleware.redact.scan import shared_lines as shared_lines
from agentsec.middleware.redact.scan import warm as warm
from agentsec.middleware.redact.tables import CREDENTIAL_LABEL as CREDENTIAL_LABEL
from agentsec.middleware.redact.tables import DELIM_ROW as DELIM_ROW
from agentsec.middleware.redact.tables import HEADER_LABEL as HEADER_LABEL
from agentsec.middleware.redact.tables import PSV_HEADER_CELL as PSV_HEADER_CELL
from agentsec.middleware.redact.tables import box_ascii as box_ascii
from agentsec.middleware.redact.tables import credential_header as credential_header
from agentsec.middleware.redact.values import REFERENCE as REFERENCE
