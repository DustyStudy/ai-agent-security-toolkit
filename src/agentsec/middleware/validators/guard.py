"""OutputGuard: runs the validators over model output; tool-argument text."""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Sequence
from typing import Any

from agentsec import profiles
from agentsec.middleware.dlp import DEFAULT_DLP, DlpPolicy
from agentsec.middleware.validators.base import Action, GuardResult, OutputValidator, Violation
from agentsec.middleware.validators.bidi import BidiControlValidator
from agentsec.middleware.validators.content import DangerousContentValidator, MaxLengthValidator
from agentsec.middleware.validators.exfil import (
    FROM_PROFILE,
    EgressAllowlistValidator,
    ExfilLinkValidator,
    _FromProfile,
)
from agentsec.middleware.validators.leaks import DlpValidator, ProtectedStringValidator
from agentsec.middleware.validators.readings import _VARIANT_MEMO

# Python-Markdown deletes these two from its source, so "<scr\x02ipt>" is a tag there. No client
# shows them.
_DELETED = re.compile("[\x02\x03]")


class OutputGuard:
    """Runs validators in order and applies the strictest resulting action.

    ``BLOCK`` withholds the output and returns ``blocked_message``. ``REDACT``
    lets each validator rewrite the text; the rewritten text is then rechecked by every
    validator and withheld if any still objects. ``WARN`` only reports.

    With a validator that reads markdown, U+0002 and U+0003 are removed first (finding
    ``control_characters``): Python-Markdown deletes them, which joins what they split.

    ``report_only`` (profile ``monitor``): every validator runs on the text as given, every
    finding is reported as ``WARN`` with ``would_block`` in its detail when it would have
    blocked or redacted, and the text is never changed.
    """

    def __init__(
        self,
        validators: Sequence[OutputValidator],
        *,
        blocked_message: str = "[response withheld by output policy]",
        report_only: bool = False,
    ) -> None:
        self.validators = list(validators)
        self.blocked_message = blocked_message
        self.report_only = report_only

    @classmethod
    def default(
        cls,
        *,
        allowed_hosts: Sequence[str] = (),
        protected: Sequence[str] = (),
        dlp: DlpPolicy = DEFAULT_DLP,
        links_action: Action | None = None,
        active_content: Action | None = Action.BLOCK,
        keep_bidi_controls: bool = False,
        egress_allowlist: Sequence[str] | None | _FromProfile = FROM_PROFILE,
        report_only: bool | None = None,
        profile: str | None = None,
        markdown_renderer: str = "python-markdown",
    ) -> OutputGuard:
        """Reasonable baseline: secrets and PII (under ``dlp``), exfil links, dangerous markup.

        ``active_content``: the action on script, frames, forms and other markup that runs or
        submits once rendered as HTML (:class:`DangerousContentValidator`); None turns it off,
        for clients that never render answers as HTML or markdown.

        ``markdown_renderer``: how the client renders answers, which decides what fenced code
        the image, active-content and bidi-markup checks skip. ``"python-markdown"`` (the
        default here: a library caller's renderer is unknown, so the stricter view, which also
        checks the fences Python-Markdown renders live: a ``~~~`` fence, a backtick fence with
        a blank line) or ``"commonmark"`` (skips every CommonMark code block; the LiteLLM and
        gateway default). Any other value is a ValueError.

        ``keep_bidi_controls``: False (the default) removes explicit bidi controls and
        directional marks (U+061C, U+200E, U+200F, U+202A-U+202E, U+2066-U+2069) from the
        output (:class:`BidiControlValidator`); True keeps them, and the guard then reads
        the text as a bidi client shows it too.

        ``egress_allowlist``: when set, every URL must point at one of these domains
        (:class:`EgressAllowlistValidator`) in place of the markup-based link check;
        ``allowed_hosts`` and ``links_action`` are then not used.

        ``report_only``: see the class; for profile ``monitor``.

        ``profile`` (else ``$AGENTSEC_PROFILE``, else ``balanced``) supplies what is not passed:
        ``egress_allowlist`` from ``output.egress_allowlist`` (``[]`` under ``strict``: only
        ``allowed_hosts``; unset under ``balanced``), and ``report_only`` under ``monitor``."""
        if isinstance(egress_allowlist, _FromProfile):
            base: list[str] | None = profiles.value("output.egress_allowlist", profile)
            egress_allowlist = None if base is None else [*base, *allowed_hosts]
        if report_only is None:
            report_only = not profiles.enforcing(profile)
        validators: list[OutputValidator] = (
            []
            if keep_bidi_controls
            else [BidiControlValidator(markdown_renderer=markdown_renderer)]
        )
        validators += [
            DlpValidator(dlp),
            EgressAllowlistValidator(
                egress_allowlist,
                fingerprint_key=dlp.fingerprint_key,
                markdown_renderer=markdown_renderer,
            )
            if egress_allowlist is not None
            else ExfilLinkValidator(
                allowed_hosts,
                links_action=links_action,
                fingerprint_key=dlp.fingerprint_key,
                markdown_renderer=markdown_renderer,
            ),
        ]
        if active_content is not None:
            validators.append(
                DangerousContentValidator(active_content, markdown_renderer=markdown_renderer)
            )
        if protected:
            validators.append(ProtectedStringValidator(protected))
        return cls(validators, report_only=report_only)

    def process(self, text: str) -> GuardResult:
        if getattr(_VARIANT_MEMO, "memo", None) is not None:  # a guard inside a guard's call
            return self._process(text)
        _VARIANT_MEMO.memo = {}
        try:
            return self._process(text)
        finally:
            _VARIANT_MEMO.memo = None

    def _process(self, text: str) -> GuardResult:
        violations: list[Violation] = []
        current = text
        if any(hasattr(v, "markdown_renderer") for v in self.validators):
            current, n = _DELETED.subn("", text)
            if n:
                what = "control characters removed"
                violations.append(
                    Violation("control_characters", what, Action.REDACT, {"count": n})
                )
        if self.report_only:
            found = violations + [x for v in self.validators for x in v.check(current)]
            return GuardResult(
                text,
                True,
                [
                    x
                    if x.action == Action.WARN
                    else dataclasses.replace(
                        x, action=Action.WARN, detail={**(x.detail or {}), "would_block": True}
                    )
                    for x in found
                ],
            )
        blocked = False
        # Truncation last, whatever the order given: a cut inside a secret leaves a value no
        # detector matches (35 of a key's 36 characters), so every detector reads it uncut.
        ordered = sorted(self.validators, key=lambda v: isinstance(v, MaxLengthValidator))
        for v in ordered:
            found = v.check(current)
            if not found:
                continue
            violations.extend(found)
            if any(x.action == Action.BLOCK for x in found):
                blocked = True
                if any((x.detail or {}).get("kind") == "scan_limit" for x in found):
                    break  # too long to scan, so withheld unread: skip the slower validators
            elif any(x.action == Action.REDACT for x in found):
                current = v.sanitize(current)
                # Fail closed: if the validator still objects to its own sanitised output it
                # could not remove what it found, and "redacted" would be a lie.
                if any(x.action == Action.REDACT for x in v.check(current)):
                    violations.append(
                        Violation(
                            v.name, "could not be fully redacted; output withheld", Action.BLOCK
                        )
                    )
                    blocked = True
        if not blocked and current != text:
            # A later rewrite can build what an earlier validator would refuse ("!x(//evil)"
            # with x replaced by "[removed-external-url]" is an image), so recheck them all.
            # A redaction that only cuts the end (max_length after a longer placeholder) builds
            # nothing: it is applied and every validator rechecks the shorter text from the start.
            i = 0
            while i < len(ordered):
                v = ordered[i]
                i += 1
                found = [x for x in v.check(current) if x.action != Action.WARN]
                if not found:
                    continue
                if all(x.action == Action.REDACT for x in found):
                    cut = v.sanitize(current)
                    if len(cut) < len(current) and current.startswith(cut):
                        current, i = cut, 0
                        continue
                violations.append(
                    Violation(v.name, "redaction left content it refuses; output withheld",
                              Action.BLOCK)
                )  # fmt: skip
                blocked = True
                break
        if blocked:
            return GuardResult(self.blocked_message, False, violations)
        return GuardResult(current, True, violations)


def argument_text(raw: str, arguments: Any) -> str:
    """Tool-call arguments as a guard should read them: ``raw`` (the JSON text the client gets)
    plus every decoded string and key. JSON escaping turns a newline into ``\\n`` and other
    characters into ``\\uXXXX``, which hides a value from a guard that reads only the JSON."""
    parts: list[str] = [raw]
    stack: list[tuple[Any, int]] = [(arguments, 0), (raw, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if node is not raw:
                parts.append(node)
            # JSON in a string (a body or payload argument) is decoded by whoever gets it.
            if depth <= _ARG_JSON_DEPTH and (node is raw or node.lstrip()[:1] in ("{", "[")):
                try:
                    # Every pair, duplicates too: a dict keeps only the last, a client may
                    # keep the first.
                    stack.append((json.loads(node, object_pairs_hook=lambda p: p), depth + 1))
                except (ValueError, RecursionError):
                    pass  # not JSON: the string itself is still scanned
        elif isinstance(node, dict):
            parts.extend(str(k) for k in node)
            stack.extend((v, depth) for v in node.values())
        elif isinstance(node, list | tuple):
            stack.extend((v, depth) for v in node)
    return "\n".join(parts)


_ARG_JSON_DEPTH = 4  # JSON inside JSON strings, decoded this deep (as dlp.scan_args)
