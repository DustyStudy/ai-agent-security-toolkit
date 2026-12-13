"""Outbound screening: sensitive data in the request the gateway is about to send upstream."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

from agentsec.integrations.litellm_policy import _cross_matches, _fmt, _keyed
from agentsec.middleware.audit import _REPR_ESCAPE, _unescape
from agentsec.middleware.dlp import _RANK, DlpMatch, DlpPolicy, ssn_late

MODES = ("off", "block", "redact")
# Decode levels read past the raw text: JSON in JSON doubles each backslash, so 8 levels is a
# run of 256. An escape still left after them blocks (fail closed) unless the policy monitors.
MAX_DECODE_LEVELS = 8


def attachments(messages: list[dict[str, Any]]) -> list[str]:
    """Paths of message content parts that are not plain text (images, audio, files)."""
    return [
        f"messages[{i}].content[{j}]"
        for i, m in enumerate(messages)
        if isinstance(m.get("content"), list)
        for j, p in enumerate(m["content"])
        if not (isinstance(p, dict) and p.get("type") == "text")
    ]


def upstream_policy(dlp: DlpPolicy, cred_mode: str, pii_mode: str) -> DlpPolicy:
    """``dlp`` with an upstream's ``outbound.on_secret`` / ``on_pii`` overriding the
    ``upstream`` surface ("off" keeps the group's own modes)."""
    if cred_mode == "off" and pii_mode == "off":
        return dlp
    modes = {k: dict(v) for k, v in dlp.modes.items()}
    kinds = {k: dict(v) for k, v in dlp.kind_modes.items()}
    if cred_mode != "off":
        modes["credentials"]["upstream"] = modes["nhi"]["upstream"] = cred_mode
        for kind, override in kinds.items():
            # on_secret beats a weaker per-kind override, never a stricter one.
            mode = override.get("upstream")
            if (
                dlp.category(kind) in ("credentials", "nhi")
                and mode
                and _RANK[mode] < _RANK[cred_mode]
            ):
                override.pop("upstream")
    if pii_mode != "off":
        modes["pii"]["upstream"] = pii_mode
        for kind, override in kinds.items():
            if dlp.category(kind) == "pii":
                override.pop("upstream", None)
    return dataclasses.replace(dlp, modes=modes, kind_modes=kinds)


def joined(messages: list[Any], policy: DlpPolicy) -> list[DlpMatch]:
    """Redact or block matches in each message's text parts joined with no separator, as
    model servers join them into one prompt: a secret split across parts matches in none.
    Pass the unredacted messages: redacting one part can hide the rest of a match (a key block
    one line per part). Each match the per-part scan did not report at the same span is
    returned as a block: it cannot be redacted in place. That covers a match crossing a part
    boundary and one inside a part whose context (``password = ``) sits in an earlier part.
    A match within a span the per-part scan acts on is skipped: past the scan limit a window
    edge can cut a value, and the shorter match is still redacted whole in its part."""
    hits = []
    for i, m in enumerate(messages):
        content = m.get("content") if isinstance(m, dict) else None
        parts = [
            p["text"]
            for p in (content if isinstance(content, list) else [])
            if isinstance(p, dict) and isinstance(p.get("text"), str)
        ]
        if len(parts) < 2:
            continue
        # Shared with the LiteLLM port: acted spans merged and searched with bisect, so a body of
        # many parts and thousands of redacted keys stays near linear.
        hits += [
            dataclasses.replace(
                f, location=f"request.messages[{i}].content.(joined)", action="block"
            )
            for f in _cross_matches(policy, parts, {})
        ]
    return hits


def labelled(req: Any, policy: DlpPolicy) -> list[DlpMatch]:
    """Redact or block matches in values under an SSN label key ({"ssn": 123456789}) that
    only their label shows, as blocks: screen() cannot redact them. 123-45-6789 is its own."""
    return [
        dataclasses.replace(m, location=f"request.{_fmt(path)}", action="block")
        for path, m in ssn_late(policy, req)
    ]


def keyed(clean: Any, policy: DlpPolicy, seen: set[tuple[str, str, str]]) -> list[DlpMatch]:
    """Matches in each scalar under a credential key read with the key's name ("password: x",
    as LiteLLM's ``_keyed``, with its schema-word handling), as blocks: screen() scans a dict
    value without its key, and a value found only with its key cannot be redacted in place.
    Pass screen()'s copy, so a value it already redacted is not found again, and its ``seen``,
    so a match it already reported (same kind, action and matched text) is not counted twice.
    Nesting past ``MAX_ARG_DEPTH`` blocks unless the policy only monitors (fail closed)."""
    texts = _keyed(policy, clean)
    if texts is None:
        if policy.strictest("upstream") == "monitor":
            return []
        return [DlpMatch("scan_limit", "credentials", "upstream", 0, 0, "block")]
    hits = []
    for text in dict.fromkeys(texts):
        for m in policy.scan(text, "upstream").matches:
            action = "block" if m.action == "redact" else m.action
            # Same action as screen()'s record, so dropping this copy cannot change the decision.
            if (m.kind, action, text[m.offset : m.offset + m.length]) not in seen:
                hits.append(dataclasses.replace(m, location="request.(keyed)", action=action))
    return hits


def screen(
    value: Any,
    path: str,
    policy: DlpPolicy,
    hits: list[DlpMatch],
    seen: set[tuple[str, str, str]] | None = None,
) -> Any:
    """Copy of ``value`` with every string and number scanned on the ``upstream`` surface and
    redacted where its mode says so (a number or key cannot be, so it blocks); ``hits`` gets
    each match with its request path, never the value. ``seen`` gets each string match's kind,
    action and matched text, for :func:`keyed`.

    Walks the whole request: all roles, history, tool_calls arguments, tool results, tool
    definitions.
    """
    if isinstance(value, str):
        result = policy.scan(value, "upstream")
        hits += [dataclasses.replace(m, location=path) for m in result.matches]
        found = {(m.kind, m.action, value[m.offset : m.offset + m.length]) for m in result.matches}
        hits += escaped(result.text, path, policy, found)
        if seen is not None:
            seen.update(found)
        return result.text
    if isinstance(value, list):
        return [screen(v, f"{path}[{i}]", policy, hits, seen) for i, v in enumerate(value)]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            label = k
            key_found = policy.scan(k, "upstream").matches if isinstance(k, str) else []
            if key_found:
                # A key cannot be redacted without changing what the request means (and two
                # redacted keys could collide), so redact becomes block. Paths are audited:
                # neither names the key itself (as dlp.scan_args does).
                label = f"[REDACTED:{key_found[0].kind}]"
                hits += [
                    dataclasses.replace(
                        m,
                        location=f"{path}.<key>",
                        action="block" if m.action == "redact" else m.action,
                    )
                    for m in key_found
                ]
            if isinstance(k, str):
                # A key is not redacted, so its raw matches (as blocks) must not count twice.
                acted = {
                    (
                        m.kind,
                        "block" if m.action == "redact" else m.action,
                        k[m.offset : m.offset + m.length],
                    )
                    for m in key_found
                }
                hits += escaped(k, f"{path}.<key>", policy, acted)
            out[k] = screen(v, f"{path}.{label}", policy, hits, seen)
        return out
    if isinstance(value, int | float) and not isinstance(value, bool):
        # A JSON number, as its decimal text (as dlp.scan_args and LiteLLM's path). It cannot
        # be rewritten in place, so redact becomes block (as for keys).
        hits += [
            dataclasses.replace(
                m, location=path, action="block" if m.action == "redact" else m.action
            )
            for m in policy.scan(json.dumps(value), "upstream").matches
        ]
    return value


def escaped(
    text: str, path: str, policy: DlpPolicy, found: set[tuple[str, str, str]]
) -> list[DlpMatch]:
    """Matches in ``text`` read with its string escapes decoded, level by level (JSON in JSON),
    as blocks: they cannot be redacted in place. A serializer escapes what detectors anchor on
    (PHP writes every "/" as a backslash-slash, .NET "+" as a backslash-u002B), and a model
    server json-decodes tool results and arguments before the model reads them. Pass the
    redacted text, so a value already redacted is not found again, and ``found`` (each match's
    kind, action and text), which gets every new match too, so none is counted twice."""
    hits: list[DlpMatch] = []
    levels: list[str] = []
    while "\\" in text:
        decoded = _REPR_ESCAPE.sub(_unescape, text)
        if decoded == text:
            break
        if len(levels) == MAX_DECODE_LEVELS:
            if policy.strictest("upstream") != "monitor":
                hits.append(
                    DlpMatch("scan_limit", "credentials", "upstream", 0, 0, "block", location=path)
                )
            break
        levels.append(text := decoded)
    # The first and the deepest level are always scanned; middle ones while the scanned total
    # stays within half the first level, so an escape chain that sheds a few chars a level costs
    # two scans, not one per level.
    budget = sum(map(len, levels[:1])) // 2
    for i, level in enumerate(levels):
        if 0 < i < len(levels) - 1:
            if len(level) > budget:
                continue
            budget -= len(level)
        for m in policy.scan(level, "upstream").matches:
            action = "block" if m.action == "redact" else m.action
            key = (m.kind, action, level[m.offset : m.offset + m.length])
            if key not in found:
                found.add(key)
                hits.append(dataclasses.replace(m, location=f"{path}.(decoded)", action=action))
    return hits
