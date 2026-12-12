"""Outbound screening: sensitive data in the request the gateway is about to send upstream."""

from __future__ import annotations

import dataclasses
import itertools
import json
from typing import Any

from agentsec.integrations.litellm_policy import _fmt, _windows
from agentsec.middleware.dlp import _RANK, DlpMatch, DlpPolicy, ssn_labelled

MODES = ("off", "block", "redact")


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
        text = "".join(parts)
        starts = [0, *itertools.accumulate(len(p) for p in parts)]
        # Spans (in the joined text) the per-part scan in screen() acts on itself.
        seen = [
            (start + f.offset, start + f.offset + f.length)
            for start, part in zip(starts, parts, strict=False)
            for f in policy.scan(part, "upstream").matches
            if f.action in ("redact", "block")
        ]
        hits += [
            dataclasses.replace(
                f, location=f"request.messages[{i}].content.(joined)", action="block"
            )
            for lo, hi in _windows(parts)
            for f in policy.scan(text[lo:hi], "upstream").matches
            if f.action in ("redact", "block")
            and not any(a <= lo + f.offset and lo + f.offset + f.length <= b for a, b in seen)
        ]
    return hits


def labelled(req: Any, policy: DlpPolicy) -> list[DlpMatch]:
    """Redact or block matches in values under an SSN label key ({"ssn": 123456789}), read
    after their label as the us_ssn rule needs; as blocks, since screen() cannot redact them."""
    return [
        dataclasses.replace(m, location=f"request.{_fmt(path)}", action="block")
        for path, text in ssn_labelled(req)
        for m in policy.scan(text, "upstream").matches
        if m.action in ("redact", "block")
    ]


def screen(value: Any, path: str, policy: DlpPolicy, hits: list[DlpMatch]) -> Any:
    """Copy of ``value`` with every string and number scanned on the ``upstream`` surface and
    redacted where its mode says so (a number or key cannot be, so it blocks); ``hits`` gets
    each match with its request path, never the value.

    Walks the whole request: all roles, history, tool_calls arguments, tool results, tool
    definitions.
    """
    if isinstance(value, str):
        result = policy.scan(value, "upstream")
        hits += [dataclasses.replace(m, location=path) for m in result.matches]
        return result.text
    if isinstance(value, list):
        return [screen(v, f"{path}[{i}]", policy, hits) for i, v in enumerate(value)]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            label = k
            found = policy.scan(k, "upstream").matches if isinstance(k, str) else []
            if found:
                # A key cannot be redacted without changing what the request means (and two
                # redacted keys could collide), so redact becomes block. Paths are audited:
                # neither names the key itself (as dlp.scan_args does).
                label = f"[REDACTED:{found[0].kind}]"
                hits += [
                    dataclasses.replace(
                        m,
                        location=f"{path}.<key>",
                        action="block" if m.action == "redact" else m.action,
                    )
                    for m in found
                ]
            out[k] = screen(v, f"{path}.{label}", policy, hits)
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
