"""Outbound screening: sensitive data in the request the gateway is about to send upstream."""

from __future__ import annotations

import dataclasses
import json
import sys
from collections.abc import Sequence
from typing import Any

from agentsec.integrations.litellm_policy import (
    JOIN_SCAN_CHARS,
)
from agentsec.integrations.litellm_policy import (
    Stop as _Stop,
)
from agentsec.integrations.litellm_policy import (
    cross_matches as _cross_matches,
)
from agentsec.integrations.litellm_policy import (
    fmt as _fmt,
)
from agentsec.integrations.litellm_policy import (
    keyed as _keyed,
)
from agentsec.integrations.litellm_policy import (
    windows as _windows,
)
from agentsec.middleware.audit import REPR_ESCAPE as _REPR_ESCAPE
from agentsec.middleware.audit import unescape as _unescape
from agentsec.middleware.cancel import checkpoint
from agentsec.middleware.dlp import RANK as _RANK
from agentsec.middleware.dlp import DlpMatch, DlpPolicy, ssn_late
from agentsec.middleware.validators import ENTITY_REF
from agentsec.middleware.validators import unescape as _html_unescape

MODES = ("off", "block", "redact")
# Decode levels read past the raw text: JSON in JSON doubles each backslash, so 8 levels is a
# run of 256. An escape still left after them blocks (fail closed) unless the policy monitors.
MAX_DECODE_LEVELS = 8
# A middle level is scanned this far each way around each escape its decode wrote, in all at
# most this many times the first level's length (past it: a scan_limit block).
ESCAPE_MARGIN = 4096
MIDDLE_LEVEL_SCANS = 4

# Join windows allowed per char of text, past JOIN_SCAN_CHARS. Parts of 1024 chars or more cost
# about 2; each join of short parts with no whitespace costs about 2 x 1024 however short they
# are. LiteLLM's hooks share one budget per request (_windows', JOIN_SCAN_RATIO); the gateway scans each join up to three
# times (DLP, audit, injection) under the GIL, so it holds them to near a plain body's cost.
JOIN_RATIO = 4


def join_budget(parts: Sequence[str]) -> None:
    """Raise ``_Stop("too_many_parts")`` when checking the joins of ``parts`` (each ending and
    starting with a boundary, see ``_windows``) would scan more than :data:`JOIN_RATIO` times
    their text, past :data:`JOIN_SCAN_CHARS`. Arithmetic only: nothing is scanned."""
    size = sum(map(len, parts))
    if len(parts) < 2 or size == 0:
        return
    # One whole-text window (size=maxsize), so what is left is the join windows alone.
    joins = sum(hi - lo for lo, hi in _windows(parts, size=sys.maxsize)) - size
    if joins > max(JOIN_SCAN_CHARS, JOIN_RATIO * size):
        raise _Stop("too_many_parts")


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

    def stricter(cat: str, mode: str) -> None:
        # An upstream tightens a group's mode, never loosens it.
        modes[cat]["upstream"] = max(modes[cat]["upstream"], mode, key=_RANK.__getitem__)

    if cred_mode != "off":
        stricter("credentials", cred_mode)
        stricter("nhi", cred_mode)
        for kind, override in kinds.items():
            # on_secret raises a weaker per-kind override to its own mode (not to the
            # category's, which may be stricter than both), never lowers a stricter one.
            mode = override.get("upstream")
            if (
                dlp.category(kind) in ("credentials", "nhi")
                and mode
                and _RANK[mode] < _RANK[cred_mode]
            ):
                override["upstream"] = cred_mode
    if pii_mode != "off":
        stricter("pii", pii_mode)
        for kind, override in kinds.items():
            mode = override.get("upstream")
            if dlp.category(kind) == "pii" and mode and _RANK[mode] < _RANK[pii_mode]:
                override["upstream"] = pii_mode
    return dataclasses.replace(dlp, modes=modes, kind_modes=kinds)


def _turn(role: str) -> str:
    """The turn a message's text is read in: templates that take no developer turn render it
    as a system one, run together with the system messages next to it."""
    return "system" if role == "developer" else role


turn = _turn


def joined(messages: list[Any], policy: DlpPolicy) -> list[DlpMatch]:
    """Redact or block matches in the text parts of each run of consecutive messages of one
    turn joined with no separator, as model servers join them into one prompt: a secret split
    across parts or messages matches in none.
    Pass the unredacted messages: redacting one part can hide the rest of a match (a key block
    one line per part). Each match the per-part scan did not report at the same span is
    returned as a block: it cannot be redacted in place. That covers a match crossing a part
    boundary and one inside a part whose context (``password = ``) sits in an earlier part.
    A match within a span the per-part scan acts on is skipped: past the scan limit a window
    edge can cut a value, and the shorter match is still redacted whole in its part."""
    # Runs of consecutive messages of one turn (consecutive user messages, tool results), as
    # the injection screen groups them: (index of the run's first message, its texts).
    runs: list[tuple[int, list[str]]] = []
    role = None
    for i, m in enumerate(messages):
        if not isinstance(m, dict):
            continue
        turn = _turn(str(m.get("role")))
        # Anthropic and Bedrock send tool results as a user turn, merged with the user text
        # after them.
        if turn != role and not (role == "tool" and turn == "user"):
            runs.append((i, []))
        role = turn
        content = m.get("content")
        runs[-1][1].extend(
            [content]
            if isinstance(content, str)
            else [
                p["text"]
                for p in (content if isinstance(content, list) else [])
                if isinstance(p, dict) and isinstance(p.get("text"), str)
            ]
        )
    hits = []
    for i, parts in runs:
        if len(parts) < 2:
            continue
        checkpoint()
        # Shared with the LiteLLM port: acted spans merged and searched with bisect, so a body of
        # many parts and thousands of redacted keys stays near linear.
        hits += [
            dataclasses.replace(
                f, location=f"request.messages[{i}].content.(joined)", action="block"
            )
            for f in _cross_matches(policy, parts, {}, budget=True)  # past it: _Stop, a 400
        ]
        if any("\\" in p or ENTITY_REF.search(p) for p in parts):
            # A model server json-decodes each part and then joins them, so a secret both
            # escaped and split is whole only in the decoded join (an HTML reference too). What each part's own scans
            # already reported (screen() and escaped()) is not reported again.
            found: set[tuple[str, str, str]] = set()
            texts = []
            for p in parts:
                checkpoint()
                result = policy.scan(p, "upstream")
                found.update(
                    (
                        m.kind,
                        "block" if m.action == "redact" else m.action,
                        p[m.offset : m.offset + m.length],
                    )
                    for m in result.matches
                )
                escaped(result.text, "", policy, found)
                texts.append(result.text)
            hits += escaped(
                "".join(texts), f"request.messages[{i}].content.(joined)", policy, found
            )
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
        checkpoint()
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
    checkpoint()  # each value and key: a request of many small ones loops here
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
    kind, action and text), which gets every new match too, so none is counted twice. HTML
    character references (&quot;, &#95;, &lowbar;) are decoded too, on the raw text and the
    deepest level: a model reads them as the characters they stand for."""
    raw = text
    limit = DlpMatch("scan_limit", "credentials", "upstream", 0, 0, "block", location=path)
    monitor = policy.strictest("upstream") == "monitor"
    hits: list[DlpMatch] = []
    levels: list[tuple[str, list[int]]] = []  # each level, and where its decode wrote
    while "\\" in text:
        checkpoint()
        decoded, at = _decode(text)
        if not at:
            break
        if len(levels) == MAX_DECODE_LEVELS:
            hits += [] if monitor else [limit]
            break
        levels.append((text := decoded, at))
    # The first and the deepest level are scanned whole. A middle one is scanned around what its
    # decode wrote, as elsewhere it reads as the level before: a secret can be whole only on a
    # middle level (decoding again rewrites a backslash inside it), so none is skipped.
    budget = len(levels[0][0]) * MIDDLE_LEVEL_SCANS if levels else 0
    texts: list[str] = []
    for i, (level, at) in enumerate(levels):
        checkpoint()
        if 0 < i < len(levels) - 1:
            middle = [level[lo:hi] for lo, hi in _around(at, len(level))]
            budget -= sum(map(len, middle))
            if budget < 0:  # dense escapes on many levels: refused rather than scanned
                hits += [] if monitor or limit in hits else [limit]
                continue  # the deepest level is still scanned
            texts += middle
        else:
            texts.append(level)
    # Each HTML view is one linear pass and one scan, made only when the text holds a "&".
    for view in dict.fromkeys((raw, levels[-1][0] if levels else raw)):
        checkpoint()
        if ENTITY_REF.search(view) and (html := _html_unescape(view)) != view:
            texts.append(html)
    for part in texts:
        checkpoint()
        for m in policy.scan(part, "upstream").matches:
            action = "block" if m.action == "redact" else m.action
            key = (m.kind, action, part[m.offset : m.offset + m.length])
            if key not in found:
                found.add(key)
                hits.append(dataclasses.replace(m, location=f"{path}.(decoded)", action=action))
    return hits


def _decode(text: str) -> tuple[str, list[int]]:
    """``text`` with one level of string escapes decoded, and where in it each decoded escape
    landed (none: nothing changed)."""
    out, at, pos, size = [], [], 0, 0
    for n, m in enumerate(_REPR_ESCAPE.finditer(text)):
        if not n % 1024:  # one per escape: a long text can hold 100k
            checkpoint()
        char = _unescape(m)
        if char == m[0]:  # kept as written (a lone surrogate)
            continue
        out += [text[pos : m.start()], char]
        size += m.start() - pos
        at.append(size)
        size += len(char)
        pos = m.end()
    out.append(text[pos:])
    return "".join(out), at


def _around(at: list[int], size: int) -> list[tuple[int, int]]:
    """Windows of ESCAPE_MARGIN chars each way of each offset in ``at`` (ascending), merged: a
    match up to that long (a URL with a 1,500-char user name) that a decode changed is whole in
    one. shortcut: a longer match changed only at one end is missed; raise the margin if seen."""
    spans: list[list[int]] = []
    for p in at:
        lo, hi = max(p - ESCAPE_MARGIN, 0), min(p + 1 + ESCAPE_MARGIN, size)
        if spans and lo <= spans[-1][1]:
            spans[-1][1] = hi
        else:
            spans.append([lo, hi])
    return [(lo, hi) for lo, hi in spans]
