"""Streamed answers: SSE events of each provider shape assembled into one answer."""

from __future__ import annotations

import json
from collections.abc import (
    Mapping,
    Sequence,
)
from typing import Any

from agentsec.integrations.litellm_policy.calls import _Call, tool_calls
from agentsec.integrations.litellm_policy.constants import (
    _ANTHROPIC_EVENTS,
    _BARE_EVENTS,
    _ECHO,
    _FOLDED,
    _TERMINAL,
    Path_,
)
from agentsec.integrations.litellm_policy.walk import _keys, _Str, strings
from agentsec.middleware.validators import (
    unique_keys as _unique_keys,
)


# ---------------------------------------------------------------------------- streams
class _Bad(Exception):
    """A stream that cannot be read as a whole answer: blocked."""


class _Media(str):
    """A stream event string that is media (image or audio bytes), not text."""

    __slots__ = ()


# The texts of a stream while it is read, each as its pieces: adding every delta to one string
# would copy the whole text per delta.
_Groups = dict[tuple[Any, ...], list[str]]


class _Pieces(list[str]):
    """A string field of the answer that later deltas extended: its pieces (see :func:`_whole`)."""


_Open = list[tuple[dict[str, Any], str]]  # the fields that hold _Pieces


def _extend(holder: dict[str, Any], key: str, text: str, fields: _Open) -> None:
    old = holder.get(key)
    if isinstance(old, _Pieces):
        old.append(text)
    else:
        holder[key] = _Pieces([old if isinstance(old, str) else "", text])
        fields.append((holder, key))


def _whole(fields: _Open) -> None:
    for holder, key in fields:
        holder[key] = "".join(holder[key])


def _texts(groups: _Groups) -> list[str]:
    # A lone piece as it is: it may be a _Media.
    return [g[0] if len(g) == 1 else "".join(g) for g in groups.values()]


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
        fields: _Open = []
        joined: _Groups = {}  # a client reading choices[0] joins every index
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
            _merge(answer, fresh, fields)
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
        _whole(fields)
        return answer, _texts(joined), []
    raise _Bad("unrecognised stream items")


def _join(
    groups: _Groups,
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
        groups[("keys", names)] = [names]
    for s in strings(node, answer=True, skip=skip, every=True):
        if s.kind == "media":
            groups[("media", len(groups))] = [_Media(s.text)]
            continue
        if part is None or s.path[: len(part)] != part:
            # Its own text (a later value may replace it for the client): one check per text.
            groups[("own", s.text)] = [s.text]
            continue
        keys: list[tuple[Any, ...]] = [("delta", *at, s.path)]
        keys += [("across", *a, s.path) for a in across]
        for key in keys:
            groups.setdefault(key, []).append(s.text)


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


def _merge(acc: dict[str, Any], new: Mapping[str, Any], fields: _Open) -> None:
    """Merge one chunk into the answer as the OpenAI SDK does: strings concatenate (as pieces,
    listed in ``fields``), lists of indexed dicts merge per ``index``, ``type`` takes the last
    value, ``id``/``index`` the first."""
    for k, v in new.items():
        old = acc.get(k)
        if v is None:
            continue
        if old is None and isinstance(v, dict | list):
            # Built by merging, never copied whole: nested indexed lists are merged per entry
            # as the SDK does, even within the first chunk.
            acc[k] = {} if isinstance(v, dict) else []
            _merge(acc, {k: v}, fields)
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
        elif isinstance(old, str | _Pieces) and isinstance(v, str):
            _extend(acc, k, v, fields)
        elif isinstance(old, _Pieces):
            raise _Bad("stream field changes type")
        elif isinstance(old, dict) and isinstance(v, dict):
            if k == "function_call" and old:
                _continues(old, {k: v})
            _merge(old, v, fields)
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
                    _merge(old[-1], part, fields)
                elif isinstance(old[at], dict) and old[at].get("index") == at:
                    _continues(old[at], part)
                    _merge(old[at], part, fields)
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
            # The frame is replayed as sent: a repeated key would hide a value from this check
            # that a raw log or a first-key parser still reads.
            event = json.loads("\n".join(data), object_pairs_hook=_unique_keys)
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
    joined: _Groups = {}
    fields: _Open = []
    jsons: dict[int, list[str]] = {}  # partial_json per block: never a key a block could hold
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
                jsons.setdefault(at, []).append(_block_delta(blocks[at], ev["delta"], fields))
            elif kind == "message_delta":
                message.update(ev.get("delta") or {})
                if isinstance(ev.get("usage"), dict):
                    message["usage"] = ev["usage"]
            elif kind == "error":  # the SDK raises it, message and all
                raise _Bad("error event in stream")
            elif kind not in _ANTHROPIC_EVENTS:
                raise _Bad("unknown stream event type")  # never echoed: upstream-chosen text
        _whole(fields)
        for at, pieces in jsons.items():
            raw = "".join(pieces)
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
    return message, _texts(joined), extra


# The one field each delta type carries, as the SDK applies it: any other shape is refused.
_DELTAS = {
    "text_delta": "text",
    "input_json_delta": "partial_json",
    "thinking_delta": "thinking",
    "signature_delta": "signature",
    "citations_delta": "citation",
}


def _block_delta(block: dict[str, Any], delta: Mapping[str, Any], fields: _Open) -> str:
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
        _extend(block, field, value, fields)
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
    deltas: dict[Any, list[str]] = {}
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
                deltas.setdefault(ev.get("item_id"), []).append(ev["delta"])
            for key in ("arguments", "input"):
                if isinstance(ev.get(key), str):
                    versions.setdefault(ev.get("item_id"), []).append(ev[key])
    for item_id, pieces in deltas.items():
        versions.setdefault(item_id, []).append("".join(pieces))
    for item_id, seen in versions.items():
        call = final.get(item_id)
        if call is None or any(v != call.arguments for v in seen):
            raise _Bad("streamed tool-call arguments differ from the final response")
    for item_id, seen in names.items():
        call = final.get(item_id)
        if call is None or any(n != call.name for n in seen):
            raise _Bad("streamed tool-call name differs from the final response")
    groups: _Groups = {}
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
    return answer, _texts(groups), extra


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


def _parts(groups: _Groups, node: Any, skip: Any) -> None:
    """The ``text``/``output_text`` parts of ``node`` joined across message items and parts."""
    parts: _Groups = {}
    for s in strings(node, answer=True, skip=skip):
        if s.kind == "text" and s.path[-1] in ("text", "refusal") and (key := _part_key(s)):
            parts.setdefault(key, []).append(s.text)
    for key, pieces in parts.items():
        groups[("parts", len(groups), key)] = pieces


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
