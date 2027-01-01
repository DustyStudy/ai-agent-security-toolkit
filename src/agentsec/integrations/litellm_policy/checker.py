"""Checker: the final-body and answer checks and the records, over the request checks."""

from __future__ import annotations

import json
import re
import time
from collections.abc import (
    Collection,
    Mapping,
    MutableMapping,
    Sequence,
)
from typing import Any

from agentsec.integrations.litellm_policy.calls import (
    _Call,
    _mark,
    _tool_names,
    parse_call,
    tool_calls,
)
from agentsec.integrations.litellm_policy.config import (
    _MAX_LISTED,
    REMOVE,
    Blocked,
    Edit,
    _Ctx,
    _live,
    _Stop,
    _text,
    stamped,
)
from agentsec.integrations.litellm_policy.constants import (
    _EMBEDDINGS,
    _REASONED,
    _SIDE,
    _TOOL_ONLY,
    _URL_HOST,
    CALLER,
    COVERED,
    PASSTHROUGH,
    UNSCANNABLE_NOTICE,
    WITHHELD_NOTICE,
    Path_,
    _ToolText,
)
from agentsec.integrations.litellm_policy.families import (
    _SERVED,
    _families,
    _system_words,
    _user_tool_defs,
)
from agentsec.integrations.litellm_policy.joins import (
    _JOINS,
    _answer_taint,
    _audit_text,
    _in_tool_result,
    _join_budget,
    _join_signals,
    _Joins,
    _upstream_joins,
    _windows,
)
from agentsec.integrations.litellm_policy.request import _RequestChecks
from agentsec.integrations.litellm_policy.scanning import (
    _RENAMED,
    _file_ref,
    _keyed,
    _still_flagged,
    _tool_entry,
    _Walk,
)
from agentsec.integrations.litellm_policy.streams import _Bad, _echoed, _Media, _part_key, assemble
from agentsec.integrations.litellm_policy.walk import (
    _EVIDENCE,
    _fmt,
    _hosted,
    _keys,
    _Str,
    _tool_refs,
    _unescaped,
    _vectors,
    strings,
)
from agentsec.integrations.litellm_textcalls import norm as _norm
from agentsec.integrations.litellm_textcalls import text_calls, without_code
from agentsec.middleware import audit as _ev
from agentsec.middleware.dlp import (
    MAX_MATCH_RECORDS,
    ssn_late,
)
from agentsec.middleware.risk import refused
from agentsec.middleware.validators import (
    ExfilLinkValidator,
    GuardResult,
    argument_text,
)
from agentsec.types import decided, redaction

_LINK_TARGET = re.compile(r"<([^>]*)")
_REFRESH = re.compile(r"(?i)^[\s\d.]*[;,\s]*(?:url\s*=\s*)?['\"]?")  # what precedes its URL


class Checker(_RequestChecks):
    """Request and answer checks on plain data. Raises :class:`Blocked` in enforce mode;
    monitor mode audits what enforce would have done and changes nothing."""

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
            keyed = _keyed(dlp, body, docs=call_type in _EMBEDDINGS)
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
        vectors = [] if notice else _vectors(view, data.get("encoding_format") == "base64")
        # The walkers below read nothing but a dict or a list: any other answer is refused too.
        if vectors is None or not isinstance(view, dict | list):
            c.log.log(
                "litellm_output_blocked",
                decided("output.shape", self.enforce),
                enforced=self.enforce,
                reasons=["shape"],
            )
            if self.enforce:
                raise Blocked("output_blocked", "answer of unknown shape")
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
        words, as_tools = _system_words(data)
        named = {*c.guard.policy.tools, *words, *offered}
        # A name only a user turn defines counts in a whole-answer JSON call (the Llama 3.1
        # prompt's reply), not in code: a user pasting a schema then asking for code calling it.
        # Compared as text_calls compares names (_norm), minus every name known otherwise, and
        # plain ASCII only (a look-alike counts anyway): so the filter below never drops a call
        # that would count without the user's definitions.
        user_defs = {
            n for n in map(_norm, _user_tool_defs(data)) if re.fullmatch(r"[\w-]+", n, re.ASCII)
        } - set(map(_norm, named))
        named |= user_defs
        # "data" in "a helpful data assistant" is also what code calls a variable: known only
        # where a call names it.
        prose = set(map(_norm, words)) - set(
            map(_norm, {*c.guard.policy.tools, *as_tools, *offered, *user_defs})
        )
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
                    for c in text_calls(
                        list(map(without_code, views)), _live, named, declared, prose
                    )
                }
                if user_defs and not whole
                else set()
            )
            for call in text_calls(views, _live, named, declared, prose):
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
                decided("tool.denied", self.enforce),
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
            c.log.log(
                "litellm_output_withheld",
                decided("output.unscannable", self.enforce),
                paths=media,
                enforced=self.enforce,
            )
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
        failed = self._failed_headers(headers or {})
        if failed:
            removed = self.enforce and isinstance(headers, MutableMapping)
            c.log.log(
                "litellm_response_headers_failed",
                # Enforced either way: the header is removed, or the whole answer refused below.
                decided("output.header", self.enforce),
                count=len(failed),
                removed=removed,
            )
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
            c.log.log(
                "litellm_output_blocked",
                decided("output.blocked", self.enforce),
                enforced=self.enforce,
                streamed=streamed,
            )
            if self.enforce and streamed:
                raise Blocked("stream_blocked", "streamed answer withheld by output policy")
            if self.enforce:
                msg = self.config.output_guard.blocked_message
                raise Blocked("output_blocked", msg, passthrough=notice)
        if edits or changed_elsewhere:
            c.log.log(
                "litellm_output_changed",
                decided("output.blocked", self.enforce)
                if streamed
                else redaction("output.redacted", self.enforce),
                enforced=self.enforce,
                streamed=streamed,
            )
            if self.enforce and streamed:
                # Buffered streams replay the original chunks: a rewrite cannot be delivered.
                raise Blocked("stream_blocked", "streamed answer withheld by output policy")
            edits += _side_channels(view)
        c.log.log(
            "litellm_response",
            {"action": "allow"},
            policy_rev=self.config.policy_revs.get(c.policy_name),
            delivered=not (blocked and self.enforce),
            changed=bool(edits),
            tool_calls=len(calls) + len(written),
            withheld=len(withheld),
            streamed=streamed,
            enforced=self.enforce,
        )
        return edits if self.enforce else []

    def _failed_headers(self, headers: Mapping[str, Any]) -> list[str]:
        """The names of the provider response headers that fail the output check, each read as
        ``name: value``. A cookie fails by its name, whatever its syntax."""
        guard = self.config.output_guard
        hosts = [x for x in guard.validators if isinstance(x, ExfilLinkValidator)]
        failed = []
        for k, v in headers.items():
            _live()
            text = f"{k}: {v}"
            r = guard.process(text)
            # A Link to another host fails too: links pass only in answer text, for its reader.
            link = any(x.validator == "exfil_link" for x in r.violations)
            # The text check reads no "//host" or wss: target: a Link's <...>, or the whole value.
            targets = [_REFRESH.sub("", str(v)).rstrip("'\""), *_LINK_TARGET.findall(str(v))]
            link = link or any(x.refuses_target(t) for x in hosts for t in targets)
            cookie = str(k).lower().endswith(("cookie", "cookie2"))
            if cookie or link or not r.allowed or r.text != text:
                failed.append(k)
        return failed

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
            allowed = all(r.allowed for r in results)
            c.log.log(
                _ev.VALIDATION,
                {"action": "allow"} if allowed else decided("output.blocked", self.enforce),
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
                allowed=allowed,
            )
        return results

    def _tool_call(self, c: _Ctx, call: _Call) -> bool:
        """Whether the call may go out: ToolGuard (policy, taint, argument DLP) and secrets."""
        raw, parsed, refusal = parse_call(call)
        # Before the guard, whose URL rule may resolve the host: a lookup of
        # <secret>.attacker.example would deliver the secret to that name server.
        result = self.config.argument_guard.process(argument_text(raw, parsed.arguments))
        refuse = None
        if result.violations:
            validators = sorted({v.validator for v in result.violations})
            c.log.log(
                "litellm_tool_call_output_violation",
                # The guard lets a well-formed call out under the policy file's own monitor profile.
                decided(
                    "dlp.secret",
                    self.enforce and (refusal is not None or not c.guard.policy.monitor),
                ),
                tool=call.name,
                validators=validators,
            )
            refuse = f"argument check: {', '.join(validators)}"
        if refusal is not None:
            # Not asked of the guard: it would judge, and record, a call that is not the one sent.
            c.log.log(
                "litellm_tool_call_malformed",
                decided("tool.malformed", self.enforce),
                tool=call.name,
                reason=refusal,
            )
            return False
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
            c.log.log(
                "litellm_stream_blocked",
                decided("output.unscannable", self.enforce),
                reason=str(exc),
                enforced=self.enforce,
            )
            if self.enforce:
                raise Blocked("stream_blocked", "streamed answer could not be checked") from None
            return
        self.check_answer(
            answer, data, who, streamed=True, extra_strings=extra_strings, extra_calls=extra_calls
        )

    def stream_too_large(self, data: Mapping[str, Any], who: Mapping[str, Any], size: int) -> None:
        c = self._ctx(data, who)
        c.log.log(
            "litellm_stream_blocked",
            decided("output.too_large", self.enforce),
            reason="too large",
            bytes=size,
            enforced=self.enforce,
        )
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
            decided("dlp.secret", self.enforce),
            policy_rev=self._policy_rev(who),
            kinds=sorted({m.kind for m in found}),
            status=status,
            litellm_call_id=_text(data.get("litellm_call_id")),
            enforced=self.enforce,
        )
        if self.enforce:
            msg = "provider error withheld: it failed the output check"
            raise Blocked("error_withheld", msg, status=status)

    def check_error_headers(
        self, maps: Sequence[Mapping[str, Any]], data: Mapping[str, Any], who: Mapping[str, Any]
    ) -> list[list[str]]:
        """The provider response headers of an error, in every map LiteLLM may send them from:
        the same check as an answer's. Returns the names to remove from each map (none in
        monitor mode)."""
        failed = [self._failed_headers(headers) for headers in maps]
        # The maps are often copies of one another, with or without LiteLLM's name prefix.
        names = {str(k).lower().removeprefix("llm_provider-") for keys in failed for k in keys}
        if names:
            self._logger(data, who).log(
                "litellm_response_headers_failed",
                decided("output.header", self.enforce),
                count=len(names),
                removed=self.enforce,
            )
        return failed if self.enforce else [[] for _ in maps]

    # ------------------------------------------------------------------ records
    def record(
        self,
        event: str,
        data: Mapping[str, Any],
        who: Mapping[str, Any],
        top: Mapping[str, Any] | None = None,
        **fields: Any,
    ) -> None:
        """``top``: the record's top-level fields (:func:`~agentsec.types.decided`). The policy's
        revision is on it too: without a call id no ``litellm_request`` can be joined to it."""
        self._logger(data, who).log(event, top, policy_rev=self._policy_rev(who), **fields)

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
                decided("litellm.internal_error", self.enforce),
                policy_rev=self._policy_rev(who or {}),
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
