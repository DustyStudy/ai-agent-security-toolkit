"""The request checks of :class:`Checker`."""

from __future__ import annotations

import dataclasses
from collections.abc import (
    Collection,
    Mapping,
    Sequence,
)
from typing import Any

from agentsec.integrations.litellm_policy.calls import (
    _carries_tools,
    _json_ok,
    _names_mcp_gateway,
    _names_models,
    _scannable,
    _token_ids,
    _tool_def,
    _tool_names,
    parse_call,
    split_tools,
    tool_calls,
)
from agentsec.integrations.litellm_policy.config import (
    _MAX_LISTED,
    REMOVE,
    Edit,
    _Ctx,
    _fresh,
    _live,
    _Mark,
    _prefilled,
    _Stop,
    _text,
)
from agentsec.integrations.litellm_policy.constants import (
    _BUCKETS,
    _CHOICE_MODES,
    _CLIENT_METADATA,
    _CLIENT_RESULT,
    _CONTROL,
    _EMBEDDINGS,
    _FALLBACKS,
    _HOSTED,
    _KNOBS,
    _PARAMS,
    _SENT,
    _STRUCTURAL,
    _TOOL_KEYS,
    _TOOL_ONLY,
    _TOOL_WEAK,
    CALLER,
    COVERED,
    SCREENED,
    Path_,
    _knob_ok,
    _tool_counted,
    _ToolText,
)
from agentsec.integrations.litellm_policy.families import _SERVED, _families, _served_models
from agentsec.integrations.litellm_policy.joins import (
    _JOINS,
    _acted_spans,
    _audit_text,
    _cross_matches,
    _in_tool_result,
    _join_budget,
    _join_signals,
    _Joins,
    _upstream_joins,
    _windows,
)
from agentsec.integrations.litellm_policy.scanning import _CheckerBase, _keyed
from agentsec.integrations.litellm_policy.walk import (
    _AWS_SETTING_HEADER,
    _credential,
    _decoded,
    _embedded,
    _fixed,
    _fixed_shown,
    _fmt,
    _header_maps,
    _Labels,
    _operator_keys,
    _Str,
    _taint,
    _tool_refs,
    strings,
)
from agentsec.integrations.mcp import scan_tool_definitions
from agentsec.middleware import audit as _ev
from agentsec.middleware.dlp import (
    MAX_MATCH_RECORDS,
    DlpMatch,
    ssn_late,
)
from agentsec.middleware.redact import DEFAULT_MAX_SCAN_CHARS
from agentsec.middleware.validators import (
    ENTITY_REF,
    argument_text,
)
from agentsec.middleware.validators import (
    outside_fences as _outside_fences,
)
from agentsec.sandbox.guard import ToolGuard
from agentsec.types import decided, redaction

_UNSCANNED = {"action": "log", "reason_code": "input.unscanned"}  # passed on, unread


class _RequestChecks(_CheckerBase):
    """The request checks of :class:`Checker`."""

    # ------------------------------------------------------------------ request
    def check_request(
        self,
        data: dict[str, Any],
        call_type: str,
        who: Mapping[str, Any],
        *,
        source: str = "request",
    ) -> tuple[list[Edit], _Mark]:
        """Check the client request. Returns the edits to apply (none in monitor mode) and the
        mark to :func:`remember`. Reads ``data``, never changes it (it notes :data:`CALLER`
        and :data:`SCREENED` on the call's LiteLLM logging object). ``source``: ``retrieved``
        for context LiteLLM added to a request already checked (no second request record)."""
        served = _SERVED.set(_families(_served_models(data)))
        joins = _JOINS.set(_Joins())
        try:
            return self._check_request(data, call_type, who, source)
        except _Stop as stop:  # too_many_parts: a text run too costly to check (see _windows)
            msg = "request has too many text parts to check"
            self._block(self._ctx(data, who), stop.reason, msg)
            raise  # monitor mode: a check that failed, recorded and let through
        finally:
            _JOINS.reset(joins)
            _SERVED.reset(served)

    def _check_request(
        self, data: dict[str, Any], call_type: str, who: Mapping[str, Any], source: str
    ) -> tuple[list[Edit], _Mark]:
        call = data.get("litellm_logging_obj")
        if call is not None:
            setattr(call, CALLER, dict(who))
        c = self._ctx(data, who)
        if source == "request":
            c.log.log(
                "litellm_request",
                litellm_call_id=_text(data.get("litellm_call_id")),
                team=who.get("team"),
                key_hash=who.get("key_hash"),
                end_user=who.get("end_user"),
                role=who.get("role"),
                model=_text(data.get("model")),
                call_type=call_type,
                policy=c.policy_name,
                policy_rev=self._policy_rev(who),
                mode=self.config.mode,
            )
        if call_type not in COVERED:
            if call_type in self.config.unguarded:
                c.log.log("litellm_unguarded", {"action": "allow"}, call_type=call_type)
            else:
                msg = "this endpoint is not covered by the agentsec guardrail"
                self._block(c, "unsupported_route", msg, status=403, call_type=call_type)
            return [], _Mark((call_type,))
        if self.config.reject_prefill and _prefilled(data):
            msg = "the last message is the assistant's (prefill); end with a user turn"
            self._block(c, "assistant_prefill", msg)
        edits: list[Edit] = []
        self._params(c, data, call_type)
        sent = self._tools(c, data, edits)
        self._approvals(c, data)
        operator = _operator_keys(data)
        body = {
            k: v
            for k, v in data.items()
            if (k not in _CONTROL or (k == "metadata" and call_type in _CLIENT_METADATA))
            and k not in _TOOL_KEYS
            and k not in operator
        }
        # Every text run checked joined below is within one of these: one too costly to scan is
        # refused before any is scanned (see _windows), and they set the request's budget.
        _join_budget(joins := _upstream_joins(body))
        for _, group in joins:
            _windows(group, budget=True)
        found = strings(body, answer=False)
        if call_type in _EMBEDDINGS:
            found = [_embedded(s) for s in found]
        texts = [s for s in found if s.kind == "text"]
        # Strings the walk leaves out (signatures, encrypted content, token copies) still go
        # upstream, and LiteLLM's bridges may turn them into prompt text: screened, and not
        # rewritable in place.
        seen = {s.path for s in found}
        texts += [
            _Str("fixed", s.path, s.text, None)
            for s in strings(body, answer=False, every=True)
            if s.path not in seen and s.path[-1] not in _STRUCTURAL
        ]
        # Control keys a provider still gets (see _CONTROL): headers and ids, the client's model
        # string (a wildcard route sends it), metadata.user_id (LiteLLM's Anthropic mapper) and
        # the client's metadata the proxy keeps as requester_metadata (Vertex labels).
        owned = ("litellm_metadata",) if call_type in _CLIENT_METADATA else _BUCKETS
        sent_ctl: dict[str, Any] = {k: data[k] for k in (*_SENT, "model") if k in data}
        for k in owned:
            if isinstance(b := data.get(k), dict):
                req = b.get("requester_metadata")
                sent_ctl[k] = {
                    "user_id": b.get("user_id"),
                    # Its headers are the proxy's own logging copy; labels take strings only.
                    "req": {x: v for x, v in req.items() if x != "headers"}
                    if isinstance(req, dict)
                    else None,
                }
        forwarded = [
            s.text for s in strings(sent_ctl, answer=False, every=True) if not _credential(s.path)
        ]
        texts += [
            _Str("fixed", ("(forwarded keys)",), t, None)
            for t in dict.fromkeys([*forwarded, *(t for _, t in _fixed(sent_ctl))])
            if t
        ]
        # Screened unhidden; the prompt record gets a copy with labelled values hidden (an
        # injection under {"secret": {"type": ...}} must still be screened).
        shown = _fixed_shown(body)
        fixed = "\n".join(shown)
        fixed_record = "\n".join(shown.values())
        if fixed:
            texts.append(_Str("fixed", ("(keys and ids)",), fixed, None))
        # Tool settings that go upstream: every string whatever its key (in a JSON Schema
        # `signature` or `logprobs` is an ordinary keyword), screened and DLP-checked. They are
        # not rewritten in place, so a DLP redact or block there refuses. Each keeps its path:
        # the prompt record redacts a value under a credential key (an MCP token) by it.
        settings = [
            _Str("fixed", ("(tool settings)", *s.path), s.text, None)
            for s in strings(sent, answer=False, every=True)
            if s.text
        ]
        named = {s.text for s in settings}
        settings_shown = {t: m for t, m in _fixed_shown(sent).items() if t not in named}
        texts += settings + [_Str("fixed", ("(tool settings)",), t, None) for t in settings_shown]
        if call_type not in _EMBEDDINGS:
            # Embeddings are not acted on, and documents that quote an injection would fail.
            views = [
                _Str("fixed", (*s.path, "(decoded)"), d, None)
                for s in texts
                if (d := _decoded(s.text))
            ]
            # The prompt record: each string redacted by the labels on its path (see _Labels).
            # Forwarded headers and ids are not prompt text, and their names (by which the
            # audit logger redacts credentials) are gone once joined: kept out of it. A decoded
            # view (all keys, then all values) is a scan aid whose raw text is in it already.
            body_labels, sent_labels = _Labels(body), _Labels(sent)
            record = [
                fixed_record
                if s.path == ("(keys and ids)",)
                else settings_shown[s.text]
                if s.path == ("(tool settings)",)
                else sent_labels(s.path[1:], s.text)
                if s.path[:1] == ("(tool settings)",)
                else body_labels(s.path, s.text)
                for s in texts
                if s.path != ("(forwarded keys)",)
            ]
            runs = _upstream_joins(body, turns=True)
            # The content lists and the record are scanned joined below: their windows come out
            # of the request's join budget now, so a request past it is refused before any scan.
            lists: dict[Path_, list[str]] = {}
            for s in texts:
                if len(s.path) > 2 and s.path[-1] == "text" and isinstance(s.path[-2], int):
                    lists.setdefault(s.path[:-2], []).append(s.text)
            if sum(map(len, record)) <= DEFAULT_MAX_SCAN_CHARS:  # else withheld, not scanned
                lists[("(record)",)] = record
            for group in lists.values():
                if len(group) > 1:
                    _windows(group, budget=True)
            tool = {s.path for s in [*texts, *views] if _in_tool_result(body, s.path)}
            old: set[Path_] = set()  # strings re-sent from history the window already read
            if self.config.risk is not None:
                new = {
                    key: self.config.risk.novel(c.log.actor, items)
                    for key in ("messages", "input")
                    if isinstance(items := data.get(key), list)
                }
                old = {s.path for s in [*texts, *views] if not _fresh(data, new, s.path)}
                self.config.risk.observe_texts(  # the caller's own new text
                    c.log,
                    [s.text for s in texts if s.path not in tool and s.path not in old],
                    getattr(c.log, "_risk_request", None),
                )
            weak = self._screen(c, [*texts, *views], record, runs, source, tool, old)
            # For the final-body gate, on the in-process object LiteLLM sends this call with.
            if weak and call is not None:
                setattr(call, SCREENED, (*getattr(call, SCREENED, ()), *weak))
        tools = sent.get("tools")
        refs = [
            dataclasses.replace(s, path=("tools", i, *s.path))
            for i, t in enumerate(tools if isinstance(tools, list) else ())
            if isinstance(t, dict)
            for s in _tool_refs(t)
        ]
        self._attachments(c, [*found, *refs])
        rules = c.guard.policy.tools
        if (
            any(s.kind == "file" for s in found)
            and any(sent.get(k) is not None for k in ("tools", *_HOSTED))
            and not ("code_execution" in rules and rules["code_execution"].allow)
        ):
            # LiteLLM's Anthropic mapper sends a non-URL file_id as a container_upload block,
            # then adds the hosted code_execution tool to a request that has another tool.
            msg = "a file reference with tools adds code_execution, which the policy must allow"
            self._block(c, "tool_definition", msg, tools=["code_execution"])
        # A lone message's token list goes upstream as the prompt (text-completion bridge).
        contents = [
            m.get("content")
            for k in ("messages", "input")
            if isinstance(data.get(k), list)
            for m in data[k]
            if isinstance(m, dict)
        ]
        if any(_token_ids(v) for v in (data.get("input"), data.get("prompt"), *contents)):
            self._token_input(c, call_type)
        # A dict keeps a value apart from its key (tool-call objects, tool schemas, metadata,
        # extra message keys): the body, the tool settings and the client's metadata are also
        # DLP-checked with a credential key's name, as tool_args is. Not rewritable.
        dlp = self.config.dlp
        scanned = {s.text for s in texts}
        meta = [sent_ctl[k]["req"] for k in owned if k in sent_ctl]
        for path, obj in [((), body), (("(tool settings)",), sent), (("metadata",), meta)]:
            keyed = _keyed(dlp, obj, docs=obj is body and call_type in _EMBEDDINGS)
            if keyed is None:
                if dlp.strictest("upstream") != "monitor":
                    msg = "request blocked by outbound policy"
                    why = "input.too_large"
                    self._block(c, "dlp_input", msg, reason_code=why, reasons=["scan_limit"])
                continue
            texts += [
                _Str("fixed", (*path, "(keyed)"), t, None)
                for t in dict.fromkeys(keyed)
                if t not in scanned
            ]
        self._outbound(c, texts, edits, body)
        mark = _Mark((call_type, *_taint(data)), _tool_names(data.get("tools")))
        return (edits if self.enforce else []), mark

    def _file_text(self, s: _Str, by_path: Mapping[Path_, str]) -> bool:
        """Whether user text ``s`` reads as a file: a tool's result a client sent as user text
        (:data:`_CLIENT_RESULT`), or text whose weak signals are all in fenced code blocks (a
        file pasted into the turn)."""
        if _CLIENT_RESULT.match(s.text):
            return True
        last = s.path[-2] if len(s.path) > 1 else None
        if isinstance(last, int) and last > 0:
            before = by_path.get((*s.path[:-2], last - 1, s.path[-1]))
            if before is not None and _CLIENT_RESULT.fullmatch(before):
                return True
        outside = self.scanner.scan(_outside_fences(s.text)).signals
        return not _TOOL_WEAK & set(outside)

    def _screen(
        self,
        c: _Ctx,
        texts: Sequence[_Str],
        record: Sequence[str],
        runs: Sequence[Any] = (),
        source: str = "request",
        tool: Collection[Path_] = (),
        old: Collection[Path_] = (),
    ) -> list[str]:
        """Injection scan of every string, audited as one record per request (not per string,
        which let a request of many short strings write many times its size to the log).
        Returns the strings with signals too weak to flag (for the final-body gate). ``record``:
        the prompt-record form of the strings, credentials and SSNs hidden. ``runs``: (path,
        strings) the model reads as one text, also screened joined (:func:`_join_signals`).
        ``tool``: the paths of strings in a tool's result, whose signals count as
        :func:`_tool_counted` says, and where :data:`_TOOL_ONLY` signals count too. ``old``:
        paths re-sent from history; findings only there are marked ``history_only``."""
        new_hit = False
        flagged: list[dict[str, Any]] = []
        reasons: list[str] = []
        cut = []
        weak: list[str] = []
        weight = {sig.name: sig.weight for sig in self.scanner.signals}
        tool_weight = {**weight, **_TOOL_ONLY}
        by_path = {s.path: s.text for s in texts}
        for s in texts:
            _live()
            where = _fmt(s.path)
            scan = self.scanner.scan(s.text)
            flags = scan.flagged
            as_tool = s.path in tool
            if s.path in tool:
                counted = sum(tool_weight.get(n, 1.0) for n in _tool_counted(scan.signals))
                flags = min(counted, 1.0) >= self.scanner.threshold
            elif flags and _TOOL_WEAK & set(scan.signals) and self._file_text(s, by_path):
                # A file the client pasted (Aider) or a tool's result sent as user text: its
                # weak signals count as in a tool's result (_TOOL_ONLY ones do not count here).
                as_tool = True
                counted = sum(weight.get(n, 1.0) for n in _tool_counted(scan.signals))
                flags = min(counted, 1.0) >= self.scanner.threshold
            if scan.signals and not flags and not scan.truncated:
                weak.append(_ToolText(s.text) if as_tool else s.text)
            if scan.truncated:  # only a prefix was screened
                cut.append(where)
            if scan.signals or scan.truncated:
                new_hit = new_hit or s.path not in old
                flagged.append(
                    {"source": where, "score": round(scan.score, 2), "signals": scan.signals}
                )
            if flags and self.config.block_on_injection:
                reasons.append(f"{where}: injection signals: {', '.join(scan.signals)}")
        tool_texts = {s.text for s in texts if s.path in tool}
        new_texts = {s.text for s in texts if s.path not in old}
        hit_runs: list[Any] = []  # runs flagged as joined
        for path, group in runs:
            joined = _join_signals(self.scanner, group, _live, tool_texts)
            if joined is not None:
                new_hit = new_hit or any(g in new_texts for g in group)
                at = _fmt((*path, "(joined)"))
                flagged.append(
                    {"source": at, "score": round(joined.score, 2), "signals": joined.signals}
                )
                if self.config.block_on_injection:
                    reasons.append(f"{at}: injection signals: {', '.join(joined.signals)}")
                hit_runs.append(group)
        if self.config.risk is not None:
            # Its messages may each have been seen alone, never joined.
            new_hit = any(self.config.risk.novel(c.log.actor, hit_runs, runs=True)) or new_hit
        c.log.log(_ev.PROMPT, source=source, strings=len(texts), text=_audit_text(c, record))
        reason_code = "injection.pattern" if reasons else "input.too_large"
        if flagged:
            if reasons or (cut and self.config.block_on_injection):  # refused below
                top = decided(reason_code, self.enforce)
            else:
                signals = any(f["signals"] for f in flagged)  # else only too long to scan whole
                code = "injection.pattern" if signals else "input.too_large"
                top = {"action": "log", "reason_code": code}
            c.log.log(
                _ev.INJECTION_SIGNAL,
                top,
                flagged=len(flagged),
                sources=flagged[:_MAX_LISTED],
                truncated=len(cut),
                blocked=bool(reasons),
                **({} if new_hit else {"history_only": True}),
            )
        if cut and self.config.block_on_injection:
            reasons += [f"{where}: scan_limit" for where in cut]
        elif cut:
            c.log.log(
                "litellm_input_unscanned",
                _UNSCANNED,
                paths=cut[:_MAX_LISTED],
                reasons=["scan_limit"],
            )
        if reasons:
            more = [f"(+{len(reasons) - _MAX_LISTED} more)"] if len(reasons) > _MAX_LISTED else []
            reasons = reasons[:_MAX_LISTED] + more
            self._block(
                c,
                "injection",
                "request blocked by input policy",
                reason_code=reason_code,
                reasons=reasons,
                **({} if new_hit or cut else {"history_only": True}),
            )
        return weak

    def _token_input(self, c: _Ctx, call_type: str) -> None:
        reasons = ["token_ids"]
        msg, why = "token-ID input cannot be scanned", "input.unscannable"
        if self.config.dlp.strictest("upstream") != "monitor":
            self._block(c, "dlp_input", msg, reason_code=why, reasons=reasons)
        elif self.config.block_on_injection and call_type not in _EMBEDDINGS:
            self._block(c, "injection", msg, reason_code=why, reasons=reasons)
        else:
            c.log.log("litellm_input_unscanned", _UNSCANNED, reasons=reasons)

    def _params(self, c: _Ctx, data: Mapping[str, Any], call_type: str) -> None:
        """Top-level keys: only those in :data:`_PARAMS`, and fallback lists that name models
        only (LiteLLM's router merges a fallback entry's other keys into the fallback call)."""
        unknown = [k for k in data if k not in _PARAMS | _operator_keys(data)]
        unknown += [k for k in _KNOBS if k in data and not _knob_ok(k, data[k])]
        if isinstance(data.get("prompt"), dict):  # a stored prompt may carry its own tools
            unknown.append("prompt")
        if call_type in _EMBEDDINGS and "text" in data:  # Nova's input, an S3 source included
            unknown.append("text")
        # Bedrock settings sent as headers (LiteLLM moves the deployment's guardrailConfig into
        # X-Amzn-Bedrock-GuardrailIdentifier on invoke routes, and a client's header wins), as
        # the body fields guardrailConfig and performanceConfig are refused. SageMaker's pick the
        # inference component (the refused model_id), model or variant the endpoint runs.
        # A map of any other shape is refused: LiteLLM's dict() reads a list of pairs as one.
        for headers in _header_maps(data):
            if isinstance(headers, dict):
                unknown += [n for n in map(str, headers) if _AWS_SETTING_HEADER.match(n)]
            else:
                unknown.append("headers")
        if unknown:  # the names are client-chosen: counted, never echoed
            msg = "request parameter not supported by the agentsec guardrail"
            self._block(c, "unsupported_param", msg, count=len(unknown))
        override = data.get("router_settings_override")
        lists = [data.get(k) for k in _FALLBACKS]
        if isinstance(override, dict):
            lists += [override.get(k) for k in _FALLBACKS]
        elif override is not None:
            lists.append(override)  # not a settings object: refused below
        if not all(v is None or _names_models(v) for v in lists):
            self._block(c, "unsupported_param", "fallbacks may only name models")

    def _tools(self, c: _Ctx, data: Mapping[str, Any], edits: list[Edit]) -> dict[str, Any]:
        """Tool policy. Returns the tool settings that go upstream (kept tools only)."""
        rules = c.guard.policy.tools

        def allowed(name: str) -> bool:
            return name in rules and rules[name].allow

        if data.get("functions") or data.get("function_call") not in (None, "none", "auto"):
            self._block(c, "tool_definition", "legacy functions are not supported; use tools")
        extra = data.get("extra_body")
        if extra is not None and not (
            isinstance(extra, dict)
            and all(k in _KNOBS and _knob_ok(k, v) for k, v in extra.items())
        ):
            # LiteLLM merges it into the provider body, where any key may add a hosted tool.
            self._block(c, "tool_definition", "extra_body is not supported")
        tools = data.get("tools") or []
        if not isinstance(tools, list):
            self._block(c, "tool_definition", "tools must be a list")
            tools = []
        if any(isinstance(t, dict) and "tools" in t for t in tools):
            # Namespaces: their nested tools would reach the provider unchecked.
            self._block(c, "tool_definition", "nested tool lists are not supported")
        if _carries_tools(data.get("input")) or _carries_tools(data.get("messages")):
            # Responses `additional_tools` / `tool_search_output` items load tools of their own.
            self._block(c, "tool_definition", "input items that carry tools are not supported")
        if any(_names_mcp_gateway(t) for t in tools):  # whatever the policy says
            self._block(c, "tool_definition", "LiteLLM's MCP gateway is not supported")
        native = [t for t in tools if _tool_def(t)[1] is None]
        refused = [_tool_def(t)[0] for t in native if not allowed(_tool_def(t)[0])]
        # Gemini's mapper and the /v1/messages adapter declare a function by a native tool's
        # `name`: it must be allowed as well.
        refused += [
            str(t["name"])
            for t in native
            if isinstance(t, dict) and "name" in t and not allowed(str(t["name"]))
        ]
        refused += [n for k, n in _HOSTED.items() if data.get(k) is not None and not allowed(n)]
        if refused:
            self._block(c, "tool_definition", "provider tool not in policy", tools=refused)
        kept = [t for t in tools if allowed(_tool_def(t)[0]) and _tool_def(t)[0] not in refused]
        removed = [
            _tool_def(t)[0] for t in tools if t not in kept and _tool_def(t)[0] not in refused
        ]
        # Of the tools removed: litellm_tool_definition_flagged names those that were flagged.
        code = "tool.undeclared" if removed else "tool.definition_flagged"
        flagged = {f.tool for f in scan_tool_definitions([_scannable(t) for t in kept])}
        # An instruction split across two adjacent tools ("Ignore all" | "previous
        # instructions"): the template renders the tools as one text the model reads.
        split, signals = split_tools(
            self.scanner, [t for t in kept if _tool_def(t)[0] not in flagged]
        )
        flagged |= split
        if flagged:
            c.log.log(
                "litellm_tool_definition_flagged",
                decided("tool.definition_flagged", self.enforce),
                tools=sorted(flagged),
                split=signals,
            )
            removed += sorted(flagged)
            kept = [t for t in kept if _tool_def(t)[0] not in flagged]
        if removed:
            c.log.log(
                "litellm_tools_removed",
                decided(code, self.enforce),
                tools=removed,
                enforced=self.enforce,
            )
        # A kept provider tool may be chosen by the name the client gave it.
        offered = {_tool_def(t)[0] for t in kept}
        offered |= {str(t.get("name")) for t in kept if isinstance(t, dict) and t.get("name")}
        choice = data.get("tool_choice")
        named: set[str] = set()
        if isinstance(choice, dict):
            fn = choice.get("function")
            for one in (fn.get("name") if isinstance(fn, dict) else None, choice.get("name")):
                if isinstance(one, str):
                    named.add(one)
            listed = choice.get("tools")
            named |= {_tool_def(t)[0] for t in listed} if isinstance(listed, list) else set()
            if not named and choice.get("type") not in _CHOICE_MODES:
                named.add(str(choice.get("type")))  # a hosted tool, e.g. {"type": "web_search"}
        must = choice in ("required", "any") or (
            isinstance(choice, dict) and choice.get("type") in ("required", "any")
        )
        if (named - offered) or (must and not offered):
            self._block(c, "tool_choice", "tool_choice names a tool that is not offered")
        sent = {k: data[k] for k in _TOOL_KEYS if k in data and k != "tools"}
        if kept:
            sent["tools"] = kept
        if not removed:
            return sent
        if kept:
            edits.append(Edit(("tools",), None, kept))
        else:  # an empty tools list is rejected by OpenAI
            edits += [
                Edit((k,), None, REMOVE) for k in ("tools", "tool_choice", "parallel_tool_calls")
            ]
            sent = {
                k: v for k, v in sent.items() if k not in ("tool_choice", "parallel_tool_calls")
            }
        return sent

    def _approvals(self, c: _Ctx, data: Mapping[str, Any]) -> None:
        """Hosted MCP calls this request approves (an ``mcp_approval_request`` in ``input`` with
        an ``mcp_approval_response`` that does not decline it): the provider runs them on this
        request, so ToolGuard decides them first, as it does in the answer that asked. The
        policy is only evaluated: no per-call record or limit (history repeats old approvals)
        and no DNS lookup of a host the client names (the provider connects, not the proxy).
        A call that has run since (its ``mcp_call`` follows, with a result) is not decided
        again, or one policy change would refuse every later turn of the conversation.
        Known limit: only a full request item in ``input`` is checked. With
        ``previous_response_id``, ``conversation``, an ``item_reference`` or the item left out,
        only the check of the answer that asked applies."""
        items = data.get("input")
        asked: list[dict[str, Any]] = []
        approved: set[str] = set()
        ran: dict[str, set[str]] = {}  # approval id: the names of its finished calls
        for item in items if isinstance(items, list) else ():
            if not isinstance(item, dict):
                continue
            kind, ident = item.get("type"), str(item.get("approval_request_id"))
            if kind == "mcp_approval_request":
                asked.append(item)
                ran.pop(str(item.get("id")), None)
            elif kind == "mcp_approval_response" and item.get("approve") is not False:
                approved.add(ident)
                ran.pop(ident, None)
            elif kind == "mcp_call" and (item.get("output"), item.get("error")) != (None, None):
                ran.setdefault(ident, set()).add(str(item.get("name")))
        if not approved:
            return
        for source in _taint(data):
            c.session.mark_untrusted(source)
        guard = ToolGuard(c.guard.policy, dlp=c.guard.dlp, resolver=lambda _host: [])
        for item in asked:
            ident = str(item.get("id"))
            if ident not in approved or str(item.get("name")) in ran.get(ident, ()):
                continue
            for call in tool_calls(item):
                _live()
                raw, parsed, refusal = parse_call(call)
                if refusal is None and c.guard.policy.monitor:
                    continue
                if refusal is not None:
                    why = "tool.malformed"
                elif self.config.argument_guard.process(
                    argument_text(raw, parsed.arguments)
                ).violations:
                    why = "dlp.secret"
                elif not (decision := guard.evaluate(parsed, c.session)).allowed:
                    why = decision.reason_code or "tool.denied"
                else:
                    continue
                msg = "the request approves an MCP tool call the policy denies"
                self._block(c, "tool_call_withheld", msg, reason_code=why, tools=[call.name])
                return

    def _attachments(self, c: _Ctx, found: Sequence[_Str]) -> None:
        def where(kind: str) -> list[str]:
            return [_fmt(s.path) for s in found if s.kind == kind]

        dlp_acts = self.config.dlp.strictest("upstream") != "monitor"
        remote = where("remote")
        if remote:
            # The model provider would fetch it from its own network position (SSRF).
            self._block(c, "attachment", "remote attachment URLs are not allowed", paths=remote)
        files = where("file")
        if files and dlp_acts:
            self._block(c, "unscannable_file", "unscannable file reference", paths=files)
        inline = where("inline") + where("media")
        if inline and dlp_acts:
            # Inline images, audio and files cannot be scanned: refused whenever DLP acts.
            self._block(c, "attachment", "request blocked by outbound policy", paths=inline)
        if (files or inline) and not dlp_acts:
            c.log.log("litellm_input_unscanned", _UNSCANNED, paths=files + inline)

    def _outbound(
        self, c: _Ctx, texts: Sequence[_Str], edits: list[Edit], body: Mapping[str, Any]
    ) -> None:
        """DLP on the ``upstream`` surface: every content string, redacted in place."""
        dlp = self.config.dlp
        hits: list[DlpMatch] = []
        changes: list[Edit] = []
        broken = False
        # LiteLLM's mappers (DeepSeek, Mistral, Ollama, the text-completion bridge) join a
        # content list's texts into one upstream string: checked joined, unredacted.
        parts: dict[Path_, list[str]] = {}
        redacted: dict[Path_, list[str]] = {}  # parts as redacted, for the escaped join
        spans: dict[str, list[tuple[int, int]]] = {}
        for s in texts:
            _live()
            r = self._upstream(s.text)
            if len(s.text) > DEFAULT_MAX_SCAN_CHARS:  # read in windows: not redacted in place
                broken |= any(m.action in ("redact", "block") for m in r.matches)
            if not r.overflow:  # capped records miss spans: _cross_matches rescans it uncapped
                spans[s.text] = _acted_spans(r.matches)
            hits += [dataclasses.replace(m, location=_fmt(s.path)) for m in r.matches]
            if len(s.path) > 2 and s.path[-1] == "text" and isinstance(s.path[-2], int):
                parts.setdefault(s.path[:-2], []).append(s.text)
                redacted.setdefault(s.path[:-2], []).append(r.text)
            # What the redacted text still holds once its escapes are decoded (a mapper or
            # model server json-decodes tool results, also JSON Lines, JSON with text after
            # it, JSON in JSON): an escaped secret cannot be redacted in place.
            raw = {(m.kind, m.action, s.text[m.offset : m.offset + m.length]) for m in r.matches}
            late = self._escaped(r.text, _fmt(s.path), raw)
            hits += late
            broken |= any(m.action in ("redact", "block") for m in late)
            if r.text != s.text:
                changes.append(Edit(s.path, s.text, r.text))
                # A redaction that breaks JSON arguments or a signed block cannot be delivered.
                json_broken = (
                    s.path[-1] == "arguments" and _json_ok(s.text) and not _json_ok(r.text)
                )
                broken |= (
                    json_broken
                    or s.kind == "fixed"  # dict keys and ids cannot be rewritten in place
                    or (isinstance(s.holder, dict) and bool(s.holder.get("signature")))
                )
        for path, m in ssn_late(dlp, body):
            # {"ssn": 123456789} in a tool_use input: read after its label, not in place.
            hits.append(dataclasses.replace(m, location=_fmt(path)))
            broken = True
        for where, group in [*parts.items(), *_upstream_joins(body)]:
            if len(group) > 1:
                joined = _cross_matches(dlp, group, spans, scan=self._upstream, budget=True)
                at = _fmt((*where, "(joined)"))
                hits += [dataclasses.replace(m, location=at) for m in joined]
                broken |= bool(joined)  # a match across parts cannot be redacted in place
        for where, group in redacted.items():  # an escape split across parts, decoded joined
            if len(group) > 1 and any("\\" in t or ENTITY_REF.search(t) for t in group):
                late = self._escaped("".join(group), _fmt((*where, "(joined)")), set())
                hits += late
                broken |= any(m.action in ("redact", "block") for m in late)
        for m in hits[:MAX_MATCH_RECORDS]:
            c.log.log("dlp_match", **m.audit())
        acted = [m for m in hits if m.action in ("redact", "block")]
        if not acted:
            return
        kinds = sorted({m.kind for m in acted})
        if broken or any(m.action == "block" for m in acted):
            self._block(c, "dlp_input", "request blocked by outbound policy", reasons=kinds)
            return
        c.log.log(
            "litellm_outbound_redacted",
            redaction("dlp.redacted", self.enforce),
            count=len(acted),
            reasons=kinds,
            enforced=self.enforce,
        )
        edits += changes
