"""Request parsing and the input, outbound and output checks of a chat completion."""

from __future__ import annotations

import contextlib
import json
import re
import uuid
from collections.abc import Callable
from typing import Any

from agentsec.gateway.app.common import (
    _AMBIGUOUS,
    _FINISH,
    _MESSAGE_FIELDS,
    _REQUEST_FIELDS,
    _ROLES,
    MAX_EXTRA_PARTS,
    WITHHELD_NOTICE,
    HttpError,
    T,
)
from agentsec.gateway.app.core import _GatewayCore
from agentsec.gateway.app.limits import _CheckBudget
from agentsec.gateway.config import (
    Upstream,
)
from agentsec.gateway.outbound import (
    attachments,
    join_budget,
    joined,
    keyed,
    labelled,
    screen,
    upstream_policy,
)
from agentsec.gateway.outbound import (
    turn as _turn,
)
from agentsec.gateway.policyset import GroupPolicy
from agentsec.integrations.litellm_policy import (
    MAX_LISTED as _MAX_LISTED,
)
from agentsec.integrations.litellm_policy import (
    audit_parts,
)
from agentsec.integrations.litellm_policy import (
    join_signals as _join_signals,
)
from agentsec.integrations.litellm_policy import (
    live as _live,
)
from agentsec.integrations.mcp import (
    is_media,
    media_chars,
    scan_tool_definitions,
    split_tool_names,
)
from agentsec.middleware import audit as _ev
from agentsec.middleware.audit import AuditLogger
from agentsec.middleware.cancel import CANCEL, Cancelled, checkpoint
from agentsec.middleware.classifier import build_scanner
from agentsec.middleware.dlp import MAX_MATCH_RECORDS, DlpMatch
from agentsec.middleware.injection import spotlight
from agentsec.middleware.pipeline import AgentMiddleware
from agentsec.middleware.validators import argument_text
from agentsec.sandbox.adapters import parse_openai_tool_call
from agentsec.sandbox.guard import Session
from agentsec.sandbox.policy import Policy
from agentsec.types import decided, redaction

_TOOL_CHOICES = ("none", "auto", "required")
_CUT_EDGE = 4096  # of a text too long to scan, the characters at each end read with its neighbours


def _join_groups(run: list[str], cut: set[str]) -> list[list[str]]:
    """The texts of ``run`` to scan as joined: all of them, or, around each text in ``cut``
    (too long to scan), those on each side of it with its near end."""
    groups: list[list[str]] = [[]]
    for text in run:
        if text in cut:
            groups[-1].append(text[:_CUT_EDGE])
            groups.append([text[-_CUT_EDGE:]])
        else:
            groups[-1].append(text)
    return groups


def _content_part(part: Any) -> dict[str, Any]:
    """One message content part, rebuilt: text or an image. Nothing else is forwarded.

    A model server may fetch whatever a ``video_url`` or ``audio_url`` part names (SSRF), and no
    check here reads audio or files. Remote image URLs are refused in ``_screen_messages``.
    """
    kind = part.get("type") if isinstance(part, dict) else None
    if kind == "text" and isinstance(part.get("text"), str):
        return {"type": "text", "text": part["text"]}
    ref = part.get("image_url") if kind == "image_url" else None
    if isinstance(ref, dict):
        # Rebuilt: other keys would reach the model unscanned.
        out = {"url": ref.get("url")}
        if ref.get("detail") in ("auto", "low", "high"):
            out["detail"] = ref["detail"]
        return {"type": "image_url", "image_url": out}
    if ref is not None:
        return {"type": "image_url", "image_url": ref}
    raise HttpError(400, "unsupported message content part", "bad_request")


def _image_data(part: dict[str, Any]) -> str | None:
    """The data of a part that is an inline image, not text labelled as one (``is_media``)."""
    ref = part.get("image_url")
    url = ref.get("url") if isinstance(ref, dict) else ref
    head, _, data = url.partition(",") if isinstance(url, str) else ("", "", "")
    return data if is_media("image", head[len("data:") :]) else None


def _record_view(content: Any) -> Any:
    """A tool message's content as the data-flow checks record it: only the start of each
    image, as ``record_view`` does for an MCP result."""
    if not isinstance(content, list):
        return content
    images = [_image_data(p) for p in content]
    keep = media_chars(sum(d is not None for d in images))
    return [p if d is None else d[:keep] for p, d in zip(content, images, strict=True)]


def _texts(content: Any) -> list[str]:
    if isinstance(content, str):
        return [content]
    if isinstance(content, list):
        return [
            p["text"] for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)
        ]
    return []


def _replace_texts(content: Any, new: list[str]) -> Any:
    if isinstance(content, str):
        return new[0]
    it = iter(new)
    return [
        {**p, "text": next(it)} if isinstance(p, dict) and isinstance(p.get("text"), str) else p
        for p in content
    ]


def _field_strings(value: Any) -> list[str]:
    """What a chat template renders of a non-content field: every string and mapping key in
    it, and the strings in a JSON-encoded string (tool call ``arguments``, whose escapes a model
    reads through)."""
    out: list[str] = []
    stack = [value]
    while stack:  # iterative: a deeply nested body must not hit the recursion limit
        v = stack.pop()
        if isinstance(v, dict):
            out += [k for k in v if isinstance(k, str)]
            stack += v.values()
        elif isinstance(v, list):
            stack += v
        elif isinstance(v, str):
            out.append(v)
            if v.lstrip()[:1] in ("{", "[", '"'):  # JSON (and the upstream) skip leading space
                with contextlib.suppress(ValueError, RecursionError):
                    stack.append(json.loads(v))
    return out


def _scannable(tool: dict[str, Any]) -> dict[str, Any]:
    """An OpenAI tool in the shape scan_tool_definitions reads (``parameters`` is the schema)."""
    fn = tool["function"]
    return {
        "name": fn.get("name"),
        "description": fn.get("description"),
        "input_schema": fn.get("parameters"),
    }


def _tool_fields(tool: dict[str, Any]) -> dict[str, Any]:
    """An OpenAI function tool rebuilt from the fields upstreams read. Any other key would reach
    the model unscanned: chat templates render each tool as JSON (``tool | tojson``)."""
    fn = tool["function"]
    out = {k: fn[k] for k in ("name", "description", "parameters") if k in fn}
    if isinstance(fn.get("strict"), bool):
        out["strict"] = fn["strict"]
    return {"type": "function", "function": out}


def _tool_findings(tools: list[dict[str, Any]]) -> list[Any]:
    """:func:`scan_tool_definitions` of each tool, with a check deadline checkpoint between."""
    out = []
    for t in tools:
        checkpoint()
        out += scan_tool_definitions([_scannable(t)])
    return out


def _removed_code(undeclared: list[str]) -> str:
    """The reason code of a ``gateway_tools_removed`` record: ``tool.undeclared`` if any tool in
    it is, else all were flagged. ``gateway_tool_definition_flagged`` names the flagged ones."""
    return "tool.undeclared" if undeclared else "tool.definition_flagged"


def _input_code(reasons: list[str]) -> str:
    """The reason code of the first of :meth:`_Screening._screen_messages`' reasons."""
    if ": injection signals: " in reasons[0]:
        return "injection.pattern"
    if reasons[0].endswith(": too large to scan"):
        return "input.too_large"
    return "input.remote_attachment"


def _input_top(reasons: list[str], refused: bool, enforce: bool) -> dict[str, Any]:
    """The top-level fields of a record of those reasons. ``refused``: one is an attachment
    refused in every mode; in monitor mode it is then what blocked, whatever came first."""
    code = "input.remote_attachment" if refused and not enforce else _input_code(reasons)
    return decided(code, enforce or refused)


class _Screening(_GatewayCore):
    def _parse(self, body: bytes, gp: GroupPolicy) -> dict[str, Any]:
        try:
            data = json.loads(body)
        except ValueError:
            raise HttpError(400, "body is not valid JSON", "bad_request") from None
        if not isinstance(data, dict):
            raise HttpError(400, "body must be a JSON object", "bad_request")
        model = data.get("model")
        if (
            not isinstance(model, str)
            or model not in self.config.upstreams
            or (gp.models is not None and model not in gp.models)
        ):
            raise HttpError(404, "unknown model", "model_not_found")
        if data.get("n", 1) != 1:
            raise HttpError(400, "only n=1 is supported", "bad_request")
        stream = data.get("stream", False)
        if not isinstance(stream, bool):
            raise HttpError(400, "stream must be a boolean", "bad_request")
        options = data.get("stream_options") or {}
        include_usage = isinstance(options, dict) and options.get("include_usage") is True
        messages = data.get("messages")
        if not isinstance(messages, list) or not messages:
            raise HttpError(400, "messages must be a non-empty list", "bad_request")
        clean: list[dict[str, Any]] = []
        extra = 0
        for m in messages:
            if not isinstance(m, dict) or m.get("role") not in _ROLES:
                raise HttpError(400, "each message needs a valid role", "bad_request")
            if not (m.get("content") is None or isinstance(m.get("content"), str | list)):
                raise HttpError(400, "message content must be a string or a list", "bad_request")
            m = {k: v for k, v in m.items() if k in _MESSAGE_FIELDS}
            if isinstance(m.get("content"), list):
                m["content"] = [_content_part(p) for p in m["content"]]
                extra += max(len(m["content"]) - 1, 0)
            # A message after one of its role is read joined with it, as one more part is.
            extra += bool(clean) and _turn(clean[-1]["role"]) == _turn(m["role"])
            clean.append(m)
        if extra > MAX_EXTRA_PARTS:
            raise HttpError(400, "too many message content parts", "bad_request")
        req = {k: v for k, v in data.items() if k in _REQUEST_FIELDS}
        req["messages"] = clean
        max_tokens = data.get("max_tokens", self.config.max_tokens_cap)
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens <= 0:
            raise HttpError(400, "max_tokens must be a positive integer", "bad_request")
        req["max_tokens"] = min(max_tokens, self.config.max_tokens_cap)
        req["stream"], req["include_usage"] = stream, include_usage
        return req

    def _filter_tools(
        self, req: dict[str, Any], log: AuditLogger, enforce: bool, policy: Policy
    ) -> list[str]:
        """Offer the model only tools the policy allows and whose definitions scan clean."""
        choice, parallel = req.get("tool_choice"), req.get("parallel_tool_calls")
        # Forwarded as sent otherwise, and unscanned: a string here is free text to the upstream.
        named = (
            isinstance(choice, dict)
            and choice.get("type") == "function"
            and isinstance(choice.get("function"), dict)
            and isinstance(choice["function"].get("name"), str)
        )  # rebuilt as {type, function: {name}} below, in both modes
        if not (choice is None or named or choice in _TOOL_CHOICES):
            raise HttpError(
                400, "tool_choice must be none, auto, required or a tool", "bad_request"
            )
        if not (parallel is None or isinstance(parallel, bool)):
            raise HttpError(400, "parallel_tool_calls must be true or false", "bad_request")
        if not enforce:
            return self._monitor_tools(req, log, policy)
        tools = req.pop("tools", None)
        choice = req.pop("tool_choice", None)
        parallel = req.pop("parallel_tool_calls", None)
        if tools is None:
            if isinstance(choice, dict) or choice == "required":
                raise HttpError(400, "tool_choice names a tool that is not offered", "bad_request")
            return []
        if not isinstance(tools, list):
            raise HttpError(400, "tools must be a list", "bad_request")
        rules = policy.tools
        kept, removed = [], []
        for t in tools:
            fn = t.get("function") if isinstance(t, dict) and t.get("type") == "function" else None
            name = fn.get("name") if isinstance(fn, dict) else None
            rule = rules.get(name) if isinstance(name, str) else None
            if rule is None or not rule.allow:
                removed.append(str(name))
                continue
            kept.append(_tool_fields(t))
        code = _removed_code(removed)
        flagged = {f.tool for f in _tool_findings(kept)}
        kept_clean = [t for t in kept if t["function"]["name"] not in flagged]
        split, signals = split_tool_names([_scannable(t) for t in kept_clean], self._scanner)
        if split:
            log.log(
                "gateway_tool_definition_flagged",
                decided("tool.definition_flagged", True),
                tools=sorted(split),
                signals=signals,
            )
            flagged |= split
        if flagged:
            log.log(
                "gateway_tool_definition_flagged",
                decided("tool.definition_flagged", True),
                tools=sorted(flagged),
            )
            removed += sorted(flagged)
            kept = [t for t in kept if t["function"]["name"] not in flagged]
        if removed:
            log.log(
                "gateway_tools_removed",
                decided(code, True),
                tools=removed,
                enforced=True,
            )
        names = {t["function"]["name"] for t in kept}
        if isinstance(choice, dict):
            fn = choice.get("function")
            if not isinstance(fn, dict) or fn.get("name") not in names:
                raise HttpError(400, "tool_choice names a tool that is not offered", "bad_request")
            choice = {"type": "function", "function": {"name": fn["name"]}}  # nothing else
        elif choice == "required" and not kept:
            raise HttpError(400, "tool_choice names a tool that is not offered", "bad_request")
        if kept:
            req["tools"] = kept
            for key, value in (("tool_choice", choice), ("parallel_tool_calls", parallel)):
                if value is not None:
                    req[key] = value
        return removed

    def _monitor_tools(self, req: dict[str, Any], log: AuditLogger, policy: Policy) -> list[str]:
        """Monitor mode: record what enforce mode would remove, and remove nothing."""
        choice = req.get("tool_choice")
        if isinstance(choice, dict) and isinstance(choice.get("function"), dict):
            req["tool_choice"] = {
                "type": "function",
                "function": {"name": choice["function"].get("name")},
            }
        tools = req.get("tools")
        if not isinstance(tools, list):
            return []
        rules = policy.tools
        # Rebuilt as in enforce mode (unknown keys dropped): monitor mode removes no tool.
        tools = req["tools"] = [
            _tool_fields(t)
            if isinstance(t, dict)
            and t.get("type") == "function"
            and isinstance(t.get("function"), dict)
            else t
            for t in tools
        ]
        named = [t for t in tools if isinstance(t, dict) and isinstance(t.get("function"), dict)]
        kept, would = [], []
        for t in named:
            name = t["function"].get("name")
            rule = rules.get(name) if isinstance(name, str) else None
            if rule is None or not rule.allow or t.get("type") != "function":
                would.append(str(name))
            else:
                kept.append(t)
        code = _removed_code(would)
        # Only what enforce mode would scan: an undeclared tool is removed there, not flagged.
        flagged = {f.tool for f in _tool_findings(kept)}
        kept = [t for t in kept if t["function"]["name"] not in flagged]
        split, signals = split_tool_names([_scannable(t) for t in kept], self._scanner)
        flagged |= split
        if flagged:
            log.log(
                "gateway_tool_definition_flagged",
                decided("tool.definition_flagged", False),
                tools=sorted(flagged),
                **({"signals": signals} if split else {}),
            )
            would += flagged
        if would:
            log.log(
                "gateway_tools_removed",
                decided(code, False),
                tools=sorted(set(would)),
                enforced=False,
            )
        return []

    def _screen_messages(
        self, req: dict[str, Any], mw: AgentMiddleware, session: Session
    ) -> tuple[list[str], bool, bool]:
        """``(reasons, all of them in the history, an attachment refused in every mode)``.

        Injection screen of every string the model reads: content parts, each run of a
        role's text the model reads as one (a message's parts, consecutive same-role messages)
        also joined, and the other fields a chat template renders (``name``, history
        ``tool_calls``, ``response_format``). Audited as one ``prompt`` (and one
        ``untrusted_input``) record per request, not per string: a request of many short
        messages wrote many times its size to the log."""
        # shortcut: the whole history is rescanned on every turn; add a scan cache keyed by
        # message hash when long conversations make this measurable.
        scanner = mw.scanner or build_scanner(service_only=True)
        reasons: list[str] = []
        flagged: list[dict[str, Any]] = []
        records: dict[str, list[str]] = {_ev.PROMPT: [], _ev.UNTRUSTED_INPUT: []}
        runs: list[tuple[str, list[str]]] = []
        fresh: list[str] = []  # the caller's text new in this request
        run_new: list[bool] = []  # per run: holds a new message
        hit_runs: list[list[str]] = []  # runs flagged as joined
        # Messages up to the last assistant turn are history the client re-sends every turn,
        # whose findings the risk window counted when they were new; unless this actor never
        # sent them (a made-up history), which the window remembers.
        last = max(
            (i for i, m in enumerate(req["messages"]) if m["role"] == "assistant"), default=-1
        )
        new = [i > last for i in range(len(req["messages"]))]
        if self._risk is not None and mw.audit is not None:
            unseen = self._risk.novel(mw.audit.actor, req["messages"])
            new = [a or b for a, b in zip(new, unseen, strict=True)]
        new_hit = [False]
        refused = False

        def check(where: str, text: str) -> bool:
            checkpoint()  # the check deadline (see _complete)
            scan = scanner.scan(text)
            if scan.signals or scan.truncated:
                at = re.match(r"\w+\[(\d+)\]", where)
                new_hit[0] = new_hit[0] or at is None or new[int(at[1])]
                flagged.append(
                    {"source": where, "score": round(scan.score, 2), "signals": scan.signals}
                )
            if not mw.block_on_injection:
                return scan.truncated
            if scan.flagged:
                reasons.append(f"{where}: injection signals: {', '.join(scan.signals)}")
            if scan.truncated:
                # Only a prefix was screened: padding would hide a payload past it.
                reasons.append(f"{where}: too large to scan")
            return scan.truncated

        cut: set[str] = set()  # texts only a prefix of was screened
        role = None
        called: dict[str, Any] = {}  # tool_call_id -> tool name, for the data-flow record
        for i, m in enumerate(req["messages"]):
            where = f"{m['role']}[{i}]"
            turn: dict[str, Any] = {}
            for tc in m.get("tool_calls") or () if m["role"] == "assistant" else ():
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict) and isinstance(tc.get("id"), str):
                    # One id on calls of two tools in one turn: which one a result is from is
                    # unknown, so it is recorded as unknown (_AMBIGUOUS never names a rule).
                    seen = turn.setdefault(tc["id"], fn.get("name"))
                    turn[tc["id"]] = seen if seen == fn.get("name") else _AMBIGUOUS
            called.update(turn)  # a later turn may number its calls the same way again
            untrusted = m["role"] == "tool"
            if untrusted:
                # Taint whatever the content: an image or an empty list is still a tool result.
                session.mark_untrusted(f"tool[{i}]")
                call_id = m.get("tool_call_id")
                # The message's own name only when its id matches no call: a call whose name is
                # empty must not let the result claim another tool's name.
                mapped = isinstance(call_id, str) and call_id in called
                name = called[call_id] if mapped else m.get("name")
                if mw.guard is not None:
                    # No matching call: recorded under a name no rule has (fail closed).
                    who = name if isinstance(name, str) else f"tool[{i}]"
                    mw.guard.record_result(who, _record_view(m.get("content")), session)
            for part in m["content"] if isinstance(m.get("content"), list) else []:
                ref = part.get("image_url") if isinstance(part, dict) else None
                url = ref.get("url") if isinstance(ref, dict) else ref
                inline = isinstance(url, str) and url[:11].lower() == "data:image/"
                if ref is not None and not inline:
                    # The model server would fetch it from its own network position (SSRF), or
                    # read data:text/... (or a PDF) as text no check here has read.
                    # shortcut: inline data: images only; add a host allowlist if remote ones are needed.
                    data = isinstance(url, str) and url[:5].lower() == "data:"
                    what = "inline data that is not an image" if data else "remote image URL"
                    reasons.append(f"{where}: {what}")
                    refused = True
                    new_hit[0] = new_hit[0] or new[i]
            for text in _field_strings(
                {k: v for k, v in m.items() if k not in ("role", "content")}
            ):
                check(f"{where}.fields", text)
            texts = _texts(m.get("content"))
            if not untrusted and new[i]:
                fresh += texts  # what the caller wrote: composition templates read these
            if _turn(m["role"]) != role:
                runs.append((where, []))
                run_new.append(False)
                role = _turn(m["role"])
            runs[-1][1].extend(texts)
            run_new[-1] = run_new[-1] or new[i]
            if not texts:
                continue
            join_budget(texts)  # before any join of them is scanned (DLP, audit)
            cut.update([text for text in texts if check(where, text)])
            # Model servers join the parts with no separator: logged with what the join shows cut.
            logged = audit_parts(texts, getattr(mw.audit, "detectors", ()), budget=True)
            records[_ev.UNTRUSTED_INPUT if untrusted else _ev.PROMPT] += [t for t in logged if t]
            if untrusted and mw.spotlight_untrusted:
                texts = [spotlight(t, source=f"tool[{i}]") for t in texts]
            m["content"] = _replace_texts(m["content"], texts)
        if "response_format" in req:
            for text in _field_strings(req["response_format"]):
                check("response_format", text)
        for _, run in runs:
            join_budget(run)
        groups = [
            (where, group, is_new)
            for (where, run), is_new in zip(runs, run_new, strict=True)
            for group in _join_groups(run, cut)
        ]
        for where, group, is_new in groups:
            # An instruction split across parts or messages the model reads as one text.
            joined_scan = _join_signals(scanner, group, _live, budget=False)
            if joined_scan is not None:
                new_hit[0] = new_hit[0] or is_new
                at = f"{where}(joined)"
                flagged.append(
                    {
                        "source": at,
                        "score": round(joined_scan.score, 2),
                        "signals": joined_scan.signals,
                    }
                )
                if mw.block_on_injection:
                    reasons.append(f"{at}: injection signals: {', '.join(joined_scan.signals)}")
                hit_runs.append(group)
        if self._risk is not None and mw.audit is not None:
            if any(self._risk.novel(mw.audit.actor, hit_runs, runs=True)):
                new_hit[0] = True  # its messages may each have been seen alone, never joined
            self._risk.observe_texts(mw.audit, fresh)
        for event, texts in records.items():
            if texts and mw.audit is not None:
                mw.audit.log(event, source="request", strings=len(texts), text="\n".join(texts))
        if flagged and mw.audit is not None:
            signals = any(f["signals"] for f in flagged)  # else only too long to scan whole
            code = "injection.pattern" if signals else "input.too_large"
            mw.audit.log(
                _ev.INJECTION_SIGNAL,
                _input_top(reasons, refused, not mw.report_only)
                if reasons
                else {"action": "log", "reason_code": code},
                flagged=len(flagged),
                sources=flagged[:_MAX_LISTED],
                blocked=bool(reasons),
                **({} if new_hit[0] else {"history_only": True}),
            )
        if len(reasons) > _MAX_LISTED:
            reasons = [*reasons[:_MAX_LISTED], f"(+{len(reasons) - _MAX_LISTED} more)"]
        return reasons, bool(reasons) and not new_hit[0], refused

    def _screen_outbound(
        self, req: dict[str, Any], upstream: Upstream, log: AuditLogger, gp: GroupPolicy
    ) -> None:
        """DLP on the whole request (the ``upstream`` surface), with the upstream's
        ``outbound`` overrides. Independent of monitor/enforce: it is a data-handling setting."""
        policy = upstream_policy(gp.dlp, upstream.outbound_on_secret, upstream.outbound_on_pii)
        hits: list[DlpMatch] = []
        seen: set[tuple[str, str, str]] = set()
        clean = screen(req, "request", policy, hits, seen)
        hits += joined(req["messages"], policy) + labelled(req, policy) + keyed(clean, policy, seen)
        for m in hits[:MAX_MATCH_RECORDS]:
            log.log("dlp_match", upstream=upstream.name, **m.audit())
        acted = [m for m in hits if m.action in ("redact", "block")]
        # Attachments cannot be scanned, so they are refused whenever anything would be acted on.
        stuck = attachments(req["messages"]) if policy.strictest("upstream") != "monitor" else []
        if not acted and not stuck:
            return
        kinds = sorted({m.kind for m in acted} | ({"attachment"} if stuck else set()))
        where = ([m.location for m in acted] + stuck)[:20]
        if stuck or any(m.action == "block" for m in acted):
            log.log(
                "gateway_outbound_blocked",
                decided("dlp.outbound" if acted else "dlp.unscannable", True),
                upstream=upstream.name,
                kinds=kinds,
                locations=where,
            )
            raise HttpError(400, "request blocked by outbound policy", "outbound_blocked")
        log.log(
            "gateway_outbound_redacted",
            {"action": "log", "reason_code": "dlp.redacted"},
            upstream=upstream.name,
            kinds=kinds,
            locations=where,
        )
        req.update(clean)

    def _check_budget(self, chars: int = 0) -> _CheckBudget:
        return _CheckBudget(
            self.config.dlp_check_timeout_s, self.config.dlp_check_s_per_char, chars
        )

    @staticmethod
    def _output_check(
        checks: _CheckBudget, enforce: bool, log: AuditLogger, fn: Callable[..., T], *args: Any
    ) -> T | None:
        """``fn(*args)``, a check of model output, under ``checks``. Past it: a 503 where the
        output check acts (enforce mode), else None: passed on unchecked. Audited once."""
        token = CANCEL.set(checks)
        checks.resume()
        try:
            return fn(*args)
        except Cancelled:
            CANCEL.set(None)  # the check is over: its own records must not be cancelled too
            if not checks.timed_out:
                checks.timed_out = True
                log.log(
                    "gateway_check_timeout",
                    decided("output.check_timeout", enforce),
                    stage="output",
                    enforced=enforce,
                )
            if enforce:
                raise HttpError(
                    503, "response check timed out", "check_timeout", audited=True
                ) from None
            return None
        finally:
            checks.pause()
            CANCEL.reset(token)

    def _check_response(
        self,
        raw: Any,
        mw: AgentMiddleware,
        session: Session,
        enforce: bool,
        log: AuditLogger,
        gp: GroupPolicy,
        checks: _CheckBudget | None = None,
        sent: str = "",
    ) -> dict[str, Any]:
        """The answer to send. ``sent``: the start of its text a holdback stream released."""
        choices = raw.get("choices") if isinstance(raw, dict) else None
        if not isinstance(choices, list):
            choices = None  # a dict or string here is a malformed answer (502), not a crash
        message = choices[0].get("message") if choices and isinstance(choices[0], dict) else None
        if not isinstance(message, dict):
            log.log("gateway_upstream_error", error="response has no message")
            raise HttpError(502, "upstream error", "upstream_error")
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            log.log("gateway_upstream_error", error="message content is not a string")
            raise HttpError(502, "upstream error", "upstream_error")
        tool_calls = message.get("tool_calls") or []
        if not isinstance(tool_calls, list):
            tool_calls = [tool_calls]
        if checks is None:
            checks = self._check_budget(len(content or "") + len(str(tool_calls)))

        kept, withheld = [], 0
        for tc in tool_calls:
            call, refusal = parse_openai_tool_call(tc if isinstance(tc, dict) else {})
            if enforce:
                # Re-serialized from what was checked, so the client cannot parse something else.
                arguments = json.dumps(call.arguments)
                # A fresh id: the upstream's is model-chosen text that no check has seen.
                call_id = f"call_{uuid.uuid4().hex}"
            else:
                fn = tc.get("function") if isinstance(tc, dict) else None
                raw_args = fn.get("arguments") if isinstance(fn, dict) else None
                arguments = raw_args if isinstance(raw_args, str) else json.dumps(call.arguments)
                call_id = str(tc.get("id") or "") if isinstance(tc, dict) else ""
                call_id = call_id or f"call_{uuid.uuid4().hex}"
            # Arguments are model output too: a secret or protected string must not ride out in
            # one. Withheld rather than rewritten, since a rewritten argument changes the action.
            # Checked before the guard, whose URL rule may resolve the host: a lookup of
            # <secret>.attacker.example would deliver the secret to that name server.
            arg_check = self._output_check(
                checks, enforce, log, gp.argument_guard.process,
                argument_text(arguments, call.arguments),
            )  # fmt: skip
            refuse = None
            if arg_check is not None and arg_check.violations:
                validators = sorted({v.validator for v in arg_check.violations})
                # The guard passes a refused call on under the tool policy's own monitor
                # profile; a malformed one never reaches it and is withheld.
                blocked = enforce and (refusal is not None or not gp.policy.monitor)
                log.log(
                    "gateway_tool_call_output_violation",
                    decided("dlp.secret", blocked),
                    tool=call.name,
                    validators=validators,
                    enforced=blocked,
                )
                refuse = f"argument check: {', '.join(validators)}"
            if refusal is None:
                allowed = mw.authorize_tool(call, session, refuse).allowed
            else:
                log.log(
                    "gateway_tool_call_malformed",
                    decided("tool.malformed", enforce),
                    tool=call.name,
                    reason=refusal,
                )
                allowed = False
            if not allowed:
                withheld += 1
                if enforce:
                    continue
            kept.append(
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": call.name, "arguments": arguments},
                }
            )

        text = content
        if content:
            checked = self._output_check(checks, enforce, log, mw.screen_output, content, sent)
            if checked is not None and (not checked.allowed or checked.redacted):
                if checked.allowed:
                    top = redaction("output.redacted", enforce)
                elif checked.delivered:
                    top = {"action": "log", "reason_code": "output.blocked"}
                else:
                    top = decided("output.blocked", enforce)
                log.log(
                    "gateway_output_changed",
                    top,
                    blocked=not checked.allowed,
                    enforced=enforce,
                )
            if enforce and checked is not None:
                text = checked.text
        if withheld:
            log.log(
                "gateway_tool_calls_withheld",
                decided("tool.denied", enforce),
                count=withheld,
                enforced=enforce,
            )

        finish = choices[0].get("finish_reason") if choices else None
        finish = finish if isinstance(finish, str) and finish in _FINISH else "stop"
        if kept:
            finish = "tool_calls"
        elif finish == "tool_calls" or withheld:
            finish = "stop"
            text = text or WITHHELD_NOTICE
        out_msg: dict[str, Any] = {"role": "assistant", "content": text}
        if kept:
            out_msg["tool_calls"] = kept
        result: dict[str, Any] = {
            "choices": [{"index": 0, "message": out_msg, "finish_reason": finish}],
        }
        usage = raw.get("usage")
        if isinstance(usage, dict):
            result["usage"] = {
                k: v for k, v in usage.items()
                if k in {"prompt_tokens", "completion_tokens", "total_tokens"}
                and isinstance(v, int) and not isinstance(v, bool)
            }  # fmt: skip
        return result
