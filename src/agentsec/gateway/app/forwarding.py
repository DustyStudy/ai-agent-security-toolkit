"""A chat completion end to end: checks, the upstream call, and the checked answer."""

from __future__ import annotations

import dataclasses
import functools
import json
import time
from collections.abc import Generator
from typing import Any

from agentsec.gateway.app.common import _LOG, HttpError, UpstreamError, _upstream_http_error
from agentsec.gateway.app.limits import _tokens_used
from agentsec.gateway.app.screening import _input_top
from agentsec.gateway.app.streaming import _Streaming
from agentsec.gateway.holdback import Holdback
from agentsec.gateway.names import owner_key
from agentsec.gateway.outbound import (
    upstream_policy,
)
from agentsec.gateway.policyset import GroupPolicy, PolicySet
from agentsec.integrations.litellm_policy import (
    Stop as _Stop,
)
from agentsec.middleware.cancel import CANCEL, Cancelled, checkpoint, uncancelled
from agentsec.middleware.pipeline import AgentMiddleware
from agentsec.middleware.validators import BlocklistLinkValidator, OutputGuard
from agentsec.sandbox.guard import Session, ToolGuard
from agentsec.types import decided


class _Forwarding(_Streaming):
    def _complete(
        self,
        body: bytes,
        user: str,
        groups: tuple[str, ...],
        request_id: str,
        policies: PolicySet,
        gp: GroupPolicy,
    ) -> tuple[int, dict[str, Any] | Generator[dict[str, Any], None, None], bool]:
        cfg = self.config
        # Email addresses in this request's records: the group's DLP fingerprint key.
        key = gp.dlp.fingerprint_key
        log = self._audit.bind(
            actor=user, session_id=request_id, email_key=key, detectors=gp.dlp.detectors
        )
        enforce = gp.mode == "enforce"
        if self._risk is not None:
            if enforce and self._risk.blocked(user):
                raise HttpError(429, "too many flagged requests", "risk_limited")
            log.observer = self._risk.observe
        req = self._parse(body, gp)
        turns = [m for m in req["messages"] if m["role"] not in ("system", "developer")]
        if gp.reject_assistant_prefill and turns and turns[-1]["role"] == "assistant":
            # The model would continue text the caller wrote as its own (sockpuppeting).
            why = "the last message is the assistant's (prefill)"
            log.log(
                "gateway_input_blocked",
                decided("input.assistant_prefill", enforce),
                reasons=[why],
                enforced=enforce,
            )
            if enforce:
                raise HttpError(400, why + "; end with a user turn", "assistant_prefill")
        stream = req.pop("stream")
        include_usage = req.pop("include_usage")
        log.log(
            "gateway_request",
            groups=list(groups),
            policy_group=gp.group,
            policy_rev=policies.revision,
            mode=gp.mode,
            model=req["model"],
            stream=stream,
            stream_mode=gp.stream_mode if stream else None,
        )
        upstream = cfg.upstreams[req["model"]]
        blocklist = self._blocklist()  # one read: this request keeps the list it started with
        streamed: list[Holdback] = []  # the holdback stream, once it starts
        if blocklist is not None and cfg.egress is not None and cfg.egress.check_model_links:

            @functools.lru_cache(maxsize=1)  # once per released text, not once per listed host
            def listed_hosts(text: str) -> set[str]:
                seen: list[dict[str, Any]] = []
                BlocklistLinkValidator(blocklist, seen.append).check(text)
                return {f["host"] for f in seen}

            def on_link(fields: dict[str, Any]) -> None:
                top = decided("egress.blocklisted", enforce)
                try:
                    if streamed and fields["host"] in listed_hosts(streamed[0].released):
                        # The client has the link: nothing was blocked.
                        top = {"action": "log", "reason_code": "egress.blocklisted"}
                except Exception as e:  # noqa: BLE001 - only the label; a host is reported once
                    _LOG.warning("could not check what a stream already sent: %s", type(e).__name__)
                with uncancelled():
                    log.log("egress_blocked", top, **fields)
                checkpoint()  # past the deadline the check stops here, with the record written

            links = BlocklistLinkValidator(blocklist, on_link, fingerprint_key=key)
            guard_out = OutputGuard(
                [*gp.output_guard.validators, links],
                blocked_message=gp.output_guard.blocked_message,
            )
            gp = dataclasses.replace(gp, output_guard=guard_out)
        guard = ToolGuard(
            gp.policy,
            audit=log,
            blocklist=blocklist,
            dlp=gp.dlp,
            report_only=not enforce,
            **self.policy_hook_args(user),
        )
        mw = AgentMiddleware(
            guard=guard,
            output_guard=gp.output_guard,
            scanner=self._scanner,
            audit=log,
            block_on_injection=gp.block_on_injection,
            spotlight_untrusted=gp.spotlight_tool_results,
            report_only=not enforce,
        )
        session = Session(id=request_id)  # taint is per request: the history is resent each turn

        # Both screens share one deadline, as LiteLLM's check (same formula): a 200k argument
        # must not hold a worker thread and a core for minutes. A check stops at a checkpoint.
        checks = self._check_budget(len(body))
        checks.resume()
        token = CANCEL.set(checks)
        stage = "input"
        try:
            # Within the deadline: a request of many long tool definitions costs seconds to scan.
            removed_tools = self._filter_tools(req, log, enforce, gp.policy)
            blocked, old, refused = self._screen_messages(req, mw, session)
            if blocked:
                log.log(
                    "gateway_input_blocked",
                    _input_top(blocked, refused, enforce),
                    reasons=blocked,
                    enforced=enforce or refused,
                    **({"history_only": True} if old else {}),
                )
                # A remote image in monitor mode too, as audio and file parts: the model server
                # would fetch whatever address the user names (SSRF).
                if enforce or refused:
                    raise HttpError(400, "request blocked by input policy", "input_blocked")
            stage = "outbound"
            self._screen_outbound(req, upstream, log, gp)
        except Cancelled:
            CANCEL.set(None)  # the check is over: its own records must not be cancelled too
            # The input screen fails closed in both modes, as on any error. Outbound follows
            # what its DLP would have done, not the group's mode: forwarded unchanged (the check
            # never wrote it back) only where it would only have audited.
            outbound = upstream_policy(
                gp.dlp, upstream.outbound_on_secret, upstream.outbound_on_pii
            )
            closed = stage == "input" or outbound.strictest("upstream") != "monitor"
            log.log(
                "gateway_check_timeout",
                decided("input.check_timeout", closed),
                stage=stage,
                upstream=upstream.name,
                enforced=closed,
            )
            if closed:
                raise HttpError(
                    503, "request check timed out", "check_timeout", audited=True
                ) from None
        except _Stop as stop:
            # Joins of many short parts cost far more to check than their size (see _windows):
            # refused unchecked, in monitor mode too, as LiteLLM's hooks refuse them.
            msg = "request has too many text parts to check"
            log.log(
                "gateway_input_blocked",
                decided("input.too_many_parts", True),
                reasons=[msg],
                enforced=True,
            )
            raise HttpError(400, msg, stop.reason) from None
        finally:
            CANCEL.reset(token)
        if self._budget is not None:
            try:
                self._budget.check(owner_key(user))
            except HttpError as e:
                log.log(
                    "gateway_budget_exceeded",
                    decided("budget.exceeded", True),
                    retry_after_s=e.retry_after,
                )
                e.audited = True
                raise

        if stream and gp.stream_mode == "holdback":
            req["model"], req["stream"] = upstream.model, True
            if include_usage or self._budget is not None:
                req["stream_options"] = {"include_usage": True}
            events = self._holdback_events(
                upstream, json.dumps(req).encode(), mw, session, enforce, log, gp,
                request_id, include_usage, removed_tools, user, req["max_tokens"],
                streamed,
            )  # fmt: skip
            return 200, events, True
        req["model"], req["stream"] = upstream.model, False
        payload = json.dumps(req).encode()
        try:
            raw = self._transport(upstream, payload, cfg.upstream_timeout_s, cfg.max_response_bytes)
        except UpstreamError as e:
            log.log("gateway_upstream_error", upstream=upstream.name, error=str(e))
            if self._budget is not None and e.ran:
                self._budget.charge(owner_key(user), req["max_tokens"])  # as for a timeout
            raise _upstream_http_error(e) from None
        except TimeoutError:
            log.log("gateway_upstream_error", upstream=upstream.name, error="timeout")
            if self._budget is not None:
                # The model may still be generating: charge the upper bound, or a user who keeps
                # timing out keeps the model busy without ever reaching the budget.
                self._budget.charge(owner_key(user), req["max_tokens"])
            raise HttpError(504, "upstream timeout", "upstream_timeout") from None
        if self._budget is not None:
            # Charged before the checks: a blocked answer still cost the tokens.
            usage = raw.get("usage") if isinstance(raw, dict) else None
            self._budget.charge(owner_key(user), _tokens_used(usage, req["max_tokens"]))

        result = self._check_response(raw, mw, session, enforce, log, gp)
        result.update(
            id=f"chatcmpl-{request_id}", object="chat.completion", created=int(time.time())
        )
        result["model"] = upstream.name
        if not include_usage and stream:
            result.pop("usage", None)
        log.log(
            "gateway_response",
            {"action": "allow"},
            tools_removed=removed_tools,
            finish_reason=result["choices"][0]["finish_reason"],
        )
        return 200, result, stream
