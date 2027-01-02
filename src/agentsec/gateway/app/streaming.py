"""Holdback streaming: text released as it is checked, tool calls only at the end."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Generator
from typing import Any

from agentsec.gateway.app.common import (
    _LOG,
    MAX_STREAM_TOOL_CALLS,
    HttpError,
    Send,
    UpstreamError,
    _upstream_http_error,
)
from agentsec.gateway.app.limits import HOLDBACK_CHECK_FACTOR, _tokens_used
from agentsec.gateway.app.screening import _Screening
from agentsec.gateway.config import (
    Upstream,
)
from agentsec.gateway.holdback import Holdback
from agentsec.gateway.names import owner_key
from agentsec.gateway.policyset import GroupPolicy
from agentsec.middleware.audit import AuditLogger
from agentsec.middleware.cancel import CANCEL, Cancelled
from agentsec.middleware.pipeline import AgentMiddleware
from agentsec.sandbox.guard import Session
from agentsec.types import decided

# This record reports text already sent; what was still held is in the records beside it.
_DELIVERED = {"action": "log", "reason_code": "output.violation_after_delivery"}


class _Streaming(_Screening):
    def _holdback_events(
        self,
        upstream: Upstream,
        payload: bytes,
        mw: AgentMiddleware,
        session: Session,
        enforce: bool,
        log: AuditLogger,
        gp: GroupPolicy,
        request_id: str,
        include_usage: bool,
        removed_tools: list[str],
        user: str,
        max_tokens: int,
        stream: list[Holdback],
    ) -> Generator[dict[str, Any], None, None]:
        """Chunks to send. Text is released through Holdback; tool calls only at the end.
        ``stream`` gets the Holdback, for the caller's records of what was already sent."""
        cfg = self.config
        base = {
            "id": f"chatcmpl-{request_id}",
            "object": "chat.completion.chunk",
            "created": int(time.time()),
            "model": upstream.name,
        }

        def chunk(delta: dict[str, Any], finish: str | None = None) -> dict[str, Any]:
            return base | {"choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

        held = Holdback(gp.output_guard, gp.holdback_chars)
        stream.append(held)
        checks = self._check_budget()  # one for the whole response, grown as text arrives
        calls: dict[int, dict[str, Any]] = {}
        finish: Any = None
        usage: Any = None
        first, started = True, False
        upstream_events = self._stream_transport(
            upstream, payload, cfg.upstream_timeout_s, cfg.max_response_bytes
        )
        try:
            for event in upstream_events:
                started = True
                if not isinstance(event, dict):
                    raise UpstreamError("upstream stream event is not an object")
                if event.get("error") is not None:
                    # Servers report a failure mid-stream as an error event, often followed by
                    # [DONE]: the text so far is a cut-off answer, not a finished one. The
                    # event's message is upstream text and is not kept.
                    raise UpstreamError("upstream stream reported an error")
                if isinstance(event.get("usage"), dict):
                    usage = event["usage"]
                choices = event.get("choices")
                if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                    continue
                if choices[0].get("finish_reason") is not None:
                    finish = choices[0]["finish_reason"]
                delta = choices[0].get("delta")
                delta = delta if isinstance(delta, dict) else {}
                tool_deltas = delta.get("tool_calls") or []
                if not isinstance(tool_deltas, list):
                    raise UpstreamError("malformed streamed tool call")
                for tc in tool_deltas:
                    _merge_tool_call(calls, tc)
                text = delta.get("content")
                if text is not None and not isinstance(text, str):
                    raise UpstreamError("stream content is not a string")
                checks.chars += HOLDBACK_CHECK_FACTOR * len(text or "")
                out = self._output_check(checks, enforce, log, held.feed, text) if text else ""
                if out is None:  # monitor mode past the deadline: held for the final check
                    held.buffering, out = True, ""
                if out:
                    yield chunk(
                        {"role": "assistant", "content": out} if first else {"content": out}
                    )
                    first = False
            started = True  # an answer with no events is charged too, as in buffer mode
        except UpstreamError as e:
            started = started or e.ran
            self._audit_cut_stream(held, mw, log, enforce)
            log.log(
                "gateway_upstream_error",
                upstream=upstream.name,
                error=str(e),
                released_chars=len(held.released),
            )
            raise _upstream_http_error(e, audited=True) from None
        except TimeoutError:
            started = True  # charged below even before the first event: the model may be busy
            self._audit_cut_stream(held, mw, log, enforce)
            log.log(
                "gateway_upstream_error",
                upstream=upstream.name,
                error="timeout",
                released_chars=len(held.released),
            )
            raise HttpError(504, "upstream timeout", "upstream_timeout", audited=True) from None
        except GeneratorExit:
            self._audit_cut_stream(held, mw, log, enforce)
            log.log("gateway_client_disconnected", released_chars=len(held.released))
            raise
        except HttpError:  # a window check past its deadline
            self._audit_cut_stream(held, mw, log, enforce)
            raise
        except Exception as e:
            # Any other failure mid-stream still gets a record of what was already delivered;
            # once the stream has started the client only sees an error event.
            _LOG.error("holdback stream %s failed", request_id, exc_info=e)
            self._audit_cut_stream(held, mw, log, enforce)
            log.log(
                "gateway_error",
                decided("gateway.internal_error", True),
                error=type(e).__name__,
                released_chars=len(held.released),
            )
            raise HttpError(500, "internal error", "internal_error", audited=True) from None
        finally:
            upstream_events.close()  # client gone or upstream failed: stop the upstream too
            if self._budget is not None and started:
                # A cut stream without a usage event is charged max_tokens: an upper bound.
                self._budget.charge(owner_key(user), _tokens_used(usage, max_tokens))

        tool_calls = [calls[i] for i in sorted(calls)]
        raw = {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": held.text or None,
                        "tool_calls": tool_calls,
                    },
                    "finish_reason": finish,
                }
            ],
            "usage": usage,
        }
        checks.chars += len(held.text) + len(str(tool_calls))  # as in buffer mode
        sent = held.released
        try:
            result = self._check_response(raw, mw, session, enforce, log, gp, checks, sent)
        except Exception as e:
            # Tool calls are checked before the text: a check that ends there (past its deadline,
            # say) leaves the text the client already has unchecked and in no record.
            self._audit_cut_stream(held, mw, log, enforce)
            if isinstance(e, HttpError):
                raise
            _LOG.error("holdback stream %s failed", request_id, exc_info=e)
            log.log(
                "gateway_error",
                decided("gateway.internal_error", True),
                error=type(e).__name__,
                released_chars=len(sent),
            )
            raise HttpError(500, "internal error", "internal_error", audited=True) from None
        msg, final_reason = result["choices"][0]["message"], result["choices"][0]["finish_reason"]
        final = msg.get("content") or ""
        if not final.startswith(sent):
            # Already delivered and cannot be recalled: end without [DONE], loudly.
            log.log(
                "gateway_output_violation_after_delivery",
                _DELIVERED,
                severity="high",
                released_chars=len(sent),
                enforced=enforce,
            )
            raise HttpError(
                502, "output policy violation after delivery", "output_violation", audited=True
            )
        delta_out: dict[str, Any] = {"role": "assistant"} if first else {}
        rest = final[len(sent) :]
        if rest or first:
            delta_out["content"] = rest or msg.get("content")
        if msg.get("tool_calls"):
            delta_out["tool_calls"] = [{"index": i, **tc} for i, tc in enumerate(msg["tool_calls"])]
        if delta_out:
            yield chunk(delta_out)
        yield chunk({}, final_reason)
        if include_usage and "usage" in result:
            yield base | {"choices": [], "usage": result["usage"]}
        log.log(
            "gateway_response",
            {"action": "allow"},
            tools_removed=removed_tools,
            finish_reason=final_reason,
            released_early=len(sent),
            buffered=held.buffering,
        )

    def _audit_cut_stream(
        self, held: Holdback, mw: AgentMiddleware, log: AuditLogger, enforce: bool
    ) -> None:
        """Record what a holdback stream delivered before it was cut short.

        The final check of a finished answer never runs on a cut stream, so the text the
        client already has would otherwise be in no record, and a violation in it (a secret
        longer than the window, say) would go unnoticed. Recorded like a finished answer: the
        ``model_output`` record holds the checked text, never what a validator removed. The
        check has its own deadline; past it, a record says the delivered text was not checked.
        """
        sent = held.released
        if not sent:
            return
        checks = self._check_budget(len(sent))
        token = CANCEL.set(checks)
        checks.resume()
        try:
            try:
                checked = mw.screen_output(sent, sent)
            except Cancelled:
                checked = None
            CANCEL.set(None)  # the check is over: its own records must not be cancelled too
            if checked is None:
                log.log(
                    "gateway_check_timeout",
                    # Already sent, and nobody knows what is in it: not ``would_block``.
                    {"action": "log", "reason_code": "output.check_timeout"},
                    severity="high",
                    stage="delivered",
                    released_chars=len(sent),
                    enforced=False,
                )
            elif not checked.allowed or checked.text != sent:
                log.log(
                    "gateway_output_violation_after_delivery",
                    _DELIVERED,
                    severity="high",
                    released_chars=len(sent),
                    enforced=enforce,
                    interrupted=True,
                )
        except Exception:  # noqa: BLE001 - the stream's own failure is what gets reported
            _LOG.warning("could not audit a cut-off stream", exc_info=True)
        finally:
            CANCEL.reset(token)

    async def _stream_events(
        self, send: Send, events: Generator[dict[str, Any], None, None], request_id: str
    ) -> None:
        """Send holdback chunks. Before the first one an error is a normal HTTP error."""
        loop = asyncio.get_running_loop()
        # send waits with no timeout while a client does not read; this request holds an upstream
        # slot and the user's slot until it returns, so the whole stream gets one deadline.
        end = loop.time() + 2 * self.config.upstream_timeout_s

        async def put(message: dict[str, Any]) -> None:
            try:
                await asyncio.wait_for(send(message), max(0.0, end - loop.time()))
            except TimeoutError:
                _LOG.warning("holdback stream %s: client not reading, stream closed", request_id)
                raise OSError("client stopped reading") from None

        started = False
        try:
            while True:
                try:
                    # Each step may wait on the upstream and run validators: off the loop.
                    event = await self._off_loop(self._upstream_pool, next, events, None)
                except Exception as e:  # noqa: BLE001 - mapped below; never leak internals
                    if not started:
                        raise
                    if not isinstance(e, HttpError):
                        _LOG.exception("holdback stream failed")
                        e = HttpError(500, "internal error", "internal_error")
                    error = {
                        "error": {"message": e.message, "type": "gateway_error", "code": e.code}
                    }
                    # No [DONE]: a client must not mistake a cut-off stream for a whole answer.
                    body = f"data: {json.dumps(error)}\n\n".encode()
                    await put({"type": "http.response.body", "body": body})
                    return
                if event is None:
                    break
                if not started:
                    await put(
                        {
                            "type": "http.response.start",
                            "status": 200,
                            "headers": [
                                (b"content-type", b"text/event-stream"),
                                (b"x-request-id", request_id.encode()),
                                (b"cache-control", b"no-store"),
                            ],
                        }
                    )
                    started = True
                data = f"data: {json.dumps(event)}\n\n".encode()
                await put({"type": "http.response.body", "body": data, "more_body": True})
            await put({"type": "http.response.body", "body": b"data: [DONE]\n\n"})
        except OSError:
            if not started:
                raise
            # The client went away or stopped reading: no second response; finally stops the
            # upstream and audits the disconnect.
        finally:
            try:
                # Closing audits a cut stream (an output-guard pass and an audit write) and
                # charges the budget (a Redis call with shared state): off the loop too.
                await self._off_loop(self._upstream_pool, events.close)
            except ValueError:
                # "generator already executing": this task was cancelled while a worker ran a
                # step. That step ends by the upstream deadline; do not mask the cancellation.
                _LOG.warning("holdback stream %s cancelled mid-step", request_id)


def _merge_tool_call(calls: dict[int, dict[str, Any]], tc: Any) -> None:
    """Assemble streamed tool-call fragments by index; nothing is released until the end."""
    index = tc.get("index", 0) if isinstance(tc, dict) else None
    if not isinstance(index, int) or isinstance(index, bool):
        raise UpstreamError("malformed streamed tool call")
    if not 0 <= index < MAX_STREAM_TOOL_CALLS:
        raise UpstreamError("too many streamed tool calls")
    call = calls.setdefault(
        index, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
    )
    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
    if isinstance(tc.get("id"), str) and not call["id"]:
        call["id"] = tc["id"]
    if isinstance(fn.get("name"), str) and not call["function"]["name"]:
        call["function"]["name"] = fn["name"]  # sent once; a repeat must not grow the name
    if isinstance(fn.get("arguments"), str):
        call["function"]["arguments"] += fn["arguments"]
