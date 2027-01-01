"""The admin listener (/healthz, /readyz, /metrics) and shutdown."""

from __future__ import annotations

import math
import threading
import uuid
from datetime import UTC, datetime
from typing import Any

from agentsec.gateway.app.common import _LOG, ANCHOR_AT_EXIT_S, HttpError, Receive, Scope, Send
from agentsec.gateway.app.core import _check_framing, _check_origin_host, _GatewayCore
from agentsec.gateway.identity import peer as _peer
from agentsec.middleware.anchor import Anchoring
from agentsec.middleware.siem import BackgroundSink

# /readyz answers 503 once anchoring fails and a record has waited this many anchor intervals
# for any stored checkpoint. While one anchor stores them, the others only show as failing.
UNANCHORED_INTERVALS = 3


class _Admin(_GatewayCore):
    _anchor_failures = 0  # how many of them an audit_anchor_failed record covers
    _anchor_record_at = -math.inf  # not before this: the last such record was refused
    _anchor_thread: threading.Thread | None = None

    def _anchoring(self) -> Anchoring | None:
        anchoring = self._audit.anchoring
        return anchoring if isinstance(anchoring, Anchoring) else None

    def _anchor_record_due(self, anchoring: Anchoring) -> bool:
        return (
            anchoring.failures > self._anchor_failures
            and anchoring._monotonic() >= self._anchor_record_at
        )

    def _poll_anchor(self) -> None:
        """Start an anchor that is due, and the record of one that failed. Loggers anchor only as
        they write, so an idle replica, or one a 503 took out of rotation, needs this to recover.
        Not awaited: a probe waits a few seconds, an upload can take longer."""
        anchoring, running = self._anchoring(), self._anchor_thread
        if anchoring is None or (running is not None and running.is_alive()):
            return
        if self._anchor_record_due(anchoring) or anchoring.retry_due():
            # A daemon thread, so a hung anchor holds neither a pool thread nor the exit.
            self._anchor_thread = threading.Thread(
                target=self._retry_anchor, args=(anchoring,), name="agentsec-anchor", daemon=True
            )
            self._anchor_thread.start()

    def _retry_anchor(self, anchoring: Anchoring) -> None:
        try:
            failures, failed = anchoring.failures, anchoring.failed
            if self._anchor_record_due(anchoring):
                # Types only: an error's text can quote a URL or a path. Written here and not
                # where the anchor fails, or each failure would log a record to anchor.
                self._audit.log(
                    "audit_anchor_failed",
                    anchors=[name for name, _ in failed],
                    errors=[error for _, error in failed],
                    failures=failures,
                )
                self._anchor_failures = failures
        except Exception:  # noqa: BLE001 - tried again as often as an anchor, not at each poll
            self._anchor_record_at = anchoring._monotonic() + anchoring._pause()
            _LOG.error("the audit_anchor_failed record could not be written", exc_info=True)
        try:  # also with a full disk: what is in the log already still needs its checkpoint
            if anchoring.retry_due():
                anchoring.anchor(self._audit)
        except Exception:  # noqa: BLE001 - the next poll tries again
            _LOG.error("audit anchor check failed", exc_info=True)

    def _anchor_at_exit(self, anchoring: Any) -> None:
        try:
            if isinstance(anchoring, Anchoring):
                # The anchors that work first: anchor() can wait out the retry of a dead one.
                anchoring.anchor_block(self._audit)
            anchoring.anchor(self._audit, wait=True)
        except Exception:  # noqa: BLE001 - shutdown goes on; the next start anchors the head
            _LOG.error("audit anchoring at shutdown failed", exc_info=True)

    def close(self, timeout_s: float = 5.0) -> None:
        """At shutdown: deliver what the SIEM feeds still hold (up to ``timeout_s`` each),
        then stop them (the next start sends what is left from the audit file), and give up the
        replica id. First, anchor the chain head (up to
        ANCHOR_AT_EXIT_S): records since the last anchor would otherwise stay unanchored."""
        if self._approver is not None:
            self._approver.close()
        anchoring = self._audit.anchoring
        if anchoring is not None:
            # A thread, so a stalled anchor (S3, Rekor) cannot hang the shutdown.
            done = threading.Thread(
                target=self._anchor_at_exit, args=(anchoring,), name="agentsec-anchor", daemon=True
            )
            done.start()
            done.join(min(timeout_s, ANCHOR_AT_EXIT_S))
            if done.is_alive():
                _LOG.error(
                    "audit anchoring at shutdown did not finish in time; some anchor lacks the "
                    "chain head"
                )
        if self._lease is not None:
            self._lease.release()
        if self._state is not None:
            self._state.close()
        for sink in self.metrics.delivery:
            try:  # one failing feed must not keep the others from delivering
                if isinstance(sink, BackgroundSink):
                    sink.close(timeout_s)
                elif callable(close := getattr(sink, "close", None)):
                    close()
            except Exception as e:  # noqa: BLE001 - shutdown goes on; logged by type only
                _LOG.error("closing an audit delivery sink failed: %s", type(e).__name__)

    async def admin(self, scope: Scope, receive: Receive, send: Send) -> None:
        """The admin listener: /healthz, /readyz and /metrics. Loopback only; GETs only."""
        if scope["type"] != "http":
            return
        request_id = uuid.uuid4().hex
        try:
            _check_framing(scope)
            _check_origin_host(scope, frozenset(), self._admin_hosts)
        except HttpError as e:
            self._log_rejection(e, request_id, None, _peer(scope))
            await self._error(send, e, request_id)
            return
        path, method = scope["path"], scope["method"]
        if method != "GET" or path not in {"/healthz", "/readyz", "/metrics"}:
            await self._error(send, HttpError(404, "not found", "not_found"), request_id)
            return
        if path == "/healthz":
            await self._json(send, 200, {"status": "ok"}, request_id)
            return
        try:
            # Without traffic nothing else checks for a new bundle; this keeps readiness honest.
            await self._off_loop(self._control_pool, self._maybe_reload)
        except Exception:  # noqa: BLE001 - _maybe_reload logs its own failures
            _LOG.exception("bundle reload from the admin listener failed")
        # Redeliver a SIEM backlog even with no traffic.
        await self._off_loop(self._control_pool, self.metrics.flush)
        self._poll_anchor()
        anchoring = self._anchoring()
        policies = self._policies
        if path == "/metrics":
            ages = {} if self._feeds is None else self._feeds.ages()
            body = self.metrics.render(policies, ages, anchoring).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"text/plain; version=0.0.4; charset=utf-8"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        expired = policies.expires is not None and datetime.now(UTC) >= policies.expires
        audit_ok = True
        if self._audit_probe is not None:
            try:
                await self._off_loop(self._control_pool, self._audit_probe)
            except OSError:
                audit_ok = False
        lease_lost = self._lease is not None and self._lease.lost
        failing = anchoring is not None and anchoring.failing
        # Not at the first failure, and not while one anchor still stores checkpoints: a short S3
        # outage, or a long one of public Rekor, would take out every replica at once.
        unanchored = (
            anchoring is not None
            and failing
            and anchoring.uncovered_s > UNANCHORED_INTERVALS * anchoring.interval_s
        )
        payload = {
            "status": "policy_expired"
            if expired
            else "audit_unwritable"
            if not audit_ok
            else "replica_lease_lost"
            if lease_lost
            else "audit_unanchored"
            if unanchored
            else "ready",
            "audit_anchor": "off" if anchoring is None else "failing" if failing else "ok",
            "replica_id": self.config.replica_id,
            "policy_rev": policies.revision,
            # Shown so a group left in monitor mode is not forgotten.
            "monitor_groups": policies.monitor_groups,
        }
        if self._feeds is not None:
            # Still ready: a stale deny list keeps blocking what it listed (on_stale decides).
            payload["blocklist_stale"] = self._feeds.stale()
        bad = expired or not audit_ok or lease_lost or unanchored
        await self._json(send, 503 if bad else 200, payload, request_id)
