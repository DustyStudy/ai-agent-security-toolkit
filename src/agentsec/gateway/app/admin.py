"""The admin listener (/healthz, /readyz, /metrics) and shutdown."""

from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime
from typing import Any

from agentsec.gateway.app.common import _LOG, ANCHOR_AT_EXIT_S, HttpError, Receive, Scope, Send
from agentsec.gateway.app.core import _check_origin_host, _GatewayCore
from agentsec.gateway.identity import peer as _peer
from agentsec.middleware.siem import BackgroundSink


class _Admin(_GatewayCore):
    def _anchor_at_exit(self, anchoring: Any) -> None:
        try:
            anchoring.anchor(self._audit, wait=True)
        except Exception:  # noqa: BLE001 - shutdown goes on; the next start anchors the head
            _LOG.error("audit anchoring at shutdown failed", exc_info=True)

    def close(self, timeout_s: float = 5.0) -> None:
        """At shutdown: deliver what the SIEM feeds still hold (up to ``timeout_s`` each),
        then stop them, and give up the replica id. Their workers are daemon threads, so
        records still queued at exit were lost uncounted. First, anchor the chain head (up to
        ANCHOR_AT_EXIT_S): records since the last anchor would otherwise stay unanchored."""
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
                    "audit anchoring at shutdown did not finish in time; chain head unanchored"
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
        policies = self._policies
        if path == "/metrics":
            ages = {} if self._feeds is None else self._feeds.ages()
            body = self.metrics.render(policies, ages).encode()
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
        payload = {
            "status": "policy_expired"
            if expired
            else "audit_unwritable"
            if not audit_ok
            else "replica_lease_lost"
            if lease_lost
            else "ready",
            "replica_id": self.config.replica_id,
            "policy_rev": policies.revision,
            # Shown so a group left in monitor mode is not forgotten.
            "monitor_groups": [g.group for g in policies.groups if g.mode == "monitor"],
        }
        if self._feeds is not None:
            # Still ready: a stale deny list keeps blocking what it listed (on_stale decides).
            payload["blocklist_stale"] = self._feeds.stale()
        bad = expired or not audit_ok or lease_lost
        await self._json(send, 503 if bad else 200, payload, request_id)
