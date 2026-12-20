"""Human approvers for the ``ask`` action: Slack and Microsoft Teams incoming webhooks.

``WebhookApprover`` posts "tool X wants to run: approve?" with a one-time link to a channel,
and waits. The link opens a page served by the approver itself (``listen``, reached at
``public_url``). A GET shows nothing but a "Show the request" button; the arguments and the
Approve/Deny buttons come only after a POST, so a chat client's link preview (a GET) neither
reads the arguments nor answers. No answer within ``timeout_s`` is a
refusal, as is any error posting the message (the guard fails closed).

The arguments are shown only on that page, never in the chat message: they may hold data the
channel should not keep. Put ``public_url`` behind your SSO proxy if the channel is wide.

Other approvers come from ``agentsec.approvers`` entry points, loaded only when named in
``plugins.allow`` as ``agentsec.approvers:<name>`` (see :func:`load_approver`).
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from agentsec.sandbox.policy_hook import NoRedirect as _NoRedirect
from agentsec.sandbox.policy_hook import check_headers as _check_headers
from agentsec.sandbox.policy_hook import opener as _opener
from agentsec.types import ToolCall

_MAX_FORM = 64
_PAGE_ARGS_CHARS = 4000
# Wrap long lines, so nothing in the arguments sits off-screen beside an Approve button.
_STYLE = "pre{white-space:pre-wrap;word-break:break-all}"
_STYLE_CSP = "'sha256-" + base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode() + "'"


class WebhookApprover:
    """Ask a Slack or Teams channel through an incoming webhook; only an explicit yes approves."""

    def __init__(
        self,
        webhook_url: str,
        *,
        public_url: str,
        kind: str = "slack",
        listen: tuple[str, int] = ("127.0.0.1", 8787),
        timeout_s: float = 300.0,
        agent: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        if kind not in ("slack", "teams"):
            raise ValueError("kind must be 'slack' or 'teams'")
        if urlsplit(webhook_url).scheme != "https":
            raise ValueError("webhook URL must be https")
        if urlsplit(public_url).scheme not in ("https", "http"):
            raise ValueError("public_url must be an http(s) URL")
        if not (timeout_s > 0):
            raise ValueError("timeout_s must be positive")
        _check_headers(headers or {}, "webhook")
        self.kind = kind
        self.timeout_s = timeout_s
        self.agent = agent
        self._webhook = webhook_url
        self._headers = {"Content-Type": "application/json", **(headers or {})}
        self._opener = _opener(urlsplit(webhook_url).hostname or "", _NoRedirect)
        self._public = public_url.rstrip("/")
        self._pending: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(listen, _handler(self))
        self._server.daemon_threads = True
        threading.Thread(
            target=self._server.serve_forever, name="agentsec-approver", daemon=True
        ).start()

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __call__(self, call: ToolCall, decision: Any) -> bool:
        token = secrets.token_urlsafe(32)
        entry: dict[str, Any] = {"event": threading.Event(), "answer": None, "call": call,
                                 "reasons": list(getattr(decision, "reasons", ()))}  # fmt: skip
        with self._lock:
            self._pending[token] = entry
        try:
            self._post(call, entry["reasons"], f"{self._public}/approval/{token}")
            # An answer that lands after the timeout (before the token is dropped) is ignored.
            return entry["event"].wait(self.timeout_s) and entry["answer"] is True
        finally:
            with self._lock:
                self._pending.pop(token, None)

    def _post(self, call: ToolCall, reasons: list[str], link: str) -> None:
        who = f" by agent {self.agent}" if self.agent else ""
        text = (
            f"Approval needed{who}: tool `{call.name}`\n"
            + "".join(f"- {r[:300]}\n" for r in reasons[:5])
            + f"Review the arguments and answer within {self.timeout_s:g}s: {link}"
        )
        body: dict[str, Any] = {"text": text}
        request = urllib.request.Request(  # noqa: S310 - https checked in __init__
            self._webhook, data=json.dumps(body).encode(), headers=self._headers
        )
        with self._opener.open(request, timeout=10) as response:
            if not 200 <= response.status < 300:
                raise OSError(f"webhook answered {response.status}")

    def _answer(self, token: str, answer: str) -> str | None:
        """Record an answer; what was recorded ("approve" or "deny"), None if unknown."""
        with self._lock:
            entry = self._pending.pop(token, None)  # single use
        if entry is None:
            return None
        # The page offers no Approve for arguments too large to show; a hand-made POST gets none.
        entry["answer"] = answer == "approve" and _shown_args(entry["call"]) is not None
        entry["event"].set()
        return "approve" if entry["answer"] else "deny"

    def _landing(self, token: str) -> str | None:
        """What a GET sees (and a chat link preview): no arguments, no answer."""
        with self._lock:
            known = token in self._pending
        if not known:
            return None
        return (
            "<!doctype html><meta charset=utf-8><title>agentsec approval</title>"
            "<h1>A tool call is waiting for approval</h1><form method=post>"
            "<button name=answer value=view>Show the request</button></form>"
        )

    def _page(self, token: str) -> str | None:
        with self._lock:
            entry = self._pending.get(token)
        if entry is None:
            return None
        call: ToolCall = entry["call"]
        args = _shown_args(call)
        if args is None:
            names = html.escape(json.dumps([str(k) for k in call.arguments]))
            body = f"<p>Arguments {names} are too large to review here: deny only.</p>"
            approve = ""
        else:
            body = f"<style>{_STYLE}</style><pre>{html.escape(args)}</pre>"
            approve = "<button name=answer value=approve>Approve</button> "
        reasons = "".join(f"<li>{html.escape(r)}</li>" for r in entry["reasons"])
        return (
            "<!doctype html><meta charset=utf-8><title>agentsec approval</title>"
            f"<h1>Run tool {html.escape(str(call.name))}?</h1><ul>{reasons}</ul>"
            f"{body}<form method=post>{approve}"
            "<button name=answer value=deny>Deny</button></form>"
        )


def _shown_args(call: ToolCall) -> str | None:
    """The arguments as the page shows them, or None when too long to show whole. ASCII
    only, so bidi and zero-width characters show as escapes, not as hidden reordering; long
    runs of spaces show as a marker (non-ASCII, so the arguments cannot fake one)."""
    if (
        len(json.dumps(call.arguments, indent=2, default=str, ensure_ascii=False))
        > _PAGE_ARGS_CHARS
    ):
        return None
    args = json.dumps(call.arguments, indent=2, default=str, ensure_ascii=True)
    return re.sub(r"(?<=\S) {21,}", lambda m: f"\u27e8{len(m.group())} spaces\u27e9", args)


def _handler(approver: WebhookApprover) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _token(self) -> str | None:
            parts = self.path.split("?", 1)[0].split("/")
            return parts[2] if len(parts) == 3 and parts[1] == "approval" else None

        def _send(self, status: int, text: str) -> None:
            data = text.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'none'; style-src {_STYLE_CSP}; form-action 'self'",
            )
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            token = self._token()
            page = approver._landing(token) if token else None
            self._send(200, page) if page else self._send(404, "unknown or answered request")

        def do_POST(self) -> None:  # noqa: N802 - http.server API
            token = self._token()
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if token is None or not 0 <= length <= _MAX_FORM:
                self._send(400, "bad request")
                return
            form = parse_qs(self.rfile.read(length).decode("latin-1"))
            answer = (form.get("answer") or [""])[0]
            if answer == "view":
                # Arguments only on a POST: link-preview fetchers only GET.
                page = approver._page(token)
                self._send(200, page) if page else self._send(404, "unknown or answered request")
                return
            recorded = approver._answer(token, answer) if answer in ("approve", "deny") else None
            if recorded is None:
                self._send(404, "unknown or answered request")
                return
            self._send(200, f"Recorded: {recorded}.")

        def log_message(self, *args: Any) -> None:  # the path holds the token: never log it
            return

    return Handler


def load_approver(spec: dict[str, Any], allow: list[str] | None = None) -> Any:
    """An approver from config: ``{type: slack|teams, webhook_url, public_url, ...}`` or
    ``{plugin: <name>, ...}`` for an ``agentsec.approvers`` entry point named in ``allow``."""
    spec = dict(spec)
    if "plugin" in spec:
        import importlib

        # agentsec.plugins (L6) loads only what ``allow`` names.
        plugins = importlib.import_module("agentsec.plugins")
        name = spec.pop("plugin")
        found = plugins.load("agentsec.approvers", list(allow or []))
        if name not in found:
            raise ValueError(f"approver plugin {name!r} is not installed or not in plugins.allow")
        return found[name](**spec)  # the entry point is a factory: settings -> approver
    kind = spec.pop("type", None)
    if kind not in ("slack", "teams"):
        raise ValueError("approver type must be 'slack' or 'teams' (or name a plugin)")
    if "listen" in spec:
        host, port = spec["listen"]
        spec["listen"] = (str(host), int(port))
    return WebhookApprover(kind=kind, **spec)
