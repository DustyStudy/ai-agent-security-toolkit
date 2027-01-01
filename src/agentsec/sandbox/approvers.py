"""Human approvers for the ``ask`` action: Slack and Microsoft Teams incoming webhooks.

``WebhookApprover`` posts "tool X wants to run: approve?" with a one-time link to a channel,
and waits. The link opens a page served by the approver itself (``listen``, reached at
``public_url``). A GET shows nothing but a "Show the request" button; the arguments and the
Approve/Deny buttons come only after a POST, so a chat client's link preview (a GET) neither
reads the arguments nor answers. No answer within ``timeout_s`` is a
refusal, as is any error posting the message (the guard fails closed).

The arguments are shown only on that page, never in the chat message: they may hold data the
channel should not keep. The guard's reasons quote them (a host, an argument name), so the
message carries each reason's code and fixed text, and the page the full reasons. Put ``public_url`` behind your SSO proxy if the channel is wide.

Other approvers come from ``agentsec.approvers`` entry points, loaded only when named in
``plugins.allow`` as ``agentsec.approvers:<name>`` (see :func:`load_approver`).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
import unicodedata
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import parse_qs, urlsplit

from agentsec._httpserve import (
    DRAIN_S,
    CappedServer,
    DeadlineHandler,
    conflicting_framing,
    drain_unread,
)
from agentsec.sandbox.guard import _CALL_ID, REMEDIATION, reason_code
from agentsec.sandbox.policy_hook import NoRedirect as _NoRedirect
from agentsec.sandbox.policy_hook import check_headers as _check_headers
from agentsec.sandbox.policy_hook import opener as _opener
from agentsec.types import ToolCall

_LOG = logging.getLogger("agentsec.approvers")
_MAX_FORM = 64
MAX_CONNECTIONS = 64  # approval links served at once: past this a 503, then the close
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
        identity: dict[str, Any] | None = None,
        requester: str | None = None,
        audit: Any = None,
        approvers: Iterable[str] | None = None,
        per_call: bool = False,
    ) -> None:
        """``approvers``: the only users who may see or answer a request (None: whoever the
        SSO proxy lets in). ``per_call``: each request comes through :meth:`ask`, which names
        its requester."""
        if approvers is not None and identity is None:
            raise ValueError("approvers needs identity: without it nobody is named")
        if kind not in ("slack", "teams"):
            raise ValueError("kind must be 'slack' or 'teams'")
        if urlsplit(webhook_url).scheme != "https":
            raise ValueError("webhook URL must be https")
        parts = urlsplit(public_url)
        loopback = _is_loopback(parts.hostname or "")
        if not (parts.scheme == "https" or (parts.scheme == "http" and loopback)):
            # The page carries the arguments and the answer: plain http lets the network do both.
            raise ValueError("public_url must be https (http only for a loopback host)")
        if not (timeout_s > 0):
            raise ValueError("timeout_s must be positive")
        _check_headers(headers or {}, "webhook")
        self._sso: tuple[str, bytes] | None = None
        self._verifier: Any = None
        if identity is not None:
            self._sso, self._verifier = _identity(identity)
        elif not loopback:
            raise ValueError(
                "a public_url off loopback needs identity: {header: X-Auth-Request-User, "
                "secret: env:NAME} behind your SSO proxy, or {proxy_jwt: {...}} (new in 1.0)"
            )
        if requester is not None and not _norm(requester):
            raise ValueError("requester must name a user")
        if identity is not None and requester is None and not per_call:
            _LOG.warning(
                "approver has an identity but no requester: the self-approval check is off"
            )
        self.requester = requester
        self.audit = audit
        self._per_call = per_call
        self._approvers = None if approvers is None else {_listed(a) for a in approvers}
        self.kind = kind
        self.timeout_s = timeout_s
        self.agent = agent
        self._webhook = webhook_url
        self._headers = {"Content-Type": "application/json", **(headers or {})}
        self._opener = _opener(urlsplit(webhook_url).hostname or "", _NoRedirect)
        self._public = public_url.rstrip("/")
        self._pending: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        # Its own threads: a chat service that hangs must not use up the event loop's pool.
        self._posts = ThreadPoolExecutor(8, thread_name_prefix="agentsec-approval-post")
        self._server = CappedServer(
            listen, _handler(self), max_concurrent=MAX_CONNECTIONS, busy=True
        )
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
        self._posts.shutdown(wait=False, cancel_futures=True)

    def __call__(self, call: ToolCall, decision: Any) -> bool:
        answered = threading.Event()
        token, entry = self._open(call, decision, answered.set, self.requester, self.audit)
        try:
            self._post(call, entry["reasons"], f"{self._public}/approval/{token}")
            return answered.wait(_left(entry)) and entry["answer"] is True
        finally:
            self._drop(token)

    async def ask(
        self, call: ToolCall, decision: Any, *, requester: str, audit: Any, gone: asyncio.Event
    ) -> str | None:
        """Ask for one call of ``requester``; who approved it, or None. Holds no thread while it
        waits. ``gone``: set when nobody waits for the call any more, which ends the request."""
        loop = asyncio.get_running_loop()
        answered = asyncio.Event()

        def notify() -> None:
            with contextlib.suppress(RuntimeError):  # the loop closed: nobody waits
                loop.call_soon_threadsafe(answered.set)

        token, entry = self._open(call, decision, notify, requester, audit)
        waits = [asyncio.ensure_future(e.wait()) for e in (answered, gone)]
        try:
            link = f"{self._public}/approval/{token}"
            post = loop.run_in_executor(self._posts, self._post, call, entry["reasons"], link)
            await asyncio.wait_for(post, _left(entry))
            await asyncio.wait(waits, timeout=_left(entry), return_when=asyncio.FIRST_COMPLETED)
            ok = answered.is_set() and not gone.is_set() and entry["answer"] is True
            return entry["who"] if ok else None
        finally:
            self._drop(token)
            for w in waits:
                w.cancel()

    def _open(
        self,
        call: ToolCall,
        decision: Any,
        notify: Callable[[], None],
        requester: str | None,
        audit: Any,
    ) -> tuple[str, dict[str, Any]]:
        token = secrets.token_urlsafe(32)
        entry: dict[str, Any] = {
            "notify": notify,
            "answer": None,
            "who": None,
            # A path as the tool will get it: the guard sends the resolved one.
            "call": ToolCall(
                name=call.name,
                arguments={**call.arguments, **(getattr(decision, "judged_paths", None) or {})},
            ),
            "call_id": _CALL_ID.get(),
            "reasons": list(getattr(decision, "reasons", ())),
            "requester": requester,
            "audit": audit,
            "until": time.monotonic() + self.timeout_s,  # a slow chat post does not extend it
        }
        with self._lock:
            self._pending[token] = entry
        return token, entry

    def _drop(self, token: str) -> None:
        with self._lock:
            self._pending.pop(token, None)

    def _post(self, call: ToolCall, reasons: list[str], link: str) -> None:
        who = f" by agent `{_chat_name(self.agent)}`" if self.agent else ""
        codes = list(dict.fromkeys(reason_code(r) for r in reasons))[:5]
        text = (
            f"Approval needed{who}: tool `{_chat_name(call.name)}`\n"
            + "".join(f"- {c}: {REMEDIATION.get(c, 'see the reasons')}\n" for c in codes)
            + f"Review the arguments and answer within {self.timeout_s:g}s: {link}"
        )
        body: dict[str, Any] = {"text": text}
        request = urllib.request.Request(  # noqa: S310 - https checked in __init__
            self._webhook, data=json.dumps(body).encode(), headers=self._headers
        )
        with self._opener.open(request, timeout=10) as response:
            if not 200 <= response.status < 300:
                raise OSError(f"webhook answered {response.status}")

    def _who(self, headers: Any) -> tuple[str | None, bool]:
        """``(approver, ok)`` from the request headers: who answers, as the SSO proxy or a
        signed token says; ``ok`` False when an identity is configured and not proven."""
        if self._sso is not None:
            header, secret = self._sso
            users = headers.get_all(header) or []
            sent = headers.get_all(_PROXY_SECRET_HEADER) or []
            if len(users) != 1 or len(sent) != 1:
                return None, False
            if not hmac.compare_digest(sent[0].strip().encode("latin-1", "replace"), secret):
                return None, False
            user = users[0].strip()
            return (
                (user, True) if user and len(user) <= 256 and user.isprintable() else (None, False)
            )
        if self._verifier is not None:
            tokens = headers.get_all(self._verifier.settings.header) or []
            try:
                if len(tokens) != 1:
                    return None, False
                token = tokens[0].strip()
                if self._verifier.settings.header == "authorization":
                    scheme, _, token = token.partition(" ")
                    token = token.strip() if scheme.lower() == "bearer" else ""
                return self._verifier.verify(token)[0], True
            except Exception:  # noqa: BLE001 - TokenRejected or a bad token: not proven
                return None, False
        return None, True  # loopback, no identity configured (local development)

    def _from_our_page(self, headers: Any) -> bool:
        """Whether a POST is not another site's form, sent with the approver's SSO cookie."""
        sites = headers.get_all("Sec-Fetch-Site")
        if sites:  # a browser; what another site cannot set
            return bool(sites == ["same-origin"])
        ours = urlsplit(self._public)
        # Neither header: a proxy dropped them, so nothing shows where the form came from.
        origins = headers.get_all("Origin") or []
        return bool(origins) and all(
            (o.scheme, o.netloc.lower()) == (ours.scheme, ours.netloc.lower())
            for o in map(urlsplit, origins)
        )

    def _may_answer(self, who: str | None) -> bool:
        return self._approvers is None or (who is not None and _listed(who) in self._approvers)

    def _answer(self, token: str, answer: str, who: str | None = None) -> str | None:
        """Record an answer; what was recorded ("approve", "deny" or "self-approval")."""
        with self._lock:
            entry = self._pending.pop(token, None)  # single use
        if entry is None or not _left(entry):
            return None
        call: ToolCall = entry["call"]
        reason = None
        requester, audit = entry["requester"], entry["audit"]
        own = who is not None and requester is not None and _same_user(who, requester)
        if answer == "approve" and own:
            reason = "self-approval"  # four eyes: the requester never approves their own call
        # The page offers no Approve for arguments too large to show; a hand-made POST gets none.
        entry["answer"] = reason is None and answer == "approve" and _shown_args(call) is not None
        if self._per_call and audit is not None and who is not None:
            # An email address inside a record is redacted; its actor is not.
            audit = audit.bind(actor=who)
        if audit is not None:
            audit.log(
                "approval_answered",
                {"action": "allow" if entry["answer"] else "block"},
                tool=str(call.name),
                answer="approve" if entry["answer"] else "deny",
                approved_by=who,
                requester=requester,
                reason=reason,
                **({"call_id": entry["call_id"]} if entry["call_id"] else {}),
            )
        entry["who"] = who
        entry["notify"]()
        return reason or ("approve" if entry["answer"] else "deny")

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
        asker = entry["requester"]
        # ASCII, as the arguments: a name must not reorder or hide what stands beside it.
        by = f"<p>Requested by {html.escape(ascii(asker)[1:-1])}</p>" if asker else ""
        return (
            "<!doctype html><meta charset=utf-8><title>agentsec approval</title>"
            f"<h1>Run tool {html.escape(str(call.name))}?</h1>{by}<ul>{reasons}</ul>"
            f"{body}<form method=post>{approve}"
            "<button name=answer value=deny>Deny</button></form>"
        )


_PROXY_SECRET_HEADER = "X-Agentsec-Proxy-Secret"  # noqa: S105 - a header name, as the gateway uses


def _chat_name(name: object) -> str:
    """``name`` without the characters Slack or Teams read as a link, a mention or the end of
    the code span it is put in. The page shows it in full."""
    return re.sub(r"[^\w .:/@+-]", "?", str(name))[:200]


def _same_user(a: str, b: str) -> bool:
    """Names compared as people read them: spaces trimmed, NFKC, case folded."""
    return bool(_norm(a)) and _norm(a) == _norm(b)


def _listed(name: str) -> str:
    """The form a name is matched in against ``approvers``: any letter case, but never another
    name that only looks alike (:func:`_norm`, which refuses, joins those on purpose)."""
    name = name.strip()
    if any(len(n := unicodedata.normalize("NFC", c)) == 1 and n != c for c in name):
        return name  # NFC turns the Kelvin sign into K: such a name matches only itself
    nfc = unicodedata.normalize("NFC", name)
    return unicodedata.normalize("NFC", nfc.lower())


def _left(entry: dict[str, Any]) -> float:
    return max(0.0, float(entry["until"]) - time.monotonic())


def _norm(name: str) -> str:
    return unicodedata.normalize("NFKC", name.strip()).casefold()


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _identity(spec: dict[str, Any]) -> tuple[tuple[str, bytes] | None, Any]:
    """``identity`` config: ``{header, secret}`` (an SSO proxy in front sends the user in
    ``header`` and proves itself with ``secret`` in X-Agentsec-Proxy-Secret) or
    ``{proxy_jwt: {...}}`` (the proxy's signed assertion, as the gateway's identity.proxy_jwt)."""
    if set(spec) == {"header", "secret"}:
        header, ref = spec["header"], spec["secret"]
        if not isinstance(header, str) or not header or not isinstance(ref, str):
            raise ValueError("identity.header and identity.secret must be strings")
        kind, _, name = ref.partition(":")
        if kind == "env":
            secret = os.environ.get(name, "")
        elif kind == "file":
            with open(name, encoding="utf-8") as fh:
                secret = fh.read()
        else:
            raise ValueError("identity.secret must be 'env:NAME' or 'file:/path'")
        if len(secret.strip()) < 32:
            raise ValueError("identity.secret must be at least 32 random characters")
        return (header, secret.strip().encode()), None
    if set(spec) == {"proxy_jwt"}:
        from agentsec.gateway.config import _proxy_jwt
        from agentsec.gateway.proxy_jwt import ProxyJwtSettings, ProxyJwtVerifier

        raw = spec["proxy_jwt"]
        if not isinstance(raw, ProxyJwtSettings | dict):
            raise ValueError("identity.proxy_jwt must be a mapping")
        # The gateway's checks: leeway cap, https jwks_url, asymmetric algorithms.
        settings = raw if isinstance(raw, ProxyJwtSettings) else _proxy_jwt(raw)
        return None, ProxyJwtVerifier(settings)
    raise ValueError("identity must be {header, secret} or {proxy_jwt: {...}}")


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
    class Handler(DeadlineHandler):
        timeout = 10  # per read and (DeadlineHandler) per request: a stall frees its slot

        def _token(self) -> str | None:
            parts = self.path.split("?", 1)[0].split("/")
            return parts[2] if len(parts) == 3 and parts[1] == "approval" else None

        def _send(self, status: int, text: str, close: bool = False) -> None:
            data = text.encode()
            self.send_response(status)
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'none'; style-src {_STYLE_CSP}; form-action 'self'",
            )
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802 - http.server API
            self._deadline.cancel()  # the request is in
            token = self._token()
            page = approver._landing(token) if token else None
            self._send(200, page) if page else self._send(404, "unknown or answered request")

        def do_POST(self) -> None:  # noqa: N802 - http.server API
            token = self._token()
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if token is None or not 0 <= length <= _MAX_FORM or conflicting_framing(self.headers):
                self._send(400, "bad request", close=True)
                try:
                    self.wfile.flush()
                except OSError:
                    return
                drain_unread(
                    self.request, self.headers, max_s=min(DRAIN_S, self.timeout or DRAIN_S)
                )
                return
            try:
                raw = self.rfile.read(length)
                self._deadline.cancel()  # the request is in
            except OSError:  # the socket timeout on a stalled body: drop the client
                self.close_connection = True
                return
            form = parse_qs(raw.decode("latin-1"))
            answer = (form.get("answer") or [""])[0]
            if not approver._from_our_page(self.headers):
                self._send(403, "answer from the approval page itself")
                return
            who, ok = approver._who(self.headers)
            if not ok:  # neither the arguments nor an answer without a proven approver
                self._send(403, "sign in through your SSO proxy to answer")
                return
            if not approver._may_answer(who):
                self._send(403, "you are not one of the approvers")
                return
            if answer == "view":
                # Arguments only on a POST: link-preview fetchers only GET.
                page = approver._page(token)
                self._send(200, page) if page else self._send(404, "unknown or answered request")
                return
            ok_answer = answer in ("approve", "deny")
            recorded = approver._answer(token, answer, who) if ok_answer else None
            if recorded is None:
                self._send(404, "unknown or answered request")
                return
            if recorded == "self-approval":
                self._send(200, "You cannot approve your own request: recorded as deny.")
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
