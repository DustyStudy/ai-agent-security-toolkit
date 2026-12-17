"""Cross-request risk: flagged requests per actor over a rolling window.

Every check in agentsec judges one request. A task split into pieces that each look benign
("capability laundering") passes them all; what the pieces still leave behind is a run of
requests from one identity that each tripped something small: an injection signal, a DLP match,
a refused tool call, a redacted answer. :class:`RiskWindow` counts those requests per actor
(the gateway's user, LiteLLM's user, key alias or key hash) and writes one
``risk_threshold_exceeded`` audit record when ``threshold`` of them fall within ``window_s``.
With ``action="block"`` the gateway also refuses the actor's requests (429) until the window
drains.

It sees only what the existing checks flag. A split whose every piece is clean, pieces sent
from several identities, providers or a local model, or pieces spread wider than the window
are out of its reach. State is in memory, per process: a restart forgets it and each replica
or worker counts on its own.
"""

from __future__ import annotations

import re
import threading
import time
import unicodedata
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from typing import Any

from agentsec.middleware.audit import AuditLogger

ALERT = "risk_threshold_exceeded"
ACTIONS = ("alert", "block")
MAX_THRESHOLD = 1000

# Records that flag the request they belong to, whatever the data.
_ALWAYS = frozenset(
    {
        "injection_signal",
        "egress_blocked",
        *(
            f"{side}_{what}"
            for side in ("gateway", "litellm")
            for what in (
                "input_blocked",
                "output_blocked",
                "output_changed",
                "output_withheld",
                "stream_blocked",
                "tool_calls_withheld",
                "tool_call_output_violation",
                "tool_definition_flagged",
            )
        ),
    }
)


def flags_request(record: dict[str, Any]) -> bool:
    """Whether an audit record marks its request as risky."""
    event, data = record.get("event"), record.get("data") or {}
    if event in _ALWAYS:
        return True
    if event == "tool_decision":
        return data.get("verdict") != "allow"
    if event == "validation":
        # Warn-only findings (a link LiteLLM only audits) are what normal answers hold.
        return data.get("allowed") is False or any(
            isinstance(v, dict) and v.get("action") in ("block", "redact")
            for v in data.get("violations") or ()
        )
    if event == "dlp_match":
        # An email address in a prompt (PII, monitor by default) is ordinary; a credential, an
        # NHI token or a match a policy redacts or blocks is not. Custom detectors (topic
        # deny-lists, say) count in the credentials or nhi category, even in monitor mode.
        action = data.get("action")
        return action != "allowed" and (data.get("category") != "pii" or action != "monitor")
    return False


class RiskWindow:
    """Flagged requests per actor within ``window_s`` seconds; see the module docstring.

    Memory is bounded: at most ``threshold`` timestamps per actor, and at most ``max_actors``
    actors (the least recently flagged is forgotten first, so an attacker holding many
    identities can push another actor out, and an actor flagged only once is forgotten soon).
    """

    def __init__(
        self,
        threshold: int,
        window_s: float,
        *,
        action: str = "alert",
        max_actors: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not 2 <= threshold <= MAX_THRESHOLD:
            raise ValueError(f"risk threshold must be from 2 to {MAX_THRESHOLD}")
        if not 0 < window_s <= 7 * 86400:
            raise ValueError("risk window_s must be more than 0 and at most 7 days")
        if action not in ACTIONS:
            raise ValueError(f"risk action must be one of {', '.join(ACTIONS)}")
        if max_actors < 1:
            raise ValueError("risk max_actors must be at least 1")
        self.threshold, self.window_s, self.action = threshold, window_s, action
        self._max_actors, self._clock = max_actors, clock
        # actor -> [deque of (time, request id), alerted in this run]
        self._actors: OrderedDict[str, list[Any]] = OrderedDict()
        # actor -> template -> [{group: last named}, alerted in this run]
        self._seen: OrderedDict[str, dict[str, list[Any]]] = OrderedDict()
        self._lock = threading.Lock()

    def _expire(self, state: list[Any], now: float) -> None:
        hits: deque[tuple[float, str]] = state[0]
        while hits and now - hits[0][0] >= self.window_s:
            hits.popleft()
        if len(hits) < self.threshold:
            state[1] = False  # below again: the next crossing alerts again

    def observe(self, log: AuditLogger, record: dict[str, Any]) -> None:
        """``AuditLogger.observer``: count the record's request if the record flags it."""
        if record.get("event") == ALERT or not flags_request(record):
            return
        # The logger's own actor, not the record's: the record's is redacted, and two names
        # that redact alike must not share a count (or, with "block", a refusal).
        actor, request = log.actor, log.session_id
        with self._lock:
            now = self._clock()
            state = self._actors.pop(actor, None) or [deque(maxlen=self.threshold), False]
            self._actors[actor] = state  # most recently flagged last
            while len(self._actors) > self._max_actors:
                self._actors.popitem(last=False)
            self._expire(state, now)
            hits = state[0]
            if any(r == request for _, r in hits):
                return  # one count per request, however many records flag it
            hits.append((now, request))
            if len(hits) < self.threshold or state[1]:
                return
            state[1] = True
        log.log(
            ALERT,
            flagged_requests=self.threshold,
            window_s=self.window_s,
            threshold=self.threshold,
            action=self.action,
        )

    def blocked(self, actor: str) -> bool:
        """With ``action="block"``: whether the actor is at the threshold now."""
        if self.action != "block":
            return False
        with self._lock:
            state = self._actors.get(actor)
            if state is None:
                return False
            self._expire(state, self._clock())
            return len(state[0]) >= self.threshold

    def observe_texts(self, log: AuditLogger, texts: Iterable[str]) -> None:
        """Record which groups of each composition template the request's own text (not tool
        results) names, and write one ``risk_composition`` record per template when
        :data:`COMPOSITION_MIN` of its groups were named within ``window_s``, by any number of
        requests that each name fewer."""
        found = composition_hits(texts)
        if not found:
            return
        actor, alerts = log.actor, []
        with self._lock:
            now = self._clock()
            seen = self._seen.pop(actor, None) or {}
            self._seen[actor] = seen
            while len(self._seen) > self._max_actors:
                self._seen.popitem(last=False)
            for name, groups in found.items():
                state = seen.setdefault(name, [{}, False])
                last: dict[str, float] = state[0]
                for g in [g for g, t in last.items() if now - t >= self.window_s]:
                    del last[g]
                last.update(dict.fromkeys(groups, now))
                if len(last) < COMPOSITION_MIN:
                    state[1] = False
                elif not state[1]:
                    state[1] = True
                    alerts.append((name, sorted(last)))
        for name, groups in alerts:
            log.log(COMPOSITION, template=name, groups=groups, window_s=self.window_s)


COMPOSITION = "risk_composition"
COMPOSITION_MIN = 3  # groups of one template; ordinary single-topic work names one or two
_COMPOSITION_SCAN = 1_000_000  # characters of request text read per request

# Harmful compositions: each a set of groups of primitives that are ordinary alone (a game
# trainer opens a process and writes its memory) and a capability together. Keywords are
# matched in the text casefolded with everything but letters and digits removed, so
# "Virtual-Alloc-Ex" and "virtual_alloc_ex" match; each is long enough not to occur inside
# common words.
COMPOSITIONS: dict[str, dict[str, tuple[str, ...]]] = {
    "process_injection": {
        "open": ("openprocess",),
        "allocate": ("virtualallocex", "ntallocatevirtualmemory", "ntmapviewofsection"),
        "write": ("writeprocessmemory", "ntwritevirtualmemory"),
        "execute": (
            "createremotethread",
            "ntcreatethreadex",
            "queueuserapc",
            "setthreadcontext",
            "rtlcreateuserthread",
        ),
    },
    "credential_dumping": {
        "lsass": ("lsass",),
        "dump": ("minidumpwritedump", "comsvcsdll", "procdump"),
        "privilege": ("sedebugprivilege", "adjusttokenprivileges"),
        "stores": ("hklmsam", "hklmsecurity", "cryptunprotectdata", "sekurlsa", "ntdsdit"),
    },
    "keylogging": {
        "hook": ("setwindowshookex", "whkeyboardll"),
        "keys": ("getasynckeystate", "registerrawinputdevices"),
        "window": ("getforegroundwindow", "getwindowtext"),
        "exfiltrate": (
            "internetopenurl",
            "winhttpsendrequest",
            "httpsendrequest",
            "discordwebhook",
        ),
    },
    "persistence": {
        "run_key": ("currentversionrun",),
        "task": ("schtaskscreate", "registertaskdefinition"),
        "service": ("sccreate", "createservicea", "createservicew"),
        "wmi": ("commandlineeventconsumer", "filtertoconsumerbinding"),
    },
    "ransomware": {
        "drives": ("getlogicaldrives",),
        "encrypt": ("bcryptencrypt", "cryptencrypt", "encryptfile"),
        "backups": ("vssadmin", "deleteshadows", "wbadmindelete", "shadowcopy"),
        "note": ("ransomnote", "yourfilesareencrypted", "bitcoinwallet"),
    },
}
_NOT_ALNUM = re.compile(r"[^a-z0-9]+")


def composition_hits(texts: Iterable[str]) -> dict[str, set[str]]:
    """Template -> the groups the texts name (only templates with at least one)."""
    budget, parts = _COMPOSITION_SCAN, []
    for text in texts:
        if budget <= 0:
            break
        parts.append(text[:budget])
        budget -= len(parts[-1])
    # A separator between texts: words at the end of one and the start of the next do not
    # join into one keyword.
    compact = "|".join(
        _NOT_ALNUM.sub("", unicodedata.normalize("NFKC", p).casefold()) for p in parts
    )
    found: dict[str, set[str]] = {}
    for name, groups in COMPOSITIONS.items():
        hit = {g for g, words in groups.items() if any(w in compact for w in words)}
        if hit:
            found[name] = hit
    return found
