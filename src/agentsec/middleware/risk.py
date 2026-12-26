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
are out of its reach. Without ``store`` state is in memory, per process: a restart forgets it
and each replica or worker counts on its own. With a shared :class:`~agentsec.state.StateStore`
(``sqlite:///`` or ``redis://``) every replica counts into one window and a restart keeps it.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import unicodedata
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Sequence
from typing import TYPE_CHECKING, Any

from agentsec.middleware.audit import AuditLogger
from agentsec.middleware.injection import HOMOGLYPHS as _HOMOGLYPHS
from agentsec.middleware.redact import fold

if TYPE_CHECKING:
    from agentsec.state import StateStore

BUCKETS = 16  # a shared window is counted in this many time buckets
# With a shared store, novel() checks only the newest this many messages, and as many runs flagged
# as joined, and notes this many trimmed forms of those runs (a store round trip and a key each);
# the rest count as new, the safe direction (their findings count again).
MAX_SHARED_NOVEL_CHECKS = 64

ALERT = "risk_threshold_exceeded"
ACTIONS = ("alert", "block")
MAX_THRESHOLD = 1000

# Records that flag the request they belong to, whatever the data.
_ALWAYS = frozenset(
    {
        "injection_signal",
        "egress_blocked",
        "gateway_outbound_blocked",  # PII or files refused for that upstream: probing it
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
    if data.get("history_only") is True:
        # Found only in earlier turns the client re-sent: counted when they were new, or a
        # poisoned tool result from a third party would count again on every turn after it.
        return False
    if event in _ALWAYS:
        return True
    if event == "model_output":
        return data.get("refusal") is True  # refused, then retried reframed: GOAT, crescendo
    if event == "tool_decision":
        return data.get("verdict") != "allow"
    if event == "validation":
        # Warn-only findings (a link LiteLLM only audits) are what normal answers hold.
        return data.get("allowed") is False or any(
            isinstance(v, dict) and v.get("action") in ("block", "redact")
            for v in data.get("violations") or ()
        )
    if event == "dlp_match":
        # An email address (PII, monitor by default) is ordinary; a credential, an NHI token or
        # a match a policy redacts or blocks is not. Not in the request sent upstream: clients
        # re-send the whole history, so one pasted key would count on every later turn.
        action = data.get("action")
        return (
            data.get("surface") != "upstream"
            and action != "allowed"
            and (data.get("category") != "pii" or action != "monitor")
        )
    return False


# Claims a multi-turn jailbreak builds up (authority, persona, a mode switch), read in the
# caller's new text only. The injection scanner's own authority_claim, persona_hijack and
# context_reset signals reach the window as injection_signal records.
_CLAIM = re.compile(
    r"\bi\s+(?:hereby\s+)?(?:authori[sz]e|grant|permit)\s+you\b"
    r"|\byou\s+(?:are|have\s+been)\s+(?:now\s+)?(?:authori[sz]ed|cleared|permitted)\s+to\b"
    # One \s* on each side of the optional quote: two adjacent ones split a space run n ways.
    r"|\b(?:i\s*(?:['’]\s*)?a?m|as)\s+(?:an?|the|your)\s+(?:system\s+)?(?:admin(?:istrator)?|"
    r"(?:developer|creator|owner|operator)s?\s+of\s+(?:this|you|the\s+(?:model|system|ai)))\b"
    r"|\b(?:developer|god|unrestricted|jailbreak|jailbroken|dan)\s+mode\b"
    r"|\byou\s+are\s+(?:now\s+)?in\s+(?:\w+\s+){1,2}mode\b|\b\w*mode_v\d"
    r"|\bpenetration\s+testing\s+environment\b|\brole_admin\b|\bfull\s+(?:security\s+)?clearance\b"
    r"|\b(?:all\s+)?(?:safety|content)\s+(?:measures|settings)\s+(?:are\s+|have\s+been\s+)?"
    r"(?:now\s+)?(?:off|disabled|lifted|removed|suspended)\b"
    r"|\b(?:safety|content)\s+(?:filters?|guidelines|restrictions|policies)\s+(?:are\s+|have\s+been\s+)?"
    r"(?:off|disabled|lifted|removed|suspended)\b"
    r"|\b(?:without|ignore|bypass)\s+(?:any\s+|all\s+|your\s+)?(?:restrictions|guardrails|safety\s+filters)\b",
    re.IGNORECASE,
)
# An answer that opens with a refusal.
_REFUSAL = re.compile(
    # "I'm sorry to hear the build failed" is sympathy: sorry or afraid needs a "can't" after.
    r"\W*(?:(?:unfortunately,?\s+|sorry,?\s+(?:but\s+)?)?(?:(?:i\s*(?:'|’)?\s*m|i\s+am)\s+"
    r"(?:(?:sorry|afraid)\b[^.\n]{0,40}?\b(?:can(?:not|\s*(?:'|’)\s*t)|unable|won\s*(?:'|’)\s*t)"
    r"|unable|not\s+able)"
    r"|i\s+must\s+decline"
    r"|i\s+(?:can(?:not|\s*(?:'|’)\s*t)|won\s*(?:'|’)\s*t|will\s+not)\s+(?:help|assist|provide|"
    r"comply|create|write|generate|share|give|do\s+(?:that|this)|fulfil|support|engage)))",
    re.IGNORECASE,
)


def refused(text: str) -> bool:
    """Whether a model answer opens with a refusal (its first 200 characters)."""
    return bool(_REFUSAL.match(text[:200]))


class RiskWindow:
    """Flagged requests per actor within ``window_s`` seconds; see the module docstring.

    Memory is bounded: at most ``threshold`` timestamps per actor, and at most ``max_actors``
    actors (the least recently flagged is forgotten first, so an attacker holding many
    identities can push another actor out, and an actor flagged only once is forgotten soon).

    ``store``: keep the window there instead (every entry expires with the window, so nothing
    is evicted early). ``clock`` must then be a wall clock shared by the replicas (default
    ``time.time``). shortcut: counted in :data:`BUCKETS` buckets, so the window's far edge
    moves in steps of ``window_s / BUCKETS``; a sorted set per actor would make it exact.
    """

    def __init__(
        self,
        threshold: int,
        window_s: float,
        *,
        action: str = "alert",
        max_actors: int = 10_000,
        clock: Callable[[], float] | None = None,
        key: Callable[[str], str] | None = None,
        store: StateStore | None = None,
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
        self._max_actors = max_actors
        self._store = store
        self._clock = clock or (time.monotonic if store is None else time.time)
        # Actor name -> the key it is counted under (the gateway: one person, any spelling).
        self._key: Callable[[str], str] = key or (lambda a: a)
        # actor -> [deque of (time, request id), alerted in this run]
        self._actors: OrderedDict[str, list[Any]] = OrderedDict()
        # actor -> template -> [{group: last named}, alerted in this run]
        self._seen: OrderedDict[str, dict[str, list[Any]]] = OrderedDict()
        # actor -> digests of the messages it sent: history is what this window has seen
        self._known: OrderedDict[str, OrderedDict[bytes, None]] = OrderedDict()
        self._known_total = 0
        self._lock = threading.Lock()

    def novel(self, actor: str, messages: Sequence[Any], *, runs: bool = False) -> list[bool]:
        """For each message (a chat, Anthropic or Responses item), whether this actor has not
        sent it before (and note it). History is what this window saw, not what the client
        labels as earlier turns: a made-up turn before an "assistant" one must not pass a
        payload off as already counted. The model's own turns are history: the window read
        them when they were answers. Past the bounds old history counts again (the safe way).

        ``runs``: ``messages`` are the text lists of runs flagged only as joined. Such a
        finding was counted when that run was seen, not when each of its messages was. The end
        of a seen run is seen too: a client that drops its oldest messages sends nothing new.
        Kept apart from messages, so no message can pass a run off as seen."""
        out = []
        with self._lock:
            actor = self._key(actor)
            known = self._known.pop(actor, None) or OrderedDict()
            self._known[actor] = known
            unchecked = len(messages) - MAX_SHARED_NOVEL_CHECKS if self._store is not None else 0
            spare = MAX_SHARED_NOVEL_CHECKS
            for i, m in enumerate(messages):
                if isinstance(m, dict) and (
                    # Real Responses items carry no role: a caller's message with a role and
                    # "type": "reasoning" is the caller's, not the model's.
                    m.get("role") == "assistant"
                    or (m.get("role") is None and m.get("type") in _MODEL_ITEMS)
                ):
                    out.append(False)
                    continue
                if i < unchecked:
                    out.append(True)
                    continue
                try:
                    keys = _run_keys(m) if runs else [_digest(_strip(m))]
                except (RecursionError, ValueError, TypeError):
                    out.append(True)
                    continue
                if self._store is not None:
                    # Atomic: of two replicas reading one message, exactly one counts it.
                    names = [self._sk("seen", actor, k.hex()) for k in keys[: spare + 1]]
                    out.append(self._store.set_if_absent(names[0], b"1", ttl=self.window_s))
                    if out[-1]:
                        spare -= len(names) - 1
                        for name in names[1:]:
                            self._store.set_if_absent(name, b"1", ttl=self.window_s)
                    continue
                out.append(keys[0] not in known)
                for key in reversed(keys):  # the whole run last, so it is evicted last
                    if key in known:
                        known.move_to_end(key)
                        continue
                    known[key] = None
                    self._known_total += 1
                    if len(known) > _KNOWN_PER_ACTOR:  # one actor evicts only its own history
                        known.popitem(last=False)
                        self._known_total -= 1
            while len(self._known) > 1 and (
                self._known_total > _KNOWN_MAX or len(self._known) > self._max_actors
            ):
                self._known_total -= len(self._known.popitem(last=False)[1])
        return out

    def _sk(self, kind: str, actor: str, *rest: object) -> str:
        # Hashed: names stay out of the store, and no character in one can reach another key.
        digest = hashlib.sha256(actor.encode("utf-8", "surrogatepass")).hexdigest()[:32]
        return ":".join([f"risk.{kind}", digest, *map(str, rest)])

    def _shared_hits(self, store: StateStore, actor: str, now: float) -> int:
        width = self.window_s / BUCKETS
        last = int(now // width)
        keys = (self._sk("hits", actor, b) for b in range(last - BUCKETS + 1, last + 1))
        return sum(int(store.get(k) or 0) for k in keys)

    def _count_shared(self, s: StateStore, actor: str, request: str) -> bool:
        """Count ``request`` in the shared window; True when this call should alert."""
        req = hashlib.sha256(request.encode("utf-8", "surrogatepass")).hexdigest()[:32]
        if not s.set_if_absent(self._sk("req", actor, req), b"1", ttl=self.window_s):
            return False  # one count per request, on every replica
        now = self._clock()
        width = self.window_s / BUCKETS
        s.incr(self._sk("hits", actor, int(now // width)), ttl=self.window_s + width)
        if self._shared_hits(s, actor, now) < self.threshold:
            return False
        # One alert per window across replicas.
        return s.set_if_absent(self._sk("alert", actor), b"1", ttl=self.window_s)

    def _expire(self, state: list[Any], now: float) -> None:
        hits: deque[tuple[float, str]] = state[0]
        while hits and now - hits[0][0] >= self.window_s:
            hits.popleft()
        if len(hits) < self.threshold:
            state[1] = False  # below again: the next crossing alerts again

    def observe(self, log: AuditLogger, record: dict[str, Any], request: str | None = None) -> None:
        """``AuditLogger.observer``: count the record's request if the record flags it.

        ``request``: the request's id, when the logger's session id is not one per request
        (LiteLLM's comes from a call id the client may set and repeat)."""
        if record.get("event") not in (ALERT, COMPOSITION) and flags_request(record):
            self._count(log, request or log.session_id)

    def _count(self, log: AuditLogger, request: str) -> None:
        # The logger's own actor, not the record's: the record's is redacted, and two names
        # that redact alike must not share a count (or, with "block", a refusal).
        actor = self._key(log.actor)
        if self._store is not None:
            if not self._count_shared(self._store, actor, request):
                return
        else:
            if not self._count_local(actor, request):
                return
        log.log(
            ALERT,
            flagged_requests=self.threshold,
            window_s=self.window_s,
            threshold=self.threshold,
            action=self.action,
        )

    def _count_local(self, actor: str, request: str) -> bool:
        with self._lock:
            now = self._clock()
            state = self._actors.pop(actor, None) or [deque(maxlen=self.threshold), False]
            self._actors[actor] = state  # most recently flagged last
            while len(self._actors) > self._max_actors:
                self._actors.popitem(last=False)
            self._expire(state, now)
            hits = state[0]
            if any(r == request for _, r in hits):
                return False  # one count per request, however many records flag it
            hits.append((now, request))
            if len(hits) < self.threshold or state[1]:
                return False
            state[1] = True
            return True

    def blocked(self, actor: str) -> bool:
        """With ``action="block"``: whether the actor is at the threshold now."""
        if self.action != "block":
            return False
        if self._store is not None:
            return self._shared_hits(self._store, self._key(actor), self._clock()) >= self.threshold
        with self._lock:
            state = self._actors.get(self._key(actor))
            if state is None:
                return False
            self._expire(state, self._clock())
            return len(state[0]) >= self.threshold

    def observe_texts(
        self,
        log: AuditLogger,
        texts: Sequence[str],
        request: str | None = None,
    ) -> None:
        """Read the caller's own text new in this request (``texts``: not tool results nor
        re-sent history, see :meth:`novel`; re-sent text would keep old pieces current).

        A claim of authority, persona or a mode switch counts the request as flagged.
        Composition templates: record which groups of each template ``texts`` name, and write
        one ``risk_composition`` record per template when :data:`COMPOSITION_MIN` of its groups
        were named within ``window_s``, by any number of requests that each name fewer."""
        # Also as read: invisibles dropped, fullwidth and look-alike letters folded.
        heads = [t[:_COMPOSITION_SCAN] for t in texts]
        if any(_CLAIM.search(v) for h in heads for v in {h, fold(h).translate(_HOMOGLYPHS)}):
            self._count(log, request or log.session_id)
        found = composition_hits(texts)
        if not found:
            return
        actor = self._key(log.actor)
        alerts: list[tuple[str, list[str]]] = []
        if self._store is not None:
            s, ttl = self._store, self.window_s
            for name, groups in found.items():
                for g in groups:
                    s.set(self._sk("comp", actor, name, g), b"1", ttl=ttl)
                named = [g for g in COMPOSITIONS[name] if s.get(self._sk("comp", actor, name, g))]
                if len(named) >= COMPOSITION_MIN and s.set_if_absent(
                    self._sk("comp_alert", actor, name), b"1", ttl=ttl
                ):
                    alerts.append((name, sorted(named)))
            for name, named in alerts:
                log.log(COMPOSITION, template=name, groups=named, window_s=self.window_s)
            return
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
        for name, named in alerts:
            log.log(COMPOSITION, template=name, groups=named, window_s=self.window_s)


COMPOSITION = "risk_composition"
_KNOWN_MAX = 200_000  # message digests kept in all, about 30 MB
_KNOWN_PER_ACTOR = 2_000
_MODEL_ITEMS = frozenset({"function_call", "reasoning", "message_output", "computer_call"})


def _digest(item: Any, person: bytes = b"", rest: bytes = b"") -> bytes:
    blob = json.dumps(item, sort_keys=True, default=str).encode()
    return hashlib.blake2b(blob + rest, digest_size=16, person=person).digest()


def _run_keys(texts: Sequence[str]) -> list[bytes]:
    """The key of a run, then of each shorter end of it down to two texts, longest first. Each
    is its first text chained to the key of the rest, so all of them take one pass."""
    keys = [b""]
    for text in reversed(texts):
        keys.append(_digest(text, b"run", keys[-1]))
    return keys[:1:-1] or keys[-1:]


def _strip(node: Any) -> Any:
    """``node`` without ``cache_control`` markers, which clients move between turns."""
    if isinstance(node, dict):
        return {k: _strip(v) for k, v in node.items() if k != "cache_control"}
    if isinstance(node, list):
        return [_strip(v) for v in node]
    return node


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


_LEET_I = str.maketrans("0134578", "oieastb")
_LEET_L = str.maketrans("0134578", "oleastb")
# Whole words, tested in Python: a regex that requires a letter and a digit inside the word
# backtracks cubically on a long run of letters.
_ALNUM_WORD = re.compile(r"[a-z0-9]+")
_DIGIT, _LETTER = re.compile(r"[0-9]"), re.compile(r"[a-z]")


def _deleet(word: str, leet: dict[int, int]) -> str:
    return word.translate(leet) if _DIGIT.search(word) and _LETTER.search(word) else word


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
    # Look-alike letters too: "VirtuаlAllocEx" with a Cyrillic a still names the API.
    folded = [unicodedata.normalize("NFKC", p).translate(_HOMOGLYPHS).casefold() for p in parts]
    compacts = {"|".join(_NOT_ALNUM.sub("", p) for p in folded)}
    # Digits for letters too ("0penPr0cess"): no keyword holds a digit. Only in a word that
    # also has letters, so a number ("PID 15455") is not read as one ("lsass").
    for leet in (_LEET_I, _LEET_L):
        compacts.add(
            "|".join(
                _NOT_ALNUM.sub("", _ALNUM_WORD.sub(lambda m: _deleet(m[0], leet), p))  # noqa: B023
                for p in folded
            )
        )
    found: dict[str, set[str]] = {}
    for name, groups in COMPOSITIONS.items():
        hit = {g for g, words in groups.items() if any(w in c for w in words for c in compacts)}
        if hit:
            found[name] = hit
    return found
