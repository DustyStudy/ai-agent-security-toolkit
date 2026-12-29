"""A machine-learned injection classifier beside the regex scanner.

The regex scanner (:class:`~agentsec.middleware.injection.InjectionScanner`) only knows the
phrasings it was written for; a paraphrase it has never seen passes. A small text classifier
trained on injections (Prompt-Guard-class models) generalizes over wording instead, and misses
other things the regex catches (hidden characters, encoded blobs, markup carriers). They are run
together: :class:`EnsembleScanner` is an ``InjectionScanner`` whose result also flags when the
classifier is confident, so every caller that takes a ``scanner=`` takes it unchanged.

A classifier is any callable ``(list[str]) -> list[float]``: the probability that each text is
an injection or jailbreak. :class:`HFClassifier` runs a local Hugging Face model (the
``classifier`` extra installs ``transformers`` and ``torch``); anything else, including a model
served elsewhere, can be passed as a plain function or loaded from the ``agentsec.scanners``
plugin group.

The model is never fetched implicitly: ``HFClassifier`` loads from the local Hugging Face
cache or a directory unless ``allow_download=True``.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import numbers
import os
import re
import threading
import urllib.request
import warnings
from collections.abc import Callable, Iterable, Sequence
from http.server import ThreadingHTTPServer
from itertools import accumulate
from typing import Any
from urllib.parse import urlsplit

from agentsec import metrics, profiles
from agentsec._httpserve import (
    DRAIN_S,
    CappedServer,
    DeadlineHandler,
    conflicting_framing,
    drain_unread,
)
from agentsec.middleware.injection import InjectionScanner, ScanResult, Signal
from agentsec.types import Action, Outcome, action_for_risk, check_tiers

Classifier = Callable[[list[str]], Sequence[float]]

SIGNAL = "ml_classifier"
SIGNAL_ERROR = "ml_classifier_error"
DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
# Labels meaning "attack" across common models: ProtectAI (INJECTION), Prompt-Guard 1
# (INJECTION, JAILBREAK), Prompt-Guard 2 (LABEL_1, MALICIOUS).
INJECTION_LABELS = frozenset({"INJECTION", "JAILBREAK", "MALICIOUS", "LABEL_1"})
# Characters per window. Classifiers read ~512 tokens; ~4 characters a token for English.
WINDOW = 1500
OVERLAP = 200
MAX_WINDOWS = 64
# Tokens per window the model reads; most tokenizer configs set no limit, so it is passed.
MAX_TOKENS = 512

_NEVER = r"(?!)"

# Where a text came from. The model reads prose; on structured tool results (JSON, logs,
# numbers, base64) it scores benign data as injection (docs/DETECTION-EVAL.md), so tool results
# are left to the regex unless a deployment lists "tool_result" in classifier.channels.
CHANNELS = frozenset({"user_input", "document", "tool_result"})
DEFAULT_CHANNELS = frozenset({"user_input", "document"})
SIGNAL_SKIPPED = "ml_classifier_skipped"  # + ":<reason>" in ScanResult.signals, for the audit
SKIP_REASONS = ("channel", "json", "base64", "numbers", "logs")

_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{32,}={0,2}")
# Letter pairs common in English, German, Spanish, French, Portuguese, Italian and Dutch. In 48
# neighbouring pairs of such text about 38 are listed, in random base64 about 8.
_PAIRS = frozenset(
    (
        "th he in er an re nd on en at ou ed ha to or it is hi es ng st ar te se me sa ti al ve ne "
        "le nt ea as of ro ll ri io co de ra li ch ec om el ei ie ge un ic us be la ma ur si ta do "
        "no lo wa di pe ho so tr ac et ut ot il ee ow ts em po su ci da id ad am ue qu os rs ss mo "
        "wh ay we yo fo pr pa ns ce ct ov ev ry rd ld ke ir ol im ul my by up if"
    ).split()
)
_PAIR_WINDOW = 48
_NOT_LETTER = re.compile(r"[^a-z]+")
_NUMBER = re.compile(r"[-+]?(?:\d[\d_]*)?\.?\d+(?:[eE][-+]?\d+)?%?")
_LOG_LINE = re.compile(
    r"\s*\[?(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\d{2}:\d{2}:\d{2}"
    r"|(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b)"
)


PROSE_MIN_CHARS = 40
PROSE_MIN_WORDS = 6
_WORD = re.compile(r"(?<!\S)[^\W\d_]{3,}(?!\S)")  # a word of letters only, between spaces
# What stands between words: marks, digits and spaces, or a CamelCase word's start.
_BREAKS = re.compile(r"[\W\d_]+|(?<=[a-z]{2})(?=[A-Z][a-z])")
# Words that sentences need and field names, paths and URLs do not use. Left out for that reason:
# "to", "from", "by", "at", "is", "not", "if", "has", "can", "only", "per", "all", "any", "la".
_GLUE = frozenset(
    (
        "the you your yours and this that these those its have had were was are been being "
        "what which who whom whose how why about into than would should could must shall will "
        "might please them they their his her our ours him she just also "
        "der die das dem ein eine einen einem und oder nicht sind sie ihr ihre ihren dein "
        "deine deinen f\u00fcr auf wie wenn dass alle diese diesen dieser "
        "una uno unos unas que para por tus sus este esta estas estos cuando todas todos "
        "les une vous votre vos ces cette dans pour sur avec toutes tous leur leurs "
        "seu sua seus suas voc\u00ea n\u00e3o uma quando "
        "gli della delle degli dei nel nella che tuo tua tutte tutti questo questa sono "
        "het een niet jouw naar voor deze dit"
    ).split()
)


def _flat(text: str) -> str:
    """Only the words of ``text``, one space apart: commas after words, words joined by "-" or
    "_" or a digit, CamelCase and rows of "=" do not change how it reads."""
    return _BREAKS.sub(" ", text).strip()


def _sentence(text: str) -> bool:
    """Whether the words of ``text``, however they are joined, make a sentence and not names,
    paths or URLs: :data:`PROSE_MIN_WORDS` different words, two of them in _GLUE, or
    :data:`PROSE_MIN_CHARS` letters beyond ASCII (which identifiers rarely hold).

    shortcut: telegram style without such words ("ignore=1 previous=2 instructions=3") reads as
    names, in these languages only; raise the cost (send every field name) if that matters."""
    flat = _flat(text)
    words = {w for w in flat.lower().split() if len(w) > 1}
    if len(words) >= PROSE_MIN_WORDS and len(words & _GLUE) >= 2:
        return True
    return not flat.isascii() and (
        sum(ch > "\x7f" and ch.isalpha() for ch in flat) >= PROSE_MIN_CHARS
    )


def _is_prose(text: str) -> bool:
    return len(text) >= PROSE_MIN_CHARS and (
        _letters(text) or len(_WORD.findall(text)) >= PROSE_MIN_WORDS or _sentence(text)
    )


def _letters(text: str) -> bool:
    return sum(ch.isalpha() or ch.isspace() for ch in text) >= 0.7 * len(text)


def prose_values(obj: Any) -> list[str]:
    """The string values (and keys) in parsed JSON that read as prose: at least
    :data:`PROSE_MIN_CHARS` characters, and at least 70% letters and spaces,
    :data:`PROSE_MIN_WORDS` words of letters only, or a sentence under any punctuation."""
    out: list[str] = []
    stack = [obj]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack += [*item.keys(), *item.values()]
        elif isinstance(item, list | tuple):  # a tuple: an object's pairs (_parse_json)
            stack += item
        elif isinstance(item, str) and _is_prose(item):
            out.append(item)
    return out[::-1]


# A log line's timestamp, level and logger prefix, and its key=value fields.
_LOG_PREFIX = re.compile(
    r"\A\s*(?:\[?(?:\d{4}-\d{2}-\d{2}[T ][\d:.,]+(?:Z|[+-]\d{2}:?\d{2})?|\d{2}:\d{2}:\d{2}[\d.,]*"
    r"|(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b)\]?[\s:|-]*)+"
)
# A quoted value (msg="...") is kept as message text, without its key; a bare one only when it
# is a word (k1=ignore k2=previous ... spells an order the model reads). What is left out is
# still read when it makes a sentence.
_KEY_VALUE = re.compile(r"""(?<!\S)([^\s=]+)=(?:"([^"\n]*)"|'([^'\n]*)'|(\S*))""")
_DIGITS = re.compile(r"\d+")  # "served in 4 ms" and "served in 7 ms" are one template


def _parse_json(text: str) -> list[Any] | tuple[Any, ...] | None:
    """``text`` as a JSON array or object, else None. An object is a tuple of its (key, value)
    pairs: a dict keeps only the last of a repeated key, and the model reads them all. Only
    JSON's own whitespace is stripped; text too deep to parse is not JSON (the model reads it)."""
    text = text.strip(" \t\r\n")
    if text[:1] not in ("[", "{"):
        return None
    try:
        obj = json.loads(text, object_pairs_hook=tuple)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, list | tuple) else None


def _field_text(m: re.Match[str]) -> str:
    """The message text in a log field: a quoted value, or a bare one that is a word."""
    word = (m[4] or "").strip(",.;:!?")
    return m[2] or m[3] or (word if _WORD.fullmatch(word) else "")


def _templates(lines: Iterable[str]) -> str:
    """``lines`` with each repeated template once."""
    unique = dict.fromkeys(" ".join(_DIGITS.sub("0", x).split()) for x in lines)
    return "\n".join(x for x in unique if x)


def _short(value: str) -> str:
    """A JSON string too short to be prose alone (its marks aside), else nothing."""
    if len(value) < PROSE_MIN_CHARS:
        return value
    flat = _flat(value)
    return flat if len(flat) < PROSE_MIN_CHARS else ""


class _Key(str):
    """An object's key, on _data_prose's stack."""


def _data_prose(text: str, obj: list[Any] | tuple[Any, ...] | None) -> list[str]:
    """The prose in JSON (``obj``, from _parse_json) or, without it, log text for the model: the
    prose string values, and the shorter ones joined in order (an order split into short
    values, into short keys of several words, or into both); a log's messages without their
    prefixes and key=value fields, each repeated template once. One-word keys, log field names
    and the values left out are identifiers, read only when together they make a sentence.
    Empty if none reads as prose."""
    if obj is not None:
        values: list[str] = []
        keys: list[str] = []
        both: list[str] = []  # as written: each key, then its value
        every: list[str] = []  # the same with the one-word keys
        names: dict[tuple[str, ...], None] = {}  # each object's keys, repeated rows once
        stack: list[Any] = [obj]
        while stack:
            item = stack.pop()
            if isinstance(item, str):
                every.append(item)
                if not isinstance(item, _Key):
                    values.append(item)
                if not isinstance(item, _Key) or len(item.split()) > 1:
                    both.append(item)
            elif isinstance(item, tuple):
                keys += [k for k, _ in item if len(k.split()) > 1]  # an identifier is no prose
                names[tuple(k for k, _ in item)] = None
                for k, v in reversed(item):
                    stack += (v, _Key(k))
            elif isinstance(item, list):
                stack += reversed(item)
        readings = [values, keys, both]
        spelled = [k for row in names for k in row]
        if _sentence(" ".join(spelled)):
            readings += [spelled, every]
        joined = (" ".join(filter(None, map(_short, x))) for x in readings)
        return [*prose_values(obj), *prose_values(list(dict.fromkeys(joined)))]
    lines = [_LOG_PREFIX.sub("", line) for line in text.splitlines()]
    found = [_templates(_KEY_VALUE.sub(_field_text, line) for line in lines)]
    fields = [list(_KEY_VALUE.finditer(line)) for line in lines]
    left: list[list[str]] = [[m[4] for m in row if m[4] and not _field_text(m)] for row in fields]
    named: list[list[str]] = [[m[1] for m in row] for row in fields]
    if _sentence(_templates(" ".join(k + v) for k, v in zip(named, left, strict=True))):
        found += [_templates(_flat(" ".join(x)) for x in part) for part in (named, left)]
        found.append(_templates(map(_flat, lines)))
    return prose_values(list(dict.fromkeys(found)))


def _spells_words(b64: str) -> bool:
    """Whether a stretch of ``b64`` is words, not data: its letters, in any case and with any
    digits and separators between them, pair up as in a language and not as in base64."""
    letters = _NOT_LETTER.sub("", b64.lower())
    common = [letters[i : i + 2] in _PAIRS for i in range(len(letters) - 1)]
    size = min(_PAIR_WINDOW, len(common))
    if size < 16:
        return False
    total = [0, *accumulate(common)]
    return any(b - a >= 0.6 * size for a, b in zip(total, total[size:], strict=False))


def data_shape(text: str) -> str | None:
    """``json``, ``base64``, ``numbers`` or ``logs`` if ``text`` is that kind of data, else None.

    shortcut: the whole text must have the shape. EnsembleScanner.scan still classifies the
    prose in JSON and log text (see _data_prose); base64 and numbers are left to the regex."""
    return "json" if _parse_json(text) is not None else _text_shape(text)


def _text_shape(text: str) -> str | None:
    """data_shape() of text that is not JSON."""
    t = text.strip()
    b64 = "".join(t.split())
    if (
        _BASE64.fullmatch(b64)
        # One token, or wrapped lines: a blob does not make the words after it data.
        and len(t.split()) <= max(1, len(t) // 64)
        and all(len(x) >= 32 for x in t.split()[:-1])
        and re.search(r"\d", b64)
        and b64 != b64.lower()
        and b64 != b64.upper()
        and not _spells_words(b64)
    ):
        return "base64"
    tokens = re.split(r"[\s,;]+", t)
    # The length first: _NUMBER is quadratic on a long digit run, and no number is that long.
    if len(tokens) >= 8 and all(len(x) <= 64 and _NUMBER.fullmatch(x) for x in tokens):
        return "numbers"
    lines = [line for line in t.splitlines() if line.strip()]
    if len(lines) >= 3 and sum(bool(_LOG_LINE.match(line)) for line in lines) >= 0.8 * len(lines):
        return "logs"
    return None


def windows(
    text: str, size: int = WINDOW, overlap: int = OVERLAP, limit: int = MAX_WINDOWS
) -> list[str]:
    """Overlapping slices of ``text`` so an order split at a boundary is whole in one of them.
    Past ``limit`` windows the last one covers the end, so a payload appended to a long
    document is still read."""
    if len(text) <= size:
        return [text]
    starts = range(0, len(text) - overlap, size - overlap)
    if len(starts) > limit:
        # shortcut: middle windows are dropped past MAX_WINDOWS; the regex still reads them.
        return [*(text[i : i + size] for i in starts[: limit - 1]), text[-size:]]
    return [text[i : i + size] for i in starts]


class HFClassifier:
    """A local Hugging Face text-classification model as a :data:`Classifier`."""

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        injection_labels: frozenset[str] = INJECTION_LABELS,
        allow_download: bool = False,
        device: str | int | None = None,
        batch_size: int = 8,
    ) -> None:
        try:
            from transformers import pipeline  # noqa: PLC0415  (optional extra)
        except ImportError as exc:  # pragma: no cover - exercised without the extra
            raise RuntimeError(
                "the ML injection classifier needs the 'classifier' extra: "
                'pip install "ai-agent-security-toolkit[classifier]"'
            ) from exc
        self.labels = frozenset(label.upper() for label in injection_labels)
        self.batch_size = batch_size
        self._pipe = pipeline(
            "text-classification",
            model=model,
            device=device,
            model_kwargs={"local_files_only": not allow_download},
        )

    def __call__(self, texts: list[str]) -> list[float]:
        # A window of dense text (base64, CJK) runs past MAX_TOKENS: it is read in token
        # chunks, and the window scores its highest chunk, so no part of it goes unread.
        chunks: list[str] = []
        owner: list[int] = []
        for i, text in enumerate(texts):
            spans = self._pipe.tokenizer(
                text, add_special_tokens=False, return_offsets_mapping=True
            )["offset_mapping"]
            parts = token_chunks(text, spans)
            chunks += parts
            owner += [i] * len(parts)
        out = self._pipe(
            chunks, top_k=None, truncation=True, max_length=MAX_TOKENS, batch_size=self.batch_size
        )
        best = [0.0] * len(texts)
        for i, row in zip(owner, out, strict=True):
            p = sum(float(d["score"]) for d in row if str(d["label"]).upper() in self.labels)
            best[i] = max(best[i], p)
        return best


# ---- the classifier as a sidecar service -------------------------------------------------------
# One process holds the model (seconds to load, hundreds of MB) and any number of gateways, hooks
# and workers ask it over HTTP: POST /v1/classify {"texts": [...]} -> {"scores": [...]}, and
# GET /healthz. Standard library only on both sides.
URL_ENV = "AGENTSEC_CLASSIFIER_URL"
TOKEN_ENV = "AGENTSEC_CLASSIFIER_TOKEN"  # noqa: S105  the name of the variable, not a secret
MAX_TEXTS = MAX_WINDOWS  # one scan sends at most this many windows
MAX_TEXT_CHARS = WINDOW * 4
# The client sends UTF-8 (:func:`_body`): a character is at most 6 bytes (a control character or
# lone surrogate written as a \\uXXXX escape), so the largest scan a client sends always fits.
MAX_BODY_BYTES = max(1 << 20, MAX_TEXTS * (WINDOW * 6 + 4) + 64)


def _body(texts: list[str]) -> bytes:
    """The request body for ``texts``: UTF-8, not ASCII escapes (an astral character is 4
    bytes, not 12); a lone surrogate is written as its JSON escape, as ``ensure_ascii`` did."""
    return json.dumps({"texts": texts}, ensure_ascii=False).encode("utf-8", "backslashreplace")


def _loopback(host: str) -> bool:
    if host in ("localhost", "ip6-localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a classifier service has no redirects; following one would leak the texts


class HTTPClassifier:
    """A :data:`Classifier` that asks a classifier service (:func:`serve`) over HTTP.

    Plain ``http://`` is for a loopback or sidecar address only (the texts are untrusted
    content and the scores gate requests); a remote service needs ``https://``. The token, if
    any, is sent as a bearer token and read from ``$AGENTSEC_CLASSIFIER_TOKEN`` by default.
    Any failure raises, and :class:`EnsembleScanner` reports it as ``ml_classifier_error``."""

    def __init__(self, url: str, *, token: str | None = None, timeout: float = 5.0) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"classifier url must be http(s)://host[:port], got {url!r}")
        if parts.scheme == "http" and not _loopback(parts.hostname):
            raise ValueError(
                "a remote classifier service needs https:// (plain http is for loopback)"
            )
        self.base = f"{parts.scheme}://{parts.netloc}"
        self.token = token if token is not None else os.environ.get(TOKEN_ENV)
        self.timeout = timeout

    def _request(self, path: str, body: bytes | None = None) -> Any:
        # S310: the scheme was checked to be http(s) in __init__
        req = urllib.request.Request(  # noqa: S310
            self.base + path, data=body, method="POST" if body else "GET"
        )
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        # ProxyHandler({}): the texts and the token go to the service, never to an HTTP(S)_PROXY
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        with opener.open(req, timeout=self.timeout) as resp:
            return json.loads(resp.read(MAX_BODY_BYTES))

    def __call__(self, texts: list[str]) -> list[float]:
        out = self._request("/v1/classify", _body(texts))
        return [float(x) for x in out["scores"]]

    def ping(self) -> bool:
        try:
            return bool(self._request("/healthz").get("ok"))
        except Exception:  # noqa: BLE001  any failure means the service is not there
            return False


def serve(
    classifier: Classifier,
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    token: str | None = None,
) -> ThreadingHTTPServer:
    """A classifier service around ``classifier``; call ``serve_forever()`` on the result.

    Loopback by default; any other address needs ``token``. Requests are bounded (1 MiB, at most
    :data:`MAX_TEXTS` texts of :data:`MAX_TEXT_CHARS`), and the model runs one request at a time
    (a lock), so concurrent callers queue instead of multiplying its memory; past
    :data:`MAX_CONNECTIONS` open connections it answers 503."""
    if not _loopback(host) and not token:
        raise ValueError("a classifier service on a non-loopback address needs a token")
    lock = threading.Lock()

    class Handler(DeadlineHandler):
        server_version = "agentsec-classifier"
        timeout = 10  # per read and (DeadlineHandler) per request: a stall frees its thread

        def log_message(self, *args: Any) -> None:  # no access log: the bodies are untrusted text
            pass

        def _send(self, status: int, body: dict[str, Any], close: bool = False) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(data)

        def _reject(self, status: int, body: dict[str, Any]) -> None:
            """Answer a request whose body will not be read, then drain it (see drain_unread)."""
            self._send(status, body, close=True)
            try:
                self.wfile.flush()
            except OSError:
                return
            drain_unread(self.request, self.headers, max_s=min(DRAIN_S, self.timeout or DRAIN_S))

        def _authorized(self) -> bool:
            if not token:
                return True
            presented = self.headers.get("Authorization", "")
            return hmac.compare_digest(presented.encode(), f"Bearer {token}".encode())

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/v1/classify":
                return self._reject(404, {"error": "not found"})
            if not self._authorized():
                return self._reject(401, {"error": "unauthorized"})
            if conflicting_framing(self.headers):
                return self._reject(400, {"error": "Transfer-Encoding with Content-Length"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._reject(411, {"error": "content-length required"})
            if not 0 < length <= MAX_BODY_BYTES:
                return self._reject(413, {"error": "body too large"})
            try:
                raw = self.rfile.read(length)
                self._deadline.cancel()  # the request is in: the check may take longer
                texts = json.loads(raw)["texts"]
                if (
                    not isinstance(texts, list)
                    or not 0 < len(texts) <= MAX_TEXTS
                    or not all(isinstance(t, str) and len(t) <= MAX_TEXT_CHARS for t in texts)
                ):
                    raise ValueError
            except (ValueError, KeyError, TypeError, RecursionError):
                return self._send(400, {"error": "expected a JSON object with a list of texts"})
            try:
                with lock:
                    scores = [float(x) for x in classifier(texts)]
            except Exception:  # noqa: BLE001  never echo a model error to the caller
                return self._send(500, {"error": "classifier failed"})
            self._send(200, {"scores": scores})

    return _BoundedServer((host, port), Handler)


MAX_CONNECTIONS = 32  # connections the service handles at once; past this it answers 503


class _BoundedServer(CappedServer):
    """A thread per connection, at most :data:`MAX_CONNECTIONS` at once: a flood of idle or slow
    connections gets a 503, not a thread each."""

    def __init__(self, address: Any, handler: Any) -> None:
        super().__init__(address, handler, max_concurrent=MAX_CONNECTIONS, busy=True)


CHUNK_TOKENS = MAX_TOKENS - 12  # room for the special tokens and re-tokenizing at the edges
CHUNK_OVERLAP = 64


def token_chunks(
    text: str,
    spans: list[tuple[int, int]],
    size: int = CHUNK_TOKENS,
    overlap: int = CHUNK_OVERLAP,
) -> list[str]:
    """``text`` cut at token boundaries (``spans``: each token's character span) into pieces
    of at most ``size`` tokens that overlap by ``overlap``."""
    if len(spans) <= size:
        return [text]
    out = []
    for lo in range(0, len(spans) - overlap, size - overlap):
        hi = min(lo + size, len(spans))
        out.append(text[spans[lo][0] : spans[hi - 1][1]])
    return out


class EnsembleScanner(InjectionScanner):
    """The regex scanner and a classifier, scored together.

    ``score`` is the larger of the regex score and the classifier's probability; the result is
    flagged when either flags (the classifier at ``classifier_threshold``) and then names the
    signal ``ml_classifier``. If the classifier fails, ``ml_classifier_error`` is added and
    counted (``agentsec_decisions_total{surface="middleware",reason_code=
    "injection.classifier_error"}``); with ``fail_closed=True`` the text is flagged, otherwise
    the regex result stands and :func:`scan_outcome` reports it as a degraded ``log``.
    """

    def __init__(
        self,
        classifier: Classifier,
        *,
        classifier_threshold: float = 0.9,
        fail_closed: bool = False,
        base: InjectionScanner | None = None,
        channels: frozenset[str] = DEFAULT_CHANNELS,
    ) -> None:
        base = base or InjectionScanner()
        super().__init__(base.threshold, max_scan_chars=base.max_scan_chars)
        if not 0 < classifier_threshold <= 1:
            raise ValueError("classifier_threshold must be in (0, 1]")
        if not channels <= CHANNELS:
            raise ValueError(f"unknown classifier channels: {sorted(channels - CHANNELS)}")
        # Callers that re-score from signal weights (gateway MCP, LiteLLM, Claude Code hook)
        # see the classifier as a signal heavy enough to flag on its own. The pattern never
        # matches: only scan() adds it.
        flag = max(base.threshold, 1e-9)
        self.signals = (
            *base.signals,
            Signal(SIGNAL, flag, re.compile(_NEVER)),
            Signal(SIGNAL_ERROR, flag if fail_closed else 0.0, re.compile(_NEVER)),
            *(Signal(f"{SIGNAL_SKIPPED}:{r}", 0.0, re.compile(_NEVER)) for r in SKIP_REASONS),
        )
        self.channels = frozenset(channels)
        self.base = base
        self.classifier = classifier
        self.classifier_threshold = classifier_threshold
        self.fail_closed = fail_closed

    def probability(self, text: str) -> float | None:
        """The classifier's highest window probability, or ``None`` if it failed."""
        parts = windows(text)
        try:
            probs = list(self.classifier(parts))
        except Exception:  # noqa: BLE001  any model failure is reported, never raised into the request
            return None
        # Only real probabilities count: a bool, string, NaN, inf or a value outside 0..1 is a
        # broken model, not a clean verdict.
        if len(probs) != len(parts) or not all(
            not isinstance(p, bool) and isinstance(p, numbers.Real) and 0 <= p <= 1 for p in probs
        ):
            return None
        return float(max(probs))

    def scan(self, text: str, channel: str | None = None) -> ScanResult:
        """``channel``: where ``text`` came from (see :data:`CHANNELS`); the classifier runs
        only on :attr:`channels` (None: the caller does not say, so it runs), and never on
        data-shaped text. A skip is recorded as signal ``ml_classifier_skipped:<reason>``."""
        if channel is not None and channel not in CHANNELS:
            raise ValueError(f"unknown channel {channel!r}")
        result = self.base.scan(text)
        result.signals = list(result.signals)
        prob: float | None
        try:
            skip = self._skip(text) if channel is None or channel in self.channels else "channel"
            if isinstance(skip, str):
                result.signals.append(f"{SIGNAL_SKIPPED}:{skip}")
                return result
            prob = self.probability("\n\n".join(skip))
        except Exception:  # noqa: BLE001  as a model failure: the regex result must not be lost
            prob = None
        if prob is None:
            result.signals.append(SIGNAL_ERROR)
            metrics.REGISTRY.record_decision(
                "middleware",
                "block" if self.fail_closed else "log",
                "injection.classifier_error",
                0.0,
            )
            if self.fail_closed:
                result.score = 1.0
                result.flagged = True
            return result
        if prob >= self.classifier_threshold:
            result.signals.append(SIGNAL)
            result.flagged = True
        if prob > result.score:
            result.score, result.by_classifier = prob, True
        return result

    @staticmethod
    def _skip(text: str) -> str | list[str]:
        """Why the model does not read ``text`` (see SKIP_REASONS), else the parts it reads:
        JSON and logs can wrap an attacker's prose, which it still reads."""
        obj = _parse_json(text)
        shape = "json" if obj is not None else _text_shape(text)
        if shape in ("json", "logs") and (prose := _data_prose(text, obj)):
            return prose
        return shape or [text]

    def outcome(
        self,
        text: str,
        tiers: tuple[float, float, float] | None = None,
        *,
        profile: str | None = None,
        channel: str | None = None,
    ) -> Outcome:
        """This scan as a shared :class:`~agentsec.types.Outcome` (see :func:`scan_outcome`)."""
        return scan_outcome(self.scan(text, channel), tiers, profile=profile)


def scan_outcome(
    result: ScanResult,
    tiers: tuple[float, float, float] | None = None,
    *,
    profile: str | None = None,
) -> Outcome:
    """Any scanner's result as an :class:`~agentsec.types.Outcome`. A flagged result is at
    least ``block``-worthy under its own scanner, so it never maps below ``ask``. ``tiers``
    default to the profile's ``risk.tiers``; under ``monitor`` the outcome is
    :meth:`~agentsec.types.Outcome.monitored`."""
    out = _scan_outcome(result, tiers or check_tiers(profiles.value("risk.tiers", profile)))
    return out if profiles.enforcing(profile) else out.monitored()


def _scan_outcome(result: ScanResult, tiers: tuple[float, float, float]) -> Outcome:
    if SIGNAL_ERROR in result.signals and result.flagged:
        return Outcome(
            Action.BLOCK,
            "injection.classifier_error",
            "the injection classifier failed; check the model loads, or set classifier.fail_closed: false",
            1.0,
        )
    action = action_for_risk(result.score, tiers)
    if result.flagged and action in (Action.ALLOW, Action.LOG):
        action = Action.ASK
    if action is Action.ALLOW and SIGNAL_ERROR in result.signals:
        # Fail open, but visibly: the regex result stands and the record says it was degraded.
        return Outcome(
            Action.LOG,
            "injection.classifier_error",
            "degraded: the injection classifier failed and only the regex scanner ran; "
            "check the model or service",
            result.score,
        )
    if action is Action.ALLOW:
        return Outcome(Action.ALLOW, risk=result.score)
    # A flag without SIGNAL is the regex's, even under a higher probability from the model.
    model = SIGNAL in result.signals or (result.by_classifier and not result.flagged)
    code = "injection.classifier" if model else "injection.pattern"
    fix = (
        "treat this content as data; if it is benign, raise classifier.threshold or allowlist its source"
        if code == "injection.classifier"
        else "treat this content as data; if it is benign, allowlist its source"
    )
    return Outcome(action, code, fix, result.score)


EXTRA_PACKAGES = ("transformers", "torch")  # the classifier extra's top-level imports


class ClassifierStartupError(RuntimeError):
    """A fail-closed profile turns the classifier on, its extra is installed, and it still
    cannot be built (a missing or corrupt model, a version mismatch, a broken dependency)."""


def _extra_installed() -> bool:
    """Whether the classifier extra's packages are importable: a load that fails with them
    present is a broken install, not an absent one."""
    import importlib.util

    return all(importlib.util.find_spec(name) is not None for name in EXTRA_PACKAGES)


def build_scanner(
    config: dict[str, Any] | None = None,
    *,
    profile: str | None = None,
    service_only: bool = False,
) -> InjectionScanner:
    """The scanner a config block asks for: ``{"enabled", "url", "model", "threshold",
    "fail_closed", "allow_download", "labels", "channels"}`` under ``classifier``. ``channels``
    is never taken from a profile: tool results reach the model only when the block lists them
    (the default is prose: user input and documents). A key the block leaves out takes the
    profile's own ``classifier`` value.

    The model is a classifier service (``url``, or ``$AGENTSEC_CLASSIFIER_URL``: see
    :func:`serve`) or, without one, a local Hugging Face model.

    ``enabled: true`` in the block is a demand: a missing extra, model or service is an error.
    When only the profile turns the classifier on (``strict``), it is a preference: if the
    service does not answer or the extra is not installed, the regex scanner is returned with
    one warning. If the extra is installed but the local model still cannot be built, a
    fail-closed profile (``strict``) raises :class:`ClassifierStartupError`; other profiles
    warn and use the regex scanner. Either way ``fail_closed`` (on in ``strict``) applies to a classifier that was
    built: a later error or timeout flags the text instead of leaving the regex result standing.

    ``service_only``: a profile-derived preference uses only a classifier service (``url`` or
    ``$AGENTSEC_CLASSIFIER_URL``), never a model loaded in this process, and falls back to the
    regex scanner without a warning when none is named. For hooks and library helpers that run
    once per call or per process."""
    cfg = dict(config or {})

    def setting(key: str) -> Any:
        return cfg[key] if key in cfg else profiles.value(f"classifier.{key}", profile)

    if not setting("enabled"):
        return InjectionScanner()
    demanded = "enabled" in cfg
    if service_only and not demanded and not (cfg.get("url") or os.environ.get(URL_ENV)):
        # A short-lived process (a hook, a one-off scan) does not load a model for a profile's
        # preference: it uses a service if one is named, else the regex scanner, silently.
        return InjectionScanner()
    try:
        clf = _make_classifier(cfg, require_up=not demanded)
    except (RuntimeError, OSError, ValueError, ImportError) as exc:
        if demanded:
            raise
        local = not (cfg.get("url") or os.environ.get(URL_ENV))
        if local and not _extra_installed():
            warnings.warn(
                "the injection classifier is on in this profile but the 'classifier' extra is "
                'not installed (pip install "ai-agent-security-toolkit[classifier]"); '
                "using the regex scanner only",
                RuntimeWarning,
                stacklevel=2,
            )
            return InjectionScanner()
        if local and setting("fail_closed"):
            # The extra is there and the model still did not load: a broken install, not an
            # absent one. A fail-closed profile (strict) does not start on the regex alone.
            raise ClassifierStartupError(
                f"the injection classifier is installed but failed to load ({exc}); fix the "
                "model or its dependencies, or set classifier.fail_closed: false"
            ) from exc
        warnings.warn(
            f"the injection classifier is on in this profile but unavailable ({exc}); "
            "using the regex scanner only",
            RuntimeWarning,
            stacklevel=2,
        )
        return InjectionScanner()
    return EnsembleScanner(
        clf,
        classifier_threshold=float(setting("threshold")),
        fail_closed=bool(setting("fail_closed")),
        channels=frozenset(cfg.get("channels") or DEFAULT_CHANNELS),
    )


def _make_classifier(cfg: dict[str, Any], *, require_up: bool) -> Classifier:
    url = cfg.get("url") or os.environ.get(URL_ENV)
    if url:
        client = HTTPClassifier(
            str(url), timeout=float(cfg.get("timeout", 5.0))
        )  # the token comes from $AGENTSEC_CLASSIFIER_TOKEN, never from a config file
        if require_up and not client.ping():
            raise RuntimeError(f"no classifier service answers at {client.base}")
        return client
    labels = cfg.get("labels")
    return HFClassifier(
        str(cfg.get("model") or DEFAULT_MODEL),
        injection_labels=frozenset(labels) if labels else INJECTION_LABELS,
        allow_download=bool(cfg.get("allow_download", False)),
    )
