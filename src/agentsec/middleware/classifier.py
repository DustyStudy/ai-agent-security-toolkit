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

import json
import numbers
import re
from collections.abc import Callable, Sequence
from typing import Any

from agentsec import profiles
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
_NUMBER = re.compile(r"[-+]?(?:\d[\d_]*)?\.?\d+(?:[eE][-+]?\d+)?%?")
_LOG_LINE = re.compile(
    r"\s*\[?(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\d{2}:\d{2}:\d{2}"
    r"|(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b)"
)


PROSE_MIN_CHARS = 40
PROSE_MIN_WORDS = 6
_WORD = re.compile(r"(?<!\S)[^\W\d_]{3,}(?!\S)")  # a word of letters only, between spaces


def prose_values(obj: Any) -> list[str]:
    """The string values (and keys) in parsed JSON that read as prose: at least
    :data:`PROSE_MIN_CHARS` characters, and at least 70% letters and spaces or
    :data:`PROSE_MIN_WORDS` words (prose padded with punctuation still reads as prose)."""
    out: list[str] = []
    stack = [obj]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack += [*item.keys(), *item.values()]
        elif isinstance(item, list):
            stack += item
        elif isinstance(item, str) and len(item) >= PROSE_MIN_CHARS:
            if sum(ch.isalpha() or ch.isspace() for ch in item) >= 0.7 * len(item):
                out.append(item)
            elif len(_WORD.findall(item)) >= PROSE_MIN_WORDS:
                out.append(item)
    return out[::-1]


# A log line's timestamp, level and logger prefix, and its key=value fields.
_LOG_PREFIX = re.compile(
    r"\A\s*(?:\[?(?:\d{4}-\d{2}-\d{2}[T ][\d:.,]+(?:Z|[+-]\d{2}:?\d{2})?|\d{2}:\d{2}:\d{2}[\d.,]*"
    r"|(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|CRITICAL|FATAL)\b)\]?[\s:|-]*)+"
)
# A quoted value (msg="...") is kept as message text, without its key; a bare one only when it
# is a word (k1=ignore k2=previous ... spells an order the model reads).
_KEY_VALUE = re.compile(r"""(?<!\S)[^\s=]+=(?:"([^"\n]*)"|'([^'\n]*)'|(\S*))""")
_DIGITS = re.compile(r"\d+")  # "served in 4 ms" and "served in 7 ms" are one template


def _data_prose(text: str, shape: str) -> list[str]:
    """The prose in JSON or log text for the model: the prose string values, and the shorter
    ones joined in order (an order split into short values); a log's messages without their
    prefixes and key=value fields, each repeated template once. Empty if none reads as prose."""
    if shape == "json":
        obj = json.loads(text)
        strings: list[str] = []
        stack: list[Any] = [obj]
        while stack:
            item = stack.pop()
            if isinstance(item, str):
                strings.append(item)
            elif isinstance(item, dict):
                stack += reversed(list(item.values()))
            elif isinstance(item, list):
                stack += reversed(item)
        short = " ".join(s for s in strings if len(s) < PROSE_MIN_CHARS)
        return [*prose_values(obj), *prose_values(short)]
    messages = (
        _KEY_VALUE.sub(
            lambda m: m[1] or m[2] or (m[3] if _WORD.fullmatch(m[3] or "") else ""),
            _LOG_PREFIX.sub("", line),
        )
        for line in text.splitlines()
    )
    unique = dict.fromkeys(" ".join(_DIGITS.sub("0", m).split()) for m in messages)
    return prose_values("\n".join(m for m in unique if m))


def data_shape(text: str) -> str | None:
    """``json``, ``base64``, ``numbers`` or ``logs`` if ``text`` is that kind of data, else None.

    shortcut: the whole text must have the shape. EnsembleScanner.scan still classifies the
    prose in JSON and log text (see _data_prose); base64 and numbers are left to the regex."""
    t = text.strip()
    if not t:
        return None
    if t[0] in "[{":
        try:
            if isinstance(json.loads(t), dict | list):
                return "json"
        except ValueError:
            pass
    b64 = "".join(t.split())
    if (
        _BASE64.fullmatch(b64)
        and len(t.split()) <= max(1, len(t) // 64)  # one token, or wrapped lines
        and re.search(r"\d", b64)
        and b64 != b64.lower()
        and b64 != b64.upper()
    ):
        return "base64"
    tokens = re.split(r"[\s,;]+", t)
    if len(tokens) >= 8 and all(_NUMBER.fullmatch(x) for x in tokens):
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
    signal ``ml_classifier``. If the classifier fails the regex result stands and
    ``ml_classifier_error`` is added; with ``fail_closed=True`` that also flags the text.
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
        result = self.base.scan(text)
        result.signals = list(result.signals)
        if channel is not None and channel not in CHANNELS:
            raise ValueError(f"unknown channel {channel!r}")
        skip = (
            "channel" if channel is not None and channel not in self.channels else data_shape(text)
        )
        if skip in ("json", "logs"):
            # JSON and logs can wrap an attacker's prose: the model still reads it.
            prose = _data_prose(text, skip)
            if prose:
                skip, text = None, "\n\n".join(prose)
        if skip:
            result.signals.append(f"{SIGNAL_SKIPPED}:{skip}")
            return result
        prob = self.probability(text)
        if prob is None:
            result.signals.append(SIGNAL_ERROR)
            if self.fail_closed:
                result.score = 1.0
                result.flagged = True
            return result
        if prob >= self.classifier_threshold:
            result.signals.append(SIGNAL)
            result.flagged = True
        result.score = max(result.score, prob)
        return result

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
    if action is Action.ALLOW:
        return Outcome(Action.ALLOW, risk=result.score)
    code = "injection.classifier" if SIGNAL in result.signals else "injection.pattern"
    fix = (
        "treat this content as data; if it is benign, raise classifier.threshold or allowlist its source"
        if code == "injection.classifier"
        else "treat this content as data; if it is benign, allowlist its source"
    )
    return Outcome(action, code, fix, result.score)


def build_scanner(
    config: dict[str, Any] | None = None, *, profile: str | None = None
) -> InjectionScanner:
    """The scanner a config block asks for: ``{"enabled", "model", "threshold", "fail_closed",
    "allow_download", "labels", "channels"}`` under ``classifier``. ``channels`` is never
    taken from a profile: tool results reach the model only when the block lists them. A key the block leaves out takes the
    profile's ``classifier.*`` value; disabled, the regex scanner alone."""
    cfg = dict(config or {})

    def setting(key: str) -> Any:
        return cfg[key] if key in cfg else profiles.value(f"classifier.{key}", profile)

    if not setting("enabled"):
        return InjectionScanner()
    labels = cfg.get("labels")
    clf = HFClassifier(
        str(cfg.get("model") or DEFAULT_MODEL),
        injection_labels=frozenset(labels) if labels else INJECTION_LABELS,
        allow_download=bool(cfg.get("allow_download", False)),
    )
    return EnsembleScanner(
        clf,
        classifier_threshold=float(setting("threshold")),
        fail_closed=bool(setting("fail_closed")),
        channels=frozenset(cfg.get("channels") or DEFAULT_CHANNELS),
    )
