"""The flow rule a tool call must pass, and per-value labels for calls a model writes."""

from __future__ import annotations

import itertools
import threading
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from agentsec.flow.labels import UNREADABLE, Label, label_of

UNTRUSTED_TO_SINK = "flow.untrusted_to_sink"
SENSITIVE_TO_SINK = "flow.sensitive_to_sink"
TOGETHER = "(arguments read together)"
_FP_BYTES = 8  # argchecks._fp's digest size


@dataclass(frozen=True)
class FlowFinding:
    tool: str
    reason_code: str
    reason: str
    remediation: str


def check_args(
    tool: str,
    labels: Mapping[str, Label],
    *,
    side_effects: bool,
    public_sink: bool = False,
    accepts_untrusted: Collection[str] = (),
) -> FlowFinding | None:
    """The flow rule. A ``side_effects`` tool takes untrusted data only in the arguments
    listed in ``accepts_untrusted`` (an email body, never its recipient). A ``public_sink``
    takes no sensitive data in any argument."""
    for arg, label in labels.items():
        if public_sink and label.sensitive:
            return FlowFinding(
                tool,
                SENSITIVE_TO_SINK,
                f"argument {arg!r} carries sensitive data ({_names(label)}) to a public sink",
                "remove the sensitive value from the call, or do not mark its source sensitive",
            )
        if (side_effects or public_sink) and label.untrusted and arg not in accepts_untrusted:
            return FlowFinding(
                tool,
                UNTRUSTED_TO_SINK,
                f"argument {arg!r} carries untrusted data ({_names(label)}) to a tool with "
                "side effects",
                f"take {arg!r} from trusted input, or list it in accepts_untrusted if any "
                "value there is safe",
            )
    return None


def _names(label: Label) -> str:
    return ", ".join(sorted(label.sources)) or "unknown source"


class ValueLabels:
    """Per-value labels for a model-driven loop, where the model retypes values instead of
    passing them by reference. :meth:`record` fingerprints what an untrusted or sensitive
    source returned (data-like tokens, digit runs and five-word runs, never the text itself),
    and the URLs an untrusted source returned (host and path, whatever is added after them);
    :meth:`labels` finds those fingerprints again in a call's arguments, decoded and inside
    longer tokens as the write-back check does.

    This catches a value copied into an argument (an address, a URL, a sentence). It cannot
    catch a value the model paraphrased or a short word: keep the session-wide taint on, or
    fix the tool plan with :mod:`agentsec.flow.plan`, where that matters.

    Thread-safe. Past ``max_fingerprints`` it stops recording and labels every argument with
    what overflowed (fail closed).
    """

    def __init__(self, max_fingerprints: int | None = None) -> None:
        from agentsec.sandbox import argchecks  # lazy: agentsec.sandbox imports this module

        self._max = argchecks.MAX_FINGERPRINTS if max_fingerprints is None else max_fingerprints
        self._fps: dict[bytes, Label] = {}
        self._windows = 0  # chunk windows among _fps: their own budget, never an overflow
        self._overflow = Label()
        self._version = 0  # bumped when a fingerprint is added or relabeled
        self._lock = threading.Lock()

    def record(
        self,
        source: str,
        value: Any,
        *,
        untrusted: bool = True,
        sensitive: bool = False,
        strict: bool = False,
    ) -> None:
        """``strict``: raise ``Unreadable`` for a value that cannot be fingerprinted, instead
        of labelling every later argument with it."""
        from agentsec.sandbox import argchecks

        if not (untrusted or sensitive):
            return
        windows: set[bytes] = set()
        # URLs only as untrusted: a public post may name a public page a ticket names too.
        urls: set[bytes] | None = set() if untrusted else None
        try:
            found = argchecks.value_fingerprints(value, windows=windows, urls=urls)
        except argchecks.Unreadable:
            if strict:
                raise
            found = None
        label = Label(frozenset({source}), untrusted=untrusted, sensitive=sensitive)
        self.record_fingerprints(label, found, windows, urls)

    def record_fingerprints(
        self, label: Label, found: set[bytes] | None, windows: set[bytes], urls: set[bytes] | None
    ) -> None:
        """Store what :meth:`record` computed (``found`` None: unreadable). The PDP computes
        outside its session lease and calls this under it. Changes ``found``."""
        from agentsec.sandbox import argchecks

        url_label = Label(label.sources, untrusted=True)
        with self._lock:
            kept = len(self._fps) - self._windows
            # Membership tests: ``set - keys()`` walks all of _fps, for every result recorded.
            seen = self._fps
            new_fps = () if found is None else {x for x in found | (urls or set()) if x not in seen}
            over = self._overflow
            # Once every argument has the label, one more fingerprint of it changes no answer.
            full = over.untrusted >= label.untrusted and over.sensitive >= label.sensitive
            if found is None or full or kept + len(new_fps) > self._max:
                self._overflow = over | label
                return
            added = sum(x not in seen and x not in found for x in windows)
            if self._windows + added <= argchecks.MAX_WINDOWS:
                found |= windows
                self._windows += added
            for fp, own in itertools.chain(
                ((fp, label) for fp in found), ((fp, url_label) for fp in urls or ())
            ):
                old = self._fps.get(fp)
                new = own if old is None else old | own
                if new != old:
                    self._fps[fp] = new
                    self._version += 1

    def to_record(self) -> dict[str, Any]:
        """Labels that are all untrusted, as JSON data for :meth:`from_record`. Which source a
        fingerprint came from is not kept: each gets all of them. After an overflow there are no
        fingerprints either: every argument is labeled already."""
        with self._lock:
            full = self._overflow.untrusted
            labels = {self._overflow, *self._fps.values()}
            return {
                # one string: far faster to read than a list
                "fps": "" if full else b"".join(self._fps).hex(),
                "windows": 0 if full else self._windows,
                "overflow": full,
                "sources": sorted(frozenset().union(*(label.sources for label in labels))),
            }

    @classmethod
    def from_record(cls, record: Any) -> ValueLabels:
        """What :meth:`to_record` stored. ValueError if it cannot be that: a damaged record must
        never read as no labels."""
        fps, windows, overflow, sources = (
            record.get(k) if isinstance(record, dict) else None
            for k in ("fps", "windows", "overflow", "sources")
        )
        if not (
            isinstance(fps, str)
            and type(windows) is int
            and type(overflow) is bool
            and isinstance(sources, list)
            and all(isinstance(s, str) for s in sources)
        ):
            raise ValueError("value-label record is malformed")
        data = bytes.fromhex(fps)
        if len(data) % _FP_BYTES or not 0 <= windows <= len(data) // _FP_BYTES:
            raise ValueError("value-label record is malformed")
        out, label = cls(), Label(frozenset(sources), untrusted=True)
        out._fps = {data[i : i + _FP_BYTES]: label for i in range(0, len(data), _FP_BYTES)}
        out._windows = windows
        out._overflow = label if overflow else Label()
        return out

    @property
    def state(self) -> tuple[int, Label]:
        """Changes whenever a later :meth:`label` could answer differently (it only grows):
        a memo key for re-checking the same call."""
        with self._lock:
            return self._version, self._overflow

    def label(self, value: Any) -> Label:
        """What ``value`` carries: the labels of every recorded fingerprint found in it, the
        labels of any :class:`~agentsec.flow.labels.Labeled` inside it, and the overflow."""
        from agentsec.sandbox import argchecks

        with self._lock:
            overflow, recorded = self._overflow, self._fps
        # Read without the lock: a large value takes seconds, and an entry is never removed.
        out = label_of(value) | overflow
        if not recorded:
            return out
        try:
            # Inner only tests membership, which a dict answers.
            urls: set[bytes] = set()
            found = argchecks.value_fingerprints(value, argchecks.Inner(recorded), urls=urls)  # type: ignore[arg-type]
        except argchecks.Unreadable:
            return out | UNREADABLE
        for fp in found | urls:
            hit = recorded.get(fp)
            if hit is not None:
                out = out | hit
        return out

    def check_call(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        side_effects: bool,
        public_sink: bool = False,
        accepts_untrusted: Collection[str] = (),
    ) -> FlowFinding | None:
        """:func:`check_args` over the labels :meth:`label` finds in each argument, and in
        the arguments read together (a value split across two of them, or put in a name)."""
        if not (side_effects or public_sink):
            return None
        labels = {name: self.label(v) for name, v in arguments.items()}
        # Read together with their names, too: the names are model-chosen under
        # allow_extra_args. Untrusted data is looked for only in the arguments that refuse it.
        strict = {k: v for k, v in arguments.items() if k not in accepts_untrusted}
        u = self.label(strict) if strict else Label()
        p = self.label(dict(arguments)) if public_sink else Label()
        labels[TOGETHER] = Label(u.sources | p.sources, u.untrusted, p.sensitive)
        return check_args(
            tool,
            labels,
            side_effects=side_effects,
            public_sink=public_sink,
            accepts_untrusted=accepts_untrusted,
        )
