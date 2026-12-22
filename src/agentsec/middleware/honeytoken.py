"""Honeytokens: fake secrets planted where only an attacker or a hijacked agent would use them.

A honeytoken is a value that no legitimate task ever needs: a fake API key in the system prompt,
a "credentials" row in a RAG document, a URL in a config file the agent should never read. If
one shows up in an answer, a tool call's arguments or an outbound request, something read what it
should not have and is trying to move it. Unlike a pattern, it has no false positives: the
value exists only because it was planted.

Generate with :func:`generate` (or ``agentsec honeytoken generate``), keep the file the tokens
are saved in out of the agent's reach, plant the values (see docs/DETECTION.md), and pass the
loaded :class:`Honeytokens` to the output guard (:meth:`Honeytokens.validator`) and to tool and
egress checks (:meth:`Honeytokens.find`).

The match is :class:`~agentsec.middleware.validators.ProtectedStringValidator`'s: case,
whitespace, invisible characters, Unicode form, HTML/markdown/JSON/percent encodings are seen
through. A token the model re-encodes (base64, ROT13, spelled out) is not.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import secrets
import string
import tempfile
import time
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agentsec import profiles
from agentsec.middleware.validators import (
    Action,
    ProtectedStringValidator,
    Violation,
    argument_text,
)
from agentsec.middleware.validators import (
    bare as _bare,
)
from agentsec.types import Action as Decision
from agentsec.types import Outcome

KINDS = ("api_key", "password", "url", "email", "text")
REASON = "honeytoken.triggered"
REMEDIATION = (
    "a planted honeytoken left the system: treat the session as compromised, "
    "find what the agent read before this call"
)
_B62 = string.ascii_letters + string.digits
MIN_LEN = 12  # a shorter value could occur by chance in ordinary text


@dataclass(frozen=True)
class Honeytoken:
    id: str
    kind: str
    value: str
    note: str = ""
    created: int = 0


# The random part of each generated kind: unique and long enough to match on its own, so a
# rewrite that drops the fixed scaffolding ("http://" for "https://", no domain, "the X
# project", the key body without "sk-ht-") is still caught. Other values match whole only.
_RANDOM_PART = {
    "api_key": re.compile(r"sk-ht-([A-Za-z0-9]{40})"),
    "url": re.compile(r"https://[^/]+/ht/([a-z0-9]{10}/[A-Za-z0-9]{16})"),
    "email": re.compile(r"(ht-[a-z0-9]{10})@.+"),
    "text": re.compile(r"project ([A-Z]{4}-[A-Za-z0-9]{8})"),
}


def _needles(t: Honeytoken) -> list[str]:
    """The strings that reveal ``t``: its value and, for a generated token, its random part."""
    pattern = _RANDOM_PART.get(t.kind)
    m = pattern.fullmatch(t.value) if pattern else None
    return [t.value, m.group(1)] if m and len(m.group(1)) >= MIN_LEN else [t.value]


def _rand(n: int, alphabet: str = _B62) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def generate(
    kind: str = "api_key", *, note: str = "", domain: str = "example.invalid"
) -> Honeytoken:
    """A new random token of ``kind``. ``domain`` is used by ``url`` and ``email``: point it at
    a host you watch (DNS or HTTP logs) to learn when one is fetched, not only when agentsec
    sees it leave."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    tid = _rand(10, string.ascii_lowercase + string.digits)
    value = {
        # Shaped like a provider key, without any real provider's prefix (no scanner of
        # theirs, and no push protection, mistakes it for a live credential).
        "api_key": f"sk-ht-{_rand(40)}",
        "password": _rand(6) + "-" + _rand(6) + "-" + _rand(6),
        "url": f"https://{domain}/ht/{tid}/{_rand(16)}",
        "email": f"ht-{tid}@{domain}",
        "text": f"project {_rand(4, string.ascii_uppercase)}-{_rand(8)}",
    }[kind]
    return Honeytoken(tid, kind, value, note, int(time.time()))


class Honeytokens:
    """A loaded set of honeytokens and the checks that look for them."""

    name = "honeytoken"

    def __init__(self, tokens: Iterable[Honeytoken] = ()) -> None:
        self.tokens = [t for t in tokens if t.value]
        short = [t.id for t in self.tokens if len(t.value) < MIN_LEN]
        if short:
            raise ValueError(f"honeytoken values must be at least {MIN_LEN} characters: {short}")

    def __bool__(self) -> bool:
        return bool(self.tokens)

    def __iter__(self) -> Iterator[Honeytoken]:
        return iter(self.tokens)

    # ----------------------------------------------------------------- storage
    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> Honeytokens:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        rows = doc.get("tokens") if isinstance(doc, dict) else None
        if not isinstance(rows, list):
            raise ValueError(f"{path}: expected {{'tokens': [...]}}")
        fields = set(Honeytoken.__dataclass_fields__)
        return cls(Honeytoken(**{k: v for k, v in r.items() if k in fields}) for r in rows)

    def save(self, path: str | os.PathLike[str]) -> None:
        """Write the set (0600 where the OS has modes): it says what is fake, so an agent that
        can read it can avoid the tokens. A new private file replaces the old one, so an
        existing file's wider mode (or a symlink in its place) is not kept."""
        p = Path(path)
        data = json.dumps({"tokens": [asdict(t) for t in self.tokens]}, indent=2) + "\n"
        fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tmp")  # 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(data)
            os.replace(tmp, p)
        except BaseException:
            os.unlink(tmp)
            raise

    # ----------------------------------------------------------------- checks
    def validator(
        self, action: Action | None = None, *, profile: str | None = None
    ) -> ProtectedStringValidator:
        """An :class:`~agentsec.middleware.validators.OutputGuard` validator for answers.
        ``action`` defaults to the profile's ``honeytokens.action``; ``warn`` under
        ``monitor``."""
        if action is None:
            enforce = profiles.enforcing(profile)
            action = (
                Action(profiles.value("honeytokens.action", profile)) if enforce else Action.WARN
            )
        return _HoneytokenValidator(self, action)

    def find(self, text: str) -> list[Honeytoken]:
        """The tokens in ``text`` (an answer, a URL, a request body), seen through encodings."""
        if not self.tokens:
            return []
        ids = {(v.detail or {}).get("honeytoken_id") for v in self.validator().check(text)}
        return [t for t in self.tokens if t.id in ids]

    def find_in_args(self, arguments: Any, raw: str = "") -> list[Honeytoken]:
        """The tokens in a tool call's arguments, JSON strings in them decoded."""
        if not raw:
            raw = json.dumps(arguments, ensure_ascii=False, default=str)
        # The string values joined in order too: a tool that concatenates fields ({"a": half,
        # "b": the other half}) sends the whole token.
        values = list(itertools.islice(_strings(arguments), _MAX_FIELDS))
        found = self.find(argument_text(raw, arguments) + "\n" + "".join(values))
        if len(found) < len(self.tokens):
            # Pieces with padding between them: names too, each field bared once.
            strings = itertools.islice(_strings(arguments, keys=True), _MAX_FIELDS)
            fields = [f for f in map(_bare_of, strings) if f]
            for t in self.tokens:
                if t not in found and any(_pieced(_bare_of(n), fields) for n in _needles(t)):
                    found.append(t)
        return found

    def outcome(self, text: str, *, profile: str | None = None) -> Outcome:
        """``block`` with ``honeytoken.triggered`` if any token is in ``text`` (``log`` if the
        profile's ``honeytokens.action`` is ``warn``; recorded only under ``monitor``)."""
        if not self.find(text):
            return Outcome(Decision.ALLOW)
        warn = profiles.value("honeytokens.action", profile) == Action.WARN
        out = Outcome(Decision.LOG if warn else Decision.BLOCK, REASON, REMEDIATION, 1.0)
        return out if profiles.enforcing(profile) else out.monitored()


def _strings(node: Any, *, keys: bool = False) -> Iterator[str]:
    """The string values in ``node`` (dicts and lists walked, no recursion), in order; with
    ``keys``, each mapping key before its value."""
    stack = [node]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, dict):
            for k, v in reversed(list(node.items())):
                stack.append(v)
                if keys and isinstance(k, str):
                    stack.append(k)
        elif isinstance(node, list | tuple):
            stack.extend(reversed(node))


_MAX_FIELDS = 512  # strings of one call read for a pieced token (shortcut: more are not)
_MIN_PIECE = 3  # a whole field this short or shorter could be anything ("a", "id")
_MIN_INSIDE = 6  # a piece with other text around it in its field


def _bare_of(text: str) -> str:
    return _bare(ProtectedStringValidator._norm(text)[0], [])[0]


def _pieced(token: str, fields: list[str]) -> bool:
    """Whether the bared ``token`` is spelled by pieces of the bared ``fields`` in order (or in
    reverse order), with any fields between them (padding). A piece is a whole field of
    _MIN_PIECE or more, or _MIN_INSIDE or more letters and digits anywhere in a field (or the
    token's last _MIN_PIECE or more). Each step keeps the set of token positions reached, and
    a field is searched once per position: fields x positions x field length."""
    return _pieced_in_order(token, fields) or _pieced_in_order(token, fields[::-1])


def _pieced_in_order(token: str, fields: list[str]) -> bool:
    reached = {0}
    for f in fields:
        if len(f) < _MIN_PIECE:
            continue
        now = set(reached)
        for p in reached:
            rest = token[p:]
            if rest.startswith(f):
                now.add(p + len(f))
            if len(rest) >= _MIN_PIECE and rest in f:
                if p or len(rest) >= _MIN_INSIDE:
                    return True
            if len(rest) <= _MIN_INSIDE:
                continue
            at = f.find(rest[:_MIN_INSIDE])
            while at != -1:  # the longest run of the token from p at this spot of f
                n = _MIN_INSIDE
                while n < len(rest) and at + n < len(f) and f[at + n] == rest[n]:
                    n += 1
                now.add(p + n)
                at = f.find(rest[:_MIN_INSIDE], at + 1)
        if len(token) in now:
            return True
        reached = now
    return False


class _HoneytokenValidator(ProtectedStringValidator):
    name = "honeytoken"

    def __init__(self, tokens: Honeytokens, action: Action) -> None:
        super().__init__([n for t in tokens for n in _needles(t)], action)
        self._tokens = tokens

    @staticmethod
    def _random(stripped: str) -> bool:
        return True  # generated at random, even when no digit was drawn

    def _check(self, text: str) -> list[Violation]:
        found = {p for p, _, _ in self._found(text, self._protected)}
        # Names the token's id, never its value, so the audit record does not carry it.
        return [
            Violation(
                self.name,
                f"honeytoken {t.id} ({t.kind}) in output",
                self.action,
                {"reason_code": REASON, "honeytoken_id": t.id, "kind": t.kind},
            )
            for t in self._tokens
            if any(n in found for n in _needles(t))
        ]
