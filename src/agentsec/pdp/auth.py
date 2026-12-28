"""The PDP's caller authentication: static tokens from a token file, and short-lived
per-session credentials.

Token file: one ``<caller> <token> [expires=<ISO 8601 time with zone>]`` per line (``#``
comments). :class:`TokenFile` re-reads it when it changes (checked every ``poll_s`` seconds,
and at once on SIGHUP where there is one), so rotating a token is an edit of the file: add the
new token, move callers over, delete the old line. An empty or missing file means no static
tokens (per-session credentials still work). A file that no longer parses is logged as an
error, and of the tokens already loaded only those whose own line still parses stay.

Per-session credentials (recommended for agents): an EdDSA JWT minted outside the agent with
:func:`mint_session` (``agentsec pdp mint-session``) that names the caller and the session and
expires within :data:`MAX_SESSION_TTL_S`. The PDP verifies it with ``--session-key`` (a PEM
file with one or more public keys: rotate by adding the new key). A leaked session credential
works for one session and a few hours, not for every session until someone notices.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import math
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

MIN_TOKEN_CHARS = 32
ENVOY_TOKEN_HEADER = "x-agentsec-pdp-token"  # noqa: S105 - a header name
SESSION_ISSUER = "agentsec-session"
SESSION_TYP = "agentsec-session+jwt"
MAX_SESSION_TTL_S = 24 * 3600
DEFAULT_SESSION_TTL_S = 3600
LEEWAY_S = 5

_LOG = logging.getLogger("agentsec.pdp")


@dataclass(frozen=True)
class Identity:
    """Who a request authenticated as. ``session`` is set only by a per-session credential,
    which binds it: the PDP uses it instead of any session id the client sends."""

    caller: str
    session: str | None = None


_Entries = dict[str, tuple[str, float | None]]  # {token: (caller, expires_at or None)}


def _entry(parts: list[str]) -> tuple[str, tuple[str, float | None]]:
    """One token file line, split; ValueError (never quoting the line) if it is malformed."""
    if any("\ud800" <= c <= "\udfff" for part in parts for c in part):
        raise ValueError("not UTF-8")
    expires: float | None = None
    if len(parts) == 3 and parts[2].startswith("expires="):
        try:
            when = datetime.fromisoformat(parts[2][8:])
        except ValueError:
            raise ValueError("expires= is not an ISO 8601 time") from None
        if when.tzinfo is None:
            raise ValueError("expires= needs a zone (Z or +00:00)")
        expires = when.timestamp()
    elif len(parts) != 2:
        raise ValueError("expected '<caller> <token> [expires=<time>]'")
    caller, token = parts[0], parts[1]
    if not caller.isprintable():
        # An invisible character makes another name: no tenant entry or session would match it.
        raise ValueError("the caller name holds an invisible or control character")
    if len(token) < MIN_TOKEN_CHARS:
        raise ValueError(f"token shorter than {MIN_TOKEN_CHARS} chars")
    return token, (caller, expires)


def _parse_lines(raw: bytes) -> tuple[_Entries, list[str]]:
    """The entries of the lines that parse, and what is wrong with the others. A token that is
    also on a malformed or second line is left out: that line may be the one revoking it."""
    # Undecodable bytes become surrogates, which _entry refuses: they spoil their line only.
    text = raw.decode("utf-8", "surrogateescape").removeprefix("\ufeff")  # a BOM is no name
    entries: _Entries = {}
    refused: set[str] = set()
    errors: list[str] = []
    for n, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        try:
            token, entry = _entry(parts)
            if token in entries:
                raise ValueError("token reused")
        except ValueError as exc:
            errors.append(f"token file line {n}: {exc}")
            refused.update(parts)
        else:
            entries[token] = entry
    return {t: e for t, e in entries.items() if t not in refused}, errors


def _parse(raw: bytes) -> _Entries:
    """:func:`_parse_lines`, all or nothing."""
    entries, errors = _parse_lines(raw)
    if errors:
        raise ValueError(errors[0])
    return entries


def load_tokens(path: str | Path, *, now: float | None = None) -> dict[str, str]:
    """``{token: caller}`` of the tokens in ``path`` that have not expired (a snapshot: use
    :class:`TokenFile` for expiry and reloads while running)."""
    t = time.time() if now is None else now
    entries = _parse(Path(path).read_bytes())
    if not entries:
        raise ValueError("token file holds no tokens")
    return {tok: c for tok, (c, exp) in entries.items() if exp is None or t < exp}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def mint_session(
    private_key: Any,
    caller: str,
    *,
    session: str | None = None,
    ttl_s: int = DEFAULT_SESSION_TTL_S,
    now: float | None = None,
) -> str:
    """A per-session PDP credential for ``caller`` (and ``session``, if given), valid for
    ``ttl_s`` seconds. Mint it outside the agent: the agent should hold the credential, never
    the key. ``private_key``: anything :class:`agentsec.keys.KeyRing` takes as a signer."""
    from agentsec.keys import KeyRing

    if not caller or any(c.isspace() for c in caller):
        raise ValueError("caller must be a non-empty name without spaces")
    if session is not None and not session.strip():  # an unset variable would bind no session
        raise ValueError("session must not be empty; leave it out to bind none")
    if not 1 <= ttl_s <= MAX_SESSION_TTL_S:
        raise ValueError(f"session credential TTL must be 1..{MAX_SESSION_TTL_S} seconds")
    ring = KeyRing.of(private_key)
    iat = int(time.time() if now is None else now)
    claims: dict[str, Any] = {
        "iss": SESSION_ISSUER,
        "sub": caller,
        "iat": iat,
        "exp": iat + ttl_s,
        "jti": uuid.uuid4().hex,
    }
    if session is not None:
        claims["sid"] = session
    header = {"alg": "EdDSA", "typ": SESSION_TYP, "kid": ring.kid}
    signing = (
        _b64(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64(json.dumps(claims, separators=(",", ":"), ensure_ascii=False).encode())
    )
    return signing + "." + _b64(ring.sign(signing.encode("ascii")))


def verify_session(token: str, keys: Any, *, now: float | None = None) -> Identity | None:
    """The identity in per-session credential ``token`` if it verifies under ``keys`` (a
    :class:`agentsec.keys.KeyRing` or anything it takes) and has not expired; else None."""
    from cryptography.exceptions import InvalidSignature

    from agentsec.keys import KeyRing

    if token.count(".") != 2 or len(token) > 4096:
        return None
    head_b64, body_b64, sig_b64 = token.split(".")
    try:
        header = json.loads(_unb64(head_b64))
        claims = json.loads(_unb64(body_b64))
        sig = _unb64(sig_b64)
    except (ValueError, UnicodeDecodeError, binascii.Error, RecursionError):
        return None
    if not (isinstance(header, dict) and isinstance(claims, dict)):
        return None
    kid = header.get("kid")
    if header.get("alg") != "EdDSA" or header.get("typ") != SESSION_TYP or "crit" in header:
        return None
    if not isinstance(kid, str):
        return None  # new format: a kid is required
    try:
        KeyRing.of(keys).verify(sig, f"{head_b64}.{body_b64}".encode("ascii"), kid)
    except InvalidSignature:
        return None
    t = time.time() if now is None else now
    iat, exp, sub, sid = claims.get("iat"), claims.get("exp"), claims.get("sub"), claims.get("sid")
    if not (type(iat) is int and type(exp) is int and math.isfinite(t)):
        return None
    if (
        claims.get("iss") != SESSION_ISSUER
        or not 0 < exp - iat <= MAX_SESSION_TTL_S
        or t >= exp + LEEWAY_S
        or iat > t + LEEWAY_S
        or not isinstance(sub, str)
        or not sub
        or not (sid is None or (isinstance(sid, str) and sid))
    ):
        return None
    return Identity(sub, sid)


class TokenFile(Mapping[str, str]):
    """The live (unexpired) tokens of a token file, ``{token: caller}``, re-read when the file
    changes, plus the keys that verify per-session credentials. Pass it where a token dict
    goes: ``PdpServer(..., tokens=TokenFile(path))``.

    ``poll_s``: how often the file's contents are checked (every OS; also call
    :meth:`request_reload`, e.g. from a SIGHUP handler, to re-read at the next request).
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        session_keys: Any = None,
        poll_s: float = 2.0,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        from agentsec.keys import KeyRing

        if path is None and session_keys is None:
            raise ValueError("the PDP needs a token file, session keys, or both")
        self.path = None if path is None else Path(path)
        self.session_keys = None if session_keys is None else KeyRing.of(session_keys)
        self.poll_s = poll_s
        self._clock, self._monotonic = clock, monotonic
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, float | None]] = {}
        self._stamp: bytes | None = None  # SHA-256 of the loaded file
        self._checked = monotonic()
        self._force = False
        if self.path is not None:
            self._entries, self._stamp = self._read()
            if not self._entries:
                raise ValueError("token file holds no tokens")

    def _read(self) -> tuple[dict[str, tuple[str, float | None]], bytes]:
        if self.path is None:
            raise ValueError("no token file")
        raw = self.path.read_bytes()
        return _parse(raw), hashlib.sha256(raw).digest()

    def request_reload(self) -> None:
        """Re-read the file at the next lookup. Safe to call from a signal handler."""
        self._force = True

    def reload(self) -> bool:
        """Re-read the file now. Fails closed: an empty or missing file leaves no static
        tokens; a file that does not parse keeps only the loaded tokens whose own line in it
        does, with that line's caller and expiry (a line deleted, commented out, expired or
        malformed is revoked). Returns False on an error."""
        if self.path is None:
            return True
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            _LOG.warning("pdp token file %s is gone: no static tokens are accepted", self.path)
            with self._lock:
                self._entries, self._stamp = {}, None
            return True
        except OSError as exc:
            _LOG.error("pdp token file %s not read, no static tokens accepted: %s", self.path, exc)
            with self._lock:
                self._entries, self._stamp = {}, None  # the next poll reads it again
            return False
        stamp = hashlib.sha256(raw).digest()
        entries, errors = _parse_lines(raw)
        if errors:
            with self._lock:
                self._entries = {t: e for t, e in entries.items() if t in self._entries}
                self._stamp, kept = stamp, len(self._entries)
            _LOG.error(
                "pdp token file %s not parsed, keeping only the %d old tokens whose own line "
                "is valid: %s",
                self.path,
                kept,
                errors[0],
            )
            return False
        with self._lock:
            self._entries, self._stamp = entries, stamp
        if not entries:
            _LOG.warning("pdp token file %s holds no tokens: no static tokens accepted", self.path)
        else:
            _LOG.info("pdp token file %s reloaded: %d tokens", self.path, len(entries))
        return True

    def _maybe_reload(self) -> None:
        if self.path is None:
            return
        now = self._monotonic()
        if not self._force and now - self._checked < self.poll_s:
            return
        self._checked, self._force = now, False
        # Compare contents, not mtime and size: a same-length token rotated within one
        # file-time tick (coarse on Windows) leaves both unchanged. The file is small.
        try:
            changed = hashlib.sha256(self.path.read_bytes()).digest() != self._stamp
        except FileNotFoundError:
            changed = self._stamp is not None  # already dropped: say so once
        except OSError:
            changed = True  # reload() logs it and drops the static tokens
        if changed:
            self.reload()

    def _live(self) -> dict[str, str]:
        self._maybe_reload()
        t = self._clock()
        with self._lock:
            return {tok: c for tok, (c, exp) in self._entries.items() if exp is None or t < exp}

    def __getitem__(self, token: str) -> str:
        return self._live()[token]

    def __iter__(self) -> Iterator[str]:
        return iter(self._live())

    def __len__(self) -> int:
        return len(self._live())

    def __bool__(self) -> bool:
        return self.session_keys is not None or bool(self._entries)

    def items(self) -> Any:
        return self._live().items()


TokenSource = Mapping[str, str]  # a dict of tokens or a TokenFile


def authenticate(
    tokens: TokenSource, presented: str | None, *, sessions: bool = True
) -> Identity | None:
    """Who ``presented`` authenticates as: a per-session credential (when ``tokens`` is a
    :class:`TokenFile` with session keys and ``sessions``) or a static token. None when neither
    matches."""
    if not presented:
        return None
    keys = getattr(tokens, "session_keys", None) if sessions else None
    if keys is not None and presented.count(".") == 2:
        ident = verify_session(presented, keys)
        if ident is not None:
            return ident
    found = None
    for token, caller in tokens.items():
        # Every token compared, in constant time each: no early exit to time.
        if hmac.compare_digest(token.encode(), presented.encode()):
            found = caller
    return None if found is None else Identity(found)


def find_caller(tokens: TokenSource, presented: str | None) -> str | None:
    """The caller ``presented`` authenticates as, or None."""
    ident = authenticate(tokens, presented)
    return None if ident is None else ident.caller


def bearer_token(authorization: str) -> str | None:
    """The token of an ``Authorization: Bearer <token>`` value, or None for any other scheme."""
    return authorization[7:] if authorization[:7].lower() == "bearer " else None
