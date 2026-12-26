"""Scoped, short-lived credentials for one approved tool call, and their verifier.

When the PDP allows a tool call it can sign a credential bound to that call: an EdDSA
(Ed25519) JWT whose claims name the tool and the SHA-256 of the call's arguments in canonical
JSON, and that expires within :data:`MAX_TTL_S` seconds. A tool server that receives the call
verifies it with :func:`verify_credential` and the PDP's public key, so a call the PDP never
saw, or saw with other arguments, is refused even if it reaches the tool server directly.

Canonical JSON (the same in every SDK, see ``sdks/testdata/canonical.json``): object keys in
UTF-16 code-unit order (RFC 8785), no whitespace, strings escaped only where JSON requires it
(``"``, ``\\``, and characters below U+0020 as ``\\b \\f \\n \\r \\t`` or ``\\u00xx``), every
number as an IEEE double written the way ECMAScript writes it (``1e+21``, ``1e-7``, ``0.1``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import threading
import time
import uuid
import warnings
from collections.abc import Mapping
from decimal import Decimal
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agentsec.state import StateStore

ISSUER = "agentsec-pdp"
DEFAULT_AUDIENCE = "agentsec-tools"
MAX_TTL_S = 300  # the lane brief's ceiling: a credential outlives its decision by 5 min at most
DEFAULT_TTL_S = 120
_MAX_DEPTH = 64
MAX_SAFE_NUMBER = 2**53  # numbers this large or larger, in either sign, are refused


class CredentialError(ValueError):
    """The credential is missing, malformed, forged, expired, replayed or for another call."""


def _es_number(value: float) -> str:
    """``value`` as ECMAScript's Number::toString writes it."""
    if not math.isfinite(value):
        raise ValueError("NaN and infinity are not JSON")
    if value == 0:
        return "0"  # -0 as well
    sign = "-" if value < 0 else ""
    # repr is the shortest round-trip form, as ECMAScript requires.
    parts = Decimal(repr(abs(value))).normalize().as_tuple()
    digits = "".join(map(str, parts.digits))
    k = len(digits)
    n = int(parts.exponent) + k  # value = 0.<digits> * 10**n
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * -n + digits
    e = n - 1
    tail = f"e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + digits[0] + ("." + digits[1:] if k > 1 else "") + tail


def _string(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0xD800 <= ord(ch) <= 0xDFFF:
            # Other SDKs encode a lone surrogate as U+FFFD or '?': one digest, two values.
            raise ValueError("strings with a lone UTF-16 surrogate cannot be bound")
        elif ord(ch) < 0x20:
            out.append(
                {"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(
                    ch, f"\\u{ord(ch):04x}"
                )
            )
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_json(value: Any, _depth: int = 0) -> str:
    """``value`` (JSON types only) in the canonical form described above."""
    if _depth > _MAX_DEPTH:
        raise ValueError("arguments nest too deeply")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int | float):
        # Every SDK parses numbers as doubles, and 2**53 + 1 reads as the double 2**53: a
        # credential for 2**53 would verify 2**53 + 1. So 2**53 is refused too.
        if abs(value) >= MAX_SAFE_NUMBER:
            raise ValueError("numbers of 2**53 or more cannot be bound to a credential")
        return _es_number(float(value))
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, list | tuple):
        return "[" + ",".join(canonical_json(v, _depth + 1) for v in value) + "]"
    if isinstance(value, Mapping):
        if not all(isinstance(k, str) for k in value):
            raise ValueError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return (
            "{"
            + ",".join(f"{_string(k)}:{canonical_json(value[k], _depth + 1)}" for k in keys)
            + "}"
        )
    raise ValueError(f"{type(value).__name__} is not a JSON type")


def _exact_float(literal: str) -> float:
    """``literal`` as a double, refused unless the double is exactly the number written.

    ``1.0000000000000001`` and ``9007199254740993.0`` read as the doubles 1 and 2**53: a
    credential for those would verify arguments a decimal or big-integer parser reads as
    other numbers. ``5.0``, ``1E2`` and ``0.10`` are exact and pass. Every SDK also refuses a
    literal over 100 characters or with an exponent over 4 digits (exact decimal arithmetic on
    a megabyte of digits takes Java's BigDecimal 40 seconds).
    """
    exp = literal.lower().partition("e")[2].lstrip("+-")
    if len(literal) > 100 or len(exp) > 4:
        raise ValueError(f"number {literal[:40]} is too long to bind")
    value = float(literal)
    if not math.isfinite(value) or Decimal(literal) != Decimal(_es_number(value)):
        raise ValueError(f"number {literal[:40]} is not exactly a double and cannot be bound")
    return value


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # A tool whose parser keeps the first copy would run {"a":1,"a":2} as a=1, bound as a=2.
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("arguments with a duplicate key cannot be bound")
    return dict(pairs)


def parse_args(raw: bytes | bytearray) -> Any:
    """A tool call's arguments from the raw request bytes, as every SDK reads them: strict
    UTF-8 (no U+FFFD stand-ins), no duplicate keys, and every number exactly a double (see
    :func:`_exact_float`)."""
    return json.loads(
        bytes(raw).decode("utf-8"),
        object_pairs_hook=_unique,
        parse_float=_exact_float,
        parse_int=_exact_float,
    )


def args_digest(arguments: Any) -> str:
    """Hex SHA-256 of the arguments' canonical JSON."""
    data = canonical_json(arguments).encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    if not text or any(c not in _B64URL for c in text):
        raise CredentialError("credential is not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _crypto() -> Any:
    try:
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError(
            "scoped credentials need the 'cryptography' package (pip install "
            "'ai-agent-security-toolkit[pdp]')"
        ) from exc
    return serialization


def load_private_key(pem: Any) -> Any:
    """An Ed25519 private key from PEM bytes (an encrypted PEM reads its passphrase from
    ``AGENTSEC_KEY_PASSPHRASE_FILE`` / ``AGENTSEC_KEY_PASSPHRASE``) or a key spec
    (``file:``, ``env:``, ``kms:``; see :mod:`agentsec.keys`)."""
    _crypto()
    from agentsec.keys import load_private_key as load

    return load(pem)


def load_public_key(pem: bytes) -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = _crypto().load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("verify key must be an Ed25519 public key (PEM)")
    return key


def generate_keypair() -> tuple[bytes, bytes]:
    """(private PEM, public PEM) for a new Ed25519 signing key."""
    serialization = _crypto()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, public


def mint_credential(
    private_key: Any,
    tool: str,
    arguments: Any,
    *,
    ttl_s: int = DEFAULT_TTL_S,
    audience: str = DEFAULT_AUDIENCE,
    subject: str = "",
    session: str = "",
    now: float | None = None,
    jti: str | None = None,
) -> str:
    """A JWT allowing exactly ``tool(arguments)`` until ``now + ttl_s``. ``private_key``: an
    Ed25519 private key or a :class:`agentsec.keys.KeyRing`; its ``kid`` goes in the header."""
    from agentsec.keys import KeyRing

    if not 1 <= ttl_s <= MAX_TTL_S:
        raise ValueError(f"credential TTL must be 1..{MAX_TTL_S} seconds")
    ring = KeyRing.of(private_key)
    iat = int(time.time() if now is None else now)
    header = {"alg": "EdDSA", "typ": "JWT", "kid": ring.kid}
    claims = {
        "iss": ISSUER,
        "aud": audience,
        "sub": subject,
        "sid": session,
        "tool": tool,
        "args_sha256": args_digest(arguments),
        "iat": iat,
        "exp": iat + ttl_s,
        "jti": jti or uuid.uuid4().hex,
    }
    signing = (
        _b64(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64(json.dumps(claims, separators=(",", ":"), ensure_ascii=False).encode())
    )
    return signing + "." + _b64(ring.sign(signing.encode("ascii")))


class ReplayCache:
    """Remembers credential ids until they expire, so each credential works once."""

    def __init__(self, max_entries: int = 100_000) -> None:
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()
        self.max_entries = max_entries

    def use(self, jti: str, exp: int, now: float) -> None:
        with self._lock:
            if len(self._seen) >= self.max_entries:
                self._seen = {j: e for j, e in self._seen.items() if e > now}
            if jti in self._seen:
                raise CredentialError("credential already used")
            if len(self._seen) >= self.max_entries:
                # Fail closed rather than forget an id that could then be replayed.
                raise CredentialError("replay cache full")
            self._seen[jti] = exp


# The cache verify_credential uses when given none: replay protection is on unless a caller
# opts out with single_use=False. Process-wide, so every verifier in the process shares it.
DEFAULT_REPLAY = ReplayCache()


def verify_credential(
    token: str,
    public_key: Any,
    tool: str,
    arguments: Any,
    *,
    audience: str = DEFAULT_AUDIENCE,
    replay: ReplayCache | StateStore | None = None,
    single_use: bool = True,
    now: float | None = None,
    leeway_s: int = 5,
) -> dict[str, Any]:
    """The credential's claims if it allows ``tool(arguments)`` now; else CredentialError.

    ``public_key``: an Ed25519 public key, PEM bytes (several PEM blocks: any of them), a list
    of keys, or a :class:`agentsec.keys.KeyRing`. The header's ``kid`` picks the key, so the
    old and new keys both verify while a PDP signing key rotates. A credential without a
    ``kid`` (minted before agentsec 1.0) still verifies, with a ``DeprecationWarning``.
    ``arguments``: the parsed arguments, or the raw request bytes (strict UTF-8). Each
    credential works once: ``replay`` is the cache of used ids (default: the process-wide
    :data:`DEFAULT_REPLAY`), or an :class:`agentsec.state.StateStore` that every process and
    host behind one audience shares (``open_store(url, "credentials")``). ``single_use=False``
    turns replay protection off.
    """
    from agentsec.keys import KeyRing

    if replay is not None and not single_use:
        raise ValueError("a replay cache with single_use=False would never be used")
    from cryptography.exceptions import InvalidSignature

    ring = KeyRing.of(public_key)
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 8192:
        raise CredentialError("credential is not a JWT")
    head_b64, body_b64, sig_b64 = token.split(".")
    try:
        header = json.loads(_unb64(head_b64))
        claims = json.loads(_unb64(body_b64))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise CredentialError("credential is not a JWT") from exc
    if not isinstance(header, dict) or header.get("alg") != "EdDSA" or "crit" in header:
        raise CredentialError("credential must be signed with EdDSA")
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise CredentialError("credential kid is not a string")
    try:
        ring.verify(_unb64(sig_b64), f"{head_b64}.{body_b64}".encode("ascii"), kid)
    except InvalidSignature as exc:
        raise CredentialError("credential signature is invalid") from exc
    if kid is None:
        warnings.warn(
            "credential has no kid (minted before agentsec 1.0): accepted until 2.0",
            DeprecationWarning,
            stacklevel=2,
        )
    if not isinstance(claims, dict):
        raise CredentialError("credential claims are not an object")
    t = time.time() if now is None else now
    iat, exp = claims.get("iat"), claims.get("exp")
    if not (type(iat) is int and type(exp) is int):
        raise CredentialError("credential lacks iat/exp")
    if exp - iat > MAX_TTL_S or exp <= iat:
        raise CredentialError("credential lifetime exceeds the maximum")
    if not (math.isfinite(t) and 0 <= leeway_s <= MAX_TTL_S):
        # NaN compares false to everything: the expiry checks below would pass.
        raise CredentialError("verifier clock or leeway is not a usable number")
    if t >= exp + leeway_s:
        raise CredentialError("credential expired")
    if iat > t + leeway_s:
        raise CredentialError("credential issued in the future")
    if claims.get("iss") != ISSUER or claims.get("aud") != audience:
        raise CredentialError("credential is for another issuer or audience")
    if claims.get("tool") != tool:
        raise CredentialError("credential is for another tool")
    try:
        if isinstance(arguments, bytes | bytearray):
            arguments = parse_args(arguments)
        digest = args_digest(arguments)
    except (ValueError, RecursionError) as exc:
        raise CredentialError(f"arguments cannot be canonicalised: {exc}") from exc
    if claims.get("args_sha256") != digest:
        raise CredentialError("credential is for other arguments")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise CredentialError("credential lacks jti")
    if single_use:
        cache = DEFAULT_REPLAY if replay is None else replay
        if isinstance(cache, ReplayCache):
            cache.use(jti, exp + leeway_s, t)  # kept for as long as the check above accepts it
        else:
            _use_shared(cache, jti, exp + leeway_s - t)
    return claims


def _use_shared(store: StateStore, jti: str, ttl: float) -> None:
    """Mark ``jti`` used in a shared store, atomically; fail closed if the store cannot answer."""
    try:
        fresh = store.set_if_absent("jti:" + jti, b"1", ttl=max(ttl, 1.0))
    except Exception as exc:  # noqa: BLE001 - a store that cannot answer must not admit
        raise CredentialError(f"replay store unavailable: {type(exc).__name__}") from exc
    if not fresh:
        raise CredentialError("credential already used")
