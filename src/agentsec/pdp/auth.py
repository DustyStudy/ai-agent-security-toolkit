"""The PDP's caller tokens: loading the token file, and matching what a request presents."""

from __future__ import annotations

import hmac
from pathlib import Path

MIN_TOKEN_CHARS = 32
ENVOY_TOKEN_HEADER = "x-agentsec-pdp-token"  # noqa: S105 - a header name


def load_tokens(path: str | Path) -> dict[str, str]:
    """``{token: caller}`` from a file of ``<caller> <token>`` lines (``#`` comments)."""
    tokens: dict[str, str] = {}
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"token file line {n}: expected '<caller> <token>'")
        caller, token = parts
        if len(token) < MIN_TOKEN_CHARS:
            raise ValueError(f"token file line {n}: token shorter than {MIN_TOKEN_CHARS} chars")
        if token in tokens:
            raise ValueError(f"token file line {n}: token reused")
        tokens[token] = caller
    if not tokens:
        raise ValueError("token file holds no tokens")
    return tokens


def find_caller(tokens: dict[str, str], presented: str | None) -> str | None:
    """The caller whose token is ``presented``, or None."""
    if not presented:
        return None
    found = None
    for token, caller in tokens.items():
        # Every token compared, in constant time each: no early exit to time.
        if hmac.compare_digest(token.encode(), presented.encode()):
            found = caller
    return found


def bearer_token(authorization: str) -> str | None:
    """The token of an ``Authorization: Bearer <token>`` value, or None for any other scheme."""
    return authorization[7:] if authorization[:7].lower() == "bearer " else None
