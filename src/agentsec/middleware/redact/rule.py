"""Finding, the rule record, and the match checks the rules share (cards, JWKs, value units)."""

from __future__ import annotations

import base64
import bisect
import functools
import re
from collections.abc import Callable
from dataclasses import dataclass

from agentsec import rules


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    category: str  # "secret" or "pii"

    def preview(self, text: str) -> str:
        """A safe preview: never echoes more than the first 4 characters."""
        return text[self.start : self.start + 4] + "…"


_LUHN_DOUBLED = (0, 2, 4, 6, 8, 1, 3, 5, 7, 9)  # twice a digit, less 9 when over 9


def _luhn_ok(candidate: str) -> bool:
    digits = list(map(int, filter(str.isdigit, candidate)))
    if not 13 <= len(digits) <= 19:
        return False
    doubled = map(_LUHN_DOUBLED.__getitem__, digits[-2::-2])
    return (sum(digits[::-2]) + sum(doubled)) % 10 == 0


# (first digits, valid lengths) per card network. A Luhn-valid run of digits with no network
# prefix is an order number or a timestamp one time in ten, not a card.
_CARD_NETWORKS: tuple[tuple[tuple[int, int], tuple[int, ...]], ...] = (
    ((4, 4), (13, 16, 19)),  # Visa
    ((51, 55), (16,)),  # Mastercard
    ((2221, 2720), (16,)),  # Mastercard 2-series
    ((34, 34), (15,)),  # Amex
    ((37, 37), (15,)),
    ((6011, 6011), (16, 17, 18, 19)),  # Discover
    ((644, 649), (16, 17, 18, 19)),
    ((65, 65), (16, 17, 18, 19)),
    ((35, 35), (16, 17, 18, 19)),  # JCB
    ((30, 30), (14, 15, 16, 17, 18, 19)),  # Diners
    ((36, 36), (14, 15, 16, 17, 18, 19)),
    ((38, 39), (14, 15, 16, 17, 18, 19)),
    ((62, 62), (16, 17, 18, 19)),  # UnionPay
)


def _card_ok(candidate: str) -> bool:
    """Luhn, a known network prefix and length, and one consistent grouping."""
    if candidate[:1] in ("0", "1", "7", "8", "9"):  # no network's: most numbers stop here
        return False
    if not _luhn_ok(candidate):
        return False
    digits = "".join(c for c in candidate if c.isdigit())
    seps = set(candidate) - set(digits)
    if len(seps) > 1:
        return False
    if seps:
        groups = [len(g) for g in candidate.split(seps.pop())]
        if not (
            all(n == 4 for n in groups[:-1])
            and 1 <= groups[-1] <= 4  # 4-4-4-4(-3)
            or groups in ([4, 6, 5], [4, 6, 4])  # Amex, Diners
        ):
            return False
    for (low, high), lengths in _CARD_NETWORKS:
        width = len(str(low))
        if low <= int(digits[:width]) <= high and len(digits) in lengths:
            return True
    return False


@dataclass(frozen=True)
class _Rule:
    kind: str
    category: str
    pattern: re.Pattern[str]
    check: Callable[[re.Match[str]], bool] | None = None  # vets a match before it counts
    group: int = 0
    # What a value cut at its length cap runs on through (to its closing quote), matched at the
    # group's end: a long secret is redacted whole, not only its first 4096 characters. A
    # function of the match when the closer is one of its groups (see _rest_to).
    rest: re.Pattern[str] | Callable[[re.Match[str]], re.Pattern[str]] | None = None
    # The start of ``pattern``, when several rules share it, as its alternatives: where one
    # matches is found once per text, and each rule is tried only there.
    lead: tuple[re.Pattern[str], ...] = ()


Rule = _Rule


def _discord_id(match: re.Match[str]) -> bool:
    """A Discord bot token's first part decodes to the bot's numeric user id."""
    head = match.group(0).split(".", 1)[0]
    try:
        return base64.b64decode(head + "=" * (-len(head) % 4), altchars=b"-_").isdigit()
    except ValueError:
        return False


def _b64_head(text: str) -> bytes:
    """The first bytes a (possibly line-wrapped) base64 run decodes to, leading blanks
    stripped (b"" if it does not decode). 512 bytes: a PEM header can run past 96."""
    run = re.sub(r"\s+|\\[rn]", "", text[:1024])[:684]
    try:
        return base64.b64decode(run[: len(run) - len(run) % 4]).lstrip()
    except ValueError:
        return b""


# Literal detection patterns live in rules/dlp/redact.yaml; the ones joined from fragments, or
# built in loops, stay in code because their source is computed.
_PATTERNS = rules.load("dlp", "redact")

# The base64 of "-----BEGIN " after no, or a few, leading blanks (each only its fixed chars).
_B64_BEGIN = "|".join(
    base64.b64encode(p).decode()[: len(p) * 4 // 3]
    for p in (b"-----BEGIN ", b"\n-----BEGIN ", b"\r\n-----BEGIN ", b" -----BEGIN ")
)

# "kty" with a real key type: JSON (also escaped inside a string), a Python repr or YAML.
_JWK_KTY = _PATTERNS.compile("named.jwk_kty")
_JWK_WINDOW = 16384


@functools.lru_cache(maxsize=4)
def _kty_spots(s: str) -> list[int]:
    # Once per text (str caches its hash): a scan per member was quadratic in the members.
    return [m.start() for m in _JWK_KTY.finditer(s)]


def _in_jwk(m: re.Match[str]) -> bool:
    """A "kty" member sits within 16 KiB of the match. No brace scoping: a nested object
    (multi-prime "oth"), escaped JSON and YAML defeated it."""
    spots = _kty_spots(m.string)
    i = bisect.bisect_left(spots, m.start() - _JWK_WINDOW)
    return i < len(spots) and spots[i] <= m.end() + _JWK_WINDOW


def _rest_to(unit: Callable[[str], str], group: int) -> Callable[[re.Match[str]], re.Pattern[str]]:
    """``rest`` for a value that ends at the quote in ``group``: ``unit(quote)`` reads one of
    its characters (re caches the compiled pattern)."""
    return lambda m: re.compile("(?:" + unit(re.escape(m.group(group))) + ")*+")


def _capped(unit: str, closer: str) -> str:
    """A quoted value's group: at most 4096 ``unit``s, then its ``closer`` or (cut at the cap)
    more of it, which the rule's ``rest`` reads on through. Possessive: one parse, linear."""
    return "((?:" + unit + "){1,4096}+)(?:" + closer + "|(?=" + unit + "))"


def _json_unit(q: str) -> str:
    return "(?!" + q + r")(?:[^\\\n]|\\.)"


def _call_unit(q: str) -> str:  # no blanks: a call argument that is one token
    return "(?!" + q + r")(?:[^\\\s]|\\.)"


def _sql_unit(q: str) -> str:  # SQL doubles a quote inside its string ('it''s')
    return "(?:(?!" + q + r")[^\\\n]|\\.|" + q + q + ")"
