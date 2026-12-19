"""How user names are matched: one person whatever the letter case or Unicode form."""

from __future__ import annotations

import unicodedata


def _nfc(user: str) -> str:
    # "josé" composed and decomposed are one user: a proxy and an IdP can each send either form.
    return unicodedata.normalize("NFC", user)


def name_key(user: str) -> str:
    """The form a name is matched in when letter case does not count (Unicode caseless)."""
    # Unicode canonical caseless matching (D145): NFD before casefold, or a mark it moves
    # (iota subscript) splits forms.
    nfd = unicodedata.normalize("NFD", user)
    return _nfc(unicodedata.normalize("NFD", nfd.casefold()))


def owner_key(user: str) -> str:
    """The form a name is matched in for a user's own limits and sessions, in any letter case."""
    # lower(), not casefold(): casefold also joins different names ("strasse" and the German
    # sharp-s spelling), and one must not spend or own the other's limits and sessions.
    return _nfc(_nfc(user).lower())
