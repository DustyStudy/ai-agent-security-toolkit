"""A name in composed and decomposed Unicode form is one user everywhere names are compared."""

from __future__ import annotations

import unicodedata

from agentsec.gateway.names import name_key, owner_key

NFC = unicodedata.normalize("NFC", "jos\u00e9@corp.example")
NFD = unicodedata.normalize("NFD", NFC)
assert NFC != NFD


def test_name_key_joins_forms_and_case():
    assert name_key(NFD) == name_key(NFC) == name_key(NFC.upper())


def test_owner_key_joins_forms_and_case():
    assert owner_key(NFD) == owner_key(NFC) == owner_key(NFC.upper())


SHARP = "stra\u00dfe@corp.example"  # casefold() gives "strasse": a different user's name
PLAIN = "strasse@corp.example"


def test_owner_key_does_not_join_sharp_s_and_ss():
    # One must not spend or own the other's limits and sessions.
    assert owner_key(SHARP) != owner_key(PLAIN)
    assert owner_key("STRA\u00dfE@CORP.example") == owner_key(SHARP)


def test_name_key_still_covers_the_casefolded_name():
    # Fails closed: ending sessions matches by name_key (casefold).
    assert name_key(PLAIN) == name_key(SHARP)


IOTA = "\u03b1\u0345\u0301@corp.example"  # decomposed alpha, iota subscript, acute


def test_name_key_is_canonical_caseless():
    assert name_key(IOTA) == name_key(unicodedata.normalize("NFC", IOTA))
    assert name_key(owner_key("\u1fbc\u0342")) == name_key("\u1fbc\u0342")
