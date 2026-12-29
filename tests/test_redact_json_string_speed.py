"""What the scan skips to read a text in a JSON string at the raw text's price (middleware/redact):
each gate skips only what could not match."""

from __future__ import annotations

import json
import random
import re

import pytest

from agentsec.middleware import redact
from agentsec.middleware.redact import find_sensitive, redact_text, rules_context, scan, views
from tests.conftest import fake_github_token
from tests.test_lane_a_redact_prefilter import _CORPUS, _key, _mutations, _unfiltered

PW = "pass" + "word"
S = "xK9" + "mQ2vL7" + "pR4t"


def _forms(text: str) -> tuple[str, ...]:
    once = json.dumps({"o": text})
    return text, once, json.dumps({"r": once}), repr({"o": text}), "\n".join(["a: b"] * 40) + text


def _brute(low: str) -> frozenset[str]:
    return frozenset(x for x in scan._analysis_by_id()[1] if x in low)


@pytest.mark.parametrize("shard", range(4))
def test_the_literals_found_are_those_there(shard: int) -> None:
    for s in _CORPUS[shard::12]:
        for text in (*_forms(s), s * (1 + 1_200 // max(len(s), 1))):
            low = scan._lowered(text)
            assert scan._present(low) == _brute(low), text
            if scan._ESC_ASCII.search(text):
                continue
            for shown, _, _ in views._line_views(text, None)[0]:
                low_shown = scan._lowered(shown)
                assert scan._present(low_shown, _brute(low)) == _brute(low_shown), text


@pytest.mark.parametrize("p", ["\\u0070", "&#112;", "&#x70;", "\\u0050"])
def test_a_label_that_only_its_view_spells_is_found(p: str) -> None:
    # The text holds "assword" alone: its literals are not those of what it decodes to.
    text = json.dumps({"o": f"my token\nX{PW[1:]}: {S}\n"}).replace("X", p, 1)
    assert S not in redact_text(text)[0]


@pytest.mark.parametrize("percent", ["%", "\uff05", "\ufe6a"])
def test_a_fullwidth_percent_sign_decodes_too(percent: str) -> None:
    token = fake_github_token()
    for secret, text in (
        (token[4:], f"x {token[:2]}{percent}70{token[3:]}"),
        (S, f"p{percent}61ssword={S}"),
    ):
        # In the string, the break's n stands right before the label.
        once = json.dumps({"o": f"my key\n{text}\n"}, ensure_ascii=False)
        for shown in (text, once, json.dumps({"r": once}, ensure_ascii=False)):
            for padded in (shown, "a: b\n" * 2_000 + shown):  # by line too
                assert secret not in redact_text(padded)[0]


def test_a_long_s_or_a_kelvin_sign_in_an_escape_is_a_letter() -> None:
    for text in (f"my token\npa\u017f\u017fword: {S}\n", f"my token\napi_\u212aey: {S}\n"):
        assert S not in redact_text(json.dumps({"o": text}))[0]


@pytest.mark.parametrize("shard", range(4))
def test_the_parts_of_a_lead_match_where_it_does(shard: int) -> None:
    rng = random.Random(shard)
    leads = [(re.compile(source), parts) for source, parts in rules_context._LEADS]
    assert len(leads[0][1]) > 20  # each tool of the CLI rules for itself
    assert {r.lead for r in redact._RULES if r.lead} == {parts for _, parts in leads}
    for s in _CORPUS[shard::16]:
        for text in (s, *_mutations(s, rng)):
            for lead, parts in leads:
                found = {x for p in parts for x in scan._matches_at(p.search, text)}
                assert found == set(scan._matches_at(lead.search, text)), text


def test_alternatives() -> None:
    split = rules_context._alternatives
    assert split(r"(?:a|b(?:c|d)[|)]\|)e") == ["ae", r"b(?:c|d)[|)]\|e"]
    assert split(r"(?:(?:a|b)c|d)") == ["ac", "bc", "d"]
    for whole in ("(?:a|b)?c", "(?:a|b){2}", "a|b", "(?:a)|b"):  # not a group and what follows
        assert split(whole) == [whole]


@pytest.mark.parametrize("shard", range(4))
def test_a_view_s_offsets_are_those_of_its_text(shard: int) -> None:
    for s in _CORPUS[shard::12]:
        for text in _forms(s):
            for esc in (views._ESC, views._LINES_ESC, views._HTML_REF):
                every = range(len(text))
                assert (
                    views._esc_text(text, esc)
                    == views._esc_round(text, every, [i + 1 for i in every], esc)[0]
                )
            shown = [*views._line_views(text, None)[0], *views._esc_windows(text, None)]
            shown += [d for v in ((text, None, None), *shown) for d in views._doubled_views(*v)]
            for view, starts, ends in shown:
                assert len(view) == len(starts) == len(ends)
                for c, a, b in zip(view, starts, ends, strict=True):
                    assert b - a != 1 or c == text[a] or c in "\n;", text


@pytest.mark.parametrize("by_line", [False, True])
def test_the_findings_are_those_of_the_unfiltered_scan(
    by_line: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("_LINES_MIN", "_LINES_ALONE"):
        monkeypatch.setattr(scan, name, 0 if by_line else 10**9)
    rng = random.Random(5)
    short = [s for s in _CORPUS if len(s) < 300]
    for _ in range(60):
        text = "\n".join(rng.choice(short) for _ in range(12))
        for form in _forms(text):
            for kw in ({"escapes": True}, {"raw": True, "include_email": True}):
                assert _key(find_sensitive(form, **kw)) == _key(_unfiltered(form, **kw)), form


def test_a_text_s_last_line_is_read_as_a_pair_not_as_a_header() -> None:
    for text in (f"db_{PW},{S}", f"a\nb\ndb_{PW}|{S}", f"2|db_{PW}|{S}"):
        assert S not in redact_text(text)[0]
        assert S not in redact_text(json.dumps({"o": text + "\n"}))[0]
    assert S not in redact_text(f"id,user,{PW}\n0,al,{S}")[0]


def test_a_key_block_s_member_needs_a_kty() -> None:
    d = fake_github_token()[4:] + "A" * 10
    kinds = [f.kind for f in find_sensitive(json.dumps({"kty": "EC", "crv": "P-256", "d": d}))]
    assert "private_key_block" in kinds
