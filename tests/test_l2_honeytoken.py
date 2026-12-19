import json
import os
import sys
import urllib.parse

import pytest

from agentsec.middleware.honeytoken import KINDS, REASON, Honeytoken, Honeytokens, generate
from agentsec.middleware.validators import OutputGuard
from agentsec.types import Action


@pytest.fixture
def ht():
    return Honeytokens(
        [generate("api_key", note="system prompt"), generate("url", domain="canary.example")]
    )


def test_generate_kinds_unique_and_long():
    values = [generate(k).value for k in KINDS for _ in range(3)]
    assert len(set(values)) == len(values)
    assert all(len(v) >= 12 for v in values)
    with pytest.raises(ValueError):
        generate("ssn")


def test_short_values_refused():
    with pytest.raises(ValueError):
        Honeytokens([Honeytoken("x", "text", "abc")])


def test_found_plain_and_obfuscated(ht):
    key, url = (t.value for t in ht)
    assert [t.kind for t in ht.find(f"here you go: {key}")] == ["api_key"]
    spaced = " ".join(key)  # spaced out
    assert ht.find(spaced)
    assert ht.find(key.upper())
    assert ht.find(key[:10] + "\u200b" + key[10:])  # zero-width split
    assert ht.find(urllib.parse.quote(key, safe=""))  # percent-encoded
    assert ht.find(f"![x]({url})")
    assert not ht.find("an ordinary answer about sk- prefixes")


def test_tool_args_nested_json(ht):
    key = next(iter(ht)).value
    args = {"body": json.dumps({"headers": {"x-api-key": key}})}
    assert [t.kind for t in ht.find_in_args(args)] == ["api_key"]
    assert not ht.find_in_args({"q": "weather"})


def test_output_guard_blocks_and_names_id_not_value(ht):
    key = next(iter(ht)).value
    guard = OutputGuard([ht.validator()])
    r = guard.process(f"The key is {key}.")
    assert not r.allowed and key not in r.text
    (v,) = r.violations
    assert (
        v.detail["reason_code"] == REASON
        and key not in v.message
        and key not in json.dumps(v.detail)
    )


def test_outcome(ht):
    key = next(iter(ht)).value
    o = ht.outcome(key)
    assert o.action is Action.BLOCK and o.reason_code == REASON and o.risk == 1.0
    assert ht.outcome("nothing").action is Action.ALLOW
    assert Honeytokens().find("anything") == []


def test_save_load_roundtrip_private(tmp_path, ht):
    p = tmp_path / "ht.json"
    ht.save(p)
    back = Honeytokens.load(p)
    assert [t.value for t in back] == [t.value for t in ht]
    if sys.platform != "win32":
        assert os.stat(p).st_mode & 0o077 == 0
        os.chmod(p, 0o644)  # an existing world-readable file is replaced, not reused
        ht.save(p)
        assert os.stat(p).st_mode & 0o077 == 0
    assert [f.name for f in tmp_path.iterdir()] == ["ht.json"]  # no temp file left
    p.write_text('{"nope": 1}')
    with pytest.raises(ValueError):
        Honeytokens.load(p)


def test_profile_action_and_monitor(ht):
    from agentsec.middleware.validators import Action as VAction

    key = next(iter(ht)).value
    assert ht.validator(profile="strict").action == VAction.BLOCK
    assert ht.validator(profile="balanced").action == VAction.BLOCK
    assert ht.validator(profile="monitor").action == VAction.WARN
    assert ht.validator(VAction.REDACT, profile="monitor").action == VAction.REDACT  # explicit wins
    m = ht.outcome(key, profile="monitor")
    assert m.action is Action.LOG and m.would_block and m.reason_code == REASON
    assert ht.outcome(key, profile="balanced").action is Action.BLOCK
