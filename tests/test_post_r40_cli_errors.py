"""Post-r40 product test: CLI errors on bad YAML, --max-asr range, token list case, enum lint."""

from __future__ import annotations

import pytest
import yaml

from agentsec.cli import main
from agentsec.gateway.tokens import TokenStore
from agentsec.sandbox.policy import Policy, PolicyError, load_yaml_strict

SECRET = "hunter2-not-for-logs"
BAD = f"tools:\n  x: [\n    password: {SECRET}\n"  # an unclosed flow sequence


@pytest.mark.parametrize(
    "argv",
    [
        ["policy", "validate", "{f}"],
        ["policy", "check", "{f}", "--tool", "x"],
        ["threatmodel", "render", "{f}"],
        ["serve", "--config", "{f}", "--check"],
    ],
)
def test_bad_yaml_is_a_one_line_error_without_the_file_text(tmp_path, capsys, argv):
    f = tmp_path / "bad.yaml"
    f.write_text(BAD, encoding="utf-8")
    assert main([a.format(f=f) for a in argv]) == 2
    err = capsys.readouterr().err
    assert "invalid YAML (" in err and "line " in err
    assert "Traceback" not in err and SECRET not in err


def test_strict_loader_error_is_both_policy_and_yaml_error():
    with pytest.raises(PolicyError) as info:
        load_yaml_strict(BAD)
    assert isinstance(info.value, yaml.YAMLError)  # callers that catch YAMLError keep working
    assert SECRET not in str(info.value)


@pytest.mark.parametrize("value", ["5", "-1", "1.5", "nan"])
def test_max_asr_outside_0_to_1_is_refused(value, capsys):
    with pytest.raises(SystemExit) as info:
        main(["fuzz", "--target", "builtin:guarded", "--quiet", "--max-asr", value])
    assert info.value.code == 2
    assert "from 0 to 1" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0", "0.05", "1"])
def test_max_asr_in_range_is_accepted(value):
    cats = ["--categories", "tool_misuse,exfiltration,prompt_leak"]
    assert main(["fuzz", "--target", "builtin:guarded", "--quiet", *cats, "--max-asr", value]) == 0


def test_token_list_user_matches_any_case_like_revoke(tmp_path, capsys):
    store_path = tmp_path / "tokens.db"
    store = TokenStore(str(store_path))
    store.issue("Bob@corp.example", (), "laptop", 3600, 10)
    store.issue("alice@corp.example", (), "other", 3600, 10)
    store.close()
    cfg = tmp_path / "gw.yaml"
    cfg.write_text(f"tokens:\n  store: {store_path.as_posix()}\n", encoding="utf-8")
    assert main(["token", "list", "--config", str(cfg), "--user", "BOB@corp.example"]) == 0
    out = capsys.readouterr().out
    assert "Bob@corp.example" in out and "alice" not in out
    # The gateway's own listing (a signed-in user's tokens) stays exact.
    store = TokenStore(str(store_path))
    assert store.list(user="BOB@corp.example") == []
    store.close()


def test_strict_lint_counts_an_enum_as_a_bound():
    policy = Policy.from_dict(
        {
            "version": 1,
            "tools": {
                "t": {"args": {"mode": {"type": "string", "enum": ["a", "b"]}, "free": {}}},
            },
        }
    )
    notes = policy.lint()
    assert not any("t.mode" in n for n in notes)
    assert any("t.free: unbounded string" in n for n in notes)
