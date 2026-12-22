"""Policy schema v2: the versioned loader, the v1 migration and the JSON Schema."""

from __future__ import annotations

import json
import warnings
from importlib import resources
from pathlib import Path

import jsonschema
import pytest
import yaml

from agentsec import __version__
from agentsec.policy import POLICY_VERSION, load_policy, migrate, migrate_text, needs_migration
from agentsec.sandbox.policy import Policy, PolicyError

FIXTURES = Path(__file__).parent / "fixtures"
V1_FILES = sorted(FIXTURES.glob("policy-v1-0.26.0*.yaml"))
EXAMPLES = Path(__file__).parent.parent / "examples"


def _schema() -> dict:
    return json.loads(resources.files("agentsec.schemas").joinpath("policy-v2.json").read_text())


@pytest.mark.parametrize("path", V1_FILES, ids=lambda p: p.name)
def test_v1_policy_from_0_26_loads_with_one_deprecation_warning(path: Path) -> None:
    with pytest.warns(DeprecationWarning, match="agentsec policy migrate") as caught:
        policy = load_policy(path)
    assert len([w for w in caught if w.category is DeprecationWarning]) == 1
    assert policy.version == POLICY_VERSION
    old = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert set(policy.tools) == set(old["tools"])


@pytest.mark.parametrize("path", V1_FILES, ids=lambda p: p.name)
def test_migrated_text_keeps_comments_and_loads_as_the_same_policy(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    new = migrate_text(text)
    assert "version: 2" in new
    assert [ln for ln in text.splitlines() if ln.startswith("#")] == [
        ln for ln in new.splitlines() if ln.startswith("#")
    ]
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        v2 = load_policy(yaml.safe_load(new))
    with pytest.warns(DeprecationWarning):
        v1 = load_policy(path)
    assert v1 == v2
    jsonschema.validate(yaml.safe_load(new), _schema())
    assert migrate_text(new) == new  # already v2: unchanged


def test_migrate_adds_version_after_the_header_comment() -> None:
    text = "# my policy\n# second line\ntools:\n  read: {}\n"
    new = migrate_text(text)
    assert new.startswith("# my policy\n# second line\n\nversion: 2\n")
    assert load_policy(yaml.safe_load(new)).version == 2


def test_v2_loads_without_warning_and_dicts_migrate_too() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert load_policy({"version": 2, "tools": {}}).version == 2
    with pytest.warns(DeprecationWarning):
        assert load_policy({"tools": {}}).version == 2
    assert migrate({"version": 1}) == {"version": 2}
    assert needs_migration({}) and not needs_migration({"version": 2})


def test_newer_version_asks_for_a_newer_agentsec() -> None:
    msg = f"policy version 3 needs a newer agentsec \\(this is {__version__}\\); upgrade agentsec"
    with pytest.raises(PolicyError, match=msg):
        load_policy({"version": 3})
    with pytest.raises(PolicyError, match="upgrade agentsec"):
        Policy.from_dict({"version": 99})


def test_unknown_key_names_the_nearest_valid_key() -> None:
    with pytest.raises(PolicyError, match="unknown key.*'tool' -> 'tools'"):
        load_policy({"version": 2, "tool": {}})
    with pytest.raises(PolicyError, match="'side_effect' -> 'side_effects'"):
        load_policy({"version": 2, "tools": {"x": {"side_effect": True}}})


def test_profile_fills_in_only_when_the_file_names_none() -> None:
    assert load_policy({"version": 2}, profile="strict").profile == "strict"
    assert load_policy({"version": 2, "profile": "monitor"}, profile="strict").profile == "monitor"


def test_from_yaml_goes_through_the_loader(tmp_path: Path) -> None:
    p = tmp_path / "p.yaml"
    p.write_text("version: 1\ntools: {}\n", encoding="utf-8")
    with pytest.warns(DeprecationWarning, match="agentsec policy migrate"):
        assert Policy.from_yaml(p).version == 2


def test_example_policies_are_v2_and_match_the_schema() -> None:
    files = sorted(EXAMPLES.glob("**/*policy*.yaml"))
    assert files
    for path in files:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if "tools" not in data or "manifest" in path.name:
            continue  # a manifest or a gateway config, not a tool policy
        jsonschema.validate(data, _schema())
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            load_policy(path)


def test_schema_lists_every_key_the_loader_accepts() -> None:
    import dataclasses

    from agentsec.sandbox import policy as P

    props = _schema()["properties"]
    tool = props["tools"]["additionalProperties"]["properties"]
    arg = props["tools"]["additionalProperties"]["properties"]["args"]["additionalProperties"]
    arg_props = arg["anyOf"][0]["properties"]

    def fields(cls: type) -> set[str]:
        return {f.name for f in dataclasses.fields(cls)} - set(P._INTERNAL_FIELDS)

    assert set(tool) == fields(P.ToolRule)
    assert set(arg_props) == fields(P.ArgRule)
    for key, cls in (
        ("taint", P.TaintPolicy),
        ("files", P.FilesPolicy),
        ("dataflow", P.DataflowPolicy),
        ("flow", P.FlowPolicy),
    ):
        assert set(props[key]["properties"]) == fields(cls), key
    with pytest.raises(PolicyError, match="unknown key"):
        Policy.from_dict({"not_in_schema": 1})
    top = {f.name for f in dataclasses.fields(P.Policy)} | {
        "arg_checks_targets_only",
        "arg_checks_native_off",
    }
    assert set(props) == top


def test_cli_policy_migrate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from agentsec.cli import main

    src = tmp_path / "p.yaml"
    src.write_text((FIXTURES / "policy-v1-0.26.0.yaml").read_text(encoding="utf-8"), "utf-8")
    assert main(["policy", "migrate", str(src), "--check"]) == 1
    assert main(["policy", "migrate", str(src)]) == 0
    assert "version: 2" in capsys.readouterr().out
    assert main(["policy", "migrate", str(src), "-o", str(src)]) == 0
    assert main(["policy", "migrate", str(src), "--check"]) == 0
    src.write_text("version: 7\n", encoding="utf-8")
    assert main(["policy", "migrate", str(src), "--check"]) == 2
    assert "upgrade agentsec" in capsys.readouterr().err
