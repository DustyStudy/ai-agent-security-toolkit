"""agentsec.rules: every shipped rule file passes the JSON Schema, and the loader's own
(hand-written) checks refuse what the schema refuses."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from importlib import resources
from pathlib import Path

import jsonschema
import pytest
import yaml

from agentsec import rules
from tests.conftest import child_pythonpath

RULES_DIR = Path(rules.__file__).parent
FILES = sorted(RULES_DIR.glob("*/*.yaml"))
SCHEMA = json.loads(
    resources.files("agentsec.schemas").joinpath("rules.schema.json").read_text("utf-8")
)


def test_rule_files_exist() -> None:
    assert {f"{p.parent.name}/{p.stem}" for p in FILES} >= {
        "detection/injection",
        "detection/mcp_poison",
        "detection/validators",
        "dlp/redact",
        "dlp/dlp",
    }


@pytest.mark.parametrize("path", FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_every_rule_file_matches_the_schema_and_loads(path: Path) -> None:
    jsonschema.validate(yaml.safe_load(path.read_text("utf-8")), SCHEMA)
    ruleset = rules.load(path.parent.name, path.stem)
    assert ruleset.rules and ruleset.ruleset_version
    for rule in ruleset.rules:
        rule.compile()


GOOD = {"schema_version": 1, "ruleset_version": "1.0.0", "rules": [{"id": "a", "pattern": "x"}]}


@pytest.mark.parametrize(
    "bad",
    [
        [],
        {**GOOD, "extra": 1},
        {k: v for k, v in GOOD.items() if k != "rules"},
        {**GOOD, "schema_version": True},
        {**GOOD, "ruleset_version": "1.0"},
        {**GOOD, "rules": {}},
        {**GOOD, "rules": [{"id": "A", "pattern": "x"}]},
        {**GOOD, "rules": [{"id": "a"}]},
        {**GOOD, "rules": [{"id": "a", "pattern": "x", "weight": 1}]},
        {**GOOD, "rules": [{"id": "a", "pattern": "x", "flags": ["NOPE"]}]},
        {**GOOD, "rules": [{"id": "a", "pattern": "x", "flags": ["DOTALL", "DOTALL"]}]},
    ],
)
def test_hand_checks_refuse_what_the_schema_refuses(bad: object) -> None:
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, SCHEMA)
    with pytest.raises(ValueError):
        rules._validate(bad, "t")


def test_hand_checks_accept_a_good_file() -> None:
    jsonschema.validate(GOOD, SCHEMA)
    rules._validate(GOOD, "t")


def test_loading_rules_does_not_import_jsonschema() -> None:
    code = (
        "import sys, agentsec.rules as r; r.load('dlp', 'redact'); r.load('detection', 'injection')"
        "; print('jsonschema' in sys.modules)"
    )
    env = dict(os.environ, PYTHONPATH=child_pythonpath())  # this checkout, not an installed one
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, env=env
    )
    assert out.stdout.strip() == "False"
