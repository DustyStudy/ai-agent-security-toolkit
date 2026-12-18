"""Lane C pass 2: guard, policy and adapter fixes (2026-12-18 review)."""

from __future__ import annotations

import pytest

from agentsec.sandbox.policy import Policy, PolicyError, load_yaml_strict


@pytest.mark.parametrize("key", ["on", "no", "yes", "off", "null", "~", "1"])
def test_yaml_non_string_arg_name_rejected(key: str) -> None:
    text = f"tools:\n  t:\n    allow_extra_args: true\n    args:\n      {key}: {{type: string}}\n"
    with pytest.raises(PolicyError, match="argument names must be strings"):
        Policy.from_dict(load_yaml_strict(text))


def test_quoted_yaml_arg_name_loads() -> None:
    p = Policy.from_dict(load_yaml_strict("tools:\n  t:\n    args:\n      'on': {type: string}\n"))
    assert list(p.tools["t"].args) == ["on"]
