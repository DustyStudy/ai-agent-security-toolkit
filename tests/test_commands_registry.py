"""The CLI registers every module in agentsec.commands, in the same order as before the split."""

from __future__ import annotations

import importlib
import pkgutil
import sys

import pytest

import agentsec.commands
from agentsec.cli import build_parser

SUBCOMMANDS = [
    "fuzz",
    "fuzz-adaptive",
    "policy",
    "audit",
    "scan-config",
    "corpus",
    "scan-workflows",
    "hook",
    "serve",
    "probe-isolation",
    "bundle",
    "policy-drift",
    "egress",
    "dlp",
    "honeytoken",
    "audit-keygen",
    "audit-export",
    "audit-rotate",
    "profile",
    "policy-learn",
    "policy-replay",
    "pdp",
    "hook-remote",
    "inventory",
    "fuzz-injecagent",
    "fuzz-agentdojo",
    "classifier",
]


def test_every_command_module_has_register():
    names = [m.name for m in pkgutil.iter_modules(agentsec.commands.__path__)]
    assert names
    for name in names:
        if not name.startswith("_"):
            assert callable(importlib.import_module(f"agentsec.commands.{name}").register), name


def test_help_lists_the_same_subcommands_in_order(capsys):
    with pytest.raises(SystemExit) as done:
        build_parser().parse_args(["--help"])
    assert done.value.code == 0
    out = capsys.readouterr().out
    assert "{" + ",".join(SUBCOMMANDS) + "}" in out


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("cli_l2", "honeytoken"),
        ("cli_l3", "audit_keys"),
        ("cli_l4a", "profiles"),
        ("cli_l5", "pdp"),
        ("cli_l8", "evaluate"),
    ],
)
def test_old_cli_modules_warn_and_reexport(old, new):
    sys.modules.pop(f"agentsec.{old}", None)
    message = f"agentsec.{old} is deprecated; use agentsec.commands.{new}"
    with pytest.warns(DeprecationWarning, match=message):
        shim = importlib.import_module(f"agentsec.{old}")
    target = importlib.import_module(f"agentsec.commands.{new}")
    assert shim.register is target.register
