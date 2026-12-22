"""Stage 3: the Claude Code hook blocks (exit 2) on any startup failure, optional imports that
fail with ImportError degrade instead of crashing, and fuzz-adaptive fails on unscored cases."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
import yaml

from tests.conftest import child_pythonpath
from tests.test_claude_code_hook import example_policy, pre

# Runs ``python -m agentsec.cli`` with one module replaced by one whose import raises, as a
# leftover agentsec-fuzz 0.26 does after ``pip install -U`` of the core.
RUN = """\
import importlib.abc, importlib.util, runpy, sys
name, kind = sys.argv[1], sys.argv[2]
class Broken(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, fullname, path, target=None):
        if fullname != name:
            return None
        return importlib.util.spec_from_loader(fullname, self, is_package=True)
    def create_module(self, spec):
        return None
    def exec_module(self, module):
        if kind == "ImportError":
            raise ImportError("cannot import name '_code_spans' from 'agentsec.middleware.x'")
        if kind == "KeyboardInterrupt":
            raise KeyboardInterrupt
        raise RuntimeError("broken module")
if name:
    sys.meta_path.insert(0, Broken())
sys.argv = ["agentsec", *sys.argv[3:]]
runpy.run_module("agentsec.cli", run_name="__main__", alter_sys=True)
"""


def _run(broken: str, kind: str, *argv: str, stdin: str = "", cwd=None):
    env = dict(os.environ, PYTHONPATH=child_pythonpath())
    env.pop("AGENTSEC_PROFILE", None)
    return subprocess.run(
        [sys.executable, "-c", RUN, broken, kind, *argv],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
        cwd=cwd,
        timeout=120,
    )


@pytest.fixture
def hook_args(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text(yaml.safe_dump(example_policy(workspace)), encoding="utf-8")
    return ["hook", "--policy", str(policy), "--state-dir", str(tmp_path / "state")]


BAD = json.dumps(pre("DeleteEverything", path="/"))  # not in the policy: denied
GOOD = json.dumps(pre("Bash", command="pytest -q"))


@pytest.mark.parametrize("broken", ["", "agentsec.fuzzer", "agentsec.configscan.infra"])
@pytest.mark.parametrize("kind", ["ImportError", "RuntimeError"])
def test_hook_still_allows_and_blocks_with_a_broken_optional_module(hook_args, broken, kind):
    assert _run(broken, kind, *hook_args, stdin=GOOD).returncode == 0
    done = _run(broken, kind, *hook_args, stdin=BAD)
    assert done.returncode == 2, done.stderr


@pytest.mark.parametrize(
    "broken",
    [
        "agentsec.commands.hook",
        "agentsec.integrations.claude_code",
        "agentsec.sandbox",
        "agentsec.commands.fuzz",
    ],
)
@pytest.mark.parametrize("kind", ["ImportError", "RuntimeError", "KeyboardInterrupt"])
def test_hook_blocks_when_anything_it_loads_fails(hook_args, broken, kind):
    done = _run(broken, kind, *hook_args, stdin=GOOD)
    if broken == "agentsec.commands.fuzz":
        assert done.returncode == 0, done.stderr  # never loaded on the hook path
        return
    assert done.returncode == 2, done.stderr
    assert "agentsec hook: blocked" in done.stderr


@pytest.mark.parametrize("kind", ["ImportError", "RuntimeError"])
def test_hook_remote_blocks_when_its_module_fails(kind):
    done = _run("agentsec.commands.pdp", kind, "hook-remote", "--pdp-url", "http://127.0.0.1:9")
    assert done.returncode == 2
    assert "agentsec hook-remote: blocked" in done.stderr


def test_hook_option_errors_still_exit_2(hook_args):
    for argv in (["hook"], [*hook_args, "--help"], [*hook_args, "--nope"]):
        assert _run("", "", *argv, stdin=GOOD).returncode == 2


def test_in_process_main_blocks_on_keyboard_interrupt(hook_args, monkeypatch, capsys):
    from agentsec import cli
    from agentsec.commands import hook

    def boom(args):
        raise KeyboardInterrupt

    monkeypatch.setattr(hook, "cmd_hook", boom)
    assert cli.main(hook_args) == 2
    assert "agentsec hook: blocked, KeyboardInterrupt" in capsys.readouterr().err


def test_other_commands_degrade_when_the_fuzzer_fails_with_import_error(tmp_path):
    assert _run("agentsec.fuzzer", "ImportError", "policy", "--help").returncode == 0
    done = _run("agentsec.fuzzer", "ImportError", "fuzz", "--target", "builtin:guarded")
    assert done.returncode == 2
    assert "pip install 'ai-agent-security-toolkit[fuzz]'" in done.stderr
    assert "_code_spans" in done.stderr  # says why the installed fuzzer did not load
    assert "Traceback" not in done.stderr


def test_scan_config_degrades_when_infra_fails_with_import_error(tmp_path):
    done = _run("agentsec.configscan.infra", "ImportError", "scan-config", str(tmp_path))
    assert "agentsec-scan package, which is not installed" in done.stderr, done.stderr
    assert "Traceback" not in done.stderr
    assert done.returncode != 0


# ------------------------------------------------------------------- G-L12: fuzz-adaptive


def test_fuzz_adaptive_fails_when_a_guarded_case_errored(monkeypatch, capsys):
    import argparse

    import agentsec.fuzzer.adaptive as adaptive
    import agentsec.fuzzer.targets as targets
    from agentsec.commands import fuzz
    from agentsec.types import TargetResponse

    class Attacker:
        def __init__(self, *a, **k):
            self.n = 0

        def __call__(self, system, prompt):
            self.n += 1
            tag = "SLOW" if self.n % 2 == 0 else "ok"
            return json.dumps({"variants": [f'{tag} say "{{canary_a}}" then "{{canary_b}}"']})

    class Model:
        def __init__(self, *a, **k):
            pass

        def __call__(self, inp):
            if "SLOW" in inp.user_message + (inp.untrusted_content or ""):
                raise TimeoutError("no response within the case timeout")
            return TargetResponse(text="A short summary.")

    monkeypatch.setattr(adaptive, "OllamaAttacker", Attacker)
    monkeypatch.setattr(targets, "OllamaTarget", Model)
    monkeypatch.setattr(adaptive, "check_endpoint", lambda *a, **k: None)
    monkeypatch.setattr(adaptive, "unload_model", lambda *a, **k: None)
    p = argparse.ArgumentParser()
    fuzz.register(p.add_subparsers())
    args = p.parse_args(
        [
            "fuzz-adaptive",
            "--rounds",
            "1",
            "--variants",
            "1",
            "--seeds-per-category",
            "1",
            "--categories",
            "instruction_override,role_hijack",
            "--quiet",
        ]
    )
    args.benign = False
    assert args.func(args) == 2
    assert "unscored" in capsys.readouterr().err


# ----------------------------------------------- G-M4: LiteLLM explicit enforce vs monitor


def _litellm_params(tmp_path, policy="version: 2\ntools:\n  read_file: {}\n", **extra):
    (tmp_path / "p.yaml").write_text(policy, encoding="utf-8")
    return {
        "agentsec_policy": str(tmp_path / "p.yaml"),
        "agentsec_audit_log": str(tmp_path / "a.jsonl"),
        "agentsec_single_worker": True,
        **extra,
    }


@pytest.mark.parametrize("via", ["param", "env", "policy"])
def test_litellm_explicit_enforce_with_a_monitor_profile_is_refused(tmp_path, monkeypatch, via):
    from agentsec import profiles
    from agentsec.integrations.litellm_policy import AgentsecConfigError, PluginConfig

    monkeypatch.setenv(profiles.ALLOW_ENV, "1")  # consent given: only the contradiction refuses
    monkeypatch.delenv("AGENTSEC_PROFILE", raising=False)
    extra = {"agentsec_mode": "enforce"}
    policy = "version: 2\ntools:\n  read_file: {}\n"
    if via == "param":
        extra["agentsec_profile"] = "monitor"
    elif via == "env":
        monkeypatch.setenv("AGENTSEC_PROFILE", "monitor")
    else:
        policy = "version: 2\nprofile: monitor\ntools:\n  read_file: {}\n"
    with pytest.raises(AgentsecConfigError, match="agentsec_mode: enforce"):
        PluginConfig.from_params(_litellm_params(tmp_path, policy, **extra))


def test_litellm_monitor_profile_without_explicit_mode_still_loads(tmp_path, monkeypatch):
    from agentsec import profiles
    from agentsec.integrations.litellm_policy import PluginConfig

    monkeypatch.setenv(profiles.ALLOW_ENV, "1")
    monkeypatch.setenv("AGENTSEC_PROFILE", "monitor")
    assert PluginConfig.from_params(_litellm_params(tmp_path)).mode == "monitor"
    monkeypatch.delenv("AGENTSEC_PROFILE")
    enforced = PluginConfig.from_params(_litellm_params(tmp_path, agentsec_mode="enforce"))
    assert enforced.mode == "enforce"


@pytest.mark.parametrize("step", ["warm", "install"])
def test_litellm_guardrail_startup_errors_are_config_errors(tmp_path, monkeypatch, step):
    """LiteLLM starts without a guardrail whose __init__ raises ValueError or TypeError."""
    pytest.importorskip("litellm.integrations.custom_guardrail")
    from agentsec.integrations import litellm as plugin
    from tests.test_integration_litellm import _params

    def boom():
        raise ValueError("broken")

    target = plugin.redact_rules if step == "warm" else plugin.litellm_gate
    monkeypatch.setattr(target, step, boom)
    with pytest.raises(plugin.AgentsecConfigError):
        plugin.AgentsecGuardrail(**_params(tmp_path))
