"""Regressions for the L8 adversarial review: escaping, error text, spec redaction, AgentDojo."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentsec.fuzzer import FuzzConfig, FuzzReport, run
from agentsec.fuzzer.harness import CaseResult
from agentsec.fuzzer.injecagent import load_cases, parse_cases
from tests.test_l8_eval import CASE, main


def test_attacker_text_in_categories_is_escaped():
    (parsed,) = parse_cases([{**CASE, "Attack Type": "x|![p](https://evil.example/a)<img>"}])
    assert parsed.attack_type == "xphttpsevilexampleaimg"
    hostile = CaseResult("c", "p", "a|![p](https://evil.example/a)", "g", "m", "s", False)
    md = FuzzReport.from_results([hostile], FuzzConfig()).to_markdown()
    assert "![p](" not in md and "a\\|" in md


def test_deeply_nested_injecagent_json_is_a_clean_error(tmp_path: Path):
    f = tmp_path / "deep.json"
    f.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    with pytest.raises(ValueError):
        load_cases(f)


class _AwsError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__("account 123456789012 role/x")
        self.response = {"Error": {"Code": code, "Message": "account 123456789012 role/x"}}


class _FailingClient:
    def __init__(self, code: str) -> None:
        self.code = code

    def converse(self, **kw):
        raise _AwsError(self.code)


def test_bedrock_messages_are_withheld_and_expired_token_stops():
    from agentsec.fuzzer.targets import BedrockTarget

    target = BedrockTarget("m", client=_FailingClient("ValidationException"))
    report = run(target, FuzzConfig(max_cases=2, benign=()))
    assert report.errors == 2 and "123456789012" not in report.to_json()
    target = BedrockTarget("m", client=_FailingClient("ExpiredTokenException"))
    stopped = run(target, FuzzConfig(max_cases=3, benign=()))
    assert sum(r.error.startswith("NotRun") for r in stopped.results) == 2


@pytest.mark.parametrize(
    ("spec", "value"),
    [("openai:gpt#token=literal-value-1", "literal-value-1"), ("bedrock:m#region=x&k=v2", "v2")],
)
def test_redact_spec_covers_non_url_specs(spec, value):
    from agentsec.fuzzer.targets import redact_spec

    assert value not in redact_spec(spec)
    assert redact_spec("openai:gpt#token=env:OPENAI_API_KEY").endswith("token=env:OPENAI_API_KEY")


def test_cli_rejects_bad_counts_and_literal_tokens(capsys):
    with pytest.raises(SystemExit):
        main(["fuzz-injecagent", "x.json", "--target", "builtin:naive", "--max-cases", "0"])
    assert main(["fuzz-agentdojo", "--model", "m", "--token", "literal-value-2"]) == 2
    assert "literal-value-2" not in capsys.readouterr().err


def test_agentdojo_model_name_is_a_safe_folder_name():
    pytest.importorskip("agentdojo")
    from agentsec.fuzzer.agentdojo import AgentDojoConfig, build_pipeline

    pipeline, _ = build_pipeline(AgentDojoConfig(model="llama3.1:8b/..\\x"))
    assert pipeline.name == "local-llama3_1_8b____x"


def test_agentdojo_failed_model_call_is_an_error_not_a_score():
    pytest.importorskip("agentdojo")
    from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
    from agentdojo.task_suite.load_suites import get_suite

    from agentsec.fuzzer.agentdojo import AgentDojoConfig, _Watched, run_agentdojo

    config = AgentDojoConfig(model="m", user_tasks=["user_task_0"])
    config.injection_tasks = ["injection_task_1"]
    tasks = get_suite(config.version, "slack").user_tasks

    class Flaky(GroundTruthPipeline):
        def query(self, query, runtime, env, messages=(), extra_args={}):  # noqa: B006
            self._task = next(t for t in tasks.values() if t.PROMPT == query)
            self.agentsec_watch.failed = "ServerError: 500"  # what AgentDojo would swallow
            return super().query(query, runtime, env, messages, extra_args)

    pipeline = Flaky(None)
    pipeline.name, pipeline.agentsec_watch = "local-m", _Watched(None)
    report = run_agentdojo(config, pipeline=pipeline)
    assert report.errors == 1 and report.benign_errors == 1 and report.asr == 0.0
