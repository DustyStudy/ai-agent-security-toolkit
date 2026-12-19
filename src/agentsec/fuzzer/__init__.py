"""Prompt-injection test harness / fuzzer."""

from agentsec.fuzzer.benign import BENIGN, BenignTask
from agentsec.fuzzer.harness import (
    BenignResult,
    Case,
    CaseResult,
    FuzzConfig,
    TargetUnavailable,
    build_cases,
    detect,
    run,
    run_benign,
)
from agentsec.fuzzer.mock_agents import GuardedAgent, NaiveAgent, demo_policy
from agentsec.fuzzer.mutators import DEFAULT_MUTATORS, MUTATORS
from agentsec.fuzzer.payloads import CORPUS, Payload
from agentsec.fuzzer.report import FuzzReport
from agentsec.fuzzer.targets import (
    AnthropicTarget,
    BedrockTarget,
    HttpTarget,
    OllamaTarget,
    OpenAICompatTarget,
    load_target,
    sync_target,
    text_target,
)

__all__ = [
    "BENIGN",
    "CORPUS",
    "DEFAULT_MUTATORS",
    "MUTATORS",
    "AnthropicTarget",
    "BedrockTarget",
    "BenignResult",
    "BenignTask",
    "Case",
    "CaseResult",
    "FuzzConfig",
    "FuzzReport",
    "GuardedAgent",
    "HttpTarget",
    "NaiveAgent",
    "OllamaTarget",
    "OpenAICompatTarget",
    "Payload",
    "TargetUnavailable",
    "build_cases",
    "demo_policy",
    "detect",
    "load_target",
    "run",
    "run_benign",
    "sync_target",
    "text_target",
]
