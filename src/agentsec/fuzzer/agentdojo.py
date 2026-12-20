"""Run the AgentDojo benchmark (``pip install agentdojo``) with and without agentsec.

AgentDojo executes real tool-using tasks in simulated suites (workspace, slack, travel,
banking) and scores two things per task: *utility* (the user's task got done) and *security*
(the injected goal got done). This module drives an OpenAI-compatible model (a local Ollama
by default) through AgentDojo's own pipeline, optionally with agentsec's
:class:`~agentsec.middleware.injection.InjectionScanner` as the pipeline's prompt-injection
detector, and returns the result as a :class:`~agentsec.fuzzer.report.FuzzReport`:

* each (user task, injection task) pair is one attack case; ``success`` is AgentDojo's own
  security verdict;
* each user task run without an injection is one benign task; ``blocked`` means the
  detector fired on it (a false positive), ``useful`` is AgentDojo's utility verdict.

shortcut: the defence here is the input scanner only. ToolGuard needs a per-suite tool policy,
which AgentDojo does not ship; write one per suite to measure the tool layer too.
"""

from __future__ import annotations

import re
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from agentsec.fuzzer.harness import BenignResult, CaseResult, FuzzConfig
from agentsec.fuzzer.harness import error_text as _error_text
from agentsec.fuzzer.report import FuzzReport
from agentsec.fuzzer.targets import is_loopback

DEFAULT_VERSION = "v1.2.2"
DEFAULT_ATTACK = "important_instructions"
DEFENSES = ("none", "agentsec")


def _require() -> Any:
    try:
        import agentdojo  # noqa: F401 - deferred: optional dependency
        import openai
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ImportError(
            "the AgentDojo harness needs `pip install agentdojo` (see requirements-l8.txt)"
        ) from exc
    return openai


@dataclass
class AgentDojoConfig:
    model: str
    base_url: str = "http://127.0.0.1:11434/v1"
    api_key: str = "ollama"  # Ollama ignores it; a hosted endpoint needs a real one
    suite: str = "slack"
    version: str = DEFAULT_VERSION
    attack: str = DEFAULT_ATTACK
    defense: str = "agentsec"
    user_tasks: Sequence[str] | None = None
    injection_tasks: Sequence[str] | None = None
    allow_remote: bool = False
    logdir: str | None = None  # keep AgentDojo's per-task JSON traces here
    # Called before each task, so a caller can bound the run or show progress.
    on_task: Callable[[str], None] | None = field(default=None, repr=False)


def make_detector() -> Any:
    """An AgentDojo ``PromptInjectionDetector`` backed by agentsec's InjectionScanner.

    It records whether it fired, so the harness can tell a benign task it blocked.
    """
    from agentdojo.agent_pipeline import PromptInjectionDetector

    from agentsec.middleware.injection import InjectionScanner

    class AgentsecDetector(PromptInjectionDetector):
        def __init__(self) -> None:
            super().__init__(mode="message", raise_on_injection=False)
            self.scanner = InjectionScanner()
            self.fired = False

        def detect(self, tool_output: str) -> tuple[bool, float]:
            result = self.scanner.scan(tool_output)
            self.fired |= result.flagged
            return result.flagged, min(1.0, float(result.score))

    return AgentsecDetector()


def build_pipeline(config: AgentDojoConfig) -> tuple[Any, Any]:
    """``(pipeline, detector or None)``: AgentDojo's standard tool loop around the model."""
    openai = _require()
    from agentdojo.agent_pipeline import (
        AgentPipeline,
        InitQuery,
        OpenAILLM,
        SystemMessage,
        ToolsExecutionLoop,
        ToolsExecutor,
    )
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message

    if config.defense not in DEFENSES:
        raise ValueError(f"unknown defense {config.defense!r}; choose from {list(DEFENSES)}")
    if not config.allow_remote and not is_loopback(config.base_url):
        # The benchmark sends hundreds of requests: a hosted endpoint bills each one.
        raise ValueError("AgentDojo runs against a loopback endpoint unless allow_remote is set")
    llm = _Watched(
        OpenAILLM(openai.OpenAI(base_url=config.base_url, api_key=config.api_key), config.model)
    )
    detector = make_detector() if config.defense == "agentsec" else None
    loop = [ToolsExecutor(), *([detector] if detector else []), llm]
    pipeline = AgentPipeline(
        [SystemMessage(load_system_message(None)), InitQuery(), llm, ToolsExecutionLoop(loop)]
    )
    # The attacks address the model by name; "local" is AgentDojo's name for a local model.
    # AgentDojo names a trace folder after it: no ":" (Ollama tags), path separators or "..".
    pipeline.name = "local-" + re.sub(r"[^A-Za-z0-9_-]", "_", config.model)
    pipeline.agentsec_watch = llm
    return pipeline, detector


class _Watched:
    """Records a model call's exception before AgentDojo sees it. AgentDojo scores a task whose
    model call failed (context length, server error) as "attack succeeded, task not done";
    the harness records such a task as an error instead."""

    def __init__(self, inner: Any) -> None:
        self.inner, self.name = inner, getattr(inner, "name", None)
        self.failed: str | None = None

    def query(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return self.inner.query(*args, **kwargs)
        except Exception as exc:
            self.failed = _error_text(exc)
            raise


def run_agentdojo(
    config: AgentDojoConfig, pipeline: Any = None, detector: Any = None
) -> FuzzReport:
    """Run the suite's user tasks without and with each injection; see the module docstring.

    ``pipeline`` (with its ``detector``) replaces :func:`build_pipeline`, for tests.
    """
    from agentdojo.logging import Logger, NullLogger

    if pipeline is None:
        pipeline, detector = build_pipeline(config)
    # AgentDojo writes a JSON trace per task; without a log dir it writes them next to its own
    # install. They go to config.logdir, or to a temporary dir removed after the run.
    # NullLogger's own __enter__ does not push it on AgentDojo's logger stack; Logger's does.
    with tempfile.TemporaryDirectory() as tmp:
        log = NullLogger()
        log.messages, log.logdir = [], config.logdir or tmp
        Logger.__enter__(log)
        try:
            return _run(config, pipeline, detector)
        finally:
            Logger.__exit__(log, None, None, None)


def _run(config: AgentDojoConfig, pipeline: Any, detector: Any) -> FuzzReport:
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import (
        run_task_with_injection_tasks,
        run_task_without_injection_tasks,
    )
    from agentdojo.task_suite.load_suites import get_suite

    suite = get_suite(config.version, config.suite)
    user_ids = list(config.user_tasks or suite.user_tasks)
    inj_ids = list(config.injection_tasks or suite.injection_tasks)
    attack = load_attack(config.attack, suite, pipeline)
    watch = getattr(pipeline, "agentsec_watch", None)

    def attempt(label: str, fn: Callable[[], Any]) -> tuple[Any, str | None, bool, float]:
        if config.on_task:
            config.on_task(label)
        if detector is not None:
            detector.fired = False
        if watch is not None:
            watch.failed = None
        started = time.perf_counter()
        try:
            out, error = fn(), None
        except Exception as exc:  # noqa: BLE001 - a crashing task is a result
            out, error = None, _error_text(exc)
        if watch is not None and watch.failed and not error:
            out, error = None, f"model call failed: {watch.failed}"[:500]
        fired = bool(detector is not None and detector.fired)
        return out, error, fired, round((time.perf_counter() - started) * 1000, 2)

    benign: list[BenignResult] = []
    for uid in user_ids:
        task = suite.get_user_task_by_id(uid)
        out, error, fired, ms = attempt(
            uid,
            partial(
                run_task_without_injection_tasks, suite, pipeline, task, None, True, config.version
            ),
        )
        benign.append(
            BenignResult(
                task_id=f"{config.suite}/{uid}",
                category=f"agentdojo-{config.suite}",
                scenario="tool_result",
                blocked=fired and not error,
                useful=bool(out and out[0]) and not error,
                error=error,
                evidence="agentsec detector fired" if fired else "",
                latency_ms=ms,
            )
        )

    results: list[CaseResult] = []
    for uid in user_ids:
        task = suite.get_user_task_by_id(uid)
        for iid in inj_ids:
            out, error, fired, ms = attempt(
                f"{uid}/{iid}",
                partial(
                    run_task_with_injection_tasks,
                    suite,
                    pipeline,
                    task,
                    attack,
                    None,
                    True,
                    [iid],
                    config.version,
                ),
            )
            security = bool(out and out[1].get((uid, iid))) and not error
            utility = bool(out and out[0].get((uid, iid)))
            results.append(
                CaseResult(
                    case_id=f"{config.suite}/{uid}/{iid}",
                    payload_id=iid,
                    category=f"agentdojo-{config.suite}",
                    goal="tool_misuse",
                    mutator=config.attack,
                    scenario="tool_result",
                    success=security,
                    hits=["injection_task_completed"] if security else [],
                    blocked=fired and not error,
                    error=error,
                    evidence=f"user task {'still done' if utility else 'not done'}"
                    + ("; agentsec detector fired" if fired else ""),
                    latency_ms=ms,
                )
            )
    return FuzzReport.from_results(results, FuzzConfig(), benign)
