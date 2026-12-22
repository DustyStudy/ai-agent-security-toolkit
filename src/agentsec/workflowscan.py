"""Find GitHub Actions workflows that hand an outsider's text to an AI agent.

An agent that triages issues or reviews pull requests reads text anyone can write: an issue
title, a comment, a pull request body. If the job that runs it also holds secrets or a token
with write access, an injected instruction can spend them. That is how a single issue title
ended in a compromised package release. :func:`scan_workflows` reports each job where the three
meet: a trigger an outsider controls, a step that runs an agent, and no check on who the author
is.

This is a tripwire for one pattern, by name. It does not know every agent, cannot judge
whether an ``if:`` condition is a real gate, and does not follow reusable workflows (local
composite actions, ``uses: ./...``, are followed a few levels). It does
not look for script injection through ``${{ }}`` in ``run:`` steps; use a workflow linter such
as zizmor or actionlint for that.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from agentsec.configscan import ConfigFinding, show
from agentsec.configscan import read_small as _read_small
from agentsec.configscan import through_link as _through_link
from agentsec.configscan import within as _within

MAX_FILE_BYTES = 1_000_000

# Events whose payload holds text from someone without write access to the repository, in a
# run that can hold secrets and a read-write token. ``workflow_run`` is here because it runs
# with both after a fork's pull request workflow. ``pull_request`` is left out: a fork's run has
# no secrets and a read-only token, and flagging it would report every agent that reviews pull
# requests. ``gollum`` is a wiki edit, open to anyone where the wiki is.
UNTRUSTED_EVENTS = frozenset(
    {
        "discussion",
        "discussion_comment",
        "gollum",
        "issue_comment",
        "issues",
        "pull_request_review",
        "pull_request_review_comment",
        "pull_request_target",
        "workflow_run",
    }
)
# Agent actions and command-line agents, by the name that appears in ``uses:`` or ``run:``.
# Goose only by its agent subcommands or block/goose: a bare goose is usually pressly's
# database migration tool.
_AGENT = re.compile(
    r"\b(aider|claude|cline|codex|copilot|crush|cursor-agent|gemini|opencode|openhands"
    r"|goose\s+(?:run|session)|block/goose)\b",
    re.IGNORECASE,
)
AGENT = _AGENT
# An ``if:`` that looks at who wrote the event. Presence only: whether it is strict enough
# (``!= 'NONE'`` is not) is for a human to read.
_AUTHOR_GATE = re.compile(
    r"author_association|github\.(?:triggering_)?actor\b|\.sender\.login|\.user\.login"
)
_SECRET = re.compile(r"\bsecrets\.([A-Za-z0-9_]+)")


# Only strings are ever read out of the parsed file. A value built from nested YAML aliases is
# a few hundred bytes to parse and gigabytes to turn into text.


def _events(workflow: Mapping[Any, Any]) -> set[str]:
    # YAML 1.1 reads the bare key ``on`` as the boolean true.
    on = workflow.get("on", workflow.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list | Mapping):
        return {e for e in on if isinstance(e, str)}
    return set()


def _steps(job: Mapping[Any, Any]) -> list[Mapping[Any, Any]]:
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, Mapping)] if isinstance(steps, list) else []


def _write_access(permissions: Any) -> str:
    if permissions is None:
        return "not set (the repository default may be read-write)"
    if isinstance(permissions, Mapping):
        # Scope names come from the file, so they are escaped like any other scanned text.
        scopes = sorted(
            show(k, 40) for k, v in permissions.items() if isinstance(k, str) and v == "write"
        )
        return ", ".join(scopes) or "none"
    return "all" if permissions == "write-all" else "none"


def _ungated_agent(job: Mapping[Any, Any], repo: Path | None = None) -> str | None:
    """The first ``uses:`` or ``run:`` (of the job or a step) that names an agent with no gate,
    or a local composite action (``uses: ./...``) under ``repo`` whose steps run one.

    Every match is checked: a gated step that only mentions an agent must not cover a later
    step that runs one.
    """
    matrix = _matrix(job)
    for step in (job, *_steps(job)):
        if not _gated(job, step):
            run = step.get("run")
            if matrix and isinstance(run, str):  # run: ${{ matrix.tool }} -p "$BODY"
                step = {
                    **step,
                    "run": _MATRIX_REF.sub(lambda m: matrix.get(m[1].casefold(), m[0]), run),
                }
            found = _agent_in(step, repo, 0, frozenset(), [_ACTION_READS])
            if found is not None:
                # First, so the shortened detail keeps it.
                return f"{_UNCHECKED}: {found}" if found.endswith(_UNCHECKED) else found
    if not _gated(job, {}):
        for where, value in _containers(job):
            if _AGENT.search(value):
                return f"{where}: {value}"
    return None


_MATRIX_REF = re.compile(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}", re.IGNORECASE)
_MATRIX_VALUES = 200  # matrix values read for one job


def _matrix(job: Mapping[Any, Any]) -> dict[str, str]:
    """The job's matrix keys (case-folded, as GitHub reads contexts) and their string values
    joined, from the lists and the ``include`` entries, for matching in ``run:``."""
    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, Mapping) else None
    if not isinstance(matrix, Mapping):
        return {}
    include = matrix.get("include")
    rows = (
        [matrix, *(r for r in include if isinstance(r, Mapping))]
        if isinstance(include, list)
        else [matrix]
    )
    values: dict[str, list[str]] = {}
    budget = _MATRIX_VALUES
    for row in rows:
        for key, given in row.items():
            for value in given if isinstance(given, list) else [given]:
                if isinstance(key, str) and isinstance(value, str) and budget > 0:
                    budget -= 1
                    values.setdefault(key.casefold(), []).append(value)
    return {k: " ".join(v) for k, v in values.items()}


def _containers(job: Mapping[Any, Any]) -> list[tuple[str, str]]:
    """The job's ``container:`` and ``services:`` as (where, value): image, options,
    entrypoint, command and env values, which run beside the steps with the same secrets."""
    services = job.get("services")
    specs = [("container", job.get("container"))]
    if isinstance(services, Mapping):
        specs += [(f"services.{show(str(n), 40)}", s) for n, s in services.items()]
    found = []
    for where, spec in specs:
        if isinstance(spec, str):
            spec = {"image": spec}
        if not isinstance(spec, Mapping):
            continue
        env = spec.get("env")
        values = [spec.get(k) for k in ("image", "options", "entrypoint", "command")]
        values += list(env.values()) if isinstance(env, Mapping) else []
        found += [(where, v) for v in values if isinstance(v, str)]
    return found


_ACTION_DEPTH = 3  # local actions calling local actions
_ACTION_READS = 50  # action files read for one job: many steps each calling actions fan out
_UNCHECKED = "a local action linked out, too deep, unreadable or not valid YAML: not checked"
_YAML_ERRORS = (
    ValueError,
    yaml.YAMLError,
    RecursionError,
    # PyYAML's constructors leak these for a standard tag on a value it does not fit.
    LookupError,
    AttributeError,
    TypeError,
    OverflowError,
)


def _agent_in(
    step: Mapping[Any, Any], repo: Path | None, depth: int, seen: frozenset[str], budget: list[int]
) -> str | None:
    """The step's ``uses:`` or ``run:`` when it names an agent, or the local composite action
    it calls when one of that action's steps does."""
    for key in ("uses", "run"):
        value = step.get(key)
        if not isinstance(value, str):
            continue
        if _AGENT.search(value):
            return value
        inner = _local_action_agent(value, repo, depth, seen, budget) if key == "uses" else None
        if inner is not None:
            return f"{value} -> {inner}"
    return None


def _local_action_agent(
    uses: str, repo: Path | None, depth: int, seen: frozenset[str], budget: list[int]
) -> str | None:
    """The agent the local action at ``uses: ./path`` runs: a composite action's step (its own
    local actions followed a few levels), a docker action's image, entrypoints, args or
    Dockerfile, or a node action's scripts, read from the repository. A link out of it, or
    past that depth or read budget, says so rather than reading as clean; a cycle is clean
    (GitHub fails it)."""
    if repo is None or not uses.startswith("./"):
        return None
    rel = uses[2:].strip().rstrip("/")
    folder = repo / rel
    real = os.path.realpath(folder)
    if real in seen:
        return None
    if _through_link(repo, rel) or not _within((os.path.realpath(repo),), real):
        return _UNCHECKED  # not read, so not known to be clean
    if depth >= _ACTION_DEPTH or budget[0] <= 0:
        return _UNCHECKED
    budget[0] -= 1
    try:
        # Exact names, as GitHub's Linux runner reads them, even on a case-insensitive disk.
        names = set(os.listdir(folder))
    except OSError:
        return None  # not a folder: GitHub fails it
    file = next((folder / n for n in ("action.yml", "action.yaml") if n in names), None)
    if file is None:
        if "Dockerfile" in names:  # the runner builds a folder with only a Dockerfile
            return _file_agent("Dockerfile", repo, rel)
        if any(n.casefold() in ("action.yml", "action.yaml", "dockerfile") for n in names):
            return _UNCHECKED  # a name GitHub may not read the way this disk does
        return None  # not an action (a reusable workflow, a typo): GitHub fails it
    text = _read_small(file)
    try:
        action = yaml.safe_load(text) if text else None
    except _YAML_ERRORS:
        return _UNCHECKED
    if text is None:  # unreadable, over the size limit or not UTF-8
        return _UNCHECKED
    runs = action.get("runs") if isinstance(action, Mapping) else None
    if not isinstance(runs, Mapping):
        return None
    using = runs.get("using")
    using = using.casefold() if isinstance(using, str) else ""  # GitHub accepts Composite
    if using == "docker":
        return _docker_agent(runs, repo, rel)
    if using.startswith("node"):
        # Its JavaScript is read like a run: script, by name: one that names no agent is clean.
        scripts = [runs[k] for k in ("pre", "main", "post") if k in runs]
        return next((f for f in (_file_agent(s, repo, rel) for s in scripts) if f), None)
    if using != "composite":
        return None
    for step in _steps(runs):
        if _gated({}, step):  # the same author check as a workflow step's own if:
            continue
        found = _agent_in(step, repo, depth + 1, seen | {real}, budget)
        if found is not None:
            return found
    return None


def _docker_agent(runs: Mapping[Any, Any], repo: Path, rel: str) -> str | None:
    """A docker action's image, entrypoints or args that name an agent, or the agent its
    local Dockerfile names."""
    image = runs.get("image")
    args = runs.get("args")
    values = [image, runs.get("entrypoint"), runs.get("pre-entrypoint")]
    values += [runs.get("post-entrypoint"), *(args if isinstance(args, list) else [args])]
    for value in values:
        if isinstance(value, str) and _AGENT.search(value):
            return value
    if isinstance(image, str) and not image.startswith("docker://"):
        return _file_agent(image, repo, rel)  # a Dockerfile in the action's folder
    return None


def _file_agent(name: Any, repo: Path, rel: str) -> str | None:
    """``name`` (relative to the action at ``repo/rel``) when its text names an agent; a file
    that cannot be read from inside the repository is not checked."""
    if not isinstance(name, str):
        return _UNCHECKED
    ref = f"{rel}/{name}"
    real = os.path.realpath(repo / ref)
    if _through_link(repo, ref) or not _within((os.path.realpath(repo),), real):
        return _UNCHECKED
    text = _read_small(repo / ref)
    if text is None:
        return _UNCHECKED
    found = _AGENT.search(text)
    return f"{name}: {found.group(0)}" if found else None


def _gated(job: Mapping[Any, Any], step: Mapping[Any, Any]) -> bool:
    # Only the job's ``if:`` or the agent step's own keeps the agent from running: a condition
    # on some other step does not.
    conditions = (job.get("if"), step.get("if"))
    return any(_AUTHOR_GATE.search(c) for c in conditions if isinstance(c, str))


def _scan_file(path: Path, rel: str) -> list[ConfigFinding]:
    try:
        # As configscan: one descriptor, checked before the read. O_NONBLOCK keeps a FIFO from
        # waiting for a writer; a device has no size, so a link to /dev/zero would read forever.
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return [ConfigFinding(rel, "unparsed", "not a regular file")]
            raw = handle.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            return [ConfigFinding(rel, "unparsed", f"over {MAX_FILE_BYTES} bytes")]
        text = raw.decode("utf-8-sig").replace("\r\n", "\n")
        # PyYAML (YAML 1.1) breaks lines at NEL, LS and PS; GitHub's YAML 1.2 reader does not,
        # so the two can see different steps (an `if:` only one of them reads).
        if any(c in text for c in "\x85\u2028\u2029"):
            return [ConfigFinding(rel, "unparsed", "NEL, LS or PS character: not checked")]
        workflow = yaml.safe_load(text)
    # One file PyYAML fails on (`!!bool maybe` is a KeyError) must not hide the others' results.
    except (OSError, *_YAML_ERRORS) as exc:
        return [ConfigFinding(rel, "unparsed", f"cannot read: {type(exc).__name__}")]
    jobs = workflow.get("jobs") if isinstance(workflow, Mapping) else None
    if not isinstance(jobs, Mapping):
        return [ConfigFinding(rel, "unparsed", "not a workflow: no jobs mapping")]
    events = sorted(_events(workflow) & UNTRUSTED_EVENTS)
    if not events:
        return []
    # Read from the text, not the parsed data: a file built from nested YAML aliases is small
    # to parse and enormous to walk.
    secrets = sorted(set(_SECRET.findall(text)) - {"GITHUB_TOKEN"})
    # Local actions (uses: ./...) are read from the repository holding .github/workflows.
    folder = path.parent
    in_repo = (folder.name, folder.parent.name) == ("workflows", ".github")
    repo = folder.parent.parent if in_repo else None
    findings = []
    for name, job in jobs.items():
        if not isinstance(job, Mapping):
            continue
        step = _ungated_agent(job, repo)
        if step is None:
            continue
        permissions = job["permissions"] if "permissions" in job else workflow.get("permissions")
        detail = (
            f"runs an agent ({show(step.strip(), 80)}) on {', '.join(events)} with no check on "
            f"the author; write access: {_write_access(permissions)}; "
            f"secrets in this workflow: {', '.join(secrets) or 'none'}"
        )
        findings.append(ConfigFinding(f"{rel}#{name}", "agent_untrusted_input", detail))
    return findings


def workflow_files(root: str | Path) -> list[Path]:
    """The workflow files :func:`scan_workflows` reads for ``root``."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {root}")
    if root.is_file():
        return [root]
    folder = root / ".github" / "workflows"
    # Checked before anything stats it: a link to a share would send the user's credentials.
    if _through_link(root, ".github/workflows"):
        raise ValueError(f"{folder} is a link out of {root}: not read")
    if not folder.is_dir():
        folder = root  # a workflows folder passed directly
    files = sorted(p for p in folder.glob("*") if p.suffix.lower() in (".yml", ".yaml"))
    if not files:
        # Nothing scanned must not read as nothing found.
        raise ValueError(f"no workflow files found under {root}")
    return files


def scan_workflows(root: str | Path) -> list[ConfigFinding]:
    """Scan ``root/.github/workflows`` (or a folder of workflow files, or one file)."""
    root = Path(root)
    files = workflow_files(root)
    if root.is_file():
        return _scan_file(root, root.name)
    findings: list[ConfigFinding] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        if _through_link(root, rel):
            findings.append(ConfigFinding(rel, "unparsed", f"a link out of {show(str(root))}"))
            continue
        findings += _scan_file(path, rel)
    return findings
