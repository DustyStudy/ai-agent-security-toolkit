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
import posixpath
import re
from collections.abc import Iterator, Mapping
from contextlib import suppress
from itertools import chain
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from agentsec._files import read_regular
from agentsec.configscan import ConfigFinding, show
from agentsec.configscan import read_small as _read_small
from agentsec.configscan import through_link as _through_link
from agentsec.configscan import within as _within
from agentsec.configscan._base import _YAML12_NUMBER, BoundedYamlLoader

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
_SECRET = re.compile(r"\bsecrets\.([A-Za-z0-9_]+)", re.IGNORECASE | re.ASCII)
# In a ${{ }}: a string literal, or the whole ``secrets`` object, or one of it: ``.X`` or
# ``['X']``.
_SECRETS = re.compile(
    r"'[^']*'|(?<![\w.'-])(secrets)(?![\w-])(?:\s*+(?:\.\s*([\w-]+)|\[\s*'([\w-]+)'\s*\]))?",
    re.IGNORECASE | re.ASCII,
)


# Only strings are ever read out of the parsed file. A value built from nested YAML aliases is
# a few hundred bytes to parse and gigabytes to turn into text.


def _secrets(workflow: Mapping[Any, Any], jobs: Mapping[Any, Any]) -> str:
    """The secrets the workflow's strings name, "all" when a job can reach every one, "none"."""
    if any(isinstance(job, Mapping) and job.get("secrets") == "inherit" for job in jobs.values()):
        return "all"
    names: dict[str, str] = {}  # GitHub reads them in any case
    seen: set[int] = set()  # each object once: aliases repeat them
    left: list[Any] = [workflow]
    while left:
        held = left.pop()
        if not isinstance(held, str | Mapping | list) or id(held) in seen:
            continue
        seen.add(id(held))
        if isinstance(held, Mapping):
            left += [*held.keys(), *held.values()]
        elif isinstance(held, list):
            left += held
        else:
            for name in _SECRET.findall(held):
                names.setdefault(name.upper(), name)
            for expression in _EXPRESSION.finditer(held):
                for ref in _SECRETS.finditer(expression[1]):
                    if ref[1] is None:
                        continue
                    name = ref[2] or ref[3]
                    if name is None:
                        return "all"
                    names.setdefault(name.upper(), name)
    names.pop("GITHUB_TOKEN", None)
    return ", ".join(sorted(names.values())) or "none"


def _events(workflow: Mapping[Any, Any]) -> set[str]:
    # YAML 1.1 reads the bare key ``on`` as the boolean true.
    on = workflow.get("on", workflow.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list | Mapping):
        return {e for e in on if isinstance(e, str)}
    return set()


class _TooMuch(Exception):
    """The file costs more to check than :data:`_BUDGET`."""


# What checking one workflow file may cost, about one unit a character searched and 100 a step.
# YAML aliases let n jobs share one list of n steps, so a small file can ask for hours of work.
_BUDGET = 10_000_000


class _Checkout(NamedTuple):
    """What an ``actions/checkout`` step puts in the runner's workspace."""

    path: tuple[str, ...] | None  # where, case-folded; None when only the run knows
    foreign: bool  # another repository
    exact: bool  # this repository as scanned: no `ref:`, no expression in `repository:`
    certain: bool  # the step always runs
    submodules: bool = False  # it may hold other repositories in folders the scan sees empty


class _Work:
    """One workflow file's budget, and the local action files read, kept over the whole scan."""

    def __init__(self, actions: dict[Path, Any], agents: dict[Path, str | None]) -> None:
        self.left = _BUDGET
        self.reads = 0  # action files one step may still read, see _ACTION_READS
        self.checkouts = [_REPOSITORY]  # what the job's steps so far have checked out
        self.gated = False  # inside a gated step: only checkouts matter, see _note_gated
        self.actions = actions  # parsed; _UNCHECKED when it cannot be
        self.agents = agents  # the agent a script or Dockerfile names, "" for none, None: unread

    def spend(self, cost: int) -> None:
        self.left -= cost
        if self.left < 0:
            raise _TooMuch

    def names_agent(self, value: str) -> bool:
        self.spend(len(value))
        return _AGENT.search(value) is not None


# For an input PyYAML gives a type of its own (`on`, `1_0`, `010`, a date) or GitHub does (1e3,
# 0o17, 08): what GitHub reads there is not known, as with an expression.
_TYPED = "${{"
_NOT_AS_WRITTEN = re.compile(r"[eEox+]|^-?0[0-9]")
_REPOSITORY = _Checkout((), foreign=False, exact=True, certain=True)
_UNSEEN = _Checkout(None, foreign=False, exact=False, certain=False)  # may be anywhere


def _parts(path: str) -> tuple[str, ...]:
    """A path under the workspace as its folder names; a leading ``..`` stays."""
    path = posixpath.normpath(path.replace("\\", "/").strip("/"))
    return () if path == "." else tuple(path.split("/"))


def _note_checkout(step: Mapping[Any, Any], work: _Work, nested: bool = False) -> None:
    """Record where an ``actions/checkout`` step puts which repository."""
    uses = step.get("uses")
    if not isinstance(uses, str) or not uses[:60].strip().casefold().startswith(
        "actions/checkout@"
    ):
        return
    given = step.get("with")
    inputs = {}
    for key, value in given.items() if isinstance(given, Mapping) else ():
        work.spend(10)
        name = key.casefold() if isinstance(key, str) else ""
        if name == "submodules" and value is False:
            continue
        if name in ("path", "repository", "ref", "submodules"):
            text = value if isinstance(value, str) else "" if value is None else _TYPED
            work.spend(len(text))
            if _YAML12_NUMBER.fullmatch(text) and _NOT_AS_WRITTEN.search(text):
                text = _TYPED
            inputs[name] = text.strip()
    where, repository = inputs.get("path", ""), inputs.get("repository", "")
    parts = tuple(p.casefold() for p in _parts(where))
    path: tuple[str, ...] | None = parts
    if "${{" in where or where[:1] in ("/", "\\") or where[1:2] == ":" or parts[:1] == ("..",):
        path = None
    certain = not nested and path is not None and "if" not in step
    certain = certain and "continue-on-error" not in step
    unknown = "${{" in repository or bool(inputs.get("ref"))
    foreign = bool(repository) and "${{" not in repository
    # A later checkout of the same repository leaves the submodules that are there.
    submodules = inputs.get("submodules", "").casefold() not in ("", "false") or any(
        c.submodules and not c.foreign for c in work.checkouts if c.path == path
    )
    new = _Checkout(path, foreign, not unknown, certain, submodules)
    if new in work.checkouts:
        work.checkouts.remove(new)
    work.spend(10 * len(work.checkouts))
    if certain and path is not None:
        # It replaces what was there, and may leave or clear what is below it.
        size = len(path)
        work.checkouts = [
            c._replace(certain=False) if c.path and c.path[:size] == path else c
            for c in work.checkouts
            if c.path != path
        ]
    work.checkouts.append(new)


def _steps(job: Mapping[Any, Any], work: _Work) -> Iterator[Mapping[Any, Any]]:
    steps = job.get("steps")
    for step in steps if isinstance(steps, list) else ():
        work.spend(100)
        if isinstance(step, Mapping):
            yield step


def _write_access(permissions: Any, work: _Work) -> str:
    if permissions is None:
        return "not set (the repository default may be read-write)"
    if isinstance(permissions, Mapping):
        work.spend(100 * len(permissions))
        # Scope names come from the file, so they are escaped like any other scanned text.
        scopes = sorted(
            show(k, 40) for k, v in permissions.items() if isinstance(k, str) and v == "write"
        )
        return ", ".join(scopes) or "none"
    return "all" if permissions == "write-all" else "none"


def _ungated_agent(job: Mapping[Any, Any], env: Any, repo: Path | None, work: _Work) -> str | None:
    """The first ``uses:`` or ``run:`` (of the job or a step) that names an agent with no gate,
    or a local composite action (``uses: ./...``) under ``repo`` whose steps run one. ``env`` is
    the workflow's own.

    Every match is checked: a gated step that only mentions an agent must not cover a later
    step that runs one.
    """
    if _gated(job, work):
        return None
    matrix = _matrix(job, work)
    work.checkouts = [_REPOSITORY]
    for step in chain([job], _steps(job, work)):
        at_job = step is job
        _note_checkout(step, work)
        work.reads = _ACTION_READS
        if _gated(step, work):
            _note_gated(step, repo, 0, frozenset(), work)
        else:
            run = step.get("run")
            if isinstance(run, str) and "${{" in run:  # run: ${{ matrix.tool }} -p "$BODY"
                work.spend(len(run))
                contexts = _env([env, job.get("env"), step.get("env")], matrix, work)
                step = {"uses": step.get("uses"), "run": _filled(run, contexts, work)}
            found = _agent_in(step, repo, 0, frozenset(), work)
            if repo is None and at_job and found is not None and found.endswith(_UNCHECKED):
                continue  # a job's own uses: is a reusable workflow, which is not followed
            if found is not None:
                # First, so the shortened detail keeps it.
                return f"{_UNCHECKED}: {found}" if found.endswith(_UNCHECKED) else found
    for where, held in _containers(job, work):
        if work.names_agent(held):
            return f"{show(where, 50)}: {held}"
    return None


# One ${{ }}: a }} inside a string literal does not end it. An unclosed one runs to the end.
_EXPRESSION = re.compile(r"\$\{\{((?:[^'}]++|'[^']*(?:'|\Z)|\}(?!\}))*+)(?:\}\}|\Z)")
# In an expression: a string literal, or env/matrix with the static part of its path. ASCII, as
# IGNORECASE alone also takes a dotless i for an i.
_VALUE_REF = re.compile(
    r"'[^']*'|(?<![\w.-])(env|matrix)(?![\w-])((?:\s*\.\s*[\w-]+|\s*\[\s*'[^']*'\s*\])*+)",
    re.IGNORECASE | re.ASCII,
)
_PATH_PART = re.compile(r"[\w-]+|'([^']*)'", re.ASCII)

# Static strings by dotted, case-folded path (GitHub reads contexts in any case). Each is held
# under every shorter path too, and all of them under "", the whole context.
_Values = dict[str, list[str]]


def _value(ref: re.Match[str], held: Mapping[str, _Values], work: _Work) -> str | None:
    """The static strings an ``env`` or ``matrix`` reference can give, joined; None when it
    names no static value, or for a string literal."""
    if ref[1] is None:
        return None
    values = held[ref[1].lower()]
    parts = [m[0] if m[1] is None else m[1] for m in _PATH_PART.finditer(ref[2])]
    names = [p.casefold() for p in parts]
    if names and names[0] not in values:
        return None
    # A step the scan did not see (an index, an object from elsewhere): all that is above it.
    while names and ".".join(names) not in values:
        work.spend(len(ref[2]))
        names.pop()
    found = values.get(".".join(names))
    if found is None:
        return None
    work.spend(len(found) + sum(map(len, found)))
    return " ".join(found)


def _filled(run: str, held: Mapping[str, _Values], work: _Work) -> str:
    """``run`` with each ``env`` and ``matrix`` reference, wherever it stands in a ``${{ }}``,
    replaced by its static strings. An expression that uses none is left as written."""

    def value(ref: re.Match[str]) -> str:
        found = _value(ref, held, work)
        return ref[0] if found is None else found

    def fill(m: re.Match[str]) -> str:
        text = _VALUE_REF.sub(value, m[1])
        return m[0] if text == m[1] else text.strip()

    return _EXPRESSION.sub(fill, run)


def _env(maps: list[Any], matrix: _Values, work: _Work) -> dict[str, _Values]:
    """The ``matrix`` and the static text of the ``env:`` maps, outermost first. A ``${{ }}`` in
    a value stands for the env and matrix strings it uses, from the maps outside its own; the
    rest of it (``${{ inputs.x }}``) is left out."""
    env: _Values = {}
    held = {"matrix": matrix, "env": env}

    def fill(m: re.Match[str]) -> str:
        found = (_value(ref, held, work) for ref in _VALUE_REF.finditer(m[1]))
        return " ".join(f for f in found if f is not None)

    for row in maps:
        layer = []
        for key, value in row.items() if isinstance(row, Mapping) else ():
            work.spend(10)
            if isinstance(key, str) and isinstance(value, str):
                work.spend(len(value))
                text = _EXPRESSION.sub(fill, value)
                if text.strip():
                    layer.append((key.casefold(), text))
        for name, text in layer:
            env.setdefault(name, []).append(text)
            env.setdefault("", []).append(text)
    return held


def _matrix(job: Mapping[Any, Any], work: _Work) -> _Values:
    """The strings of the job's matrix, from its lists and the ``include`` entries, objects in
    them included."""
    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, Mapping) else None
    if not isinstance(matrix, Mapping):
        return {}
    values: _Values = {}
    lists = {k: v for k, v in matrix.items() if k not in ("include", "exclude")}
    left: list[tuple[tuple[str, ...], Any]] = [((), lists), ((), matrix.get("include"))]
    while left:
        path, held = left.pop()
        size = len(held) if isinstance(held, Mapping | list) else 0
        work.spend(10 * (1 + size) * (1 + len(path)))
        if isinstance(held, Mapping):
            left += [((*path, k.casefold()), v) for k, v in held.items() if isinstance(k, str)]
        elif isinstance(held, list):
            left += [(path, v) for v in held]
        else:
            for depth in range(len(path) + 1):
                name = ".".join(path[:depth])
                work.spend(10 + len(name))
                found = values.setdefault(name, [])
                if isinstance(held, str):
                    work.spend(len(held))
                    found.append(held)
    return values


def _containers(job: Mapping[Any, Any], work: _Work) -> Iterator[tuple[str, str]]:
    """The job's ``container:`` and ``services:`` as (where, value): image, options,
    entrypoint, command and env values, which run beside the steps with the same secrets."""
    services = job.get("services")
    named = services.items() if isinstance(services, Mapping) else ()
    specs = ((f"services.{n}", s) for n, s in named)
    for where, spec in chain([("container", job.get("container"))], specs):
        work.spend(100)
        if isinstance(spec, str):
            spec = {"image": spec}
        if not isinstance(spec, Mapping):
            continue
        env = spec.get("env")
        values = (spec.get(k) for k in ("image", "options", "entrypoint", "command"))
        for value in chain(values, env.values() if isinstance(env, Mapping) else ()):
            work.spend(10)
            if isinstance(value, str):
                yield where, value


_ACTION_DEPTH = 3  # local actions calling local actions
_ACTION_READS = 50  # action files read for one job: many steps each calling actions fan out
_UNCHECKED = "a local action linked out, from elsewhere, too deep or unreadable: not checked"
_MISSING = "no action there"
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


class _LineBreak(ValueError):
    """The text holds a character that ends a line to one YAML version only."""


def _load(text: str) -> Any:
    """A workflow or action file parsed, or one of :data:`_YAML_ERRORS`."""
    # PyYAML (YAML 1.1) breaks lines at NEL, LS and PS; GitHub's YAML 1.2 reader does not, so
    # the two can see different steps (an `if:` only one of them reads).
    if any(c in text for c in "\x85\u2028\u2029"):
        raise _LineBreak
    return yaml.load(text.replace("\r\n", "\n"), Loader=BoundedYamlLoader)  # noqa: S506 - a SafeLoader


def _agent_in(
    step: Mapping[Any, Any], repo: Path | None, depth: int, seen: frozenset[str], work: _Work
) -> str | None:
    """The step's ``uses:`` or ``run:`` when it names an agent, or the local composite action
    it calls when one of that action's steps does."""
    for key in ("uses", "run"):
        value = step.get(key)
        if not isinstance(value, str):
            continue
        if work.names_agent(value):
            return value
        try:
            inner = _local_action_agent(value, repo, depth, seen, work) if key == "uses" else None
        except ValueError:  # a path no file can have (a NUL in it): one job must not end the scan
            inner = _UNCHECKED
        if inner is not None:
            return f"{value} -> {inner}"
    return None


def _note_gated(
    step: Mapping[Any, Any], repo: Path | None, depth: int, seen: frozenset[str], work: _Work
) -> None:
    """Record what the local action a gated step calls checks out: a later step with no gate can
    use it. An agent in the action itself is behind the gate."""
    uses = step.get("uses")
    if not isinstance(uses, str):
        return
    outer, work.gated = work.gated, True
    with suppress(ValueError):  # a path no file can have: GitHub cannot run it either
        _local_action_agent(uses, repo, depth, seen, work)
    work.gated = outer


def _local_action_agent(
    uses: str, repo: Path | None, depth: int, seen: frozenset[str], work: _Work
) -> str | None:
    """The agent the local action at ``uses: ./path`` runs: a composite action's step (its own
    local actions followed a few levels), a docker action's image, entrypoints, args or
    Dockerfile, or a node action's scripts, read from the repository. A link out of it, or
    past that depth or read budget, says so rather than reading as clean; a cycle is clean
    (GitHub fails it)."""
    if not uses.startswith(("./", ".\\")):  # the runner takes both
        return None
    if repo is None:
        return _UNCHECKED  # a file on its own: where its repository is, is not known
    work.spend(len(uses))
    rel = uses[2:].replace("\\", "/").strip().rstrip("/")
    parts = _parts(rel)
    work.spend(sum(10 + len(c.path or ()) for c in work.checkouts))
    under = [
        c
        for c in work.checkouts
        if c.path is not None and tuple(p.casefold() for p in parts[: len(c.path)]) == c.path
    ]
    under.sort(key=lambda c: -len(c.path or ()))  # the innermost holds the folder
    end = next((len(c.path or ()) for c in under if c.certain), 0)
    lost = any(c.path is None for c in work.checkouts)
    for c in under:
        size = len(c.path or ())
        if size < end:
            break
        found: str | None = _UNCHECKED
        if not c.foreign:
            inner = "/".join(parts[size:]) if size else rel
            found = _repository_action(inner, repo, depth, seen, work)
        if found is _MISSING:
            found = _UNCHECKED if lost or c.submodules or not c.exact else None
        if work.gated:
            if found == _UNCHECKED and _UNSEEN not in work.checkouts:
                work.checkouts.append(_UNSEEN)
        elif found is not None:
            return found
    return None


def _repository_action(
    rel: str, repo: Path, depth: int, seen: frozenset[str], work: _Work
) -> str | None:
    """_local_action_agent for the folder ``rel`` of the repository, or _MISSING when that
    holds no action."""
    work.spend(1000 + 20 * len(rel))  # each part of the path is looked up
    if _through_link(repo, rel):  # before realpath, which would open a share it names
        return _UNCHECKED  # not read, so not known to be clean
    folder = repo / rel
    real = os.path.realpath(folder)
    if real in seen:
        return None
    if not _within((os.path.realpath(repo),), real) or depth >= _ACTION_DEPTH or work.reads <= 0:
        return _UNCHECKED
    work.reads -= 1
    try:
        # Exact names, as GitHub's Linux runner reads them, even on a case-insensitive disk.
        names = set(os.listdir(folder))
    except OSError:
        return _MISSING  # not a folder: GitHub fails it
    file = next((folder / n for n in ("action.yml", "action.yaml") if n in names), None)
    if file is None:
        if "Dockerfile" in names:  # the runner builds a folder with only a Dockerfile
            return _file_agent("Dockerfile", repo, rel, work)
        if any(n.casefold() in ("action.yml", "action.yaml", "dockerfile") for n in names):
            return _UNCHECKED  # a name GitHub may not read the way this disk does
        return _MISSING  # not an action (a reusable workflow, a typo): GitHub fails it
    if file not in work.actions:
        text = None if _through_link(repo, posixpath.join(rel, file.name)) else _read_small(file)
        try:  # None: linked out, unreadable, over the size limit or not UTF-8
            work.actions[file] = _UNCHECKED if text is None else _load(text)
        except _YAML_ERRORS:
            work.actions[file] = _UNCHECKED
    action = work.actions[file]
    if action == _UNCHECKED:
        return _UNCHECKED
    runs = action.get("runs") if isinstance(action, Mapping) else None
    if not isinstance(runs, Mapping):
        return None
    using = runs.get("using")
    using = using.casefold() if isinstance(using, str) else ""  # GitHub accepts Composite
    if using == "docker":
        return _docker_agent(runs, repo, rel, work)
    if using.startswith("node"):
        # Its JavaScript is read like a run: script, by name: one that names no agent is clean.
        scripts = [runs[k] for k in ("pre", "main", "post") if k in runs]
        return next((f for f in (_file_agent(s, repo, rel, work) for s in scripts) if f), None)
    if using != "composite":
        return None
    for step in _steps(runs, work):
        _note_checkout(step, work, nested=True)
        if work.gated or _gated(step, work):  # the same check as a workflow step's own if:
            _note_gated(step, repo, depth + 1, seen | {real}, work)
            continue
        found = _agent_in(step, repo, depth + 1, seen | {real}, work)
        if found is not None:
            return found
    return None


def _docker_agent(runs: Mapping[Any, Any], repo: Path, rel: str, work: _Work) -> str | None:
    """A docker action's image, entrypoints or args that name an agent, or the agent its
    local Dockerfile names."""
    image = runs.get("image")
    args = runs.get("args")
    values = [image, runs.get("entrypoint"), runs.get("pre-entrypoint")]
    values.append(runs.get("post-entrypoint"))
    for value in chain(values, args if isinstance(args, list) else [args]):
        work.spend(10)
        if isinstance(value, str) and work.names_agent(value):
            return value
    if isinstance(image, str) and not image.startswith("docker://"):
        return _file_agent(image, repo, rel, work)  # a Dockerfile in the action's folder
    return None


def _file_agent(name: Any, repo: Path, rel: str, work: _Work) -> str | None:
    """``name`` (relative to the action at ``repo/rel``) when its text names an agent; a file
    that cannot be read from inside the repository is not checked."""
    if not isinstance(name, str):
        return _UNCHECKED
    ref = f"{rel}/{name}".lstrip("/")  # in the root, rel is empty
    work.spend(1000 + 20 * len(ref))
    file = repo / ref
    if _through_link(repo, ref) or not _within((os.path.realpath(repo),), os.path.realpath(file)):
        return _UNCHECKED
    if file not in work.agents:
        text = _read_small(file)
        found = _AGENT.search(text or "")
        work.agents[file] = None if text is None else found[0] if found else ""
    agent = work.agents[file]
    return _UNCHECKED if agent is None else f"{name}: {agent}" if agent else None


def _gated(step: Mapping[Any, Any], work: _Work) -> bool:
    # Only the job's ``if:`` or the agent step's own keeps the agent from running: a condition
    # on some other step does not.
    condition = step.get("if")
    if not isinstance(condition, str):
        return False
    work.spend(len(condition))
    return _AUTHOR_GATE.search(condition) is not None


def _scan_file(
    path: Path, rel: str, actions: dict[Path, Any], agents: dict[Path, str | None]
) -> list[ConfigFinding]:
    try:
        raw = read_regular(path, MAX_FILE_BYTES)
        if raw is None:
            return [ConfigFinding(rel, "unparsed", "not a regular file")]
        if len(raw) > MAX_FILE_BYTES:
            return [ConfigFinding(rel, "unparsed", f"over {MAX_FILE_BYTES} bytes")]
        text = raw.decode("utf-8-sig")
        workflow = _load(text)
    except _LineBreak:
        return [ConfigFinding(rel, "unparsed", "NEL, LS or PS character: not checked")]
    # One file PyYAML fails on (`!!bool maybe` is a KeyError) must not hide the others' results.
    except (OSError, *_YAML_ERRORS) as exc:
        return [ConfigFinding(rel, "unparsed", f"cannot read: {type(exc).__name__}")]
    jobs = workflow.get("jobs") if isinstance(workflow, Mapping) else None
    if not isinstance(jobs, Mapping):
        return [ConfigFinding(rel, "unparsed", "not a workflow: no jobs mapping")]
    events = sorted(_events(workflow) & UNTRUSTED_EVENTS)
    if not events:
        return []
    secrets = _secrets(workflow, jobs)
    # Local actions (uses: ./...) are read from the repository holding .github/workflows. The
    # full path, which opens no link: "t.yml" names no folder.
    folder = Path(os.path.abspath(path)).parent
    in_repo = (folder.name, folder.parent.name) == ("workflows", ".github")
    repo = folder.parent.parent if in_repo else None
    findings = []
    work = _Work(actions, agents)
    try:
        for name, job in jobs.items():
            if not isinstance(job, Mapping):
                continue
            step = _ungated_agent(job, workflow.get("env"), repo, work)
            if step is None:
                continue
            work.spend(10 * len(step) + len(secrets))
            access = _write_access(
                job["permissions"] if "permissions" in job else workflow.get("permissions"), work
            )
            detail = (
                f"runs an agent ({show(step.strip(), 80)}) on {', '.join(events)} with no check "
                f"on the author; write access: {access}; secrets in this workflow: {secrets}"
            )
            findings.append(ConfigFinding(f"{rel}#{name}", "agent_untrusted_input", detail))
    except _TooMuch:
        detail = "too many steps, services or local actions to check (YAML aliases repeat them): "
        findings.append(ConfigFinding(rel, "unparsed", detail + "the rest not checked"))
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
    actions: dict[Path, Any] = {}
    agents: dict[Path, str | None] = {}
    if root.is_file():
        return _scan_file(root, root.name, actions, agents)
    findings: list[ConfigFinding] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        if _through_link(root, rel):
            findings.append(ConfigFinding(rel, "unparsed", f"a link out of {show(str(root))}"))
            continue
        findings += _scan_file(path, rel, actions, agents)
    return findings
