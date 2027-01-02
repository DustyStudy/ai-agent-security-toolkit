"""Agent inventory: what AI agents, MCP servers, model servers, AI SDKs and AI credentials a
folder or repository holds (shadow-AI discovery).

:func:`scan_inventory` lists what it finds as data, not judgements. Agent configuration (MCP
servers, hooks, settings, instruction files) comes from :func:`agentsec.configscan.scan_config`,
whose security findings are passed through, as are those of
:func:`agentsec.workflowscan.scan_workflows`. On top it lists model servers (container images,
Ollama Modelfiles, weight files), AI SDK and agent framework dependencies, the names of AI
credential variables, and GitHub workflow steps that run an agent.

The tree is untrusted. Nothing is executed; links and junctions are not followed; files that
hold secrets (``.env``, ``.env.local``, keys, tfvars) are never opened by this module; only the
names of credential variables are reported, never a value; the files walked and the bytes read
per file are capped, and a cap that is hit is reported as a finding.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import stat
from dataclasses import asdict, dataclass, field
from operator import itemgetter
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from agentsec import __version__
from agentsec.configscan import ConfigFinding, scan_config, show, through_link, walk
from agentsec.configscan._base import BoundedYamlLoader
from agentsec.configscan.loaders import _load_toml
from agentsec.sarif import INFORMATION_URI, SARIF_SCHEMA, clean
from agentsec.workflowscan import AGENT as _AGENT
from agentsec.workflowscan import scan_workflows

# Files listed before the walk stops (reported as an "oversized" finding on ".").
MAX_FILES = 50_000
# Bytes read from one candidate file; a larger one is reported "oversized" and not read.
MAX_READ_BYTES = 1_000_000

_SKIP_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
)
# Never opened, whatever detector would want them: they hold secret values.
_SECRET_FILES = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "*.tfvars",
    "*.tfvars.json",
    "*.tfstate",
    "*.tfstate.*",
    "credentials*",
    "secret*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
)
# The example variants of .env that are read for variable names.
_ENV_EXAMPLES = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"}
)
_WEIGHT_SUFFIXES = (".gguf", ".safetensors", ".onnx", ".pt", ".pth")

# PyPI names (normalized as PEP 503) and name prefixes of AI SDKs and agent frameworks.
_PYPI = frozenset(
    {
        "openai",
        "anthropic",
        "pyautogen",
        "ag2",
        "semantic-kernel",
        "google-genai",
        "google-generativeai",
        "mistralai",
        "cohere",
        "litellm",
        "mcp",
        "fastmcp",
        "openai-agents",
        "smolagents",
        "haystack-ai",
        "dspy",
        "dspy-ai",
        "transformers",
        "vllm",
        "ollama",
        "groq",
    }
)
_PYPI_PREFIXES = (
    "langchain",
    "langgraph",
    "llama-index",
    "crewai",
    "autogen",
    "pydantic-ai",
    "claude-agent-sdk",
)
_NPM = frozenset(
    {
        "openai",
        "ai",
        "langchain",
        "llamaindex",
        "ollama",
        "cohere-ai",
        "groq-sdk",
        "@google/genai",
        "@google/generative-ai",
        "@mistralai/mistralai",
        "@huggingface/inference",
        "@huggingface/transformers",
    }
)
_NPM_PREFIXES = (
    "@anthropic-ai/",
    "@ai-sdk/",
    "@modelcontextprotocol/",
    "@openai/",
    "@langchain/",
    "@llamaindex/",
    "@mastra/",
)
_GO = (
    "github.com/openai/openai-go",
    "github.com/anthropics/anthropic-sdk-go",
    "github.com/sashabaranov/go-openai",
    "github.com/tmc/langchaingo",
    "github.com/mark3labs/mcp-go",
    "github.com/modelcontextprotocol/go-sdk",
    "github.com/ollama/ollama",
    "github.com/cloudwego/eino",
    "github.com/firebase/genkit/go",
    "google.golang.org/genai",
)
_NPM_GROUPS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

# Container images of model servers, by a word in the image reference.
_SERVER_IMAGE = re.compile(
    r"(ollama|vllm|text-generation-inference|\btgi\b|llama\.cpp|local-?ai|lmstudio"
    r"|tritonserver|sglang|llamafile|xinference)",
    re.IGNORECASE,
)
_IMAGE_LINE = re.compile(r"""^\s*(?:-\s*)?["']?image["']?\s*:\s*["']?([^\s"'#]{1,300})""")
_FROM_LINE = re.compile(r"^\s*FROM\s+(?:--\S{1,200}\s+)*([^\s]{1,300})", re.IGNORECASE)
_WORKFLOW_STEP = re.compile(r"^\s*(?:-\s*)?(uses|run)\s*:\s*(\S.{0,300})")
_REQUIREMENT = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]{0,200})")
_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([\w.~/-]{1,300})\s+v\d")
_ENV_TOKEN = re.compile(r"\b[A-Z][A-Z0-9_]{1,63}\b")

# Credential variable names: exact names, or a provider prefix with a key-like ending.
_CRED_EXACT = frozenset(
    {
        "AWS_BEARER_TOKEN_BEDROCK",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CO_API_KEY",
        "GOOGLE_API_KEY",
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "HUGGINGFACEHUB_API_TOKEN",
    }
)
_CRED_PREFIXES = (
    "OPENAI_",
    "ANTHROPIC_",
    "AZURE_OPENAI_",
    "AZURE_AI_",
    "GROQ_",
    "GEMINI_",
    "MISTRAL_",
    "COHERE_",
    "TOGETHER_",
    "FIREWORKS_",
    "DEEPSEEK_",
    "XAI_",
    "PERPLEXITY_",
    "OPENROUTER_",
    "REPLICATE_",
    "VOYAGE_",
    "LANGCHAIN_",
    "LANGSMITH_",
    "OLLAMA_",
    "LLAMA_",
)
_CRED_ENDS = ("_API_KEY", "_KEY", "_TOKEN", "_SECRET")

# Finding kinds reported at SARIF level "error"; every other finding kind is a "warning".
_ERROR_KINDS = frozenset({"secret", "injection", "agent_untrusted_input"})


@dataclass(frozen=True)
class InventoryEntry:
    # mcp_server | hook | setting | instructions | file | symlink (from configscan) |
    # model_server | model_weights | dependency | credential_ref | agent_workflow
    kind: str
    name: str  # escaped and bounded with configscan.show where it comes from file contents
    path: str  # relative to the scanned root, POSIX
    line: int | None
    detail: str


@dataclass
class Inventory:
    entries: list[InventoryEntry] = field(default_factory=list)
    findings: list[ConfigFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entries": [asdict(e) for e in self.entries],
            "findings": [asdict(f) for f in self.findings],
        }

    def to_json(self) -> str:
        # ensure_ascii (the default) escapes control and bidi characters in paths.
        return json.dumps(self.to_dict(), indent=2)

    def to_sarif(self) -> dict[str, Any]:
        """A SARIF 2.1.0 log: each entry a "note", each finding a "warning" or "error"."""
        kinds = sorted(
            {("AGSEC-INV-" + _rule(e.kind), e.kind, "note") for e in self.entries}
            | {("AGSEC-CFG-" + _rule(f.kind), f.kind, _level(f.kind)) for f in self.findings}
        )
        index = {rid: i for i, (rid, _, _) in enumerate(kinds)}
        rules = [
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f"{'Inventory' if lvl == 'note' else 'Finding'}: {k}"},
                "defaultConfiguration": {"level": lvl},
                "properties": {"tags": ["ai-inventory" if lvl == "note" else "security"]},
            }
            for rid, k, lvl in kinds
        ]
        results = [
            _result(
                "AGSEC-INV-" + _rule(e.kind),
                index,
                "note",
                f"{e.kind} {e.name}" + (f": {e.detail}" if e.detail else ""),
                e.path,
                e.line,
            )
            for e in self.entries
        ]
        for f in self.findings:
            rid = "AGSEC-CFG-" + _rule(f.kind)
            results.append(
                _result(rid, index, _level(f.kind), f"{f.kind}: {f.detail}", _item_path(f.item))
            )
        run = {
            "tool": {
                "driver": {
                    "name": "agentsec",
                    "version": __version__,
                    "informationUri": INFORMATION_URI,
                    "rules": rules,
                }
            },
            "results": results,
        }
        return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def findings_sarif(findings: list[ConfigFinding]) -> dict[str, Any]:
    """SARIF 2.1.0 for ``scan-config`` and ``scan-workflows`` findings (no inventory entries)."""
    return Inventory(entries=[], findings=list(findings)).to_sarif()


def _rule(kind: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "-", kind.upper())


def _level(kind: str) -> str:
    return "error" if kind in _ERROR_KINDS else "warning"


def _result(
    rid: str, index: dict[str, int], level: str, text: str, path: str, line: int | None = None
) -> dict[str, Any]:
    location: dict[str, Any] = {"artifactLocation": {"uri": quote(os.fsencode(path or "."))}}
    if line:
        location["region"] = {"startLine": line}
    return {
        "ruleId": rid,
        "ruleIndex": index[rid],
        "level": level,
        "message": {"text": clean(text)},
        "locations": [{"physicalLocation": location}],
    }


def _item_path(item: str) -> str:
    """The file of a configscan item id (``<path>#<key>``, with # and % escaped in the path)."""
    return item.partition("#")[0].replace("%23", "#").replace("%25", "%")


def _secret_file(name: str) -> bool:
    return name not in _ENV_EXAMPLES and any(fnmatch.fnmatch(name, p) for p in _SECRET_FILES)


def _read(path: Path) -> str | None | bool:
    """The text of a regular file; False when over MAX_READ_BYTES; None when unreadable, not a
    regular file (a FIFO never ends) or not UTF-8."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None
            raw = handle.read(MAX_READ_BYTES + 1)
        if len(raw) > MAX_READ_BYTES:
            return False
        return raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None


def _pypi(name: str) -> str | None:
    norm = re.sub(r"[-_.]+", "-", name).lower()
    return norm if norm in _PYPI or norm.startswith(_PYPI_PREFIXES) else None


def _table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _npm(name: str) -> bool:
    return name in _NPM or name.startswith(_NPM_PREFIXES)


def _credential(token: str) -> bool:
    return token in _CRED_EXACT or (token.startswith(_CRED_PREFIXES) and token.endswith(_CRED_ENDS))


# Each line number looked up reads the file again, so past this many in one file they are left out.
MAX_LINE_LOOKUPS = 1000


def _agent_steps(text: str, lines: list[str]) -> list[tuple[str, str, int]]:
    """(``uses`` or ``run``, what it holds, its line) for each one in a workflow that names an
    agent, however YAML writes it. In a value of several lines, the first line that does."""
    # Only an escape in a double-quoted value can spell a name the text does not show.
    if not _AGENT.search(text) and not ("\\" in text and '"' in text):
        return []
    try:
        root = yaml.compose(text, Loader=BoundedYamlLoader)
    except (ValueError, RecursionError, yaml.YAMLError):  # read what can be, line by line
        steps = ((i, _WORKFLOW_STEP.match(s)) for i, s in enumerate(lines, 1))
        return [(m[1], m[2], i) for i, m in steps if m and _AGENT.search(m[2])]
    found = []
    seen = set()  # an alias is the node it names
    left = [root]
    while left:
        node = left.pop()
        if id(node) in seen or not isinstance(node, yaml.MappingNode | yaml.SequenceNode):
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            left += node.value
            continue
        for key, value in node.value:
            left.append(value)
            if key.value not in ("uses", "run") or not isinstance(value, yaml.ScalarNode):
                continue
            if id(value) in seen or not (named := _AGENT.search(value.value)):
                continue
            seen.add(id(value))
            first, last = value.start_mark.line, value.end_mark.line
            below = value.style in ("|", ">")  # the marker's line holds no script
            at, name = first, value.value
            if first != last:  # many steps can share one line: it is not searched again for each
                raw = "\n".join(lines[first + below : last + 1])
                if m := _AGENT.search(raw):
                    at = first + below + raw.count("\n", 0, m.start())
                # A name split over lines or written with an escape is on no line of its own.
                whole = m and "\n" not in m[0]
                name = lines[at] if whole else " ".join(name[named.start() :].split())
            found.append((key.value, name[:300], at + 1))
    return found


class _Collector:
    def __init__(self) -> None:
        self.entries: dict[tuple[str, str, str, int | None], InventoryEntry] = {}
        self.findings: list[ConfigFinding] = []

    def _lines_of(self, lines: list[str], needles: list[str], rel: str) -> list[int | None]:
        """The first line holding each needle, in any case and not as part of a longer name;
        None where there is none."""
        text = "\n".join(lines).casefold()
        found: list[int | None] = []
        for needle in needles[:MAX_LINE_LOOKUPS]:
            word = re.escape(needle.casefold())  # first in the pattern: re then skips to it fast
            m = re.search(rf"{word}(?<![\w-]{word})(?![\w-])", text)
            found.append(None if m is None else text.count("\n", 0, m.start()) + 1)
        if len(needles) > MAX_LINE_LOOKUPS:
            detail = f"over {MAX_LINE_LOOKUPS} AI dependencies: the rest are listed with no line"
            self.findings.append(ConfigFinding(rel, "oversized", detail))
            found += [None] * (len(needles) - MAX_LINE_LOOKUPS)
        return found

    def add(self, kind: str, name: str, rel: str, line: int | None, detail: str) -> None:
        key = (kind, name, rel, None if kind == "credential_ref" else line)
        if key not in self.entries:  # one credential name per file, at its first line
            self.entries[key] = InventoryEntry(kind, name, rel, line, detail)

    def file(self, path: Path, rel: str, siblings: list[str]) -> None:
        name = path.name.casefold()
        parts = rel.casefold().split("/")
        if name.endswith(_WEIGHT_SUFFIXES) or (name.endswith(".bin") and "config.json" in siblings):
            # Listed by name only: weights are never opened.
            self.add("model_weights", show(path.name), rel, None, "model weight file")
            return
        if _secret_file(name):
            return
        workflow = parts[-3:-1] == [".github", "workflows"]
        yaml_file = name.endswith((".yml", ".yaml"))
        docker = name.startswith(("dockerfile", "containerfile")) or name.endswith(".dockerfile")
        modelfile = name == "modelfile" or name.endswith(".modelfile")
        requirements = name.startswith("requirements") and name.endswith(".txt")
        wanted = (
            yaml_file
            or docker
            or modelfile
            or requirements
            or name in _ENV_EXAMPLES
            or name in ("pyproject.toml", "package.json", "go.mod")
        )
        if not wanted:
            return
        text = _read(path)
        if text is False:
            self.findings.append(
                ConfigFinding(rel, "oversized", f"over {MAX_READ_BYTES} bytes: not inventoried")
            )
            return
        if not isinstance(text, str):
            if name in ("pyproject.toml", "package.json", "go.mod") or requirements:
                self.findings.append(ConfigFinding(rel, "unparsed", "unreadable or not UTF-8"))
            return
        lines = text.splitlines()
        if requirements:
            self._requirements(lines, rel)
        elif name == "pyproject.toml":
            self._pyproject(text, lines, rel)
        elif name == "package.json":
            self._package_json(text, lines, rel)
        elif name == "go.mod":
            self._go_mod(lines, rel)
        if modelfile:
            src = next((m.group(1) for s in lines if (m := _FROM_LINE.match(s))), "")
            self.add("model_server", "ollama Modelfile", rel, None, f"FROM {show(src, 120)}")
        for key, held, i in (
            sorted(_agent_steps(text, lines), key=itemgetter(2)) if workflow else ()
        ):
            self.add("agent_workflow", show(held.strip(), 120), rel, i, key)
        image = _IMAGE_LINE if yaml_file else _FROM_LINE if docker else None
        for i, s in enumerate(lines, 1):
            m = image.match(s) if image else None
            if m and (server := _SERVER_IMAGE.search(m.group(1))):
                kind = "image" if yaml_file else "base image"
                self.add("model_server", show(m.group(1), 120), rel, i, f"{server.group(1)} {kind}")
            if yaml_file or docker or name in _ENV_EXAMPLES:
                for token in _ENV_TOKEN.findall(s):
                    if _credential(token):
                        self.add("credential_ref", token, rel, i, "variable name; value not read")

    def _requirements(self, lines: list[str], rel: str) -> None:
        for i, s in enumerate(lines, 1):
            s = s.split("#", 1)[0]
            if s.lstrip().startswith("-"):
                continue
            m = _REQUIREMENT.match(s)
            if m and (dep := _pypi(m.group(1))):
                self.add("dependency", dep, rel, i, "pypi")

    def _pyproject(self, text: str, lines: list[str], rel: str) -> None:
        try:
            doc = _load_toml(text)
        except (ValueError, RecursionError):
            self.findings.append(ConfigFinding(rel, "unparsed", "not valid TOML"))
            return
        project = doc.get("project", {})
        if not isinstance(project, dict):
            self.findings.append(ConfigFinding(rel, "unparsed", "project is not a table"))
            return
        groups: list[tuple[str, Any]] = [("dependencies", project.get("dependencies"))]
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            groups += [(f"optional-dependencies.{k}", v) for k, v in sorted(optional.items())]
        named = _table(doc.get("dependency-groups"))
        groups += [(f"dependency-groups.{k}", v) for k, v in sorted(named.items())]
        deps = []
        for group, reqs in groups:
            for req in reqs if isinstance(reqs, list) else []:
                m = _REQUIREMENT.match(req) if isinstance(req, str) else None
                if m and (dep := _pypi(m.group(1))):
                    deps.append((dep, req, group))
        poetry = _table(_table(doc.get("tool")).get("poetry"))
        tables = [(k, poetry.get(k)) for k in ("dependencies", "dev-dependencies")]
        for name, held in sorted(_table(poetry.get("group")).items()):
            tables.append((f"group.{name}.dependencies", _table(held).get("dependencies")))
        for group, table in tables:
            for key in _table(table):
                if dep := _pypi(key):  # Poetry writes `name = `; no line for another spelling
                    deps.append((dep, f"{key} =", f"tool.poetry.{group}"))
        at = self._lines_of(lines, [req for _, req, _ in deps], rel)
        for (dep, _, group), line in zip(deps, at, strict=True):
            self.add("dependency", dep, rel, line, f"pypi {show(group, 80)}")

    def _package_json(self, text: str, lines: list[str], rel: str) -> None:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            self.findings.append(ConfigFinding(rel, "unparsed", "not valid JSON"))
            return
        found = []
        for group in _NPM_GROUPS:
            deps = data.get(group) if isinstance(data, dict) else None
            found += [(d, group) for d in sorted(deps) if _npm(d)] if isinstance(deps, dict) else []
        at = self._lines_of(lines, [json.dumps(dep) for dep, _ in found], rel)
        for (dep, group), line in zip(found, at, strict=True):
            self.add("dependency", show(dep, 120), rel, line, f"npm {group}")

    def _go_mod(self, lines: list[str], rel: str) -> None:
        for i, s in enumerate(lines, 1):
            m = _GO_REQUIRE.match(s.split("//", 1)[0])
            if m and m.group(1).startswith(_GO):
                self.add("dependency", show(m.group(1), 120), rel, i, "go")


def scan_inventory(root: str | Path) -> Inventory:
    """List the AI agents, MCP servers, model servers, AI dependencies, AI credential names
    and agent workflows under the folder ``root``. Never runs anything it finds."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    found = _Collector()
    config = scan_config(root)
    for item in config.items.values():
        key = item.id.partition("#")[2]
        rel = _item_path(item.id)
        base = rel.rsplit("/", 1)[-1]
        # configscan pins .env files: their entries' values stay out of an inventory.
        detail = "value not shown" if _secret_file(base.casefold()) else item.summary
        found.add(item.kind, show(key or base), rel, None, detail)
    found.findings += config.findings
    # The link check comes first: stat-ing a link to a share sends the user's credentials there.
    if through_link(root, ".github/workflows") or (root / ".github" / "workflows").is_dir():
        try:
            found.findings += scan_workflows(root)
        except ValueError:  # no workflow files, or the folder links out of root
            found.findings.append(
                ConfigFinding(".github/workflows", "unparsed", "workflows not scanned")
            )

    def unreadable(exc: OSError) -> None:
        rel = Path(os.path.relpath(exc.filename or root, root)).as_posix()
        found.findings.append(ConfigFinding(rel, "unparsed", "cannot list directory"))

    walked = 0
    # Links and junctions are not followed: one can leave the tree or loop. configscan lists those.
    for directory, subdirs, names, links in walk(root, unreadable):
        subdirs[:] = sorted(d for d in subdirs if d.casefold() not in _SKIP_DIRS)
        siblings = names + links
        for name in sorted(names):
            walked += 1
            if walked > MAX_FILES:
                detail = f"more than {MAX_FILES} files: the rest were not inventoried"
                found.findings.append(ConfigFinding(".", "oversized", detail))
                break
            path = Path(directory, name)
            found.file(path, path.relative_to(root).as_posix(), siblings)
        if walked > MAX_FILES:
            break
    entries = sorted(
        found.entries.values(), key=lambda e: (e.path, e.line or 0, e.kind, e.name, e.detail)
    )
    findings = sorted(set(found.findings), key=lambda f: (f.item, f.kind, f.detail))
    return Inventory(entries, findings)
