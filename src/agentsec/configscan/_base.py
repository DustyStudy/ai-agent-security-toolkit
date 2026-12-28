"""Names the whole of configscan shares: the file classes, the scan records, YAML loading."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import Any

import yaml

from agentsec.middleware.redact import redact_text

PIN_FILE_VERSION = 2
# A file or entry longer than this is reported instead of trusted: padding could push an
# injection or a secret past the prefix the scanners read.
MAX_SCANNED_CHARS = 200_000
MAX_FILE_BYTES = 5_000_000

AGENT_DIRS = frozenset(
    {
        ".agents",
        # JetBrains AI Assistant's project rules (.aiassistant/rules/*.md).
        ".aiassistant",
        ".amazonq",
        ".amp",
        ".augment",
        ".claude",
        ".claude-plugin",
        ".clinerules",
        ".codex",
        ".continue",
        ".cursor",
        ".factory",
        ".gemini",
        # Firebase Studio: airules.md instructions, mcp.json servers, dev.nix start-up hooks.
        ".idx",
        ".junie",
        ".kilocode",
        ".kiro",
        ".opencode",
        # OpenHands runs .openhands/setup.sh when it starts on the repository.
        ".openhands",
        ".qwen",
        ".roo",
        # Tabnine: guidelines/*.md instructions and mcp_servers.json.
        ".tabnine",
        ".trae",
        ".windsurf",
        ".zed",
    }
)
# Copilot's agent directories, only directly under .github.
_COPILOT_DIRS = frozenset({"agents", "copilot", "skills"})
# Names are compared casefolded: on Windows and macOS an agent opens agents.md as AGENTS.md.
_INSTRUCTION_NAMES = frozenset(
    {
        "agent.md",
        "agents.md",
        "agents.override.md",
        "claude.md",
        "claude.local.md",
        "gemini.md",
        "qwen.md",
        "skill.md",
        # Zed's and Augment's project-root instruction files.
        ".rules",
        ".augment-guidelines",
        # Goose, Crush, Warp and OpenHands (its older repository file).
        ".goosehints",
        "crush.md",
        "crush.local.md",
        "warp.md",
        ".openhands_instructions",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        # Roo Code reads .roorules when .roo/rules/ is empty; Kilo Code, its fork, .kilocoderules.
        ".roorules",
        ".kilocoderules",
        # Roo's and Kilo's custom modes are prompt text in YAML or JSON: scanned whole.
        ".roomodes",
        ".kilocodemodes",
        "copilot-instructions.md",
    }
)
_INSTRUCTION_SUFFIXES = (".instructions.md", ".prompt.md", ".chatmode.md", ".agent.md")
# Per-mode root rules: .roorules-code, and the legacy .clinerules-code Roo still reads.
_INSTRUCTION_PREFIXES = (".roorules-", ".clinerules-", ".kilocoderules-")
# Crush starts the commands under the mcp and lsp keys of crush.json.
_CONFIG_ANYWHERE = frozenset(
    {
        ".mcp.json",
        ".claude.json",
        "opencode.json",
        ".aider.conf.yml",
        "crush.json",
        ".crush.json",
        ".continuerc.json",  # Continue's per-workspace config overrides
    }
)
# Read as JSON with comments: a VS Code workspace file and a dev container definition.
_JSONC_SUFFIXES = (".code-workspace", "devcontainer.json")
# settings.json can point the agent at other instruction files and auto-approve its tools;
# tasks.json can run a command when the folder opens.
_CONFIG_IN_VSCODE = frozenset({"mcp.json", "settings.json", "tasks.json"})
_CONFIG_IN_AGENT_DIR = frozenset(
    {
        "mcp.json",
        "mcp_config.json",
        "settings.json",
        "settings.local.json",
        "hooks.json",
        "config.toml",
        "mcp_servers.json",  # .tabnine/mcp_servers.json
    }
)
# Pinned whole, not per entry: OpenCode's JSONC (its comments are not JSON) and Aider's model
# files, which can send every request to another api_base (the settings file is a YAML list).
_PINNED_WHOLE = frozenset(
    {"opencode.jsonc", ".aider.model.settings.yml", ".aider.model.metadata.json"}
)


_YAML_SUFFIXES = (".yaml", ".yml")
YAML_SUFFIXES = _YAML_SUFFIXES
_YAML_SET = "tag:yaml.org,2002:set"
_YAML_MERGE = "tag:yaml.org,2002:merge"
_YAML_INT = "tag:yaml.org,2002:int"
# What YAML 1.2 reads as a number where PyYAML (YAML 1.1) reads a string: 1e3, 0o17, 08.
_YAML12_NUMBER = re.compile(
    r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|0o[0-7]+|0x[0-9a-fA-F]+"
)


@dataclass(frozen=True)
class ConfigItem:
    """One reviewable entry: an MCP server, a hook event, a setting or a file."""

    id: str  # "<relative path>" or "<relative path>#<key>[.<member>]"
    kind: str  # mcp_server | hook | setting | instructions | file | symlink
    fingerprint: str
    summary: str  # redacted, escaped and bounded: safe to print


@dataclass(frozen=True)
class ConfigFinding:
    item: str
    # injection | secret | oversized | unparsed | ambiguous | unguarded | failopen | modelserver |
    # new | changed | removed
    kind: str
    detail: str


@dataclass
class ConfigScan:
    items: dict[str, ConfigItem] = field(default_factory=dict)
    findings: list[ConfigFinding] = field(default_factory=list)
    # _tree's walks: normcased folder -> (its absolute path, its files or None past MAX_WALK).
    _walked: dict[str, tuple[str, list[str] | None]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _walk_count: int = field(default=0, repr=False, compare=False)
    # Secret digests this scan has made, as sha256 of (name, value): see _MAX_SCAN_SECRETS.
    _digests: set[str] = field(default_factory=set, repr=False, compare=False)
    # What the model server check keeps while one file's entries are read; None at a new file.
    _servers: Any = field(default=None, repr=False, compare=False)

    @property
    def fingerprints(self) -> dict[str, str]:
        """What to pin. Only pin a scan that has no findings: a finding means an entry was
        flagged, or that part of the tree could not be read."""
        return {i.id: i.fingerprint for i in self.items.values()}

    def _add(self, item: ConfigItem) -> None:
        if item.id in self.items:
            # Two entries with one id (a key named "mcpServers.docs" beside the server "docs")
            # would let a decoy carry the pinned fingerprint for a changed entry.
            self.findings.append(ConfigFinding(item.id, "ambiguous", "two entries share this id"))
        else:
            self.items[item.id] = item


def show(text: str, limit: int = 160) -> str:
    """Redact, escape and bound attacker-controlled text before it reaches a terminal or log."""
    redacted, _ = redact_text(text, include_pii=False)
    # json.dumps escapes control characters and non-ASCII, so no ANSI or bidi sequence survives.
    return json.dumps(redacted[:limit])[1:-1]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _classify(parts: tuple[str, ...]) -> str | None:
    name = parts[-1].casefold()
    above = [p.casefold() for p in parts[:-1]]
    in_agent_dir = not AGENT_DIRS.isdisjoint(above) or any(
        a == ".github" and b in _COPILOT_DIRS for a, b in pairwise(above)
    )
    if (
        name in _INSTRUCTION_NAMES
        or name.endswith(_INSTRUCTION_SUFFIXES)
        or name.startswith(_INSTRUCTION_PREFIXES)
        or (in_agent_dir and name.endswith((".md", ".mdc")))
    ):
        return "instructions"
    if name in _PINNED_WHOLE:
        return "file"
    if (
        name in _CONFIG_ANYWHERE
        or (name == ".env" and not in_agent_dir)  # .gemini/.env is pinned whole
        or (in_agent_dir and name in _CONFIG_IN_AGENT_DIR)
        or (name in _CONFIG_IN_VSCODE and above[-1:] == [".vscode"])
        # A VS Code workspace file holds the same "settings" (MCP servers) and "tasks" (one can
        # run on folderOpen) as .vscode/settings.json and tasks.json, wherever it lives.
        or name.endswith(".code-workspace")
        # A dev container runs initializeCommand on the host and postCreateCommand and the like
        # in the container, and its customizations.vscode.settings hold MCP servers too.
        or name == ".devcontainer.json"
        or (name == "devcontainer.json" and ".devcontainer" in above[-2:])
        # Visual Studio's solution-level MCP servers.
        or (name == "mcp.json" and above[-1:] == [".vs"])
        or (name.endswith(".json") and above[-2:] == [".github", "hooks"])
        # Copilot CLI starts the servers these name.
        or (name in ("mcp.json", "lsp.json") and above[-1:] == [".github"])
        or (in_agent_dir and name.endswith(_YAML_SUFFIXES))
        # A custom command (.gemini/commands/x.toml) is a prompt the agent runs by name.
        or (in_agent_dir and name.endswith(".toml") and "commands" in above)
    ):
        return "config"
    # Everything else under an agent directory is pinned whole: a hook script, an image.
    return "file" if in_agent_dir else None


def _context(directory: Path) -> tuple[str, ...]:
    """The directory names that count as a file's ancestors: the path as it was given plus the
    directory's own name. So scanning ``.claude/rules`` or ``~/.claude`` keeps its meaning, while
    a checkout that merely lives under ``.claude/worktrees`` is not all agent configuration.
    Nothing is resolved, so a symlink keeps the name the agent sees.
    """
    return (*directory.parts, Path(os.path.abspath(directory)).name)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        # Parsers disagree on which duplicate wins, so the scan could read one and the agent
        # the other.
        raise ValueError("duplicate key")
    return out


_MAX_INT_CHARS = 3000  # even in hex, under the 4300 digits Python turns into text


def _short_int(loader: Any, node: Any) -> Any:
    """An integer, refused when long: PyYAML builds a YAML 1.1 base-60 one (``1:00:00...``) by
    multiplying a growing number once a part."""
    if len(loader.construct_scalar(node)) > _MAX_INT_CHARS:
        raise yaml.constructor.ConstructorError(None, None, "integer too long", node.start_mark)
    return loader.construct_yaml_int(node)


class BoundedYamlLoader(yaml.SafeLoader):
    """Safe YAML with aliases and merge keys allowed, for files where they are ordinary (Compose,
    workflows), but merges bounded: PyYAML copies every key a ``<<`` merges in, so nested merges
    of ten aliases each make a 1 KB file take all the memory."""

    MAX_MERGED = 500_000  # keys copied by merges in one document
    _merged = 0

    def flatten_mapping(self, node: Any) -> None:
        for key, value in list(node.value):
            if key.tag == _YAML_MERGE:
                for source in value.value if isinstance(value, yaml.SequenceNode) else [value]:
                    if isinstance(source, yaml.MappingNode):
                        self.flatten_mapping(source)  # its own merges first, so its size is known
                        self._merged += 1 + len(source.value)
                        if self._merged > self.MAX_MERGED:
                            raise ValueError("merge keys expand past the limit")
        super().flatten_mapping(node)


# Registered, not overridden: PyYAML calls the function its table holds.
BoundedYamlLoader.add_constructor(_YAML_INT, _short_int)


class _YamlLoader(yaml.SafeLoader):
    """Safe YAML that refuses what would let the scan and the agent read different things."""

    # A !!set has no stable order to fingerprint. With it gone, every tag left builds plain
    # data and any other tag is an error.
    yaml_constructors = {
        tag: build for tag, build in yaml.SafeLoader.yaml_constructors.items() if tag != _YAML_SET
    }

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            # shortcut: every alias is refused, because nested aliases make a small file expand
            # without bound. Upgrade to a bounded expansion if real agent configs use aliases.
            raise ValueError("alias")
        return super().compose_node(parent, index)

    def construct_object(self, node: Any, deep: bool = False) -> Any:
        value = super().construct_object(node, deep)
        if isinstance(node, yaml.ScalarNode) and value is not None:
            # PyYAML reads YAML 1.1 and most agents read 1.2: `yes` and `on` are both True here
            # and two different strings there, `017` is 15 here and 17 there. Only a scalar
            # both read alike is kept: a string, or a bool or number spelled as JSON spells it.
            if isinstance(value, str):
                same = node.style is not None or not _YAML12_NUMBER.fullmatch(value)
            else:
                try:
                    plain = json.loads(node.value)
                except ValueError:
                    same = False
                else:
                    same = type(plain) is type(value) and plain == value
            if not same:
                raise ValueError("scalar that YAML 1.1 and 1.2 read differently")
        return value

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        if any(key.tag == _YAML_MERGE for key, _ in node.value):
            # PyYAML merges `<<: {a: 1}` into the mapping; a YAML 1.2 parser keeps a key "<<".
            raise ValueError("merge key")
        mapping = super().construct_mapping(node, deep)
        # PyYAML keeps the last duplicate; other parsers keep the first. A key that is not a
        # string (1, true, null) would share an id and a JSON form with its string spelling.
        if len(mapping) != len(node.value) or not all(isinstance(k, str) for k in mapping):
            raise ValueError("duplicate or non-string key")
        return mapping


_YamlLoader.add_constructor(_YAML_INT, _short_int)


def _load_yaml(text: str) -> dict[str, Any]:
    if any(c in text for c in "\x85\u2028\u2029"):
        # YAML 1.1 (PyYAML) ends a line at NEL, LS and PS; YAML 1.2 keeps them in the text, so
        # "rule\u2028# hidden" is a comment here and part of the rule to the agent.
        raise ValueError("line separator that YAML 1.1 and 1.2 read differently")
    loader = _YamlLoader(text)
    try:
        data = loader.get_single_data()
    except (LookupError, AttributeError, TypeError, OverflowError) as exc:
        # PyYAML's constructors leak these for a standard tag on a value it does not fit:
        # `!!int ""` is an IndexError, `!!bool maybe` a KeyError, `!!timestamp x` an
        # AttributeError.
        raise ValueError("tag does not fit its value") from exc
    finally:
        loader.dispose()
    if not isinstance(data, dict):
        # An empty file, a list or a scalar has no named entries to pin.
        raise ValueError("top level is not a mapping")
    return data
