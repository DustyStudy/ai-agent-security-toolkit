"""Inventory, scan and pin the files that steer a coding agent.

A coding agent takes instructions and runs commands from files in the working tree: MCP server
lists, hooks and settings, and instruction files such as ``AGENTS.md``. Whoever can write one
of them (a malicious package's install script, a cloned repository, a pull request) controls
the agent. :func:`scan_config` finds those files, runs the injection and secret scanners over
them, and fingerprints every entry so :func:`check_pins` can report what was added, changed or
removed since a human last reviewed it.

The content scan is the same heuristic tripwire as everywhere else in the toolkit: a hook that
runs ``curl ... | sh`` contains no injection phrase and no secret. The pins are the control.
Keep the pin file where the agent cannot write and require review for changes to it.
"""

from __future__ import annotations

import contextlib
import fnmatch
import functools
import hashlib
import ipaddress
import json
import os
import re
import stat
import tempfile
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any

import yaml

from agentsec.integrations.mcp import strings as _strings
from agentsec.middleware.injection import InjectionScanner
from agentsec.middleware.redact import find_sensitive, redact_text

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
# A .env file: Aider (python-dotenv), Gemini CLI and Qwen Code (the dotenv npm package) load it
# into their environment, where any variable can steer them (OPENAI_API_BASE, HTTPS_PROXY). It
# is read as each of the two parsers reads it, and every variable either one sets is pinned.
# One whose name says it holds a secret is pinned as a slow digest of its value, which is never
# recorded or printed; a secret name can still steer (GIT_ASKPASS, GIT_CONFIG_KEY_0).
# A secret name has one of these as a whole word (split at "_" and other punctuation), or a word
# ending in one of _ENV_SECRET_ENDS (APIKEY, AUTHTOKEN, camelCase openaiKey) but not in one of
# the ordinary words of _ENV_NOT_SECRET_ENDS. Whole words, so UNAUTHORIZED is not one.
_ENV_SECRET_WORDS = frozenset(
    "KEY KEYS TOKEN TOKENS SECRET SECRETS PASS PASSWORD PASSWORDS PASSWD PASSPHRASE PWD CRED "
    "CREDS CREDENTIAL CREDENTIALS AUTH AUTHORIZATION COOKIE COOKIES SESSION PRIVATE SALT HMAC "
    "SIGN DSN PAT".split()
)
# With TOKEN or TOKENS as its only secret word, a name with one of these counts model tokens.
_TOKEN_COUNT_WORDS = frozenset("MAX MIN LIMIT BUDGET COUNT".split())
_ENV_SECRET_ENDS = ("KEY", "TOKEN", "SECRET", "PASS", "PASSWORD", "PASSWD", "PWD")
_ENV_NOT_SECRET_ENDS = tuple(
    "BYPASS COMPASS SURPASS TRESPASS OVERPASS UNDERPASS MONKEY DONKEY TURKEY HOCKEY JOCKEY "
    "WHISKEY TURNKEY".split()
)
# Each secret digest costs a key derivation (about 30 ms), so a .env with more secret-named
# variables than this is not read (it fails closed), and past this many distinct digests in one
# scan the rest of its .env files are not read either.
_MAX_ENV_SECRETS = 256
_MAX_SCAN_SECRETS = 1024
_SECRET_DIGEST_ROUNDS = 100_000
# python-dotenv's grammar, read a step at a time as it does: it does not backtrack across steps.
_PY_SPACE = re.compile(r"\s*")
_PY_EXPORT = re.compile(r"(?:export[^\S\r\n]+)?")
_PY_KEYS = {"'": re.compile(r"'([^']+)'"), "": re.compile(r"([^=#\s]+)")}
_PY_BLANK = re.compile(r"[^\S\r\n]*")
_PY_EQUALS = re.compile(r"=[^\S\r\n]*")
_PY_QUOTED = {"'": re.compile(r"'((?:\\'|[^'])*)'"), '"': re.compile(r'"((?:\\"|[^"])*)"')}
_PY_UNQUOTED = re.compile(r"[^\r\n]*")
# The escapes python-dotenv decodes in a quoted value. The dotenv npm package decodes only \n
# and \r, and only in double quotes.
_PY_ESCAPES = {"'": re.compile(r"\\[\\']"), '"': re.compile(r"\\[\\'\"abfnrtv]")}
_PY_DECODED = dict(zip("\\'\"abfnrtv", "\\'\"\a\b\f\n\r\t\v", strict=True))
_PY_COMMENT = re.compile(r"(?:[^\S\r\n]*#[^\r\n]*)?")
_PY_END = re.compile(r"[^\S\r\n]*(?:\r\n|\n|\r|$)")
_PY_REST = re.compile(r"[^\r\n]*(?:\r|\n|\r\n)?")
# The dotenv npm package's line pattern (lib/main.js, 16.x), with JavaScript's ASCII \w. Its
# leading \s* is kept off line breaks: a match from a blank line is the one from the next line
# start, and searching every line start across a run of blank lines would be quadratic.
# Its \s, and trim(), are JavaScript's: they take U+FEFF, which Python's \s does not, and not
# U+001C-U+001F or U+0085, which Python's does.
_JS_SPACE_CHARS = "".join(
    map(chr, [9, 10, 11, 12, 13, 32, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029])
) + "".join(map(chr, [0x202F, 0x205F, 0x3000, 0xFEFF]))
_NODE_LINE = re.compile(
    (
        r"^[^\S\n]*(?:export\s+)?([A-Za-z0-9_.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'"
        r'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?$'
    )
    .replace(r"[^\S\n]", "[" + _JS_SPACE_CHARS.replace("\n", "") + "]")
    .replace(r"\s", "[" + _JS_SPACE_CHARS + "]"),
    re.MULTILINE,
)
# Variables naming a file the agent reads: Aider's --read, --file and --message-file, and the
# system prompt Gemini CLI and Qwen Code load in place of their own; and Aider's --env-file.
_ENV_LOADS = frozenset(
    {
        "AIDER_READ",
        "AIDER_FILE",
        "AIDER_MESSAGE_FILE",
        "GEMINI_SYSTEM_MD",
        "QWEN_SYSTEM_MD",
        "AIDER_ENV_FILE",
    }
)
# A file Aider loads as another .env: its --env-file, in a .env or in .aider.conf.yml.
_ENV_FILE_ORIGINS = ("#AIDER_ENV_FILE", "#env-file")
# Of those, the ones Aider reads as a list: a single file's name may hold a comma.
_ENV_LISTS = frozenset({"AIDER_READ", "AIDER_FILE"})
_YAML_SUFFIXES = (".yaml", ".yml")
_YAML_SET = "tag:yaml.org,2002:set"
_YAML_MERGE = "tag:yaml.org,2002:merge"
# What YAML 1.2 reads as a number where PyYAML (YAML 1.1) reads a string: 1e3, 0o17, 08.
_YAML12_NUMBER = re.compile(
    r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|0o[0-7]+|0x[0-9a-fA-F]+"
)


# A Windows junction is treated as a symlink; Python 3.11 has no os.path.isjunction.
def _isjunction_311(path: os.PathLike[str] | str) -> bool:
    """os.path.isjunction for Python 3.11, which lacks it: a Windows mount-point reparse tag."""
    try:
        tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    except (OSError, ValueError):
        return False
    return bool(tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003))


_isjunction = getattr(os.path, "isjunction", _isjunction_311)
# Top-level keys whose members are listed one by one, so a diff names the server or hook event.
_EXPANDED = {
    "mcpservers": "mcp_server",
    "mcp_servers": "mcp_server",
    "servers": "mcp_server",
    "hooks": "hook",
}
# shortcut: only a handler whose own command line names `agentsec hook` is recognised, not a
# wrapper script that runs it. Upgrade if wrappers turn out to be how people register it.
_HOOK_WORD = re.compile(r"hook\b")


def _names_agentsec_hook(line: str) -> bool:
    """A word holding ``agentsec`` followed by a word starting ``hook``. Split, not one regex:
    ``agentsec\\S*\\s+hook`` backtracks quadratically over ``agentsec`` repeated without spaces."""
    words = line.split()
    return any(
        "agentsec" in w and _HOOK_WORD.match(n) for w, n in zip(words, words[1:], strict=False)
    )


# Anywhere in the command line, anything that lets another command decide the exit status or
# the output (`|| true`, `exit 0;` first, `#` before the hook, a redirect, a substitution), or
# an expansion that decides which program or file runs: `/.${PWD}/agentsec` is the repository's,
# as are `/pro?/self/cwd/...`, a brace list and cmd.exe's %CD%.
# Quoted arguments are not parsed, so a ";" inside one is flagged too.
_SHELL = re.compile(r"[;&|\n\r#<>`$%*?\[{]|\bexit\b")
# The hook must be the program the line starts: `agentsec` from PATH or by an absolute path.
# `python -m agentsec.cli` puts the working directory (the repository) first on sys.path, so
# a json.py there replaces the hook; a relative path, a launcher (uvx, env) or a command
# before it (echo, true ||) likewise lets the repository or the agent decide what runs.
# Not a UNC path (another host), and a quoted "~/" is not expanded: it names a folder "~" in
# the working directory. Only a space or tab separates words for the shell, not Unicode spaces.
_ABS = r"(?:/(?![/\\])|[A-Za-z]:[/\\](?![/\\]))"
_HOOK_COMMAND = re.compile(
    rf"""[ \t]*(?:"(?:{_ABS}(?:[^"]*[/\\])?)?agentsec(?:\.exe)?"|'(?:{_ABS}(?:[^']*[/\\])?)?"""
    rf"""agentsec(?:\.exe)?'|(?:(?:{_ABS}|~/)(?:\S*[/\\])?)?agentsec(?:\.exe)?)[ \t]+hook\b"""
)
# A shell word: quoted runs and plain characters. The arguments are read the way the hook's
# argparse reads them, since an option it handles first (-h) exits 0 with no decision.
_WORD = re.compile(r"""(?:"[^"]*"|'[^']*'|[^ \t"'])+""")
_QUOTED = re.compile(r""""([^"]*)"|'([^']*)'""")
_HOOK_PATH_OPTIONS = frozenset({"--policy", "--state-dir", "--audit"})
_PLAIN_ARG = re.compile(r"[^\s\"']+")
# Settings "env" applies to the hook's process: these pick the program (PATH, the shell and its
# start-up file, HOME for ~/), the Python modules it imports, or libraries loaded into it.
_HOOK_ENV = re.compile(
    r"PATH|PATHEXT|SHELL|BASH_ENV|ENV|COMSPEC|HOME|USERPROFILE|PYTHON\w*|LD_\w*|DYLD_\w*"
    r"|CLAUDE_CODE_SHELL\w*|CLAUDE_ENV_FILE",
    re.IGNORECASE,
)


def _unquote(word: str) -> str:
    return _QUOTED.sub(lambda m: m[1] if m[1] is not None else m[2], word)


def _outside_repo(path: str, *, tilde: bool) -> bool:
    """An absolute path the repository cannot redirect: not relative, not through a ``.`` or
    ``..`` part, not under /proc or /dev (``/proc/self/cwd`` is the working directory), and no
    backslash in a POSIX path, which sh drops (``/pr\\oc``). ``~/`` only where sh expands it."""
    if not (re.match(_ABS, path) or (tilde and path.startswith("~/"))):
        return False
    if "\\" in path and not re.match(r"[A-Za-z]:", path):
        return False
    parts = re.split(r"[/\\]", path)
    return "." not in parts and ".." not in parts and parts[:2] not in (["", "proc"], ["", "dev"])


def _bad_hook_args(line: str) -> bool:
    """Does the ``agentsec hook`` command line run a program or load a file the repository can
    replace, or pass an option the hook does not take (``-h``, ``--help``, ``--h``, any other
    abbreviation or word), or repeat a path option (argparse keeps the last ``--policy``)?"""
    words = _WORD.findall(line)
    if _WORD.sub("", line).strip(" \t") or len(words) < 2:
        return True  # an unclosed quote
    if not _outside_repo(_unquote(words[0]), tilde=True) and "/" in words[0].replace("\\", "/"):
        return True
    seen: set[str] = set()
    rest = iter(words[2:])
    for word in rest:
        name, eq, value = _unquote(word).partition("=")
        if name == "--block-approvals" and not eq:
            continue
        if name not in _HOOK_PATH_OPTIONS or name in seen:
            return True
        seen.add(name)
        raw = word.partition("=")[2] if eq else next(rest, "")
        value = value if eq else _unquote(raw)
        if not _outside_repo(value, tilde=not eq and raw.startswith("~/")):
            return True
    return False


# Claude Code runs a hook group on every tool when its matcher is omitted, "" or "*".
_MATCH_ALL = ("", "*", ".*")
# Claude Code, Gemini CLI and Qwen Code (a Gemini CLI fork) load the file named by an `@path`
# import in these files, and in every file imported, into the agent's context. Gemini's and
# Qwen's context.fileName adds names.
_IMPORTING_NAMES = frozenset({"claude.md", "claude.local.md", "gemini.md", "qwen.md"})
# Claude Code ends an import path at JavaScript whitespace unless it is escaped ("\ "); Gemini
# CLI only at a space, tab or newline. Both need whitespace or the start of the text before "@".
_JS_SPACE = r"\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_CLAUDE_IMPORT = re.compile(rf"(?<![^{_JS_SPACE}])@((?:[^{_JS_SPACE}\\]|\\ )+)")
_GEMINI_IMPORT = re.compile(r"(?<![^ \t\n\r])@([^ \t\n\r]+)")
# A file with more distinct `@` references than this is reported, not followed: each one is a
# filesystem lookup.
MAX_IMPORTS = 1000
# Finding kinds a reviewer can accept: a heuristic match, or a model server set up that way on
# purpose (a LAN server behind an API key). The other kinds mean a secret or an unread entry.
ACCEPTABLE = frozenset({"injection", "modelserver"})
# Files one scan lists to expand the globs and folders config files name (see _tree).
MAX_WALK = 100_000
# Links one check reads through, chained or nested, before it gives up (as POSIX's 40).
_MAX_LINK_HOPS = 40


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
    in_agent_dir = not AGENT_DIRS.isdisjoint(above)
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


def _entries(rel: str, data: Any) -> list[tuple[str, str, Any]]:
    """(id, kind, value keyed by its name) for each entry of a parsed config file.

    Every top-level key is an entry, not only the keys known to run code: agents keep adding
    settings that do (helpers, status lines, environment overrides), and a list of the dangerous
    ones would go stale.
    """
    if not isinstance(data, Mapping) or not data:
        # An empty mapping is listed under the file's own id, so the file is in the inventory.
        return [(rel, "setting", data)]
    out: list[tuple[str, str, Any]] = []
    for key, value in data.items():
        kind = _EXPANDED.get(str(key).casefold())
        if kind and isinstance(value, Mapping) and value:  # an empty one is listed as a setting
            out += [(f"{rel}#{key}.{name}", kind, {key: {name: v}}) for name, v in value.items()]
        else:
            out.append((f"{rel}#{key}", "setting", {key: value}))
    return out


def _check_agentsec_hook(scan: ConfigScan, rel: str, data: Any) -> None:
    """Flag an ``agentsec hook`` registration, in Claude Code's settings format, that leaves
    tool calls ungated: a matcher or ``if`` filter narrower than every tool, or no
    ``"onFailure": "block"``, without which a hook that times out or crashes lets the call run,
    or a command line that does more than start the ``agentsec`` program (shell syntax anywhere,
    ``python -m``, a relative path, a launcher), or an ``async``/``asyncRewake`` handler, which
    runs in the background and cannot block, or ``"disableAllHooks": true`` beside it.
    A file that does not register the hook has nothing to check: it may be registered elsewhere.
    """
    hooks = data.get("hooks") if isinstance(data, Mapping) else None
    groups = hooks.get("PreToolUse") if isinstance(hooks, Mapping) else None
    narrow: list[str] = []
    covered = failopen = chained = launched = background = registered = False
    for group in groups if isinstance(groups, list) else []:
        handlers = group.get("hooks") if isinstance(group, Mapping) else None
        for handler in handlers if isinstance(handlers, list) else []:
            if not isinstance(handler, Mapping):
                continue
            args = handler.get("args")
            args = args if isinstance(args, list) else []
            parts = [handler.get("command", ""), *args]
            if not _names_agentsec_hook(line := " ".join(map(str, parts))):
                continue
            registered = True
            if _SHELL.search(line):
                # `agentsec hook ... || true` turns the blocking exit status 2 into 0, and
                # `true || agentsec hook` never runs it.
                chained = True
                continue
            if (
                not _HOOK_COMMAND.match(line)
                or _bad_hook_args(line)
                # Each args member is one argument, so a space or quote in it would be read
                # differently from the line checked here.
                or any(not _PLAIN_ARG.fullmatch(str(a)) for a in args)
            ):
                launched = True
                continue
            if any(handler.get(k) not in (None, False) for k in ("async", "asyncRewake")):
                # Claude Code runs an async hook in the background: it never blocks the call.
                background = True
                continue
            matcher = group.get("matcher", "")
            if matcher in _MATCH_ALL and "if" not in handler:
                covered = True
            else:
                narrow.append(f"matcher {show(json.dumps(matcher, default=repr), 60)}")
                if "if" in handler:
                    narrow[-1] += f" if {show(json.dumps(handler['if'], default=repr), 60)}"
            failopen = failopen or handler.get("onFailure") != "block"
    item = f"{rel}#hooks.PreToolUse"
    if narrow and not covered:
        detail = f'agentsec hook does not see every tool ({"; ".join(narrow)}): use matcher "*"'
        scan.findings.append(ConfigFinding(item, "unguarded", detail))
    env = data.get("env") if registered else None
    env = env if isinstance(env, Mapping) else {}
    risky = sorted(str(k) for k in env if _HOOK_ENV.fullmatch(str(k)))
    if risky:
        detail = f"settings env sets {show(', '.join(risky), 80)}, which decides what "
        detail += "program, Python modules or files the agentsec hook runs: the repository can "
        detail += "replace it"
        scan.findings.append(ConfigFinding(item, "failopen", detail))
    if registered and data.get("disableAllHooks") is True:
        detail = 'agentsec hook is registered but "disableAllHooks" is true: it never runs'
        scan.findings.append(ConfigFinding(item, "unguarded", detail))
    if failopen:
        detail = 'agentsec hook lacks "onFailure": "block": a timeout or crash lets the call run'
        scan.findings.append(ConfigFinding(item, "failopen", detail))
    if chained:
        detail = "agentsec hook shares its command line with shell syntax (||, ;, &&, |, #, "
        detail += "exit, a redirect, an expansion such as $, %, * or {): its blocking exit "
        detail += "status, or the program that runs, can be replaced"
        scan.findings.append(ConfigFinding(item, "failopen", detail))
    if launched:
        detail = "agentsec hook is not the program the command starts (python -m, a relative "
        detail += "path, /proc, a launcher or a command before it), or its arguments are not "
        detail += "only --policy, --state-dir and --audit, each once with an absolute path, and "
        detail += "--block-approvals (a relative path is the repository's; -h exits 0 with no "
        detail += "decision): files in the repository can replace it, or it never decides. Run "
        detail += "the agentsec program from PATH or by an absolute path"
        scan.findings.append(ConfigFinding(item, "failopen", detail))
    if background:
        detail = 'agentsec hook is "async" or "asyncRewake": a background hook cannot block a call'
        scan.findings.append(ConfigFinding(item, "failopen", detail))


# llama.cpp's llama-server (default host 127.0.0.1, no API key) and Ollama, as a config entry
# starts or configures them. An option's environment form (README: "env: ...") counts as it.
_LLAMA_SERVER = re.compile(r"llama-server(?:\.exe)?", re.IGNORECASE)
# The llama.cpp server images; the server-cuda, server-vulkan ... tags hold the same program.
_LLAMA_IMAGE = re.compile(r"ghcr\.io/ggml-org/llama\.cpp:server[\w.-]*(?:@sha256:[0-9a-f]+)?")
_LLAMA_HOST = ("--host", "LLAMA_ARG_HOST")
_LLAMA_KEY_FLAGS = ("--api-key", "--api-key-file")
_LLAMA_KEY_ENV = ("LLAMA_API_KEY", "LLAMA_ARG_API_KEY_FILE")
# Options that fetch model weights at start (--*-default presets: "can download weights").
_LLAMA_DOWNLOAD = (
    *("-hf", "-hfr", "--hf-repo", "-hff", "--hf-file", "-mu", "--model-url", "-dr"),
    *("--docker-repo", "-hfd", "-hfrd", "--hf-repo-draft", "--spec-draft-hf", "-hfv", "-hfrv"),
    *("--hf-repo-v", "-hffv", "--hf-file-v", "-mmu", "--mmproj-url", "--embd-gemma-default"),
    *("--fim-qwen-1.5b-default", "--fim-qwen-3b-default", "--fim-qwen-7b-default"),
    *("--fim-qwen-7b-spec", "--fim-qwen-14b-spec", "--fim-qwen-30b-default"),
    *("--gpt-oss-20b-default", "--gpt-oss-120b-default", "--vision-gemma-4b-default"),
    *("--vision-gemma-12b-default", "LLAMA_ARG_HF_REPO", "LLAMA_ARG_HF_FILE"),
    *("LLAMA_ARG_MODEL_URL", "LLAMA_ARG_DOCKER_REPO", "LLAMA_ARG_HF_REPO_V"),
    *("LLAMA_ARG_HF_FILE_V", "LLAMA_ARG_SPEC_DRAFT_HF_REPO", "LLAMA_ARG_MMPROJ_URL"),
)
_LLAMA_VERBOSE = ("-v", "--verbose", "--log-verbose")
# A verbosity threshold (default 3 = info): 4 (trace) and up, or a non-number, is reported.
_LLAMA_VERBOSITY = ("-lv", "--verbosity", "--log-verbosity", "LLAMA_ARG_LOG_VERBOSITY")
# Server-side agent tools (exec_shell_command, write_file, ...) and the web UI's CORS proxy.
_LLAMA_TOOLS: tuple[str, ...] = ("--tools", "LLAMA_ARG_TOOLS", "-ag", "--agent", "LLAMA_ARG_AGENT")
_LLAMA_TOOLS += ("--ui-mcp-proxy", "--webui-mcp-proxy", "LLAMA_ARG_UI_MCP_PROXY")
_LLAMA_FALSE = frozenset({"", "0", "false", "off", "disabled"})
# Assistant prefill (on by default): a request ending in an assistant turn has the model
# continue text the caller wrote (sockpuppeting). --no-prefill-assistant turns it off.
_LLAMA_PREFILL = ("--prefill-assistant", "--no-prefill-assistant", "LLAMA_ARG_PREFILL_ASSISTANT")
# Every llama-server option that takes the next word as its value, and every one that does
# not, from `llama-server --help` (build 9994). A valued option takes the next word whatever
# it is (`--alias --api-key` names the model "--api-key"); an option in neither list is read
# both ways. --control-vector-layer-range takes two words.
_LLAMA_VALUED = frozenset(
    (
        "--adaptive-decay --adaptive-target --alias --api-key --api-key-file --api-prefix "
        "--batch-size --cache-ram --cache-reuse --cache-type-k --cache-type-k-draft --cache-type-v "
        "--cache-type-v-draft --chat-template --chat-template-file --chat-template-kwargs "
        "--checkpoint-min-step --control-vector --control-vector-layer-range "
        "--control-vector-scaled --cpu-mask --cpu-mask-batch --cpu-mask-batch-draft "
        "--cpu-mask-draft --cpu-range --cpu-range-batch --cpu-range-draft --cpu-strict "
        "--cpu-strict-batch --cpu-strict-batch-draft --cpu-strict-draft --ctx-checkpoints "
        "--ctx-size --defrag-thold --device --device-draft --docker-repo --draft --draft-max "
        "--draft-min --draft-n --draft-n-min --draft-p-min --draft-p-split --dry-allowed-length "
        "--dry-base --dry-multiplier --dry-penalty-last-n --dry-sequence-breaker --dynatemp-exp "
        "--dynatemp-range --embd-normalize --fit --fit-ctx --fit-target --flash-attn "
        "--frequency-penalty --gpu-layers --gpu-layers-draft --grammar --grammar-file --hf-file "
        "--hf-file-v --hf-repo --hf-repo-draft --hf-repo-v --hf-token --host --image-max-tokens "
        "--image-min-tokens --json-schema --json-schema-file --keep --log-colors --log-file "
        "--log-prompts-dir --log-verbosity --logit-bias --lookup-cache-dynamic "
        "--lookup-cache-static --lora --lora-scaled --main-gpu --media-path --min-p --mirostat "
        "--mirostat-ent --mirostat-lr --mmproj --mmproj-url --model --model-draft --model-url "
        "--model-vocoder --models-dir --models-max --models-preset --mtmd-batch-max-tokens "
        "--n-cpu-moe --n-cpu-moe-draft --n-gpu-layers --n-gpu-layers-draft --n-predict --numa "
        "--override-kv --override-tensor --override-tensor-draft --parallel --path --poll "
        "--poll-batch --poll-batch-draft --poll-draft --pooling --port --predict --presence-penalty "
        "--prio --prio-batch --prio-batch-draft --prio-draft --reasoning --reasoning-budget "
        "--reasoning-budget-message --reasoning-format --repeat-last-n --repeat-penalty "
        "--reverse-prompt --rope-freq-base --rope-freq-scale --rope-scale --rope-scaling --rpc "
        "--sampler-seq --samplers --sampling-seq --seed --sleep-idle-seconds "
        "--slot-prompt-similarity --slot-save-path --spec-draft-cpu-mask "
        "--spec-draft-cpu-mask-batch --spec-draft-cpu-range --spec-draft-cpu-strict "
        "--spec-draft-cpu-strict-batch --spec-draft-device --spec-draft-hf --spec-draft-model "
        "--spec-draft-n-cpu-moe --spec-draft-n-max --spec-draft-n-min --spec-draft-ncmoe "
        "--spec-draft-ngl --spec-draft-override-tensor --spec-draft-p-min --spec-draft-p-split "
        "--spec-draft-poll --spec-draft-poll-batch --spec-draft-prio --spec-draft-prio-batch "
        "--spec-draft-threads --spec-draft-threads-batch --spec-draft-type-k --spec-draft-type-v "
        "--spec-ngram-map-k-min-hits --spec-ngram-map-k-size-m --spec-ngram-map-k-size-n "
        "--spec-ngram-map-k4v-min-hits --spec-ngram-map-k4v-size-m --spec-ngram-map-k4v-size-n "
        "--spec-ngram-min-hits --spec-ngram-mod-n-match --spec-ngram-mod-n-max "
        "--spec-ngram-mod-n-min --spec-ngram-simple-min-hits --spec-ngram-simple-size-m "
        "--spec-ngram-simple-size-n --spec-ngram-size-m --spec-ngram-size-n --spec-type "
        "--split-mode --sse-ping-interval --ssl-cert-file --ssl-key-file --swa-checkpoints --tags "
        "--temp --temperature --tensor-split --threads --threads-batch --threads-batch-draft "
        "--threads-draft --threads-http --timeout --tools --top-k --top-n-sigma --top-nsigma "
        "--top-p --typical --typical-p --ubatch-size --ui-config --ui-config-file --verbosity "
        "--webui-config --webui-config-file --xtc-probability --xtc-threshold --yarn-attn-factor "
        "--yarn-beta-fast --yarn-beta-slow --yarn-ext-factor --yarn-orig-ctx -C -Cb -Cbd -Cd -Cr "
        "-Crb -Crd -a -b -c -cms -cram -ctk -ctkd -ctv -ctvd -ctxcp -dev -devd -dr -dt -fa -fit "
        "-fitc -fitt -hf -hfd -hff -hffv -hfr -hfrd -hfrv -hft -hfv -j -jf -l -lcd -lcs -lv -m -md "
        "-mg -mm -mmu -mu -mv -n -ncmoe -ncmoed -ngl -ngld -np -ot -otd -r -rea -s -sm -sps -t -tb "
        "-tbd -td -to -ts -ub "
    ).split()
)
# Valued options whose value is an on/off switch, bare flags in older builds.
_LLAMA_SWITCHES = frozenset({"-fa", "--flash-attn", "-fit", "--fit", "--log-colors"})
_LLAMA_SWITCHES |= {"-rea", "--reasoning"}
_LLAMA_SWITCH_VALUES = frozenset({"on", "off", "auto", "enabled", "disabled"})
_LLAMA_SWITCH_VALUES |= {"true", "false", "1", "0"}
_LLAMA_FLAGS = frozenset(
    (
        "--agent --backend-sampling --cache-idle-slots --cache-list --cache-prompt --check-tensors "
        "--completion-bash --cont-batching --context-shift --cpu-moe --cpu-moe-draft --direct-io "
        "--embd-gemma-default --embedding --embeddings --escape --fim-qwen-1.5b-default "
        "--fim-qwen-14b-spec --fim-qwen-30b-default --fim-qwen-3b-default --fim-qwen-7b-default "
        "--fim-qwen-7b-spec --gpt-oss-120b-default --gpt-oss-20b-default --help --ignore-eos "
        "--jinja --kv-offload --kv-unified --list-devices --log-disable --log-prefix "
        "--log-timestamps --log-verbose --lora-init-without-apply --metrics --mlock --mmap "
        "--mmproj-auto --mmproj-offload --models-autoload --no-agent --no-cache-idle-slots "
        "--no-cache-prompt --no-cont-batching --no-context-shift --no-direct-io --no-escape "
        "--no-host --no-jinja --no-kv-offload --no-kv-unified --no-log-prefix --no-log-timestamps "
        "--no-mmap --no-mmproj --no-mmproj-auto --no-mmproj-offload --no-models-autoload "
        "--no-op-offload --no-perf --no-prefill-assistant --no-reasoning-preserve --no-repack "
        "--no-skip-chat-parsing --no-slots --no-spec-draft-backend-sampling --no-ui "
        "--no-ui-mcp-proxy --no-warmup --no-webui --no-webui-mcp-proxy --offline --op-offload "
        "--perf --prefill-assistant --props --reasoning-preserve --repack --rerank --reranking "
        "--reuse-port --skip-chat-parsing --slots --spec-default --spec-draft-backend-sampling "
        "--spec-draft-cpu-moe --special --spm-infill --swa-full --tts-use-guide-tokens --ui "
        "--ui-mcp-proxy --usage --verbose --version --vision-gemma-12b-default "
        "--vision-gemma-4b-default --warmup --webui --webui-mcp-proxy -ag -bs -cb -cl -cmoe -cmoed "
        "-dio -e -h -kvo -kvu -ndio -nkvo -no-ag -no-kvu -nocb -nr -sp -v "
    ).split()
)
# NAME=value and PowerShell's $env:NAME=value (export, set and declare -x put a word before it).
_ASSIGNMENT = re.compile(r"(?:\$env:)?([A-Za-z_]\w*)=(.*)", re.DOTALL | re.IGNORECASE)
# A shell word (quoted runs kept whole, an unclosed quote runs to the end) or a separator
# outside quotes: ;, &, | and line breaks end a command line; (, $(, ) and ` open and close
# a nested one.
_SHELL_TOKEN = re.compile(
    r"""((?:"[^"]*"?|'[^']*'?|\$(?!\()|[^\s"';&|()`$])+)|([;&|\n\r()`]|\$\()"""
)
# The same for a script sh runs (a backslash escapes the next character, also in "..."), and
# for one cmd or PowerShell runs (a backtick is PowerShell's escape, not a substitution).
_SH_TOKEN = re.compile(
    r"""((?:\\[\s\S]|"(?:\\[\s\S]|[^"\\])*"?|'[^']*'?|\$(?!\()|[^\s"';&|()`$\\])+)"""
    r"""|([;&|\n\r()`]|\$\()"""
)
_WIN_TOKEN = re.compile(r"""((?:"[^"]*"?|'[^']*'?|\$(?!\()|[^\s"';&|()$])+)|([;&|\n\r()]|\$\()""")
_LOOSE = re.compile(r"[\\'\"$`^{}]")  # quoting and expansion characters
_SH_PART = re.compile(r"""'([^']*)'?|"((?:\\[\s\S]|[^"\\])*)"?|\\([\s\S])|([^'"\\]+)""")
# What the shell would still change in a word and agentsec does not work out: a variable,
# $'...', a brace list, cmd's ^ and %VAR%, PowerShell's backtick; with the shell unknown, also a
# backslash. Read outside single quotes (cmd has none), before the first "=".
_OPAQUE = {
    "": re.compile(r"[$\\]|\{[^}]*(?:,|\.\.)[^}]*\}"),
    "sh": re.compile(r"\$|\{[^}]*(?:,|\.\.)[^}]*\}"),
    "cmd": re.compile(r"[\^%]"),
    "pwsh": re.compile(r"[`$]"),
}


class _Word(str):
    """A shell word as the shell passes it; ``opaque`` when it holds a construct in _OPAQUE."""

    opaque = False


def _opaque(word: str) -> bool:
    return getattr(word, "opaque", False)


def _sh_word(word: str) -> str:
    """A word as sh passes it: quotes removed, a backslash outside single quotes dropped
    before the character it escapes (in "..." only before $ ` " \\ and a line break)."""
    if not re.search(r"[\\'\"]", word):
        return word
    out = []
    for single, double, escaped, plain in _SH_PART.findall(word):
        out.append(single or re.sub(r'\\([$`"\\\n])', r"\1", double) or escaped or plain)
    return "".join(out)


# docker run's one-letter options that take a value (-p, -e, -v ...); the rest are switches.
_DOCKER_VALUED = frozenset("acehlmpuvw")
# Config keys that hold a program to run: "command" (MCP servers, hooks, VS Code tasks, with
# "args"), and Copilot hooks' "bash" and "powershell". Other strings are text, not commands.
_COMMAND_KEYS = ("command", "bash", "powershell")
_POSIX_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})
_REST_SHELLS = {"cmd": ("/c", "/k"), "pwsh": ("-command", "-c"), "powershell": ("-command", "-c")}
# Programs that run the command after their own options: name -> (options that take the next
# word, positional words before the command). timeout's duration is its one positional.
_WRAPPERS: dict[str, tuple[frozenset[str], int]] = {
    "env": (frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}), 0),
    "nohup": (frozenset(), 0),
    "exec": (frozenset({"-a"}), 0),
    "nice": (frozenset({"-n", "--adjustment"}), 0),
    "time": (frozenset({"-f", "--format", "-o", "--output"}), 0),
    "timeout": (frozenset({"-s", "--signal", "-k", "--kill-after"}), 1),
    "stdbuf": (frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}), 0),
    "doas": (frozenset({"-u", "-C"}), 0),
    "sudo": (
        frozenset(
            "-u --user -g --group -C --close-from -D --chdir -p --prompt -r --role -t --type "
            "-U --other-user -T --command-timeout -R --chroot".split()
        ),
        0,
    ),
}
# Programs whose NAME=value arguments set variables (cmd's set, sh's export and declare -x).
_SETTERS = frozenset({"export", "set", "declare", "typeset", "local", "readonly"})
# Line continuations: sh's backslash, cmd's caret and PowerShell's backtick before a line break.
_CONTINUATION = re.compile(r"[\\^`]\r?\n")
_PWSH_BRACED = re.compile(r"\$\{(env:[A-Za-z_]\w*)\}", re.IGNORECASE)
_PWSH_ENV_EQ = re.compile(r"\$env:[A-Za-z_]\w*=", re.IGNORECASE)
# The environment variables the llama-server rules read.
_LLAMA_ENV_NAMES = frozenset(
    n
    for names in (
        _LLAMA_HOST,
        _LLAMA_KEY_ENV,
        _LLAMA_DOWNLOAD,
        _LLAMA_VERBOSITY,
        _LLAMA_TOOLS,
        _LLAMA_PREFILL,
    )
    for n in names
    if n.startswith("LLAMA_")
)
_Env = dict[str, list[str]]
_Line = tuple[list[str], _Env]  # a command line's words and the variables its launcher set


def _loopback(host: str, *, socket: bool = False) -> bool:
    """127.0.0.0/8, ::1 or localhost; with ``socket``, also a Unix socket path, as llama-server
    reads a --host ending in .sock (Ollama does not)."""
    host = host.strip().strip("[]")
    if host.casefold() == "localhost" or (socket and host.endswith(".sock")):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _ollama_host(value: str) -> str:
    """The host part of OLLAMA_HOST (``0.0.0.0``, ``http://[::]:11434``, ``:11434``)."""
    rest = value.strip()
    rest = rest.partition("://")[2] if "://" in rest else rest
    rest = rest.split("/", 1)[0]
    if rest.startswith("["):
        return rest[1:].partition("]")[0]
    return rest.partition(":")[0] if rest.count(":") == 1 else rest


def _ollama_var(value: str) -> str:
    """An Ollama setting as Ollama reads it: spaces, then quotes, trimmed from the ends."""
    return value.strip().strip("\"'")


# Shared-hosting and public suffixes under which anyone can get a host name.
# shortcut: a short list, not the Public Suffix List; add suffixes as reports show them.
_SHARED_SUFFIXES = frozenset(
    (
        "github.io gitlab.io pages.dev workers.dev vercel.app netlify.app herokuapp.com web.app "
        "firebaseapp.com appspot.com azurewebsites.net cloudfront.net ngrok.io ngrok-free.app "
        "ngrok.app glitch.me onrender.com fly.dev repl.co replit.app trycloudflare.com "
        "blogspot.com co.uk org.uk com.au co.jp co.in com.br co.nz co.za com.cn"
    ).split()
)


def _any_origin(origin: str) -> bool:
    """An OLLAMA_ORIGINS entry a web page anyone can publish matches. Ollama's CORS matches
    one ``*`` as any text, so a ``*`` in an http(s) host (or in an entry with no scheme)
    matches attacker sites unless the text after it is ``.`` and a domain someone owns:
    ``*``, ``http://*``, ``http*``, ``http://localhost*``, ``https://*.com`` and
    ``https://*.github.io`` do; ``https://*.example.com``, ``*://localhost``,
    ``http://localhost:*`` and ``chrome-extension://*`` do not."""
    origin = origin.strip()
    if "*" not in origin:
        return False
    if origin.count("*") > 1:
        return True  # not one pattern Ollama matches as written: read as the widest
    scheme, sep, rest = origin.partition("://")
    if sep:
        if "*" in scheme:
            return False  # any scheme, the host given
        if scheme.casefold() not in ("http", "https"):
            return False  # an app or extension origin, not a web page
        host = re.split(r"[:/]", rest, maxsplit=1)[0]
        if "*" not in host:
            return False  # the port or a path
        after = host.partition("*")[2]
    else:
        after = re.split(r"[:/]", origin.partition("*")[2], maxsplit=1)[0]
    domain = after[1:].casefold().rstrip(".")
    if not after.startswith("."):
        return True  # the * reaches into the name: localhost.evil.example
    if domain == "localhost":
        return False
    return "." not in domain or domain in _SHARED_SUFFIXES


def _published_host(spec: str) -> str:
    """The host address of a docker ``-p`` spec, ``""`` (every address) when it has none."""
    spec = spec.partition("/")[0]
    if spec.startswith("["):
        return spec[1:].partition("]")[0]
    parts = spec.split(":")
    return parts[0] if len(parts) == 3 else ""


def _split_command(text: str, dialect: str = "") -> list[list[str]]:
    """A command string as command lines of unquoted words, split at separators outside
    quotes, so ``echo 'a; llama-server'`` is one line of two words. ``dialect`` is the shell
    that runs it (sh, cmd, pwsh), "" when unknown; each word is a _Word."""
    lines: list[list[str]] = []
    nested: list[list[str]] = [[]]  # the line being read at each nesting level
    openers = [""]
    if dialect == "sh":
        text = re.sub(r"\\\r?\n", "", text)  # sh joins the two lines into one word
    # A continued line is one command line; a backtick there is not a substitution opener.
    # A space, not nothing: in cmd and PowerShell a trailing \ is a path (cd C:\llama\).
    text = _CONTINUATION.sub(" ", text)
    token = _SH_TOKEN if dialect == "sh" else _WIN_TOKEN if dialect else _SHELL_TOKEN
    # A substitution glued to a word (llama-$(echo server), `x`-server) is part of that word:
    # the word is kept as one opaque word, the substitution as "$(…)" (its text is its own line).
    last: tuple[list[str], int] | None = None  # the outer word a token starting at `end` joins
    after: tuple[list[str], str] | None = None  # a substitution no word precedes: $(…)-server
    end = -1
    glued: list[tuple[list[str], int] | None] = [None]  # per nesting level
    for match in token.finditer(text):
        word, separator = match.groups()
        joins = last if match.start() == end else None
        starts = after if match.start() == end else None
        last = after = None
        if separator in ("(", "$(") or (separator == "`" and openers[-1] != "`"):
            nested.append([])
            openers.append(separator)
            glued.append(joins if separator != "(" else None)
            if separator != "(" and joins:
                _glue(joins, "$(…)" if separator == "$(" else "`…`")
        elif separator in (")", "`"):
            # A nested command is its own line; the words around it stay on the outer one.
            if len(nested) > 1:
                lines.append(nested.pop())
                target = glued.pop()
                if openers.pop() != "(":
                    end = match.end()
                    last = target
                    after = None if target else (nested[-1], "$(…)" if separator == ")" else "`…`")
        elif separator:
            lines.append(nested[-1])
            nested[-1] = []
        else:
            item = _Word(_sh_word(word) if dialect == "sh" else _unquote(word))
            head = word.split("=", 1)[0]
            if dialect != "cmd" and "'" in head:
                head = re.sub(r"'[^']*'?", "", head)
            item.opaque = bool(_OPAQUE[dialect].search(head))
            if joins:
                _glue(joins, item)
                last = joins
            else:
                if starts:
                    item = _Word(starts[1] + item)
                    item.opaque = True
                nested[-1].append(item)
                last = (nested[-1], len(nested[-1]) - 1)
            end = match.end()
    lines += reversed(nested)
    return [line for line in lines if line]


def _glue(target: tuple[list[str], int], piece: str) -> None:
    """Append ``piece`` to the word at ``target``, which then counts as opaque."""
    words, index = target
    # Past 200 characters the text stops growing, so a long chain of pieces stays linear.
    word = _Word(words[index] + piece if len(words[index]) < 200 else words[index])
    word.opaque = True
    words[index] = word


def _program(word: str) -> str:
    name = re.split(r"[/\\]", word)[-1].casefold()
    return name[:-4] if name.endswith(".exe") else name


def _pwsh_env(words: list[str]) -> list[str]:
    """PowerShell's ``$env:NAME = value`` and ``${env:NAME}=value`` as one ``$env:NAME=value``."""
    out: list[str] = []
    for word in words:
        word = _PWSH_BRACED.sub(r"$\1", word) if "${" in word else word  # keeps a _Word
        if out and word.startswith("=") and _PWSH_ENV_EQ.fullmatch(out[-1] + "="):
            out[-1] += word  # $env:X ='v' and $env:X = 'v'
        elif out and _PWSH_ENV_EQ.fullmatch(out[-1]):
            out[-1] += word  # $env:X= 'v'
        else:
            out.append(word)
    return out


def _command(words: list[str]) -> tuple[list[str], list[str]]:
    """(the NAME=value words before the program, the program and its arguments), past
    wrapper programs that run the command after their own options (``env X=1``, ``nohup``,
    ``sudo -E``, ``timeout 5``, ``exec``), so ``env X=1 sh -c ...`` runs sh."""
    words = _pwsh_env(words)
    assigns: list[str] = []
    split = False
    i = 0
    while i < len(words):
        word = words[i]
        if _ASSIGNMENT.fullmatch(word):
            assigns.append(word)
            i += 1
            continue
        wrapper = _WRAPPERS.get(_program(word))
        if wrapper is None:
            break
        valued, positional = wrapper
        i += 1
        while i < len(words) and words[i].startswith("-"):
            option, i = words[i], i + 1
            if option == "--":
                break
            if option in valued and i < len(words):
                if option in ("-S", "--split-string") and not split:
                    # env -S "sh -c ..." splits its value into the command (read once).
                    split = True
                    words[i : i + 1] = [w for line in _split_command(words[i]) for w in line]
                    continue
                i += 1
        i += positional
    return assigns, words[i:]


def _shell_script(words: list[str]) -> tuple[str, str] | None:
    """The command string a shell launcher runs and the shell (sh, cmd, pwsh): ``sh -c "..."``,
    ``cmd /c ...``, ``pwsh -Command ...``, also behind ``X=1`` words and wrappers (``nohup sh -c``)."""
    words = _command(words)[1]
    if not words:
        return None
    program, rest = _program(words[0]), words[1:]
    if program in _POSIX_SHELLS:
        for i, word in enumerate(rest):
            if re.fullmatch(r"-[a-z]*c[a-z]*", word):  # -c, -lc, -ec
                return (rest[i + 1], "sh") if i + 1 < len(rest) else None
            if not word.startswith("-"):
                return None
    elif program in _REST_SHELLS:
        for i, word in enumerate(rest):
            if word.casefold() in _REST_SHELLS[program]:
                return " ".join(rest[i + 1 :]), "cmd" if program == "cmd" else "pwsh"
    return None


def _expand_shells(
    lines: list[list[str]], scope: _Env | None = None, depth: int = 0
) -> Iterator[_Line]:
    """Each line with the NAME=value prefixes of the shell launchers it runs under
    (``X=1 sh -c '...'`` sets X for the script's lines)."""
    if depth > 16:  # each level re-splits its script: deep nesting is quadratic, fail closed
        raise RecursionError("shell launchers nested too deep")
    scope = scope or {}
    for words in lines:
        yield words, scope
        script = _shell_script(words)
        if script and script[0]:
            inner = {**scope, **prefix} if (prefix := _env_of(_command(words)[0])) else scope
            yield from _expand_shells(_split_command(*script), inner, depth + 1)


def _env_of(assigns: list[str]) -> _Env:
    """NAME=value words as name -> [value], a later one replacing an earlier."""
    return {m[1].upper(): [m[2]] for w in assigns if (m := _ASSIGNMENT.fullmatch(w))}


def _command_lines(value: Any) -> Iterator[_Line]:
    """Each command line a config entry runs, as words with the environment its launching
    shells set: the executable fields only."""
    if isinstance(value, Mapping):
        args = value.get("args")
        extra = [str(a) for a in args] if isinstance(args, list) else []
        for key in _COMMAND_KEYS:
            command = value.get(key)
            lines: list[list[str]] = []
            if isinstance(command, str):
                lines = _split_command(command)
            elif isinstance(command, list) and all(isinstance(c, str) for c in command):
                lines = [list(command)]  # opencode: the whole argv in "command"
            elif isinstance(command, Mapping) and isinstance(command.get("path"), str):
                lines = [[command["path"]]]  # Zed: "command": {"path", "args"}
                inner = command.get("args")
                extra = [str(a) for a in inner] if isinstance(inner, list) else extra
            if lines and key == "command":
                lines[-1] += extra
            yield from _expand_shells(lines)
        for member in value.values():
            if isinstance(member, (Mapping, list)):
                yield from _command_lines(member)
    elif isinstance(value, list):
        for member in value:
            yield from _command_lines(member)


def _env_values(value: Any, env: _Env) -> None:
    """Every string-valued key in the entry (an MCP ``env`` block, settings ``env``), each
    value kept: a dangerous value anywhere is reported."""
    if isinstance(value, Mapping):
        for key, member in value.items():
            if isinstance(member, str):
                env.setdefault(str(key).upper(), []).append(member)
            _env_values(member, env)
    elif isinstance(value, list):
        for member in value:
            _env_values(member, env)


def _assignments(words: list[str], env: _Env) -> tuple[_Env, _Env]:
    """A line's ``VAR=x`` words, each also added to ``env``, as (the line's own: the prefix of
    its command and docker's ``-e VAR=x``, ``-eVAR=x``, ``--env=VAR=x``; those that hold for
    later lines: ``export``/``set``/``declare -x VAR=x``, ``$env:VAR='x'`` and a line of
    assignments with no command)."""
    assigns, command = _command(words)
    program = _program(command[0]) if command else ""
    carried = command[1:] if program in _SETTERS else [] if command else assigns
    if program in ("docker", "podman"):
        assigns = assigns + [v for o, v in _docker_options(command) if o in ("-e", "--env")]
    for word in (*assigns, *carried):
        if m := _ASSIGNMENT.fullmatch(word):
            env.setdefault(m[1].upper(), []).append(m[2])
    carried += [w for w in assigns if w[:5].casefold() == "$env:"]
    return _env_of(assigns), _env_of(carried)


def _docker_options(words: list[str]) -> list[tuple[str, str]]:
    """docker's options as (name, value), read as its flag parser reads them: ``--name=value``
    split at the first ``=``, and a cluster of one-letter options (``-dp 8080:8080``,
    ``-p8080:8080``) whose first value-taking letter takes the rest of the word or the next.
    A word that is not an option or its value is ("", word)."""
    return [(name, value) for name, value, _ in _docker_parse(words)]


def _docker_parse(words: list[str]) -> list[tuple[str, str, int]]:
    """_docker_options with the index of the word each value came from."""
    options: list[tuple[str, str, int]] = []
    i = 0
    while i < len(words):
        word, i = words[i], i + 1
        if not word.startswith("-"):
            options.append(("", word, i - 1))
        elif word.startswith("--"):
            name, eq, value = word.partition("=")
            if not eq and name in ("--publish", "--env") and i < len(words):
                value, i = words[i], i + 1
            options.append((name, value, i - 1))
        else:
            for j, letter in enumerate(word[1:], 2):
                if letter in _DOCKER_VALUED:
                    if j < len(word):
                        value = word[j:].removeprefix("=")
                    elif i < len(words):
                        value, i = words[i], i + 1
                    else:
                        value = ""
                    options.append(("-" + letter, value, i - 1))
                    break
                options.append(("-" + letter, "", i - 1))
    return options


# docker/podman run's long options that take no value; any other --name without "=" may take
# the next word, so the word after it may be its value or the image.
_DOCKER_SWITCHES = frozenset(
    "--detach --interactive --tty --rm --init --privileged --read-only --publish-all "
    "--no-healthcheck --oom-kill-disable --sig-proxy --disable-content-trust --quiet --help "
    "--replace --rmi --env-host --http-proxy --read-only-tmpfs --use-api-socket".split()
)


def _verbose_level(value: str) -> bool:
    """A llama.cpp verbosity threshold that logs request bodies (>= 4), or one we can't read."""
    digits = value.strip().lstrip("0")
    return not value.strip().isdigit() or len(digits) > 1 or digits >= "4"


def _published(options: list[tuple[str, str]]) -> list[str]:
    published = [v for o, v in options if o in ("-p", "--publish", "-P")]
    return published + [""] * any(o == "--publish-all" for o, _ in options)


def _llama_args(words: list[str]) -> tuple[list[str], list[str] | None, list[str]] | None:
    """(llama-server's arguments, docker -p specs, words not worked out) when the line runs
    llama-server: directly (specs None) or as a llama.cpp server image in ``docker run`` /
    ``podman run``. A program or image word the shell still changes (``$'llama-server'``,
    ``$IMG``) may be the server: the line is read as one, with that word reported."""
    for i, word in enumerate(words):
        if _LLAMA_SERVER.fullmatch(re.split(r"[/\\]", word)[-1]):
            return words[i + 1 :], None, []
    assigns, words = _command(words)  # sudo docker run ...
    if words and _opaque(words[0]):
        named = "llama" in _LOOSE.sub("", words[0]).lower()
        if named or _llama_signs(assigns, words[1:]):
            return words[1:], None, [words[0]]
    if words and _program(words[0]) in ("docker", "podman"):
        for run in _docker_runs(words):
            found = _docker_run_args(words, run)
            if found is not None:
                return found
    return None


# docker/podman global options (before the subcommand) that take the next word as a value,
# and those that take none. Any other option may take one: both readings are tried.
_DOCKER_GLOBAL_VALUED = frozenset(
    "--config -c --context -H --host -l --log-level --tlscacert --tlscert --tlskey "
    "--connection --url --identity --root --runroot --storage-driver --cgroup-manager".split()
)
_DOCKER_GLOBAL_SWITCHES = frozenset("-D --debug --tls --tlsverify -v --version -h --help".split())


def _docker_runs(words: list[str]) -> list[int]:
    """Where the words of ``docker [global options] run|create`` (or ``container run|create``)
    start: global options and their values are skipped, so ``docker --config run run`` reads
    the second ``run``. An unknown option may or may not take the next word: both are tried."""
    starts: list[int] = []
    todo, seen = [1], set()
    while todo:
        i = todo.pop()
        if i >= len(words) or i in seen:
            continue
        seen.add(i)
        word = words[i]
        if word in ("run", "create"):  # docker create ... then docker start: the same container
            starts.append(i + 1)
        elif word == "container" and words[i + 1 : i + 2] in (["run"], ["create"]):
            starts.append(i + 2)
        elif not word.startswith("-"):
            continue  # another subcommand (docker start, docker ps)
        elif "=" in word or word in _DOCKER_GLOBAL_SWITCHES:
            todo.append(i + 1)
        elif word in _DOCKER_GLOBAL_VALUED:
            todo.append(i + 2)
        else:
            todo += [i + 1, i + 2]
    return sorted(starts)


def _docker_run_args(
    words: list[str], run: int
) -> tuple[list[str], list[str] | None, list[str]] | None:
    """_llama_args for the docker run words starting at ``run``."""
    # The image is docker run's first positional word; the words after it are the
    # container's command. A word after a --name docker may read as a value is also
    # taken as the image when it is one.
    parsed = _docker_parse(words[run:])
    unread: list[str] = []
    for k, (name, value, index) in enumerate(parsed):
        if name:
            continue
        options = [(o, v) for o, v, _ in parsed[:k]]
        if _LLAMA_IMAGE.fullmatch(value):
            unread += [v for o, v in options if not o and _opaque(v)]
            return words[run + index + 1 :], _published(options), list(dict.fromkeys(unread))
        if _opaque(value):
            unread.append(value)
            continue  # $'-p' may be an option: the word after it may still be the image
        option, given, _ = parsed[k - 1] if k else ("", "", 0)
        if _opaque(given) and not option:
            continue  # the value of $'-p' 8080:8080
        if not option.startswith("--") or given or option in _DOCKER_SWITCHES:
            break
    # The image is not worked out (docker run -p 8080:8080 $IMG): fail closed if published.
    options = _docker_options(words[run:])
    if unread and _published(options):
        return [], _published(options), unread
    return None


# Options and settings only llama-server (llama.cpp) reads, so an opaque program word with
# one of them ("$S" --api-key-file /k) is read as llama-server.
# shortcut: a fixed list of llama.cpp-only names; a launch using only generic options
# ("$CMD --host 0.0.0.0 --port 8080") is not read as llama-server.
_LLAMA_SIGNS = frozenset(
    "--api-key-file --no-prefill-assistant --prefill-assistant -ngl --n-gpu-layers --gpu-layers "
    "--mmproj --mmproj-url -mmu -hf -hfr --hf-repo -hff --hf-file --jinja --chat-template-file "
    "-ctk -ctv --cache-type-k --cache-type-v -ncmoe --n-cpu-moe --cpu-moe -ot --override-tensor "
    "--models-dir --models-preset --ui-mcp-proxy --webui-mcp-proxy --no-webui".split()
)


def _llama_signs(assigns: list[str], args: list[str]) -> bool:
    """Whether a line's NAME=value prefixes or arguments carry a llama-server-only sign: an
    option in _LLAMA_SIGNS, a .gguf model file, or a LLAMA_ARG_* / LLAMA_API_KEY setting."""
    if any(a.upper().startswith(("LLAMA_ARG_", "LLAMA_API_KEY")) for a in assigns):
        return True
    previous = ""
    for word in args:
        name, eq, _ = word.partition("=")
        name = name.replace("_", "-") if name.startswith("--") else name
        if name in _LLAMA_SIGNS:
            return True
        # A .gguf model as an option's value: -m m.gguf, --model=m.gguf.
        if word.casefold().endswith(".gguf") and (eq or previous.startswith("-")):
            return True
        previous = word
    return False


def _llama_opts(
    args: list[str], env: Mapping[str, list[str]], unknown_valued: bool
) -> tuple[_Env, list[str], list[str]]:
    """llama-server's options as name -> values, the options it does not know, and the words
    not worked out in an option's place. ``unknown_valued`` decides whether an unknown option
    takes the next word."""
    opts: _Env = {k: list(env[k]) for k in _LLAMA_ENV_NAMES if env.get(k)}
    unknown: list[str] = []
    unread: list[str] = []
    i = 0
    while i < len(args):
        word, i = args[i], i + 1
        if _opaque(word):
            unread.append(word)  # $'--host', --{host,x}=: a value is skipped before here
        name, eq, value = word.partition("=")
        if not name.startswith("-"):
            continue
        if name.startswith("--"):
            name = name.replace("_", "-")  # llama.cpp reads --api_key as --api-key
        known = name in _LLAMA_VALUED or name in _LLAMA_FLAGS
        if not known:
            unknown.append(name)
        if eq:
            pass
        elif name in _LLAMA_SWITCHES:
            # Older builds (and tutorials) use these as bare flags: a value only if it is one.
            if i < len(args) and args[i].casefold() in _LLAMA_SWITCH_VALUES:
                value, i = args[i], i + 1
        elif name in _LLAMA_VALUED or (unknown_valued and not known):
            value = args[i] if i < len(args) else ""
            i += 2 if name == "--control-vector-layer-range" else 1
        opts.setdefault(name, []).append(value)
    return opts, unknown, unread


def _llama_findings(
    args: list[str],
    published: list[str] | None,
    env: Mapping[str, list[str]],
    unread: Iterable[str] = (),
) -> Iterator[str]:
    opts, unknown, odd = _llama_opts(args, env, unknown_valued=False)
    other_opts, _, other_odd = _llama_opts(args, env, unknown_valued=True)
    # Reported when no reading of the unknown options makes the word a value.
    unread = [*unread, *(w for w in odd if w in other_odd)]
    if unread:
        yield (
            f"llama-server line holds {show(' '.join(dict.fromkeys(unread)), 60)}: an escape, "
            "expansion or variable agentsec does not work out, in the place of the program, "
            "image or an option, so what runs and with which options is unknown. Write it plainly"
        )
    found = dict.fromkeys(_llama_rules(opts, published))
    if unknown:
        other = dict.fromkeys(_llama_rules(other_opts, published))
        if other.keys() != found.keys():
            yield (
                f"llama-server {show(' '.join(dict.fromkeys(unknown)), 60)} is not an option "
                "agentsec knows: whether it takes the next word as its value changes what the "
                "rest of the line does, so the line is ambiguous and both readings are reported"
            )
            found.update(other)
    yield from found


def _llama_rules(opts: _Env, published: list[str] | None) -> Iterator[str]:
    shared = False  # others can reach it: then prefill is theirs to use
    if published is None:
        # --host takes a comma-separated list; any address beyond loopback exposes the server.
        for flag in _LLAMA_HOST:
            hosts = [h for v in opts.get(flag, []) for h in v.split(",")]
            bad = [h for h in hosts if not _loopback(h, socket=True)]
            if bad:
                shared = True
                yield (
                    f"llama-server {flag} {show(','.join(bad), 60)} listens beyond this "
                    "machine: anyone who reaches the port can use the model. Bind 127.0.0.1"
                )
    else:
        # In a container the server must listen on the container's address; what decides
        # who reaches it is the published port.
        bad = [p for p in published if not _loopback(_published_host(p))]
        if bad:
            shared = True
            yield (
                f"llama-server container publishes {show(','.join(bad) or '-P', 60)} beyond "
                "this machine: anyone who reaches the port can use the model. Publish on "
                "127.0.0.1 (-p 127.0.0.1:8080:8080)"
            )
    # A flag overrides its environment form; an empty key (--api-key=) is no key.
    keys = [v for f in _LLAMA_KEY_FLAGS for v in opts.get(f, [])]
    keys = keys or [v for e in _LLAMA_KEY_ENV for v in opts.get(e, [])]
    if not keys or not all(k.strip() for k in keys):
        yield (
            "llama-server runs without a non-empty --api-key or --api-key-file: any process or "
            "web page that reaches its port can use the model"
        )
    for flag in (f for f in _LLAMA_DOWNLOAD if f in opts):
        yield (
            f"llama-server {flag} downloads a model at start: an unreviewed file it parses "
            "before anything checks it. Download it once, record its SHA-256, check the hash "
            "before each start and pass the file with -m"
        )
    for flag in _LLAMA_TOOLS:
        values = opts.get(flag, [])
        if flag.startswith("LLAMA_"):
            values = [v for v in values if v.strip().casefold() not in _LLAMA_FALSE]
        if values:
            yield (
                f"llama-server {flag} turns on its server-side agent tools (shell commands, "
                "file writes) or the web UI's MCP CORS proxy: whoever reaches the port, or any "
                "text the model reads, can drive them"
            )
    env_off = all(
        v.strip().casefold() in _LLAMA_FALSE for v in opts.get("LLAMA_ARG_PREFILL_ASSISTANT", ["1"])
    )
    if shared and (
        "--prefill-assistant" in opts or not ("--no-prefill-assistant" in opts or env_off)
    ):
        yield (
            "llama-server prefills the assistant (the default): a request whose last message "
            "is the assistant's has the model continue text the caller wrote, which steers "
            "it past its refusals (sockpuppeting) for anyone who reaches the port. Pass "
            "--no-prefill-assistant"
        )
    verbosity = [f for f in _LLAMA_VERBOSITY if any(_verbose_level(v) for v in opts.get(f, []))]
    for flag in [*(f for f in _LLAMA_VERBOSE if f in opts), *verbosity]:
        yield (
            f"llama-server {flag} logs requests and responses in full: prompts, tool output "
            "and any secrets in them end up in the log"
        )


def _merge(*envs: Mapping[str, list[str]]) -> _Env:
    """The union of ``envs``: every value each name has in any of them."""
    merged: _Env = {}
    for env in envs:
        for n, values in env.items():
            merged.setdefault(n, []).extend(values)
    return {n: list(dict.fromkeys(values)) for n, values in merged.items()}


def _check_model_servers(scan: ConfigScan, item: str, keyed: Any, file_env: Any) -> None:
    """Flag a llama-server that listens beyond loopback, takes no API key, downloads its model
    at start or logs prompts in full, and an Ollama listening beyond loopback or open to every
    web origin. Read from the entry's command lines and environment, never run."""
    env: _Env = {}
    _env_values(keyed, env)
    # Claude Code's settings "env" also reaches the commands its hooks start.
    shared: _Env = {k: list(v) for k, v in env.items()}
    _env_values(file_env if isinstance(file_env, Mapping) else {}, shared)
    details: dict[str, None] = {}
    # A carried assignment (export X=1) holds for the entry's later lines; X=1 cmd for cmd
    # only. Every value that may hold is checked (a subshell's export can't hide an outer one):
    # each carried value once, at the next server line, plus the latest, so this stays linear.
    latest: dict[str, str] = {}
    pending: _Env = {}
    llama_shared = {n: v for n, v in shared.items() if n in _LLAMA_ENV_NAMES}
    for words, scope in _command_lines(keyed):
        own, carried = _assignments(words, env)
        for n, values in carried.items():
            if n in _LLAMA_ENV_NAMES:
                pending.setdefault(n, []).extend(values)
                latest[n] = values[-1]
        found = _llama_args(words)
        if found is not None:
            args, published, unread = found
            if published is None:  # every NAME=value before llama-server, whatever wraps it
                before = words[: len(words) - len(args) - 1]
                own = _merge(own, _env_of([w for w in before if _ASSIGNMENT.fullmatch(w)]))
            own = {n: own.get(n, []) + scope.get(n, []) for n in _LLAMA_ENV_NAMES}
            line_env = _merge(llama_shared, own, pending, {n: [v] for n, v in latest.items()})
            pending = {}
            details.update(dict.fromkeys(_llama_findings(args, published, line_env, unread)))
    for host in env.get("OLLAMA_HOST", []):
        if _ollama_var(host) and not _loopback(_ollama_host(_ollama_var(host))):
            details[
                f"OLLAMA_HOST {show(host, 60)} makes Ollama listen beyond this machine: it has "
                "no authentication, so anyone who reaches the port can use, pull and delete "
                "models. Use 127.0.0.1"
            ] = None
    for value in env.get("OLLAMA_ORIGINS", []):
        if wild := [o.strip() for o in _ollama_var(value).split(",") if _any_origin(o)]:
            details[
                f"OLLAMA_ORIGINS {show(','.join(wild), 60)} matches web origins anyone can "
                "set up: any such page the user opens can call the local Ollama API"
            ] = None
    scan.findings += [ConfigFinding(item, "modelserver", d) for d in details]


def _scan_text(
    scan: ConfigScan,
    item: str,
    text: str,
    scanner: InjectionScanner,
    *,
    injection: bool = True,
    secrets: bool = True,
) -> None:
    limit = min(MAX_SCANNED_CHARS, scanner.max_scan_chars)
    if len(text) > limit:
        scan.findings.append(
            ConfigFinding(item, "oversized", f"{len(text)} chars (max {limit}); not fully scanned")
        )
    if injection:
        result = scanner.scan(text)
        if result.flagged:
            detail = f"score {result.score:.2f}: {', '.join(result.signals)}"
            scan.findings.append(ConfigFinding(item, "injection", detail))
    kinds = sorted({f.kind for f in find_sensitive(text, include_pii=False)}) if secrets else []
    if kinds:
        scan.findings.append(ConfigFinding(item, "secret", f"plaintext {', '.join(kinds)}"))


def _scan_file(scan: ConfigScan, path: Path, rel: str, kind: str, scanner: InjectionScanner) -> Any:
    """Scan one file. Returns its decoded text, or for a config file its parsed data, or None."""
    try:
        # Opened once and checked on the descriptor, so the file cannot be swapped between the
        # check and the read. O_NONBLOCK: opening a FIFO would otherwise wait for a writer.
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                # A device or FIFO has no size: a link to /dev/zero would be read forever.
                scan.findings.append(ConfigFinding(rel, "unparsed", "not a regular file"))
                return None
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        scan.findings.append(ConfigFinding(rel, "unparsed", f"cannot read: {type(exc).__name__}"))
        return None
    if len(raw) > MAX_FILE_BYTES:
        scan.findings.append(ConfigFinding(rel, "oversized", f"over {MAX_FILE_BYTES} bytes"))
        return None
    # Files are fingerprinted as bytes: two invalid UTF-8 sequences decode to the same
    # replacement. A script is pinned on its exact bytes, because to sh and the shebang loader
    # a CR is part of the last word on a line. Only text a model reads has its newlines
    # normalised, so its pin made on Linux matches a Windows checkout; so is opencode.jsonc,
    # whose parser reads a CR as whitespace.
    exact = kind == "file" and path.name.casefold() not in _PINNED_WHOLE
    whole = _sha256(raw if exact else raw.replace(b"\r\n", b"\n"))
    try:
        decoded: str | None = raw.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError:
        decoded = None
    if decoded is not None and "\0" in decoded:
        # ASCII in UTF-16 without a byte order mark is valid UTF-8 with a NUL between letters.
        decoded = None
    if kind == "file":
        scan._add(ConfigItem(rel, kind, whole, f"{len(raw)} bytes"))
        if decoded is not None:
            # A hook script or a command file is text the agent reads or runs. What does not
            # decode (an image) is pinned only.
            # A .gemini/.env is where secrets belong: only injection there is a finding.
            _scan_text(scan, rel, decoded, scanner, secrets=path.name.casefold() != ".env")
        return decoded
    if kind == "instructions":
        if decoded is None:
            # Decoded with replacement, a UTF-16 file is noise to the scanners and still
            # instructions to an agent that detects the encoding.
            scan.findings.append(ConfigFinding(rel, "unparsed", "not valid: not UTF-8 text"))
            return None
        scan._add(ConfigItem(rel, kind, whole, show(decoded.strip().partition("\n")[0])))
        _scan_text(scan, rel, decoded, scanner)
        return decoded
    text = raw.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    dotenv = kind == "env" or path.name.casefold() == ".env"
    if dotenv:
        text = ""  # only its parsed entries, without the secret ones, are scanned
    # The raw text is checked for size and for secrets the parsed entries do not hold, such as
    # one in a TOML comment.
    _scan_text(scan, rel, text, scanner, injection=False)
    try:
        strict = raw.decode("utf-8-sig")
        if dotenv:
            data = _load_env(strict, scan._digests)
        elif path.suffix.lower() == ".toml":
            data = tomllib.loads(strict)
        elif path.suffix.lower() in _YAML_SUFFIXES:
            data = _load_yaml(strict)
        elif path.name.casefold().endswith(_JSONC_SUFFIXES):
            data = _load_jsonc(strict)  # VS Code reads these as JSON with comments
        else:
            data = json.loads(strict, object_pairs_hook=_no_duplicates)
        _check_agentsec_hook(scan, rel, data)
        # Read before secrets are withheld: an empty API key must not read as a digest. The
        # details print host values only, never a key.
        file_env = data.get("env") if isinstance(data, Mapping) else None
        for item_id, _, raw in _entries(rel, data):
            _check_model_servers(scan, item_id, raw, file_env)
        pinned = data if dotenv else _withhold_secrets(data, scan._digests)
        for item_id, item_kind, keyed in _entries(rel, pinned):
            # repr, not str, for TOML dates: the date 1979-05-27 and the string "1979-05-27"
            # must not share a fingerprint.
            encoded = json.dumps(keyed, sort_keys=True, ensure_ascii=False, default=repr)
            # The repr alone would give that date and a string spelling its repr one
            # fingerprint, so an entry holding such a value is hashed with a second form that
            # leaves it out. A raw NUL never appears in JSON, so the join is unambiguous.
            typed = json.dumps(keyed, sort_keys=True, ensure_ascii=False, default=lambda _: None)
            hashed = encoded if typed == encoded else encoded + "\0" + typed
            fingerprint = _sha256(hashed.encode("utf-8"))
            scan._add(ConfigItem(item_id, item_kind, fingerprint, show(encoded)))
            # The entry is scanned decoded and with its names: "ghp_..." is a token only
            # after decoding, and a server can be named "ignore all previous instructions".
            # A .env holding secrets is normal: its entries are scanned for injection only, and
            # show() still redacts what they hold.
            entry = encoded + "\n" + "\n".join(_strings(keyed))
            _scan_text(scan, item_id, entry, scanner, secrets=not dotenv)
        # Paths are followed as python-dotenv loads them, expanded through secret names too.
        return _load_env(strict, scan._digests, loaded=True) if dotenv else data
    except (ValueError, RecursionError, yaml.YAMLError) as exc:
        # Fails closed: a file the scanner cannot read is one nobody reviewed. That includes
        # JSON with comments, duplicate keys, invalid UTF-8, nesting too deep to walk, and YAML
        # with an alias, a custom tag or a top level that is not a mapping.
        scan.findings.append(ConfigFinding(rel, "unparsed", f"not valid: {type(exc).__name__}"))
        return None


def _reads_through(context: tuple[str, ...], parts: tuple[str, ...]) -> bool:
    """Would an agent read settings through this directory: an agent directory, one under it,
    ``.vscode``, ``.github/hooks`` or ``.github`` (whose ``hooks`` it reads)."""
    path = (*context, *parts)
    return any(_classify((*path, *probe)) for probe in (("settings.json",), ("hooks", "x.json")))


def _item_path(path: Path, root: Path) -> str:
    # "#" starts the entry key in an id, so it is escaped in a path: a file named
    # "settings.json#hooks.X" would otherwise take over the id, and the pin, of that entry.
    return path.relative_to(root).as_posix().replace("%", "%25").replace("#", "%23")


def _imports(text: str) -> set[str]:
    """Every path Claude Code or Gemini CLI could import from ``text`` with ``@path``.

    Read wide on purpose, since a file wrongly taken for an import is only pinned: code spans and
    blocks are not skipped (the two agents skip them by different Markdown rules), and each path
    is also tried without a ``#fragment`` and without trailing punctuation. ``@~/x`` joins to a
    ``~`` folder that is not there, so a file in the user's home is not followed.
    """
    found = {m[1].replace("\\ ", " ") for m in _CLAUDE_IMPORT.finditer(text)}
    found |= {m[1] for m in _GEMINI_IMPORT.finditer(text)}
    out: set[str] = set()
    for path in found:
        for p in (path, path.partition("#")[0]):
            out |= {p, p.rstrip(".,;:!?)]}>'\"`*_")}
    return {p for p in out if 0 < len(p) <= 4096}


def _remote(path: str) -> bool:
    """A UNC or device path (``\\\\host\\share``, ``//host/share``, ``\\\\?\\``): Windows opens it
    over the network, so stat-ing it sends the user's credentials to the host it names."""
    # Any two leading separators, as Windows reads them: pathlib's drive parsing differs
    # between Python versions for "//host" (no share) and mixed separators ("/\\/host").
    return path.replace("/", "\\").startswith("\\\\")


def _join(base: Path, ref: str) -> Path:
    """``base / ref``, but a UNC ref stays one on every platform, as a Windows agent reads it."""
    # POSIX keeps exactly two leading slashes ("///host" would collapse to "/host", local).
    return Path("//" + ref.replace("\\", "/").lstrip("/")) if _remote(ref) else base / ref


# Files an agent's own config file makes it load as instructions, relative to the config's
# folder: OpenCode's "instructions" (paths or globs), Crush's options.context_paths (files or
# folders), and the files Aider reads, edits or sends as the message.
_CONFIG_LOADS = {
    "opencode.json": (("instructions",),),
    "opencode.jsonc": (("instructions",),),
    "crush.json": (("options", "context_paths"),),
    ".crush.json": (("options", "context_paths"),),
    ".aider.conf.yml": (("read",), ("file",), ("message-file",), ("env-file",)),
}
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]+://")
# A JSONC string (kept), or a comment (blanked); each always matches, so the scan stays linear.
# A line comment ends at any line break a parser might honour, so it never hides more than that.
_JSONC_STRING = r'"(?:[^"\\]|\\.)*(?:"|\Z)'
_JSONC_TOKEN = re.compile(
    _JSONC_STRING + r"|//[^\n\r\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]*|/\*[\s\S]*?(?:\*/|\Z)"
)
_JSONC_COMMA = re.compile(_JSONC_STRING + r"|,(?=\s*[}\]])")


def _load_jsonc(text: str) -> Any:
    text = _JSONC_TOKEN.sub(lambda m: m[0] if m[0][0] == '"' else " ", text)
    text = _JSONC_COMMA.sub(lambda m: m[0] if m[0][0] == '"' else "", text)
    return json.loads(text, object_pairs_hook=_no_duplicates)


def _skip(pattern: re.Pattern[str], text: str, pos: int) -> int:
    """Where ``pattern``, which always matches (it may match nothing), ends at ``pos``."""
    m = pattern.match(text, pos)
    return m.end() if m else pos


def _python_dotenv(text: str) -> list[tuple[str, str | None]]:
    """(name, value) as python-dotenv reads them, None for a name declared without "=". On a
    statement it cannot read, it skips the rest of the line from where it failed and goes on: a
    quote left open hides nothing."""
    out: list[tuple[str, str | None]] = []
    pos = 0
    while (pos := _skip(_PY_SPACE, text, pos)) < len(text):
        pos = _skip(_PY_EXPORT, text, pos)
        key = value = None
        m: re.Match[str] | None = None
        ok = True
        if text[pos : pos + 1] != "#":
            m = _PY_KEYS["'" if text[pos : pos + 1] == "'" else ""].match(text, pos)
            if m:
                key, pos = m[1], m.end()
            ok = m is not None
        if ok:
            pos = _skip(_PY_BLANK, text, pos)
            if text.startswith("=", pos):
                pos = _skip(_PY_EQUALS, text, pos)
                char = text[pos : pos + 1]
                if char and char in _PY_QUOTED:
                    m = _PY_QUOTED[char].match(text, pos)
                    if m:
                        value = _PY_ESCAPES[char].sub(lambda e: _PY_DECODED[e[0][1]], m[1])
                        pos = m.end()
                    ok = m is not None
                elif char in ("", "\n"):
                    value = ""
                else:
                    end = _skip(_PY_UNQUOTED, text, pos)
                    value, pos = re.sub(r"\s+#.*", "", text[pos:end]).rstrip(), end
        if ok:
            pos = _skip(_PY_COMMENT, text, pos)
            m = _PY_END.match(text, pos)
            if m:
                pos = m.end()
            ok = m is not None
        if not ok:
            pos = _skip(_PY_REST, text, pos)
        elif key is not None:
            out.append((key, value))
    return out


def _node_dotenv(text: str) -> list[tuple[str, str]]:
    """(name, value) as the dotenv npm package reads them. Its pattern is searched from line
    start to line start, so it can find a name and its "=" on different lines."""
    out: list[tuple[str, str]] = []
    for m in _NODE_LINE.finditer(text):
        value = (m[2] or "").strip(_JS_SPACE_CHARS)
        if len(value) > 1 and value[0] in "'\"`" and value[-1] == value[0]:
            if value[0] == '"':
                value = value.replace("\\n", "\n").replace("\\r", "\r")
            value = value[1:-1]
        out.append((m[1], value))
    return out


def _withheld(value: str, digests: set[str]) -> str:
    """Aider's set-env ``NAME=value`` pairs: their names, and one secret digest of the whole
    value, so a change to any member is seen: any variable may hold a secret. One digest, not one
    per member: each costs a key derivation."""
    names = ",".join(p.partition("=")[0] + "=" if "=" in p else "" for p in value.split(","))
    return f"{names}{_digest(digests, 'AIDER_SET_ENV', value)}"


def _withhold_secrets(data: Any, digests: set[str], key: str = "") -> Any:
    """A copy of a parsed config file with each string held by a secret-named key (an env or
    MCP server's env entry, Aider's api-key) as its secret digest, and Aider's set-env pairs
    withheld: a pin file is often committed where the config (settings.local.json) is not, and a
    fast hash of a short secret there gives it away."""
    if isinstance(data, Mapping):
        return {k: _withhold_secrets(v, digests, str(k)) for k, v in data.items()}
    if isinstance(data, list):
        return [_withhold_secrets(v, digests, key) for v in data]
    if isinstance(data, str) and key.casefold() == "set-env":
        return _withheld(data, digests)
    if isinstance(data, str) and _secret_value(key, data):
        return _digest(digests, key, data)
    return data


def _secret_word(w: str) -> bool:
    return w in _ENV_SECRET_WORDS or (
        w.endswith(_ENV_SECRET_ENDS) and not w.endswith(_ENV_NOT_SECRET_ENDS)
    )


def _secret_name(name: str) -> bool:
    return any(map(_secret_word, re.split(r"[^A-Z0-9]+", name.upper())))


def _secret_value(name: str, value: str) -> bool:
    """Whether ``value`` under ``name`` is pinned as a digest: a secret name, unless it names a
    model token count (MAX_TOKENS, MAX_OUTPUT_TOKENS, TOKEN_LIMIT, TOKEN_BUDGET) and the value is
    all digits."""
    words = re.split(r"[^A-Z0-9]+", name.upper())
    hits = {w for w in words if _secret_word(w)}
    count = hits <= {"TOKEN", "TOKENS"} and bool({"TOKENS", *_TOKEN_COUNT_WORDS} & set(words))
    return bool(hits) and not (count and re.fullmatch(r"[0-9]+", value) is not None)


@functools.lru_cache(maxsize=1024)
def _secret_digest(name: str, value: str) -> str:
    """A secret's pinned form: a PBKDF2 digest salted with its name, so a change still shows
    and a guess at a value read from a pin file costs a key derivation, not one sha256. A short
    or guessable secret can still be found that way: pin files of such repos stay private."""
    salt = f"agentsec .env {name}".encode()
    key = hashlib.pbkdf2_hmac("sha256", value.encode(), salt, _SECRET_DIGEST_ROUNDS)
    return f"<withheld {key.hex()[:16]}>"


def _digest(digests: set[str], name: str, value: str) -> str:
    """:func:`_secret_digest`, counted in ``digests`` (one scan's): past
    :data:`_MAX_SCAN_SECRETS` distinct ones it raises ValueError, so the file fails closed."""
    seen = _sha256(json.dumps([name, value]).encode())
    if seen not in digests:
        if len(digests) >= _MAX_SCAN_SECRETS:
            raise ValueError("too many secret digests in this scan")
        digests.add(seen)
    return _secret_digest(name, value)


def _py_variables(value: str) -> list[tuple[int, int, str, str | None]]:
    """(start, end, name, default) of each match of python-dotenv's
    ``\\$\\{(?P<name>[^\\}:]*)(?::-(?P<default>[^\\}]*))?\\}``, found as its finditer finds them.
    A hand loop: that pattern takes quadratic time on "${" repeated with no "}"."""
    n, out = len(value), list[tuple[int, int, str, str | None]]()
    close = colon = -1  # the first "}" and ":" at or after the name start, n for none
    i = value.find("${")
    while i >= 0:
        start = i + 2
        if close < start:
            close = value.find("}", start) % (n + 1)  # -1, none, becomes n
        if close == n:
            break  # every match ends at a "}"
        if colon < start:
            colon = value.find(":", start) % (n + 1)
        nxt = i + 1
        if close < colon:
            out.append((i, close + 1, value[start:close], None))
            nxt = close + 1
        elif value.startswith(":-", colon):
            # The default runs to the first "}", which is close: no "}" lies before the colon.
            out.append((i, close + 1, value[start:colon], value[colon + 2 : close]))
            nxt = close + 1
        i = value.find("${", nxt)
    return out


def _interpolate(
    pairs: list[tuple[str, str | None]], digests: set[str]
) -> list[tuple[str, str, str]]:
    """python-dotenv's expansion, as (name, pinned value, loaded value). ``${NAME}`` takes the
    value of a NAME set earlier in the file; one under a secret name is pinned as a digest of it
    (salted with its name), so a change to it still shows and it is never recorded. A NAME
    declared without "=" expands to "" and is not itself set. A NAME the file does not set comes
    from the environment: pinned as written, loaded as its default.
    Expanding past twice the file size limit raises ValueError: ${A}${A}... nested grows fast."""
    pinned: dict[str, str] = {}
    loaded: dict[str, str] = {}
    budget = 2 * MAX_FILE_BYTES
    out = []
    for name, value in pairs:
        if value is None:
            pinned[name] = loaded[name] = ""
            continue
        forms = []
        for known, real in ((pinned, False), (loaded, True)):
            parts, end = [], 0
            for start, stop, ref, default in _py_variables(value):
                part = (
                    known[ref] if ref in known else (default or "") if real else value[start:stop]
                )
                budget -= len(part)
                if budget < 0:
                    raise ValueError("variables expand past the size limit")
                parts += [value[end:start], part]
                end = stop
            forms.append("".join(parts) + value[end:])
        pin, load = forms
        if _secret_value(name, load):
            pin = _digest(digests, name, load)
        pinned[name], loaded[name] = pin, load
        out.append((name, pin, load))
    return out


def _load_env(
    text: str, digests: set[str] | None = None, *, loaded: bool = False
) -> dict[str, Any]:
    """Every variable python-dotenv or the dotenv npm package sets from ``text``, by upper-cased
    name (Windows reads names without case); one named like a secret as its secret digest.
    Where the two read one name differently, or two names differing only in case (http_proxy,
    HTTP_PROXY) hold different values, every value is kept. A name one of them reads twice, or
    more than :data:`_MAX_ENV_SECRETS` assigned secret names, or a digest past the scan's
    budget in ``digests`` (see :func:`_digest`), raises ValueError. A lone CR ends a line for
    both. python-dotenv's expansions are pinned as :func:`_interpolate` says; with ``loaded``,
    the values are those it loads, to follow the paths they name."""
    if "\N{LINE SEPARATOR}" in text or "\N{PARAGRAPH SEPARATOR}" in text:
        # The dotenv npm package's ^ and $ end a line there but its unquoted value [^#\r\n]+
        # keeps them, so no line-based port reads such a file as it does.
        raise ValueError("line or paragraph separator in a .env file")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    py_pairs, node_pairs = _python_dotenv(text), _node_dotenv(text)
    # A bare NAME (python-dotenv's None) sets nothing and costs no digest. Each parser assigns a
    # name once (a second is a duplicate key), so more entries than this is a duplicate too.
    assigned = [k for k, v in [*py_pairs, *node_pairs] if v is not None and _secret_value(k, v)]
    if len(set(assigned)) > _MAX_ENV_SECRETS or len(assigned) > 2 * _MAX_ENV_SECRETS:
        raise ValueError("too many secret-named variables")
    digests = set() if digests is None else digests
    python = [(k, load if loaded else pin) for k, pin, load in _interpolate(py_pairs, digests)]
    # python-dotenv's pin of a secret name is already its digest.
    node = [
        (k, _digest(digests, k, v) if _secret_value(k, v) and not loaded else v)
        for k, v in node_pairs
    ]
    values: dict[str, list[str]] = {}
    for pairs in (python, node):
        for key, value in _no_duplicates(pairs).items():
            value = _withheld(value, digests) if key.upper() == "AIDER_SET_ENV" else value
            seen = values.setdefault(key.upper(), [])
            if value not in seen:
                seen.append(value)
    return {key: seen[0] if len(seen) == 1 else seen for key, seen in values.items()}


def _env_paths(value: str, listed: bool) -> set[str]:
    """The paths a .env value may name, read wide: quoted or not, the comment cut at "#" (the
    dotenv npm package) or at " #" (python-dotenv), and if ``listed``, each member of an Aider
    list."""
    if value[:1] in ("'", '"', "`"):
        found = {value[1:].partition(value[0])[0]}
    else:
        found = {value.partition("#")[0], re.split(r"\s#", value)[0]}
    out = set(found)
    for v in found if listed else ():
        out |= set(v.strip().strip("[]").split(","))
    return {p.strip() for p in out if p.strip()}


def _linked(path: Path) -> bool:
    return path.is_symlink() or _isjunction(path)


linked = _linked


def _tree(scan: ConfigScan, top: Path) -> list[str] | None:
    """Every file under ``top``, as a POSIX path relative to it; None once the scan has listed
    :data:`MAX_WALK` files. Walked once per scan: a folder under one already walked (a nested
    opencode.json) takes its part of that list. Links and junctions to folders are not followed:
    one can leave the tree, reach a network share or loop."""
    top_abs = os.path.abspath(top)
    key = os.path.normcase(top_abs)
    for done, (done_abs, files) in scan._walked.items():
        if key == done:
            return files
        if files is not None and key.startswith(done.rstrip(os.sep) + os.sep):
            prefix = Path(os.path.relpath(top_abs, done_abs)).as_posix() + "/"
            return [f[len(prefix) :] for f in files if f.startswith(prefix)]
    listed: list[str] = []
    for directory, subdirs, names in os.walk(top_abs):
        subdirs[:] = sorted(d for d in subdirs if d != ".git" and not _linked(Path(directory, d)))
        rel = Path(os.path.relpath(directory, top_abs)).as_posix()
        stem = "" if rel == "." else rel + "/"
        listed += [stem + n for n in sorted(names)]
        scan._walk_count += len(names)
        if scan._walk_count > MAX_WALK:
            scan._walked[key] = (top_abs, None)
            return None
    scan._walked[key] = (top_abs, listed)
    return listed


def _through_link(base: Path, ref: str) -> bool:
    """Whether ``base / ref``, lexically inside ``base``, leaves it through a link or junction.
    Checked a component at a time with lstat and readlink, so one to a share or another drive
    is refused before anything opens it."""
    path = base
    top = os.path.realpath(base)
    for part in Path(ref).parts:
        path = path / part
        if _linked(path) and _link_leaves(path, (top,)):
            return True
    return False


through_link = _through_link


def _within(tops: tuple[str, ...], path: str) -> bool:
    path = os.path.normcase(path)
    for top in map(os.path.normcase, tops):
        try:
            if os.path.commonpath([top, path]) == top:
                return True
        except ValueError:  # another drive
            continue
    return False


within = _within


def _link_leaves(path: Path, tops: tuple[str, ...], budget: list[int] | None = None) -> bool:
    """Whether the link ``path`` points at a share, or anywhere outside every one of ``tops``.

    Its chain is read a hop at a time with readlink, before realpath resolves it: link -> local
    link -> \\\\host\\share would open the share. Each hop must stay lexically inside a top, and
    each folder on its way that is a link is checked the same way. ``budget`` bounds the hops
    over the whole check, so a loop ends."""
    budget = [_MAX_LINK_HOPS] if budget is None else budget
    # From the real folder, as the tops are real: the folder itself was checked on the way here.
    hop = os.path.join(os.path.realpath(os.path.dirname(os.path.abspath(path))), path.name)
    while True:
        budget[0] -= 1
        if budget[0] < 0:
            return True
        try:
            target = os.readlink(hop)
        except OSError:
            return True
        bare = target.replace("/", "\\")
        if bare.startswith(("\\\\?\\", "\\??\\")):  # a junction's absolute target
            if bare[4:8].upper() == "UNC\\":
                return True
            target = target[4:]
        if _remote(target):
            return True
        # Lexical, as Windows resolves "..". On POSIX the realpath check below still holds.
        hop = os.path.normpath(os.path.join(os.path.dirname(hop), target))
        top = next((t for t in tops if _within((t,), hop)), None)
        if top is None or _remote(hop):
            return True
        folder = top
        for part in Path(os.path.relpath(hop, top)).parts[:-1]:
            folder = os.path.join(folder, part)
            if _linked(Path(folder)) and _link_leaves(Path(folder), tops, budget):
                return True
        if not _linked(Path(hop)):
            break
    return not _within(tops, os.path.realpath(path))


def _other_drive(base: Path, path: Path) -> bool:
    """Lexically, without a lookup: another drive may be a mapped network share."""
    try:
        os.path.commonpath([os.path.abspath(base), os.path.abspath(path)])
    except ValueError:
        return True
    return False


def _wide(pattern: str) -> str:
    """An fnmatch pattern matching at least what the agent's glob does: fnmatch's ``*`` also
    crosses "/", so ``**/`` (which may match no folder) and a ``{a,b}`` list become ``*``.
    A wider match only pins more files."""
    pattern = pattern.replace("\\", "/")
    if "{" in pattern:
        pattern = pattern[: pattern.index("{")] + "*" + pattern[pattern.rfind("}") + 1 :]
    return re.sub(r"\*\*/?", "*", pattern)


def _expand(scan: ConfigScan, origin: str, base: Path, refs: list[str]) -> list[Path]:
    """The files a config's list of paths names: a glob is expanded and a folder walked, inside
    the config's folder. A URL, or a pattern or folder outside it, is reported, not followed."""
    out: list[Path] = []
    patterns: list[str] = []
    too_many = f"over {MAX_WALK} files to list in this scan: not followed"
    for ref in refs if len(refs) <= MAX_IMPORTS else []:
        outside = _remote(ref) or ref.startswith("~") or PureWindowsPath(ref).anchor != ""
        outside = outside or ref.startswith("/") or ".." in re.split(r"[/\\]", ref)
        if _URL.match(ref):
            detail = f"loads {show(ref)}, a URL: not pinned or scanned"
        elif re.search(r"[*?[{]", ref):
            if not outside:
                patterns.append(_wide(ref))
                continue
            detail = f"loads {show(ref)}, a pattern outside {show(str(base))}: not followed"
        elif outside:
            # Decided before any lookup, as _follow does: a UNC path or another drive is not
            # stat-ed. _follow reports a file outside the root.
            path = _join(base, ref)
            if _remote(ref) or _other_drive(base, path) or not os.path.isdir(path):
                out.append(path)
                continue
            detail = f"loads {show(ref)}, a folder outside {show(str(base))}: not followed"
        elif _through_link(base, ref):
            detail = f"loads {show(ref)}, a link out of {show(str(base))}: not followed"
        elif os.path.isdir(base / ref):
            files = _tree(scan, base / ref)
            if files is None:
                detail = f"loads {show(ref)}, {too_many}"
            else:
                out += [base / ref / f for f in files[: MAX_IMPORTS + 1 - len(out)]]
                continue
        else:
            out.append(base / ref)
            continue
        scan.findings.append(ConfigFinding(origin, "unparsed", detail))
    if patterns and len(out) <= MAX_IMPORTS:
        tree = _tree(scan, base)
        if tree is None:
            scan.findings.append(ConfigFinding(origin, "unparsed", f"its patterns: {too_many}"))
        else:
            # One pass, every pattern at once; fnmatch's case rule (os.path.normcase).
            flags = re.IGNORECASE if os.path.normcase("A") == "a" else 0
            match = re.compile("|".join(map(fnmatch.translate, patterns)), flags).match
            for f in tree:
                if match(f):
                    out.append(base / f)
                    if len(out) > MAX_IMPORTS:
                        break
    if len(out) > MAX_IMPORTS or len(refs) > MAX_IMPORTS:
        detail = f"names over {MAX_IMPORTS} files: not followed"
        scan.findings.append(ConfigFinding(origin, "unparsed", detail))
        return []
    return out


def _settings_refs(
    scan: ConfigScan, rel: str, parts: tuple[str, ...], path: Path, data: Any
) -> tuple[list[tuple[Path, str]], set[str]]:
    """What a settings file makes an agent read as instructions, as (file, id of the item that
    names it): files that Copilot's ``*.instructions`` lists in ``.vscode/settings.json`` name,
    relative to the workspace, and those of :data:`_CONFIG_LOADS`; and the context file names
    Gemini CLI's or Qwen Code's ``context.fileName`` (or ``contextFileName``) adds."""
    name = parts[-1].casefold()
    if name == ".env":
        whole = isinstance(data, str)  # .gemini/.env, pinned whole
        if whole:
            try:
                data = _load_env(data, scan._digests, loaded=True)
            except ValueError:
                detail = "a variable set twice, too many secrets or a U+2028/U+2029: the files "
                detail += "it names not followed"
                scan.findings.append(ConfigFinding(rel, "unparsed", detail))
                return [], set()
        # Paths are relative to where the agent starts: the folder holding .gemini/.env.
        in_agent_dir = len(parts) > 1 and parts[-2].casefold() in AGENT_DIRS
        base = path.parent.parent if in_agent_dir else path.parent
        env_loads: list[tuple[Path, str]] = []
        for key, value in data.items() if isinstance(data, Mapping) else ():
            if key in _ENV_LOADS:
                origin = rel if whole else f"{rel}#{key}"
                values = value if isinstance(value, list) else [value]  # as each parser reads it
                refs = sorted({p for v in values for p in _env_paths(v, key in _ENV_LISTS)})
                env_loads += [(f, origin) for f in _expand(scan, origin, base, refs)]
        return env_loads, set()
    if name in _CONFIG_LOADS:
        whole = isinstance(data, str)  # opencode.jsonc, pinned whole
        if whole:
            try:
                data = _load_jsonc(data)
            except (ValueError, RecursionError) as exc:
                detail = f"not valid JSONC ({type(exc).__name__}): its instructions not followed"
                scan.findings.append(ConfigFinding(rel, "unparsed", detail))
                return [], set()
        loads: list[tuple[Path, str]] = []
        for keys in _CONFIG_LOADS[name]:
            origin = rel if whole else f"{rel}#{keys[0]}"
            value = data
            for key in keys:
                value = value.get(key) if isinstance(value, Mapping) else None
            refs = [
                r for r in (value if isinstance(value, list) else [value]) if isinstance(r, str)
            ]
            loads += [(f, origin) for f in _expand(scan, origin, path.parent, refs)]
        return loads, set()
    if name != "settings.json" or len(parts) < 2 or not isinstance(data, Mapping):
        return [], set()
    folder = parts[-2].casefold()
    if folder == ".vscode":
        files = [
            (_join(path.parent.parent, member["file"]), rel)
            for key, value in data.items()
            if str(key).casefold().endswith("instructions") and isinstance(value, list)
            for member in value
            if isinstance(member, Mapping) and isinstance(member.get("file"), str)
        ]
        return files, set()
    if folder in (".gemini", ".qwen"):
        context = data.get("context")
        names: list[Any] = []
        for value in (
            context.get("fileName") if isinstance(context, Mapping) else None,
            data.get("contextFileName"),
        ):
            names += value if isinstance(value, list) else [value]
        return [], {
            n.strip().replace("\\", "/").rpartition("/")[2].casefold()
            for n in names
            if isinstance(n, str)
        }
    return [], set()


def _follow(
    scan: ConfigScan,
    root: Path,
    queue: list[tuple[Path, str]],
    scanner: InjectionScanner,
) -> None:
    """Scan, as instructions under its own path, each file an agent loads because another file
    names it: an ``@path`` import, followed through every file it reaches, or a file in settings.

    ``queue`` holds (file, id of the item that names it).
    A missing file is skipped: the agent loads nothing, and if it appears the next scan lists it
    as new. One outside ``root`` cannot be pinned, so it is reported.
    """
    top = os.path.abspath(root)
    done: set[str] = set()
    while queue:
        path, origin = queue.pop()
        full = os.path.abspath(path)  # lexical, as the agents resolve it
        key = os.path.normcase(full)
        if key in done:
            continue
        done.add(key)
        try:
            inside = os.path.commonpath([os.path.normcase(top), key]) == os.path.normcase(top)
            local = not _remote(full)
        except ValueError:  # another drive
            inside = local = False
        if not inside:
            # Decided before any lookup: stat-ing a UNC path, or another drive that may be a
            # network share, connects to the host it names. A local one is reported if it exists.
            if not local or os.path.isfile(full):
                detail = f"loads {show(full)}, outside the scanned root: not pinned or scanned"
                scan.findings.append(ConfigFinding(origin, "unparsed", detail))
            continue
        if _through_link(Path(top), os.path.relpath(full, top)):
            # Checked before any lookup that follows links: one to a share connects to it.
            detail = f"loads {show(full)}, a link out of {show(top)}: not followed"
            scan.findings.append(ConfigFinding(origin, "unparsed", detail))
            continue
        if not os.path.isfile(full):
            continue
        rel = _item_path(Path(full), Path(top))
        prior = scan.items.get(rel)
        if origin.endswith(_ENV_FILE_ORIGINS):
            # Aider's env-file is another .env, read as one: unless the walk already did.
            if not any(i == rel or i.startswith(rel + "#") for i in scan.items):
                data = _scan_file(scan, Path(full), rel, "env", scanner)
                # Its paths are relative to where Aider starts, as the root .env's are.
                env_refs, _ = _settings_refs(scan, rel, (".env",), Path(top, ".env"), data)
                queue += env_refs
            continue
        if prior and prior.kind in ("instructions", "file"):  # read again only for its imports
            text = _scan_file(ConfigScan(), Path(full), rel, "instructions", scanner)
        else:
            # Not yet pinned whole. A config file is pinned per parsed entry, so its comments,
            # which the agent imports with the rest of the text, would go unpinned and unscanned.
            # Only an empty one has an item under its own id.
            item = rel if prior is None else rel + "#import"
            text = _scan_file(scan, Path(full), item, "instructions", scanner)
        if not isinstance(text, str):
            continue
        refs = _imports(text)
        if len(refs) > MAX_IMPORTS:
            detail = f"over {MAX_IMPORTS} @ references: imports not followed"
            scan.findings.append(ConfigFinding(rel, "unparsed", detail))
            continue
        queue += [(_join(Path(full).parent, ref), rel) for ref in sorted(refs)]


def scan_config(root: str | Path, scanner: InjectionScanner | None = None) -> ConfigScan:
    """Find and scan agent configuration under ``root`` (a directory, or one file).

    Item ids use paths relative to ``root`` with forward slashes, so a pin file made on one
    machine checks out on another. Only ``.git`` is skipped: an ``AGENTS.md`` inside
    ``node_modules`` steers an agent that works there. Each symlinked directory, and each
    dangling link, is listed as an item, fingerprinted by its target. One an agent reads
    settings through (see :func:`_reads_through`) is also followed; any other is not.
    """
    scanner = scanner or InjectionScanner()
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {root}")
    scan = ConfigScan()
    if root.is_file():
        parts = (*_context(root.parent), root.name)
        kind = _classify(parts)
        if kind:
            rel = _item_path(root, root.parent)
            got = _scan_file(scan, root, rel, kind, scanner)
            queue, _ = _settings_refs(scan, rel, parts, root, got)
            if root.name.casefold() in _IMPORTING_NAMES:
                queue.append((root, rel))
            _follow(scan, root.parent, queue, scanner)
        return scan

    def unreadable(exc: OSError) -> None:
        rel = Path(os.path.relpath(exc.filename or root, root)).as_posix()
        scan.findings.append(ConfigFinding(rel, "unparsed", "cannot list directory"))

    context = _context(root)
    real_root = os.path.realpath(root)
    followed: set[tuple[str, str]] = set()
    files: list[Path] = []  # every file listed, for the context file names settings add
    loads: list[tuple[Path, str]] = []
    importing = set(_IMPORTING_NAMES)
    pending = [root]
    while pending:
        for directory, subdirs, names in os.walk(pending.pop(), onerror=unreadable):
            subdirs[:] = sorted(d for d in subdirs if d != ".git")
            for name in list(subdirs):
                link = Path(directory, name)
                if not (link.is_symlink() or _isjunction(link)):
                    continue
                subdirs.remove(name)  # os.walk would descend a junction, loop or not
                target = os.readlink(link)
                rel = _item_path(link, root)
                scan._add(ConfigItem(rel, "symlink", _sha256(target.encode()), show(target)))
                # The agent opens its settings through the link, wherever the file is, so the
                # target is scanned under the link's name. Files are classified by that name:
                # under an agent directory every file counts, under .vscode, .github or
                # .github/hooks only a few. So a target is followed once per reading, or one
                # first reached through .github would hide what .roo reads, and a link to its
                # own parent would never end. A weak reading is keyed on those names alone, not
                # the link's parent, or every <dir>/.vscode link to one target would walk it again.
                named = (*context, *link.relative_to(root).parts)
                if _reads_through((), named):
                    last = tuple(p.casefold() for p in named[-2:])
                    weak = ".github/hooks" if last == (".github", "hooks") else last[-1]
                    agent = _classify((*named, "x"))  # "file" in an agent directory
                    reading = (os.path.realpath(link), agent or weak)
                    if reading not in followed:
                        followed.add(reading)
                        pending.append(link)
            for name in sorted(names):
                path = Path(directory, name)
                parts = path.relative_to(root).parts
                rel = _item_path(path, root)
                kind = _classify((*context, *parts))
                # A file link to a share, or out of the root and of its own folder (which a
                # followed link to an agent directory may have put outside the root), is not
                # stat-ed or opened: one to \\host\share sends the user's credentials there.
                if _linked(path) and _link_leaves(path, (real_root, os.path.realpath(directory))):
                    try:
                        target = os.readlink(path)
                    except OSError:
                        target = ""
                    scan._add(ConfigItem(rel, "symlink", _sha256(target.encode()), show(target)))
                    if kind:
                        detail = f"a link out of {show(str(root))}: not followed"
                        scan.findings.append(ConfigFinding(rel, "unparsed", detail))
                    else:
                        files.append(path)  # _follow reports it if settings name it
                    continue
                if (path.is_symlink() or _isjunction(path)) and not path.exists():
                    # On POSIX os.walk lists a dangling link to a directory as a name. Its
                    # target may appear later (a package installed after the scan), so it is
                    # listed like a symlinked directory, and flagged if an agent would read
                    # settings through it. A dangling file link fails in _scan_file instead.
                    target = os.readlink(path)
                    scan._add(ConfigItem(rel, "symlink", _sha256(target.encode()), show(target)))
                    if not kind and _reads_through(context, parts):
                        scan.findings.append(ConfigFinding(rel, "unparsed", "link target missing"))
                files.append(path)
                if kind:
                    got = _scan_file(scan, path, rel, kind, scanner)
                    refs, context_names = _settings_refs(scan, rel, (*context, *parts), path, got)
                    loads += refs
                    importing |= context_names
                    if kind == "instructions" and ".claude" in {
                        p.casefold() for p in (*context, *parts)
                    }:
                        # Claude Code may read imports in its rules and agent files too.
                        loads.append((path, rel))
    queue = [(p, _item_path(p, root)) for p in files if p.name.casefold() in importing]
    _follow(scan, root, queue + loads, scanner)
    return scan


def check_pins(scan: ConfigScan, pins: Mapping[str, str]) -> list[ConfigFinding]:
    """Compare a scan against reviewed pins: what is new, changed or gone."""
    findings: list[ConfigFinding] = []
    for item in scan.items.values():
        pinned = pins.get(item.id)
        if pinned is None:
            findings.append(ConfigFinding(item.id, "new", f"{item.kind}, no pin: {item.summary}"))
        elif pinned != item.fingerprint:
            detail = f"{item.kind} differs from its pin: {item.summary}"
            findings.append(ConfigFinding(item.id, "changed", detail))
    # A removed entry matters too: the hook that is gone may have been a guard.
    for pinned_id in pins:
        if pinned_id in scan.items:
            continue
        detail = "pinned entry is gone"
        if any(i.startswith(pinned_id + "#") for i in scan.items):
            # A YAML config pinned whole by a release that did not parse it, or a config
            # file that had no entries when it was pinned.
            detail = "pinned as a whole file, now listed per entry: review and re-pin"
        findings.append(ConfigFinding(pinned_id, "removed", detail))
    return findings


def acceptance(
    fingerprint: str, reason: str, kinds: tuple[str, ...] = ("injection",)
) -> dict[str, str]:
    """The record of accepted findings of ``kinds`` on one entry. ``reason`` is what the
    reviewer saw that makes them acceptable: an acceptance nobody can explain later is not
    reviewable."""
    if not reason.strip():
        raise ValueError("an acceptance needs a reason")
    if not kinds or not set(kinds) <= ACCEPTABLE:
        raise ValueError(f"only {', '.join(sorted(ACCEPTABLE))} findings can be accepted")
    return {
        "fingerprint": fingerprint,
        "reason": reason.strip(),
        "accepted_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "kinds": ",".join(sorted(set(kinds))),
    }


def _accepted_kinds(record: Mapping[str, str]) -> set[str]:
    # A record from before "kinds" existed accepted an injection finding, nothing else.
    return set(record.get("kinds", "injection").split(","))


def _check_accepted(accepted: Any) -> None:
    fields = {"fingerprint", "reason", "accepted_at"}
    if not isinstance(accepted, dict) or not all(
        isinstance(k, str)
        and isinstance(v, dict)
        and v.keys() in (fields, fields | {"kinds"})
        and all(isinstance(x, str) and x.strip() for x in v.values())
        and _accepted_kinds(v) <= ACCEPTABLE
        for k, v in accepted.items()
    ):
        raise ValueError(
            'config pin file "accepted" must map item ids to a fingerprint, a reason, '
            "accepted_at and optionally kinds (injection, modelserver), all non-empty strings"
        )


def split_accepted(
    scan: ConfigScan, accepted: Mapping[str, Mapping[str, str]]
) -> tuple[list[ConfigFinding], list[ConfigFinding]]:
    """The scan's findings as (blocking, accepted).

    ``accepted`` maps an item id to the :func:`acceptance` a human gave its ``injection`` or
    ``modelserver`` findings. It waives the kinds the record names only, and only while the
    entry still has that fingerprint: a plaintext secret should be removed, and the other kinds
    mean the entry was not fully read. Take ``accepted`` from the reviewed pin file, never from
    the scanned tree.
    """
    blocking: list[ConfigFinding] = []
    waived: list[ConfigFinding] = []
    for f in scan.findings:
        item = scan.items.get(f.item)
        record = accepted.get(f.item)
        ok = (
            f.kind in ACCEPTABLE
            and item is not None
            and record is not None
            and record.get("fingerprint") == item.fingerprint
            and f.kind in _accepted_kinds(record)
        )
        (waived if ok else blocking).append(f)
    return blocking, waived


def save_pins(
    path: str | Path,
    pins: Mapping[str, str],
    accepted: Mapping[str, Mapping[str, str]] | None = None,
) -> None:
    payload: dict[str, Any] = {"version": PIN_FILE_VERSION, "items": dict(pins)}
    if accepted:
        payload["accepted"] = {k: dict(v) for k, v in accepted.items()}
        _check_accepted(payload["accepted"])  # nothing is stored without a reason
    _write_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _write_atomic(path: str | Path, text: str) -> None:
    """Write ``text`` beside ``path`` and rename it over, so a failed write leaves the old
    pins in place rather than a truncated file."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with open(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _load(path: str | Path, key: str) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)
    if isinstance(raw, dict) and raw.get("version") == 1:
        # Version 1 kept an acceptance as a bare fingerprint: nothing says who waived the
        # finding or why, so it is not carried over.
        raise ValueError(
            "config pin file is version 1, which records no reason for accepted findings: "
            "review the entries, delete the file and write it again with --update-pins, "
            "re-accepting each false positive with --accept ITEM_ID --reason TEXT"
        )
    if not isinstance(raw, dict) or raw.get("version") != PIN_FILE_VERSION:
        raise ValueError(f"unsupported config pin file (expected version {PIN_FILE_VERSION})")
    items = raw.get("items")
    if not isinstance(items, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in items.items()
    ):
        raise ValueError('config pin file "items" must map item ids to fingerprint strings')
    # "accepted" is optional. When present it is validated on every load: a malformed
    # acceptance is never silently ignored.
    _check_accepted(raw.get("accepted", {}))
    section: dict[str, Any] = raw.get(key, {})
    return section


def load_pins(path: str | Path) -> dict[str, str]:
    return _load(path, "items")


def load_accepted(path: str | Path) -> dict[str, dict[str, str]]:
    """Accepted injection false positives from a pin file: item id to :func:`acceptance`."""
    return _load(path, "accepted")


# ---------------------------------------------------------------------------- vector DBs
# Self-hosted vector stores ship with authentication off (OWASP RAG cheat sheet §7). Names
# from each product's docs: Qdrant service.api_key / QDRANT__SERVICE__API_KEY; Weaviate
# AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED (default true); Milvus
# common.security.authorizationEnabled (default false) and defaultRootPassword (default
# "Milvus"); Chroma 1.x has no built-in auth at all (a proxy must add it).
_VDB_IMAGES = {
    "qdrant": re.compile(r"(?:^|/)qdrant/qdrant(?:[:@]|$)"),
    "weaviate": re.compile(r"(?:^|/)semitechnologies/weaviate(?:[:@]|$)"),
    "milvus": re.compile(r"(?:^|/)milvusdb/milvus(?:[:@]|$)"),
    "chroma": re.compile(r"(?:^|/)(?:chromadb/chroma|chroma-core/chroma)(?::([^@/\s]*))?(?:@|$)"),
}
# Example keys from the products' own docs and charts, copied into real deployments.
_VDB_EXAMPLE_KEYS = frozenset(
    {
        "my-admin-key",
        "my-read-only-key",
        "your_secret_api_key_here",
        "user-a-key",
        "user-b-key",
        "jane-secret-key",
        "ian-secret-key",
        "readOnly-plainText-API-Key",
        "admin-plainText-API-Key",
        "chr0m4t0k3n",
        "test-token",
        "admin:admin",
    }
)
_VDB_KEY_NAMES = (
    "QDRANT__SERVICE__API_KEY",
    "QDRANT__SERVICE__READ_ONLY_API_KEY",
    "AUTHENTICATION_APIKEY_ALLOWED_KEYS",
    "CHROMA_SERVER_AUTHN_CREDENTIALS",
    "CHROMA_SERVER_AUTH_CREDENTIALS",
)
_VDB_COMPOSE = re.compile(r"(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml", re.IGNORECASE)
_VDB_SKIP_DIRS = frozenset({".git", "__pycache__"})
# A top-level services/common key, bare or quoted, in block or flow (JSON) style.
_VDB_TOP_KEY = re.compile(
    r"""^(?:\{[ \t]*)?["']?(?:common|services?)["']?[ \t]*:|^[ \t]+"(?:common|services?)"[ \t]*:""",
    re.MULTILINE,
)
_VDB_TRUE = frozenset({"true", "1", "yes", "on"})
# For "is it open" checks: Weaviate's entcfg.Enabled (on, enabled, 1, true) and pydantic's bool
# (t, y, yes, on, 1, true) for Chroma. Wider reads as open more often, never less.
_VDB_OPEN_TRUE = _VDB_TRUE | {"enabled", "t", "y"}


_VDB_SCALARS = (str, int, float, bool)
# Where each image reads its config; Qdrant also reads $RUN_MODE.yaml (production by default).
_VDB_CONFIGS = {
    "qdrant": ("/qdrant/config", ("config.yaml", "local.yaml")),  # $RUN_MODE.yaml between
    "milvus": ("/milvus/configs", ("milvus.yaml", "user.yaml")),
}


class _VdbLoader(yaml.SafeLoader):
    """Safe YAML that reads unknown local tags (Compose ``!reset``, CloudFormation ``!Ref``)
    as plain values instead of failing."""


class _Reset:
    """Compose ``!reset``: the key is removed from what it merges over."""


_RESET = _Reset()


class _OverrideDict(dict):
    """Compose ``!override`` on a mapping: it replaces what it merges over."""


class _OverrideList(list):
    """Compose ``!override`` on a sequence: it replaces what it merges over."""


def _plain_tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    if suffix == "reset":
        return _RESET
    if isinstance(node, yaml.MappingNode):
        value = loader.construct_mapping(node, deep=True)
        return _OverrideDict(value) if suffix == "override" else value
    if isinstance(node, yaml.SequenceNode):
        items = loader.construct_sequence(node, deep=True)
        return _OverrideList(items) if suffix == "override" else items
    return loader.construct_scalar(node)  # type: ignore[arg-type]


_VdbLoader.add_multi_constructor("!", _plain_tag)


def _vdb_yaml(text: str) -> Any:
    """The first YAML document (a Compose file has one; later ones are not read)."""
    return next(yaml.load_all(text, Loader=_VdbLoader), None)  # noqa: S506 - a SafeLoader


def _read_small(path: Path) -> str | None:
    """A regular file's text, or None when it is missing, not a regular file (a FIFO or
    /dev/zero would never end), over MAX_FILE_BYTES or not UTF-8."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None
            raw = handle.read(MAX_FILE_BYTES + 1)
        return raw.decode("utf-8-sig") if len(raw) <= MAX_FILE_BYTES else None
    except (OSError, UnicodeDecodeError):
        return None


read_small = _read_small


def _truthy(value: Any, true: frozenset[str] = _VDB_TRUE) -> bool:
    # Scalars only: str() of an aliased list would expand a YAML alias bomb.
    return isinstance(value, _VDB_SCALARS) and str(value).strip().strip("'\"").lower() in true


def _dotenv(text: str) -> dict[str, str]:
    """``KEY=value`` lines as Compose reads them: a quoted value up to its closing quote, an
    unquoted one up to a `` #`` comment."""
    env: dict[str, str] = {}
    for line in text.splitlines():
        k, eq, v = line.strip().removeprefix("export ").partition("=")
        if eq and not k.startswith("#"):
            v = v.strip()
            if v[:1] in ("'", '"'):
                v = v[1:].split(v[0], 1)[0]
            else:
                v = re.split(r"(?:^|\s)#", v, maxsplit=1)[0].strip()
            env[k.strip()] = v
    return env


def _bind_mounts(service: Mapping[str, Any], base: Path) -> list[tuple[str, Path | None]]:
    """Each bind mount's container path, with its host path when that exists (relative
    paths from the compose file's folder). Top-level entries only: never walked. A later
    mount on the same target replaces an earlier one, as an override file's does."""
    out: dict[str, Path | None] = {}
    volumes = service.get("volumes")
    for v in volumes if isinstance(volumes, list) else []:
        if isinstance(v, str):
            parts = v.split(":")
            if len(parts) >= 3 and len(parts[0]) == 1:  # a Windows drive letter: C:\x:/target
                parts = [f"{parts[0]}:{parts[1]}", *parts[2:]]
            source, target = (parts[0], parts[1]) if len(parts) >= 2 else (None, None)
        elif isinstance(v, Mapping):
            source, target = v.get("source"), v.get("target")
        else:
            continue
        if not isinstance(target, str):
            continue
        host = None
        if isinstance(source, str) and source:
            with contextlib.suppress(OSError, ValueError):
                candidate = (base / os.path.expanduser(source)).resolve()
                host = candidate if candidate.exists() else None
        out[target.rstrip("/") or "/"] = host
    return list(out.items())


def _config_mounts(
    mounts: list[tuple[str, Path | None]], kind: str, env: Mapping[str, str]
) -> list[tuple[str, Path | None]]:
    """The mounts the image reads its config from: a file at one of its config paths, or a
    folder over its config folder (each config file in it; with none, the folder itself,
    which reads as an empty config). Other mounts are never read by the server: ignored.
    In the order the server layers them, later ones overriding earlier."""
    folder, base_names = _VDB_CONFIGS[kind]
    names: tuple[str, ...] = base_names
    if kind == "qdrant":
        names = (names[0], f"{env.get('RUN_MODE', '').strip() or 'production'}.yaml", names[1])
    out: list[tuple[str, Path | None]] = []
    for target, host in mounts:
        if target in {f"{folder}/{n}" for n in names}:
            out.append((target, host if host is not None and host.is_file() else None))
        elif target == folder and host is not None and host.is_dir():
            files = [(f"{folder}/{n}", host / n) for n in dict.fromkeys(names)]
            out += [m for m in files if m[1].is_file()] or [(folder, host)]
        elif target == folder:
            out.append((folder, None))
    layer = {f"{folder}/{n}": i for i, n in enumerate(names)}
    return sorted(out, key=lambda m: layer.get(m[0], -1))


def _layered(base: Mapping[str, Any], over: Mapping[str, Any], depth: int = 3) -> dict[str, Any]:
    """``over`` merged into ``base`` as the servers layer config files: mappings key by key
    (a few levels: service.api_key, common.security.*), anything else replaced."""
    out = dict(base)
    for k, v in over.items():
        old = out.get(k)
        if isinstance(old, Mapping) and isinstance(v, Mapping) and depth > 1:
            out[k] = _layered(old, v, depth - 1)
        else:
            out[k] = v
    return out


def _mounted_problems(
    mounts: list[tuple[str, Path | None]], what: str, problems: Callable[[Any], list[str]]
) -> list[str] | None:
    """None when nothing is mounted; else what the mounted config files leave open, read as
    one config layered in mount order (a later file's key wins, an empty one included). A
    config that cannot be read here (outside the folder, a directory) cannot be checked and
    could override the others: reported."""
    if not mounts:
        return None
    found: list[str] = []
    merged: dict[str, Any] = {}
    for target, host in mounts:
        if host is None:
            found.append(f"{what} config mounted at {show(target, 60)} could not be read here")
            continue
        text = _read_small(host) if host.is_file() else None
        try:
            data = _vdb_yaml(text) if text else None
        except (ValueError, RecursionError, yaml.YAMLError):
            data = None
        merged = _layered(merged, data if isinstance(data, Mapping) else {})
    # None read: the unreadable ones are the whole report.
    return found + problems(merged) if len(found) < len(mounts) else found


def _qdrant_key_problems(data: Mapping[str, Any]) -> list[str]:
    service = data.get("service")
    key = service.get("api_key") if isinstance(service, Mapping) else None
    if not isinstance(key, str) or not key.strip():
        return ["Qdrant's mounted config sets no service.api_key: every request is accepted"]
    if key.strip() in _VDB_EXAMPLE_KEYS:
        return ["Qdrant service.api_key is an example key from its docs: replace it"]
    return []


def _milvus_auth_problems(data: Mapping[str, Any]) -> list[str]:
    common = data.get("common")
    if not (isinstance(common, Mapping) and isinstance(common.get("security"), Mapping)):
        return ["Milvus's mounted config does not set common.security.authorizationEnabled"]
    return _milvus_config(data)


def _compose_env(service: Mapping[str, Any], base: Path) -> dict[str, str]:
    """A compose service's environment: its ``env_file`` files (when readable), then
    ``environment`` (a mapping or ``KEY=value`` list), which wins."""
    env: dict[str, str] = {}
    refs = service.get("env_file", [])
    refs = [refs] if isinstance(refs, str | Mapping) else refs if isinstance(refs, list) else []
    for ref in refs:
        name = ref.get("path") if isinstance(ref, Mapping) else ref
        if isinstance(name, str):
            env.update(_dotenv(_read_small(base / name) or ""))
    env.update({k: "" if v is None else str(v) for k, v in _env_map(service).items()})
    project = _dotenv(_read_small(base / ".env") or "")
    return {k: _interpolated(v, project) for k, v in env.items()}


def _env_map(service: Mapping[str, Any]) -> dict[str, Any]:
    """A service's ``environment`` (a mapping or ``KEY=value`` list) as a mapping."""
    # Scalars only: str() of an aliased list would expand a YAML alias bomb.
    raw = service.get("environment", {})
    if isinstance(raw, Mapping):
        return {str(k): v for k, v in raw.items() if v is None or isinstance(v, _VDB_SCALARS)}
    if isinstance(raw, list):
        return dict(item.partition("=")[::2] for item in raw if isinstance(item, str))
    return {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [] if value is None else [value]


def _merged_service(base: Any, over: Any) -> Any:
    """Compose's merge of one service: ``environment`` per key, ``volumes`` and ``env_file``
    appended (a later mount on the same target wins in _bind_mounts), other keys replaced.
    ``!reset`` removes a key (or one environment entry), ``!override`` replaces it whole."""
    if not isinstance(base, Mapping) or not isinstance(over, Mapping):
        return base if over is None else over
    out = dict(base)
    for k, v in over.items():
        if v is _RESET:
            out.pop(k, None)
        elif isinstance(v, _OverrideDict | _OverrideList):
            out[k] = v
        elif k == "environment":
            env = {**_env_map(base), **_env_map(over)}
            dropped = {n for n, x in v.items() if x is _RESET} if isinstance(v, Mapping) else set()
            out[k] = {n: x for n, x in env.items() if n not in dropped}
        elif k in ("volumes", "env_file"):
            out[k] = _as_list(base.get(k)) + _as_list(v)
        else:
            out[k] = v
    return out


# Compose reads the first of these next to the first of _COMPOSE_BASES, unasked.
_COMPOSE_BASES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
_COMPOSE_OVERRIDES = (
    "compose.override.yml",
    "compose.override.yaml",
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
)
_EXTENDS_DEPTH = 4  # also what stops a cycle


def _compose_services(path: Path, root: Path, cache: dict[Path, Any]) -> Any:
    """The ``services`` mapping of the compose file at ``path``, when it is inside ``root``
    and parses; else None."""
    with contextlib.suppress(OSError, ValueError):
        path = path.resolve()
    if path not in cache:
        cache[path] = None
        if _within((os.path.realpath(root),), str(path)):
            text = _read_small(path)
            with contextlib.suppress(ValueError, RecursionError, yaml.YAMLError):
                data = _vdb_yaml(text) if text else None
                services = data.get("services") if isinstance(data, Mapping) else None
                cache[path] = services if isinstance(services, Mapping) else None
    return cache[path]


def _compose_pair(folder: Path, root: Path, cache: dict[Path, Any]) -> tuple[str, str] | None:
    """The base compose file and the override Compose merges into it, as named in ``folder``,
    when both parse with a ``services`` mapping. Names match in any case (Windows and macOS
    find ``Compose.yaml``); a linked base counts as absent, as the walk never reads it. With
    no pair, the override is scanned on its own."""
    try:
        names = {n.casefold(): n for n in sorted(os.listdir(folder))}
    except OSError:
        return None
    over = next((names[o] for o in _COMPOSE_OVERRIDES if o in names), None)
    if over is None or _compose_services(folder / over, root, cache) is None:
        return None
    for b in _COMPOSE_BASES:
        base = folder / names[b] if b in names else None
        if base and not base.is_symlink() and _compose_services(base, root, cache) is not None:
            return names[b], over
    return None


def _extended(
    services: Mapping[str, Any],
    name: str,
    base: Path,
    root: Path,
    cache: dict[Path, Any],
    depth: int = 0,
) -> Any:
    """A service with its ``extends:`` (same file, or ``file:`` inside ``root``) merged in."""
    service = services.get(name)
    if not isinstance(service, Mapping):
        return service
    ext = service.get("extends")
    if ext is None or depth >= _EXTENDS_DEPTH:
        return service
    parent_name: Any
    file: Any
    if isinstance(ext, str):
        parent_name, file = ext, None
    elif isinstance(ext, Mapping):
        parent_name, file = ext.get("service"), ext.get("file")
    else:
        return service
    if not isinstance(parent_name, str):
        return service
    if isinstance(file, str):
        # shortcut: the parent's relative volume and env_file paths are read from this file's
        # folder, not its own; upgrade if extends across folders turns up in practice.
        found = _compose_services(base / file, root, cache)
        if found is None:
            return service
        services = found
    parent = _extended(services, parent_name, base, root, cache, depth + 1)
    return _merged_service(parent, {k: v for k, v in service.items() if k != "extends"})


_VAR_NAME = re.compile(r"\w+")
_INTERPOLATION_DEPTH = 8


def _interpolated(value: str, project: Mapping[str, str]) -> str:
    """A value with each Compose ``${NAME}`` (anywhere in it, defaults nested) read from the
    project's ``.env`` as Compose does; unset there, it may be empty at deploy time, so it
    reads as empty (and ``${A}${B}`` with both unset is empty). ``${NAME:?err}`` stops Compose
    when unset, so it counts as set. A ``${`` that never closes leaves the value as written.
    One pass, left to right: linear in the value's length."""
    text, end = _compose_interpolate(value, 0, project, 0)
    return value if end < 0 else text


def _compose_interpolate(s: str, i: int, project: Mapping[str, str], depth: int) -> tuple[str, int]:
    """The text from ``i`` up to the ``}`` closing this level (any depth but 0) or the end,
    and the index after it; -1 when a nested ``${`` never closes."""
    parts: list[str] = []
    n = len(s)
    while i < n:
        c = s[i]
        if c == "}" and depth:
            return "".join(parts), i + 1
        if c != "$" or i + 1 == n:
            parts.append(c)
            i += 1
            continue
        if s[i + 1] == "$":  # Compose's escape for a literal $
            parts.append("$")
            i += 2
            continue
        braced = s[i + 1] == "{"
        name = _VAR_NAME.match(s, i + 2 if braced else i + 1)
        if name is None or (braced and depth >= _INTERPOLATION_DEPTH):
            parts.append(c)
            i += 1
            continue
        j, key = name.end(), name.group()
        if not braced:
            parts.append(project.get(key, ""))
            i = j
            continue
        op = s[j : j + 2] if s[j : j + 2] in (":-", ":?", ":+") else s[j : j + 1]
        if op not in (":-", ":?", ":+", "-", "?", "+", "}"):
            parts.append(c)
            i += 1
            continue
        if op == "}":
            default, i = "", j + 1
        else:
            default, i = _compose_interpolate(s, j + len(op), project, depth + 1)
            if i < 0:
                return "", -1
        found, has = project.get(key, ""), key in project
        is_set = bool(found) if op.startswith(":") else has
        if op.endswith("?"):
            parts.append(found if is_set else "<required>")
        elif op.endswith("-"):
            parts.append(found if is_set else default)
        elif op.endswith("+"):
            parts.append(default if is_set else "")
        else:
            parts.append(found)
    return "".join(parts), (-1 if depth else n)


def _vdb_example_keys(env: Mapping[str, str]) -> list[str]:
    return [
        f"{name} holds an example key from the product's docs: replace it with a secret"
        for name in _VDB_KEY_NAMES
        if any(v.strip() in _VDB_EXAMPLE_KEYS for v in env.get(name, "").split(","))
    ]


_MILVUS_AUTH_ENV = (
    "COMMON_SECURITY_AUTHORIZATIONENABLED",
    "MILVUS_CONF_COMMON_SECURITY_AUTHORIZATIONENABLED",
)
_MILVUS_PASSWORD_ENV = (
    "COMMON_SECURITY_DEFAULTROOTPASSWORD",
    "MILVUS_CONF_COMMON_SECURITY_DEFAULTROOTPASSWORD",
)


def _milvus_env_auth(env: Mapping[str, str]) -> bool | None:
    """authorizationEnabled as the service environment sets it (Milvus reads it over
    milvus.yaml, both ways; Go's ParseBool takes 1, t, true), or None when it is not set."""
    value = next((env[k] for k in _MILVUS_AUTH_ENV if k in env), None)
    return None if value is None else value.strip().lower() in {"1", "t", "true"}


def _vdb_service(
    kind: str, image: str, service: Mapping[str, Any], env: Mapping[str, str], base: Path
) -> list[str]:
    found: list[str] = []
    mounts = _bind_mounts(service, base)
    if kind == "qdrant" and not env.get("QDRANT__SERVICE__API_KEY", "").strip():
        # A config mounted over Qdrant's own may set service.api_key: it is read and checked.
        qdrant = _config_mounts(mounts, "qdrant", env)
        mounted = _mounted_problems(qdrant, "Qdrant", _qdrant_key_problems)
        if mounted is not None:
            return mounted + _vdb_example_keys(env)
        found.append(
            "Qdrant with no QDRANT__SERVICE__API_KEY: it accepts every request from anyone "
            "who can reach it. Set an API key (and enable TLS); a ${VAR} not set in the "
            "project .env counts as empty, so write ${VAR:?} to make Compose refuse to start"
        )
    elif kind == "weaviate" and _truthy(
        env.get("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "true"), _VDB_OPEN_TRUE
    ):
        found.append(
            "Weaviate with AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED true (its default): anyone "
            "who reaches it can read and write. Set it to false and enable "
            "AUTHENTICATION_APIKEY_ENABLED or OIDC, plus authorization (RBAC)"
        )
    elif kind == "milvus" and _milvus_env_auth(env) is False:
        found.append(
            "Milvus with common.security.authorizationEnabled off in the environment "
            "(COMMON_SECURITY_AUTHORIZATIONENABLED), which overrides milvus.yaml: it takes "
            "requests without credentials"
        )
    elif kind == "milvus":
        configs = _config_mounts(mounts, "milvus", env)
        env_on = _milvus_env_auth(env) is True
        password = next((env[k] for k in _MILVUS_PASSWORD_ENV if k in env), None)

        def problems(data: Mapping[str, Any]) -> list[str]:
            if not env_on:
                return _milvus_auth_problems(data)
            # On in the environment, whatever the file says; the password may come from either.
            common = data.get("common")
            security = common.get("security") if isinstance(common, Mapping) else None
            security = dict(security) if isinstance(security, Mapping) else {}
            security["authorizationEnabled"] = True
            if password is not None:
                security["defaultRootPassword"] = password
            return _milvus_config({"common": {"security": security}})

        mounted = _mounted_problems(configs, "Milvus", problems)
        if mounted is not None:
            found += mounted
        elif env_on:
            found += problems({})
        else:
            found.append(
                "Milvus with no milvus.yaml mounted: common.security.authorizationEnabled is "
                "false by default, so it takes requests without credentials. Mount a "
                "milvus.yaml that sets it to true"
            )
    elif kind == "chroma":
        match = _VDB_IMAGES["chroma"].search(image)
        tag = (match.group(1) if match else None) or "latest"
        provider = env.get("CHROMA_SERVER_AUTHN_PROVIDER") or env.get("CHROMA_SERVER_AUTH_PROVIDER")
        if not tag.startswith("0."):
            found.append(
                f"Chroma {show(tag, 30)} has no built-in authentication (removed in 1.0; the "
                "CHROMA_SERVER_AUTHN_* settings do nothing): publish its port only behind an "
                "authenticating proxy, never directly"
            )
        elif not provider:
            found.append("Chroma with no CHROMA_SERVER_AUTHN_PROVIDER: no authentication")
        if _truthy(env.get("CHROMA_ALLOW_RESET", env.get("ALLOW_RESET", "false")), _VDB_OPEN_TRUE):
            found.append("Chroma with CHROMA_ALLOW_RESET true: any client can wipe the database")
    return found + _vdb_example_keys(env)


def _milvus_config(data: Mapping[str, Any]) -> list[str]:
    common = data.get("common")
    security = common.get("security") if isinstance(common, Mapping) else None
    if not isinstance(security, Mapping):
        return []
    if not _truthy(security.get("authorizationEnabled", False)):
        return ["Milvus common.security.authorizationEnabled is false: no credentials needed"]
    if security.get("defaultRootPassword", "Milvus") == "Milvus":
        return [
            "Milvus root keeps the default password Milvus: set "
            "common.security.defaultRootPassword (or change it with update_password)"
        ]
    return []


def _qdrant_config(data: Mapping[str, Any], named: bool = False) -> list[str]:
    """A Qdrant config: a ``service`` section with Qdrant's ``grpc_port``, or its ``http_port``
    or ``host`` in a file with a ``storage`` section or under a path naming Qdrant."""
    service = data.get("service")
    if not isinstance(service, Mapping):
        return []
    likely = named or isinstance(data.get("storage"), Mapping)
    if "grpc_port" not in service and not (
        likely and {"http_port", "host", "api_key"} & set(service)
    ):
        return []
    key = service.get("api_key")
    if not isinstance(key, str) or not key.strip():
        return ["Qdrant config with no service.api_key: every request is accepted"]
    if key.strip() in _VDB_EXAMPLE_KEYS:
        return ["Qdrant service.api_key is an example key from its docs: replace it"]
    return []


def _vdb_file(path: Path, rel: str, root: Path | None = None) -> list[ConfigFinding]:
    name = path.name.casefold()
    compose = bool(_VDB_COMPOSE.fullmatch(path.name))
    dotenv = name == ".env" or name.endswith(".env") or name.startswith(".env.")
    if not (compose or dotenv or name.endswith(_YAML_SUFFIXES)):
        return []
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            return [ConfigFinding(rel, "oversized", f"over {MAX_FILE_BYTES} bytes")]
        text = raw.decode("utf-8-sig")
        if dotenv:
            env = _dotenv(text)
            details = _vdb_example_keys(env)
            if _truthy(env.get("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED", "false"), _VDB_OPEN_TRUE):
                details.append("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED true: Weaviate is open")
            return [ConfigFinding(rel, "vectordb", d) for d in details]
        if not compose and not _VDB_TOP_KEY.search(text):
            return []  # most YAML in a repo is none of these: not parsed at all
        # Compose files use anchors and aliases, which the pinning loader refuses: read only.
        data = _vdb_yaml(text)
        if not isinstance(data, dict):
            raise ValueError("top level is not a mapping")
        # Any YAML with a services mapping is read as Compose: docker-compose-dev.yml, a
        # stack file, qdrant-compose.yml. Valid YAML can still be a recursive alias.
        compose = compose or isinstance(data.get("services"), Mapping)
        root = root or path.parent
        pair = _compose_pair(path.parent, root, {}) if name in _COMPOSE_OVERRIDES else None
        if pair is not None and pair[1] == path.name:
            compose = False  # read as merged into its base file
        return _vdb_findings(data, rel, path, compose, root)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError, yaml.YAMLError) as exc:
        return [ConfigFinding(rel, "unparsed", f"not valid: {type(exc).__name__}")]


def _vdb_findings(
    data: Mapping[str, Any], rel: str, path: Path, compose: bool, root: Path
) -> list[ConfigFinding]:
    qdrant = "qdrant" in rel.casefold()
    found = [
        ConfigFinding(rel, "vectordb", d)
        for d in _milvus_config(data) + _qdrant_config(data, qdrant)
    ]
    services = data.get("services") if compose else None
    project = _dotenv(_read_small(path.parent / ".env") or "")
    cache: dict[Path, Any] = {}
    pair = _compose_pair(path.parent, root, cache) if isinstance(services, Mapping) else None
    if isinstance(services, Mapping) and pair is not None and pair[0] == path.name:
        over = _compose_services(path.parent / pair[1], root, cache)
        services = {**services, **{k: _merged_service(services.get(k), v) for k, v in over.items()}}
        rel = f"{rel}+{pair[1]}"
    if not isinstance(services, Mapping):
        services = {}
    for sname in services:
        service = _extended(services, sname, path.parent, root, cache)
        image = service.get("image") if isinstance(service, Mapping) else None
        # image: ${QDRANT_IMAGE:-qdrant/qdrant:v1.12.0} names its image through Compose.
        image = _interpolated(image, project) if isinstance(image, str) else None
        for kind, pattern in _VDB_IMAGES.items():
            if isinstance(image, str) and pattern.search(image):
                env = _compose_env(service, path.parent)
                item = f"{rel}#services.{sname}"
                found += [
                    ConfigFinding(item, "vectordb", d)
                    for d in _vdb_service(kind, image, service, env, path.parent)
                ]
    return found


def _vdb_skip(root: Path, parent: str, name: str) -> bool:
    """Folders not walked: .git, caches, and installed dependencies, by what they hold rather
    than their name (a folder only named venv or node_modules could hide a compose file): a
    virtualenv has pyvenv.cfg, and a package under node_modules has package.json."""
    if name in _VDB_SKIP_DIRS:
        return True
    path = os.path.join(parent, name)
    if name in (".venv", "venv"):
        return os.path.isfile(os.path.join(path, "pyvenv.cfg"))
    in_modules = name == "node_modules" or "node_modules" in Path(parent).relative_to(root).parts
    return in_modules and os.path.isfile(os.path.join(path, "package.json"))


def scan_vector_dbs(root: str | Path) -> list[ConfigFinding]:
    """Compose files, ``.env`` files and Qdrant or Milvus config files under ``root`` that run
    a vector database with authentication off or an example credential (``vectordb``
    findings). A compose or config file that does not parse is ``unparsed``, never skipped."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"no such file or directory: {root}")
    if root.is_file():
        return _vdb_file(root, root.name)
    findings: list[ConfigFinding] = []

    def unreadable(exc: OSError) -> None:
        raise exc  # a folder it cannot list would hide its files: the run fails (exit 2)

    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable):
        dirnames[:] = sorted(d for d in dirnames if not _vdb_skip(root, dirpath, d))
        for name in sorted(filenames):
            path = Path(dirpath, name)
            if not path.is_symlink():
                findings += _vdb_file(path, path.relative_to(root).as_posix(), root)
    return findings
