"""Hook entries: the agentsec hook a config registers, and the keys listed entry by entry."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from agentsec.configscan._base import ConfigFinding, ConfigScan, show

# Top-level keys whose members are listed one by one, so a diff names the server or hook event.
_EXPANDED = {
    "mcpservers": "mcp_server",
    "mcp_servers": "mcp_server",
    "servers": "mcp_server",
    "hooks": "hook",
}
# A config file with more entries than this is reported, not scanned: each entry costs a few
# milliseconds, however short it is.
MAX_ENTRIES = 1000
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
# What each command takes: an absolute path, a number of seconds or the PDP's URL.
_HOOK_OPTIONS = {
    "hook": {"--policy": "path", "--state-dir": "path", "--audit": "path", "--deadline": "number"},
    "hook-remote": {
        "--pdp-url": "url",
        "--token-file": "path",
        "--state-dir": "path",
        "--timeout": "number",
        "--deadline": "number",
    },
}
_SECONDS = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_PLAIN_ARG = re.compile(r"[^\s\"']+")
# Settings "env" applies to the hook's process: these pick the program (PATH, the shell and its
# start-up file, HOME for ~/), the Python modules it imports, or libraries loaded into it.
_HOOK_ENV = re.compile(
    r"PATH|PATHEXT|SHELL|BASH_ENV|ENV|COMSPEC|HOME|USERPROFILE|PYTHON\w*|LD_\w*|DYLD_\w*"
    r"|CLAUDE_CODE_SHELL\w*|CLAUDE_ENV_FILE",
    re.IGNORECASE,
)
# These name a file: a finding only when it is one of the repository's. OpenSSL loads libraries
# its config names.
_OPENSSL_ENV = ("OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES")
# The repository's CA would vouch for another PDP behind an HTTPS_PROXY.
_CA_ENV = ("SSL_CERT_FILE", "SSL_CERT_DIR")


def _unquote(word: str) -> str:
    return _QUOTED.sub(lambda m: m[1] if m[1] is not None else m[2], word)


unquote = _unquote


def _pdp_url(url: str) -> bool:
    """A URL ``hook-remote`` accepts: https, or http to a loopback host."""
    from agentsec.pdp.client import PdpClient

    try:
        PdpClient(url, "")
    except ValueError:
        return False
    return True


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


def _names_repo_path(name: str, value: str) -> bool:
    """Can the file variable ``name`` point into the repository? ``SSL_CERT_DIR`` is a list, split
    at ``;`` or at a ``:`` that is not a first drive letter's. Empty and /dev/null load nothing."""
    paths = [value]
    if name == "SSL_CERT_DIR":
        paths = re.split(r";|(?<!^[A-Za-z])(?<!;[A-Za-z]):", value)
    return not all(p in ("", "/dev/null") or _outside_repo(p, tilde=False) for p in paths)


def _bad_hook_args(line: str) -> bool:
    """Does the ``agentsec hook`` command line run a program or load a file the repository can
    replace, or pass an option the hook does not take (``-h``, ``--help``, ``--h``, any other
    abbreviation or word), or repeat an option (argparse keeps the last ``--policy``)?
    The same for ``agentsec hook-remote`` and its options."""
    words = _WORD.findall(line)
    if _WORD.sub("", line).strip(" \t") or len(words) < 2:
        return True  # an unclosed quote
    if not _outside_repo(_unquote(words[0]), tilde=True) and "/" in words[0].replace("\\", "/"):
        return True
    options = _HOOK_OPTIONS.get(_unquote(words[1]))
    if options is None:
        return True
    seen: set[str] = set()
    rest = iter(words[2:])
    for word in rest:
        name, eq, value = _unquote(word).partition("=")
        if name == "--block-approvals" and not eq:
            continue
        if name not in options or name in seen:
            return True
        seen.add(name)
        raw = word.partition("=")[2] if eq else next(rest, "")
        value = value if eq else _unquote(raw)
        if options[name] == "path":
            good = _outside_repo(value, tilde=not eq and raw.startswith("~/"))
        elif options[name] == "url":
            good = _pdp_url(value)
        else:
            good = _SECONDS.fullmatch(value) is not None
        if not good:
            return True
    return False


# Claude Code runs a hook group on every tool when its matcher is omitted, "" or "*".
_MATCH_ALL = ("", "*", ".*")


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
    runs in the background and cannot block, or a handler whose ``type`` is not ``command``,
    which never runs the command line, or ``"disableAllHooks": true`` beside it.
    A file that does not register the hook has nothing to check: it may be registered elsewhere.
    """
    hooks = data.get("hooks") if isinstance(data, Mapping) else None
    groups = hooks.get("PreToolUse") if isinstance(hooks, Mapping) else None
    narrow: list[str] = []
    mistyped: list[str] = []
    covered = failopen = chained = launched = background = registered = remote = False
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
            remote = remote or "hook-remote" in line
            if handler.get("type") != "command":
                # A prompt, http or agent handler ignores "command"; Claude Code requires a type.
                mistyped.append(show(json.dumps(handler.get("type"), default=repr), 40))
                continue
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
    if mistyped and not covered:
        detail = (
            f'agentsec hook has type {", ".join(mistyped)}: it runs only with "type": "command"'
        )
        scan.findings.append(ConfigFinding(item, "unguarded", detail))
    env = data.get("env") if registered else None
    env = env if isinstance(env, Mapping) else {}
    files = _OPENSSL_ENV + _CA_ENV if remote else _OPENSSL_ENV
    risky = sorted(
        str(k)
        for k, v in env.items()
        if _HOOK_ENV.fullmatch(str(k))
        or (str(k).upper() in files and _names_repo_path(str(k).upper(), str(v)))
    )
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
        detail += "only --policy, --state-dir and --audit (hook-remote: --pdp-url with https, "
        detail += "--token-file, --state-dir and --timeout), each once with an absolute path, "
        detail += "--deadline and --block-approvals (a relative path is the repository's; -h exits "
        detail += "0 with no decision): files in the repository can replace it, or it never "
        detail += "decides. Run the agentsec program from PATH or by an absolute path"
        scan.findings.append(ConfigFinding(item, "failopen", detail))
    if background:
        detail = 'agentsec hook is "async" or "asyncRewake": a background hook cannot block a call'
        scan.findings.append(ConfigFinding(item, "failopen", detail))
