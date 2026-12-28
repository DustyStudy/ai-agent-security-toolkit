"""Shell and docker command lines as words: how a config entry's command is read."""

from __future__ import annotations

import re
from collections import ChainMap
from collections.abc import Iterator, Mapping
from typing import Any

from agentsec.configscan.hooks import unquote as _unquote

# NAME=value and PowerShell's $env:NAME=value (export, set and declare -x put a word before it).
_ASSIGNMENT = re.compile(r"(?:\$env:)?([A-Za-z_]\w*)=(.*)", re.DOTALL | re.IGNORECASE)
ASSIGNMENT = _ASSIGNMENT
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
LOOSE = _LOOSE
_SH_PART = re.compile(r"""'([^']*)'?|"((?:\\[\s\S]|[^"\\])*)"?|\\([\s\S])|([^'"\\]+)""")
# What the shell would still change in a word and agentsec does not work out: a variable,
# $'...', a brace list, cmd's ^ and %VAR%, PowerShell's backtick; with the shell unknown, also a
# backslash. Read outside single quotes (cmd has none), before the first "=".
_OPAQUE = {
    "": re.compile(r"[$\\]"),
    "sh": re.compile(r"\$"),
    "cmd": re.compile(r"[\^%]"),
    "pwsh": re.compile(r"[`$]"),
}


def _is_opaque(word: str, dialect: str) -> bool:
    if _OPAQUE[dialect].search(word):
        return True
    # A brace list, {a,b} or {1..3}. Not a regex: with no "}" one reads the rest at every "{".
    lists = (part.partition("{")[2] for part in word.split("}")[:-1])
    return dialect in ("", "sh") and any("," in p or ".." in p for p in lists)


class _Word(str):
    """A shell word as the shell passes it; ``opaque`` when _is_opaque says so."""

    opaque = False


def _opaque(word: str) -> bool:
    return getattr(word, "opaque", False)


opaque = _opaque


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


_Env = dict[str, list[str]]
Env = _Env
# Shared by the lines of a script, and by the scripts inside it: a copy for each is quadratic.
_Scope = ChainMap[str, list[str]]
_Line = tuple[list[str], _Scope]  # a command line's words and the variables its launcher set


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
            item.opaque = _is_opaque(head, dialect)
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


program = _program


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


command = _command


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
    lines: list[list[str]], scope: _Scope | None = None, depth: int = 0
) -> Iterator[_Line]:
    """Each line with the NAME=value prefixes of the shell launchers it runs under
    (``X=1 sh -c '...'`` sets X for the script's lines)."""
    if depth > 16:  # each level re-splits its script: deep nesting is quadratic, fail closed
        raise RecursionError("shell launchers nested too deep")
    scope = scope or ChainMap()
    for words in lines:
        yield words, scope
        script = _shell_script(words)
        if script and script[0]:
            prefix = _env_of(_command(words)[0])
            inner = ChainMap(prefix, *scope.maps) if prefix else scope
            yield from _expand_shells(_split_command(*script), inner, depth + 1)


def _env_of(assigns: list[str]) -> _Env:
    """NAME=value words as name -> [value], a later one replacing an earlier."""
    return {m[1].upper(): [m[2]] for w in assigns if (m := _ASSIGNMENT.fullmatch(w))}


env_of = _env_of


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


command_lines = _command_lines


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


env_values = _env_values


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


assignments = _assignments


def _docker_options(words: list[str]) -> list[tuple[str, str]]:
    """docker's options as (name, value), read as its flag parser reads them: ``--name=value``
    split at the first ``=``, and a cluster of one-letter options (``-dp 8080:8080``,
    ``-p8080:8080``) whose first value-taking letter takes the rest of the word or the next.
    A word that is not an option or its value is ("", word)."""
    return [(name, value) for name, value, _ in _docker_parse(words)]


docker_options = _docker_options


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


docker_parse = _docker_parse
