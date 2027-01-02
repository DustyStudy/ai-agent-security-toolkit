"""The ``agentsec hook`` checks that read text or git state rather than a tool policy.

* :func:`prompt_secrets`: live credentials in a prompt (``UserPromptSubmit``).
* :func:`commit_secrets`: live credentials in what a ``git commit`` in a Bash command will
  record (the staged diff, tracked changes with ``-a`` or paths, and ``-m`` messages).
* :func:`git_snapshot` and :func:`own_remote_push`: whether a Bash command is a plain
  ``git push`` to a remote the session's repository already had when the session began.

All of them use the toolkit's redaction rules (:func:`~agentsec.middleware.redact.find_sensitive`);
none of them ever puts a matched value in a message.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shlex
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from contextvars import ContextVar
from functools import lru_cache, partial
from itertools import accumulate, chain
from pathlib import Path
from typing import Any, NamedTuple

from agentsec.middleware.redact import find_sensitive
from agentsec.sandbox.subprocess_runner import _GIT_SAFE_CONFIG, _runnable, _safe_path

GIT_TIMEOUT = 15.0  # seconds per git call; Claude Code's own hook timeout is longer
MAX_DIFF_BYTES = 4 * 1024 * 1024  # past it a commit is denied, not scanned in part
# quotepath: git writes a name beyond ASCII in octal, which _file_name decodes, so one that is
# not UTF-8 is not lost. safe.bareRepository: a clone can carry a bare repository as plain
# files (HEAD, config, objects, refs) with the config its author wrote; git must not open it.
SAFE = ("-c", "core.quotepath=true", "-c", "color.ui=false",
        "-c", "safe.bareRepository=explicit")  # fmt: skip
# The repository's own programs off (fsmonitor, hooks, signing), as the subprocess runner pins
# them. Not for the commands that only read config: own_remote_push needs the real hooks path.
PINS = tuple(arg for key, value in _GIT_SAFE_CONFIG for arg in ("-c", f"{key}={value}"))
_PINNED = ("diff", "show", "ls-files")
# --text: a binary attribute must not hide a text file; --no-relative: diff.relative must not
# narrow the diff to the cwd while the commit takes the whole index. --ignore-submodules: a
# dirty check would run git inside each submodule, with that repository's own config. The
# prefixes: diff.noprefix, mnemonicPrefix or dstPrefix would change the names _file_name reads.
DIFF = ("--text", "--no-relative", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=0",
        "--ignore-submodules=dirty", "--submodule=short",
        "--src-prefix=a/", "--dst-prefix=b/")  # fmt: skip

# Rules that match on a name (password=, Authorization:) rather than a credential's own
# format: they fire on placeholders (API_KEY=changeme), so they do not block here. Skipped
# before the merge, so a real token inside one (Bearer ghp_...) is still found. An access key
# ID alone is not a credential.
NOT_LIVE = frozenset(
    {
        "aws_access_key_id",
        "authorization_header",
        "basic_auth",
        "bearer_token",
        "cli_credential",
        "cookie_header",
        "password_assignment",
        "password_hash",
        "secret_assignment",
        "url_credentials",
    }
)


class GitError(RuntimeError):
    def __init__(self, message: str, code: int | None = None, detail: str = "") -> None:
        super().__init__(message)
        self.code, self.detail = code, detail


def live_secrets(text: str) -> list[tuple[str, int]]:
    """(kind, 1-based line) of each live credential in ``text``; never the value.

    Let through: AWS's documented sample keys and other ``EXAMPLE`` placeholders, git SHAs and
    SHA-256 digests (no rule matches a bare hex string), and an access key ID alone.
    """
    return [(kind, first) for kind, first, _ in _live_spans(text)]


def _live_spans(text: str) -> list[tuple[str, int, int]]:
    """(kind, first line, last line) of each live credential in ``text``, 1-based."""
    if "\0" in text:  # UTF-16 read as UTF-8 has a NUL beside every ASCII character
        plain = text.replace("\0", "")
        return list(dict.fromkeys(_spans(text) + _spans(plain)))
    return _spans(text)


def _spans(text: str) -> list[tuple[str, int, int]]:
    found = find_sensitive(
        text,
        include_pii=False,
        max_scan_chars=len(text),
        skip=lambda f: f.kind in NOT_LIVE or "example" in text[f.start : f.end].lower(),
    )
    return [
        (f.kind, text.count("\n", 0, f.start) + 1, text.count("\n", 0, f.end) + 1)
        for f in found
        if f.category == "secret"
    ]


def prompt_secrets(prompt: str) -> str | None:
    """The block message for a prompt that holds a live credential, else None."""
    hits = live_secrets(prompt)
    if not hits:
        return None
    where = ", ".join(f"{kind} on line {line}" for kind, line in hits)
    return (
        f"agentsec: prompt blocked, it holds a credential ({where}). It was not sent to the "
        "model, but Claude Code may already have written it to the session transcript and "
        "prompt history: if it is real, rotate it. Resend the prompt without it."
    )


# ---------------------------------------------------------------- shell reading
_OPERATOR = re.compile(r"^[;&|()<>`\n]+$")


# A line continuation, removed even inside a word: in bash a newline after an odd run of
# backslashes (\\ is an escaped backslash; Git for Windows' bash joins \<CR><LF> too); in
# PowerShell after an odd run of backticks (a backslash there is a plain character).
_JOIN = {
    "Bash": re.compile(r"(?<!\\)((?:\\\\)*)\\\r?\n"),
    "PowerShell": re.compile(r"(?<!`)((?:``)*)`(?:\r\n?|\n)"),
}


def join_lines(command: str, tool: str) -> str:
    """``command`` with ``tool``'s line continuations removed, as the shell reads it."""
    pattern = _JOIN.get(tool)
    return pattern.sub(r"\1", command) if pattern else command


# Where the newline after a continuation may end the command. After a comment, which in bash
# starts at the start of a word, in PowerShell after most tokens ($a#x, "a"#x), so any #
# counts. In PowerShell also after --% (any dash, or split over two lines), where a backtick
# is plain text.
_COMMENT = {
    "Bash": re.compile(r"(?:^|[\s;&|()<>`])#"),
    "PowerShell": re.compile("#|[-\u2013-\u2015]%|^\\s*%"),
}
MAX_COMMENT_JOINS = 16
_BASH_PIECE = re.compile(r"""\\.|(?<![^\s;&|()<>])#[^\n]*|'[^']*'|"(?:\\.|[^"\\])*["]""", re.DOTALL)
# Where bash may read quotes in another way than _BASH_PIECE does.
_NOT_PLAIN = re.compile(r"[$`]|<<|\\\r?\n#")


def _mask_quoted(command: str) -> str:
    """Bash ``command`` with each ``#`` in a quoted string (``--title "Fix #12"``) made ``_``,
    as it starts no comment. Unchanged where a quote may not be what it seems."""
    if _NOT_PLAIN.search(command):
        return command
    return _BASH_PIECE.sub(lambda m: m[0].replace("#", "_") if m[0][0] in "'\"" else m[0], command)


def comment_views(command: str, tool: str) -> list[str] | None:
    """Other ways to read ``command``, where the newline after a continuation may be kept: a
    comment ends at its newline whatever is in front of it, so ``# x \\<newline>cmd`` runs
    ``cmd``, which :func:`join_lines` makes part of the comment. So does a line with ``--%``
    in PowerShell, and in bash a backslash before CR LF, except in Git for Windows (whatever
    this runs on: a PDP serves other systems). One view per such line (that newline kept, the
    other lines joined) and one with all of them kept, since a ``#`` may also be quoted text
    on a line that does continue. Empty for a command without one; None past
    MAX_COMMENT_JOINS lines. For checks that only add denials."""
    pattern, comment = _JOIN.get(tool), _COMMENT.get(tool)
    if pattern is None or comment is None:
        return []
    masked = _mask_quoted(command) if tool == "Bash" else command  # the same length
    spots: list[tuple[int, int]] = []
    end = 0
    for m in pattern.finditer(command):
        cr = command.rfind("\r", end, m.start()) if tool == "PowerShell" else -1
        line = masked[max(end, cr + 1, command.rfind("\n", end, m.start()) + 1) : m.start()]
        if comment.search(line) or (tool == "Bash" and m[0].endswith("\r\n")):
            spots.append((m.end(1), m.end()))
        end = m.end()
    if len(spots) > MAX_COMMENT_JOINS:
        return None
    parts, end = [], 0
    for cut, after in spots:
        parts.append(join_lines(command[end:cut], tool))
        end = after
    parts.append(join_lines(command[end:], tool))
    views = ["".join(parts[:i]) + "\n" + "".join(parts[i:]) for i in range(1, len(parts))]
    return list(dict.fromkeys([*views, "\n".join(parts)])) if spots else []


def _shell_text(command: str, tool: str) -> str:
    """The command as the commit check reads it: continuations joined, CR and CRLF made
    newlines (a lone CR ends a line in PowerShell), PowerShell's backtick escapes removed
    (co`mmit is commit there) and its `u{63} decoded where it gives a word character."""
    text = join_lines(command, tool).replace("\r\n", "\n").replace("\r", "\n")
    if tool != "PowerShell":
        return text
    return _PS_ESCAPE.sub(partial(_decoded, only=_WORD_CHAR), text).replace("`", "")


# What some shell decodes, drops or takes for a blank or a quote, and the word splitter does
# not: the escapes of bash's $'..' (after any number of backslashes, as each level of quoting
# doubles them; after a slash too, which _posix_text makes of a backslash off Windows), cmd's
# ^, PowerShell 7's `u{63} and PowerShell's typographic quotes and blanks beyond space and tab.
_HEX = "[0-9a-fA-F]"
_ESCAPE = re.compile(
    rf"(?<![\\/])(?:[\\/]+(?:x\{{({_HEX}{{1,8}})\}}|x({_HEX}{{1,2}})|u({_HEX}{{1,4}})"
    rf"|U({_HEX}{{1,8}})|([0-7]{{1,3}}))|[\\/]*\\([nt]))"
)
_PS_ESCAPE = re.compile(rf"`u\{{({_HEX}{{1,6}})\}}")
_PS_BLANK = re.compile("[\v\f\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")
_PS_QUOTES = str.maketrans("\u2018\u2019\u201a\u201b\u201c\u201d\u201e", "''''\"\"\"")
_POWERSHELL = re.compile(r"(?i)pwsh|powershell")
# A decoded quote or backslash is left as written, so that decoding never moves where a string
# ends. A _WORD_CHAR does not move where a word ends either.
_ANY_CHAR = re.compile(r"[\0\t\n -!#-&(-\[\]-~]")
_WORD_CHAR = re.compile(r"[A-Za-z0-9_./=-]")


def _decoded(m: re.Match[str], only: re.Pattern[str] = _ANY_CHAR) -> str:
    """The character of an escape, or the escape as written if it is not one of ``only``."""
    if m.lastindex == 6:
        char = {"n": "\n", "t": "\t"}[m[6]]
    else:
        code = int(m[m.lastindex or 0], 8 if m.lastindex == 5 else 16)
        char = chr(code & 0xFF if m.lastindex == 5 else min(code, 0x10FFFF))
    return char if only.match(char) else m[0]


def _loosened(text: str, tool: str) -> list[tuple[str, str]]:
    """Other ways to read ``text``, each with the tool to read it as: what bash, cmd or (if
    ``tool`` is PowerShell or the text names it) PowerShell may make of it, whichever of them
    runs which part. Read beside the text, never instead of it, and only to find a commit it
    does not spell: a folder or a message may well hold what looks like an escape."""
    plain = text.replace("^", "")
    ways = [_ESCAPE.sub(partial(_decoded, only=c), plain) for c in (_WORD_CHAR, _ANY_CHAR)]
    found = [(way, tool) for way in ways]
    if tool == "PowerShell" or _POWERSHELL.search(text):
        for way in ways:
            way = _PS_ESCAPE.sub(_decoded, way).replace("`", "").translate(_PS_QUOTES)
            found.append((_PS_BLANK.sub(" ", way), "PowerShell"))
    return [way for way in dict.fromkeys(found) if way != (text, tool)]


_EXPANSION = re.compile(r"[$@]\{[^{}\n]*\}")
_BRACE = re.compile(_EXPANSION.pattern + "|[{}]")


def _posix_text(text: str) -> str:
    """PowerShell ``text`` as the POSIX word splitter below can read it: a backslash is a
    plain character, and a script block ``{...}`` groups commands with no blank needed.
    Off Windows it is a path separator (pwsh takes ``cd .\\sub``), so it becomes ``/``."""
    group = {"{": "(", "}": ")"}
    text = text.replace("\\", "\\\\" if os.sep == "\\" else "/")
    return _BRACE.sub(lambda m: group.get(m[0], m[0]), text)


def _parsed_text(text: str, tool: str) -> str:
    """``text`` as :func:`_segments` takes it, $'..' and $"..." made plain quotes."""
    return re.sub(r"\$(?=['\"])", "", _posix_text(text) if tool == "PowerShell" else text)


class _Word(str):
    """A word of the command line and its place in the text, the separators around it
    included."""

    begin = end = 0


def _segments(command: str) -> list[tuple[str, list[_Word]]]:
    """The simple commands of a shell line, split at ; & | ( ) < > and newlines, each with
    the operators before it.

    shortcut: no variables, aliases, ``bash -c`` or subshell bodies are followed; a command
    that hides git behind one of them is not seen (see docs/REFERENCE.md).
    """
    source = io.StringIO(command)
    lex = shlex.shlex(source, posix=True, punctuation_chars=";&|()<>`\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    out: list[tuple[str, list[_Word]]] = [("", [])]
    end = 0
    for token in lex:
        word = _Word(token)
        # The lexer reads one character past a word, and one of the next word past an operator.
        word.begin, end = max(end - 1, 0), source.tell()
        word.end = end
        if not _OPERATOR.match(word):
            out[-1][1].append(word)
        elif out[-1][1]:
            out.append((word, []))
        else:
            # The blank stays: "& >f" is not "&>f".
            out[-1] = (f"{out[-1][0]} {word}".lstrip(" "), [])
    return [s for s in out if s[1]]


_GIT = re.compile(r"^(?:.*[\\/])?git(?:\.exe)?$", re.IGNORECASE)
# git-core's dashed programs: /usr/lib/git-core/git-commit is git commit.
_GIT_DASHED = re.compile(r"^(?:.*[\\/])?git-commit(?:\.exe)?$", re.IGNORECASE)


def _wrapper_moves(words: Sequence[str]) -> bool:
    """Whether the words before git change its folder: env -C dir / -iC / --chdir / --ch=
    (any prefix), sudo -D dir / -i / --login (home), find -execdir. Not followed."""
    sudo = any(re.split(r"[\\/]", w)[-1].lower() in ("sudo", "sudo.exe") for w in words)
    for word in words:
        option = word.partition("=")[0]
        if option.startswith("--"):
            if option.startswith("--ch") or (
                sudo and len(option) > 3 and "--login".startswith(option)
            ):
                return True
        elif option in ("-execdir", "-okdir") or (
            option.startswith("-") and re.search(r"[CD]" + ("|i" if sudo else ""), option[1:])
        ):
            return True
    return False


_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Global options that take the next word: -C and the ones that move git elsewhere.
_GLOBAL_VALUED = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
                  "--exec-path", "--super-prefix", "--attr-source", "--shallow-file"}  # fmt: skip


# Folder changes (bash, cmd and PowerShell names and aliases, any case), the words in front
# that do not hide one, and the bash/PowerShell switches that leave the target alone.
_CHDIR = {"cd", "pushd", "chdir", "set-location", "sl", "push-location"}
_CHDIR_BACK = {"popd", "pop-location"}  # back to a folder the hook does not track
_CHDIR_PREFIX = {"builtin", "command", "!", "{", "time"}
_CHDIR_IF = {"if", "then", "elif", "else", "do", "while", "until"}  # runs only maybe
_CHDIR_SWITCH = {"-p", "-l", "-e", "-@", "--", "-passthru"}
# PowerShell common parameters that take the next word (Set-Location x -ErrorAction Stop).
_CHDIR_VALUED = {"-erroraction", "-ea", "-warningaction", "-wa", "-informationaction",
                 "-infa", "-errorvariable", "-ev", "-warningvariable", "-wv",
                 "-informationvariable", "-iv", "-outvariable", "-ov", "-outbuffer", "-ob",
                 "-pipelinevariable", "-pv", "-stackname"}  # fmt: skip
# Runs its argument as code: a folder-change word in it is a folder change not followed.
_EVAL = {"eval", "iex", "invoke-expression", "source", "."}
# A redirection between a command's words (2>/dev/null, &>log, >&2): not a separator.
_REDIRECT = re.compile(r"&?[<>]+&?")


def _folder_change(words: Sequence[str]) -> tuple[bool, bool, str | None]:
    """(whether ``words`` changes folder, whether under a keyword, the one folder it goes
    to or None if not known)."""
    keyword = False
    while words and words[0].lower() in _CHDIR_PREFIX | _CHDIR_IF:
        keyword |= words[0].lower() in _CHDIR_IF
        words = words[1:]
    name = words[0].lower() if words else ""
    if name in _CHDIR_BACK:
        return True, keyword, None
    if name in _EVAL and _CHDIR_WORD.search(" ".join(words[1:])):
        return True, keyword, None
    if name not in _CHDIR:
        return False, keyword, None
    targets = _change_targets(words)
    # No folder (home), ~, - (the last one), a variable, an option or several: not followed.
    if len(targets) != 1 or not targets[0] or targets[0][0] in "~-" or "$" in targets[0]:
        return True, keyword, None
    return True, keyword, targets[0]


def _change_targets(words: Sequence[str]) -> list[str]:
    """The words of a folder change, its name first, that are not its known options."""
    targets, i = [], 1
    while i < len(words):
        word = words[i].lower()
        if word in ("-path", "-literalpath"):
            i += 1
            targets.append(words[i] if i < len(words) else "")
        elif word.startswith(("-path:", "-literalpath:")):
            targets.append(words[i].partition(":")[2])
        elif word.partition(":")[0] in _CHDIR_VALUED:
            i += 0 if ":" in word else 1
        elif word not in _CHDIR_SWITCH:
            targets.append(words[i])
        i += 1
    if len(targets) == 2 and targets[0].lower() == "/d":
        targets = targets[1:]  # cmd's cd /d dir
    return targets


# A folder-change word anywhere in the text (also in a comment, a here-doc, a function
# body, a script block, a quoted eval; also \cd, "cd" and Module\Set-Location), and the
# words after it up to an operator.
_CHDIR_WORD = re.compile(
    r"(?i)(?<![^\s;&|(){}'\"`\\])(?:(['\"]?)(cd|chdir|pushd|set-location|sl|push-location)\1"
    r"(?=[\s.\\/;&|]|$)|(popd|pop-location)(?![\w-]))"
)
_CHDIR_ARG = re.compile(r"""([;&|(){}<>\n`])|"([^"\n]*)"|'([^'\n]*)'|([^\s;&|(){}<>`'"]+)""")
# A quote in a string in the same quotes: bash -c "cd \"a b\"", bash -c 'cd '\''a b'\'''.
_NESTED_QUOTE = re.compile(r"""\\(")|'(?:\\'|"'")(')""")
MAX_FOLDERS = 8  # folders a commit check reads; a command that names more is denied
_MAX_TARGETS = 64


def _chdir_targets(text: str, tool: str = "Bash") -> tuple[set[str], int, bool, set[str]]:
    """(the literal folders named after any folder-change word in ``text``, ``~`` for
    none; how many such words; whether one names a folder that cannot be known: ``-``, a
    variable, a subexpression, ``popd``; the folders of the changes that stand where a
    command can start and name just one, as a shell takes no more: "cd to the app" is prose;
    "" for one that stands there and names none, or none before a redirection)."""
    if tool == "PowerShell":
        text = text.replace('`"', '"')
    text = _NESTED_QUOTE.sub(r"\1\2", text)
    # An escaped blank is part of its word.
    text = text.replace("` " if tool == "PowerShell" else "\\ ", "\0")
    targets: set[str] = set()
    entered: set[str] = set()
    count, unknown = 0, False
    for m in _CHDIR_WORD.finditer(text):
        count += 1
        if m[3] or count > _MAX_TARGETS * 4:  # past that many: not read, so not followed
            unknown = True
            continue
        found = 0
        words, end = [m[2]], -1  # words: those of the command, quoted parts joined
        for i, arg in enumerate(_CHDIR_ARG.finditer(text, m.end())):
            if arg[1] is not None or i == 16:  # bounded: the scan stays linear
                unknown |= arg[1] in ("(", "`") and not found  # Set-Location (Join-Path ..)
                # cd a`echo b`: not the ` that ends `cd a`, which nothing is joined to.
                joined = text[arg.start() - 1 : arg.end() + 1]
                unknown |= arg[1] == "`" and re.fullmatch(r"\S`[\w./$~-]", joined) is not None
                if arg[1] in ("<", ">") and arg.start() == end and words[-1].isdigit():
                    words.pop()  # the 2 of 2>/dev/null
                break
            word = next(g for g in arg.groups()[1:] if g is not None).replace("\0", " ")
            if words[-1][:1] != "#":  # else a comment
                # bash -c 'cd x' && echo 'y': the ' after x ends a string.
                if arg.start() == end and (arg[4] or not re.match(r"[\s;&|)]", word)):
                    words[-1] += word
                else:
                    words.append(word)
            end = arg.end()
            if word.lower().startswith(("-path:", "-literalpath:")):
                word = word.partition(":")[2]
            if word == "-" or word[:1] in ("$", "%"):
                unknown = True
            elif word and not word.startswith("-"):
                targets.add(word)
                found += 1
        if not found:
            targets.add("~")  # cd alone: home
        if words[-1][:1] == "#":
            words.pop()
        to = _change_targets(words) or [""]
        if len(to) == 1 and _starts(text[max(0, m.start() - _REACH_BACK) : m.start()])[0]:
            entered.add(to[0])
    return targets | entered, count, unknown, entered


def _scan_folders(bases: list[str], targets: set[str], steps: int) -> list[str] | None:
    """``bases`` and every existing folder reached from them by up to ``steps`` changes to
    ``targets``; None past MAX_FOLDERS."""
    if len(targets) > _MAX_TARGETS:
        return None
    found = {os.path.normcase(os.path.normpath(b)): os.path.normpath(b) for b in bases}
    frontier = list(found.values())
    for _ in range(steps):
        new = []
        for base in frontier:
            for target in targets:
                path = os.path.normpath(os.path.join(base, os.path.expanduser(target)))
                key = os.path.normcase(path)
                if key not in found and os.path.isdir(path):
                    found[key] = path
                    new.append(path)
        if len(found) > MAX_FOLDERS:
            return None
        if not new:
            break
        frontier = new
    return list(found.values())


def _move(base: str | None, target: str) -> str | None:
    if os.path.isabs(target):
        return target
    return None if base is None else os.path.join(base, target)


class _Call(NamedTuple):
    after: bool  # another command
    here: str | None  # its cwd
    env: Sequence[str]  # assignments
    options: list[str]  # global ones
    args: list[_Word]  # subcommand first
    git: _Word
    direct: bool  # nothing in front of git but keywords and assignments


def _git_calls(command: str, cwd: str) -> Iterator[_Call]:
    """Each git call of ``command`` (from :func:`_parsed_text`).

    A folder change (``cd dir``, ``pushd``, ``Set-Location``, ``sl``, ...) is followed when
    it surely runs before the calls after it: first in the line or a subshell, after ``;``,
    ``&`` or a newline; or after ``&&``, for the calls joined to it by ``&&`` only (in
    ``x && cd dir && git commit`` the commit runs only if the cd did). It holds until the
    ``( ... )`` or backtick subshell it is in closes. Any other folder change (after ``||``
    or ``|``; before ``|`` or ``&``; under ``if``/``then``; one after ``&&`` once a ``;``,
    ``||``, ``|``, ``&`` or newline follows it; or to a folder not known: ``cd`` alone,
    ``~``, ``-``, ``$x``, ``popd``) makes the cwd None. ``-C dir`` moves the cwd for its own
    call. Git counts wherever it is in a simple command, so a wrapper or keyword in front
    (``env``, ``sudo``, ``time``, ``if``, ``!``) does not hide it.
    """
    stack: list[tuple[str | None, bool]] = []
    here_: str | None = cwd
    tick = chain = False  # chain: here_ holds only while the commands are joined by &&
    segments = _segments(command)
    for n, (ops, words) in enumerate(segments):
        if n and _REDIRECT.fullmatch(ops):
            continue  # read with the command before it
        fresh, sep = n == 0, ""
        for op in re.findall(r"&>|>&|&&|\|\||[^&| ]|[&|]", ops):
            if op == "(" or (op == "`" and not tick):
                stack.append((here_, chain))
                fresh, chain = True, False  # first in a subshell
            elif op in ")`":
                here_, chain = stack.pop() if stack else (here_, chain)
            elif not _REDIRECT.fullmatch(op):  # a redirection joins nothing
                sep = op
                if chain and op != "&&":
                    here_, chain = None, False
            tick ^= op == "`"
        fresh |= sep in (";", "\n", "&")
        j = n + 1
        while j < len(segments) and _REDIRECT.fullmatch(segments[j][0]):
            if words[-1:] and words[-1].isdigit():
                words.pop()  # the 2 of 2>/dev/null is a stream, not an argument
            words += segments[j][1][1:]  # the first word is the redirect's file
            j += 1
        env = []
        while words and _ASSIGN.match(words[0]):
            env.append(words.pop(0))
        if not words:
            continue
        moves, keyword, target = _folder_change(words)
        if moves:
            after = re.sub(r"[()` ]", "", segments[j][0]) if j < len(segments) else ""
            piped = after[:1] in ("&", "|") and after[:2] not in ("&&", "||")  # runs apart
            if keyword or piped or target is None or not (fresh or sep == "&&"):
                here_, chain = None, False
            else:
                here_, chain = _move(here_, target), chain or not fresh
            continue
        at = next((i for i, w in enumerate(words) if _GIT.match(w) or _GIT_DASHED.match(w)), None)
        if at is None:
            continue
        env += [w for w in words[:at] if _ASSIGN.match(w)]  # env A=b git, sudo A=b git
        here = None if _wrapper_moves(words[:at]) else here_
        git = words[at]
        plain = _CHDIR_PREFIX | _CHDIR_IF
        direct = all(w.lower() in plain or _ASSIGN.match(w) for w in words[:at])
        if _GIT_DASHED.match(git):
            words = [git, _Word("commit"), *words[at + 1 :]]
        else:
            words = words[at:]
        options, i = [], 1
        while i < len(words) and words[i].startswith("-"):
            option, eq, value = words[i].partition("=")
            if words[i].startswith("-C") and len(words[i]) > 2:
                option, eq, value = "-C", "", words[i][2:]  # -Cdir: git takes it attached
            elif option in _GLOBAL_VALUED and not eq:
                i += 1
                value = words[i] if i < len(words) else ""
            if option == "-C":
                here = _move(here, value)
            options.append(option)
            i += 1
        yield _Call(n > 0, here, env, options, words[i:], git, direct)


# Subcommands whose arguments run nothing. Not the ones that take a command or a program
# (submodule foreach, rebase -x, bisect run, grep -O, push --receive-pack), nor an alias.
_INERT = {"add", "blame", "branch", "checkout", "commit", "describe", "diff", "log", "ls-files",
          "merge", "mv", "notes", "reflog", "reset", "restore", "rev-list", "rev-parse", "rm",
          "shortlog", "show", "stash", "status", "switch", "tag"}  # fmt: skip
# What can make the shell end a string or a comment where the parser does not: comments,
# expansions, here-docs, CR LF continuations, PowerShell's escapes, here-strings, --% and
# curly quotes.
_UNSURE = {
    "Bash": re.compile(r"[#$`]|<<|\\\r"),
    "PowerShell": re.compile(r"[#$`@]|[-]%|[^\x00-\x7f]"),
}


def _unplaced(text: str, calls: Sequence[_Call], sure: bool) -> str:
    """``text`` with what the parser placed made ``;``: the word git of each commit; if the
    parser is ``sure`` where strings end, also each call whose arguments are only text (a
    message, a --grep)."""
    spans = []
    for call in calls:
        inert = sure and call.direct and call.args[:1] and call.args[0] in _INERT
        # git -c {a=b,commit} log is a commit.
        inert = inert and "{" not in text[call.git.end : call.args[0].begin]
        # A path to git with a substitution in it can hold a commit of its own.
        if (inert or call.args[:1] == ["commit"]) and not re.search(
            r"[$<]\(|`", text[call.git.begin : call.git.end]
        ):
            spans.append((call.git.begin, call.git.end))
        if inert:
            spans.append((call.args[0].begin, max(word.end for word in call.args)))
    out, at = [], 0
    for begin, end in sorted(spans):
        begin = max(begin, at)
        if end > begin:
            out += [text[at:begin], ";" * (end - begin)]
            at = end
    return "".join([*out, text[at:]])


# ---------------------------------------------------------------- commits the parser misses
class _Hidden(NamedTuple):
    """A ``git commit`` spelled in text the parser does not run as one."""

    starts: bool  # it stands where a command can start, so it is no mere mention
    folders: list[set[str]]  # the ways to read the folder of each -C
    unknown: bool  # it runs in a folder or repository that cannot be told
    span: tuple[int, int]  # where its word git is
    each: bool = False  # a git submodule foreach: it runs in every submodule
    by_path: bool = False  # it may name a path


_REACH = 2000  # how much is read after a git word; options that go on past it count as a commit
_REACH_BACK = 400
_MAX_GIT_WORDS = 500  # past it the rest is not read, which counts as a commit
_MAX_COMMITS = 50  # commits of a line whose arguments are read past a backtick
_Q = r"""["'\\]*"""  # quotes and escapes inside a word: g''it, c\ommit
# Also $(which git 2>/dev/null | head -1), `which git` and PowerShell's
# (gcm git -ErrorAction Stop)[0].Source, up to their end.
_FINDER = r"(?:[ \t]+(?:\d?>&?[ \t]*[^\s;&|()<>`]+|-\w+(?:[ \t]+(?!commit\b)\w+)?)){0,4}"
_GIT_WORD = re.compile(
    rf"(?<![\w.-])(?i:g{_Q}i{_Q}t(?:{_Q}\.exe)?){_Q}"
    rf"(?:{_FINDER}[ \t]*(?:\|[^\n;&|()`]*+){{0,4}}[)`](?:\[\d+\])?(?:\.\w+)?{_Q}){{0,4}}"
    r"(?=[ \t<>&-])"
)
# git "$@", git -c a=b "$@", and a git with no word after it, whose arguments xargs may give.
_GIT_ARGS = re.compile(
    r"(?i)(?<![\w.-])git(?:\.exe)?[ \t]+"
    r"(?:-\S+[ \t]+(?:(?!\$\{?[@*])[^\s-]\S*[ \t]+)?){0,8}\$\{?[@*]"
)
_GIT_LAST = re.compile(r"(?i)(?<![\w.-])git(?:\.exe)?[ \t]*(?:\d*[<>]|#|$)")
# A redirection, or a word: quotes, substitutions and escapes are taken whole. The parts
# exclude each other, so a text that does not close them is not tried in many ways.
_PIECE = (
    r"""(?:"(?:\\.|\$\([^()]*\)|\$(?!\([^()]*\))|[^"\\$])*"|'[^']*'"""
    r"""|\$\([^()]*\)|`[^`]*`|\\.|[^\s"'\\;&|()<>`])"""
)
_WORD = rf"(\d*(?:[<>]+&?|&>+)[ \t]*)?({_PIECE}+)"
_TOKEN = re.compile(r"[ \t]*" + _WORD)
_PS_BLANKS = r"(?:[ \t]|<#.*?#>)*+"  # a block comment is a blank
_PS_TOKEN = re.compile(_PS_BLANKS + _WORD, re.DOTALL)
_PS_GROUP = re.compile(_PS_BLANKS + r"\(", re.DOTALL)
_SIMPLE_SUBSTITUTION = re.compile(r"""\$\([^()"'`\n]*\)""")
_SUBSTITUTION = re.compile(r"\$\([^()]*\)|`[^`]*`")
_QUOTED = re.compile(r"\"[^\"]*\"|'[^']*'")
# git -c user.name=$'O\'Neil; CI' commit, in a line whose quotes do not pair up: the ; may be
# in a string. Up to the next git, which is looked at by itself.
_SPLIT_COMMIT = re.compile(
    r"""(?i)git(?:\.exe)?["']?[ \t]+-(?:(?!git[ \t])[^\n;&|"'])*+["'](?:(?!git[ \t])[^\n;&|])*+"""
    r"""[;&|](?:(?!git[ \t])[^\n])*[ \t]commit(?![\w-])"""
)
_OPTION_TEXT = r"(?:[ \t]+-|[ \t]*(?:\d*[<>]|&>))(?:[^\n;&|]|>&|&>)*"
_LOOSE = re.compile(rf"(?:{_OPTION_TEXT}?)?[ \t]+commit(?![\w-])|-commit(?:\.exe)?(?![\w.-])")
_LOOSE_OPEN = re.compile(rf"{_OPTION_TEXT}\Z")
_MOVING = ("--git-dir", "--work-tree", "--namespace")
_VAGUE = re.compile(r"[$%`*?\[]")  # a folder the shell works out
# What runs the quoted text after it (bash -c '..'), but not grep -c '..'.
_RUNS_TEXT = re.compile(
    r"(?i)[-/]\w*c|-c\w*|-x|--exec|--command|eval|iex|invoke-expression|foreach|trap|watch"
)
# What may run a string it gets another way (bash <<< '..', echo '..' | sh).
_SHELL = re.compile(
    r"(?i)\b(?:(?:ba|da|z|k|a)?sh|pwsh|powershell|cmd|wsl|eval|iex|invoke-expression|xargs)\b"
)
_SEARCH_TOOL = re.compile(r"(?i)(?:\S*[\\/])?(?:[efz]?grep|rg|ag)(?:\.exe)?\s")
_WRAPPERS = {"chronic", "cmd", "coproc", "doas", "env", "eval", "exec", "find", "ionice", "nice",
             "nohup", "parallel", "setsid", "stdbuf", "strace", "sudo", "timeout", "watch",
             "xargs"}  # fmt: skip


def _ways(raw: str) -> set[str]:
    """A word as bash reads it, and with its backslashes as a Windows path's."""
    ways = {re.sub(r"[\"']", "", raw).replace("\\", "/")}
    try:
        ways.add("".join(shlex.split(raw)))
    except ValueError:
        pass  # a quote that is not closed: the first reading stands
    return ways


# Braces and globs, which the shell expands, and a NUL, which ends a $'..' string early.
_DARK = re.compile(r"[*?\[{\0]")
_DARK_WORD = re.compile(r"(?<![^\s;&|()<>`])[^\s;&|()<>`*?\[{\0]*[*?\[{\0][^\s;&|()<>`]*")
_DARK_PART = re.compile(r"\{[^{},]*\.\.[^{},]*\}|\[[^\]]*\]|[*?{},\[]|[^*?{},\[]+")
_DARK_AS = {"*": ".*", "?": ".", "{": "(?:", ",": "|", "}": ")", "[": r"\["}
_RANGE = r"(?:.|-?\d+)"  # {a..z} gives single characters, {1..5} numbers
_DARK_SUB = "?"  # a subcommand that may be commit


def _may_be(raw: str, name: str) -> bool:
    """Whether braces and globs may make the word ``raw`` into ``name``. A brace that is not
    closed counts, as does a word too long to try."""
    word = re.sub(_Q, "", raw)
    if not _DARK.search(word):
        return False
    parts = _DARK_PART.findall(word[:200])
    # One long list ({a,b,c,..}.txt) is read in one way only.
    many = len(parts) > 16 and (word.count("{") > 1 or "*" in word)
    if "\0" in word or len(word) > 200 or many:
        return True
    pattern = "".join(
        _DARK_AS.get(p) or (_RANGE if p[0] == "{" else "." if p[0] == "[" else re.escape(p))
        for p in parts
    )
    try:
        return re.fullmatch(pattern, name) is not None
    except re.error:
        return True


# Braces hold the letters they expand to, or a range; ? and [f-h] need none. Not a bare *.
_GIT_LIKE = re.compile(r"[git\0]|\{[^{},]*\.\.|^[^{]*(?:\?|\[[^{\]]+\])[^{]*$")


def _dark_git(raw: str) -> bool:
    """Whether the word ``raw`` may be git: ``gi?``, ``{git,commit}``, but not a bare ``*``."""
    base = raw.lower().rpartition("/")[2]
    return (
        not _ASSIGN.match(raw)
        and _GIT_LIKE.search(base[:200]) is not None
        and (_may_be(base, "git") or _may_be(base, "git.exe"))
    )


def _subcommand(
    tail: str, tool: str, ticked: bool = False
) -> tuple[str | None, list[tuple[str, str]]]:
    """(git's subcommand in ``tail``, the text after the word git; None where that is not
    plain, _DARK_SUB where the shell may make it commit; the global options before it that
    move git, with their value as written). ``ticked``: git itself is between backticks, so
    the next one ends the command and starts no substitution."""
    options: list[tuple[str, str]] = []
    token = _PS_TOKEN if tool == "PowerShell" else _TOKEN
    pos, valued, plain, dark = 0, "", True, False
    while m := token.match(tail, pos):
        pos = m.end()
        raw = m[2]
        if m[1]:
            continue  # a redirection and its file
        plain &= not re.search(r"[(`]", _SIMPLE_SUBSTITUTION.sub("", raw))
        word = re.sub(_Q, "", raw)
        if valued or word.startswith("-"):
            # {a,b} is several words: what follows may be an option's value, not a subcommand.
            bare = _EXPANSION.sub("", _QUOTED.sub("", raw))  # ${ROOT}/.. is no brace list
            dark |= "{" in bare and ("," in bare or ".." in bare)
        if valued:
            options.append((valued, raw))
            valued = ""
            continue
        name, eq, _ = word.partition("=")
        if word == "commit":
            return word, options
        if not word.startswith("-"):
            # com$(..)mit, `echo commit`, $(..$(..)..); PowerShell's @('commit').
            runs = "$(" in raw or ("`" in raw and not ticked)
            runs |= raw[-1] == "$" and tail[pos : pos + 1] == "("
            runs |= tool == "PowerShell" and tail.startswith("@(", m.start(2))
            if dark or runs or _may_be(raw, "commit"):
                return _DARK_SUB, options
            ends = tail[pos : pos + 1] not in ("'", '"', "`", "(", "\\")
            return (raw if plain and ends and re.fullmatch("[a-z][a-z-]*", raw) else None), options
        if word.startswith("-C") and len(word) > 2:
            options.append(("-C", re.sub(rf"^({_Q})-{_Q}C", r"\1", raw)))  # -Cdir
        elif name in _MOVING and eq:
            options.append((name, raw))
        elif name in _GLOBAL_VALUED and not eq:
            valued = name
    # git ('commit'): PowerShell runs the group for the word.
    dark |= tool == "PowerShell" and _PS_GROUP.match(tail, pos) is not None
    return _DARK_SUB if dark else None, options


def _starts(before: str) -> tuple[bool | None, bool]:
    """(whether a command can start right after ``before``, None in a string or a comment;
    whether a wrapper that stands there changes folder). ``before``: the last _REACH_BACK
    characters at most."""
    piece = re.split(r"[\n;&|(){}`]", before)[-1]
    if len(piece) == _REACH_BACK:
        return True, False  # what the command starts with is out of reach
    piece = _QUOTED.sub(lambda m: "_" if len(m[0]) > 2 else "", piece.replace('\\"', "'"))
    if piece[-1:] in ("'", '"') and piece[-2:-1] in ("'", '"'):
        piece = piece[:-1]  # bash -c '"git" ...
    quote = max(piece.rfind("'"), piece.rfind('"'))
    if quote >= 0:
        outer, inner = piece[:quote], piece[quote + 1 :]
        if not outer.strip():
            return True, False  # "git", 'C:\Program Files\Git\cmd\git.exe'
        runs = outer[-1].isspace() and _RUNS_TEXT.fullmatch(outer.split()[-1])
        if runs and not _SEARCH_TOOL.match(outer.lstrip()):
            piece = inner
        elif inner and inner[-1] not in "\\/":
            return None, False  # text: echo "run git commit"
        else:
            piece = outer  # sudo "git"
    words = piece.split()
    if words and not piece[-1].isspace() and words.pop()[-1] not in "\\/":
        return False, False
    starts = True
    for word in words:
        name = re.split(r"[\\/]", word)[-1].lower().removesuffix(".exe")
        if name in _WRAPPERS:
            return starts, _wrapper_moves(words)
        if starts and word.startswith("#"):
            return None, False
        known = name in _CHDIR_PREFIX or name in _CHDIR_IF or "<" in word or ">" in word
        starts &= known or _ASSIGN.match(word) is not None
    return starts, False


# What foreach runs may not be in its own words: a variable (not one of those git sets for it,
# unless the line sets it too) or a substitution, and quotes in quotes, which may go on past the
# end read here. Nor is it when it runs a shell, which reads its input.
_EACH_NAMES = ("name", "sm_path", "displaypath", "sha1", "toplevel", "path")
_EACH = rf"(?:{'|'.join(_EACH_NAMES)})\b"
_ELSEWHERE = re.compile(rf"""\$(?!\{{?{_EACH})|`|\\['"]|"'"|'"'""")
_EACH_USED = re.compile(rf"(?i)\$\{{?{_EACH}")
_EACH_NAME = re.compile(rf"(?<![\w$-])(?<!\$\{{){_EACH}")
_EACH_SET = re.compile(rf"(?i){_EACH_NAME.pattern}|\$\{{?{_EACH}\}}?\s*(?:[-+*/%?:]*=|in\b)")


def _each_repository(tail: str, named: bool = False) -> tuple[str, bool | None]:
    """``foreach`` if ``tail``, the text after a word git, is a ``submodule foreach``,
    ``for-each-repo`` if it is that (both run what follows in other repositories), else "";
    and whether what follows, up to the end of the command, is a commit (None: not known).
    ``named``: the line sets a variable of _EACH_NAMES, which it may use here."""
    masked = _QUOTED.sub(lambda q: re.sub(r"[\n;&|]", " ", q[0]), tail)
    end = re.search(r"[\n;&|]", masked)
    own = re.sub(_Q, "", masked[: end.start()] if end else masked)
    if not _DARK.search(own) and "submodule" not in own and "for-each-repo" not in own:
        return "", False
    cut = end is None and len(tail) >= _REACH  # what follows is not read
    words: list[str] = []
    for word in re.split(r"[\s()`$=]+", own):
        # {submodule,foreach,git,commit} is several words, in this order.
        words += [word, *re.split("[{},]+", word)] if "{" in word else [word]

    may_be = lru_cache(maxsize=None)(_may_be)  # the same words come again and again

    def find(name: str, at: int = 0) -> int:
        return next((i for i, w in enumerate(words[at:], at) if name in w or may_be(w, name)), -1)

    def commits(at: int) -> bool:
        return cut or any(w in ("commit", "git-commit") or may_be(w, "commit") for w in words[at:])

    kind, other = "foreach", find("for-each-repo")
    # A cut {word may be either: the one whose repositories are not known goes first.
    if "for-each-repo" in own and commits(other):
        return "for-each-repo", True
    if (at := find("submodule")) >= 0 and ((at := find(kind, at)) >= 0 or cut):
        raw = tail[: end.start()] if end else tail
        raw = raw[max(raw.find(kind), 0) :]
        body = own[max(own.find(kind), 0) :]
        unclear = _ELSEWHERE.search(raw) or (named and "$" in raw) or _SHELL.search(body)
        return kind, commits(at) or (None if unclear else False)
    return ("for-each-repo", commits(other)) if other >= 0 else ("", False)


def _hidden_commits(text: str, tool: str = "Bash") -> list[_Hidden]:
    """Every ``git [options] commit`` that ``text`` spells, quoted or not: ``bash -c '..'``,
    ``"$(..)"``, or what a comment's apostrophe makes the parser take for a string. ``text``
    is without what the parser placed (:func:`_unplaced`).

    Also a git command that may be a commit once the shell has expanded its braces and globs
    or run its group or substitution. Not in a string or a comment, unless a shell that may
    run it is named; nor where git itself is a glob too (ls g* c*), unless a command can
    start there."""
    found: list[_Hidden] = []
    submodules: list[_Hidden] = []
    by_path = False
    plain = re.sub(_Q, "", text)
    repositories = "for-each-repo" in plain
    named = _EACH_USED.search(plain) is not None and (
        _EACH_SET.search(plain) is not None
        or _sets(plain, _EACH_NAME, [n.upper() for n in _EACH_NAMES], tool)
    )
    darks = (m for m in _DARK_WORD.finditer(text) if _dark_git(m[0]))
    for i, m in enumerate(chain(_GIT_WORD.finditer(text), darks)):
        if i == _MAX_GIT_WORDS:
            found.append(_Hidden(True, [], False, (0, 0), by_path=True))
            break
        tail = text[m.end() : m.end() + _REACH]
        dashed = tail[:1] == "-"  # git-commit
        ticked = "`" in tail and text.count("`", 0, m.start()) % 2 == 1
        sub, options = (None, []) if dashed else _subcommand(tail, tool, ticked)
        begin = m.start()
        if m.re is _DARK_WORD:
            begin += len(m[0]) - len(m[0].lstrip("'\""))
            if "{" in m[0] and _may_be(m[0], "commit"):
                sub = _DARK_SUB  # {git,commit,-m,x}
        if sub in (None, "submodule", "for-each-repo", _DARK_SUB):
            each, commits = _each_repository(m[0] * (m.re is _DARK_WORD) + tail, named)
            # The repositories of for-each-repo are named in the config: not known.
            unknown = each == "for-each-repo"
            if each and (commits or (commits is None and not unknown)):
                starts, moves = _starts(text[max(0, begin - _REACH_BACK) : begin])
                folders = [_ways(raw) for name, raw in options if name == "-C"]
                unknown |= moves or any(
                    n in _MOVING or (n == "-C" and _VAGUE.search(raw)) for n, raw in options
                )
                (found if commits and unknown else submodules).append(
                    _Hidden(bool(starts and commits), folders, unknown, m.span(), True)
                )
        if sub not in (None, "commit", _DARK_SUB):
            continue  # git log --grep commit
        unknown = far = False
        if sub is None and not dashed:
            # Quotes in quotes: bash -c "git -C \"a b\" commit", '..'\''..'\''..'.
            unquoted = tail.replace('\\"', '"').replace("'\\''", "'")
            if unquoted != tail:
                sub, options = _subcommand(unquoted, tool, ticked)
        dark = sub == _DARK_SUB
        if sub != "commit":
            options = options if dark else []
            masked = _QUOTED.sub(lambda q: re.sub(r"[\s;&|]", "_", q[0]), tail)
            inside = tail
            for _ in range(8):  # git -C $(cd $(dirname $0) && pwd) commit, from the inside out
                inside = _SUBSTITUTION.sub("_", inside)
            bare = [re.sub(r"[\"']", "", t) for t in (tail, masked, inside)]
            loose = [_LOOSE.match(t.replace("\\", s)) for t in bare for s in ("", "/")]
            hits = [hit[0] for hit in loose if hit]
            if len(tail) == _REACH and not hits:
                hits = [t for t in bare if _LOOSE_OPEN.match(t)]
                far = bool(hits)  # submodule foreach may follow, or for-each-repo
            if not hits and not dark:
                continue
            dark &= not hits
            unknown = far and repositories
            unknown |= any(o in hit for hit in hits for o in ("-C", *_MOVING))
        folders = [_ways(raw) for name, raw in options if name == "-C"]
        unknown |= any(n in _MOVING or (n == "-C" and _VAGUE.search(raw)) for n, raw in options)
        starts, moves = _starts(text[max(0, begin - _REACH_BACK) : begin])
        if dark and not starts:
            globs = m.re is _DARK_WORD and "}" not in m[0]
            # "git (the tool)" opens with git; "git" (..) is git in quotes.
            opens = text[max(0, begin - 1) : begin] in ("'", '"') and m[0][-1] not in "'\""
            if globs or ((starts is None or opens) and not _SHELL.search(text)):
                continue
        # One that names a path is enough, so the others are not read. {git,commit,-m,x,f}:
        listed = m.re is _DARK_WORD and "{" in m[0]
        by_path = by_path or listed or len(found) >= _MAX_COMMITS
        by_path = by_path or _takes(text, begin, m.end(), tool, hidden=True)[1]
        found.append(_Hidden(bool(starts), folders, unknown or moves, m.span(), far, by_path))
    return found + submodules if found else []  # foreach "$x" alone names no commit


# ---------------------------------------------------------------- git
# The folders of this hook run: the session's cwd, then those a commit check reads. No git from
# any of them is started, whichever one git runs in.
_FOLDERS: ContextVar[tuple[str, ...]] = ContextVar("_FOLDERS", default=())


def _holds_home(path: Path) -> bool:
    """Whether ``path`` is the home folder, one above it, or a file system's root: programs
    are installed below these (~/.local/bin, scoop), so they are not taken for a project."""
    return path == path.parent or Path(os.path.realpath(os.path.expanduser("~"))).is_relative_to(
        path
    )


def _checkouts(folder: str) -> list[str]:
    """The checkout ``folder`` is in, and the ones around it (a submodule, a linked worktree,
    a clone inside a project). Empty outside one."""
    found: list[str] = []
    inner = True  # until the first .git folder: only a .git file leads further out
    here = Path(os.path.realpath(folder))
    for path in (here, *here.parents):
        if os.path.lexists(path / ".git") and (inner or not _holds_home(path)):
            found.append(str(path))
            inner &= (path / ".git").is_file()
    return found


def _git_roots(projects: Sequence[str], folders: Sequence[str]) -> list[str]:
    """Where no git may come from: the checkouts of all of these, and each project itself (it
    need not be a repository). Not each folder: a command may well ``cd /usr``."""
    roots = [r for f in (*projects, *folders) for r in _checkouts(f)]
    own = [Path(os.path.realpath(p)) for p in projects]
    return list(dict.fromkeys(roots + [str(p) for p in own if not _holds_home(p)]))


@lru_cache(maxsize=64)
def _git_program(
    projects: tuple[str, ...], folders: tuple[str, ...], path: str
) -> tuple[str, str] | None:
    """(git's absolute path, PATH) from the absolute entries of ``path`` outside
    :func:`_git_roots`. A bare name would be looked up in the current directory first on
    Windows, and node_modules/.bin on PATH is the repository's, so either could run its git."""
    safe = _safe_path(path, _git_roots(projects, folders))
    name = "git.exe" if os.name == "nt" else "git"  # not a git.bat, which cmd.exe would parse
    for entry in safe.split(os.pathsep) if safe else []:
        found = _runnable(os.path.join(entry, name))
        if found is not None:
            return found, safe
    return None


def _fs_name(raw: bytes) -> str:
    """A file name as git gives it, which need not be UTF-8, as the ``os`` functions take it."""
    try:
        return os.fsdecode(raw)
    except UnicodeDecodeError:  # Windows, which has no such names: no file is found, so it denies
        return raw.decode("utf-8", "replace")


def _git(
    cwd: str,
    *args: str,
    ok: tuple[int, ...] = (0,),
    config: Sequence[str] = (),
    names: bool = False,
    limit: int | None = None,
) -> str:
    """Run git in ``cwd`` with the repository's programs off. Raises GitError on failure, or
    past ``limit`` bytes of output (MAX_DIFF_BYTES).
    ``names``: the output is file names (:func:`_fs_name`).

    A worktree diff also runs the filter commands config names: see :func:`_filters_off`."""
    session, *folders = _FOLDERS.get() or (cwd,)
    # Claude Code names the project: the session's cwd may have left it in an earlier call.
    project = os.environ.get("CLAUDE_PROJECT_DIR") or session
    path = os.environ.get("PATH", "")
    program = _git_program((session, project), (cwd, *folders), path)
    if program is None:
        raise GitError("no git program on PATH outside the repository or project")
    env = {
        **os.environ,
        "PATH": program[1],
        "NODEFAULTCURRENTDIRECTORYINEXEPATH": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        # A partial clone fetches a missing object through programs its config names
        # (uploadpack, core.sshCommand). No fetch, and for git before 2.45 no transport.
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "none",
        "LC_ALL": "C",  # _toplevel reads an error message
    }
    pins = PINS if args[0] in _PINNED else ()
    with tempfile.TemporaryFile() as out:
        try:
            done = subprocess.run(  # noqa: S603 - argument list, absolute program, no shell
                [program[0], "-C", cwd, *SAFE, *pins, *config, *args],
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.PIPE,
                timeout=GIT_TIMEOUT,
                env=env,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise GitError(f"git {args[0]} failed: {type(exc).__name__}") from exc
        if done.returncode not in ok:
            detail = done.stderr.decode("utf-8", "replace").strip()
            last = (detail.splitlines()[-1:] or [""])[0][:200]
            message = f"git {args[0]} exited {done.returncode}: {last}"
            raise GitError(message, done.returncode, detail)
        if out.tell() > (limit := limit or MAX_DIFF_BYTES):
            raise GitError(f"git {args[0]} output is over {limit} bytes")
        out.seek(0)
        return _fs_name(out.read()) if names else out.read().decode("utf-8", "replace")


def _top(cwd: str) -> str:
    """The top folder of the worktree ``cwd`` is in. Raises GitError when there is none."""
    top = _git(cwd, "rev-parse", "--show-toplevel", names=True).removesuffix("\n")
    if not top:
        raise GitError("git rev-parse found no worktree")
    return top


# What git lfs install writes (--skip-smudge adds --skip, which leaves clean as it is).
_LFS_CLEAN = {
    "filter.lfs.clean": ("git-lfs clean -- %f",),
    "filter.lfs.process": ("git-lfs filter-process", "git-lfs filter-process --skip"),
    "filter.lfs.required": ("true",),
}
# A command line that can change which filter the commit runs, its quotes and escapes
# removed: -c filter.lfs.clean=, git config, --config-env, GIT_CONFIG_*, --attr-source, -c $x.
_SETS_FILTER = re.compile(r"(?i)filter|lfs\.|lfs\s+un|include|attr|GIT_CONFIG|-c\s*(?:(?!-c)\S)*\$")


def _filters_off(cwd: str) -> tuple[list[str], bool]:
    """(git options that switch every configured filter off, whether Git LFS is set up as
    ``git lfs install`` does).

    Git diff runs filter.<name>.clean/process on a changed file, and the config that names
    them can be the repository's. So a filtered file (git-crypt, nbstripout) is read as it is
    on disk.

    shortcut: a filter configured between the listing and the diff is not switched off."""
    _top(cwd)  # a clear error outside a repository, where git diff prints its usage
    config: list[str] = []
    last: dict[str, str] = {}
    for entry in _git(cwd, "config", "-z", "--get-regexp", r"^filter\.", ok=(0, 1)).split("\0"):
        key, _, value = entry.partition("\n")
        if key:
            last[key] = value
    for name in dict.fromkeys(key[len("filter.") : key.rindex(".")] for key in last):
        # -c splits at the first =. Beyond ASCII the option may reach git as other bytes than
        # the config holds (not UTF-8, another locale), and would then name another filter.
        if "=" in name or not name.isascii():
            raise GitError(f"the filter name {name[:80]!r} cannot be switched off")
        for setting in ("clean=", "process=", "required=false"):
            config += ["-c", f"filter.{name}.{setting}"]
    return config, all(last.get(key) in values for key, values in _LFS_CLEAN.items())


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")
_C_ESCAPE = re.compile(rb"\\([0-7]{3}|.)", re.DOTALL)
_C_CHAR = dict(zip(b"abtnvfr", b"\a\b\t\n\v\f\r", strict=True))


def _file_name(header: str) -> str:
    """The file a ``+++`` line names, without its prefix. Git ends a name that holds a blank
    with a TAB, and puts one that holds special characters in quotes, with C's escapes."""
    raw = header.removesuffix("\t").encode()
    if raw[:1] == b'"':
        raw = _C_ESCAPE.sub(
            lambda m: bytes([int(m[1], 8) if m[1].isdigit() else _C_CHAR.get(m[1][0], m[1][0])]),
            raw[1:-1],
        )
    return _fs_name(raw.removeprefix(b"b/"))


def _added_by_file(diff: str) -> dict[str, dict[int, str]]:
    """The added lines of a unified diff by their 1-based line number in the new file, by
    the file they are added to. Not those of a file with a conflict (``diff --cc``), whose
    lines have no such numbers: see :func:`_unmerged`."""
    files: dict[str, dict[int, str]] = {}
    name, header, number = "", False, 0
    for line in diff.split("\n"):  # git counts lines at \n only
        hunk = _HUNK.match(line)
        if line.startswith("diff --"):
            header = True
        elif header and line.startswith("+++ "):
            name = _file_name(line[4:])
        elif hunk:
            header, number = False, int(hunk[1])
        elif not header and line.startswith("+"):
            files.setdefault(name, {})[number] = line[1:]
            number += 1
        elif not header and line.startswith(" "):
            number += 1
    return files


# An added line that is bare base64, as in the body of a PEM key (indented, in YAML): alone it
# matches no rule.
_BARE_BASE64 = re.compile(r"^(\s*)[A-Za-z0-9+/=]{40,}\s*$")
# Of a file too large to scan whole, whose base64 is all indented (a .resx or YAML with an image
# in it), this many characters around the changed base64 are scanned: a key is far shorter.
_KEY_REACH = 128 * 1024
_MAX_PART_BYTES = 64 * 1024 * 1024  # of a file read for that


def _whole_file_hits(cwd: str, diff: str, staged: bool) -> Iterator[tuple[str, str]]:
    """(file, kind) of each live credential in the whole new content of a changed file that
    touches an added line. A key whose body is replaced keeps its BEGIN and END lines, so the
    added lines alone hold bare base64 that no rule matches. Read only for a file with a
    bare base64 line added; from the index (``git show :0:path``) or, for ``staged=False``,
    the worktree. Raises GitError past MAX_DIFF_BYTES in all, of which a large file whose
    base64 is indented counts only the part around the change."""
    total, top = 0, ""
    for name, lines in _added_by_file(diff).items():
        base64 = {
            n: m[1] for n, t in lines.items() if (m := _BARE_BASE64.match(t.replace("\0", "")))
        }
        if not base64:
            continue
        limit = _MAX_PART_BYTES if all(base64.values()) else MAX_DIFF_BYTES
        if staged:
            text = _git(cwd, "show", f":0:{name}", limit=limit)  # read from the top of the repo
        else:
            top = top or _top(cwd)
            path = _worktree_path(top, name)
            if path.is_symlink():
                continue
            if not path.is_file():
                raise GitError(f"a changed file cannot be read: {_shown(name)}")
            if path.stat().st_size > limit:
                raise GitError(f"changed files are over {limit} bytes")
            text = path.read_bytes().decode("utf-8", "replace")
        before = 0  # lines left out in front
        if limit > MAX_DIFF_BYTES < total + len(text):
            ends = list(accumulate(len(line) + 1 for line in text.split("\n")))
            begin = max(ends[min(min(base64), len(ends)) - 1] - _KEY_REACH, 0)
            before = text.count("\n", 0, begin)
            text = text[begin : ends[min(max(base64), len(ends)) - 1] + _KEY_REACH]
        total += len(text)
        if total > MAX_DIFF_BYTES:
            raise GitError(f"changed files are over {MAX_DIFF_BYTES} bytes")
        for kind, first, last in _live_spans(text):
            if any(first <= n - before <= last for n in lines):
                yield name, kind


def _worktree_path(top: str, name: str) -> Path:
    path = os.path.join(top, name)
    if os.name == "nt":  # the prefix keeps a long name, and one that ends in a dot or a blank
        path = os.path.normpath(path)
        if path.startswith("\\\\"):  # \\server\share is \\?\UNC\server\share
            path = path if path.startswith("\\\\?\\") else "\\\\?\\UNC" + path[1:]
        else:
            path = "\\\\?\\" + path
    return Path(path)


def _shown(name: str) -> str:
    """``name`` for a message, any bytes that are not UTF-8 escaped, so that it can be printed."""
    return name.encode("utf-8", "backslashreplace").decode()


def _untracked(cwd: str) -> Iterator[tuple[str, list[str]]]:
    """The repository's untracked, not ignored files, whole. From the top folder: ls-files
    lists only below the one it runs in, but ``git add -A`` in a subfolder stages them all."""
    top = _top(cwd)
    names = _git(top, "ls-files", "--others", "--exclude-standard", "-z", names=True)
    return _whole_files(top, names)


# What git diff prints for a file with a conflict, in place of a plain diff.
_CONFLICT = re.compile(r"^(?:diff --cc |\* Unmerged path )", re.MULTILINE)


def _unmerged(cwd: str, config: list[str], paths: Sequence[str]) -> Iterator[tuple[str, list[str]]]:
    """The files with a conflict, whole: git shows no plain diff of them, and nothing of one
    that a side deleted."""
    args = ("diff", *DIFF, "--name-only", "--diff-filter=U", "-z", *paths)
    return _whole_files(_top(cwd), _git(cwd, *args, config=config, names=True), deleted=True)


def _whole_files(top: str, names: str, deleted: bool = False) -> Iterator[tuple[str, list[str]]]:
    """The lines of each file in the NUL-separated ``names``, within the same MAX_DIFF_BYTES
    budget. One that cannot be read or does not fit raises at the end, after the others; so
    does one that is not there, unless it may be ``deleted``."""
    total = 0
    failed: Exception | None = None
    for name in names.split("\0"):
        path = _worktree_path(top, name)
        try:
            if not name or not path.is_file() or path.is_symlink():
                if not os.path.lexists(path) and (not deleted or "\ufffd" in name):
                    failed = GitError(f"a listed file cannot be found: {_shown(name)}")
                continue
            size = path.stat().st_size
            if total + size > MAX_DIFF_BYTES:
                failed = GitError(f"files to read whole are over {MAX_DIFF_BYTES} bytes")
                continue
            total += size
            lines = path.read_bytes().decode("utf-8", "replace").splitlines()
        except OSError as exc:
            failed = exc
            continue
        yield name, lines
    if failed is not None:
        raise failed


# Variables that move git to another repository or index, set anywhere in the line.
_MOVED_NAMES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)
_MOVED = rf"(?:{'|'.join(_MOVED_NAMES)})\b"
_INDEXED = r"(?:\[[^\s\]]*\])?"
# Before a commit, any GIT_ name but who and when, which move nothing.
_OVERRIDE = re.compile(r"GIT_(?!(?:AUTHOR|COMMITTER)_(?:NAME|EMAIL|DATE)\Z)")
# VAR=x, VAR[0]=x, export VAR=x, $env:VAR = x, Set-Item Env:VAR. Not SetEnvironmentVariable to
# $null or "", which removes it.
_MOVES_GIT = re.compile(
    rf"\b{_MOVED}{_INDEXED}\s*[+:]?=|Env(?:ironment:)?:[\\/]?(?:\s+(?:-\w+\s+){{0,3}})?{_MOVED}"
    rf"|SetEnvironmentVariable\W{{1,9}}{_MOVED}(?!['\"]?\s*,\s*(?:\$null|''|\"\"|)\s*[,)])",
    re.IGNORECASE,
)
_ENV_KEPT = re.compile(
    r"\b(?:Remove-Item|ri|rm|del|Test-Path)\s+(?:-\w+\s+){0,3}['\"]?Env:[\\/]?\w+", re.IGNORECASE
)
# PowerShell commands that take the name of an Env: item in another word, in any order.
_NEW_ITEM = re.compile(r"(?i)(?<![\w-])(?:New-Item|ni|Rename-Item|rni|ren)(?![\w-])")
_ENV_DRIVE = re.compile(r"(?i)(?<![$\w])(?<!\$\{)Env(?:ironment:)?:")  # not $env:X
_MOVED_WORD = re.compile(rf"(?i)(?<![\w-]){_MOVED}")
# A quoted string, escaped characters taken along: a blank or ; in it separates nothing.
_ONE_WORD = re.compile(r"""\\.|'[^']*'|"(?:\\.|[^"\\])*["]""", re.DOTALL)
# What sets a variable with no = after its name (read X, printf -v X), or exports one. Only where
# a command can start. Not export -n X or declare -p X, and of a for only its own variable.
_SETTER = re.compile(
    r"(?:^|[\n;&|(){}`]|-\w*c[ \t]|![ \t]"
    r"|\b(?:then|do|else|if|elif|while|until|eval|(?:builtin|command|time)(?:[ \t]+-[\w-]*)*+)"
    r"[ \t])[ \t]*"
    r"(?:(?:[A-Za-z_]\w*(?:\[[^\s\]]*\])?\+?=[^\s;&|(){}`]*"
    r"|\d*(?:<<<|<<-?|<>|[<>]&|>>|>\||[<>])[ \t]*[^\s;&|(){}`]+)[ \t]+)*+"
    r"(?:(?:for|select)[ \t]+[^\s;&|]+"
    r"|(?:export(?![ \t]+-[A-Za-z]*[np])"
    r"|(?:declare|typeset|local|readonly)(?![ \t]+-[A-Za-z]*p)"
    r"|read|getopts|mapfile|readarray|let)[ \t][^\n;&|]*|(?:printf[ \t]+-v|wait[ \t]+-)[^\n;&|]*)"
)
# declare -n r=X, after which r=.. sets X.
_NAMEREF = re.compile(r"\b(?:declare|typeset|local)(?=[ \t])([^=]*)")
# ((++X)), ((X|=1)), and exec {X}<f, which gives X the number of a file descriptor. Not
# grep -- X, nor grep X -- f.
_COUNTS_GIT = re.compile(
    rf"(?<![\w$])(?<!\$\{{)(?:(?:\+\+\s*|--|[(,]\s*--\s*){_MOVED}"
    rf"|{_MOVED}{_INDEXED}(?:\s*\+\+|--|\s*--\s*[),]|\s*(?:[-*/%&^|]|<<|>>)=))"
    rf"|(?<!\$)\{{{_MOVED}{_INDEXED}\}}[<>]"
)
_MOVED_NAME = re.compile(rf"(?<![\w$=])(?<!\$\{{){_MOVED}")
# With CDPATH, cd sub may go to another folder's sub. CDPATH= and CDPATH=. turn that off.
_CDPATH = re.compile(rf"\bCDPATH{_INDEXED}[+:]?=(?!\.?(?:[\s;&|)]|$))")
_CDPATH_NAME = re.compile(r"(?<![\w$=])(?<!\$\{)CDPATH\b(?!=)")
# A folder the shell does not look for in CDPATH.
_NO_CDPATH = re.compile(r"/|\.\.?(?:/|$)" + (r"|[A-Za-z]:[\\/]" if os.name == "nt" else ""))
# A name put together with braces, and the = after it: {GIT,X}_DIR=, G{IT_DIR,X}=.
_BRACED = re.compile(r"(?<![\w{},.\[\]$-])([\w,.\[\]-]*\{[\w{},.\[\]-]*)(\+?=)?")
# The value in export X=.., declare -a X=(..), which names no variable.
_VALUE = re.compile(r"(?<!\S)([A-Za-z_]\w*\+?=)(?:\([^()]*\)|\S*)")
_MAX_BRACED = 64  # past it one of them may be any name


def _sets(bare: str, name: re.Pattern[str], names: Sequence[str], tool: str) -> bool:
    """Whether bash code in ``bare`` (no quotes) sets one of ``names``, which ``name`` finds,
    with no ``=`` right after it or with braces in it."""
    if tool == "PowerShell" and not _SHELL.search(bare):
        return False
    setters = []
    pointed = False  # a nameref whose variable is named elsewhere: r=X; declare -n r; r=..
    for m in _SETTER.finditer(bare):
        setter = re.sub(r"(printf[ \t]+-v)", r"\1 ", m[0])  # also printf -vX
        ref = _NAMEREF.search(setter)
        named = ref is not None and re.search(r"-\w*n", ref[1])
        setters.append(setter.replace("=", " ") if named else setter)
        if ref is not None and named:
            words = setter[ref.start(1) :].split()
            pointed |= any(w[0] != "-" and not re.search(r"=\w", w) for w in words)
    if any(name.search(s) for s in setters):
        return True
    if pointed and re.search(rf"(?<![\w$])(?<!\$\{{)(?:{'|'.join(names)})\b", bare):
        return True
    braced = {m[1] for m in _BRACED.finditer(bare) if m[2]}
    # let X=1,Y takes more names after a value.
    setters = [s if re.search(r"\blet\b", s) else _VALUE.sub(r"\1", s) for s in setters]
    braced |= {m[1] for s in setters for m in _BRACED.finditer(s)}
    spelled = {_balanced(word).upper() for word in braced}
    return len(spelled) > _MAX_BRACED or any(_may_be(w, n) for w in spelled for n in names)


def _balanced(word: str) -> str:
    """``word`` with the braces it lacks, as it was cut at an =: {GIT_{DIR,X}=a,Y=b}."""
    missing = depth = 0
    for brace in re.findall("[{}]", word):
        depth += 1 if brace == "{" else -1
        if depth < 0:
            missing, depth = missing + 1, 0
    return "{" * missing + word + "}" * depth


def _one_word(text: str) -> str:
    """``text`` with the blanks and separators in its quoted strings made ``_``."""
    return _ONE_WORD.sub(
        lambda m: re.sub(r"[\s;&|(){}`]", "_", m[0]) if m[0][0] != "\\" else m[0], text
    )


def _names_env_item(text: str) -> bool:
    """Whether a PowerShell command in ``text`` makes or renames an Env: item to a name of
    _MOVED_NAMES: ni Env: -Value x -Name GIT_DIR, Rename-Item Env:X GIT_DIR. Also where a
    variable, a splat or a pipe gives it the name or the drive that the line spells elsewhere."""
    text = "\n" + _bare(f"{text}\n{_one_word(text)}")
    if not _ENV_DRIVE.search(text) or not _MOVED_WORD.search(text):
        return False
    pieces = re.split(r"(\|\s*|[\n;])", text)
    for before, piece in zip(pieces[1::2], pieces[2::2], strict=True):
        if (item := _NEW_ITEM.search(piece)) is None:
            continue
        drive, name = _ENV_DRIVE.search(piece), _MOVED_WORD.search(piece)
        piped = before[0] == "|" and not piece[: item.start()].strip()
        if (drive and name) or piped or re.search(r"(?<!\S)@\w", piece):
            return True
        if (drive or name) and re.search(r"[$(]", piece):
            return True
    return False


# ---------------------------------------------------------------- text a line only quotes
# One token of a bash line outside double quotes, and one inside them. What neither reads (a
# backtick, >(cmd), f(), $((1)), a blank bash does not split at) ends the reading.
_LEX = re.compile(
    r"(?P<lit>'[^']*'|\$'(?:\\.|[^'\\])*+')|(?P<quote>\$?\")"
    r"|(?P<word>\\.|\$\{[^\s{}'\"\\`$()]*\}|\$(?![({\['\"])|[^\s;&|()<>`'\"\\$#]+"
    r"|(?<=[^\s;&|()<>`])\#)|(?P<note>\#[^\n]*)"
    r"|<<(?P<tabs>-?)(?!<)[ \t]*(?P<delim>(?:'[^'\n]*'|\"[^\"\\$`\n]*\"|\\.|[^\s;&|()<>`'\"\\$])++)"
    r"(?=[ \t\n;&|()<>]|\Z)"
    r"|(?P<open>[$<]?\()(?!\(|[ \t]*\))|(?P<close>\))"
    r"|(?P<other>[ \t]+|<<<|&>>?|[<>]&|>>|>\||<>|[<>](?![<(]))|(?P<end>\|[|&]?|&&?|;|\n)",
    re.DOTALL,
)
_LEX_QUOTED = re.compile(
    r"(?P<lit>(?:[^\"\\$`]|\\.)++)|(?P<word>\$\{[^\s{}'\"\\`$()]*\}|\$(?![({\[]))"
    r"|(?P<open>\$\()(?!\()|(?P<quote>\")",
    re.DOTALL,
)
# An array subscript (a[..]=, or [..]= in a=(..)) with more in it than plain characters and
# quoted text: bash reads it as one piece, in which # and << mean nothing.
_SUBSCRIPT = re.compile(
    r"([A-Za-z_]\w*)?\["
    r"(?!(?:[^\s;&|()<>`'\"\\#\[\]]|'[^'\n]*'|\"[^\"\\$`\n]*\")*+\])"
)
# Commands whose arguments and input run nothing: git ones, whose text goes into git, and ones
# that print or send it. Only plain options: {a,b} or $x may be several words.
_QUOTES_ONLY = re.compile(
    r"[ \t]*(?:(?:[!{]|if|then|elif|else|do|while|until|time)[ \t]+|[A-Za-z_]\w*=\S*[ \t]+)*"
    r"(?:(?P<git>(?:[\w./:~+-]*/)?git(?:\.exe)?"
    r"(?:[ \t]+(?:-[cC][ \t]+[\w./:=,~+@%-]+|--no-pager|--[\w-]+=[\w./:=,~+@%-]*))*"
    rf"[ \t]+(?:{'|'.join(sorted(_INERT))}))"
    r"|(?P<text>echo|cat|grep|head|tail|wc|printf(?![ \t]+-)|gh[ \t]+(?:pr|issue|release))|(?P<group>\())"
    r"(?=[ \t]|$)"
)
_COMPOUND_END = re.compile(r"[ \t]*(?:\}|fi|done|esac|exec)(?![\w-])")
# A redirection of output that writes no file.
_NO_FILE = re.compile(
    r"(?:>&[ \t]*(?:\d+|-)|(?:&>>?|>&|>>|>\||>)[ \t]*/dev/(?:null|stdout|stderr|tty))"
    r"(?=[ \t\n;&|()<>]|\Z)"
)
# A git command that may print what an earlier one stored (git log, git tag -l, git cat-file).
_PRINTS = re.compile(
    r"(?<![\w.-])git(?:\.exe)?(?![\w.])"
    r"(?!(?:[ \t]+(?:-[cC][ \t]+\S+|--no-pager|--[\w-]+=\S*))*[ \t]+(?:add|branch[ \t]+--show-current"
    r"|diff|fetch|ls-files|merge-base|mv|pull|push|restore|rev-parse|rm|status|symbolic-ref)"
    r"(?:[ \t]|$))"
)
# What can run quoted text later, or give git, echo or another command a new meaning.
_REBINDS = re.compile(
    r"(?<![\w./-])(?:alias|case|coproc|enable|eval|fc|function|hash|history|shopt|source|trap)"
    r"(?![\w./=-])|(?:^|[\n;&|({]|\b(?:then|do|else|if|while|until)[ \t])[ \t]*\.[ \t]"
    r"|\$\{?_(?!\w)|BASH_COMMAND"
)
# What can run a message from the file git keeps it in: a shell, an editor git starts, or a hook
# it is copied to. So also a way to that file: .git, but not a plain other name in it
# (.git/index.lock). And the option that writes git's output to a file (also shortened).
_RUNS_KEPT = re.compile(
    r"(?i)(?<![\w.-])(?:(?:ba|da|z|k|a)?sh|pwsh|powershell|cmd|wsl|iex|invoke-expression|xargs)"
    r"(?:\.exe)?(?![\w./=-])|(?:core|sequence)\.editor|(?:editor|visual)\+?="
    r"|(?:EDIT|MERGE_|SQUASH_)MSG|COMMIT_?E?[*?\[{]|--(?:absolute-)?git-(?:common-)?(?:dir|path)"
    r"|\$\{?SHELL(?!\w)|(?:^|[\n;&|(])[ \t]*\$(?:0|\{0\})(?=[ \t<])"
    r"|(?<![\w*}\])-])\.g?i?t?[*?\[{][^\s;&|]{0,99}/"  # .g*/COMMIT_EDITM*
    r"|(?<![\w-])\.git(?![\w.-])"
    r"(?![\\/]+(?!hooks|logs|COMMIT)[\w.-]+(?:[\\/][\w.-]+)*(?:[\s;&|)]|\Z))"
)
_OUTPUT_FILE = re.compile(r"(?<![\w-])--ou")


class _Simple:
    """A simple command as :func:`_literals` reads it."""

    __slots__ = ("file", "head", "into", "kind", "parent")

    def __init__(self, parent: _Simple | None) -> None:
        self.head = ""  # its start, quoted text and "$x" as _
        self.kind = ""  # the group of _QUOTES_ONLY that head matches
        self.parent = parent  # whose $(..), <(..) or (..) it is in
        self.into: _Simple | None = None  # what its output is piped into
        self.file = False  # whether its output goes to a file

    def add(self, text: str) -> None:
        if len(self.head) < _REACH:
            self.head += text
            if not self.kind and text[-1] in " \t(" and (found := _QUOTES_ONLY.match(self.head)):
                self.kind = found.lastgroup or ""


_RUNS = _Simple(None)  # stands for any command that may run what it is given


def _literals(text: str) -> tuple[str, str] | None:
    """Bash ``text`` with the quoted text and here-doc bodies that nothing runs made ``_``:
    first those that end up in a git command (a commit message), then also those that echo,
    cat or gh take. None unless it can be read to its end with no doubt, and nothing in it may
    run what git has stored or written to a file."""
    stack: list[tuple[_Simple, bool, bool, bool]] = []
    commands = [here := _Simple(None)]
    spans: list[tuple[int, int, _Simple]] = []
    docs: list[tuple[str, bool, bool, _Simple]] = []  # delimiter, <<-, quoted, its command
    pos, quoted, last = 0, False, None
    test = array = False  # in [[ ]], whose patterns bash reads as one piece; in a=( )
    while pos < len(text):
        m = (_LEX_QUOTED if quoted else _LEX).match(text, pos)
        if m is None:
            return None
        previous, last = last, m.lastgroup
        kind, pos = last, m.end()
        if kind == "note" and previous in ("word", "open", "close"):
            return None  # \\ #, $(x)#: no comment, but part of a word
        if docs and (kind in ("open", "close") or (kind == "lit" and "\n" in m[0])):
            return None  # where the here-doc starts depends on the shell's version
        if test and (kind in ("note", "delim") or m[0] == "("):
            return None  # [[ a =~ (b|#c) ]]
        if kind == "word" and not quoted:
            if (part := _SUBSCRIPT.match(text, m.start())) and (array or part[1]):
                return None
            if m[0] == "[[" or (m[0] == "]]" and previous in ("other", "end")):
                test = m[0] == "[["
        if kind == "lit":
            if here.kind:
                spans.append((m.start(), pos, here))
            here.add("_")
        elif kind == "quote":
            quoted = not quoted
            here.add("_")
        elif kind in ("word", "other"):
            here.add("_" if quoted else m[0])
            if kind == "other" and ">" in m[0] and not _NO_FILE.match(text, m.start()):
                if _COMPOUND_END.match(here.head):
                    return None  # { git log; } > f
                here.file = True
        elif kind == "delim":
            name = re.sub(r"['\"]", "", m["delim"])
            if "\\" in name:
                return None
            docs.append((name, bool(m["tabs"]), name != m["delim"], here if here.kind else _RUNS))
            here.add(" ")
        elif kind == "open":
            before_it = text[max(m.start() - 1, 0)]
            if m[0] == "(" and before_it not in "= \t\n;&|(":
                return None  # a pattern of extglob: @(a|#b)
            here.add("_" if quoted or m[0] == "<(" else m[0])
            stack.append((here, quoted, test, array))
            test, array = False, m[0] == "(" and before_it == "="
            # Text in a command that may run it is not quoted text for good.
            commands.append(here := _Simple(here if here.kind else _RUNS))
            quoted = False
        elif kind == "close":
            if not stack:
                return None
            here, quoted, test, array = stack.pop()
            here.add("_")
        elif kind == "end":
            before, here = here, _Simple(here.parent)
            commands.append(here)
            if m[0] in ("|", "|&"):
                if _COMPOUND_END.match(before.head):
                    return None  # { echo x; } | sh
                before.into = here
            if m[0] != "\n":
                continue
            for name, tabs, plain, command in docs:
                start = pos
                while True:
                    end = text.find("\n", pos)
                    line = text[pos : end if end >= 0 else len(text)]
                    if (line.lstrip("\t") if tabs else line) == name:
                        break
                    if end < 0:
                        return None
                    pos = end + 1
                if command.kind and (plain or not re.search(r"[$`\\]", text[start:pos])):
                    spans.append((start, pos, command))
                pos = end + 1 if end >= 0 else len(text)
            docs = []
    if stack or quoted or docs:
        return None
    # Whether the output of each command goes only to commands that print it, and to no file.
    shown: dict[_Simple | None, bool] = {None: True, _RUNS: False}
    for c in reversed(commands):  # what a command is piped into comes after it
        c.add(" ")  # it may end right after its name: | cat
        if c.into is not None and c.into.kind in ("", "group"):
            c.into = _RUNS
        shown[c] = shown[c.into] and not c.file
    for c in commands:  # what it is in, before it
        shown[c] = shown[c] and shown[c.parent]
        if not shown[c] and (_PRINTS.search(c.head) or len(c.head) >= _REACH):
            return None
    # Where the text of each command ends up: "git", "text" or "" (in what may run it).
    ends: dict[_Simple | None, str] = {None: "text", _RUNS: ""}
    for c in reversed(commands):  # what a command is piped into comes after it
        ends[c] = c.kind and _joined(c.kind, ends[c.into])
    for c in commands:  # what it is in, before it
        ends[c] = ends[c] and _joined(ends[c], ends[c.parent])
    git, both = (
        _blanked(
            text,
            [(b, e) for b, e, c in spans if ends[c] in wanted and (shown[c] or ends[c] == "text")],
        )
        for wanted in (("git",), ("git", "text"))
    )
    code = _bare(_all_ways(both, "Bash"))
    return None if _REBINDS.search(code) or _RUNS_KEPT.search(code) else (git, both)


def _joined(one: str, other: str) -> str:
    return other and ("git" if "git" in (one, other) else "text")


def _blanked(text: str, spans: list[tuple[int, int]]) -> str:
    out, at = [], 0
    for begin, end in spans:
        out += [text[at:begin], "_" * (end - begin)]
        at = end
    return "".join([*out, text[at:]])


def _all_ways(text: str, tool: str) -> str:
    return "\n".join([text, *(way for way, _ in _loosened(text, tool))])


def _bare(ways: str) -> str:
    """``ways`` without quotes and escapes: c\\ommit, co''mmit, co$'mmit'."""
    return re.sub(r"[\\'\"]|\$(?=['\"])", "", ways)


_COMMIT_VALUED = {"--message", "--file", "--reuse-message", "--reedit-message", "--fixup",
                  "--squash", "--author", "--date", "--template", "--cleanup", "--trailer",
                  "--pathspec-from-file"}  # fmt: skip
# Options that commit working-tree content the index does not hold (--patch picks it from
# the worktree, with answers on stdin).
_BEYOND = ("--all", "--include", "--only", "--patch", "--interactive", "--pathspec-from-file")


def _commit_args(args: Sequence[str]) -> tuple[bool, bool, list[str]]:
    """(whether the commit takes tracked changes beyond the index, whether it names paths, its
    -m messages)."""
    beyond, paths, i = False, False, 0
    messages: list[str] = []
    while i < len(args):
        word = args[i]
        if word == "--":
            return True, True, messages
        option, eq, value = word.partition("=")
        # git takes any unique prefix of a long option (--pat is --patch, --mess --message).
        long = len(option) > 2 and option.startswith("--")
        if long and any(full.startswith(option) for full in _BEYOND):
            beyond = True
            paths |= "--pathspec-from-file".startswith(option)
        valued = long and any(full.startswith(option) for full in _COMMIT_VALUED)
        if long and "--message".startswith(option):
            messages.append(value if eq else (args[i + 1] if i + 1 < len(args) else ""))
        if valued and not eq:
            i += 1
        elif re.match(r"^-[^-]", word):
            for j, letter in enumerate(word[1:], 1):
                if letter in "Su":  # the rest of the word is its optional value (a key id)
                    break
                beyond |= letter in "aiop"
                if letter in "mFcCt":  # takes the rest of the word or the next one
                    rest = word[j + 1 :]
                    if not rest:
                        i += 1
                        rest = args[i] if i < len(args) else ""
                    if letter == "m":
                        messages.append(rest)
                    break
        elif not word.startswith("-"):
            beyond = paths = True  # a path: its worktree content is committed
        i += 1
    return beyond, paths, messages


# Text in a commit's arguments that names no path: the body of a here-doc or here-string, and a
# PowerShell comment.
_BODY = re.compile(
    r"(?<!<)(<<-?[ \t]*['\"\\]?([\w.-]+)[^\n]*\n).*?(?:^[ \t]*\2(?![\w.-])|\Z)"
    r"|@(['\"])[ \t]*\n.*?(?:^\3@|\Z)|<#.{0,300}?#>",
    re.DOTALL | re.MULTILINE,
)
_GIVES_ARGS = re.compile(r"(?<![\w-])(?:xargs|parallel)(?:\.exe)?(?![\w-])[^\n;&|()]*\Z")


def _takes(text: str, git: int, at: int, tool: str, hidden: bool = False) -> tuple[bool, bool]:
    """(whether a commit takes tracked changes beyond the index, whether it names a path or may
    get one from xargs), read past a `..` substitution, where the parser's arguments end. Its
    word git begins at ``git`` of ``text`` and its arguments at ``at``, or what follows git if
    the commit is ``hidden``, perhaps in a string. Read up to the first thing that is no word: an operator, a comment,
    the quote that ends the string it is in.

    shortcut: a path after more than 64,000 characters of message is not seen, or 2,000 when
    hidden. Past _MAX_COMMITS of them, one counts as naming a path."""
    if _GIVES_ARGS.search(text[max(0, git - _REACH_BACK) : git]):
        return True, True
    tail = text[at : at + (_REACH if hidden else 32 * _REACH)]
    if hidden:  # a quote in a string in the same quotes: bash -c "git commit -m \"a b\""
        for quote, nested in (('"', '\\"'), ("'", "'\\''")):
            if text.count(quote, 0, git) % 2:
                tail = tail.replace(nested, quote)
    tail = _BODY.sub(lambda m: "_" if m[3] else m[1] or " ", tail)
    words: list[str] = []
    pos = 0
    while (m := _TOKEN.match(tail, pos)) and (m[1] or m[2][0] != "#"):
        pos = m.end()
        # PowerShell's *> is a redirection; in bash the * is a glob.
        if not m[1] and not (tool == "PowerShell" and m[2] == "*" and tail[pos : pos + 1] == ">"):
            words.append(re.sub(_Q, "", m[2]))
    if hidden and words:
        # The subcommand: commit, else a word that holds it ($(echo commit)) or may be it.
        first = min(
            range(len(words)),
            key=lambda i: (words[i] != "commit", "commit" not in words[i], words[i][:1] == "-", i),
        )
        if "{" in words[first]:
            return True, True  # {commit,-m,x,f}
        words = words[first + 1 :]
    return _commit_args(words)[:2]


# The tags of git ls-files -v for files git diff takes for unmodified, by what can commit their
# worktree content: a path takes one marked assume-unchanged (h); once a command of the line has
# dropped the mark, any commit takes that and skip-worktree (S, or s with both marks).
_BY_PATH, _UNMARKED = "h", "hsS"
# The commands that drop a mark whatever the file holds. Not git add --chmod, nor .git/index.lock.
_UNMARKS = re.compile(
    r"(?<!\w)(?:update-index|read-tree|sparse-checkout)(?![\w-])"
    r"|(?<!\w)(?:rm|add|stage)\b(?:(?!(?<!\w)(?:rm|add|stage)\b)[^\n;&|])*--(?:ca|c\b|ren)"
    r"|\.git[\\/]*index(?![\w.-])"
)


_UNFOLLOWED = (
    "git commit after a folder change the hook does not follow (in a condition, a pipe or "
    "the background, with CDPATH, or to ~, -, a variable, popd or a folder it cannot find), or in "
    "repositories that git for-each-repo or submodule foreach names: not checked"
)


_FAILED = "commit secret check failed"
_HIDDEN = (
    "(the command line spells a git commit the hook cannot place, so every changed and "
    "untracked file was read)"
)


def _as_indexed(path: Path, blob: str) -> bool:
    """Whether the file holds what its index entry ``blob`` does, but for line ends."""
    data = path.read_bytes()
    return any(
        hashlib.new(
            "sha1" if len(blob) == 40 else "sha256",
            b"blob %d\0" % len(way) + way,
            usedforsecurity=False,
        ).hexdigest()
        == blob
        for way in (data, data.replace(b"\r\n", b"\n"))
    )


def _check_folder(
    here: str,
    beyond: bool,
    after: bool,
    marked: str,
    messages: list[tuple[str, str]],
    skip_lfs: bool,
) -> list[str]:
    """Reasons a commit in ``here`` would record a live credential: the staged diff, the
    tracked changes when ``beyond`` or ``after``, untracked files when ``after``, files with
    one of the tags ``marked`` (_BY_PATH, _UNMARKED or none), and the ``messages``, each with
    its place in the command. A step that fails is a reason too, after what the others found.

    ``skip_lfs``: leave a Git LFS file out of the worktree diff, as the commit records a
    pointer to it and not its content."""
    added: dict[str, list[str]] = {}
    hits: dict[str, set[str]] = {}
    failed: list[str] = []

    def diff(staged: bool) -> None:
        paths = ("--", ":(top)", ":(top,exclude,attr:filter=lfs)") if lfs and skip_lfs else ()
        where = ("--cached", *DIFF) if staged else (*DIFF, *paths)
        text = _git(here, "diff", *where, config=config)
        for name, numbered in _added_by_file(text).items():
            added.setdefault(name, []).extend(numbered.values())
        for name, kind in _whole_file_hits(here, text, staged):
            hits.setdefault(name, set()).add(kind)
        if not staged and _CONFLICT.search(text):
            for name, lines in _unmerged(here, config, paths):
                added.setdefault(name, []).extend(lines)

    def untracked() -> None:
        # A command before the commit (git add f, echo > f) can stage what the index does not
        # hold yet.
        for name, lines in _untracked(here):
            added[name] = lines

    def unseen() -> None:
        top = _top(here)
        # Every file of the repository is listed, so the list may be longer than a diff.
        listed = _git(top, "ls-files", "-v", "-s", "-z", names=True, limit=_MAX_PART_BYTES)
        names, left = [], _MAX_PART_BYTES
        for entry in listed.split("\0"):
            if not entry or entry[0] not in marked:
                continue
            about, _, name = entry.partition("\t")  # h 100644 <blob> 0
            path = _worktree_path(top, name)
            # An unchanged file does not count towards the limit of the files read whole.
            if path.is_file() and not path.is_symlink() and (size := path.stat().st_size) <= left:
                left -= size
                if _as_indexed(path, about.split()[2]):
                    continue
            names.append(name)
        for name, lines in _whole_files(top, "\0".join(names), deleted=True):
            if spans := _live_spans("\n".join(lines)):
                old = set(_git(top, "show", f":0:{name}").splitlines())
                for kind, first, last in spans:
                    if not old.issuperset(lines[first - 1 : last]):
                        hits.setdefault(name, set()).add(kind)

    try:
        config, lfs = _filters_off(here)
        steps = [partial(diff, True)]
        steps += [partial(diff, False)] if beyond or after else []
        steps += [partial(untracked)] if after else []
        steps += [partial(unseen)] if marked else []
    except (GitError, OSError) as exc:
        steps, failed = [], [f"{_FAILED} ({exc})"]
    for step in steps:
        try:
            step()
        except (GitError, OSError) as exc:
            failed.append(f"{_FAILED} ({exc})")
    for place, message in messages:
        added.setdefault(place, []).append(message)
    for name in hits:
        added.setdefault(name, [])
    reasons = []
    for name, lines in added.items():
        kinds = sorted({kind for kind, _ in live_secrets("\n".join(lines))} | hits.get(name, set()))
        if kinds:
            reasons.append(
                f"git commit would record a credential in {_shown(name)} ({', '.join(kinds)})"
            )
    return reasons + failed


def _toplevel(folder: str) -> str:
    """The repository's top folder, or "" when ``folder`` is not in one."""
    try:
        return _git(folder, "rev-parse", "--show-toplevel", names=True).removesuffix("\n")
    except GitError as exc:
        if exc.code != 128 or ("bare repository" in exc.detail and _checkouts(folder)):
            raise  # a bare repository among a checkout's files: SAFE keeps git out of it
        return ""


def _submodules(top: str) -> list[str]:
    """The folders of the submodules .gitmodules names. Git takes that file from the worktree,
    else from the index or HEAD, and foreach stops at a submodule it does not name."""
    listing = ("-z", "--get-regexp", r"^submodule\..*\.path$")
    if os.path.lexists(file := os.path.join(top, ".gitmodules")):
        found = _git(top, "config", "-f", file, *listing, ok=(0, 1), names=True)
    else:
        found = "".join(
            _git(top, "config", f"--blob={rev}:.gitmodules", *listing, ok=(0, 1, 128), names=True)
            for rev in ("", "HEAD")
        )
    return [os.path.join(top, e.partition("\n")[2]) for e in found.split("\0") if e]


def commit_secrets(command: str, cwd: str | None, tool: str = "Bash") -> list[str]:
    """Reasons to deny a ``tool`` (Bash or PowerShell) ``command``, as the agent wrote it,
    whose ``git commit`` would record a live credential.

    Over-scans, so a folder change the parser misreads cannot move the commit out of
    sight: besides the folder the parser says each commit runs in, it reads the starting
    cwd and every existing folder that a folder-change word anywhere in the text names (a
    comment, a here-doc, a function body, a script block, after ``||``), up to
    MAX_FOLDERS. Fails closed: a git error, an output over MAX_DIFF_BYTES, a git
    environment override, a folder that cannot be known or too many folders is a reason.

    Text the parser did not place that spells ``git commit`` (a commit inside a double-quoted
    ``$(...)`` or ``bash -c``, or between two apostrophes of comments or a here-doc) is read
    as a commit of everything, in all those folders. A check of it that fails denies only
    where a command can start: ``grep "git commit"`` is denied for a live credential alone.
    """
    token = _FOLDERS.set((cwd,) if cwd else ())
    try:
        return _commit_secrets(command, cwd, tool)
    finally:
        _FOLDERS.reset(token)


def _commit_secrets(command: str, cwd: str | None, tool: str) -> list[str]:
    text = _shell_text(command, tool)
    both = _all_ways(text, tool)
    bare = _bare(both)  # also com\<newline>mit
    spelled = "commit" in bare.replace("$", "")
    if not spelled and not _DARK.search(both) and not re.search(r"[(`]", both):
        return []  # most commands: no parsing, no git
    # Set anywhere in the line (export, $env:, a prefix): the check would read another
    # repository or index than the commit does.
    moved_git = ["git commit: a GIT_* repository or index override is not checked for secrets"]
    # Not in a commit message. With a line continuation it is not sure where a string ends.
    joins = tool != "Bash" or "\\\n" in command or "\r" in command
    literals = None if joins or _OUTPUT_FILE.search(bare) else _literals(text)
    no_messages, no_literals = literals or (text, text)
    said = both if no_messages == text else _all_ways(no_messages, tool)
    run = both if no_literals == text else _all_ways(no_literals, tool)
    code = f"{_bare(run)}\n{_bare(_one_word(run))}"  # also a='1 2' read X
    moves = (
        _MOVES_GIT.search(
            _ENV_KEPT.sub("", f"{said}\n{_bare(said)}")  # also GIT_INDEX''_FILE=x
        )
        is not None
        or _names_env_item(said)
        or _COUNTS_GIT.search(code) is not None
        or _sets(code, _MOVED_NAME, _MOVED_NAMES, tool)
    )
    if spelled and moves:
        return moved_git
    unread = ["git commit: the command line could not be read to check it for secrets"]
    views = comment_views(command, tool)
    if views is None:
        return unread if spelled or "git" in bare.lower() else []
    unsure = _UNSURE[tool].search(command) is not None if tool in _UNSURE else True
    sure = not unsure and (joins or literals is not None)
    unpaired = False
    commits: list[tuple[_Call, tuple[bool, bool]]] = []  # what _takes says
    hidden: list[_Hidden] = []
    for reading in dict.fromkeys(_shell_text(v, tool) for v in (command, *views)):
        parsed = _parsed_text(reading, tool)
        try:
            # No word commit in the line: there is none to place, only one to expand to.
            calls = list(_git_calls(parsed, cwd or "")) if spelled else []
        except ValueError:
            if not unsure or _SPLIT_COMMIT.search(reading):
                return unread  # a quote that is not closed, or a commit that may be split
            # An apostrophe in a comment, a here-doc or a here-string: nothing is placed, so
            # every commit the text spells is over-scanned.
            calls, unpaired = [], True
        for call in calls:
            if call.args[:1] == ["commit"]:
                at = call.args[0].end or call.git.end  # git-commit has no word commit
                at -= parsed[at - 1] in " \t\r\n;&|()<>`"  # the separator read with the word
                few = len(commits) < _MAX_COMMITS  # past that, each may take everything
                takes = _takes(parsed, call.git.begin, at, tool) if few else (True, True)
                commits.append((call, takes))
        # Of the same length, or what the parser placed is elsewhere in it.
        same = not joins and len(parsed) == len(no_messages)
        rest = _unplaced(no_messages if same else parsed, calls, sure)
        spelt = _hidden_commits(rest, tool)
        for begin, end in (h.span for h in spelt):  # found: not looked for again below
            rest = rest[:begin] + ";" * (end - begin) + rest[end:]
        hidden += spelt
        for way, as_tool in _loosened(rest, tool):
            hidden += _hidden_commits(way, as_tool)
    if spelled and (
        _GIT_ARGS.search(bare)
        or any("xargs" in part and _GIT_LAST.search(part) for part in re.split(r"[\n;&|)]", bare))
    ):
        hidden.append(_Hidden(False, [], False, (0, 0), by_path=True))
    if not commits and not hidden:
        return []
    if moves:
        return moved_git
    # Whether a check that cannot be made denies: not for text that only talks about git
    # commit (grep "git commit").
    if unpaired:  # nor is it known which of them runs
        hidden = [h._replace(starts=True) for h in hidden]
    starts = any(h.starts for h in hidden)
    strict = bool(commits) or starts
    if cwd is None:
        return ["git commit: the hook input has no cwd to check it in"] if strict else []
    # The joined text and the raw one: a continuation the shell does not join cannot hide
    # a folder change.
    targets, steps, unknown, entered = _chdir_targets(
        text + "\n" + command.replace("\r", "\n"), tool
    )
    if any(not _NO_CDPATH.match(t) for t in targets):
        unknown |= _sets(code, _CDPATH_NAME, ("CDPATH",), tool)
        unknown |= (tool == "Bash" or _SHELL.search(code) is not None) and bool(
            _CDPATH.search(code)
        )
    if starts:
        unknown |= any(h.unknown for h in hidden if h.starts)
        # A cd with no folder may get it from a pipe, or after a redirection.
        unknown |= "" in entered or any(_VAGUE.search(t) for t in targets)
    reasons = [_UNFOLLOWED] if unknown and strict else []
    # Its message is not known either.
    if unpaired and (kinds := sorted({kind for kind, _ in live_secrets(f"{both}\n{bare}")})):
        reasons.append(f"git commit would record a credential of its line ({', '.join(kinds)})")
    primary: list[tuple[str, bool, bool, str, list[tuple[str, str]]]] = []
    seen_commits: set[tuple[str, bool, bool, str, tuple[str, ...]]] = set()
    unmarked = _UNMARKED if _UNMARKS.search(f"{_bare(said)}\n{_bare(_one_word(said))}") else ""
    for call, (widens, by_path) in commits:
        if call.here is None:
            reasons.append(_UNFOLLOWED)
            continue
        # The check would read another repository or index than the commit does.
        moved = [n for n in (a.split("=")[0] for a in call.env) if _OVERRIDE.match(n)] + [
            o for o in call.options if o in _MOVING
        ]
        if moved:
            reasons.append(f"git commit with {', '.join(moved)} is not checked for secrets")
            continue
        beyond, _, messages = _commit_args(call.args[1:])
        beyond |= widens
        marked = unmarked or (_BY_PATH if by_path else "")
        places = [f"commit message -m #{i + 1}" for i in range(len(messages))]
        # Recorded in the commit, as its message is.
        for name, _, value in (a.partition("=") for a in call.env if a.startswith("GIT_")):
            places.append(name)
            messages.append(value)
        # The message as written and with the escapes of $'..' decoded.
        plain = tuple(_ESCAPE.sub(_decoded, m) for m in messages)
        if (entry := (call.here, beyond, call.after, marked, plain)) not in seen_commits:
            seen_commits.add(entry)
            both_ways = [m if m == p else f"{m}\n{p}" for m, p in zip(messages, plain, strict=True)]
            placed = list(zip(places, both_ways, strict=True))
            primary.append((call.here, beyond, call.after, marked, placed))
    if reasons:
        return list(dict.fromkeys(reasons))
    bases = [cwd, *(p[0] for p in primary)]
    folders = _scan_folders(bases, targets, steps)
    too_many = f"git commit: the command changes to more than {MAX_FOLDERS} folders: not checked"
    if folders is None:
        return [too_many] if strict else []
    # A hidden commit's own folders: each -C is one more step.
    named = [ways for h in hidden for ways in h.folders]
    wide = folders
    if named:
        more = max(len(h.folders) for h in hidden)
        found = _scan_folders(bases, targets.union(*named), steps + more)
        if found is None and starts:
            return [too_many]
        wide = found or folders
    # Of each -C, and each folder change if a hidden commit runs: it may be the commit's.
    needed = [w for h in hidden if h.starts for w in h.folders]
    needed += [{t} for t in entered if starts]
    for ways in needed:
        paths = (os.path.join(f, os.path.expanduser(w)) for f in wide for w in ways)
        if not any(map(os.path.isdir, paths)):
            return [_UNFOLLOWED]  # misread, made by the command itself, or Git Bash's /c/x
    _FOLDERS.set((cwd, *wide))
    skip_lfs = not _SETS_FILTER.search(bare)
    if commits:
        # A path leads to the start folder only if the hook misread a folder change.
        reasons += _check_visible(primary, folders, unmarked, bool(targets), skip_lfs)
    each = any(h.each for h in hidden)
    marked = unmarked or (_BY_PATH if any(h.by_path for h in hidden) else "")
    seen = {""}
    queue = list(wide) if hidden else []
    for folder in queue:
        more_reasons = []
        try:
            top = _toplevel(folder)
            if top in seen:
                continue  # also a submodule that is not checked out
            seen.add(top)
            more_reasons = _check_folder(folder, True, True, marked, [], skip_lfs)
            if each:
                queue += _submodules(top)  # read in turn, so theirs too
        except (GitError, OSError) as exc:
            more_reasons.append(f"{_FAILED} ({exc})")
        reasons += [
            f"{r} {_HIDDEN}"
            for r in more_reasons
            if r not in reasons and (starts or not r.startswith(_FAILED))
        ]
    return list(dict.fromkeys(reasons))


def _check_visible(
    primary: list[tuple[str, bool, bool, str, list[tuple[str, str]]]],
    folders: list[str],
    unmarked: str,
    moved: bool,
    skip_lfs: bool,
) -> list[str]:
    """Reasons for the commits the parser placed, in their own folder and in ``folders``: there
    the files a path takes (_BY_PATH) only if the line changes folder (``moved``)."""
    reasons: list[str] = []
    for here, beyond, after, marked, messages in primary:
        reasons += _check_folder(here, beyond, after, marked, messages, skip_lfs)
    # The other folders: one not in a repository is skipped, as is a repository already read.
    beyond = any(p[1] for p in primary)
    after = any(p[2] for p in primary)
    marked = unmarked or max(p[3] for p in primary) * moved
    near = {os.path.normcase(os.path.normpath(p[0])) for p in primary}
    tops: set[str] | None = None
    try:
        for folder in folders:
            if os.path.normcase(folder) in near or not (top := _toplevel(folder)):
                continue
            if tops is None:
                tops = {_toplevel(p[0]) for p in primary}
            if top not in tops:
                tops.add(top)
                reasons += _check_folder(folder, beyond, after, marked, [], skip_lfs)
    except (GitError, OSError) as exc:
        reasons.append(f"{_FAILED} ({exc})")
    return reasons


# ---------------------------------------------------------------- own-remote push
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_REF = re.compile(r"^[A-Za-z0-9][\w./-]*(?::[A-Za-z0-9][\w./-]*)?$")
# No --tags or --follow-tags: only branches go out (a tag or note carries text too).
_PUSH_FLAGS = frozenset(
    {"-u", "--set-upstream", "-v", "--verbose", "-q", "--quiet", "-n", "--dry-run",
     "--no-verify"}
)  # fmt: skip
# HTTPS only. Not a local path or file:// (the receiving repository's hooks run here), not
# ext:: or another remote helper, and not ssh: ~/.ssh/config can redirect the host or run a
# ProxyCommand, and git's config does not show it.
_NETWORK_URL = re.compile(r"^https://", re.IGNORECASE)
# Config that makes a push run a program, or send more than the named branches. Present at
# all (not only changed) it ends the exemption: the program it names may be a file the agent
# edited, which the fingerprint does not cover.
_PUSH_PROGRAM = re.compile(
    r"^(?:core\.(?:sshcommand|askpass|gitproxy)|gpg\..*program"
    r"|push\.(?:gpgsign|followtags|recursesubmodules)"
    r"|hook\..*|remote\..*\.(?:receivepack|uploadpack|vcs|push|mirror))$",
    re.IGNORECASE,
)
_HELPER = re.compile(r"^credential\..*helper$", re.IGNORECASE)
_HELPER_NAME = re.compile(r"^[A-Za-z0-9_-]*$")  # manager, osxkeychain, cache: not a path
_SHELL_SYNTAX = re.compile(r"[;&|<>()`$\n{}]")
# Hooks a push runs. A hook manager's stub (husky, pre-commit, lefthook, git-lfs) reads
# its real commands from worktree files, so a hook present at all ends the exemption.
_PUSH_HOOKS = ("pre-push", "reference-transaction")
# Changed by ordinary work (push -u, checkout --track): left out of the fingerprint.
_VOLATILE = re.compile(r"^branch\.", re.IGNORECASE)


def _push_urls(cwd: str, remote: str) -> list[str]:
    return _git(cwd, "remote", "get-url", "--push", "--all", remote).split()


def git_snapshot(cwd: str) -> dict[str, Any] | None:
    """The session's starting git state: every remote's push URLs, and a fingerprint of the
    config and hooks a push runs (core.sshCommand, hooks, credential helpers, ...).
    None outside a repository."""
    try:
        remotes = _git(cwd, "remote").split()
        urls = sorted({u for r in remotes for u in _push_urls(cwd, r)})
        return {"push_urls": urls, "fingerprint": _fingerprint(cwd)}
    except GitError:
        return None


def _fingerprint(cwd: str) -> str:
    h = hashlib.sha256()
    for entry in sorted(_git(cwd, "config", "--list", "-z").split("\0")):
        if not _VOLATILE.match(entry):
            h.update(entry.encode("utf-8", "surrogatepass") + b"\0")
    hooks = Path(cwd, _git(cwd, "rev-parse", "--git-path", "hooks").strip())
    if hooks.is_dir():
        for hook in sorted(hooks.iterdir()):
            if hook.is_file() and hook.suffix != ".sample":
                h.update(hook.name.encode() + b"\0" + hashlib.sha256(hook.read_bytes()).digest())
    return h.hexdigest()


def _outside_helper(value: str, repo: list[Path]) -> bool:
    """A credential helper that runs an installed program: a bare name (manager), or an
    absolute path outside the repository with plain arguments (gh's ``!'/path/gh' auth
    git-credential``). Not a script in the repository or a shell snippet."""
    if _HELPER_NAME.match(value):
        return True
    command = value.removeprefix("!")
    if _SHELL_SYNTAX.search(command):
        return False
    try:
        word = shlex.split(command, posix=False)[0].strip("'\"")
    except (ValueError, IndexError):
        return False
    if _HELPER_NAME.match(word):
        return True  # !gh auth git-credential: a program found on PATH
    program = Path(word)
    if not program.is_absolute():
        return False  # ./scripts/helper
    program = program.resolve()
    return not any(program.is_relative_to(r) for r in repo)


def _runs_programs(cwd: str) -> bool:
    """Whether a push here would run a program from config or a hook, push tags or notes,
    or read a legacy remote file (.git/remotes, .git/branches) that config does not show."""
    repo = [
        Path(_top(cwd)).resolve(),
        Path(_git(cwd, "rev-parse", "--absolute-git-dir").strip()).resolve(),
    ]
    for entry in _git(cwd, "config", "--list", "-z").split("\0"):
        key, _, value = entry.partition("\n")
        if _PUSH_PROGRAM.match(key):
            return True
        if _HELPER.match(key) and not _outside_helper(value, repo):
            return True
        if re.match(r"(?i)^branch\..*\.merge$", key) and not value.startswith("refs/heads/"):
            return True  # push.default=upstream would push to it: a tag or notes ref
    if (repo[0] / ".gitmodules").exists():
        return True  # a submodule push runs its own remote and hooks
    hooks, *legacy = (
        Path(cwd, _git(cwd, "rev-parse", "--git-path", p).strip())
        for p in ("hooks", "remotes", "branches")
    )
    if any(p.is_file() or (p.is_dir() and any(p.iterdir())) for p in legacy):
        return True  # git init may leave an empty branches/ folder
    return any((hooks / name).exists() for name in _PUSH_HOOKS)


def _ref_exists(cwd: str, ref: str) -> bool:
    return bool(_git(cwd, "rev-parse", "--verify", "--quiet", ref, ok=(0, 1)).strip())


def _branch_refspec(cwd: str, ref: str) -> bool:
    """A refspec that pushes a local branch (or HEAD) to a branch: not a tag or note."""
    src, _, dst = ref.partition(":")
    if dst and not dst.startswith("refs/heads/"):
        return False  # git resolves a short name against the remote's refs (notes, tags)
    if src == "HEAD":
        return True
    if src.startswith("refs/"):
        return src.startswith("refs/heads/") and _ref_exists(cwd, src)
    # A short name git could read as a tag is refused, even if a branch has it too.
    return _ref_exists(cwd, f"refs/heads/{src}") and not _ref_exists(cwd, f"refs/tags/{src}")


def _plain_push(command: str) -> list[str] | None:
    """The positional arguments of a command that is one plain ``git push``, else None."""
    if any(c in command for c in ";&|<>()`$\n\r\\"):
        return None
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if words[:2] != ["git", "push"]:
        return None  # also refuses -C, -c, --git-dir and env assignments before git
    positional = [w for w in words[2:] if not w.startswith("-")]
    if any(w not in _PUSH_FLAGS for w in words[2:] if w.startswith("-")):
        return None  # --force, --receive-pack, --repo, --mirror, --delete, ...
    if positional and not _NAME.match(positional[0]):
        return None  # a URL or path in place of a remote name
    if any(not _REF.match(ref) for ref in positional[1:]):
        return None  # +force or :delete refspecs; tags and notes: see _branch_refspec
    return positional


def _default_remote(cwd: str) -> str:
    branch = _git(cwd, "symbolic-ref", "--short", "-q", "HEAD", ok=(0, 1)).strip()
    keys = [f"branch.{branch}.pushRemote", "remote.pushDefault", f"branch.{branch}.remote"]
    for key in keys if branch else keys[1:2]:
        value = _git(cwd, "config", "--get", key, ok=(0, 1)).strip()
        if value:
            return value
    return "origin"


def own_remote_push(command: str, cwd: str, start: dict[str, Any] | None) -> bool:
    """Whether ``command`` is a plain ``git push`` to a remote the repository had at session
    start, with the same push URLs and the same push-time config and hooks. Read now, so a
    remote repointed (or a hook planted) after the session began is caught."""
    args = _plain_push(command)
    if args is None or not start or not start.get("push_urls"):
        return False
    try:
        remote = args[0] if args else _default_remote(cwd)
        if remote not in _git(cwd, "remote").split():
            return False  # pushRemote and friends may name a URL
        urls = _push_urls(cwd, remote)
        return (
            bool(urls)
            and set(urls) <= set(start["push_urls"])
            and all(_NETWORK_URL.match(u) for u in urls)
            and _fingerprint(cwd) == start["fingerprint"]
            and not _runs_programs(cwd)
            and all(_branch_refspec(cwd, ref) for ref in args[1:])
        )
    except (GitError, OSError):
        return False
