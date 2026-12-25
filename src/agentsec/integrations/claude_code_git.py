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
import os
import re
import shlex
import subprocess
import tempfile
from collections.abc import Iterator, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

from agentsec.middleware.redact import find_sensitive
from agentsec.sandbox.subprocess_runner import _GIT_SAFE_CONFIG, _runnable, _safe_path

GIT_TIMEOUT = 15.0  # seconds per git call; Claude Code's own hook timeout is longer
MAX_DIFF_BYTES = 4 * 1024 * 1024  # past it a commit is denied, not scanned in part
# Quoting would hide a name. safe.bareRepository: a clone can carry a bare repository as plain
# files (HEAD, config, objects, refs) with the config its author wrote; git must not open it.
SAFE = ("-c", "core.quotepath=false", "-c", "color.ui=false",
        "-c", "safe.bareRepository=explicit")  # fmt: skip
# The repository's own programs off (fsmonitor, hooks, signing), as the subprocess runner pins
# them. Not for the commands that only read config: own_remote_push needs the real hooks path.
PINS = tuple(arg for key, value in _GIT_SAFE_CONFIG for arg in ("-c", f"{key}={value}"))
_PINNED = ("diff", "show", "ls-files")
# --text: a binary attribute must not hide a text file; --no-relative: diff.relative must not
# narrow the diff to the cwd while the commit takes the whole index. --ignore-submodules: a
# dirty check would run git inside each submodule, with that repository's own config.
DIFF = ("--text", "--no-relative", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=0",
        "--ignore-submodules=dirty", "--submodule=short")  # fmt: skip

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


# Where a comment may start on a line: in bash at the start of a word; in PowerShell after
# most tokens ($a#x, "a"#x), so any # counts.
_COMMENT = {"Bash": re.compile(r"(?:^|[\s;&|()<>`])#"), "PowerShell": re.compile("#")}
MAX_COMMENT_JOINS = 16


def comment_views(command: str, tool: str) -> list[str] | None:
    """Other ways to read ``command`` where a line with a ``#`` ends in a continuation: a
    comment ends at its newline whatever is in front of it, so ``# x \\<newline>cmd`` runs
    ``cmd``, which :func:`join_lines` makes part of the comment. One view per such line (that
    newline kept, the other lines joined) and one with all of them kept, since a ``#`` may
    also be quoted text on a line that does continue. Empty for a command without one; None
    past MAX_COMMENT_JOINS lines. For checks that only add denials."""
    pattern, comment = _JOIN.get(tool), _COMMENT.get(tool)
    if pattern is None or comment is None:
        return []
    spots: list[tuple[int, int]] = []
    end = 0
    for m in pattern.finditer(command):
        cr = command.rfind("\r", end, m.start()) if tool == "PowerShell" else -1
        line = command[max(end, cr + 1, command.rfind("\n", end, m.start()) + 1) : m.start()]
        if comment.search(line):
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
    (co`mmit is commit there)."""
    text = join_lines(command, tool).replace("\r\n", "\n").replace("\r", "\n")
    return text.replace("`", "") if tool == "PowerShell" else text


_BRACE = re.compile(r"[$@]\{[^{}\n]*\}|[{}]")


def _posix_text(text: str) -> str:
    """PowerShell ``text`` as the POSIX word splitter below can read it: a backslash is a
    plain character, and a script block ``{...}`` groups commands with no blank needed."""
    group = {"{": "(", "}": ")"}
    return _BRACE.sub(lambda m: group.get(m[0], m[0]), text.replace("\\", "\\\\"))


def _segments(command: str) -> list[tuple[str, list[str]]]:
    """The simple commands of a shell line, split at ; & | ( ) < > and newlines, each with
    the operators before it.

    shortcut: no variables, aliases, ``bash -c`` or subshell bodies are followed; a command
    that hides git behind one of them is not seen (see docs/REFERENCE.md).
    """
    command = re.sub(r"\$(?=['\"])", "", command)  # $'..' and $"..": read as plain quotes
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>`\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    out: list[tuple[str, list[str]]] = [("", [])]
    for word in lex:
        if not _OPERATOR.match(word):
            out[-1][1].append(word)
        elif out[-1][1]:
            out.append((word, []))
        else:
            out[-1] = (out[-1][0] + word, [])
    return [s for s in out if s[1]]


_GIT = re.compile(r"^(?:.*[\\/])?git(?:\.exe)?$", re.IGNORECASE)
# git-core's dashed programs: /usr/lib/git-core/git-commit is git commit.
_GIT_DASHED = re.compile(r"^(?:.*[\\/])?git-commit(?:\.exe)?$", re.IGNORECASE)


def _wrapper_moves(words: list[str]) -> bool:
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


# ``git [options] commit`` on one line of the text without its quotes, whatever the parser
# made of it. ``start``: where a command can start. The bounds keep the search linear.
_MENTION = re.compile(
    r"(?P<start>(?:^|[\n;&|(){}`])[ \t]*(?:[^\s;&|(){}`]*/)?)?(?<![\w.-])(?i:git)(?:\.exe)?"
    r"(?:(?P<options>[ \t]+-[^\n;&|]{0,200}?)?[ \t]+commit(?![\w-])"
    r"|-commit(?:\.exe)?(?![\w.-]))"
)
_MENTION_DIR = re.compile(r"(?:^|\s)-C[ \t]*(\S+)")


def _mentions(text: str) -> tuple[int, bool, set[str]]:
    """(how often ``text`` spells a ``git commit``, whether one stands where a command
    starts, the ``-C`` folders of all of them)."""
    count, starts, folders = 0, False, set[str]()
    text = re.sub(r"\$(?=['\"])|['\"]", "", text)
    for slash in ("", "/"):  # bash's c\ommit, and a Windows path to git.exe
        found = list(_MENTION.finditer(text.replace("\\", slash)))
        count = max(count, len(found))
        starts |= any(m["start"] is not None for m in found)
        folders.update(d for m in found for d in _MENTION_DIR.findall(m["options"] or ""))
    return count, starts, folders


_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Global options that take the next word: -C and the ones that move git elsewhere.
_GLOBAL_VALUED = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
                  "--exec-path", "--super-prefix", "--attr-source"}  # fmt: skip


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


def _folder_change(words: list[str]) -> tuple[bool, bool, str | None]:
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
    # No folder (home), ~, - (the last one), a variable, an option or several: not followed.
    if len(targets) != 1 or not targets[0] or targets[0][0] in "~-" or "$" in targets[0]:
        return True, keyword, None
    return True, keyword, targets[0]


# A folder-change word anywhere in the text (also in a comment, a here-doc, a function
# body, a script block, a quoted eval), and the words after it up to an operator.
_CHDIR_WORD = re.compile(
    r"(?i)(?<![^\s;&|(){}'\"`])(?:(cd|chdir|pushd|set-location|sl|push-location)"
    r"(?=[\s.\\/]|$)|(popd|pop-location)(?![\w-]))"
)
_CHDIR_ARG = re.compile(r"""([;&|(){}<>\n`])|"([^"\n]*)"|'([^'\n]*)'|([^\s;&|(){}<>`'"]+)""")
MAX_FOLDERS = 8  # folders a commit check reads; a command that names more is denied
_MAX_TARGETS = 64


def _chdir_targets(text: str) -> tuple[set[str], int, bool]:
    """(the literal folders named after any folder-change word in ``text``, ``~`` for
    none; how many such words; whether one names a folder that cannot be known: ``-``, a
    variable, a subexpression, ``popd``)."""
    targets: set[str] = set()
    count, unknown = 0, False
    for m in _CHDIR_WORD.finditer(text):
        count += 1
        if m[2] or count > _MAX_TARGETS * 4:  # past that many: not read, so not followed
            unknown = True
            continue
        found = 0
        for i, arg in enumerate(_CHDIR_ARG.finditer(text, m.end())):
            if arg[1] is not None or i == 16:  # bounded: the scan stays linear
                unknown |= arg[1] in ("(", "`") and not found  # Set-Location (Join-Path ..)
                break
            word = next(g for g in arg.groups()[1:] if g is not None)
            if word.lower().startswith(("-path:", "-literalpath:")):
                word = word.partition(":")[2]
            if word == "-" or word[:1] in ("$", "%"):
                unknown = True
            elif word and not word.startswith("-"):
                targets.add(word)
                found += 1
        if not found:
            targets.add("~")  # cd alone: home
    return targets, count, unknown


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


def _git_calls(
    command: str, cwd: str
) -> Iterator[tuple[bool, str | None, list[str], list[str], list[str]]]:
    """(after another command, cwd, env assignments, global options, git subcommand + args)
    of each git call.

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
        fresh, sep = n == 0, ""
        for op in re.findall(r"&>|>&|&&|\|\||[^&|]|[&|]", ops):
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
        env = []
        while words and _ASSIGN.match(words[0]):
            env.append(words.pop(0))
        if not words:
            continue
        j = n + 1
        while j < len(segments) and _REDIRECT.fullmatch(segments[j][0]):
            if words[-1:] and words[-1].isdigit():
                words = words[:-1]  # the 2 of 2>/dev/null is a stream, not an argument
            words = words + segments[j][1][1:]  # the first word is the redirect's file
            j += 1
        moves, keyword, target = _folder_change(words)
        if moves:
            after = re.sub(r"[()`]", "", segments[j][0]) if j < len(segments) else ""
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
        if _GIT_DASHED.match(words[at]):
            words = ["git", "commit", *words[at + 1 :]]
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
        yield n > 0, here, env, options, words[i:]


# ---------------------------------------------------------------- git
def _checkouts(folder: str) -> list[str]:
    """The checkout ``folder`` is in, and the ones around it while ``.git`` is only a file
    (a submodule or a linked worktree). Empty outside one."""
    found: list[str] = []
    here = Path(os.path.realpath(folder))
    for path in (here, *here.parents):
        if os.path.lexists(path / ".git"):
            found.append(str(path))
            if not (path / ".git").is_file():
                break
    return found


@lru_cache(maxsize=64)
def _git_program(cwd: str, path: str) -> tuple[str, str] | None:
    """(git's absolute path, PATH) from the absolute entries of ``path`` outside the checkout
    ``cwd`` is in. A bare name would be looked up in the current directory first on Windows,
    and node_modules/.bin on PATH is the repository's, so either could run its git."""
    safe = _safe_path(path, _checkouts(cwd))
    name = "git.exe" if os.name == "nt" else "git"  # not a git.bat, which cmd.exe would parse
    for entry in safe.split(os.pathsep) if safe else []:
        found = _runnable(os.path.join(entry, name))
        if found is not None:
            return found, safe
    return None


def _git(cwd: str, *args: str, ok: tuple[int, ...] = (0,), config: Sequence[str] = ()) -> str:
    """Run git in ``cwd`` with the repository's programs off. Raises GitError on failure.

    A worktree diff also runs the filter commands config names: see :func:`_diffs`."""
    program = _git_program(cwd, os.environ.get("PATH", ""))
    if program is None:
        raise GitError("no git program on PATH outside the repository")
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
        if out.tell() > MAX_DIFF_BYTES:
            raise GitError(f"git {args[0]} output is over {MAX_DIFF_BYTES} bytes")
        out.seek(0)
        return out.read().decode("utf-8", "replace")


def _top(cwd: str) -> str:
    """The top folder of the worktree ``cwd`` is in. Raises GitError when there is none."""
    top = _git(cwd, "rev-parse", "--show-toplevel").removesuffix("\n")
    if not top:
        raise GitError("git rev-parse found no worktree")
    return top


_LFS_CLEAN = {
    "filter.lfs.clean": "git-lfs clean -- %f",
    "filter.lfs.process": "git-lfs filter-process",
    "filter.lfs.required": "true",
}


def _diffs(cwd: str, worktree: bool) -> list[str]:
    """The staged diff and, for ``worktree``, the diff of the tracked files, with no filter
    command run: git runs filter.<name>.clean/process on a changed file, and the config that
    names them can be the repository's. So a filtered file (git-crypt, nbstripout) is read as
    it is on disk. A Git LFS file is left out of the worktree diff: the commit records a
    pointer to it, not its content.

    shortcut: a filter configured between the listing and the diff is not switched off."""
    _top(cwd)  # a clear error outside a repository, where git diff prints its usage
    config: list[str] = []
    last: dict[str, str] = {}
    for entry in _git(cwd, "config", "-z", "--get-regexp", r"^filter\.", ok=(0, 1)).split("\0"):
        key, _, value = entry.partition("\n")
        if key:
            last[key] = value
    for name in dict.fromkeys(key[len("filter.") : key.rindex(".")] for key in last):
        if "=" in name:
            raise GitError(f"the filter name {name[:80]!r} cannot be switched off")
        for setting in ("clean=", "process=", "required=false"):
            config += ["-c", f"filter.{name}.{setting}"]
    diffs = [_git(cwd, "diff", "--cached", *DIFF, config=config)]
    if worktree:
        lfs = all(last.get(key) == value for key, value in _LFS_CLEAN.items())
        paths = ("--", ":(top)", ":(top,exclude,attr:filter=lfs)") if lfs else ()
        diffs.append(_git(cwd, "diff", *DIFF, *paths, config=config))
    return diffs


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")


def _added_by_file(diff: str) -> dict[str, dict[int, str]]:
    """The added lines of a unified diff by their 1-based line number in the new file, by
    the file they are added to."""
    files: dict[str, dict[int, str]] = {}
    name, header, number = "", False, 0
    for line in diff.split("\n"):  # git counts lines at \n only
        hunk = _HUNK.match(line)
        if line.startswith("diff --git "):
            header = True
        elif header and line.startswith("+++ "):
            name = line[4:].removeprefix("b/")
        elif hunk:
            header, number = False, int(hunk[1])
        elif not header and line.startswith("+"):
            files.setdefault(name, {})[number] = line[1:]
            number += 1
        elif not header and line.startswith(" "):
            number += 1
    return files


# An added line that is bare base64, as in the body of a PEM key: alone it matches no rule.
_BARE_BASE64 = re.compile(r"^[A-Za-z0-9+/=]{40,}\s*$")


def _whole_file_hits(cwd: str, diff: str, staged: bool) -> dict[str, set[str]]:
    """The kinds of live credential in the whole new content of each changed file that
    touch an added line. A key whose body is replaced keeps its BEGIN and END lines, so the
    added lines alone hold bare base64 that no rule matches. Read only for a file with a
    bare base64 line added; from the index (``git show :path``) or, for ``staged=False``,
    the worktree. Raises GitError past MAX_DIFF_BYTES in all."""
    hits: dict[str, set[str]] = {}
    total, top = 0, ""
    for name, lines in _added_by_file(diff).items():
        if not any(_BARE_BASE64.match(text.replace("\0", "")) for text in lines.values()):
            continue
        if staged:
            text = _git(cwd, "show", f":{name}")  # :path is read from the top of the repo
        else:
            top = top or _top(cwd)
            path = Path(top, name)
            if not path.is_file() or path.is_symlink():
                continue
            text = path.read_bytes().decode("utf-8", "replace")
        total += len(text)
        if total > MAX_DIFF_BYTES:
            raise GitError(f"changed files are over {MAX_DIFF_BYTES} bytes")
        for kind, first, last in _live_spans(text):
            if any(first <= n <= last for n in lines):
                hits.setdefault(name, set()).add(kind)
    return hits


def _untracked(cwd: str) -> dict[str, list[str]]:
    """The repository's untracked, not ignored files, whole, within the same MAX_DIFF_BYTES
    budget. From the top folder: ls-files lists only below the one it runs in, but ``git add
    -A`` in a subfolder stages them all."""
    files: dict[str, list[str]] = {}
    total, top = 0, _top(cwd)
    for name in _git(top, "ls-files", "--others", "--exclude-standard", "-z").split("\0"):
        path = Path(top, name)
        if not name or not path.is_file() or path.is_symlink():
            continue
        total += path.stat().st_size
        if total > MAX_DIFF_BYTES:
            raise GitError(f"untracked files are over {MAX_DIFF_BYTES} bytes")
        files[name] = path.read_bytes().decode("utf-8", "replace").splitlines()
    return files


# Variables that move git to another repository or index, set anywhere in the line.
_MOVED = (
    r"GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|NAMESPACE"
    r"|CEILING_DIRECTORIES|ALTERNATE_OBJECT_DIRECTORIES)\b"
)
# VAR=x, export VAR=x, $env:VAR = x, Set-Item Env:VAR.
_MOVES_GIT = re.compile(rf"\b{_MOVED}\s*\+?=|Env:\\?{_MOVED}", re.IGNORECASE)

_COMMIT_VALUED = {"--message", "--file", "--reuse-message", "--reedit-message", "--fixup",
                  "--squash", "--author", "--date", "--template", "--cleanup", "--trailer",
                  "--pathspec-from-file"}  # fmt: skip
# Options that commit working-tree content the index does not hold (--patch picks it from
# the worktree, with answers on stdin).
_BEYOND = ("--all", "--include", "--only", "--patch", "--interactive", "--pathspec-from-file")


def _commit_args(args: list[str]) -> tuple[bool, list[str]]:
    """(whether the commit takes tracked changes beyond the index, its -m messages)."""
    beyond, i = False, 0
    messages: list[str] = []
    while i < len(args):
        word = args[i]
        if word == "--":
            return True, messages
        option, eq, value = word.partition("=")
        # git takes any unique prefix of a long option (--pat is --patch, --mess --message).
        long = len(option) > 2 and option.startswith("--")
        if long and any(full.startswith(option) for full in _BEYOND):
            beyond = True
        valued = long and any(full.startswith(option) for full in _COMMIT_VALUED)
        if long and "--message".startswith(option):
            messages.append(value if eq else (args[i + 1] if i + 1 < len(args) else ""))
        if valued and not eq:
            i += 1
        elif re.match(r"^-[^-]", word):
            for j, letter in enumerate(word[1:], 1):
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
            beyond = True  # a path: its worktree content is committed
        i += 1
    return beyond, messages


_UNFOLLOWED = (
    "git commit after a folder change the hook does not follow (in a condition, a pipe or "
    "the background, or to ~, -, a variable or popd): not checked"
)


_FAILED = "commit secret check failed"
_HIDDEN = (
    "(the command line spells a git commit the hook cannot place, so every changed and "
    "untracked file was read)"
)


def _check_folder(here: str, beyond: bool, after: bool, messages: list[str]) -> list[str]:
    """Reasons a commit in ``here`` would record a live credential: the staged diff, the
    tracked changes when ``beyond`` or ``after``, untracked files when ``after``, and the
    -m ``messages``."""
    try:
        diffs = _diffs(here, beyond or after)
        hits: dict[str, set[str]] = {}
        for staged, diff in zip((True, False), diffs, strict=False):
            for name, found in _whole_file_hits(here, diff, staged).items():
                hits.setdefault(name, set()).update(found)
        # A command before the commit (git add f, echo > f) can stage what the index
        # does not hold yet: read untracked files whole as well.
        untracked = _untracked(here) if after else {}
    except (GitError, OSError) as exc:
        return [f"{_FAILED} ({exc})"]
    added: dict[str, list[str]] = {}
    for diff in diffs:
        for name, numbered in _added_by_file(diff).items():
            added.setdefault(name, []).extend(numbered.values())
    added.update(untracked)
    for i, message in enumerate(messages):
        added[f"commit message -m #{i + 1}"] = [message]
    for name in hits:
        added.setdefault(name, [])
    reasons = []
    for name, lines in added.items():
        kinds = sorted({kind for kind, _ in live_secrets("\n".join(lines))} | hits.get(name, set()))
        if kinds:
            reasons.append(f"git commit would record a credential in {name} ({', '.join(kinds)})")
    return reasons


def _toplevel(folder: str) -> str:
    """The repository's top folder, or "" when ``folder`` is not in one."""
    try:
        return _git(folder, "rev-parse", "--show-toplevel").removesuffix("\n")
    except GitError as exc:
        if exc.code != 128 or ("bare repository" in exc.detail and _checkouts(folder)):
            raise  # a bare repository among a checkout's files: SAFE keeps git out of it
        return ""


def commit_secrets(command: str, cwd: str | None, tool: str = "Bash") -> list[str]:
    """Reasons to deny a ``tool`` (Bash or PowerShell) ``command`` whose ``git commit``
    would record a live credential.

    Over-scans, so a folder change the parser misreads cannot move the commit out of
    sight: besides the folder the parser says each commit runs in, it reads the starting
    cwd and every existing folder that a folder-change word anywhere in the text names (a
    comment, a here-doc, a function body, a script block, after ``||``), up to
    MAX_FOLDERS. Fails closed: a git error, an output over MAX_DIFF_BYTES, a git
    environment override, a folder that cannot be known or too many folders is a reason.

    Text that spells ``git commit`` more often than the parser found one (a commit inside a
    double-quoted ``$(...)`` or ``bash -c``, or between two apostrophes of comments or a
    here-doc) is read as a commit of everything, in all those folders: that denies only when
    a live credential is there.
    """
    text = _shell_text(command, tool)
    # c\ommit, co''mmit, co$'mmit', com\<newline>mit
    if "commit" not in re.sub(r"[\\'\"$]", "", text):
        return []  # most commands: no parsing, no git
    if _MOVES_GIT.search(text):
        # Set anywhere in the line (export, $env:, a prefix): the check would read another
        # repository or index than the commit does.
        return ["git commit: a GIT_* repository or index override is not checked for secrets"]
    try:
        calls = list(_git_calls(_posix_text(text) if tool == "PowerShell" else text, cwd or ""))
    except ValueError:
        # Unbalanced quotes (a heredoc with an apostrophe): unreadable, so a commit in it
        # cannot be ruled out.
        return ["git commit: the command line could not be read to check it for secrets"]
    commits = [c for c in calls if c[4][:1] == ["commit"]]
    mentions, starts, dirs = _mentions(text)
    hidden = mentions > len(commits)
    if not commits and not hidden:
        return []
    # Whether a check that cannot be made denies: not for text that only talks about git
    # commit (grep "git commit").
    strict = bool(commits) or starts
    if cwd is None:
        return ["git commit: the hook input has no cwd to check it in"] if strict else []
    # The joined text and the raw one: a continuation the shell does not join cannot hide
    # a folder change.
    targets, steps, unknown = _chdir_targets(text + "\n" + command.replace("\r", "\n"))
    if hidden:
        targets |= dirs
        steps += bool(dirs)
        unknown |= any(d[:1] in ("$", "%") for d in dirs)
    reasons = [_UNFOLLOWED] if unknown and strict else []
    primary: list[tuple[str, bool, bool, list[str]]] = []
    for after, here, env, options, sub in commits:
        if here is None:
            reasons.append(_UNFOLLOWED)
            continue
        # The check would read another repository or index than the commit does.
        moved = [a.split("=")[0] for a in env if a.startswith("GIT_")] + [
            o for o in options if o in ("--git-dir", "--work-tree", "--namespace")
        ]
        if moved:
            reasons.append(f"git commit with {', '.join(moved)} is not checked for secrets")
            continue
        beyond, messages = _commit_args(sub[1:])
        primary.append((here, beyond, after, messages))
    if reasons:
        return list(dict.fromkeys(reasons))
    folders = _scan_folders([cwd, *(p[0] for p in primary)], targets, steps)
    if folders is None:
        too_many = f"git commit: the command changes to more than {MAX_FOLDERS} folders"
        return [f"{too_many}: not checked"] if strict else []
    for here, beyond, after, messages in primary:
        reasons += _check_folder(here, beyond, after, messages)
    # The other folders: one not in a repository is skipped, as is a repository already read
    # (read again when a hidden commit may take more than the visible one).
    beyond = hidden or any(p[1] for p in primary)
    after = hidden or any(p[2] for p in primary)
    near = set() if hidden else {os.path.normcase(os.path.normpath(p[0])) for p in primary}
    tops: set[str] | None = set() if hidden else None
    try:
        for folder in folders:
            if os.path.normcase(folder) in near or not (top := _toplevel(folder)):
                continue
            if tops is None:
                tops = {_toplevel(p[0]) for p in primary}
            if top not in tops:
                tops.add(top)
                found = [r for r in _check_folder(folder, beyond, after, []) if r not in reasons]
                if hidden:
                    found = [f"{r} {_HIDDEN}" for r in found if strict or not r.startswith(_FAILED)]
                reasons += found
    except (GitError, OSError) as exc:
        if strict:
            reasons.append(f"{_FAILED} ({exc})")
    return list(dict.fromkeys(reasons))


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
