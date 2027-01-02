"""Run external commands for an agent without a shell and with a narrow blast radius.

**Not an OS sandbox.** This removes the shell (no injection through
metacharacters), restricts *which* binaries and arguments are allowed, scrubs
the environment, bounds runtime and output, and pins the working directory. It
does not stop an allowed binary from doing something harmful within its own
capabilities. For untrusted code execution use a container / gVisor /
Firecracker / seccomp boundary and treat this as an additional layer inside it.
"""

from __future__ import annotations

import asyncio
import codecs
import mmap
import os
import re
import shlex
import signal
import stat
import subprocess  # noqa: S404 - the point of this module is to constrain subprocess use
import sys
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from itertools import pairwise

from agentsec.sandbox.validators import (
    MAX_PATH as _MAX_PATH,
)
from agentsec.sandbox.validators import (
    has_win32_trailing_dot_or_space,
    path_within_roots,
)
from agentsec.sandbox.validators import (
    win32_dos_path as _win32_dos_path,
)


class CommandDenied(PermissionError):
    pass


@dataclass
class ExecRule:
    """Constraints for one allowed executable."""

    executable: str  # resolved with PATH lookup at construction time
    allowed_subcommands: list[str] | None = None  # first argument must be one of these
    arg_pattern: str | None = None  # every argument must fully match this regex
    # Forbidden arguments. An option also matches its other spellings: "--output" denies
    # "--output=x" and GNU abbreviations like "--outp"; "-c" denies an attached "-cvalue"
    # and a cluster such as "-Ic". This is a backstop; allowed_options is the real control.
    deny_args: list[str] = field(default_factory=list)
    max_args: int = 16
    # Option allowlist. None leaves options unchecked (the pre-0.3 behaviour). A list
    # means every argument that starts with "-" must be one of these flags, either
    # exactly or as "--flag=value". Include "--" to let a caller end option parsing;
    # arguments after it are positional and are not checked as options, unless the "--"
    # comes right after an option (it may then be that option's value). A rule that checks its
    # arguments also refuses any that start with "@" (a response file of unchecked arguments).
    allowed_options: list[str] | None = None
    # Whole-command allowlist. A list means the argument list must equal one of these, token
    # for token. Use it when the only safe form of a command is one exact spelling, such as an
    # install that must come from the lock file (see locked_install_rules).
    exact_args: list[list[str]] | None = None
    # Fixed working directory (must be inside cwd_roots). A rule with cwd or exact_args refuses
    # a caller-supplied cwd: a relative argument means whatever the caller's directory makes it.
    cwd: str | None = None


# The lock-file-only form of each package manager's install. Lifecycle scripts are turned off
# where the tool has a switch for it: they are how a malicious package runs code on install.
_LOCKED_INSTALLS: dict[str, tuple[str, list[str]]] = {
    "pip": ("pip", ["install", "--require-hashes", "-r", "{requirements}"]),
    "uv": ("uv", ["sync", "--locked"]),
    "npm": ("npm", ["ci", "--ignore-scripts"]),
    "pnpm": ("pnpm", ["install", "--frozen-lockfile", "--ignore-scripts"]),
}


def locked_install_rules(
    tools: Sequence[str] = ("pip",),
    *,
    requirements: str = "requirements.txt",
    cwd: str | None = None,
) -> dict[str, ExecRule]:
    """Rules that let an agent install dependencies only from the project's lock file.

    An agent that runs ``pip install <name>`` installs whatever a README or a tool result
    named. These rules allow one exact command per tool and nothing else, so a package name,
    an index URL or another requirements file is refused::

        rules = locked_install_rules(["pip", "npm"], cwd=repo)
        runner = SafeCommandRunner(rules, cwd_roots=[repo])
        runner.run("pip-install")   # pip install --require-hashes -r <repo>/requirements.txt
        runner.run("npm-install")   # npm ci --ignore-scripts

    Calling ``run`` with no arguments runs that command; any other argument list is denied.
    The commands always run in ``cwd`` (the project directory; this process's working directory
    when omitted) and ``requirements`` is made absolute against it, so the caller of ``run``
    cannot aim the install at a lock file of its own in a subdirectory.
    This pins what is installed to the lock file. It does not vouch for the lock file: review
    changes to it. ``pip`` needs every requirement hash-pinned; ``npm.cmd`` and the ``pnpm.cmd``
    shim are batch files on Windows, which the runner refuses (pnpm's native ``pnpm.exe`` runs).
    """
    rules = {}
    cwd = os.path.abspath(cwd or os.getcwd())
    requirements = os.path.normpath(os.path.join(cwd, requirements))
    for tool in tools:
        if tool not in _LOCKED_INSTALLS:
            raise ValueError(
                f"no locked install for {tool!r}; choose from {sorted(_LOCKED_INSTALLS)}"
            )
        executable, args = _LOCKED_INSTALLS[tool]
        argv = [a.format(requirements=requirements) for a in args]
        rules[f"{tool}-install"] = ExecRule(executable=executable, exact_args=[argv], cwd=cwd)
    return rules


def _runnable(path: str) -> str | None:
    """``path`` itself, or on Windows ``path`` plus a PATHEXT extension, if it is an executable."""
    extensions = [""]
    if os.name == "nt":
        extensions += os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep)
    for extension in extensions:
        candidate = path + extension
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


_CYGWIN_RUNTIME = re.compile(rb"(?i)cygwin1\.dll|msys-[12]\.0\.dll")


def _uses_cygwin_runtime(path: str) -> bool:
    """True if the binary names the Cygwin or MSYS runtime DLL (in its import table)."""
    # shortcut: a byte search, not a PE import parse; a native binary that merely contains the
    # name is refused too (fails closed). Parse the imports if that ever bites.
    with open(path, "rb") as f:
        if os.fstat(f.fileno()).st_size == 0:
            return False
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return _CYGWIN_RUNTIME.search(data) is not None


# What the Cygwin/MSYS runtime re-parses: globs and braces expand (`*` to a planted `--x`),
# quotes are stripped (`'-n'`), a leading `@` reads a response file and `~` becomes the home directory.
# Any of ?*["'(){} makes it run globify, which also strips backslash escapes ('\--x)' becomes
# '--x)'), so that whole set is refused and a backslash stays literal.
# CR and LF split words there, but list2cmdline does not quote them, so 'x\n-c' becomes two arguments.
_WINDOWS_REPARSED = re.compile(r"""[*?\[\]{}()'"\r\n]|^[@~]""")
# A native launcher that forwards to a batch file (scoop's shim.exe -> tool.cmd) hands the
# arguments to cmd.exe, which runs `x&cmd` and strips `^` (`-^-output` arrives as `--output`).
_CMD_METACHARS = re.compile(r"[&|<>^]")
# cmd.exe expands %NAME% (also %NAME:~0,1% and %NAME:a=b%) when NAME is defined: these plus the
# child's environment. An undefined one stays literal, so `--format=%H %s` is left alone.
_CMD_DYNAMIC_VARS = frozenset({
    "CD", "DATE", "TIME", "RANDOM", "ERRORLEVEL", "CMDEXTVERSION", "CMDCMDLINE",
    "HIGHESTNUMANODENUMBER", "__APPDIR__", "__CD__",
})  # fmt: skip


def _cmd_expands(arg: str, env: Mapping[str, str]) -> bool:
    """True if cmd.exe would replace a %NAME% in ``arg`` with a variable's value."""
    defined = _CMD_DYNAMIC_VARS | {k.upper() for k in env}
    # Every pair of % signs, not only adjacent ones: cmd rescans after a literal one.
    marks = [i for i, c in enumerate(arg) if c == "%"]
    # A name holding a "%" is never defined, so for each % only the text up to the next %
    # (or up to a ":" before it) can name a variable: linear, not every pair of % signs.
    for i, k in pairwise(marks):
        if arg[i + 1 : i + 2] == "=":  # one of cmd's hidden per-drive directories (%=C:%)
            return True
        colon = arg.find(":", i + 1, k)
        if arg[i + 1 : k if colon < 0 else colon].upper() in defined:
            return True
    return False


try:
    codecs.lookup("mbcs")
    _HAS_MBCS = True
except LookupError:
    _HAS_MBCS = False


def _ansi_lookalike(arg: str) -> bool:
    """True if ``arg``, converted to the Windows ANSI code page with best-fit mapping (as a
    program with an ANSI main() receives it), could carry ASCII syntax the checks never saw."""
    if not _HAS_MBCS:  # no ANSI conversion off Windows (tests that only set os.name to "nt")
        return False
    try:
        arg.encode("mbcs")  # strict: no best-fit, no default character
        return False
    except UnicodeEncodeError:
        pass
    glob = False
    for ch in arg:
        try:
            ch.encode("mbcs")
        except UnicodeEncodeError:
            # "replace" is Windows' own lossy conversion: best-fit, then the default char '?'.
            lossy = ch.encode("mbcs", "replace")
            # A look-alike ('－' -> '-', '　' -> ' ', Greek alpha -> 'a'); a non-ASCII
            # result is a character the program reads as text, not syntax.
            if lossy.isascii() and lossy != b"?":
                return True
            glob = glob or lossy == b"?"
    # The rest became '?' (CJK on code page 1252). A program that globs its arguments (MinGW
    # built with wildcard expansion) matches it against files the agent can create, so a
    # leading '?' could arrive as '-o' or '@file', as could one after a leading '-', '/', '\'
    # (glob strips escapes) or '~'. A fixed ordinary first character can only match file names.
    return glob and arg.encode("mbcs", "replace")[:1] in (b"?", b"-", b"/", b"\\", b"@", b"~")


# Helpers _no_network_prefix runs before the command; the constructor refuses any in cwd_roots.
_ISOLATION_HELPERS = ("unshare", "sh", "mount", "true")


def _no_network_prefix() -> list[str] | None:
    """argv prefix that runs a command in a new, empty network namespace, or None.

    Linux only, through util-linux ``unshare`` and an unprivileged user namespace. Inside, the
    only interface is a loopback that is down, so the command cannot open a TCP or UDP
    connection or send a DNS query itself (the channel DNS-tunnelling exfiltration uses).
    Socket families a network namespace does not scope stay open: ``AF_VSOCK`` reaches
    services on the VM host (WSL2, Firecracker, Kata, Nitro parents) and ``AF_BLUETOOTH``
    local radios. Nothing here filters them; that needs seccomp (docs/SANDBOX.md).

    A network namespace does not scope pathname Unix sockets, and host daemons behind them
    resolve names and connect for the caller: systemd-resolved (nss-resolve) and nscd, D-Bus,
    docker.sock. So the command also gets a new mount namespace with an empty tmpfs over
    ``/run`` (and ``/var/run`` where it is not a link to it), and a new PID namespace with its
    own ``/proc`` so ``/proc/<host pid>/root/run`` cannot lead back. The command runs in a
    nested user namespace, where those mounts are locked and cannot be unmounted. Sockets
    elsewhere (``/tmp``, the home directory, ``cwd_roots``) stay reachable. Probed once with
    ``true``.

    The first argument after the prefix is the working directory. The script changes into it
    by absolute path after mounting: the directory Popen set still points into the host mount,
    so a workdir under ``/run`` would reach every host socket there by relative path. It fails
    (exit 125) instead. ``--kill-child`` makes the namespace's PID 1 die with ``unshare``, so
    killing the process group on timeout takes the whole namespace down even if the command
    called ``setsid()``.
    """
    if not sys.platform.startswith("linux"):
        return None
    found = [_find_executable(name) for name in _ISOLATION_HELPERS]
    if None in found:
        return None
    # Keep each found name: on Alpine sh and mount are links to busybox, which started as
    # "busybox" would take "-c" and "-t" for applet names.
    unshare, sh, mount, probe = (_keep_name(p) for p in found if p is not None)
    # Positional arguments reach the command through "$@" untouched; the script is fixed.
    script = (
        'for d in /run /var/run; do [ -d "$d" ] && [ ! -L "$d" ] || continue; '
        f'{shlex.quote(mount)} -t tmpfs -o nosuid,nodev,mode=755 agentsec "$d" || exit 125; '
        'done; cd "$1" || exit 125; shift; '
        f'exec {shlex.quote(unshare)} --user --mount --map-current-user -- "$@"'
    )
    # Mounting needs uid 0 in the outer namespace; the nested one locks the mounts.
    prefix = [
        unshare, "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
        "--map-root-user", "--", sh, "-c", script, "sh",
    ]  # fmt: skip
    try:
        ok = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [*prefix, "/", probe], env={}, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=5, check=False,
        ).returncode == 0  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        ok = False
    return prefix if ok else None


def _keep_name(found: str) -> str:
    """``found`` with its directory resolved but its own name kept, for use as argv[0]."""
    return os.path.join(os.path.realpath(os.path.dirname(found)), os.path.basename(found))


def _lookup_dir_in_roots(path: str, roots: Sequence[str]) -> str | None:
    """First directory inside ``roots`` in which resolving ``path`` looks up a name, or None.

    Starting a program by path follows every symlink again at exec time, so a link (or a
    directory on the way) that sits in a directory the agent can write could be swapped after
    the constructor checked the target. On Windows ``path`` must be a plain drive path
    (``X:\\...``); junctions and symlinks count as links there.
    """
    if os.name == "nt":
        # Win32 collapses ".." lexically before the lookup, so do the same.
        drive, rest = os.path.splitdrive(os.path.abspath(path))
        todo, cur = re.split(r"[\\/]", rest)[::-1], drive + "\\"
    else:
        todo, cur = path.split("/")[::-1], "/"
    hops = 0
    while todo:
        name = todo.pop()
        if name in ("", "."):
            continue
        if name == "..":
            cur = os.path.dirname(cur)  # cur is already resolved, so this is the real parent
            continue
        # Windows: realpath expands 8.3 short names (SBROOT~1), which the roots check refuses.
        if path_within_roots(os.path.realpath(cur) if os.name == "nt" else cur, roots)[0]:
            return cur
        nxt = os.path.join(cur, name)
        if _is_link(nxt):
            hops += 1
            if hops > 40:  # the kernel's ELOOP limit; refuse rather than loop
                return nxt
            try:
                target = os.readlink(nxt)
            except OSError:  # a reparse point that is no link (cloud file, dedup): unknown
                return nxt
            if os.name == "nt":
                if target.startswith("\\\\?\\"):
                    target = target[4:]
                tdrive, target = os.path.splitdrive(target)
                if tdrive and not (len(tdrive) == 2 and tdrive[1] == ":"):
                    return nxt  # UNC or volume GUID target: not followed here
                if tdrive or target.startswith(("\\", "/")):
                    cur = (tdrive or os.path.splitdrive(cur)[0]) + "\\"
                todo.extend(re.split(r"[\\/]", target)[::-1])
                continue
            if target.startswith("/"):
                cur = "/"
            todo.extend(target.split("/")[::-1])
        else:
            cur = nxt
    return None


def _find_executable(name: str) -> str | None:
    """PATH lookup that never consults the current directory.

    ``shutil.which("git")`` on Windows tries the current directory before PATH, and an empty
    or relative PATH entry means the current directory everywhere, so a ``git.exe`` planted in
    a cloned repository would be the one that runs. ``shutil.which`` is not used for
    directory-qualified names either: before Python 3.12 it skips PATHEXT when the name has a
    directory part, so ``<dir>/git`` never matches ``<dir>/git.exe``.
    """
    if os.path.dirname(name):
        return _runnable(name)  # an explicit path is looked up as given, not searched for
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if os.path.isabs(entry):
            found = _runnable(os.path.join(entry, name))
            if found is not None:
                return found
    return None


def _fallback_path() -> str:
    """PATH for a child whose own PATH has no usable entry."""
    if os.name == "nt":
        # os.defpath is "C:\bin" there: usually absent, and any signed-in user may create it.
        return os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32")
    return os.defpath


def _absolute_dir(entry: str) -> bool:
    if os.name == "nt":
        # Python 3.12 calls "\\dir" absolute; it is relative to the cwd's drive. "C:dir" is not.
        # Plain "X:\..." only: the roots check refuses UNC and device spellings of a root
        # (\\?\C:\..., \\localhost\C$\...) rather than placing them, and they would pass.
        drive = os.path.splitdrive(entry)[0]
        return len(drive) == 2 and drive[1] == ":" and os.path.isabs(entry)
    return os.path.isabs(entry)


def _safe_path(value: str, roots: Sequence[str]) -> str:
    """``value`` (a PATH) with only absolute entries outside ``roots``; "" if none is left.

    The caller must not pass "" on: an empty PATH is one empty entry, the cwd, to execvp.
    """
    entries = value.split(os.pathsep)
    if os.name == "nt":
        # Windows accepts "C:\Program Files\x" quoted in PATH; keep it, unquoted. An odd quote
        # count means a ";" inside quotes split the entry: drop the pieces, don't reassemble.
        entries = [e.strip('"') for e in entries if e.count('"') % 2 == 0]
    return os.pathsep.join(e for e in entries if _safe_entry(e, roots))


def _dir_in_roots(entry: str, roots: Sequence[str]) -> bool:
    """True if looking up a name in directory ``entry`` reaches a place the agent can write.

    Also catches a link (on Windows a junction too) on the way that sits in a root, which the
    agent could repoint after this check. Windows spellings the roots check refuses rather than
    places (a stream ":", a trailing dot or space, an overlong path) count as inside.
    """
    if os.name == "nt" and (
        ":" in os.path.splitdrive(entry)[1]
        or has_win32_trailing_dot_or_space(entry)
        or len(entry) > _MAX_PATH
    ):
        return True
    return _lookup_dir_in_roots(os.path.join(entry, "x"), roots) is not None


def _is_link(path: str) -> bool:
    """A symlink, or on Windows any reparse point (a junction is not ``islink`` there)."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    reparse = getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if reparse and not stat.S_ISLNK(st.st_mode):
        # OneDrive placeholders (IO_REPARSE_TAG_CLOUD, CLOUD_1..F) and dedup files are ordinary
        # entries readlink cannot read; any other unreadable reparse point stays fail-closed.
        tag = getattr(st, "st_reparse_tag", 0)
        if tag & 0xFFFF0FFF == 0x9000001A or tag == 0x80000013:
            return False
    return stat.S_ISLNK(st.st_mode) or bool(reparse)


# Search paths an interpreter or loader reads from the environment; an empty or relative
# entry means the agent-writable cwd, like PATH. The second set names files or directories
# loaded at start, the third option strings whose flags below load code.
_SEARCH_PATH_VARS = frozenset({
    "PYTHONPATH", "NODE_PATH", "PERL5LIB", "PERLLIB", "RUBYLIB", "GEM_PATH", "CLASSPATH",
    "PSMODULEPATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH",
    "GCONV_PATH",
})  # fmt: skip
_STARTUP_FILE_VARS = frozenset({
    "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONSTARTUP", "BASH_ENV", "ENV", "PYTHONHOME",
    "PYTHONUSERBASE", "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "SSL_CERT_FILE",
    "SSL_CERT_DIR", "DOTNET_STARTUP_HOOKS", "CORECLR_PROFILER_PATH", "CORECLR_PROFILER_PATH_32",
    "CORECLR_PROFILER_PATH_64", "COR_PROFILER_PATH", "COR_PROFILER_PATH_32", "COR_PROFILER_PATH_64",
    "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "LD_AUDIT",
    "PYTHONPYCACHEPREFIX", "DOTNET_ADDITIONAL_DEPS", "DOTNET_ROOT", "DOTNET_ROOT(X86)",
    "DOTNET_ROOT_X64", "DOTNET_ROOT_X86", "DOTNET_ROOT_ARM64", "RUBYGEMS_GEMDEPS",
})  # fmt: skip
# "@", -XX:VMOptionsFile= and -XX:Flags= are argument files, -Xrun names a native library; the -D properties are path lists the JVM loads
# classes or libraries from.
_JAVA_LOAD_FLAGS = (
    "-javaagent", "-agentpath", "-agentlib", "-Xrun", "-Xbootclasspath", "@",
    "-XX:VMOptionsFile=", "-XX:Flags=",
    "-Djava.library.path", "-Dsun.boot.library.path", "-Djava.class.path", "-Djava.ext.dirs",
    "-Djava.endorsed.dirs",
)  # fmt: skip
# Launcher options with a path list value, matched by whole name ("-p" is not "-polyglot").
_JAVA_PATH_OPTIONS = (
    "--class-path", "-cp", "-classpath", "--module-path", "-p", "--upgrade-module-path",
    "--patch-module",
)  # fmt: skip
_NODE_LOAD_FLAGS = (
    "--require", "--import", "--experimental-loader", "--loader", "-r", "--env-file",
    "--env-file-if-exists", "--experimental-config-file", "--openssl-config", "--snapshot-blob",
)  # fmt: skip
_LOAD_FLAGS = {
    "NODE_OPTIONS": _NODE_LOAD_FLAGS,
    "RUBYOPT": ("-r", "-I"),
    "PERL5OPT": ("-M", "-m", "-I"),
    "JAVA_TOOL_OPTIONS": _JAVA_LOAD_FLAGS,
    "_JAVA_OPTIONS": _JAVA_LOAD_FLAGS,
    "JDK_JAVA_OPTIONS": _JAVA_LOAD_FLAGS,
}
# Git runs commands that the repository's own config names (.git/config is agent-writable in
# cwd_roots). Config given in the environment outranks it; most values here are what git does
# without the setting, so normal use is unchanged. The editors are ":", which git never starts
# (there is no terminal anyway), and submodule recursion is off: a submodule's own config is
# not listed below. diff.external has no such value (empty
# fails), so diff, log, show, blame, annotate, whatchanged, reflog show and stash list/show get
# --no-ext-diff --no-textconv instead, and cat-file and grep may not ask for textconv or
# filters. range-diff (its inner log takes no flags from us) and difftool/mergetool (they run
# the config's tool command) are refused, and so is commit -v (its diff takes no --no-textconv).
# Per-name keys (filter and merge drivers, tar formats, remotes) are listed before each command.
# Config-defined hooks (hook.<name>.command, git 2.54+) ignore core.hooksPath, so every
# githooks(5) event is also switched off with hook.<event>.enabled.
_GIT_HOOK_EVENTS = (
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
    "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout",
    "post-merge", "pre-push", "pre-receive", "update", "proc-receive", "post-receive",
    "post-update", "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite",
    "sendemail-validate", "fsmonitor-watchman", "post-index-change", "p4-changelist",
    "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
)  # fmt: skip
_NULL_PROGRAM = os.devnull if os.name == "posix" else "\\\\.\\NUL"
_GIT_SAFE_CONFIG = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", _NULL_PROGRAM),
    ("core.pager", "cat"),
    ("protocol.ext.allow", "never"),
    ("log.showSignature", "false"),
    ("commit.gpgSign", "false"),
    ("tag.gpgSign", "false"),
    ("commit.verbose", "false"),
    ("core.editor", ":"),
    ("sequence.editor", ":"),
    ("fetch.recurseSubmodules", "false"),
    ("push.recurseSubmodules", "no"),
    ("submodule.recurse", "false"),
    ("diff.ignoreSubmodules", "dirty"),
    # --submodule=diff runs `git diff` inside the submodule, with its config and without ours.
    ("diff.submodule", "short"),
    # The summary runs `git log` inside each submodule, with its config.
    ("status.submoduleSummary", "false"),
    # A %G format can come from config (format.pretty, pretty.<name>), so no signing program
    # runs at all: verifying reports no signature, signing fails.
    *((f"gpg{fmt}.program", _NULL_PROGRAM) for fmt in ("", ".openpgp", ".x509", ".ssh")),
    ("gpg.ssh.defaultKeyCommand", ""),
    *((f"hook.{event}.enabled", "false") for event in _GIT_HOOK_EVENTS),
    # A local-path or file:// remote starts receive-pack/upload-pack as a child that drops the
    # GIT_CONFIG_* pins above, so it would run the target repository's hooks and config.
    ("protocol.file.allow", "never"),
    # A misspelled subcommand must not become an alias the refusal below never matched.
    ("help.autocorrect", "0"),
    # A "%n" there adds lines, such as "exec <cmd>", to the todo list of a plain rebase.
    ("rebase.instructionFormat", "%s"),
)
_GIT_EXT_DIFF_SUBCOMMANDS = ("diff", "log", "show", "blame", "annotate", "whatchanged")
# reflog's other subcommands reject diff options; bare "git reflog [<opts>]" is "reflog show".
_GIT_REFLOG_NO_DIFF = ("list", "expire", "delete", "exists", "drop", "write")
# hook run --allow-unknown-hook-name runs a config hook under any event name; filter-branch
# runs its --*-filter shell commands; send-email runs sendemail.sendmailCmd/smtpServer and the
# --*-cmd options; imap-send runs imap.tunnel; daemon listens and runs --access-hook;
# instaweb starts a web server and browser it names.
_GIT_REFUSED_SUBCOMMANDS = (
    "range-diff", "difftool", "mergetool", "hook", "filter-branch", "send-email", "imap-send",
    "daemon", "instaweb",
)  # fmt: skip
# Refused for what they do rather than for config they read.
_GIT_ESCAPING_SUBCOMMANDS = {
    # start/register add an OS scheduled job that runs git later with none of the config pins,
    # timeout or namespace below; run --schedule's prefetch fetches every remote.
    "maintenance": "it schedules git runs outside the runner (no config pins, timeout or "
    "namespace)",
    # Runs `git -C <repo> <any subcommand>` for each repository a config key names: every check
    # here reads args[0], and the repositories are never checked against cwd_roots.
    "for-each-repo": "it runs any git subcommand, in repositories its config names, past "
    "these checks",
    # Transport helpers run as subcommands: remote-ext runs the command its argument names,
    # remote-fd talks over file descriptors its argument names. Nothing needs them directly.
    "remote-ext": "it is a transport helper that runs the command its argument names",
    "remote-fd": "it is a transport helper for file descriptors its argument names",
    "merge-index": "it runs the program its argument names",
    "shell": "it runs the command its argument names",
}
# bisect view/visualize start `git <args...>` and run starts a program. git reads the form from
# the first argument only; a custom term (bisect start --term-new) is not on the list.
_GIT_BISECT_FORMS = frozenset({
    "start", "bad", "good", "new", "old", "terms", "skip", "next", "reset", "replay", "log",
})  # fmt: skip
# Subcommand spelling: Windows finds libexec scripts (git-<name>) case-insensitively, so
# "Filter-Branch" would get past the lists above, and "--" names internal helpers
# (difftool--helper, submodule--helper foreach, web--browse) that run commands.
_GIT_SUBCOMMAND_NAME = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
_GIT_NO_CONVERT = ("--no-ext-diff", "--no-textconv")
# Global options allowed before the subcommand, exact spelling only: none changes what git runs
# or which repository and config it reads. Any other option there is refused.
_GIT_HARMLESS_GLOBALS = frozenset({
    "-P", "--no-pager", "--no-replace-objects", "--no-optional-locks", "--no-advice",
    "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs",
})  # fmt: skip
# Repository config that names a command (or a transport that runs one) under a name the agent
# picks, so the environment can't pin it: archive runs tar.<format>.command (tgz and tar.gz too,
# and a format picked by -o x.<format>), fetch/ls-remote/pull/clone run remote.<name>.uploadpack,
# push runs receivepack, and a partial clone fetches lazily from any subcommand. Before each git
# command the runner lists the config and refuses if local or worktree scope (includes too) sets one.
_GIT_CONFIG_LISTING = (
    "config", "--show-scope", "-z", "--get-regexp",
    r"^((tar|remotes?|url|core|credential|submodule|filter|merge|diff|gpg|pager|trailer"
    r"|interactive|browser|man|web|extensions|alias|difftool|mergetool|include|includeif|gc"
    r"|lfs)\.|branch\..*\.mergeoptions$)",
)  # fmt: skip
# Refused for every subcommand: filters run on changed files (status, diff, add), merge drivers
# in merge/rebase/stash, trailer commands in commit --trailer. An includeIf may not hold now but
# hold later in the same command (stash branch, worktree add), and git lists no key of a file it
# does not include yet. The lfs keys run commands through the stock LFS filter allowed below.
_GIT_COMMAND_KEYS = re.compile(
    r"tar\..+\.command|remote\..+\.(uploadpack|receivepack|vcs)|url\.ext::.*"
    r"|core\.alternaterefscommand|submodule\..+\.update|filter\..+\.(clean|smudge|process)"
    r"|merge\..+\.driver|pager\..+"
    r"|trailer\..+\.(command|cmd)|interactive\.difffilter|(browser|man)\..+\.(cmd|path)"
    r"|web\.browser|(difftool|mergetool)\..+\.(cmd|path)|includeif\..+\.path"
    r"|gc\.recentobjectshook|lfs\.extension\..+\.(clean|smudge)"
    r"|lfs\.customtransfer\..+\.(path|args)"
)
# git starts `git <prefix>-<name>` for a <name>:: URL, a merge strategy and a credential helper.
# With no such program an alias of that name runs, whatever subcommand was typed.
_GIT_PREFIX_ALIASES = ("alias.remote-", "alias.merge-", "alias.credential-")
# Transport commands: refused for subcommands that reach a remote (and all, in a partial clone).
# The plumbing counts too: http-fetch/http-push and the remote-<scheme> helpers ask
# credential.helper and core.askPass on a 401, and git-lfs asks `git credential`.
_GIT_NETWORK_KEYS = re.compile(r"core\.(sshcommand|gitproxy|askpass)|credential\.(.+\.)?helper")
_GIT_NETWORK_SUBCOMMANDS = frozenset({
    "fetch", "pull", "push", "ls-remote", "clone", "submodule", "remote",
    "fetch-pack", "send-pack", "request-pull", "credential", "http-fetch", "http-push",
    "remote-http", "remote-https", "remote-ftp", "remote-ftps", "upload-pack", "receive-pack",
    "lfs", "subtree", "svn", "p4", "cvsimport", "cvsexportcommit", "archimport",
})  # fmt: skip
# Subcommands that write files through the smudge filter: with LFS set up in any scope, git-lfs
# downloads from inside that filter, so these reach the network too.
_GIT_SMUDGE_SUBCOMMANDS = frozenset({
    "checkout", "switch", "restore", "reset", "merge", "rebase", "cherry-pick", "revert", "am",
    "stash", "worktree", "read-tree", "checkout-index", "archive", "cat-file", "apply", "bisect",
    "sparse-checkout", "merge-recursive", "merge-resolve", "merge-octopus", "merge-subtree",
    "merge-recursive-ours", "merge-recursive-theirs", "merge-one-file", "quiltimport",
})  # fmt: skip
# A config file the repository includes from cwd_roots can appear or change while one of these
# runs (a checkout, .git/COMMIT_EDITMSG), after the listing and before the next git process.
_GIT_LATE_CONFIG_SUBCOMMANDS = _GIT_SMUDGE_SUBCOMMANDS | {
    "commit", "pull", "subtree", "svn", "p4", "cvsimport", "cvsexportcommit", "archimport", "lfs",
}  # fmt: skip
_GIT_LFS_DOWNLOAD_KEYS = ("filter.lfs.smudge", "filter.lfs.process")
# Signing programs: refused for subcommands that sign or verify, and for a signature format
# (%G?, %(signature)) or --show-signature (log.showSignature is pinned off).
_GIT_GPG_KEYS = re.compile(r"gpg\.program|gpg\..+\.program|gpg\.ssh\.defaultkeycommand")
_GIT_SIGNING_SUBCOMMANDS = frozenset({
    "commit", "tag", "merge", "pull", "rebase", "cherry-pick", "revert", "am", "push",
    "verify-commit", "verify-tag", "commit-tree", "for-each-ref", "fmt-merge-msg", "subtree",
})  # fmt: skip
# Diff drivers: refused unless the subcommand gets --no-ext-diff --no-textconv.
_GIT_DIFF_KEYS = re.compile(r"diff\.external|diff\..+\.(command|textconv)")
# The stock values `git lfs install --local` writes; any other filter command is refused.
_GIT_LFS_FILTER = {
    "filter.lfs.clean": "git-lfs clean -- %f",
    "filter.lfs.smudge": "git-lfs smudge -- %f",
    "filter.lfs.process": "git-lfs filter-process",
}
_GIT_BOOLEANS = ("", "true", "false", "yes", "no", "on", "off", "1", "0")


def _git_partial_clone(listing: bytes) -> bool:
    """The repository's own config, as listed, makes it a partial clone (git fetches lazily)."""
    fields = listing.decode("utf-8", "replace").split("\0")
    for scope, item in zip(fields[::2], fields[1::2], strict=False):
        key, _, value = item.partition("\n")
        if scope in ("local", "worktree") and (
            key.lower() == "extensions.partialclone"
            or (
                re.fullmatch(r"remote\..+\.promisor", key.lower())
                and value.lower() not in ("false", "no", "off", "0")
            )
        ):
            return True
    return False


def _git_command_key(listing: bytes, args: Sequence[str] = ()) -> str | None:
    """The first repository-scope key in ``git config --show-scope -z`` output that would run
    a command for ``git *args``."""
    fields = listing.decode("utf-8", "replace").split("\0")
    local = []
    lfs = False
    for scope, item in zip(fields[::2], fields[1::2], strict=False):
        key, _, value = item.partition("\n")
        lfs = lfs or key.lower() in _GIT_LFS_DOWNLOAD_KEYS  # usually in global or system config
        if scope in ("local", "worktree"):
            local.append((key.lower(), value))
    sub, rest = (args[0], args[1:]) if args else ("", ())
    network = (
        _git_partial_clone(listing)
        or sub in _GIT_NETWORK_SUBCOMMANDS
        or (lfs and sub in _GIT_SMUDGE_SUBCOMMANDS)
    )
    signs = (
        sub in _GIT_SIGNING_SUBCOMMANDS
        or _git_option(rest, "--show-signature")
        or any("%G" in a or "%(signature" in a for a in rest)
    )
    for key, value in local:
        if signs and _GIT_GPG_KEYS.fullmatch(key):
            return key
        # An alias ("!cmd" runs a command); git only consults it when no builtin has the name.
        # Newer git also reads [alias "name"] command = ... (alias.<name>.command); any key in
        # that subsection is refused.
        if sub and (key == f"alias.{sub.lower()}" or key.startswith(f"alias.{sub.lower()}.")):
            return key
        if key.startswith(_GIT_PREFIX_ALIASES):
            return key
        # `fetch --all` and `remote update` pass these names to a child `git fetch`, as options.
        if key.startswith("remote.-") or (
            key.startswith("remotes.") and any(w.startswith("-") for w in value.split())
        ):
            return key
        if _GIT_COMMAND_KEYS.fullmatch(key):
            benign = (
                # submodule update runs submodule.<name>.update = !<command>; merge etc. are fine
                (key.startswith("submodule.") and not value.startswith("!"))
                or (key.startswith("pager.") and value.lower() in _GIT_BOOLEANS)
                or _GIT_LFS_FILTER.get(key) == value
            )
            if not benign:
                return key
        if network and _GIT_NETWORK_KEYS.fullmatch(key):
            return key
        if _GIT_DIFF_KEYS.fullmatch(key) and not _git_shows_diffs(args):
            return key
        # worktree remove runs `git status` in the other worktree, whose own config.worktree
        # is not listed here.
        if (
            sub == "worktree"
            and "remove" in rest
            and key == "extensions.worktreeconfig"
            and value.lower() not in ("false", "no", "off", "0")
        ):
            return key
    return None


def _git_convert_option(a: str) -> bool:
    """``a`` is git's --textconv or --filters, or an abbreviation git accepts for one."""
    return len(a) > 2 and ("--textconv".startswith(a) or a == "--filters")


def _git_shows_diffs(args: Sequence[str]) -> bool:
    """``git *args`` can print a patch and takes --no-ext-diff --no-textconv."""
    sub, rest = (args[0], args[1:]) if args else ("", ())
    return (
        sub in _GIT_EXT_DIFF_SUBCOMMANDS
        or (sub == "reflog" and not (rest and rest[0] in _GIT_REFLOG_NO_DIFF))
        or (sub == "stash" and bool(rest) and rest[0] in ("list", "show"))
    )


def _git_parsed(args: Sequence[str]) -> Sequence[str]:
    """The part of ``args`` git may still read as options: up to a "--" (or --end-of-options)
    that does not follow an option. One that does may be that option's value (grep -e -- -O<cmd>),
    so it ends nothing, as in :func:`check_options`."""
    after_option = False
    for i, a in enumerate(args):
        if a in ("--", "--end-of-options"):
            if not after_option:
                return args[:i]
            after_option = False
        else:
            after_option = _is_option_like(a)
    return args


def _git_option(args: Sequence[str], long: str, short: str = "", takes_value: str = "") -> bool:
    """``args`` (after the subcommand) pass ``long``, an abbreviation of it, or ``short`` in a
    short cluster; ``takes_value`` letters take the rest of their word (-msave, -Fv)."""
    for a in _git_parsed(args):
        name = a.split("=", 1)[0]
        if a[:2] == "--" and len(name) > 2 and long.startswith(name):
            return True  # an ambiguous prefix is an error in git, so refusing it costs nothing
        if short and a[:1] == "-" != a[1:2]:
            for c in a[1:]:
                if c == short:
                    return True
                if c in takes_value:
                    break
    return False


# Short options of commit and status whose value is the rest of the word.
_GIT_VERBOSE_VALUES = {"commit": "mFcCtuS", "status": "uM"}


def _git_verbose(args: Sequence[str]) -> bool:
    """``git *args`` is a commit or status asking for -v/--verbose, whose diff runs textconv."""
    values = _GIT_VERBOSE_VALUES.get(args[0]) if args else None
    return values is not None and _git_option(args[1:], "--verbose", "v", values)


def _git_submodule_diff(args: Sequence[str]) -> bool:
    """``args`` pass --submodule with a value other than short or log (diff runs `git diff`
    inside the submodule). Its value takes "="; a following "diff" is refused anyway."""
    for i, a in enumerate(_git_parsed(args)):
        name, eq, value = a.partition("=")
        if len(name) > 2 and "--submodule".startswith(name):
            if value.lower() not in ("", "short", "log"):
                return True
            if not eq and args[i + 1 : i + 2] and args[i + 1].lower() == "diff":
                return True
    return False


# These drop a "--" and pass the words after it to another git command, which reads them as
# options. No repository, remote group or refspec starts with "-".
_GIT_RERUNS_GIT = frozenset({
    "fetch", "pull", "remote", "subtree", "request-pull", "svn", "p4", "cvsimport",
    "cvsexportcommit", "archimport", "quiltimport", "lfs",
})  # fmt: skip


def _git_hidden_option(args: Sequence[str]) -> bool:
    """``git *args`` hides an option for a child git command behind "--"."""
    if not args or args[0] not in _GIT_RERUNS_GIT:
        return False
    end = next((i for i, a in enumerate(args) if a in ("--", "--end-of-options")), len(args))
    return any(_is_option_like(a) for a in args[end + 1 :] if a != "--")


def _git_runs_option_command(args: Sequence[str]) -> bool:
    """``git *args`` passes an option whose value is a command (or config naming one) to run,
    or works in another repository (a submodule, archive --remote) whose config isn't listed."""
    sub, rest = (args[0], args[1:]) if args else ("", ())
    words = [a for a in rest if not a.startswith("-")]
    return (
        any(_git_option(rest, o) for o in ("--upload-pack", "--receive-pack", "--exec"))
        or _git_option(rest, "--recurse-submodules")
        or (sub == "archive" and _git_option(rest, "--remote"))
        or _git_submodule_diff(rest)
        or _git_hidden_option(args)
        # submodule update/foreach/sync run git, or a command, inside each submodule
        or (sub == "submodule" and words[:1] not in ([], ["status"]))
        # status --recursive reads the index inside each one, which runs its core.fsmonitor
        or (sub == "submodule" and _git_option(rest, "--recursive"))
        or (sub in ("ls-remote", "clone") and _git_option(rest, "", "u", "objc"))
        or (sub == "rebase" and _git_option(rest, "", "x", "sXCS"))
        # grep -O[<cmd>] / --open-files-in-pager[=<cmd>] runs <cmd> on the matching files
        or (sub == "grep" and _git_option(rest, "--open-files-in-pager", "O", "ABCefm"))
        or (sub == "bisect" and bool(rest) and rest[0] not in _GIT_BISECT_FORMS)
        or (sub == "clone" and _git_option(rest, "--config", "c", "obju"))
        or (sub in ("clone", "init") and _git_option(rest, "--template"))
        # global and system config live outside the roots and are not listed before a command,
        # so a written core.sshCommand there would run on the next push; --file writes anywhere
        or (
            sub == "config"
            and (
                _git_option(rest, "--global")
                or _git_option(rest, "--system")
                or _git_option(rest, "--file", "f")
            )
        )
    )


def _git_no_convert(args: list[str]) -> list[str]:
    """``args`` with --no-ext-diff --no-textconv after the caller's options, so they win."""
    end = next((i for i, a in enumerate(args) if a in ("--", "--end-of-options")), len(args))
    # Twice: a caller's last option may take the next argument as its value (--line-prefix).
    return [*args[:end], *_GIT_NO_CONVERT, *_GIT_NO_CONVERT, *args[end:]]


def _git_env(
    base: Mapping[str, str], pairs: Sequence[tuple[str, str]] = _GIT_SAFE_CONFIG
) -> dict[str, str]:
    """``base`` plus GIT_CONFIG_COUNT entries for ``pairs``, after any already set."""
    out = dict(base)
    count = next((k for k in out if k.upper() == "GIT_CONFIG_COUNT"), "GIT_CONFIG_COUNT")
    n = int(out.get(count) or 0)
    for i, (key, value) in enumerate(pairs, n):
        out[f"GIT_CONFIG_KEY_{i}"] = key
        out[f"GIT_CONFIG_VALUE_{i}"] = value
    out[count] = str(n + len(pairs))
    return out


# A submodule's own config is never listed, and the superproject's status/diff run `git status`
# inside each submodule (its filters) unless told to ignore its work tree. diff.ignoreSubmodules
# is pinned to dirty, but submodule.<name>.ignore (in .gitmodules or .git/config) outranks it,
# so it is pinned per name too.
_GIT_SUBMODULE_CAP = 64


def _git_submodule_names(keys: Sequence[str]) -> set[str]:
    """The <name> of every submodule.<name>.<var> in ``keys`` (case kept: names are)."""
    return {
        k[len("submodule.") : k.rindex(".")]
        for k in keys
        if k[:10].lower() == "submodule." and k.count(".") >= 2
    }


def _git_ignore_submodules_off(args: Sequence[str]) -> bool:
    """``git *args`` passes --ignore-submodules=none/untracked, which looks inside submodules.
    A bare --ignore-submodules means all."""
    for a in _git_parsed(args[1:]):
        name, _, value = a.partition("=")
        if len(name) > 2 and "--ignore-submodules".startswith(name):
            if value.lower() not in ("", "dirty", "all"):
                return True
    return False


# These run `git status` inside a nested repository (a gitlink in the index) when they match it,
# with that repository's own config and hooks and without the pins, whatever the ignore setting.
_GIT_NESTED_BY_PATH = ("add", "stage", "rm")
# These (and describe --dirty/--broken) do so only for a gitlink .gitmodules does not name, which the
# per-name ignore pin cannot cover: they start diff-index or diff-files, which skip the general pin.
_GIT_NESTED_UNNAMED = (
    "stash", "rebase", "merge", "pull", "subtree", "svn", "p4", "cvsexportcommit", "lfs",
)  # fmt: skip
_GIT_INDEX_BYTES = 64 << 20  # index listing; about 500 000 files, more is refused


# Options of add, stage and rm that take no value. Any other (--chmod, -U, --inter-hunk-context, an
# abbreviation) may take the next word, which would then be counted as a path.
_GIT_VALUELESS = re.compile(
    r"-[nvfipuANqr]+|--[a-z-]+=.*|--(no-)?(dry-run|verbose|force|interactive|patch|edit|update|all"
    r"|renormalize|intent-to-add|ignore-removal|refresh|ignore-errors|ignore-missing|sparse"
    r"|cached|quiet|ignore-unmatch)",
    re.DOTALL,
)


def _git_pathspecs(args: Sequence[str]) -> list[str]:
    """The paths ``git *args`` (add, stage or rm) is limited to, or [] for the whole work tree."""
    end = args.index("--") if "--" in args else len(args)
    if any(a.startswith("-") and not _GIT_VALUELESS.fullmatch(a) for a in args[1:end]):
        return []
    paths = [a for a in args[1:end] if not a.startswith("-")] + list(args[end + 1 :])
    if (
        "--end-of-options" in args
        or any(p.startswith(":") for p in paths)  # magic: ":/" is the top, ":!x" excludes
        or _git_option(args[1:], "--pathspec-from-file")
    ):
        return []
    return paths


def _git_nested_checkout(tree: str, path: bytes) -> bool:
    """The gitlink ``path`` is checked out as a repository; without one git runs nothing there."""
    try:
        return os.path.lexists(os.path.join(tree, os.fsdecode(path), ".git"))
    except UnicodeDecodeError:  # Windows: git maps such a name in its own way
        return True


# A command that changes the work tree can bring in another .gitmodules, and then looks inside a
# nested repository by the names and ignore values in that one (checkout, stash branch and any
# --autostash do). So names are also taken from every version the repository holds.
_GIT_CHANGES_GITMODULES = (_GIT_SMUDGE_SUBCOMMANDS | {"lfs"}) - {"archive", "cat-file", "worktree"}
# These bring in commits that nothing here has seen. Only their autostash looks inside afterwards.
_GIT_UNSEEN_COMMITS = ("pull", "subtree", "svn", "p4", "cvsimport")
_GIT_NO_AUTOSTASH = tuple((f"{c}.autoStash", "false") for c in ("merge", "rebase", "pull"))
# .gitmodules and its NTFS short names; matched without regard to case.
_GIT_GITMODULES_PATHS = (".gitmodules", "gitmod~[1-4]", "gi7eba~[0-9]")
_GIT_GITMODULES_NAME = re.compile(rb"\.gitmodules|gitmod~[1-4]|gi7eba~[0-9]", re.IGNORECASE)
_GIT_SUBMODULE_HEADER = re.compile(
    rb'\[submodule((?:\.[-.a-z0-9]*)?)(?:[^\S\n]+"((?:[^"\\\n]|\\[^\n])*)")?\]', re.IGNORECASE
)
_GIT_WALK_DIRS = 20_000


def _git_header_names(text: bytes) -> set[str]:
    """The <name> of every [submodule "<name>"] line in ``text``, commented out or not: merging
    two versions can turn a comment or a continued value into a section."""
    names = set()
    for dotted, quoted in _GIT_SUBMODULE_HEADER.findall(text):
        parts = [dotted[1:].lower()] if dotted else []
        parts += [re.sub(rb"\\(.)", rb"\1", quoted)] if quoted else []
        if parts:
            names.add(b".".join(parts).decode())
    return names


def _git_real(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _git_repository_below(
    tops: Sequence[str], git_dir: str, gitfile: str, huge: set[tuple[str, ...]]
) -> bool:
    """Some directory in ``tops`` has a .git other than the repository's own, or there are too many
    to tell (kept in ``huge``, so that only the first look pays for it). Its own is the one that is
    ``git_dir``, or the file ``gitfile`` that names it: a .git at the top of the work tree need not
    be. The index cannot say: the command may be what adds the gitlink for a directory that is
    already there."""
    if tuple(tops) in huge:
        return True
    own, gitfile = _git_real(git_dir), os.path.normcase(gitfile)
    stack, seen = [os.path.realpath(t) for t in tops], 0
    while stack:
        seen += 1
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    if (
                        e.name.lower() == ".git"
                        and os.path.normcase(e.path) != gitfile
                        and _git_real(e.path) != own
                    ):
                        return True
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
        except OSError:
            return True
        if seen > _GIT_WALK_DIRS:
            huge.add(tuple(tops))
            return True
    return False


# Git reads the commits a gitlink names inside the nested repository: submodule status,
# --submodule=log, and any merge where both sides changed it. If one is missing there and that
# repository is a partial clone, git fetches it with that repository's config, which can name a
# program (core.sshCommand). GIT_NO_LAZY_FETCH stops that. Git 2.45.0 knows it only as a default
# (environment.c); from 2.45.1 fetch_objects() in promisor-remote.c refuses. Older series got
# the same check in security releases (2.39.4), but count as not having it here.
_GIT_NO_LAZY_FETCH = (2, 45, 1)
# With an older git no transport is allowed instead, which these need while they also merge or look
# inside. Other network subcommands never look inside: submodule recursion is pinned off.
_GIT_MERGES_AND_FETCHES = _GIT_NETWORK_SUBCOMMANDS & {*_GIT_NESTED_UNNAMED, *_GIT_UNSEEN_COMMITS}


def _git_blocks_lazy_fetch(version: bytes) -> bool:
    """``version`` (``git --version`` output) is of a git that obeys GIT_NO_LAZY_FETCH."""
    m = re.match(rb"git version (\d+)\.(\d+)\.(\d+)", version)
    return m is not None and tuple(map(int, m.groups())) >= _GIT_NO_LAZY_FETCH


def _git_revision_words(args: Sequence[str]) -> list[str]:
    """Every word of ``git *args`` that may name a revision, option values included."""
    words = []
    for a in args[1:]:
        if a == "-":
            words.append("@{-1}")
        elif a.startswith("-"):
            words.append(a.partition("=")[2] if a.startswith("--") else a[2:])  # --source=x, -sx
        else:
            words.append(a)
    return [w for w in dict.fromkeys(words) if w and not w.startswith("-")]


def _git_late_include(
    listing: bytes, args: Sequence[str], env: Mapping[str, str], roots: Sequence[str]
) -> bool:
    """The repository's config includes a file that ``git *args`` could itself bring in."""
    if not args or args[0] not in _GIT_LATE_CONFIG_SUBCOMMANDS:
        return False
    fields = listing.decode("utf-8", "replace").split("\0")
    for scope, item in zip(fields[::2], fields[1::2], strict=False):
        key, _, value = item.partition("\n")
        if key.lower() == "include.path" and scope in ("local", "worktree"):
            if value.startswith("~/"):
                value = env["HOME"] + value[1:] if env.get("HOME") else ""
            if not _safe_entry(value, roots):  # a relative path: beside the repository's config
                return True
    return False


def _ssh_config_in_roots(env: Mapping[str, str], roots: Sequence[str]) -> bool:
    """ssh run with ``env`` may read a config file the agent can write (ProxyCommand runs one)."""
    names = {k.upper(): v for k, v in env.items()} if os.name == "nt" else env
    homes = [names["HOME"]] if "HOME" in names else []
    if os.name == "nt":  # which of them ssh uses depends on the ssh
        homes += [names["USERPROFILE"]] if "USERPROFILE" in names else []
        if "HOMEDRIVE" in names and "HOMEPATH" in names:
            homes.append(names["HOMEDRIVE"] + names["HOMEPATH"])
    if sys.platform != "win32":  # OpenSSH takes the account's home and ignores HOME
        import pwd

        try:
            homes.append(pwd.getpwuid(os.getuid()).pw_dir)
        except KeyError:
            return True
    else:  # Windows' own OpenSSH takes the account's profile and ignores all of them
        homes.append(os.path.expanduser("~"))
    return not all(_safe_entry(os.path.join(h, ".ssh", "config"), roots) for h in homes)


def _git_global_config_in_roots(env: Mapping[str, str], roots: Sequence[str]) -> bool:
    """git run with ``env`` reads its global config from a file the agent can write."""
    names = {k.upper(): v for k, v in env.items()} if os.name == "nt" else env
    if "GIT_CONFIG_GLOBAL" in names:  # the constructor checked it, and git reads no other
        return False
    homes = [names["HOME"]] if "HOME" in names else []
    if os.name == "nt":
        if not names.get("HOME"):  # Git for Windows sets HOME from these
            if "HOMEDRIVE" in names and "HOMEPATH" in names:
                homes.append(names["HOMEDRIVE"] + names["HOMEPATH"])
            if "USERPROFILE" in names:
                homes.append(names["USERPROFILE"])
    files = [
        os.path.join(h, *f) for h in homes for f in ((".gitconfig",), (".config", "git", "config"))
    ]
    if names.get("XDG_CONFIG_HOME"):
        files.append(os.path.join(names["XDG_CONFIG_HOME"], "git", "config"))
    if os.name == "nt" and names.get("APPDATA"):
        files.append(os.path.join(names["APPDATA"], "Git", "config"))
    return not all(_safe_entry(f, roots) for f in files)


def _safe_entry(entry: str, roots: Sequence[str]) -> bool:
    return _absolute_dir(entry) and not _dir_in_roots(entry, roots)


def _startup_files(name: str, value: str) -> list[str]:
    """The paths in startup-file variable ``name``, split by that variable's own syntax."""
    if name in ("SSL_CERT_DIR", "DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS"):
        return value.split(os.pathsep)
    if os.name != "posix":
        return [value]
    if name in ("LD_PRELOAD", "LD_AUDIT"):
        return re.split(r"[\s:]+", value.strip())  # ld.so splits on spaces as well as colons
    if name in ("DYLD_INSERT_LIBRARIES", "PYTHONHOME"):  # PYTHONHOME may be prefix:exec_prefix
        return value.split(":")
    return [value]


def _quoted_words(value: str, node: bool) -> list[str] | None:
    """``value`` split the way Node (``node``) or the JVM splits an option variable.

    Both split on spaces outside quotes and drop the quotes. Node knows only ``"`` and splits
    only on " ", and inside quotes a backslash takes the next character literally (outside
    them "C:\\x" keeps its backslash); the JVM also knows ``'``, splits on any whitespace and
    has no escapes. None for a value the runtime refuses (an unclosed quote, a trailing escape).
    """
    words: list[str] = []
    word: list[str] | None = None
    quote = ""
    chars = iter(value)
    for c in chars:
        if quote and node and c == "\\":
            c = next(chars, "")
            if not c:
                return None
        elif not quote and (c == " " if node else c.isspace()):
            if word is not None:
                words.append("".join(word))
            word = None
            continue
        elif c == quote or (not quote and c in ('"' if node else "\"'")):
            quote = "" if quote else c
            word = [] if word is None else word
            continue
        if word is None:
            word = []
        word.append(c)
    if quote:
        return None
    if word is not None:
        words.append("".join(word))
    return words


def _option_loads_unsafe_code(name: str, value: str, roots: Sequence[str]) -> bool:
    """True if option string ``value`` of ``name`` loads code by a relative or in-root path.

    Node resolves a bare ``--require x`` from ./node_modules, and Java searches agent libraries
    in a path that includes the cwd, so only absolute paths outside ``roots`` pass. Ruby -r and
    Perl -M/-m may also name a module, which is looked up on the already cleaned search path.
    A value the runtime would read differently or refuse counts as unsafe.
    """
    flags = _LOAD_FLAGS[name]
    java = flags is _JAVA_LOAD_FLAGS
    cluster = name in ("RUBYOPT", "PERL5OPT")
    found = value.split() if cluster else _quoted_words(value, node=name == "NODE_OPTIONS")
    if found is None:
        return True
    words = found
    skip = False
    for i, word in enumerate(words):
        if skip:  # the value of the flag before
            skip = False
            continue
        if cluster:
            # Perl and Ruby read each word as a switch cluster, "-" optional ("I." is "-I."):
            # the first load flag letter takes the rest ("-wr./x").
            if word.startswith("--"):
                continue
            switches = word.removeprefix("-")
            at = next((j for j, c in enumerate(switches) if "-" + c in flags), None)
            if at is None:
                continue
            flag, val = "-" + switches[at], switches[at + 1 :]
        elif word.startswith("--") or (java and word in _JAVA_PATH_OPTIONS):
            flag, _, val = word.partition("=")
            if name == "NODE_OPTIONS":
                flag = flag.replace("_", "-")  # Node reads "_" in a flag name as "-"
                if flag == "--experimental-default-config-file":
                    return True  # reads node.config.json from the cwd
            if flag not in (_JAVA_PATH_OPTIONS if java else flags):
                continue
        else:
            flag = next((f for f in flags if not f.startswith("--") and word.startswith(f)), "")
            if not flag:
                continue
            val = word[len(flag) :]
        if not val:
            val = words[i + 1] if i + 1 < len(words) else ""
            skip = True
        if flag in ("@", "-XX:VMOptionsFile=", "-XX:Flags="):
            paths = [val]
        elif flag == "--patch-module":  # <module>=<path list>
            paths = val.split("=", 1)[-1].split(os.pathsep)
        elif flag.startswith("-D") or flag in _JAVA_PATH_OPTIONS:
            paths = val.removeprefix("=").split(os.pathsep)
        elif name == "RUBYOPT" and flag == "-I":  # Ruby splits -I like PATH
            paths = val.split(os.pathsep)
        elif java:
            # -javaagent:<jar>[=opts], -Xbootclasspath/a:<path list>
            paths = val.split(":", 1)[-1].split("=", 1)[0].split(os.pathsep)
            if flag == "-agentlib" and paths == ["jdwp"] and os.name == "posix":
                # The JDK's own debugger agent. On Windows java.library.path holds the cwd,
                # where a planted jdwp.dll would load if the runtime lacks its own.
                continue
        else:
            val = val.removeprefix("=")
            if flag in ("-r", "-M", "-m") and name != "NODE_OPTIONS":
                val = val.split("=", 1)[0]  # perl -MFoo=args
                if re.fullmatch(r"[A-Za-z_][\w:]*", val):
                    continue  # a module name, not a path
            paths = [val]
        if not all(_safe_entry(p, roots) for p in paths):
            return True
    return False


def _start_in_job(proc: subprocess.Popen[bytes]) -> int | None:
    """Put the suspended ``proc`` in a kill-on-close Job Object, then resume it.

    Everything the command starts inherits the job, so terminating or closing it also ends
    grandchildren whose parent already exited, which taskkill /T cannot find. Returns the job
    handle, or None (the process still runs, killed by taskkill only) if the system refused.
    """
    if sys.platform != "win32":  # Windows only; this also keeps mypy on Linux off ctypes.WinDLL
        raise OSError("Windows only")
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class Extended(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", Basic),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    k32 = ctypes.WinDLL("kernel32")
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    k32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    resume = ctypes.WinDLL("ntdll").NtResumeProcess
    resume.argtypes = [wintypes.HANDLE]
    handle = int(proc._handle)  # type: ignore[attr-defined,unused-ignore]
    job = None
    try:
        job = k32.CreateJobObjectW(None, None)
        info = Extended()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if job and not (
            # 9: JobObjectExtendedLimitInformation. Nested jobs need Windows 8 or later.
            k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
            and k32.AssignProcessToJobObject(job, handle)
        ):
            k32.CloseHandle(job)
            job = None
    finally:
        resume(handle)  # created suspended, so it could start nothing outside the job
    return job


def _close_handle(handle: int | None) -> None:
    if handle and sys.platform == "win32":
        import ctypes

        # For the job this also kills what is left in it (KILL_ON_JOB_CLOSE).
        ctypes.WinDLL("kernel32").CloseHandle(ctypes.c_void_p(handle))


def _hold_dir(path: str) -> int:
    """Open directory ``path`` without FILE_SHARE_DELETE and require it to be ``path``.

    While the handle is open nobody can rename the directory or one above it, so it cannot
    be swapped for a junction between the roots check and CreateProcess. ``path`` must be
    resolved; the handle's final path is compared, not a second lookup of the string.
    """
    if sys.platform != "win32":  # Windows only; this also keeps mypy on Linux off ctypes.WinDLL
        raise OSError("Windows only")
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32")
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    # FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES (an attributes-only handle is exempt from sharing
    # checks); share read|write only; OPEN_EXISTING; FILE_FLAG_BACKUP_SEMANTICS
    handle = k32.CreateFileW(path, 0x1 | 0x80, 0x1 | 0x2, None, 3, 0x02000000, None)
    if not handle or handle == wintypes.HANDLE(-1).value:
        raise CommandDenied("working directory is being changed; try again")
    buf = ctypes.create_unicode_buffer(32768)
    n = k32.GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
    final = _win32_dos_path(buf.value)
    if not n or n >= len(buf) or os.path.normcase(final) != os.path.normcase(path):
        _close_handle(handle)
        raise CommandDenied("working directory changed after it was checked")
    return int(handle)


def _kill_tree(proc: subprocess.Popen[bytes], job: int | None = None) -> None:
    """Kill ``proc`` and the processes it started, not just the direct child."""
    if sys.platform == "win32":
        if job:
            import ctypes

            ctypes.WinDLL("kernel32").TerminateJobObject(ctypes.c_void_p(job), 1)
        if proc.poll() is None:
            # Full path: a bare "taskkill" would be looked up on PATH and the cwd.
            taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
            subprocess.run(  # noqa: S603 - fixed argv, system binary
                [os.path.join(taskkill, "taskkill.exe"), "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    else:
        try:
            # The child leads its own session/group. A descendant that calls setsid() leaves
            # it and survives (documented limit; the Linux no-network namespace covers it).
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # group already gone
    if proc.poll() is None:
        proc.kill()


# pwsh's documented parameter aliases that are not a prefix of the long name (about_Pwsh), so
# denying the long name also denies them. -CommandWithArgs (-cwa) is a parameter of its own.
_PWSH_ALIASES = {"-encodedcommand": "-ec", "-executionpolicy": "-ep", "-workingdirectory": "-wd"}


def _denied_spelling(arg: str, denied: str) -> bool:
    """True if ``arg`` is ``denied`` or a spelling a program would parse as that option."""
    if arg == denied:
        return True
    if denied.startswith("--") and arg.startswith("--"):
        # Node reads "_" in a flag name as "-" ("--inspect_brk"); elsewhere this fails closed.
        name = arg.split("=", 1)[0].replace("_", "-")
        # getopt_long accepts any unambiguous prefix, so "--outp" means "--output".
        return len(name) > 2 and denied.replace("_", "-").startswith(name)
    if denied.startswith("--") and arg.startswith("-") and len(arg) > 1:
        # Go's flag package reads "-name" (and "-name=x") as "--name"; getopt_long_only also
        # takes a prefix. One or two letters are left alone: a short option or a cluster
        # ("-am" is -a -m in git commit). A longer cluster that happens to spell a prefix of
        # the denied name fails closed.
        name = arg[1:].split("=", 1)[0].replace("_", "-")
        return len(name) > 2 and denied[2:].replace("_", "-").startswith(name)
    if len(denied) > 2 and denied[0] == "-" and denied[1] != "-":
        # A single-dash long name ("-Command"): pwsh takes any prefix in any case, one or two
        # dashes ("--command") and "-Command:value". Shorter prefixes ("-C") may mean another
        # parameter; that fails closed.
        name = arg.split(":", 1)[0].lower()
        name = name[1:] if name.startswith("--") else name
        return (
            arg.startswith("-")
            and len(name) > 1
            and (denied.lower().startswith(name) or _PWSH_ALIASES.get(denied.lower()) == name)
        )
    if len(denied) == 2 and denied[0] == "-" and denied[1] != "-":
        if not arg.startswith("-") or arg.startswith("--"):
            return False
        if arg.startswith(denied):  # "-cprint(1)"
            return True
        # getopt clusters short flags ("-Ic" is "-I -c") and any character can be an option
        # letter ("-?c"). Searching the whole argument over-matches when an earlier flag takes
        # an attached value ("-ofile.c" for a denied "-c"); that fails closed.
        return denied[1] in arg[1:]
    return False


# Dash look-alikes pwsh (and others) accept as a parameter prefix: U+2010-U+2015, minus sign,
# small and fullwidth hyphen-minus. Checks read them as "-" so "\u2013Command" is "-Command".
_DASH_LIKE = re.compile("^[-\u2010-\u2015\u2212\ufe58\ufe63\uff0d]+")


def _ascii_dashes(arg: str) -> str:
    """``arg`` as the option checks read it: leading whitespace dropped (pwsh skips it), a
    leading run of dash-like characters spelled as ASCII '-' and, on Windows, a leading '/'
    read as '-' (pwsh and many native tools take "/c" for "-c")."""
    arg = arg.lstrip() or arg
    if sys.platform == "win32" and arg.startswith("/") and not arg.startswith("//"):
        arg = "-" + arg[1:]
    return _DASH_LIKE.sub(lambda m: "-" * len(m.group()), arg, count=1)


def _is_option_like(arg: str) -> bool:
    # A lone "-" conventionally means stdin/stdout, not an option.
    return arg.startswith("-") and arg != "-"


def _option_allowed(arg: str, allowed: list[str]) -> bool:
    if arg in allowed:
        return True
    # "--flag=value" is accepted when "--flag" is listed. Short options with an
    # attached value ("-ofile") are not split: list them exactly or not at all.
    if arg.startswith("--") and "=" in arg:
        return arg.split("=", 1)[0] in allowed
    return False


def check_options(args: list[str], rule: ExecRule) -> None:
    """Refuse option-like arguments the rule does not allow.

    Without this, a value the agent meant as data (a git ref, a file name, a search
    term) that starts with "-" is parsed by the target program as an option. That is
    argument injection: ``git diff --output=/tmp/x`` writes a file instead of naming a
    revision (CVE-2026-97662 in AWS security-agent-mcp-server was this bug).
    """
    if rule.allowed_options is None:
        return
    # allowed_subcommands already pins the first argument to an exact value.
    start = 1 if rule.allowed_subcommands is not None else 0
    allowed = [_ascii_dashes(o) for o in rule.allowed_options]  # read as the args are
    after_option = False
    for raw in args[start:]:
        # Only a literal "--" ends options for the program: " --" or two en dashes read as
        # "--" below but reach it as a positional, and options after them are still parsed.
        if raw == "--" and "--" in rule.allowed_options:
            if not after_option:
                return
            # Right after an option, "--" may be that option's value, not the end of options:
            # Python reads "-W -- -c code" as -W with the value "--", then -c. The rule does
            # not say which options take a value, so this "--" ends nothing and the arguments
            # after it are still checked.
            after_option = False
            continue
        a = _ascii_dashes(raw)  # dash look-alikes, leading space, Windows "/" read as "-"
        after_option = _is_option_like(a)
        if after_option and not _option_allowed(a, allowed):
            raise CommandDenied(f"option {raw!r} is not in allowed_options")


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    truncated: bool
    timed_out: bool


class SafeCommandRunner:
    def __init__(
        self,
        rules: Mapping[str, ExecRule],
        *,
        cwd_roots: Sequence[str],
        timeout: float = 10.0,
        max_output_bytes: int = 64_000,
        env: Mapping[str, str] | None = None,
        inherit_env: Sequence[str] = (),
        network: str = "inherit",
    ) -> None:
        """``env`` is the child's whole environment (empty by default). ``inherit_env`` names
        variables to copy from this process, e.g. ``("PATH", "SystemRoot")`` for tools such as
        git on Windows that fail without them. Names are explicit: nothing is inherited by
        default, so secrets in this process's environment never reach the command.

        ``network="none"`` runs every command with no TCP, UDP or DNS (Linux, unprivileged
        user namespaces), and hides the host's ``/run``, where resolver and other daemon
        sockets live. Unix sockets elsewhere, and ``AF_VSOCK`` to a VM host, stay reachable
        (docs/SANDBOX.md). Where that cannot be set up, the constructor raises rather than run
        commands with the network on. ``"inherit"`` (the default) leaves the host's network,
        so put egress rules on the host (docs/SANDBOX.md)."""
        if not cwd_roots:
            raise ValueError("cwd_roots must not be empty")
        if network not in ("inherit", "none"):
            raise ValueError("network must be 'inherit' or 'none'")
        self._prefix: list[str] = []
        if network == "none":
            # The isolation helpers are PATH lookups too. One the agent can write would run in
            # the probe and could drop --net, so refuse them like an allowlisted executable.
            for helper in _ISOLATION_HELPERS:
                found = _find_executable(helper)
                if found is None:
                    continue
                if path_within_roots(os.path.realpath(found), cwd_roots)[0]:
                    raise ValueError(
                        f"network='none': {helper!r} resolves to {os.path.realpath(found)}, "
                        "which is inside cwd_roots"
                    )
                # The prefix starts it through the name it was found as (Linux only).
                bad = (
                    _lookup_dir_in_roots(_keep_name(found), cwd_roots)
                    if os.name == "posix"
                    else None
                )
                if bad is not None:
                    raise ValueError(
                        f"network='none': starting {helper!r} looks up a link in {bad}, "
                        "inside cwd_roots"
                    )
            prefix = _no_network_prefix()
            # Resolved: path_within_roots only resolves a path that is already under a root.
            if prefix is not None and path_within_roots(os.path.realpath(prefix[0]), cwd_roots)[0]:
                raise ValueError(f"network='none': {prefix[0]} is inside cwd_roots")
            if prefix is None:
                raise ValueError(
                    "network='none' needs Linux with util-linux unshare and mount and "
                    "unprivileged user, mount and PID namespaces; isolate the runner's host or "
                    "container instead (docs/SANDBOX.md)"
                )
            self._prefix = prefix
        self.network = network
        self._resolved: dict[str, tuple[str, str, ExecRule]] = {}
        for alias, rule in rules.items():
            found = _find_executable(rule.executable)
            if found is None:
                raise ValueError(f"executable {rule.executable!r} for {alias!r} not found")
            # Check the canonical path that is actually run: realpath turns "npm.cmd." or
            # "npm.cmd " into "npm.cmd" on Windows.
            path = os.path.realpath(found)
            # argv[0] keeps the name that was allowlisted: a multi-call binary picks its program
            # from it (/bin/cat -> busybox run as "busybox" makes `cat sh x` run sh, rbash -> bash
            # is unrestricted). Only the directory is resolved, so it does not lead into /run,
            # which network="none" hides.
            argv0 = _keep_name(found)
            if os.name == "nt" and os.path.splitext(path)[1].lower() in {".bat", ".cmd"}:
                # Windows runs batch files through cmd.exe even with shell=False, which
                # re-parses the arguments ("BatBadBut"): `x&ver` would run `ver`.
                raise ValueError(
                    f"executable {rule.executable!r} for {alias!r} resolves to a batch file "
                    f"({path}); batch files run through cmd.exe and cannot be argument-safe"
                )
            if os.name == "nt" and _uses_cygwin_runtime(path):
                # The Cygwin/MSYS runtime re-parses its command line after our checks: `*` and
                # `{-n,x}` expand to options, `'-n'` loses its quotes, `@file` inserts a file's
                # contents. MSYS=noglob stops only the first two.
                raise ValueError(
                    f"executable {rule.executable!r} for {alias!r} resolves to a Cygwin/MSYS "
                    f"program ({path}), which expands wildcards, quotes and @file arguments "
                    "itself and cannot be argument-safe"
                )
            if path_within_roots(path, cwd_roots)[0]:
                # The agent can write there, so it could replace the binary it is allowed to run.
                raise ValueError(
                    f"executable {rule.executable!r} for {alias!r} resolves to {path}, "
                    "which is inside cwd_roots"
                )
            # No link on argv0's way may sit where the agent can replace it, in every network
            # mode. Under network="none" unshare starts argv0 by path, following every link
            # again. Without the prefix Popen execs the checked realpath, but an interpreter
            # resolves argv0 itself: CPython follows its links to find its prefix, stdlib,
            # sitecustomize and pyvenv.cfg, so a swapped middle link loads the agent's code.
            bad = None
            if os.name == "posix":
                bad = _lookup_dir_in_roots(argv0, cwd_roots)
            elif path_within_roots(os.path.dirname(argv0), cwd_roots)[0]:
                bad = os.path.dirname(argv0)
            if bad is not None:
                raise ValueError(
                    f"executable {rule.executable!r} for {alias!r} is found at {argv0}, and "
                    f"starting it looks up a link in {bad}, inside cwd_roots"
                )
            if rule.allowed_options is not None and not all(
                isinstance(o, str) and _is_option_like(_ascii_dashes(o)) and "=" not in o
                for o in rule.allowed_options
            ):
                raise ValueError(
                    f"allowed_options for {alias!r} must be flags starting with '-' and "
                    "without '=' (values are allowed with --flag=value automatically)"
                )
            if rule.exact_args is not None and not (
                rule.exact_args
                and all(
                    isinstance(argv, list) and all(isinstance(a, str) for a in argv)
                    for argv in rule.exact_args
                )
            ):
                raise ValueError(f"exact_args for {alias!r} must be a non-empty list of argv lists")
            self._resolved[alias] = (argv0, path, rule)
        self.cwd_roots = list(cwd_roots)
        self._git_huge: set[tuple[str, ...]] = set()  # too big for _git_repository_below
        self.timeout = timeout
        self.max_output_bytes = max_output_bytes
        if isinstance(inherit_env, str):
            raise TypeError("inherit_env must be a sequence of names, not a string")
        self._env = {k: os.environ[k] for k in inherit_env if k in os.environ}
        self._env.update(env or {})
        # Relative and empty PATH entries resolve against the agent-writable cwd, and absolute
        # ones may lie in cwd_roots, so a child that starts a helper by bare name would run one
        # planted there. Keep absolute entries outside cwd_roots.
        for k in [k for k in self._env if k == "PATH" or (os.name == "nt" and k.upper() == "PATH")]:
            self._env[k] = (
                _safe_path(self._env[k], cwd_roots)
                or _safe_path(_fallback_path(), cwd_roots)
                # "" would mean the cwd. No lookup succeeds under /dev/null, but Windows' "nul"
                # is relative (a "<cwd>\nul\x.cmd" runs); System32 is not agent-writable by ACL.
                or (_fallback_path() if os.name == "nt" else os.devnull)
            )
            if not all(_absolute_dir(e) for e in self._env[k].split(os.pathsep)):
                raise ValueError(f"child PATH {self._env[k]!r} must have only absolute entries")
        # The same holds for other search paths (PYTHONPATH="<dir>;" imports from the cwd):
        # drop bad entries, and the variable if none is left. A preload or startup file
        # variable with any bad entry goes whole. Correct absolute values are left as is.
        for k in list(self._env):
            name = k.upper() if os.name == "nt" else k
            if name in _SEARCH_PATH_VARS:
                entries = self._env[k].split(os.pathsep)
                if name == "LD_LIBRARY_PATH" and os.name == "posix":
                    entries = re.split("[:;]", self._env[k])  # glibc splits on ";" too
                kept = [e for e in entries if _safe_entry(e, cwd_roots)]
                if kept:
                    self._env[k] = os.pathsep.join(kept)
                else:
                    del self._env[k]
            elif name in _STARTUP_FILE_VARS:
                files = _startup_files(name, self._env[k])
                # Shells expand $ and ` in BASH_ENV and ENV, so the checked text is not the path.
                expands = name in ("BASH_ENV", "ENV") and any(c in self._env[k] for c in "$`")
                if expands or not all(_safe_entry(e, cwd_roots) for e in files):
                    del self._env[k]
            elif re.fullmatch(r"LUA_C?PATH(_5_\d)?", name):
                # ";"-separated templates; an empty entry (";;") is the default, which has ./?.lua
                if not all(_safe_entry(e, cwd_roots) for e in self._env[k].split(";")):
                    del self._env[k]
            elif name in _LOAD_FLAGS and _option_loads_unsafe_code(name, self._env[k], cwd_roots):
                del self._env[k]
            elif name == "PERL_USE_UNSAFE_INC":  # any value puts "." back on @INC
                del self._env[k]
        if os.name == "nt":
            # Windows searches the cwd (agent-writable) before PATH when the child starts a
            # program by bare name; this turns that off. Set last, any case, so callers can't drop it.
            var = "NoDefaultCurrentDirectoryInExePath"
            for k in [k for k in self._env if k.upper() == var.upper()]:
                del self._env[k]
            self._env[var] = "1"
            # With no COMSPEC the C runtime's system()/_popen start cmd.exe from the cwd.
            for k in [k for k in self._env if k.upper() == "COMSPEC"]:
                del self._env[k]
            self._env["COMSPEC"] = os.path.join(_fallback_path(), "cmd.exe")

    def _run_bounded(
        self,
        argv: list[str],
        workdir: str,
        executable: str | None = None,
        child_env: Mapping[str, str] | None = None,
        limit: int | None = None,
    ) -> tuple[bytes, bytes, int, bool, bool]:
        """Run ``argv`` and read its output incrementally, stopping the process at the cap.

        ``subprocess.run(capture_output=True)`` buffers everything the child writes and only
        then lets us truncate it, so a command that prints gigabytes exhausts the host's memory
        before ``max_output_bytes`` is ever consulted.
        """
        limit = self.max_output_bytes if limit is None else limit
        # Windows: keep the checked cwd from being swapped for a junction until the child has
        # it. The child opens its own cwd handle only during startup, after resume, so this is
        # held until the run ends; the child's own handle blocks renames for as long anyway.
        held = _hold_dir(workdir) if sys.platform == "win32" else None
        try:
            proc = subprocess.Popen(  # noqa: S603 - argv list, shell=False, allowlisted binary
                argv,
                executable=executable,
                cwd=workdir,
                env=self._env if child_env is None else child_env,
                # Never hand the child our stdin: under an MCP stdio server it is the JSON-RPC
                # channel, and a command that reads stdin would steal protocol frames.
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                # Own process group, so a timeout or overflow can kill what the command spawned.
                start_new_session=sys.platform != "win32",
                # Windows: suspended until it is in the Job Object _start_in_job makes.
                creationflags=0x4 if sys.platform == "win32" else 0,  # CREATE_SUSPENDED
            )
        except BaseException:
            _close_handle(held)
            raise
        try:
            job = _start_in_job(proc) if sys.platform == "win32" else None
        except BaseException:
            # A ctypes failure there must not leave a suspended child or the cwd hold open.
            proc.kill()
            proc.wait()
            _close_handle(held)
            raise
        buffers = {"out": bytearray(), "err": bytearray()}
        overflow = threading.Event()

        def pump(stream: object, key: str) -> None:
            buf = buffers[key]
            read = stream.read1  # type: ignore[attr-defined]
            # Closes its own pipe at EOF, so a reader that outlives the join below still does.
            with stream:  # type: ignore[attr-defined]
                while True:
                    chunk = read(65536)
                    if not chunk:
                        return
                    room = limit + 1 - len(buf)
                    if room > 0:
                        buf.extend(chunk[:room])
                    if len(buf) > limit:
                        overflow.set()
                        _kill_tree(proc, job)  # stop the producers; keep draining until pipe closes

        threads = [
            threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True),
            threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True),
        ]
        timed_out = False
        try:
            for t in threads:
                t.start()
            try:
                proc.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
            # Also after a normal exit: background children it left behind must not outlive the
            # call or hold the output pipes open past the timeout.
            _kill_tree(proc, job)
            proc.wait()
            for t in threads:
                t.join(timeout=5)
        finally:
            _close_handle(job)
            _close_handle(held)
            for t, stream in zip(threads, (proc.stdout, proc.stderr), strict=True):
                # A reader still blocked after the join (a surviving grandchild holds the pipe
                # open) keeps its pipe: close() would wait on the lock that read holds. That
                # daemon thread closes it when the pipe ends.
                if stream is not None and not t.is_alive():
                    stream.close()
        code = -1 if timed_out else proc.returncode
        return bytes(buffers["out"]), bytes(buffers["err"]), code, timed_out, overflow.is_set()

    async def arun(
        self, alias: str, args: Sequence[str] = (), *, cwd: str | None = None
    ) -> CommandResult:
        """Async :meth:`run`: same validation and limits, executed in a worker thread."""
        return await asyncio.to_thread(self.run, alias, args, cwd=cwd)

    def run(self, alias: str, args: Sequence[str] = (), *, cwd: str | None = None) -> CommandResult:
        if alias not in self._resolved:
            raise CommandDenied(f"command {alias!r} is not allowlisted")
        argv0, exe, rule = self._resolved[alias]
        args = list(args)
        if rule.exact_args is not None:
            if not args and len(rule.exact_args) == 1:
                args = list(rule.exact_args[0])  # the rule names one command: run it
            elif args not in rule.exact_args:
                raise CommandDenied("arguments must match one of the rule's exact_args")
        if len(args) > rule.max_args:
            raise CommandDenied(f"too many arguments (max {rule.max_args})")
        if not all(isinstance(a, str) and "\x00" not in a for a in args):
            raise CommandDenied("arguments must be NUL-free strings")
        if rule.allowed_subcommands is not None and (
            not args or args[0] not in rule.allowed_subcommands
        ):
            raise CommandDenied(f"subcommand must be one of {rule.allowed_subcommands}")
        # Option checks see dash look-alikes as "-"; an allowed "\u2013NoProfile" still passes.
        dashed = [_ascii_dashes(a) for a in args]
        for a, d_a in zip(args, dashed, strict=True):
            if any(_denied_spelling(d_a, _ascii_dashes(d)) for d in rule.deny_args):
                raise CommandDenied(f"argument {a!r} is denied")
            if rule.arg_pattern is not None and not re.fullmatch(rule.arg_pattern, a):
                raise CommandDenied(f"argument {a!r} does not match allowed pattern")
        check_options(args, rule)
        # The operator's own exact_args are trusted; other arguments a rule checks are not.
        checks_args = rule.exact_args is None and (
            rule.allowed_options is not None or bool(rule.deny_args) or rule.arg_pattern is not None
        )
        if checks_args:
            for a in dashed:
                # gcc/clang, binutils, java/javac and rustc expand "@file" into arguments, on every
                # platform and even after "--". The agent can write that file inside cwd_roots, so
                # it would bring in options the checks above never saw (gcc -wrapper runs a command).
                # An empty long-option name ("--=x") abbreviates every long option in argparse
                # and getopt_long, so it slips past allowed_options ["--"] and deny_args.
                if a.startswith("--="):
                    raise CommandDenied(
                        f"argument {a!r} starts with '--=': programs read it as an abbreviation "
                        "of any long option"
                    )
                if a.startswith("@"):
                    raise CommandDenied(
                        f"argument {a!r} starts with '@': many programs re-parse it as a response "
                        "file of further arguments that were not checked"
                    )
        # A native launcher or shim (Git's bin\bash.exe, scoop and chocolatey shims) can pass its
        # raw command line to a Cygwin/MSYS program the constructor never sees, which re-parses
        # the arguments checked above.
        if checks_args and os.name == "nt":
            for a in args:
                # A program with an ANSI main() gets the command line converted to the ANSI code
                # page with best-fit mapping: U+FF0D becomes '-', U+FF02 '"', U+3000 ' ', U+FF20 '@'.
                if _ansi_lookalike(a):
                    raise CommandDenied(
                        f"argument {a!r} has a character the Windows ANSI code page cannot hold "
                        "exactly; a program reading its arguments in that code page would get a "
                        "look-alike ('\\uff0d' as '-') or a leading glob '?' that was not checked"
                    )
                if _WINDOWS_REPARSED.search(a):
                    raise CommandDenied(
                        f"argument {a!r} has a wildcard, bracket, brace, parenthesis, quote, line break or leading @/~ that a "
                        "Cygwin/MSYS program would re-parse after this check"
                    )
                if _CMD_METACHARS.search(a) or _cmd_expands(a, self._env):
                    raise CommandDenied(
                        f"argument {a!r} has a cmd.exe metacharacter (& | < > ^) or a %variable% "
                        "that a launcher forwarding to a batch file would run or rewrite"
                    )

        if rule.cwd is not None or rule.exact_args is not None:
            # An exact command is only as fixed as the directory its relative arguments and
            # the tool's own project files (lock file, package.json) are read from.
            if cwd is not None:
                raise CommandDenied("this rule fixes the working directory; cwd is not accepted")
            cwd = rule.cwd
        # A relative cwd is anchored to the first root here; safe because Popen gets the
        # resolved workdir, not the raw string.
        base = os.path.realpath(self.cwd_roots[0])
        ok, workdir = path_within_roots(os.path.join(base, cwd or ""), self.cwd_roots)
        if not ok:
            raise CommandDenied("working directory escapes allowed roots")

        child_env = None
        git_globals: list[str] = []
        if os.path.splitext(os.path.basename(exe))[0].lower() == "git":
            child_env = _git_env(self._env)
            if _git_global_config_in_roots(self._env, self.cwd_roots):
                # HOME stays: other tools and git's own identity lookup use it.
                child_env["GIT_CONFIG_GLOBAL"] = os.devnull  # git cannot open _NULL_PROGRAM
            if _ssh_config_in_roots(self._env, self.cwd_roots) and not any(
                k.upper() in ("GIT_SSH", "GIT_SSH_COMMAND") for k in self._env
            ):
                child_env["GIT_SSH_COMMAND"] = "ssh -F /dev/null"  # git starts it through sh
            # Every check below reads args[0] as the subcommand, so only global options that
            # change nothing git runs or reads may come first (-c, -C, --exec-path, --git-dir
            # and the rest would undo the checks or leave cwd_roots).
            n = 0
            while n < len(args) and args[n] in _GIT_HARMLESS_GLOBALS:
                n += 1
            if n < len(args) and args[n].startswith("-"):
                raise CommandDenied(f"git global option {args[n]!r} may not be used")
            git_globals, args = args[:n], args[n:]
            if args and not _GIT_SUBCOMMAND_NAME.fullmatch(args[0]):
                raise CommandDenied(
                    f"git subcommand {args[0]!r} may not run: only lowercase names without "
                    "'--' are allowed"
                )
            if args and args[0] in _GIT_REFUSED_SUBCOMMANDS:
                raise CommandDenied(
                    f"git {args[0]} may not run: it runs commands from repository config"
                )
            if args and args[0] in _GIT_ESCAPING_SUBCOMMANDS:
                raise CommandDenied(
                    f"git {args[0]} may not run: {_GIT_ESCAPING_SUBCOMMANDS[args[0]]}"
                )
            if _git_verbose(args):
                raise CommandDenied(f"git {args[0]} -v may not run: its diff runs textconv drivers")
            if _git_runs_option_command(args):
                raise CommandDenied(f"git {args[0]} may not take an option that runs a command")
            if _git_shows_diffs(args):
                # diff.<driver>.command and textconv also come from agent-writable config.
                args = _git_no_convert(args)
            elif args and args[0] in ("cat-file", "grep") and any(map(_git_convert_option, args)):
                # grep refuses options after its pattern, so these two can't take ours last.
                raise CommandDenied(f"git {args[0]} may not run textconv or filter drivers")
            if args and args[0] in ("diff-files", "diff-index"):
                # They skip the diff.ignoreSubmodules pin. First, so a caller's "all" still wins;
                # none and untracked are refused below.
                args = [args[0], "--ignore-submodules=dirty", *args[1:]]

        def start(
            argv: list[str], limit: int | None = None
        ) -> tuple[bytes, bytes, int, bool, bool]:
            if self._prefix:  # the prefix cds to workdir; unshare then starts argv0 by path
                return self._run_bounded(
                    [*self._prefix, workdir, *argv], workdir, child_env=child_env, limit=limit
                )
            # exec the checked file itself, whatever happens to the link later
            return self._run_bounded(
                argv, workdir, executable=exe, child_env=child_env, limit=limit
            )

        def at_top(tree: str) -> list[str]:
            """Global options to run git at the top of the work tree, in the repository the command
            uses: looking for one from there could find another."""
            return [f"--git-dir={git_dirs[0]}", f"--work-tree={tree}", "-C", tree]

        def another_repository(tree: str, tops: Sequence[str]) -> bool:
            """A repository other than the command's own is in ``tops``."""
            gitfile = os.path.join(os.path.realpath(tree), ".git") if tree else ""
            if os.path.isfile(gitfile):  # a linked work tree or a submodule: git says where to
                to, _, code, _, _ = start([argv0, "rev-parse", "--resolve-git-dir", gitfile])
                if code != 0 or _git_real(os.fsdecode(to.removesuffix(b"\n"))) != _git_real(
                    git_dirs[0]
                ):
                    return True
            else:
                gitfile = ""
            return _git_repository_below(tops, git_dirs[0], gitfile, self._git_huge)

        def nested(paths: Sequence[str], tree: str) -> list[str]:
            """The checked-out nested repositories that ``paths`` (all, if empty) match."""
            # git matches the paths itself, as the command will; "sub/" must match "sub" too.
            spec = [*git_globals, "ls-files", "-s", "-z", "--full-name", "--"]
            spec += [*paths, *(p.rstrip("/\\") or p for p in paths)]
            if not paths:
                spec = [*at_top(tree), "ls-files", "-s", "-z"]
            out, err, code, timed_out, overflow = start([argv0, *spec], _GIT_INDEX_BYTES)
            if code != 0 or timed_out or overflow:
                raise CommandDenied(
                    "git may not run: its index could not be listed: "
                    + err[-300:].decode("utf-8", "replace")
                )
            entries = [e.partition(b"\t") for e in out.split(b"\0")]
            links = {path for mode, _, path in entries if mode[:6] == b"160000"}
            return sorted(
                p.decode("utf-8", "surrogateescape") for p in links if _git_nested_checkout(tree, p)
            )

        def ask(*argv: str, codes: Sequence[int] = (0,)) -> bytes:
            """The output of a git command that only reads; refuses the run if it fails."""
            out, err, code, timed_out, overflow = start([argv0, *argv], _GIT_INDEX_BYTES)
            if code not in codes or timed_out or overflow:
                raise CommandDenied(
                    f"git {args[0]} may not run beside a nested repository: the versions of "
                    ".gitmodules could not be listed: " + err[-300:].decode("utf-8", "replace")
                )
            return out

        def gitmodules_versions(tree: str) -> set[str]:
            """The submodule names in every .gitmodules that a commit or the index holds."""
            tips = []
            for word in _git_revision_words(args):  # a commit named by hash may be in no ref
                revs = ask("rev-parse", "--revs-only", word, codes=(0, 128)).split()
                tips += [r.decode("ascii", "replace").lstrip("^") for r in revs]
            if "FETCH_HEAD" in args:  # merge takes every line of it
                try:
                    with open(
                        os.path.join(git_dirs[0], "FETCH_HEAD"), encoding="ascii", errors="replace"
                    ) as f:
                        tips += [line.split()[0] for line in f if line.split()]
                except OSError as e:
                    raise CommandDenied("git may not run: FETCH_HEAD cannot be read") from e
            view = [g for g in git_globals if g == "--no-replace-objects"]
            view += ["--icase-pathspecs", *at_top(tree)]
            paths = ["--", *_GIT_GITMODULES_PATHS]
            tips = [t for t in dict.fromkeys(tips) if re.fullmatch(r"[0-9a-f]{40,64}", t)]
            walk = ["rev-list", "--all", "--reflog", "--full-history", "--objects", *tips, *paths]
            lines = ask(*view, *walk).split(b"\n")  # "<hash> <path>", or "<hash>" for a commit
            objects = (line.partition(b" ") for line in lines)
            # an annotated tag has a name there too
            blobs = {o for o, _, path in objects if _GIT_GITMODULES_NAME.fullmatch(path)}
            staged = ask(*view, "ls-files", "-s", "-z", *paths).split(b"\0")
            blobs |= {entry.split()[1] for entry in staged if entry}
            hashes = [b.decode("ascii") for b in sorted(blobs)]
            found = set()
            for i in range(0, len(hashes), 500):
                text = ask("show", *_GIT_NO_CONVERT, *hashes[i : i + 500])
                # A checkout can turn these into other text (working-tree-encoding, git-lfs).
                if b"\0" in text or not text.isascii() or re.search(rb"(?m)^version\s", text):
                    raise CommandDenied(
                        f"git {args[0]} may not run beside a nested repository: a version of "
                        ".gitmodules is not plain ASCII config"
                    )
                found |= _git_header_names(text)
            return found

        if child_env is not None:
            # git config only reads config files; it runs no fsmonitor, hook or driver.
            # shortcut: config written between this check and the command is not seen; a
            # concurrent writer in cwd_roots can race it. Keep .git outside cwd_roots if so.
            out, err, code, timed_out, overflow = start([argv0, *_GIT_CONFIG_LISTING])
            if code not in (0, 1) or timed_out or overflow:  # 1: no key matched
                raise CommandDenied(
                    "git may not run: its config could not be listed: "
                    + err[-300:].decode("utf-8", "replace")
                )
            key = _git_command_key(out, args)
            if key is not None:
                raise CommandDenied(f"git may not run: the repository config sets {key}")
            if _git_late_include(out, args, self._env, self.cwd_roots):
                raise CommandDenied(
                    f"git {args[0]} may not run: the repository config includes a file inside "
                    "the allowed roots, which the command could change after this check"
                )
            if _git_ignore_submodules_off(args):
                raise CommandDenied("git may not look inside submodules (--ignore-submodules)")
            fields = out.decode("utf-8", "replace").split("\0")
            names = _git_submodule_names([f.partition("\n")[0] for f in fields[1::2]])
            top = start([argv0, "rev-parse", "--show-toplevel"])
            # core.worktree or a .git file (gitdir:) in agent-writable files can move the work
            # tree or repository outside cwd_roots; a GIT_DIR the caller set in env is trusted.
            dirs = start(
                [
                    argv0,
                    "rev-parse",
                    "--path-format=absolute",
                    "--absolute-git-dir",
                    "--git-common-dir",
                ]
            )
            git_dirs = [os.fsdecode(d) for d in dirs[0].splitlines()] if dirs[2] == 0 else []
            # git older than 2.31 has no --path-format; more than two lines: a name has a line break
            if (top[2] == 0 and not git_dirs) or len(git_dirs) not in (0, 2):
                raise CommandDenied("git may not run: its git directory could not be found")
            places = [top[0]] if top[2] == 0 else []
            if dirs[2] == 0 and "GIT_DIR" not in child_env:
                places += dirs[0].splitlines()
            for place in places:
                path = place.decode("utf-8", "replace").strip()
                if not path_within_roots(os.path.normpath(path), self.cwd_roots)[0]:
                    raise CommandDenied(
                        f"git may not run: its work tree or git directory {path!r} is outside "
                        "the allowed roots"
                    )
            tree = os.fsdecode(top[0].removesuffix(b"\n"))
            if top[2] == 0:  # not 0: no work tree, so no submodule to look into
                gitmodules = os.path.join(tree, ".gitmodules")
                # git reads .gitmodules from the work tree, else the index, else HEAD.
                sources = (
                    [["-f", gitmodules]]
                    if os.path.isfile(gitmodules)
                    else [["--blob", ":.gitmodules"], ["--blob", "HEAD:.gitmodules"]]
                )
                for source in sources:
                    listing = [argv0, "config", *source, "-z", "--name-only", "--get-regexp"]
                    sub_out, sub_err, code, timed_out, overflow = start([*listing, r"^submodule\."])
                    if code in (0, 1) and not (timed_out or overflow):
                        names |= _git_submodule_names(
                            sub_out.decode("utf-8", "replace").split("\0")
                        )
                        break
                    if source[0] == "-f" or timed_out or overflow:
                        raise CommandDenied(
                            "git may not run: .gitmodules could not be listed: "
                            + sub_err[-300:].decode("utf-8", "replace")
                        )
                if (
                    args
                    and (args[0] in _GIT_CHANGES_GITMODULES or args[0] in _GIT_UNSEEN_COMMITS)
                    and another_repository(tree, [tree])
                ):
                    if args[0] in _GIT_CHANGES_GITMODULES:
                        names |= gitmodules_versions(tree)
                    elif _git_option(args[1:], "--autostash") or any(
                        # git splits the value like a shell, so quotes may sit anywhere in it
                        k.lower().endswith(".mergeoptions") and "--a" in re.sub(r"[\"'\\]", "", v)
                        for k, _, v in (f.partition("\n") for f in fields[1::2])
                    ):
                        raise CommandDenied(
                            f"git {args[0]} may not use --autostash beside a nested repository: "
                            "it would look inside by a .gitmodules this check has not seen"
                        )
                    else:
                        child_env = _git_env(child_env, _GIT_NO_AUTOSTASH)
            if len(names) > _GIT_SUBMODULE_CAP:
                raise CommandDenied(f"git may not run: more than {_GIT_SUBMODULE_CAP} submodules")
            if any("\ufffd" in n for n in names):  # not UTF-8: the pin would miss the real name
                raise CommandDenied("git may not run: a submodule name is not valid UTF-8")
            child_env = _git_env(
                child_env, [(f"submodule.{n}.ignore", "dirty") for n in sorted(names)]
            )
            # clone fetches the missing objects of the repository it makes.
            if args and args[0] != "clone":
                blocks = _git_blocks_lazy_fetch(start([argv0, "--version"])[0])
                # A partial clone needs its own lazy fetches, so there they are blocked only when
                # another repository is about. A gitlink can be named "..", or lie in .git, so any
                # repository the agent can write counts, not only one below the work tree.
                if (blocks and not _git_partial_clone(out)) or (
                    not git_dirs
                    or any(os.path.lexists(os.path.join(d, "modules")) for d in git_dirs)
                    or any(re.match(r"(?i)submodule\..+\.gitdir\n", f) for f in fields[1::2])
                    or another_repository(tree, self.cwd_roots)
                ):
                    if blocks:
                        child_env["GIT_NO_LAZY_FETCH"] = "1"
                    elif args[0] in _GIT_MERGES_AND_FETCHES:
                        raise CommandDenied(
                            f"git {args[0]} may not run beside a nested repository with git older "
                            "than 2.45.1: it could fetch inside with that repository's config. "
                            "Upgrade git, or fetch first and then merge"
                        )
                    elif args[0] not in _GIT_NETWORK_SUBCOMMANDS or args[0] == "submodule":
                        child_env["GIT_ALLOW_PROTOCOL"] = "none"
            if top[2] == 0 and args:
                found: list[str] = []
                if args[0] in _GIT_NESTED_BY_PATH:
                    found = nested(_git_pathspecs(args), tree)
                elif args[0] in _GIT_NESTED_UNNAMED or (
                    args[0] == "describe"
                    and any(_git_option(args[1:], o) for o in ("--dirty", "--broken"))
                ):
                    found = nested((), tree)
                    # Fails for a path that .gitmodules does not name. It runs `git describe`
                    # inside, which reads commits there: lazy fetches are blocked above.
                    specs = [f":(top,literal){p}" for p in found]
                    if found and len(found) <= _GIT_SUBMODULE_CAP:
                        status = start([argv0, "submodule", "status", "--", *specs])
                        if status[2] == 0 and not status[4]:
                            found = []
                if found:
                    raise CommandDenied(
                        f"git {args[0]} may not run: it would run git inside the nested "
                        f"repository {found[0]!r}, whose own config and hooks are not checked"
                    )
        argv = [argv0, *git_globals, *args]
        out, err, code, timed_out, overflow = start(argv)

        limit = self.max_output_bytes
        truncated = overflow or len(out) > limit or len(err) > limit
        return CommandResult(
            argv=argv,
            returncode=code,
            stdout=out[:limit].decode("utf-8", "replace"),
            stderr=err[:limit].decode("utf-8", "replace"),
            truncated=truncated,
            timed_out=timed_out,
        )
