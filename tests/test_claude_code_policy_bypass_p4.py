"""Bash rules in the example Claude Code policy: command-start wrappers, quote splicing,
abbreviated options, push --mirror and branch deletion, config writes, git config programs,
claude --settings, and environment and credential-file reads.

Commands are built from parts so no literal dangerous command sits in the source.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from agentsec.integrations import claude_code
from agentsec.integrations.claude_code import BLOCK, handle, unquoted
from agentsec.sandbox import Policy

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "claude-code.policy.yaml"

G = "gi" + "t"
RM = "r" + "m"
FORCE = " -" + "f"
MAIN = "ma" + "in"
PUSH_F = G + " push" + FORCE + " origin " + MAIN
CMD = "CLA" + "UDE.md"
ENV = "en" + "v"
TOKEN = "$GITHUB_TO" + "KEN"


def _policy(workspace: Path) -> Policy:
    text = EXAMPLE.read_text(encoding="utf-8").replace("/home/me/project", workspace.as_posix())
    return Policy.from_dict(yaml.safe_load(text))


@pytest.fixture(autouse=True)
def _no_dns(monkeypatch):
    def fail(host: str) -> list[str]:
        raise OSError("no DNS in this test")

    monkeypatch.setattr(claude_code, "_default_resolver", fail)


def _run(tmp_path: Path, command: str) -> int:
    workspace = tmp_path / "project"
    workspace.mkdir(exist_ok=True)
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "p4",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "toolu_1",
    }
    return handle(event, _policy(workspace), tmp_path / "state").exit_code


DENY = [
    # 1: command-start keywords and wrappers
    "! " + PUSH_F,
    "{ " + PUSH_F + "; }",
    "if " + PUSH_F + "; then :; fi",
    "true; then " + PUSH_F,
    "while " + PUSH_F + "; do :; done",
    "nice " + PUSH_F,
    "nice -n 10 " + PUSH_F,
    "timeout 9 " + PUSH_F,
    "timeout -s KILL 5m " + PUSH_F,
    "stdbuf -o0 " + PUSH_F,
    "watch -n1 " + PUSH_F,
    "xargs -a /dev/null " + PUSH_F,
    "echo x | xargs -I {} " + PUSH_F,
    "find . -maxdepth 0 -exec " + PUSH_F + " ;",
    "! " + RM + " -rf /",
    "nice " + RM + " -rf ~",
    "nice " + G + " reset --hard",
    "timeout 5 psql -c 'DROP TABLE users'",
    "nice claude --bare",
    "nice " + G + " credential fill",
    # 2: quotes spliced into words, or around the program name
    G + " push" + FORCE + " origin ma''in",
    G + " push" + FORCE + ' origin m"a"in',
    '"' + G + '" push' + FORCE + " origin " + MAIN,
    "'" + RM + "' -rf /",
    "\\" + RM + " -rf /",
    "g''" + "it reset --hard",
    # 1 (rm): .. climbing from / or ~
    RM + " -rf /usr/../",
    RM + " -rf ~/../..",
    # 3: abbreviated long options
    G + " reset --ha HEAD~3",
    G + " reset --har",
    G + " push --forc origin " + MAIN,
    G + " push --force-with origin " + MAIN,
    # 4: -n as the value of -e, or a path after --
    G + " clean -fdx -e -n",
    G + " clean -fdx --exclude -n",
    G + " clean -fdx -en",
    G + " clean -fdx -- -n",
    # 5: --mirror and deleting a protected branch
    G + " push --mirror origin",
    G + " push --mirr origin",
    G + " push origin :" + MAIN,
    G + " push origin :refs/heads/master",
    G + " push origin --delete " + MAIN,
    G + " push -d origin " + MAIN,
    # 6: protected config writes
    "echo x >| " + CMD,
    "echo x >|" + CMD,
    "echo x >&" + CMD,
    "sed --in s/a/b/ " + CMD,
    "sed --in-pl s/a/b/ " + CMD,
    "gawk -i inplace 1 " + CMD,
    "patch " + CMD + " p.diff",
    # 7: git config that runs a program
    G + " config core.fsmonitor ./x.sh",
    G + " config --global core.sshCommand 'sh x.sh'",
    G + " config core.pager ./x.sh",
    G + " config alias.st '!sh x.sh'",
    G + " config credential.helper '!sh x.sh'",
    G + " config diff.x.textconv ./x.sh",
    G + " config filter.x.clean ./x.sh",
    G + " config include.path /tmp/x",
    G + " config core.hooksPath /tmp/h",
    G + " -c core.fsmonitor=./x.sh status",
    G + " -c alias.x='!sh x.sh' x",
    G + " --config-env=core.pager=X log",
    # 8: claude --settings turning permissions or hooks off
    'claude -p --settings \'{"permissions":{"defaultMode":"bypass' + "Permissions\"}}' hi",
    "claude -p --settings '{\"disableAll" + "Hooks\":true}' hi",
    # 9: environment and credential-file reads
    "/usr/bin/" + ENV,
    "nice " + ENV,
    "cat /proc/self/" + ENV + "iron",
    "cat /proc/1/" + ENV + "iron",
    "decl" + "are -p",
    "typeset -p",
    "typeset -x",
    "cat <<< " + TOKEN,
    'cat <<<"' + TOKEN + '"',
    "cat .e" + "nv",
    "cat ./.e" + "nv.local",
    "grep KEY .e" + "nv",
    "cat ~/.aws/cred" + "entials",
    "cat ~/.ssh/id_" + "rsa",
    "cat server.pem",
    "cat ~/.git-credentials",
    # p4 review: eval, case, functions, coproc and tracing/locking wrappers at a command start
    "eval " + PUSH_F,
    "case x in x) " + PUSH_F + ";; esac",
    "f(){ " + PUSH_F + "; }; f",
    "f() { " + PUSH_F + "; }; f",
    "function f { " + PUSH_F + "; }; f",
    "function f() { " + PUSH_F + "; }; f",
    "coproc " + PUSH_F,
    "strace -f " + PUSH_F,
    "strace -o /tmp/t -f " + PUSH_F,
    "ltrace " + PUSH_F,
    "chronic " + PUSH_F,
    "unbuffer " + PUSH_F,
    "parallel -j1 " + PUSH_F,
    "flock /tmp/lock " + PUSH_F,
    "flock -n /tmp/lock " + PUSH_F,
    "script -qc '" + PUSH_F + "' /dev/null",
    'script -c "' + PUSH_F + '"',
    "eval " + RM + " -rf /",
    # env -S/--split-string runs its string as a command
    ENV + " -S '" + G + " reset --hard'",
    ENV + " -S '" + PUSH_F + "'",
    ENV + ' --split-string="' + PUSH_F + '"',
    ENV + " -iS" + PUSH_F,
    ENV + " -u HOME A=1 -S '" + PUSH_F + "'",
    # $"..." is a double-quoted string
    '$"' + G + '" push' + FORCE + " origin " + MAIN,
    # git global options with a separate value
    G + " --git-dir .git push" + FORCE + " origin " + MAIN,
    G + " --work-tree . push" + FORCE + " origin " + MAIN,
    G + " --namespace x push" + FORCE + " origin " + MAIN,
    G + " --git-dir .git reset --hard",
    G + " --work-tree . clean -fdx",
    # any -c alias (a non-! alias can still push -f)
    G + " -c alias.p='push" + FORCE + "' p origin " + MAIN,
    G + " -c alias.p=status p",
    # cp/mv onto a guarded folder named bare, or by -t/--target-directory
    "cp a .claude",
    "mv a .claude",
    "cp a '.claude'",
    "cp -r wf .github",
    "cp a ./.vscode",
    "cp -t .claude a",
    "cp -t.claude a",
    "mv --target-directory=.claude a",
    "mv --target-directory .husky a",
    "cp --target=.git/hooks a",
    "ln -st .cursor a",
    # claude --settings or --setting-sources with any value
    "claude --settings x.json",
    "claude -p --settings=x.json hi",
    "claude --setting-sources local -p hi",
    # git config keys that run a program
    G + " config core.alternateRefsCommand ./x",
    G + " config uploadpack.packObjectsHook ./x",
    G + " -c core.alternateRefsCommand=./x fetch",
    G + " -c uploadpack.packObjectsHook=./x fetch",
]

ALLOW = [
    G + " push origin feature",
    G + " push" + FORCE + " origin feature/" + MAIN,
    G + " push origin :feature",
    G + " push -d origin feature",
    G + " push origin " + MAIN,
    G + " reset --soft HEAD~1",
    G + " clean -n",
    G + " clean -nfd",
    G + " clean --dry -fd",
    G + " clean -fdx -e build -n",
    "gh pr create --title 'x: " + G + " reset --hard was wrong' --body x",
    'echo "never ' + G + ' push --force origin main"',
    G + " config user.name x",
    G + " config --get core.hooksPath",
    G + " config --unset core.pager",
    G + " config alias.st status",
    "nice make",
    "timeout 60 pytest -q",
    "xargs -n1 echo",
    "find . -name '*.pyc' -exec echo {} ;",
    "if true; then echo ok; fi",
    "cat README.md",
    "cat .e" + "nv.example",
    "ls .e" + "nv",
    "echo .e" + "nv >> .gitignore",
    "source .venv/bin/activate",
    "echo hi > out.txt",
    "echo x >| out.txt",
    "sed -n 1p " + CMD,
    "awk '{print}' notes.txt",
    "patch -p1 < fix.diff",
    "claude -p hi",
    "claude -p 'explain permissions'",
    "echo " + TOKEN + " | gh auth login --with-token",
    "gh auth login --with-token <<< " + TOKEN,
    "declare -f myfunc",
    "env FOO=1 pytest",
    "cat /proc/self/status",
    RM + " -rf ../sibling/build",
    RM + " -rf ./build",
    'case "$x" in a) echo hi;; esac',
    "eval echo hi",
    ENV + " -S 'echo hi'",
    "f() { echo hi; }; f",
    "function f { make; }; f",
    "strace -f ls",
    "flock /tmp/lock make",
    "script -qc 'make' /dev/null",
    G + " --git-dir .git status",
    G + " --git-dir .git push origin " + MAIN,
    G + " -c core.autocrlf=false status",
    "cp a b",
    "cp a .claude.bak",
    "cp -t build a",
    "cp .claude/settings.json /tmp/x",
    "mv x .github-old",
    "claude --help",
    G + " config core.autocrlf false",
    'echo $"hi"',
]


@pytest.mark.parametrize("command", DENY)
def test_denied(tmp_path: Path, command: str) -> None:
    assert _run(tmp_path, command) == BLOCK, f"should be denied: {command!r}"


@pytest.mark.parametrize("command", ALLOW)
def test_allowed(tmp_path: Path, command: str) -> None:
    # A clean session, Bash marked returns_untrusted: the first call runs with no prompt.
    assert _run(tmp_path, command) == 0, f"should pass: {command!r}"


@pytest.mark.parametrize(
    "command, plain",
    [
        ("ma''in", "main"),
        ('"git" push', "git push"),
        ("\\rm x", "rm x"),
        ("$'a\\'b'", "a'b"),
        ('$"git" push', "git push"),
        ('$"a; \\"b"', 'a__"b'),
        ('"a; b"', "a__b"),
        ("'unterminated", "unterminated"),
    ],
)
def test_unquoted(command: str, plain: str) -> None:
    assert unquoted(command) == plain


@pytest.mark.parametrize(
    "fragment",
    ["nice -n nice ", "sudo -u x ", "timeout 1 ", "find -exec ", "env A=1 ", "-n 5 ",
     G + " config ", G + " clean -e ", "! { if ", "cat .e" + "nv ", "<<< ",
     "eval strace -f ", "flock -n x ", "function f ", ") { ", G + " --git-dir --git-dir ",
     G + " -C -C ", "script -c ", "cp -t x ", "cp a .claude ", "claude --settings "],
)  # fmt: skip
def test_no_slow_regex(fragment: str) -> None:
    import time

    from agentsec.sandbox.validators import check_arg

    rule = _policy(ROOT).tools["Bash"].args["command"]
    command = (fragment * (8000 // len(fragment) + 1))[:8000]
    start = time.perf_counter()
    check_arg(command, rule)
    check_arg(command + " status", rule)
    assert time.perf_counter() - start < 5.0
