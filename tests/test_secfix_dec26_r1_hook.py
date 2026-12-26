"""agentsec hook, Dec 26 round 1: commits spelled with braces, globs, escapes, a PowerShell
group or a non-ASCII space, which the word splitter does not read as the shell does."""

from __future__ import annotations

import shutil
import time

import pytest

from agentsec.integrations import claude_code_git
from agentsec.integrations.claude_code_git import commit_secrets
from tests.conftest import fake_github_token
from tests.test_claude_code_hook_events import (
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
    repo,  # noqa: F401 - fixture
    stage,
)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()

BASH = [
    "git {commit,-m,x}",
    "git {commit,} -m x",
    'git {"commit",-m,"a b"}',
    "git {-p,commit} -m x",
    "git -{p,P} {commit,-m,x}",
    "git -c {a.b=c,commit} log -m x",
    "git comm{i..i}t -m x",
    "git {{commit,-m},x}",
    "git commi? -m x",
    "git c*t -m x",
    "git comm[i]t -m x",
    "git -C . commi? -m x",
    "{git,commit,-m,x}",
    "{git,-p} commit -m x",
    "/usr/bin/gi? commit -m x",
    "sudo /usr/bin/g[i]t {commit,-m,x}",
    r"git $'\x63ommit' -m x",
    r"git $'\143ommit' -m x",
    r"git $'\u0063ommit' -m x",
    r"git $'\U00000063ommit' -m x",
    r"git $'\x{63}ommit' -m x",
    r"git com$'\x6d'it -m x",
    r"git $'commit\0junk' -m x",
    r"$'\x67it' commit -m x",
    r"$'\x67it' $'\x63ommit' -m x",
    r"bash -c $'git\x20commit -m x'",
    r"bash -c $'true\ngit commit -m x'",
    'bash -c "git {commit,-m,x}"',
    'echo "$(git {commit,-m,x})"',
    "true && git {commit,-m,x}",
    "git status; git commi? -m x",
    # No escape to bash here, so the text as written counts too.
    r"echo '$'; git \commit -m 'x'",
    # The escape read as an escape wherever a string seems to start, at any depth of quoting.
    r"echo '$' ; git $'\x63ommit' -m x",
    r"""echo "$'" ; git $'\x63ommit' -m x""",
    "# it's $' fine\ngit $'\\x63ommit' -m x",
    r"""bash -c "git \$'\\x63ommit' -m x" """,
    r"""bash -c 'git $'"'"'\x63ommit'"'"' -m x'""",
    r"""bash -c "bash -c \"git \\\$'\\\\x63ommit' -m x\"" """,
    r"git -c a=\\x20b $'\x63ommit' -m x",
    # What another shell than the tool's own reads.
    "cmd //c git com^mit -m x",
    "pwsh -NoProfile -c 'git co`mmit -m x'",
    'pwsh -NoProfile -c \'git ("com"+"mit") -m x\'',
    "pwsh -NoProfile -c 'git\u00a0commit -m x'",
    # A glob without a letter of git, and a commit behind something else than a wrapper.
    "/cmd/[f-h]?? commit -m x",
    "bash <<< 'git {commit,-m,x}'",
    "echo 'git {commit,-m,x}' | bash",
    "mywrapper git {commit,-m,x}",
    # A subcommand that a substitution gives.
    "git $(echo commit) -m x",
    "git com$()mit -m x",
    "git $(echo com)mit -m x",
    "git `echo commit` -m x",
    'git "com$(true)mit" -m x',
    "git com$(echo $(true))mit -m x",
]
POWERSHELL = [
    "git\u00a0commit -m x",
    "git\u2003commit -m x",
    "git\u3000commit -m x",
    "git\x0bcommit -m x",
    "git\u0085commit -m x",
    "git ('commit') -m x",
    'git ("com"+"mit") -m x',
    "git $('commit') -m x",
    "git @('commit','-m','x')",
    "git -c a.b=c ('{0}mit' -f 'com') -m x",
    "& git\u00a0('commit') -m x",
    'git "`u{63}ommit" -m x',
    "git comm[i]t -m x",
    "cmd /c git com^mit -m x",
    "& 'C:\\Git\\bin\\bash.exe' -c 'git $''\\x63ommit'' -m x'",
    "$r = git ('com'+'mit') -m x",
    "return git ('com'+'mit') -m x",
    "git com\u2018\u2019mit -m x",
    "git \u2018commit\u2019 -m x",
    "git \u201ccommit\u201d -m x",
    "git <#x#> commit -m x",
    "git <#x#> ('com'+'mit') -m x",
    "git <#x#> -c a=b <#y\n#> commit -m x",
    "'<#'; git \u2018commit\u2019 -m x; '#>'",
    'git "com$()mit" -m x',
    'git "$([char]99)ommit" -m x',
]
CASES = [("Bash", c) for c in BASH] + [("PowerShell", c) for c in POWERSHELL]


@pytest.mark.parametrize("tool, command", CASES)
def test_commit_the_parser_cannot_read_is_denied_only_with_a_credential(
    repo,  # noqa: F811
    tool,
    command,
):
    stage(repo, "k.txt", "ok\n")
    assert commit_secrets(command, str(repo), tool) == []
    stage(repo, "k.txt", f"token = {TOKEN}\n")
    assert any("k.txt" in r for r in commit_secrets(command, str(repo), tool))


def test_unread_spelling_in_another_folder_is_checked(tmp_path):
    here, other = init_repo(tmp_path / "here"), init_repo(tmp_path / "other")
    stage(other, "k.txt", f"token = {TOKEN}\n")
    for command in ("git -C ../other {commit,-m,x}", "cd ../other && git {commit,-m,x}"):
        assert any("k.txt" in r for r in commit_secrets(command, str(here))), command


@pytest.mark.parametrize(
    "tool, command",
    [
        ("Bash", "git status"),
        ("Bash", "git stash drop stash@{0}"),
        ("Bash", "git log HEAD@{1}"),
        ("Bash", "git show HEAD^{tree}"),
        ("Bash", "git show 'HEAD^{/fix commit}'"),
        ("Bash", "git log --grep 'fix {a,b} commit*'"),
        ("Bash", "git log --grep='git {commit,x}'"),
        ("Bash", "git add src/{a,b}.py *.md"),
        ("Bash", "git diff -- *.py"),
        ("Bash", "git s* --short"),
        ("Bash", "ls *.py {a,b} && git tag"),
        ("Bash", "echo 'run git {commit,-m,x}'"),
        ("Bash", "for f in g*; do echo $f; done"),
        ("Bash", "cat <<EOF\nit's *\nEOF"),
        ("Bash", "awk '{print $1}' f*"),
        ("Bash", r"printf $'a\tb\n'"),
        ("Bash", "git -C ${ROOT}/.. status"),
        ("Bash", "git --git-dir=${D}/../.git --work-tree=. status"),
        ("Bash", "git -c core.hooksPath=${H}/../hooks status"),
        ("Bash", 'echo "see git * docs"'),
        ("Bash", "# see git {add,commit}\nls"),
        ("Bash", "awk '{print $1}' f.txt | sort | uniq -c"),
        ("Bash", "x=`git status`; y=`git log -1`"),
        ("Bash", "git log $(git rev-parse HEAD)"),
        ("Bash", "ls g* c*"),
        ("PowerShell", 'Write-Output "git (the tool)"'),
        ("PowerShell", "# git (see docs) is required\nGet-ChildItem"),
        ("PowerShell", "git status | % { $_ }"),
        ("PowerShell", "git add (Get-ChildItem *.py)"),
        ("PowerShell", "git stash drop stash@{0}"),
        ("PowerShell", "git log $(git rev-parse HEAD)"),
        ("PowerShell", "git log --grep 'git (x)'"),
        ("PowerShell", "Write-Output (git status)"),
        ("PowerShell", "git\u00a0status"),
    ],
)
def test_commands_that_are_no_commit_start_no_git(repo, monkeypatch, tool, command):  # noqa: F811
    def boom(*args, **kw):
        raise AssertionError("git started")

    monkeypatch.setattr(claude_code_git, "_git", boom)
    assert commit_secrets(command, str(repo), tool) == []


def test_folder_that_looks_like_an_escape_is_read_as_written(repo):  # noqa: F811
    init_repo(repo / "143")
    assert commit_secrets("bash -c 'git -C ./143 commit -m x'", str(repo)) == []
    stage(repo / "143", "k.txt", f"token = {TOKEN}\n")
    assert commit_secrets("bash -c 'git -C ./143 commit -m x'", str(repo)) != []


def test_message_with_braces_or_escapes_reads_only_the_index_once(repo, monkeypatch):  # noqa: F811
    (repo / "untracked.txt").write_text(f"token = {TOKEN}\n")  # what an over-scan would find
    stage(repo, "a.txt", "ok\n")
    checked = []
    check = claude_code_git._check_folder
    monkeypatch.setattr(claude_code_git, "_check_folder", lambda *a: checked.append(a) or check(*a))
    for command in (
        'git commit -m "fix {a,b} handling, git {x,y} and (z)"',
        "git commit -m 'glob *.py [a-z]?'",
        r"git commit -m $'subject\n\nbody'",
    ):
        checked.clear()
        assert commit_secrets(command, str(repo)) == [], command
        assert len(checked) == 1, command
    reasons = commit_secrets(rf"git commit -m $'a\n{TOKEN}'", str(repo))
    assert len(reasons) == 1 and "-m #1" in reasons[0]


def test_unread_words_stay_linear():
    n = 100_000
    for text in (
        "git " + "{" * n,
        "git " + "{," * n,
        "git " + "*?" * n,
        "git " + "[" * n,
        "g* " * (n // 10),
        "{git," * (n // 10),
        "$'" * n,
        "$'" + r"\x63" * n,
        "$'\\" * n,
        "git {,}" * (n // 10),
        "\\" * n,
        "\\/" * (n // 2),
        "git <#" * (n // 6),
        "git " + "<#x#>" * (n // 5) + "`pwsh",
        "git `" * (n // 5),
        "git [" * (n // 5),
    ):
        start = time.perf_counter()
        for tool in ("Bash", "PowerShell"):
            commit_secrets(text, None, tool)
        assert time.perf_counter() - start < 6.0, text[:12]
