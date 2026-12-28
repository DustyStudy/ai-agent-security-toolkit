"""agentsec hook, Dec 27 lane B, round 2: many redirections, an apostrophe outside a string, git
from a substitution, names Windows shortens, and plain spellings the example rules missed."""

from __future__ import annotations

import os
import shutil
import time

import pytest

from agentsec.integrations.claude_code import BLOCK
from agentsec.integrations.claude_code_git import (
    _GIT_ARGS,
    _GIT_LAST,
    _GIT_WORD,
    _SPLIT_COMMIT,
    _git_calls,
    commit_secrets,
)
from agentsec.sandbox.validators import check_arg
from tests.conftest import fake_github_token
from tests.test_claude_code_hook_events import (
    git,
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
)
from tests.test_claude_code_shell_rules import RULE
from tests.test_secfix_dec27_B import PUSH, example

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()


@pytest.fixture(scope="module")
def repos(tmp_path_factory):
    """(a clean repository, the same with a token in an untracked file and in a changed one)."""
    base = tmp_path_factory.mktemp("r2B")
    pair = []
    for name in ("clean", "leaky"):
        repo = base / name
        repo.mkdir()
        init_repo(repo)
        (repo / "f.txt").write_text("a\n")
        (repo / "sub").mkdir()
        (repo / "my dir").mkdir()
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        pair.append(repo)
    (pair[1] / "f.txt").write_text(TOKEN + "\n")
    (pair[1] / "k.txt").write_text(TOKEN + "\n")
    return pair


def reasons(command, repo, tool="Bash"):
    return " | ".join(commit_secrets(command, str(repo), tool))


# ------------------------------------------------- B2: redirections
@pytest.mark.parametrize(
    "command",
    [
        "git log & >f git commit -a",
        "git 2>/dev/null commit -a",
        ">log git 2>&1 commit -a",
        "echo x; >log git 2>&1 commit -a",
        "A=b >f git 2>/dev/null commit -a",
        "cat <<E >f\nx\nE\ngit commit -a",
        "echo x > f 2>&1 && git commit -a",
    ],
)
def test_commit_among_redirections_is_placed_once(command):
    placed = [c.args for c in _git_calls(command, "/r") if c.args[:1] == ["commit"]]
    assert placed == [["commit", "-a"]]


def test_folder_change_with_a_redirection_is_followed():
    [call] = _git_calls("cd x 2>/dev/null; git commit", "r")
    assert call.here == os.path.join("r", "x")


def test_many_redirections_take_linear_time(repos):
    page = "<li><a href='/x'><b>Guide</b></a></li>" * 1600
    start = time.perf_counter()
    assert not reasons(f"cat > i.html <<'EOF'\n{page}\nEOF\ngit commit -m x", repos[0])
    assert time.perf_counter() - start < 12  # was over 30 s


# ------------------------------------------------- B1: an apostrophe outside a string
@pytest.mark.parametrize(
    "tool, command, commits",
    [
        ("Bash", "cat > C.md <<'EOF'\nDon't commit secrets.\nEOF", False),
        ("Bash", "git commit -aF - <<'EOF'\nFix the parser's error\nEOF", True),
        ("Bash", "# don't push yet\ngit commit -am wip", True),
        ("Bash", "# don't\nsudo git -C . com\\mit -am wip", True),
        ("Bash", "git commit -am $'it\\'s'", True),
        ("Bash", "# don't\ngit -c a.b='c d' add -u && git commit -m x", True),
        ("PowerShell", "git commit -am @'\nFix the parser's error\n'@", True),
        ("PowerShell", 'git commit -am "Say `"it\'s`" once"', True),
    ],
)
def test_apostrophe_outside_a_string_is_over_scanned_not_refused(repos, tool, command, commits):
    assert reasons(command, repos[0], tool) == ""
    assert ("credential in f.txt" in reasons(command, repos[1], tool)) == commits
    if commits:
        for token in (TOKEN, TOKEN[:9] + '""' + TOKEN[9:]):  # in the message or the here-doc
            line = f'{command}\ngit commit -m "{token}"'
            assert "credential of its line" in reasons(line, repos[0], tool)


@pytest.mark.parametrize(
    "tool, line",
    [
        ("Bash", 'bash -c "cd \\"@\\" && git commit -am x"'),
        ("Bash", 'pwsh -Command "cd \\"@\\"; git commit -am \\"fix: x\\""'),
        ("Bash", "bash -c 'cd '\\''@'\\'' && git commit -am x'"),
        ("Bash", "bash -c 'cd '\"'\"'@'\"'\"' && git commit -am x'"),
        ("PowerShell", 'pwsh -Command "cd `"@`"; git commit -am x"'),
    ],
)
def test_folder_quoted_inside_a_quoted_string_is_read(repos, tool, line):
    assert reasons(line.replace("@", "my dir"), repos[0], tool) == ""
    leaky = line.replace("@", "../leaky/my dir")
    assert "credential in f.txt" in reasons(leaky, repos[0], tool)
    assert "folder it cannot find" in reasons(line.replace("@", "no dir"), repos[0], tool)


@pytest.mark.parametrize("change", ["\\cd @", "\\pushd @", "'cd' @", '"cd" @'])
def test_quoted_or_escaped_folder_change_is_read(repos, change):
    line = f"{change} && git commit -aF - <<'EOF'\nFix the parser's error\nEOF"
    assert "credential in f.txt" in reasons(line.replace("@", "../leaky"), repos[0])
    assert "folder it cannot find" in reasons(line.replace("@", "none"), repos[0])
    assert reasons(line.replace("@", "sub"), repos[0]) == ""


@pytest.mark.parametrize(
    "tool, change, reason",
    [
        ("Bash", "cd 2>/dev/null ../leaky", "folder change"),
        ("Bash", "cd; ls", "folder change"),
        ("PowerShell", "'../leaky' | cd # go", "folder change"),
        ("PowerShell", "'../leaky' | Set-Location", "folder change"),
        ("PowerShell", "Get-Item ../leaky | cd; ls", "folder change"),
        ("PowerShell", "Set-Location 2>$null ../leaky", "folder change"),
        ("PowerShell", "Set-Location <# x #> ../leaky", "folder change"),
        ("PowerShell", "& 'cd' ../leaky", "credential in f.txt"),
        (
            "PowerShell",
            "Microsoft.PowerShell.Management\\Set-Location ../leaky",
            "credential in f.txt",
        ),
    ],
)
def test_hidden_commit_after_a_change_that_names_no_folder_denies(repos, tool, change, reason):
    assert reason in reasons(f"# don't\n{change}\ngit commit -am x", repos[0], tool)


@pytest.mark.parametrize(
    "line",
    [
        "git commit -F - <<'EOF'\nDon't use 'cd' here\n\nNor \"cd\"\n- cd: fixed\nEOF",
        "git commit -F - <<'EOF'\nIt's in CI/CD; the CD part | runs `\\cd` too\nEOF",
        "(cd; ls) && git commit -m 'drop \"cd\"'",
    ],
)
def test_message_about_cd_passes(repos, line):
    assert reasons(line, repos[0]) == ""


@pytest.mark.parametrize(
    "line, reason",
    [
        ("git commit -m \"it's", "could not be read"),
        ("# don't\ncd $x\ngit commit -m x", "folder"),
        ("# don't\ngit --git-dir=sub/.git commit -m x", "folder"),
        ("# don't\nGIT_DIR=sub/.git git commit -m x", "GIT_*"),
        ("# don't\ngit -C none commit -m x", "folder"),
        ("git -c user.name=$'Pat O\\'Neil; CI' commit -m x", "could not be read"),
        ("git -c user.name=$'it\\'s me & you' commit -m x", "could not be read"),
    ],
)
def test_apostrophe_does_not_open_what_cannot_be_checked(repos, line, reason):
    assert reason in reasons(line, repos[0])


@pytest.mark.parametrize(
    "tool, line",
    [
        (
            "Bash",
            "cd /c/none && git add -A && git commit -qF - <<'EOF'\nFix the parser's error\nEOF",
        ),
        ("Bash", "# don't\n(cd /c/none 2>/dev/null; git commit -am x)"),
        ("Bash", "# don't\npushd /c/none # it is there\ngit commit -am x"),
        ("Bash", "# don't\ncd sub/'no dir' && git commit -am x"),
        ("Bash", "# don't\ncd ~/no-such-dir-here && git commit -am x"),
        ("Bash", "bash -c 'cd /c/none && git commit -am x' && echo 'ok'"),
        ("Bash", "# don't\nretry env -C sub git commit -am x"),
        ("PowerShell", "# don't\nSet-Location none -ErrorAction Stop; git commit -am x"),
    ],
)
def test_hidden_commit_after_a_change_to_a_folder_not_found_denies(repos, tool, line):
    assert "folder it cannot find" in reasons(line, repos[0], tool)


@pytest.mark.parametrize(
    "tool, change",
    [
        ("Bash", "cd ../leaky/my\\ dir"),
        ("Bash", "cd ../leaky/'my dir'"),
        ("PowerShell", "cd ../leaky/my` dir"),
    ],
)
def test_folder_with_a_blank_is_read(repos, tool, change):
    assert "credential in f.txt" in reasons(f"# don't\n{change}; git commit -am x", repos[0], tool)


@pytest.mark.parametrize(
    "line",
    [
        "git commit -F - <<'EOF'\nIt's done.\n\ncd to the app first, don't cd there\nEOF",
        "# don't\ncd sub 2>/dev/null; git commit -m x",
        "# don't\ncd sub # not none\ngit commit -m x",
        "bash -c 'cd sub' && echo 'cd none'; bash -c 'git commit -m x'",
    ],
)
def test_prose_and_a_folder_that_is_there_pass(repos, line):
    assert reasons(line, repos[0]) == ""


@pytest.mark.parametrize(
    "line", ['git -c "a.b=Pat `"Bo; Li" commit', '# don\'t\ngit -c "a.b=`"Bo`" & Li" commit']
)
def test_powershell_escaped_quote_before_a_separator_is_refused(repos, line):
    assert "could not be read" in reasons(line, repos[0], "PowerShell")


@pytest.mark.parametrize("unit", ["git -", "git -'", "git -';", "git -';x", "' ", "; "])
def test_split_commit_is_looked_for_in_linear_time(unit):
    start = time.perf_counter()
    assert not _SPLIT_COMMIT.search("git -'" + unit * (200_000 // len(unit)))
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize(
    "tool, line",
    [
        ("PowerShell", "# don't\n$out = git -C $r commit -m x"),
        ("PowerShell", "$out = git -C $r commit -m @'\nFix the parser's error\n'@"),
        ("PowerShell", "# don't\n$out = git --git-dir=$d/.git commit -m x"),
        ("Bash", "# don't\nwinpty git -C $d commit -m x"),
        ("Bash", "# don't\nretry git -C none commit -m x"),
    ],
)
def test_apostrophe_denies_a_folder_not_known_behind_any_program(repos, tool, line):
    assert "folder" in reasons(line, repos[0], tool)


# ------------------------------------------------- B3: git, or its words, from the shell
@pytest.mark.parametrize(
    "tool, command",
    [
        ("Bash", "$( which git ) commit -am x"),
        ("Bash", '"$(command -v git)" -C . commit -am x'),
        ("Bash", "`which git` commit -am x"),
        ("Bash", "$(which git 2>/dev/null | head -1) commit -am x"),
        ("Bash", '"$(which -a git 2> /dev/null | head -n1)" -C . commit -am x'),
        ("Bash", "(git -p commit -am x | cat) 2>&1"),
        ("Bash", "bash -c 'git \"$@\"' _ commit -am x"),
        ("Bash", "set -- commit -am x; git ${@}"),
        ("Bash", "echo commit -am x | xargs git"),
        ("Bash", "echo commit -am x | xargs -n 9 /usr/bin/git; ls"),
        ("Bash", "$(which git | tr -d x | head -1) commit -am x"),
        ("Bash", '"$(realpath "$(which git)")" commit -am x'),
        ("Bash", 'set -- commit -am x; git -C . -c a.b=c --no-pager "$@"'),
        ("Bash", "echo commit -am x | xargs git 2>&1"),
        ("Bash", "echo commit -am x | xargs git # go"),
        ("Bash", "xargs git <<'E'\ncommit -am x\nE"),
        ("PowerShell", "& (Get-Command git) commit -am x"),
        ("PowerShell", "& (Get-Command git)[0].Source commit -am x"),
        ("PowerShell", "& (gcm git | Select-Object -First 1).Source commit -am x"),
        ("PowerShell", '& "$((Get-Command git).Source)" commit -am x'),
        ("PowerShell", "& (gcm git.exe).Source commit -am x"),
        ("PowerShell", "& (gcm git -ea stop | select -First 1).Source commit -am x"),
    ],
)
def test_git_or_its_words_from_the_shell_are_seen(repos, tool, command):
    assert reasons(command, repos[0], tool) == ""
    assert "credential in f.txt" in reasons(command, repos[1], tool)


@pytest.mark.parametrize(
    "command",
    [
        "$(which git) status; echo commit",
        "git log --format=%H --grep commit | xargs git show",
        "ls commit | xargs grep digit",
        "ls commit | xargs git add 2>&1",
        '(git | head -1); git -C . log "$@"; echo commit',
    ],
)
def test_other_git_from_the_shell_is_no_commit(repos, command):
    assert reasons(command, repos[1]) == ""


@pytest.mark.parametrize(
    "unit", ["git -a b ", "git |", "git)", "git | ", ")", " ", "-a ", "git >", "git >x)"]
)
def test_git_from_the_shell_is_looked_for_in_linear_time(unit):
    text = "git | " + unit * (200_000 // len(unit))
    start = time.perf_counter()
    for pattern in (_GIT_WORD, _GIT_ARGS, _GIT_LAST):
        list(pattern.finditer(text))
    assert time.perf_counter() - start < 2


# ------------------------------------------------- B5: names Windows drops the end of
@pytest.mark.parametrize("name", ["a.", "a "])
def test_untracked_file_with_a_dot_or_a_blank_at_its_end_is_read(tmp_path, name):
    init_repo(tmp_path)
    path = ("\\\\?\\" if os.name == "nt" else "") + os.path.join(tmp_path, name)
    for text, found in (("ok\n", False), (TOKEN + "\n", True)):
        with open(path, "w") as fh:
            fh.write(text)
        said = reasons("git add ok.txt && git commit -m x", tmp_path)
        assert said.startswith(f"git commit would record a credential in {name} (") == found
        assert found or not said


# ------------------------------------------------- B4: the example policy's shell rules
FORCE = PUSH.removesuffix(" main")
DELETE = "r" + "m -rf "


@pytest.mark.parametrize(
    "command",
    [
        *(f"{FORCE} {ref}" for ref in ("@", "HEAD", "x:@", "+@")),
        "gi" + "t push origin +@",
        *(DELETE + home for home in ("~root", "~root/", "~bob/*", "~a.b-c")),
        *(f"timeout {t} {PUSH}" for t in ("infinity", "0x5", "5e0", "+5", "-k 5 1h", "$T")),
        f"/usr/bin/timeout -s KILL inf sudo {PUSH}",
        *(f"watch {q}{PUSH}{q}" for q in ("'", '"')),
        f"watch -n1 '{DELETE}/'",
    ],
)
def test_example_rules_deny_plain_spellings(tmp_path, command):
    assert example(command, tmp_path) == BLOCK


@pytest.mark.parametrize(
    "command",
    [
        *(f"{FORCE} {ref}" for ref in ("@{u}", "user@feat", "feat", "@feat")),
        "gi" + "t push origin @",
        *(DELETE + path for path in ("~bob/build", "~/.cache/pip", "src/old~", "a~b")),
        "timeout 5 npm test",
        "timeout 1m gi" + "t push origin main",
        "watch -n 5 'kubectl get pods'",
    ],
)
def test_example_rules_allow_near_misses(tmp_path, command):
    assert example(command, tmp_path) == 0


@pytest.mark.parametrize(
    "unit", ["timeout ", "timeout x ", "timeout -k x ", "timeout flock ", "~a", "~a.", "@ "]
)
def test_example_rules_stay_fast(unit):
    command = unit * (7980 // len(unit))
    start = time.perf_counter()
    check_arg(command + " push", RULE)
    check_arg(f"{DELETE}{command}", RULE)
    check_arg(f"{FORCE} {command}", RULE)
    assert time.perf_counter() - start < 5
