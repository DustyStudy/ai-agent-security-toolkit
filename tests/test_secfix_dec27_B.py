"""agentsec hook, Dec 27 lane B: file names and conflicts the commit check misread, commits in
submodules and other repositories, git variables set in an odd spelling, a slow pattern, and
redirections in front of the example policy's shell rules."""

from __future__ import annotations

import json
import os
import random
import shutil
import string
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agentsec.integrations import claude_code_git
from agentsec.integrations.claude_code import _REDIRECTION, BLOCK, handle, unquoted
from agentsec.integrations.claude_code_git import _file_name, commit_secrets
from agentsec.sandbox import Policy
from agentsec.sandbox.validators import check_arg
from tests.conftest import child_pythonpath, fake_github_token
from tests.test_claude_code_hook_events import (
    git,
    hermetic_git,  # noqa: F401 - autouse fixture
    init_repo,
    repo,  # noqa: F401 - fixture
    stage,
)
from tests.test_claude_code_shell_rules import RULE

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = fake_github_token()
_RANDOM = random.Random(27)
posix = pytest.mark.skipif(os.name == "nt", reason="names Windows does not have")


def pem(kind: str = "PRIVATE KEY", indent: str = "") -> str:
    chars = string.ascii_letters + string.digits
    body = ["".join(_RANDOM.choices(chars, k=64)) for _ in range(20)]
    lines = ["-----BEGIN " + f"{kind}-----", *body, f"-----END {kind}-----"]
    return "".join(f"{indent}{line}\n" for line in lines)


def add_file(repo: Path, name: str | bytes, text: str) -> None:  # noqa: F811
    path = os.path.join(os.fsencode(repo), os.fsencode(name))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as fh:
        fh.write(text)


# ------------------------------------------------- B1, B3: names and conflicts
NAMES = [
    ("key.pem", ()),
    ("my key.pem", ()),
    ("a b/key.pem", ()),
    ("clé.pem", ()),
    ("b/key.pem", ()),
    ("k/key.pem", ("diff.mnemonicPrefix", "true")),
    ("b/key.pem", ("diff.noprefix", "true")),
    ("k/key.pem", ("diff.dstPrefix", "new/")),
    ("k/key.pem", ("core.quotePath", "false")),
]
ODD_NAMES = [b'q"t.pem', b"t\tb.pem", b"b\\s.pem", b"n\nl.pem", b"cl\xe9.pem", b"d\xe9/k.pem",
             b'a "b.pem', b"2:x", b"t\t", b"\\303.pem"]  # fmt: skip
if sys.platform == "darwin":  # its file systems refuse a name that is not UTF-8
    ODD_NAMES = [n for n in ODD_NAMES if b"\xe9" not in n]


def replaced_key_is_found(repo, name, config):  # noqa: F811
    if config:
        git(repo, "config", *config)
    add_file(repo, name, pem("CERTIFICATE"))
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "cert")
    add_file(repo, name, pem("CERTIFICATE"))
    for command in ("git commit -am x", "git add -A . ; git commit -m x"):
        assert commit_secrets(command, str(repo)) == [], command
    git(repo, "add", "-A")
    assert commit_secrets("git commit -m x", str(repo)) == []
    add_file(repo, name, pem())
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "key")
    add_file(repo, name, pem())
    for command in ("git commit -am x", "git add -A . ; git commit -m x"):
        assert "private_key_block" in commit_secrets(command, str(repo))[0], command
    git(repo, "add", "-A")
    [reason] = commit_secrets("git commit -m x", str(repo))
    assert "private_key_block" in reason
    reason.encode()  # it is printed: no lone surrogate


@pytest.mark.parametrize("name, config", NAMES)
def test_replaced_key_body_is_found_whatever_the_name_or_prefix(repo, name, config):  # noqa: F811
    replaced_key_is_found(repo, name, config)


@posix
@pytest.mark.parametrize("name", ODD_NAMES)
def test_replaced_key_body_is_found_under_an_odd_name(repo, name):  # noqa: F811
    replaced_key_is_found(repo, name, ())


@posix
@pytest.mark.parametrize("name", ODD_NAMES)
def test_untracked_file_with_an_odd_name_is_read(repo, name):  # noqa: F811
    add_file(repo, name, "ok\n")
    assert commit_secrets("git add -A && git commit -m x", str(repo)) == []
    add_file(repo, name, TOKEN + "\n")
    [reason] = commit_secrets("git add -A && git commit -m x", str(repo))
    assert "github_token" in reason
    reason.encode()


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS refuses the name")
@posix
def test_repository_in_a_folder_whose_name_is_not_utf8(tmp_path):
    top = Path(os.fsdecode(os.path.join(os.fsencode(tmp_path), b"d\xe9")))
    init_repo(top)
    assert commit_secrets("git add -A && git commit -m x", str(top)) == []
    add_file(top, "k", TOKEN + "\n")
    assert "github_token" in commit_secrets("git add -A && git commit -m x", str(top))[0]


@posix
def test_links_fifos_and_embedded_repositories_are_still_skipped(repo):  # noqa: F811
    os.symlink("nowhere", repo / "broken")
    os.symlink("README", repo / "link")
    os.mkfifo(repo / "fifo")
    init_repo(repo / "inner")
    assert commit_secrets("git add -A && git commit -m x", str(repo)) == []


@pytest.mark.parametrize(
    "header, name",
    [
        ("b/a", "a"),
        ("b/b/a", "b/a"),
        ("b/a b\t", "a b"),
        (r'"b/t\tq\"s\\n\n"', 't\tq"s\\n\n'),
        ('"b/a\\" b"\t', 'a" b'),
        (r'"b/cl\303\251"', "clé"),
        ("/dev/null", "/dev/null"),
    ],
)
def test_file_name_of_a_diff_header(header, name):
    assert _file_name(header) == name


def test_listed_file_that_is_not_there_is_a_failure(repo):  # noqa: F811
    with pytest.raises(claude_code_git.GitError, match="cannot be found"):
        list(claude_code_git._whole_files(str(repo), "README\0gone\0"))
    assert len(list(claude_code_git._whole_files(str(repo), "README\0gone\0", deleted=True))) == 1


def test_key_indented_in_yaml_is_found(repo):  # noqa: F811
    stage(repo, "s.yaml", "key: |\n" + pem(indent="  "))
    git(repo, "commit", "-qm", "s")
    (repo / "s.yaml").write_text("key: |\n" + pem(indent="  "))
    assert "private_key_block" in commit_secrets("git commit -am x", str(repo))[0]


def test_large_file_with_indented_base64_is_read_around_the_change(repo, monkeypatch):  # noqa: F811
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 40_000)
    monkeypatch.setattr(claude_code_git, "_KEY_REACH", 8_000)
    rows = [f"    iVBORw0K{i:056}\n" for i in range(1500)]
    image, other = "".join(rows), "".join(rows).replace("w0K", "x1L")
    old, new = pem(indent="    "), pem(indent="    ")
    add_file(repo, "big.resx", image + old + other)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "big")
    for change, reasons in (
        (image.replace("iVBOR", "iVBOX", 1) + old + other, 0),  # the key did not change
        (image + new + other, 1),
        (image + old + other.replace("iVBOR", "iVBOX", 1), 0),
    ):
        git(repo, "read-tree", "HEAD")
        (repo / "big.resx").write_text(change, newline="\n")
        found = commit_secrets("git commit -am x", str(repo))
        assert len(found) == reasons and all("big.resx" in f for f in found)
        git(repo, "add", "-A")
        found = commit_secrets("git commit -m x", str(repo))
        assert len(found) == reasons and all("big.resx" in f for f in found)
    # Changes far apart are not read in part, and neither is a file past the hard limit.
    far = "    iVBOX\n".replace("X", "X" * 50)
    far = far + image + old + other + far
    (repo / "big.resx").write_text(far, newline="\n")
    assert "are over 40000 bytes" in commit_secrets("git commit -am x", str(repo))[0]
    monkeypatch.setattr(claude_code_git, "_MAX_PART_BYTES", 100_000)
    (repo / "big.resx").write_text(image + new + other, newline="\n")
    assert "over 100000 bytes" in commit_secrets("git commit -am x", str(repo))[0]


def conflict(repo, name, ours, theirs):  # noqa: F811
    stage(repo, name, pem())
    git(repo, "commit", "-qm", "base")
    for branch, text in (("theirs", theirs), ("main", ours)):
        git(repo, "checkout", "-q", *(["-b"] if branch == "theirs" else []), branch)
        if text is None:
            git(repo, "rm", "-q", name)
        else:
            stage(repo, name, text)
        git(repo, "commit", "-qm", branch)
    with pytest.raises(Exception, match="merge"):
        git(repo, "merge", "theirs")


@pytest.mark.parametrize("sides", ["both changed", "ours deleted", "theirs deleted"])
def test_conflict_resolved_in_the_worktree_is_read(repo, sides):  # noqa: F811
    ours = None if sides == "ours deleted" else pem()
    theirs = None if sides == "theirs deleted" else pem()
    conflict(repo, "my key.pem", ours, theirs)
    (repo / "my key.pem").write_text(pem())
    for command in ("git commit -am x", "git add -A && git commit -m x"):
        assert "my key.pem" in commit_secrets(command, str(repo))[0], command
    (repo / "my key.pem").write_text(pem("CERTIFICATE"))
    assert commit_secrets("git commit -am x", str(repo)) == []
    (repo / "my key.pem").unlink()  # resolved by deleting it
    assert commit_secrets("git commit -am x", str(repo)) == []


# ------------------------------------------------- B2: other repositories
@pytest.fixture(scope="module")
def nested_template(tmp_path_factory):
    """Built once: submodules take many git calls, seconds of them on Windows."""
    base = tmp_path_factory.mktemp("nested")
    top, middle, deep = (init_repo(base / n) for n in ("top", "middle", "deep"))
    allow = ("-c", "protocol.file.allow=always", "submodule", "--quiet")
    for outer, inner, name in ((middle, deep, "deep"), (top, middle, "a sub")):
        git(outer, *allow, "add", str(inner), name)
        git(outer, "commit", "-qm", "sub")
    git(top, *allow, "update", "--init", "--recursive")
    return top


@pytest.fixture
def nested(nested_template, tmp_path):
    """top, with the submodule "a sub" in it, with the submodule deep in that."""
    return Path(shutil.copytree(nested_template, tmp_path / "top", symlinks=True))


FOREACH = [
    "git submodule foreach git commit -m x",
    "git submodule foreach 'git commit -m x'",
    "git submodule --quiet foreach --recursive 'git add -A; git commit -m x'",
    "git submodule foreach 'git commit -am x || :'",
    "git sub''module for\"each\" 'git commit -m x'",
    "bash -c 'git submodule foreach \"git add -A && git commit -m x\"'",
    'bash -c "git submodule foreach \\"git add -A; git commit -m x\\""',
    "true && git submodule foreach git {commit,-m,x}",
    "git -c a.b=c submodule foreach 'g\\it com\\mit -m x'",
    "git {submodule,foreach,git,commit,-m,x}",
    "git {submodule,foreach} git commit -m x",
    "{git,submodule,foreach,git,commit,-m,x}",
    "git submodul{e..e} foreach git com{mit,} -m x",
    "git -c a.b=" + "c" * 2100 + " submodule foreach git commit -m x",
    "git submodule " + " " * 2100 + "foreach git commit -m x",
]


@pytest.mark.parametrize("command", FOREACH)
def test_commit_in_every_submodule_reads_the_submodules(nested, command):
    assert commit_secrets(command, str(nested)) == []
    for where in ("a sub", "a sub/deep"):
        stage(nested / where, "k.txt", TOKEN + "\n")
        assert "k.txt (github_token)" in commit_secrets(command, str(nested))[0], where
        git(nested / where, "rm", "-qf", "k.txt")


def test_foreach_from_elsewhere_and_with_no_gitmodules_in_the_worktree(nested, tmp_path):
    away = init_repo(tmp_path / "away")
    for command in (
        "git -C ../top submodule foreach git commit -m x",
        "cd ../top && git submodule foreach git commit -m x",
        "bash -c 'git -C ../top submodule foreach git commit -m x'",
    ):
        (nested / "a sub" / "k.txt").unlink(missing_ok=True)
        assert commit_secrets(command, str(away)) == [], command
        (nested / "a sub" / "k.txt").write_text(TOKEN)
        assert "k.txt" in commit_secrets(command, str(away))[0], command
    (nested / ".gitmodules").unlink()  # git then takes it from the index
    assert "k.txt" in commit_secrets(FOREACH[0], str(nested))[0]


def test_foreach_commit_that_cannot_be_checked_is_denied(nested, monkeypatch):
    for command in (
        'git -C "$X" submodule foreach git commit -m x',
        "git --git-dir=../o/.git submodule foreach git commit -m x",
    ):
        assert "does not follow" in commit_secrets(command, str(nested))[0]
    monkeypatch.setattr(claude_code_git, "MAX_DIFF_BYTES", 2000)
    (nested / "a sub" / "big").write_text("x" * 5000)
    assert "over 2000 bytes" in commit_secrets(FOREACH[0], str(nested))[0]


def test_other_foreach_commands_are_not_held_to_it(nested):
    (nested / "a sub" / "k.txt").write_text(TOKEN)
    for command in (
        "git submodule foreach git status",
        "git submodule foreach 'git fetch; git checkout main'",
        "git submodule update --init && git commit -m x",
        "git commit -m 'run git submodule foreach git commit'",
        "git log --grep 'submodule foreach git commit'",
        'git -C "$X" submodule foreach git pull',
        "git submodule foreach 'echo $name ${sm_path}'; bash -c 'git commit -am x'",
        'git submodule foreach git pull; test -n "$(git commit -am x)"',
        "git submodule foreach git status; ssh h 'cd /srv && git commit -am x'",
        'git submodule foreach git pull; echo "now run git commit"',
        'git submodule foreach git pull; git commit -am x -m "then `date` git commit"',
    ):
        assert commit_secrets(command, str(nested)) == [], command
    for command in (  # what foreach runs is not in its own words
        "X='git commit -am x'; git submodule foreach \"$X\"",
        "echo 'git commit -am x' | git submodule foreach bash",
        "git submodule foreach 'echo '\\''a'\\''; git commit -am x'",
        "git submodule foreach \"$(echo 'git commit -am x')\"",
        "name='git commit -am x'; git submodule foreach \"$name\"",
        "path='git commit -am x'; git submodule foreach \"${path}\"",
        "sha''1='git commit -am x'; git submodule foreach $sha1",
        "for name in 'git commit -am x'; do git submodule foreach \"$name\"; done",
        "read -r path <<< 'git commit -am x'; git submodule foreach \"$path\"",
        "export {na,x}me='git commit -am x'; git submodule foreach \"$name\"",
        "name='git commit -am x'; bash -c \"git submodule foreach '$name'\"",
        "git submodule foreach git pull; git submodule foreach 'git commit -am x'",
    ):
        assert "k.txt" in commit_secrets(command, str(nested))[0], command
    # Many clean submodules are no reason to deny.
    (nested / "a sub" / "k.txt").unlink()
    names = "".join(f'[submodule "s{i}"]\n\tpath = s{i}\n\turl = x\n' for i in range(12))
    with open(nested / ".gitmodules", "a") as fh:
        fh.write(names)
    for i in range(12):
        init_repo(nested / f"s{i}")
    assert commit_secrets(FOREACH[0], str(nested)) == []


def test_for_each_repo_commit_is_denied(repo):  # noqa: F811
    for command in (
        "git for-each-repo --config=x.repo commit -m x",
        "git for-each-repo --config x.repo 'commit' -m x",
        "git -c x.repo=/r for-each-''repo --config=x.repo com\"mit\" -m x",
        "bash -c 'git for-each-repo --config=x.repo commit -m x'",
        "git for-each-repo --config=x.repo {commit,-m,x}",
        "git {for-each-repo,--config=x.repo,commit,-m,x}",
        "git -c a.b=" + "c" * 2100 + " for-each-repo --config=x.repo commit -m x",
    ):
        assert "for-each-repo" in commit_secrets(command, str(repo))[0], command
    for command in (
        "git for-each-repo --config=maintenance.repo maintenance run --auto",
        "git for-each-repo --config=x.repo commit-graph write",
        "git log --grep 'for-each-repo commit'",
        "git commit -m 'git for-each-repo can commit'",
        "git commit -m x -m 'Run `git for-each-repo --config=a commit` by hand'",
        "git for-each-repo --config=x.repo status; git commit -m x",
    ):
        assert commit_secrets(command, str(repo)) == [], command


# ------------------------------------------------- B4: time
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize(
    "unit",
    ["-c", "export ", "(export ", "-c export ", "{GIT_DIR,", "GIT_{", "GIT_DIR ", "Env: -a ",
     "CDPATH=", "git submodule ", "git submodule foreach ", "for-each-repo ", "'a'", '"', "$(",
     "(", "echo 'a' | ", "echo 'a' $(", "a\\nE\\n", "$", "{a,b}= ", "export {a,b} ", "a=1 ",
     "git gi? {a,b} ", "!", "command -p ", "declare -n ", "ni Env: ", "git log | ",
     "git submodule foreach $x ", "a='1 2' ", '\\"', "let ", "export a=( ", "++ ", "{GIT_DIR",
     "$name name ", "ni $x | ", "}{"],
)  # fmt: skip
def test_long_commit_line_stays_fast(repo, tool, unit):  # noqa: F811
    command = "git commit -m x # pwsh ^ `u{41} $'\\x41' " + unit * (190_000 // len(unit))
    start = time.perf_counter()
    commit_secrets(command, str(repo), tool)
    assert time.perf_counter() - start < 12.0


@pytest.mark.parametrize(
    "unit",
    ["<a ", "&>x ", ">|x ", "2>&1 ", "a=1 <a ", "'a' > ", "1", "<", "command -p ", "time -a",
     "declare -n a=b ", "declare -", "printf -v", '\\"', "$(git log 'a') ", "git log 'a' | cat | ",
     "git --no-pager ", "git -C a ", "a[", "a[0", "a['x'", "[[ a ", "a=( ", ".git/a", "$0 ",
     "ni @p |", "-- ", ".[", ".{a"],
)  # fmt: skip
def test_reading_a_long_line_is_linear(unit):
    text = "git commit -m 'x' ; " + unit * (190_000 // len(unit))
    start = time.perf_counter()
    claude_code_git._literals(text)
    claude_code_git._names_env_item(text)
    code = f"{claude_code_git._bare(text)} {claude_code_git._one_word(text)}"
    names = claude_code_git._MOVED_NAMES
    claude_code_git._sets(code, claude_code_git._MOVED_NAME, names, "Bash")
    assert time.perf_counter() - start < 6.0


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_hook_command_answers_a_long_commit_line_in_time(repo, tmp_path, tool):  # noqa: F811
    policy = tmp_path / "p.yaml"
    args = "{args: {command: {type: string}}}"
    policy.write_text(f"version: 2\ntools:\n  Bash: {args}\n  PowerShell: {args}\n")
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "cwd": str(repo),
        "tool_name": tool,
        "tool_input": {"command": "git commit --allow-empty -m x # " + "-c" * 95_000},
    }
    done = subprocess.run(
        [sys.executable, "-c", "import sys; from agentsec.cli import main; sys.exit(main())",
         "hook", "--policy", str(policy), "--state-dir", str(tmp_path / "st"), "--deadline", "25"],
        input=json.dumps(event), capture_output=True, text=True, timeout=100,
        env={**os.environ, "PYTHONPATH": child_pythonpath()},
    )  # fmt: skip
    assert done.returncode == 0, done.stderr


def test_filter_pattern_still_sees_a_variable_in_a_config_option():
    for text in ("git -c x=$y commit", "git -c$y commit", "git -c a-c$y commit", "-c-c-c$"):
        assert claude_code_git._SETS_FILTER.search(text), text
    for text in ("git -c x=y commit", "git -c x=y commit $z", "-c-c-c"):
        assert not claude_code_git._SETS_FILTER.search(text), text


# ------------------------------------------------- B5, B6: options and variables
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_shallow_file_takes_the_next_word(repo, tool):  # noqa: F811
    stage(repo, "k.txt", TOKEN + "\n")
    for command in ("git --shallow-file log commit -m x", "git --shallow-file x commit -m x"):
        assert commit_secrets(command, str(repo), tool) != [], command
    assert commit_secrets("git --shallow-file x log", str(repo), tool) == []


MOVED = [
    ("Bash", "export GIT_INDEX''_FILE=.git/alt; git commit -m x"),
    ("Bash", 'export "GIT_INDEX"_FILE=.git/alt; git commit -m x'),
    ("Bash", r"declare -x GIT_\INDEX_FILE=.git/alt; git commit -m x"),
    ("Bash", "printf -v GIT_INDEX_FILE .git/alt; export GIT_INDEX_FILE; git commit -m x"),
    ("Bash", "set -a; read -r GIT_INDEX_FILE <<< .git/alt; git commit -m x"),
    ("Bash", "export GIT_{INDEX_FILE,X}=.git/alt; git commit -m x"),
    ("Bash", "export {GIT_INDEX_FILE,X}=.git/alt; git commit -m x"),
    ("Bash", "set -a; : ${GIT_INDEX_FILE:=.git/alt}; git commit -m x"),
    ("Bash", "for GIT_DIR in ../o/.git; do export GIT_DIR; done; git commit -m x"),
    ("Bash", "bash -c 'read GIT_DIR < f; export GIT_DIR; git commit -m x'"),
    ("Bash", "export {GIT,X}_INDEX_FILE=.git/alt; git commit -m x"),
    ("Bash", "export G{IT_INDEX_FILE,X}=.git/alt; git commit -m x"),
    ("Bash", "export {X,GIT}_INDEX_{FILE,Y}=.git/alt; git commit -m x"),
    ("Bash", "export G{I..I}T_DIR=../o/.git; git commit -m x"),
    ("Bash", "GIT_DIR=x; export {GIT,X}_DIR; git commit -m x"),
    ("Bash", "set -a; IFS= read -r GIT_INDEX_FILE <<< .git/alt; git commit -m x"),
    ("Bash", "set -a; IFS=$' \\n' X=1 read -r GIT_INDEX_FILE <<< .git/alt; git commit -m x"),
    ("Bash", "set -a; ! read -r GIT_INDEX_FILE <<< .git/alt; git commit -m x"),
    ("Bash", "for v in a; do export GIT_DIR; done; git commit -m x"),
    # Quoted text that something runs, or that may not be quoted text at all.
    ("Bash", "echo 'export GIT_DIR=../o/.git' > f; . ./f; git commit -m x"),
    ("Bash", "eval \"$(cat <<'E'\nread GIT_DIR < f\nE\n)\"; git commit -m x"),
    ("Bash", "eval \"$(echo 'true; read GIT_DIR < f')\"; git commit -m x"),
    ("Bash", ". <(echo 'export GIT_DIR=../o/.git'); git commit -m x"),
    ("Bash", "source /dev/stdin <<'E'\nread GIT_DIR < f\nE\ngit commit -m x"),
    ("Bash", "echo 'read GIT_DIR < f; export GIT_DIR; git commit -m x' | bash"),
    ("Bash", "{ echo 'read GIT_DIR < f; export GIT_DIR; git commit -m x'; } | bash"),
    ("Bash", "(echo 'read GIT_DIR < f; export GIT_DIR; git commit -m x') | bash"),
    ("Bash", "echo 'read GIT_DIR < f; export GIT_DIR; git commit -m x' > >(bash)"),
    ("Bash", "cat <<'E' | bash\nread GIT_DIR < f\ngit commit -m x\nE"),
    ("Bash", "bash <<'E'\nread GIT_DIR < f\ngit commit -m x\nE"),
    ("Bash", "git() { eval \"$3\"; }; git commit -m 'export GIT_DIR=x; command git commit -m x'"),
    ("Bash", "alias z=git; git commit -m 'export GIT_DIR=x'"),
    ("Bash", "git log 'GIT_INDEX_FILE=.git/alt'; env $_ git commit -m x"),
    ("Bash", "git -c commit submodule foreach 'export GIT_DIR=x; git commit -m x'"),
    ("Bash", "git {commit,submodule,foreach} 'export GIT_DIR=x; git commit -m x'"),
    ("Bash", "git commit -m 'a'; export GIT_DIR=x; git commit -m 'b'"),
    ("Bash", 'git commit -m "$(export GIT_DIR=x; git commit -m y)"'),
    ("Bash", 'git commit -m "${GIT_DIR:=x}"'),
    ("Bash", "cat <<'E' > f \\\n && true\na \\\nE\nexport GIT_DIR=x\ngit commit -F f\nE\n"),
    ("Bash", "cat <<'E' > f\r\na\nE\nb '\nE\r\nexport GIT_DIR=x; git commit -m 'x'"),
    # Behind a redirection, an option of the keyword, or a value with a blank in it.
    ("Bash", "set -a; <.git/p read GIT_INDEX_FILE; git commit -m x"),
    ("Bash", "set -a; <<<.git/alt read -r GIT_INDEX_FILE; git commit -m x"),
    ("Bash", "set -a; 2>/dev/null <'my p' read GIT_INDEX_FILE; git commit -m x"),
    ("Bash", "set -a; 2>&1 X=1 0< .git/p read GIT_INDEX_FILE; git commit -m x"),
    ("Bash", "set -a; >|x &>x <.git/p read GIT_INDEX_FILE; git commit -m x"),
    ("Bash", "set -a; time -p read GIT_INDEX_FILE <.git/p; git commit -m x"),
    ("Bash", "set -a; time -p -- read GIT_INDEX_FILE <.git/p; git commit -m x"),
    ("Bash", "set -a; command -p -- read GIT_INDEX_FILE <.git/p; git commit -m x"),
    ("Bash", "set -a; builtin -- read GIT_INDEX_FILE <.git/p; git commit -m x"),
    ("Bash", "set -a; a='1 2' read GIT_INDEX_FILE <.git/p; git commit -m x"),
    ("Bash", 'set -a; IFS="$x;y" read GIT_INDEX_FILE <.git/p; git commit -m x'),
    ("Bash", "set -a; a=\"\\\" '\" b='(' read GIT_INDEX_FILE <.git/p; git commit -m x"),
    ("Bash", "set -a; declare -n r=GIT_INDEX_FILE; r=.git/alt; git commit -m x"),
    ("Bash", "set -a; a=1 typeset -gn q=x r=GIT_INDEX_FILE; r=.git/alt; git commit -m x"),
    ("Bash", "set -a; printf -vGIT_INDEX_FILE .git/alt; git commit -m x"),
    ("Bash", "set -a; r=GIT_INDEX_FILE; declare -n r; r=.git/alt; git commit -m x"),
    ("Bash", "set -a; declare -n r; r=GIT_INDEX_FILE; r=.git/alt; git commit -m x"),
    ("Bash", "set -a; x=GIT_INDEX_FILE; declare -n r=$x; r=.git/alt; git commit -m x"),
    ("Bash", "set -a; exec {GIT_INDEX_FILE}<base.txt; git commit -m x"),
    ("Bash", "set -a; exec {GIT_INDEX_FILE}>>base.txt; git commit -m x"),
    ("Bash", "set -a; let GIT_INDEX_FILE++; git commit -m x"),
    ("Bash", "set -a; let 'x=1, GIT_INDEX_FILE += 1'; git commit -m x"),
    ("Bash", "set -a; let x=1,GIT_INDEX_{FILE,X}++; git commit -m x"),
    ("Bash", "set -a; ((++GIT_INDEX_FILE)); git commit -m x"),
    ("Bash", "set -a; (( -- GIT_INDEX_FILE )); git commit -m x"),
    ("Bash", "set -a; (( GIT_INDEX_FILE -- )); git commit -m x"),
    ("Bash", "set -a; ((GIT_INDEX_FILE|=1)); git commit -m x"),
    ("Bash", "set -a; ((GIT_INDEX_FILE <<= 1)); git commit -m x"),
    ("Bash", "set -a; : $((GIT_INDEX_FILE^=1)); git commit -m x"),
    ("Bash", "set -a; true & wait -p GIT_INDEX_FILE $!; git commit -m x"),
    # Braces in a name, also where the text is cut at an =.
    ("Bash", "export {GIT_{DIR,X}=a,Y=b}; git commit -m x"),
    ("Bash", "export G{A,IT_{DIR,Y}=a}; git commit -m x"),
    ("Bash", "export {X=a,{GIT,Y}_DIR}=b; git commit -m x"),
    ("Bash", "declare -ax N=({1..5}) {GIT,X}_DIR; git commit -m x"),
    ("Bash", "export {a,b,c,d,e,f,g,h,i,GIT_DIR}=x; git commit -m x"),
    ("Bash", "export GIT_{D..D}IR=x; git commit -m x"),
    # A # inside a word, and a here-doc whose delimiter goes on after a $.
    ("Bash", ": $(true)#'\ngit commit -m '; export GIT_DIR=x; git commit -m x #' # '"),
    ("Bash", ": <(true)#'\ngit commit -m '; export GIT_DIR=x; git commit -m x #' # '"),
    ("Bash", ": \\ #'\ngit commit -m '; export GIT_DIR=x; git commit -m x #' # '"),
    ("Bash", ": \\;#'\ngit commit -m '; export GIT_DIR=x; git commit -m x #' # '"),
    ("Bash", ": \\\\#'\ngit commit -m '; export GIT_DIR=x; git commit -m x #' # '"),
    ("Bash", "cat <<E$x\nE\ngit commit -m '\nE$x\nexport GIT_DIR=x; git commit -m x #'"),
    ("Bash", "cat <<E${x}\nE\ngit commit -m '\nE${x}\nexport GIT_DIR=x; git commit -m x #'"),
    ("Bash", "cat <<E\"$x\"\nE\ngit commit -m '\nE$x\nexport GIT_DIR=x; git commit #'"),
    ("Bash", ": a$(true)$(true)#'\ngit commit -m '; export GIT_DIR=x; git commit -m x #' # '"),
    ("Bash", ": $(# it\n)'\ngit commit -m '; export GIT_DIR=x; git commit -m x #' # '"),
    ("Bash", "cat <<-E$\nE\ngit commit -m '\nE$\nexport GIT_DIR=x; git commit -m x #'"),
    ("Bash", "set -a; {fd}<p read GIT_INDEX_FILE <&$fd; git commit -m x"),
    ("Bash", "set -a; <&3 >&2 b[1]='x y' read GIT_INDEX_FILE 3<p; git commit -m x"),
    ("Bash", "set -a; if ! time -p <p read GIT_INDEX_FILE; then :; fi; git commit -m x"),
    ("Bash", "set -a; command -p builtin read GIT_INDEX_FILE <p; git commit -m x"),
    ("Bash", 'pwsh -c "ni Env: -Value a -Name GIT_INDEX_FILE; git commit -m x"'),
    # What bash reads as one piece: a pattern in [[ ]] or of extglob, an array subscript.
    *(
        ("Bash", start + "git commit -m '" + rest + "; export GIT_DIR=x; git commit -m x #' # '")
        for start, rest in (
            ("[[ a == @(a|#'\n)\n", ") ]]"),
            ("[[ a =~ (a|#'\n)\n", ") ]]"),
            ("[[ a =~ a|#'\n", " ]]"),
            ('[[ a == "a"]] || a =~ (a|#\'\n)\n', ") ]]"),
            ("[[ -n $(true) && a != !(b|#'\n)\n", ") ]]"),
            ("echo @(a|#'\n)\n", ")"),
            ("a[0 #'\n", "']=1"),
            ("a[b[0] #'\n", "']=1"),
            ("a+=1 b[0 #'\n", "']+=1"),
            ("declare -A a=([0 #'\n]=1)\n", "']=1)"),
            ("declare -A a=(x [ 0 #'\n]=1)\n", "']=1)"),
            ("a[1<<2]=1\n'\n2]=1\n", ""),
        )
    ),
    # Text git stores or writes out, which something in the line may run.
    *(
        ("Bash", command.replace("RUN", "GIT_INDEX_FILE=.git/alt git commit -m y"))
        for command in (
            "git rev-parse 'RUN' > .git/f; bash .git/f",
            "git rev-parse 'RUN' > .git/f; .git/f",
            "git rev-parse 'RUN' 2>.git/f; .git/f",
            "git rev-parse 'RUN' > 2; ./2",
            "git log -1 --format='tformat:RUN' >.git/f; .git/f",
            "git log -1 '--output=.git/f' --format='tformat:RUN'; .git/f",
            "git log -1 --outp''ut .git/f --format='tformat:RUN'; .git/f",
            "git log -1 --format='tformat:RUN' | cat > .git/f; .git/f",
            "git log -1 --format='tformat:RUN' | tee .git/f; .git/f",
            "git log -1 --format='tformat:RUN' | (while read -r l; do env $l; done)",
            "(git log -1 --format='tformat:RUN') > .git/f; .git/f",
            "{ git log -1 --format='tformat:RUN'; } > .git/f; .git/f",
            "exec 3>.git/f; git log -1 --format='tformat:RUN' >&3; .git/f",
            "git tag -a -m 'RUN' v1; git tag -l --format='%(contents)' v1 | bash",
            "git tag -a -m 'RUN' v1; git for-each-ref --format='%(contents)' | sh",
            "git tag -a -m 'RUN' v1; git cat-file tag v1 | while read -r l; do env $l; done",
            "git commit -m 'RUN'; git show -s --format=%B | awk '{system($0)}'",
            "git commit -m 'RUN'; while read -r l; do env $l; done < <(git log -1 --format=%B)",
            "git notes add -m 'RUN'; git -c a.b=" + "c" * 2100 + " notes show >&f; ./f; git commit",
            "git stash push -m 'RUN'; git stash list --format=%gs > f; ./f; git commit",
            "git commit -m 'env RUN'; $(git log -1 --format=%B)",
            "git commit -m 'env RUN'; x=$(git log -1 --format=%B); $x",
            "git commit -m 'RUN'; git log -1 --format=%B > .git/f; .git/f",
            "git commit -m 'RUN'; ba''sh .git/COMMIT*",
            "git commit -m 'RUN'; .git/COMMIT_EDITMSG",
            "git commit -m 'RUN'; $SHELL .git/COMMIT*",
            "git commit -m 'RUN'; $SHELL < .git/COMMIT*",
            "git commit -m 'RUN'; \"${SHELL}\" .git/COMMIT*",
            "git commit -m 'RUN'; ${SHELL:-x} .git/C*",
            "git commit -m 'RUN'; $0 .git/COMMIT*",
            "cd .git; git commit -m 'RUN'; $0 C*",
            "git commit -m 'RUN'; exec $0 .[g]it/C*",
            "cd sub/.git && git commit -m 'RUN' && cp C* hooks/post-commit",
            "git commit -m 'RUN'; cp .git/COMMIT_E* .git/hooks/post-commit; git commit -m z",
            "git commit -m 'RUN'; cp .g''it/C* f; ./f",
            "git commit -m 'RUN'; cp \"$PWD/.git/\"C* f; ./f",
            "git commit -m 'RUN'; cp .git/logs/HEAD f; ./f",
            "git commit -m 'RUN'; d=$(git rev-parse --git-dir); cp $d/C* $d/hooks/post-commit",
            "git merge --no-commit -m 'RUN' b; cp .git/MERGE_MSG f; ./f; git commit",
            "git -c core.editor=bash commit -e -m 'RUN'",
            "git config core.editor bash; git commit -e -m 'RUN'",
            "EDITOR=bash git tag -a -e -m 'RUN' v1; git commit -m x",
        )
    ),
    ("PowerShell", "bash -c 'read GIT_DIR < f; export GIT_DIR; git commit -m x'"),
    ("PowerShell", "Remove-Item Env:/X; $env:GIT_DIR = 'x'; git commit -m x"),
    ("PowerShell", "Remove-Item Env:GIT_DIR; Set-Item Env:GIT_DIR x; git commit -m x"),
    ("PowerShell", "[Environment]::SetEnvironmentVariable('GIT_DIR', $null + 'x'); git commit"),
    ("PowerShell", "[Environment]::SetEnvironmentVariable('GIT_DIR', $x); git commit"),
    ("PowerShell", "Set-Item Env:/GIT_INDEX_FILE .git/alt; git commit -m x"),
    ("PowerShell", "Set-Item Env:\\GIT_INDEX_FILE .git/alt; git commit -m x"),
    ("PowerShell", "New-Item -Path Env: -Name GIT_INDEX_FILE -Value a; git commit -m x"),
    ("PowerShell", "[Environment]::SetEnvironmentVariable('GIT_INDEX_FILE', 'a'); git commit"),
    ("PowerShell", "ni Env: -Value .git/alt -Name GIT_INDEX_FILE; git commit -m x"),
    ("PowerShell", "ni Env: -Value 'a;b c' -Name 'GIT_INDEX_FILE'; git commit -m x"),
    ("PowerShell", "New-Item -Name GIT_INDEX_FILE -Value .git/alt -Path Env:/; git commit -m x"),
    ("PowerShell", "Rename-Item Env:MY GIT_INDEX_FILE; git commit -m x"),
    ("PowerShell", "rni -NewName GIT_INDEX_FILE -Path Env:/MY; git commit -m x"),
    ("PowerShell", "Set-Item Environment::GIT_INDEX_FILE .git/alt; git commit -m x"),
    ("PowerShell", "$p=@{Path='Env:'; Name='GIT_INDEX_FILE'; Value='a'}; ni @p; git commit -m x"),
    ("PowerShell", "'GIT_INDEX_FILE' | % { ni Env: -Name $_ -Value a }; git commit -m x"),
    ("PowerShell", "$n = 'GIT_INDEX_FILE'; ni Env: -Name $n -Value a; git commit -m x"),
    ("PowerShell", "$d = 'Env:'; ni $d -Name GIT_INDEX_FILE -Value a; git commit -m x"),
    ("PowerShell", "[pscustomobject]@{Path='Env:';Name='GIT_DIR'} |\n ni -Value a; git commit"),
]


@pytest.mark.parametrize("tool, command", MOVED)
def test_git_variable_in_any_spelling_is_denied(repo, tool, command):  # noqa: F811
    [reason] = commit_secrets(command, str(repo), tool)
    assert "GIT_*" in reason


def test_cdpath_makes_a_folder_change_unknown(repo):  # noqa: F811
    (repo / "sub").mkdir()
    for command in (
        "CDPATH=../other; cd sub && git commit -m x",
        "CD''PATH=../other; cd sub && git commit -m x",
        "export CDPATH=:../other; cd sub; git commit -m x",
        "read CDPATH <<< ../other; cd sub && git commit -m x",
        "printf -v CDPATH ../other; cd sub && git commit -m x",
        "IFS= read -r CDPATH <<< ../other; cd sub && git commit -m x",
        "CDPATH[0]=../other; cd sub && git commit -m x",
        "export {CD,X}PATH=../other; cd sub && git commit -m x",
        "CDPATH=../other; cd .\\sub; cd .''sub; git commit -m x",
        "CDPATH=../other; cd ./sub; cd sub; git commit -m x",
    ):
        assert "CDPATH" in commit_secrets(command, str(repo))[0], command


def heredoc(body: str, delimiter: str = "'EOF'") -> str:
    return f'git commit -am "$(cat <<{delimiter}\n{body}\nEOF\n)"'


@pytest.mark.parametrize(
    "command",
    [
        heredoc("hook: say why\n\nfor GIT_INDEX_FILE or an exported one"),
        heredoc("hook: it doesn't\nlocal GIT_DIR settings\n# read GIT_DIR"),
        heredoc("hook: do not\nread GIT_DIR from it (fixes #12)", "EOF"),
        heredoc('say "x"\nexport GIT_DIR=x before `git commit`') + " && git log -1",
        "git add . && " + heredoc("docs\n\nexport CDPATH=/x; cd /y") + " 2>&1 | tail -3",
        "git commit -aF - <<'EOF'\nread GIT_DIR from it\nEOF\ngit status",
        "cat <<'EOF' | git commit -aF -\nread GIT_DIR from it\nEOF",
        "git commit -am 'ci: do not read GIT_DIR (read GIT_WORK_TREE instead)'",
        "git commit -am 'docs: explain that we do export GIT_DIR in hooks'",
        'git commit -am "read the config; export GIT_DIR for $USER"',
        "git commit -am 'docs: GIT_DIR=x, and GIT_{DIR,WORK_TREE}= forms'",
        "echo 'export GIT_DIR' > /dev/null; git commit -am x",
        "gh pr create --title x --body 'so:\nread GIT_DIR'; git commit -am x",
        "for v in GIT_DIR GIT_WORK_TREE; do unset $v; done; git commit -am x",
        'for v in GIT_DIR GIT_INDEX_FILE; do unset "$v"; done && git commit -am x',
        "export -n GIT_DIR; git commit -am x",
        "declare -p GIT_DIR; git commit -am x",
        "awk '{n=1} END{print n}' README; X={a,b}; git commit -am x",
        "cd . && git commit -am 'docs: explain CDPATH=/srv/www'",
        "cd sub && git commit -am 'docs: explain CDPATH=/srv/www'",
        "cd sub && " + heredoc("shell: tidy\n\nexport CDPATH only when interactive"),
        "export CDPATH=/srv; cd ./sub && git commit -am x",
        "export CDPATH=/srv; cd {top} && git commit -am x",
        "CDPATH= cd sub && git commit -m x",
        "CDPATH='' cd sub && git commit -m x",
        "export CDPATH=; cd sub && git commit -m x",
        "unset CDPATH; cd sub && git commit -m x",
        "CDPATH=../other; git commit -m x",
        "git log --grep GIT_DIR && git commit -m x",
        "git commit -m 'export GIT_DIR before the hook runs'",
        "git commit -m 'set CDPATH and read GIT_INDEX_FILE'",
        'for f in "$GIT_DIR"/hooks; do echo $f; done; git commit -m x',
        'export ROOT="${GIT_WORK_TREE}/x"; git commit -m x',
        "printf '%s' $GIT_DIR; git commit -m x",
        "git status --short | head -5; git commit -am 'docs: GIT_DIR=x' && git log -1 | cat",
        "git commit -am 'docs: GIT_DIR=x' > /dev/null 2>&1; git push -u origin "
        '"$(git branch --show-current)" 2>&1 | tail -3',
        "git add tools/check.sh cmd/main.go; git commit -am 'docs: GIT_DIR=x' # done",
        'top="$(git rev-parse --show-toplevel)" && ' + heredoc("fix #1\n\nread GIT_DIR"),
        "2>/dev/null read -r line < f; git commit -am x",
        "declare -n r=GIT_X; declare -x ROOT=GIT_DIR; git commit -am x",
        "time -p git log --grep GIT_DIR; git commit -am x",
        # Braces and ranges that name no git variable.
        "declare -a N=({1..5}); git commit -am x",
        "export RANGE={1..5}; git commit -am x",
        "export FILES={a,b,c,d,e,f,g,h,i}.txt; git commit -am x",
        "export F={a,b}{c,d}{e,f}{g,h}; declare -a A=({a,b}{c,d} {e,f}{g,h}{i,j}{k,l}); git commit",
        "read -r a b < <(echo {a,b,c,d,e,f,g,h,i}); git commit -am x",
        "awk '{print}{n=$1}' f > g && git add g && git commit -am x",
        "awk '!seen[$0]++{print}{last=$0}' f > g; git commit -am x",
        "python -c \"print(f'{a}{b=}')\"; git commit -am x",
        # Uses and names of one that count nothing.
        "grep -rn -- GIT_DIR src; git grep GIT_DIR -- src; git commit -am x",
        "((n++)); let n+=1; exec {fd}<f; [ -n ${GIT_DIR}>/dev/null ]; git commit -am x",
        "f() { local -n out=$1; }; git commit -am x",
        # The message is read past these.
        "[[ -f a && $x == b* ]] && git commit -am 'docs: GIT_DIR=x' # done",
        "[[ \"$(git rev-parse HEAD)\" == a ]]; git commit -am 'docs: GIT_DIR=x'",
        "x=(a b); x[1]=c; m[\"a b\"]=1; echo ${x[0]}; git commit -am 'docs: GIT_DIR=x'",
        "declare -A m=([a]=1 ['b c']=2); (cd sub); git commit -am 'docs: GIT_DIR=x'",
        "rm -f .git/index.lock; git add .gitignore .github/x.yml; git commit -am 'docs: GIT_DIR=x'",
        "git commit -am 'docs: $SHELL .git/COMMIT* with GIT_DIR=x'",
    ],
)
def test_commits_that_move_nothing_still_pass(repo, command):  # noqa: F811
    (repo / "sub").mkdir()
    command = command.replace("{top}", repo.as_posix())
    assert commit_secrets(command, str(repo)) == []


@pytest.mark.parametrize(
    "command",
    [
        "Remove-Item Env:GIT_DIR -ErrorAction SilentlyContinue; git commit -am x",
        "Remove-Item Env:/GIT_DIR; git commit -am x",
        "if (Test-Path Env:/GIT_DIR) { 'set' }; git commit -am x",
        "[Environment]::SetEnvironmentVariable('GIT_DIR', $null); git commit -am x",
        "@'\nhook: say why\n\nexport GIT_DIR is refused\n'@ | git commit -a -F -",
        "cd sub; git commit -am 'docs: CDPATH=/x'",
        "New-Item a.txt; Get-ChildItem Env: ; 'GIT_DIR'; git commit -am x",
        "Rename-Item Env:GIT_X MY; git commit -am x",
        "ni $env:TEMP/a -Value 'x'; gci Env:; git commit -am 'docs: GIT_DIR'",
        "$p = 'a.txt'; ni $p; git commit -am 'env: say what GIT_DIR does'",
        "ni Env: -Name FOO -Value 1; git commit -am 'docs: GIT_DIR'",
    ],
)
def test_powershell_commits_that_move_nothing_pass(repo, command):  # noqa: F811
    (repo / "sub").mkdir()
    assert commit_secrets(command, str(repo), "PowerShell") == []


def test_text_a_git_command_stores_or_prints_is_searched_where_it_may_run(repo):  # noqa: F811
    (repo / "k.txt").write_text(TOKEN)
    run = "'tformat:git add -A; git commit -m y'"
    for command in (
        f"git log -1 --format={run} > .git/f; bash .git/f",
        f"git tag -a -m {run} v1; git tag -l --format='%(contents)' v1 | bash",
        f"git tag -a -m {run} v1; git tag -l --format='%(contents)' v1 | bash; echo $?",
    ):
        assert "k.txt" in commit_secrets(command, str(repo))[0], command
    for command in (  # a message that only names git commit, as docs/REFERENCE.md says
        "git commit --allow-empty -m 'fix git commit' $X",
        "git log --grep 'git commit' $X",
        "git log --grep 'git commit' # x",
        "git log --grep 'git commit' | head -3",
    ):
        assert commit_secrets(command, str(repo)) == [], command


def test_code_after_a_pattern_or_a_subscript_is_no_message(repo):  # noqa: F811
    (repo / "k.txt").write_text(TOKEN)
    for start, rest in (
        ("[[ a == @(a|#'\n)\n", ") ]]"),
        ("declare -A a; a[0 #'\n", "']=1"),
        ("a[1<<2]=1\n'\n2]=1\n", ""),
    ):
        command = f": # '\n{start}git log --grep '{rest}; git add -A; git commit -m x #'"
        assert commit_secrets(command, str(repo)) != [], command
    command = "git commit --allow-empty -m 'git add -A; git commit -m y'; $SHELL .git/COMMIT*"
    assert "k.txt" in commit_secrets(command, str(repo))[0]


@pytest.mark.parametrize(
    "command",
    [
        'declare -a PORTS=({8001..8005}); echo "${PORTS[@]}"',
        'declare -a N=({1..3}); for n in "${N[@]}"; do curl -s localhost:$n; done',
        "local -a N=({1..5}); npm test",
        "mapfile -t F < <(echo {1..3}); npm test",
        "declare -a N=({1..5}); git status",
        "ls {src,test,lib,app,bin,doc,etc,git,foo}",
    ],
)
def test_braces_in_a_line_with_no_commit_pass(repo, tmp_path, command):  # noqa: F811
    (repo / "k.txt").write_text(TOKEN)
    if "git," not in command:
        assert commit_secrets(command, str(repo)) == []
    assert commit_secrets(command, str(tmp_path)) == []


def test_a_hidden_commit_after_an_override_is_still_denied(repo):  # noqa: F811
    for command in ("export GIT_DIR=x; g?t c?mmit -m x", "export GIT_{DIR,X}=x; {git,commit}"):
        assert "GIT_*" in commit_secrets(command, str(repo))[0], command


def test_a_message_is_still_checked_for_a_secret(repo):  # noqa: F811
    for command in (heredoc(f"read GIT_DIR\n{TOKEN}"), f"git commit -am 'read GIT_DIR {TOKEN}'"):
        assert "github_token" in commit_secrets(command, str(repo))[0]


@pytest.mark.skipif(os.name != "nt", reason="Windows paths")
def test_long_path_on_a_share():
    end = "\\".join(["d" * 60] * 5)
    for top, start in (
        ("//server/share/r", "\\\\?\\UNC\\server\\share\\r\\"),
        ("C:/r", "\\\\?\\C:\\r\\"),
    ):
        assert str(claude_code_git._worktree_path(top, end.replace("\\", "/"))) == start + end


# ------------------------------------------------- B7: the example policy's shell rules
PUSH = "gi" + "t push -f origin main"
RESET = "gi" + "t reset --hard"
DENY = [
    *(before + PUSH for before in (">x ", "2>&1 ", "</dev/null ", "&>x ", "<<<a ", "{fd}>x ",
                                   ">'a b' ", ">|x ", "exec 3<&- ", "2>/dev/null >x ",
                                   "a+=1 ", "a[0]=1 ", "a[0]+=1 b=2 ", "timeout .5 ",
                                   "/usr/bin/env ", "/usr/bin/env -i ", "/usr/bin/sudo -u me ",
                                   "/usr/bin/timeout 5 ")),
    *(PUSH + after for after in (">x", " 2>x", "&>x", ">>x 2>&1")),
    f"`{PUSH}`",
    f'echo "`{PUSH}`"',
    f"`{RESET}`",
    "`gi" + "t push -f`",
    "`gi" + "t push --mirror`",
    "`gi" + "t push origin :main`",
    "`gi" + "t clean -fd`",
    "`r" + "m -rf ~`",
    "gi" + "t push origin main -f; ls",
    "(gi" + "t push origin main -f)",
    "gi" + "t push origin main -d; ls",
    "coproc X { " + PUSH + "; }",
    "coproc { " + PUSH + "; }",
    f"eval '{PUSH}'",
    f'eval "{RESET}"',
    "eval 'gi" + "t push -f'",
    "e\\val 'gi" + "t push -f'",
    "{fd[0]}>x " + PUSH,
    PUSH.replace(" push", " 2>/dev/null push"),
    PUSH.replace(" push", " >x push"),
    PUSH.replace(" push", " -C. push"),
    PUSH.replace(" push", " -C a\\ b push"),
    PUSH.replace(" push", " --attr-source HEAD push"),
    PUSH.replace(" push", " --shallow-file x push"),
    PUSH.replace(" -f", " 2>&1 -f"),
    RESET.replace(" reset", " 2>x reset"),
    ">x r" + "m -rf /",
    "r" + "m 2>x -rf /",
    "r" + "m -rf />x",
    # An escaped blank, which these split again.
    *(front + PUSH.replace(" ", "\\ ") for front in ("env -S ", "env --split-string=", "watch ",
                                                    "script -c ", "parallel ", "eval ")),
    "env -S " + RESET.replace(" ", "\\\t"),
    "env -S r" + "m\\ -rf\\ /",
    "env A=1 -S " + PUSH,
    "env -i A=1 -S '" + PUSH + "'",
    "env A=1 --split-string=" + PUSH,
    *(PUSH.replace(" push", f" {r} push") for r in (
        "2> >(cat)", "> >(tee >(cat))", "<<<''", '<<<""', "<<< ''", ">''", ">a\\;b", ">a\\(b",
        ">\\&", "2>$(echo x)", "2>`echo x`", '>"$(echo "x y")"', ">'a;b'", "{a[$i]}>x")),
    *(f"{r} {c}" for r in ("<<<''", '<<<""', "> >(cat)") for c in (PUSH, RESET, "r" + "m -rf /")),
    "cat<.env",
    "<.env cat",
    "0<.env cat",
    "<'.env' sudo cat",
    "head -1<a/key.pem",
    "echo x > .claude/settings.json",
    "cat i >/dev/sda",
]  # fmt: skip
ALLOW = [
    "make 2>&1 | tee log",
    "env 2>/dev/null python x.py",
    "env FOO=1 python x.py > out.txt 2>&1",
    "gi" + "t push -f origin feat > log",
    "gi" + "t push origin main 2>&1 | tail -3",
    "gi" + "t -C. status",
    "cat < f > /dev/null",
    "cat<.env.example",
    "<f cat && ls .env",
    "gh pr create --title 'read <.env with cat'",
    "<cert.pem openssl x509 -noout",
    "ls 2> >(cat) >'a;b' <<<''",
    f"gh pr create --title 'a > b' --body 'x {RESET}'",
    "env -S python\\ x.py",
    "cat <<EOF > notes.txt\nhello\nEOF",
    "diff <(sort a) <(sort b)",
    "tee >(wc -l) < f",
    "gh pr create --title 'a > b' --body x",
    f"gh pr create --title 'never > {RESET}'",
    "echo $((1 << 2)) >x",
    "a[0]=1 make",
    "coproc X { make; }",
    "timeout .5 make",
    "/usr/bin/env python x.py",
    "eval 'make all'",
    'eval "$(ssh-agent -s)"',
    "x=`gi" + "t status`",
    "ls a\\ b && gi" + "t push origin feat",
    "r" + "m -rf ./a\\ b",
]


def example(command: str, tmp_path: Path) -> int:
    policy = Policy.from_dict(
        {"version": 2, "tools": {"Bash": {"args": {"command": {"type": "string"}}}}}
    )
    policy.tools["Bash"].args["command"] = RULE
    event = {
        "hook_event_name": "PreToolUse",
        "session_id": "b7",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": str(tmp_path),
    }
    return handle(event, policy, tmp_path / "state").exit_code


@pytest.mark.parametrize("command", DENY)
def test_example_rules_deny(tmp_path, command):
    assert example(command, tmp_path) == BLOCK


@pytest.mark.parametrize("command", ALLOW)
def test_example_rules_allow(tmp_path, command):
    assert example(command, tmp_path) == 0


def test_views_without_redirections_and_escaped_blanks():
    assert unquoted(r"git -C a\ b x\;") == "git -C a_b x;"
    for text, left in (
        ("a 2>&1 b", "a   b"),
        ("a2>x b", "a2  b"),
        ("a <(b) >(c)", "a <(b) >(c)"),
        ("cat <<E\nbody\nE", "cat  \nbody\nE"),
    ):
        assert _REDIRECTION.sub(" ", text) == left


@pytest.mark.parametrize(
    "unit",
    ["git -Ca ", "-Ca ", "git -C -Ca ", "a[0]=1 ", "a=/sudo ", "sudo -u /usr/bin/env ",
     "/usr/bin/env ", "/env -u /env ", "coproc sudo { ", "coproc X ", "timeout .5 ", "/", "a/",
     "(", ")", "`", "`/", ")/", "env -S ", "/env -S /", "/env A=1 -S", "<.env ", "\\ ",
     "`git push ", "timeout -s /timeout ", "flock -n /flock x ", "a[", "a+=1 ", "/find -exec "],
)  # fmt: skip
def test_example_rules_stay_fast(unit):
    command = (unit * (8000 // len(unit) + 1))[:7980]
    start = time.perf_counter()
    check_arg(command + " push", RULE)
    check_arg("git " + command, RULE)
    assert time.perf_counter() - start < 5.0


@pytest.mark.parametrize(
    "unit",
    [
        "1",
        "{a",
        "{a}",
        "> ",
        ">",
        "<",
        "2>",
        ">x",
        ">'",
        '>"',
        '>"$(',
        ">$(",
        "> >(",
        ">`",
        ">\\",
        ">$(a(b)",
        "{a[",
    ],
)
def test_redirection_pattern_is_linear(unit):
    start = time.perf_counter()
    _REDIRECTION.sub(" ", unit * (200_000 // len(unit)))
    assert time.perf_counter() - start < 2.0
