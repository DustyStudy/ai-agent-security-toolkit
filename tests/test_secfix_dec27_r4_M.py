"""Dec 27 round 4, lane M: the example policy's rules for `install`, downloads and deletes."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
import yaml

from agentsec.integrations.claude_code import BLOCK, handle
from agentsec.sandbox import Policy
from agentsec.sandbox.validators import check_arg

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def rules():
    text = (ROOT / "examples" / "claude-code.policy.yaml").read_text("utf-8")
    return Policy.from_dict(yaml.safe_load(text)).tools


def refused(rules, command: str) -> bool:
    return bool(check_arg(command, rules["Bash"].args["command"]))


@pytest.fixture
def hook_refuses(tmp_path):
    """The whole hook: it also checks a view of the command without its redirections."""
    text = (ROOT / "examples" / "claude-code.policy.yaml").read_text("utf-8")
    policy = Policy.from_dict(yaml.safe_load(text.replace("/home/me/project", tmp_path.as_posix())))

    def run(command: str) -> bool:
        event = {
            "hook_event_name": "PreToolUse",
            "session_id": "r4",
            "cwd": str(tmp_path),
            "tool_name": "Bash",
            "tool_input": {"command": command},
        }
        return handle(event, policy, tmp_path / "state").exit_code == BLOCK

    return run


# ------------------------------------------------------------- M1: a program a package manager runs


@pytest.mark.parametrize(
    "runner",
    [
        "uv run",
        "uv run --",
        "uv --directory . run --with x",
        "poetry run",
        "pipenv run",
        "pdm run",
        "conda run -n base",
        "bundle exec",
        "pnpm exec",
        "yarn exec",
        "npm exec --",
        "npm --silent exec -y --",
        "cd x && uv run",
        "sudo uv.exe run",
        "uv run --no-sync",
        "uv run --with 'x>1' -q",
        'conda run --live-stream -n "my env"',
        "yarn workspace web exec",
        "yarn workspaces foreach -A exec",
        "bun x",
    ],
)
def test_install_run_by_a_package_manager_is_a_copy(rules, runner):
    assert refused(rules, f"{runner} install -m 644 a .claude/settings.json")


@pytest.mark.parametrize(
    "command",
    [
        "uv run /usr/bin/install a .claude/x",
        "npm exec -c 'install a .claude/x'",
        "npm exec --call='install a .agents/x'",
        "npx -c 'install a .claude/settings.json'",
        'npx --call "install a .devcontainer/x"',
        "npx -p 'foo' -c 'install a .claude/settings.json'",
        "npx.cmd -yc 'install a .claude/settings.json'",
        "poetry run '/usr/bin/install' a .claude/x",
    ],
)
def test_install_in_a_call_string_is_a_copy(rules, command):
    assert refused(rules, command)


@pytest.mark.parametrize(
    "command",
    [
        "uv run pip install -r .devcontainer/requirements.txt",
        "uv run -m pip install -r .devcontainer/requirements.txt",
        "uv run python -m pip install -r .devcontainer/requirements.txt",
        "conda run -n base pip install -r .devcontainer/requirements.txt",
        "npm install ./.agents/plugin",
        "npm exec playwright install",
        "npx playwright install --with-deps .agents/x",
        "poetry run pre-commit install",
        "npm run install",
        # An option that takes no value, `--` included, does not take the program's name.
        "uv run --no-sync pip install -r .devcontainer/requirements.txt",
        "uv run -q pip install -r .devcontainer/requirements.txt",
        "uv run --isolated -- pip install -r .devcontainer/requirements.txt",
        "conda run -n base --live-stream pip install -r .devcontainer/requirements.txt",
        "pdm run -v pip install -r .devcontainer/requirements.txt",
        "npx -y husky install .husky",
        "npm exec -- husky install .husky",
        "npm exec -- npm install ./.agents/plugin",
        # npm runs a package.json script of that name.
        "npm run --silent install .agents/plugin",
        "grep -rn 'run install ' .agents/",
        "echo run install .agents/x",
        "uv run install -m 644 a build/x",
    ],
)
def test_a_package_managers_own_install_still_runs(rules, command):
    assert not refused(rules, command)


# ------------------------------------------------------------- M2: a URL's folders are not written

RAW = "https://raw.githubusercontent.com/o/r/main"


@pytest.mark.parametrize(
    "command",
    [
        f"curl -fsSL {RAW}/.devcontainer/devcontainer.json",
        f"curl -fsSL '{RAW}/.devcontainer/devcontainer.json' -o /tmp/d.json",
        f"curl -o /tmp/d.json {RAW}/.devcontainer/devcontainer.json {RAW}/.github/workflows/ci.yml",
        f"curl -s {RAW}/.github/workflows/ci.yml",
        "curl -s https://api.github.com/repos/o/r/contents/.claude/settings.json",
        f"wget -qO- {RAW}/.devcontainer/post.sh",
        f"curl -s {RAW}/my-branch/.devcontainer/post.sh",
        "curl -s http://localhost:8080/.vscode/tasks.json | jq .",
        # Listing the folder itself.
        "curl -s https://api.github.com/repos/o/r/contents/.devcontainer",
        "curl -s 'https://api.github.com/repos/o/r/contents/.codex' -o /tmp/list.json",
        "x=$(curl -s https://github.com/o/r/tree/main/.cursor)",
    ],
)
def test_reading_a_url_with_a_guarded_folder_runs(rules, command):
    assert not refused(rules, command)


@pytest.mark.parametrize(
    "command",
    [
        "curl -O https://x.test/CLAUDE.md",
        "curl -O https://x.test/.git",
        "wget -r -nH https://x.test/.cursor",
        "curl https://x.test/.cursor -o .cursor/mcp.json",
        "touch {https://x/.claude,.claude/settings.json}",
        "wget https://x.test/.mcp.json",
        "wget https://x.test/.devcontainer/.devcontainer.json",
        "wget -nH -x https://x.test/.claude/settings.json",
        "wget -r -nvH https://x.test/.claude/settings.json",
        "wget -rl5npH https://x.test/.claude/settings.json",
        "wget -rnpH https://x.test/.claude/settings.json",
        "wget -qP.devcontainer https://x.test/devcontainer.json",
        "wget -qP.cursor https://x.test/mcp.json",
        "wget -P '.agents' https://x.test/a",
        "wget -nc -P ~/p/.agents https://x.test/a",
        "wget -nH -qP.cursor https://x.test/a",
        "wget --directory-prefix=.cursor https://x.test/a",
        "wget --directory-prefix .cursor https://x.test/a",
        'curl "https://x.test/$(jq -r .a p.json)" -O --output-dir "$PWD/.cursor"',
        "curl -o.devcontainer.json https://x.test/a",
        "iwr https://x.test/a -OutFile .cursor",
        "curl -sSLo.devcontainer/devcontainer.json https://x.test/y",
        "wget -P.devcontainer https://x.test/devcontainer.json",
        "curl -o.agents/skills/x/SKILL.md https://x.test/y",
        "wget https://x.test/.claude/settings.json -xnH",
        "wget -r --no-host-directories https://x.test/.claude/settings.json",
        "wget -x -e add_hostdir=off https://x.test/.claude/settings.json",
        "curl -o .claude/settings.json https://x.test/y",
        "curl https://x.test/.claude/y -o .claude/settings.json",
        "curl https://x.test/y/ --output=.claude/settings.json",
        "wget -O CLAUDE.md https://x.test/y",
        # Not a plain URL: a file name that only looks like one, a word the shell splits or expands.
        "curl --create-dirs -o https://../.claude/settings.json https://x.test/y",
        "curl --create-dirs -o https://a/../../.claude/settings.json https://x.test/y",
        "curl https://x.test/y$IFS-o$IFS.claude/settings.json",
        "touch {https://x/a,.claude/settings.json}",
        "curl https://x.test/y>.claude/settings.json",
    ],
)
def test_a_download_onto_a_guarded_file_is_refused(rules, command):
    assert refused(rules, command)


def test_a_powershell_list_with_a_url_is_refused(rules):
    assert refused(rules, "Remove-Item https://x/a,.claude/settings.json")


# ------------------------------------------------------------- M3: a guarded folder named bare


@pytest.mark.parametrize(
    "folder",
    "claude cursor codex gemini vscode husky windsurf agents devcontainer github".split(),
)
def test_a_guarded_folder_named_bare_is_refused(rules, folder):
    for command in (
        f"wget -P .{folder} https://x.test/a.json",
        f"curl --output-dir './.{folder}' -O https://x.test/a.json",
        f"rm -rf .{folder}",
        f"rm -rf .{folder};ls",
        f"(rm -rf pkg/.{folder})",
    ):
        assert refused(rules, command), command
    assert refused(rules, f"Remove-Item .{folder}")


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf .cursor",
        "curl -sO https://e.test/mcp.json --output-dir .cursor",
        "rm -rf .git",
        "cp mcp.json .cursor",
        "cp a CLAUDE.md",
        "cp a .git",
        "pip install x --prefix .vscode",
        "pip install x --prefix .github",
        "echo gitdir: x >.git",
        "echo gitdir: x | tee .git",
        "dd if=x of=.git",
    ],
)
def test_a_command_that_ends_at_a_substitutions_end_is_refused(rules, command):
    assert refused(rules, f"x=`{command}` y")
    assert refused(rules, f"x=$({command})")


@pytest.mark.parametrize(
    "text",
    [
        "We move the rules to `CLAUDE.md`, then stop",
        "Move hooks from `.claude/hooks` to `.husky` for now",
        "Run `rm -rf build` but keep `.claude` and `.git` there",
        "old -> `.git` dir",
    ],
)
def test_a_guarded_name_as_a_code_span_in_a_message_runs(rules, text):
    assert not refused(rules, f"gh pr create --body '{text}'")


@pytest.mark.parametrize(
    "command",
    [
        r'git commit -m "docs: copy \`CLAUDE.md\` rules into README"',
        r'git commit -m "move \`.husky\` hooks to pre-commit"',
        r'gh pr create --body "Copy the hooks to \`.claude/hooks\` first, then stop"',
        "gh pr create --body 'Copy `CLAUDE.md`/`AGENTS.md` into the package'",
        "gh pr create --body 'Move **`CLAUDE.md`** to docs'",
        "gh pr create --body 'Move \"`CLAUDE.md`\" to docs'",
        "gh pr create --body 'Copy `CLAUDE.md`s to docs'",
        "git commit -m 'docs: copy step, run `cat CLAUDE.md` first'",
        # A copy out of a guarded file: the backtick opens a substitution.
        "cp CLAUDE.md `mktemp -d`",
        "cp CLAUDE.md `pwd`/b",
        "cp `git ls-files .claude` /tmp/x",
    ],
)
def test_a_backtick_that_opens_or_quotes_does_not_end_a_copy(rules, command):
    assert not refused(rules, command)


@pytest.mark.parametrize(
    "command",
    [
        "cp a `pwd`/.claude/settings.json",
        'cp a "`pwd`/CLAUDE.md"',
        "cp `ls x` .cursor/mcp.json",
        "x=`cp a .cursor ` y",
        "x=`cd b; mv a '.git'`",
        'x="`cp a CLAUDE.md`"',
    ],
)
def test_a_copy_with_a_backtick_onto_a_guarded_file_is_refused(rules, command):
    assert refused(rules, command)


@pytest.mark.parametrize(
    "command",
    [
        "rm -r src/Contoso.Agents/bin",
        "rm -r src/Contoso.Agents",
        "touch src/my-app.devcontainer/x",
        "rm .gitignore",
        "rm -f assets/pointer.cursor",
        'curl -s https://api.x.test/v1/a -d \'{"k": "x.cursor"}\'',
        "(curl -s https://x.test/a).cursor",
        "rm -rf .cursors .agents-old",
        "curl -o /tmp/x https://e.test/a",
        "curl -s https://api.github.com/repos/o/r",
        "curl https://github.com/o/r.git/info/refs",
        # A jq filter is a field, not a file.
        'curl -s "https://x.test/items?cursor=$(jq -r .cursor page.json)&limit=100" -o next.json',
        'curl -sG https://x.test/i --data-urlencode "cursor=$(jq -r .cursor page.json)"',
        "curl -s https://x.test/run -d \"$(jq -c '.agents' cfg.json)\"",
        # Nor is any other bare name that is not an output option's value.
        "curl \"https://x.test/i?cursor=$(jq -r '.cursor | @uri' p.json)\" -o next.json",
        "curl -s https://x.test/r -d \"$(jq -c 'select(.agents)' cfg.json)\"",
        'curl "https://x.test/i?cursor=$(gh api x --jq .cursor)"',
        'curl -s https://x.test/r -d "$(yq -o json .agents cfg.yaml)"',
        'curl "https://x.test/i?cursor=`jq -r .cursor p.json`"',
        'curl -s "https://api.github.com/repos/$OWNER/$REPO/contents/.devcontainer"',
        'curl "https://api.github.com/search/code?q=repo:o/r+path:.cursor"',
        'curl -s https://x.test/a -d \'{"path": ".agents"}\'',
        "curl -O https://api.github.com/repos/o/r/contents/.devcontainer",
    ],
)
def test_ordinary_deletes_and_downloads_still_run(rules, command):
    assert not refused(rules, command)


@pytest.mark.parametrize("program", [".cursor", "'f(.a)'"])
def test_a_download_after_a_jq_substitution_is_refused(rules, program):
    command = f'curl "https://x.test/$(jq -r {program} p.json)" -o .cursor/mcp.json'
    assert refused(rules, command)


@pytest.mark.parametrize(
    "command",
    [
        "curl -sSLo src/Microsoft.Agents/README.md https://x.test/a",
        "wget -P src/Contoso.Agents https://x.test/a.nupkg",
        "curl -sSL https://x.test/a -o samples/Contoso.Agents/a.json",
        "curl -o assets/pointer.cursor https://x.test/a",
        "curl -oassets/pointer.cursor https://x.test/a",
        "curl -o my-app.devcontainer https://x.test/a",
        "curl --output-dir 'src/Contoso.Agents' -O https://x.test/a",
        'curl -o "$(mktemp -d)/x.codex" https://x.test/a',
        "iwr https://x.test/a -OutFile src/Contoso.Agents",
    ],
)
def test_a_download_onto_a_name_that_only_ends_like_a_folder_runs(hook_refuses, command):
    assert not hook_refuses(command)


@pytest.mark.parametrize(
    "option",
    ["-P", "-qP", "-pP", "-o", "-sSLo", "-O", "-P ./", "-P a/", '-P "$ROOT"/', "-P '", "-o a\\"],
)
def test_a_download_into_a_folder_glued_to_the_option_is_refused(rules, option):
    for name in (".cursor", ".agents"):
        quote = "'" if option.endswith("'") else ""
        assert refused(rules, f"wget {option}{name}{quote} https://x.test/a"), name


# ------------------------------------------------------------- r4b-A1: blanks in the option's value


@pytest.mark.parametrize("folder", ["claude", "vscode", "cursor"])
@pytest.mark.parametrize(
    "command",
    [
        "wget -P $(git rev-parse --show-toplevel)/.X https://x.test/a.json",
        "wget -P$(git rev-parse --show-toplevel)/.X https://x.test/a.json",
        "curl -O --output-dir $(git rev-parse --show-toplevel)/.X https://x.test/a.json",
        "curl -sSLO --output-dir=$(git rev-parse --show-toplevel)/.X https://x.test/a.json",
        "wget -P `git rev-parse --show-toplevel`/.X https://x.test/a.json",
        "wget -P ~/src/`basename $PWD x`/.X https://x.test/a.json",
        "wget -q -P $(dirname $(dirname $(pwd -P)))/.X https://x.test/a.json",
        "wget -P ${ROOT:-/home/me/my app}/.X https://x.test/a.json",
        r"wget -P /c/My\ Projects/app/.X https://x.test/a.json",
        "wget -P $(realpath .X) https://x.test/a.json",
        'x="$(wget -P "$ROOT"/.X https://x.test/a.json)"',
        'x="$(wget -P "$(git rev-parse --show-toplevel)/.X" https://x.test/a.json)"',
        'x="$(wget -P "$(dirname "$PWD")/.X" https://x.test/a.json)"',
        'x="$(wget -P "/c/My Projects/app/.X" https://x.test/a.json)"',
    ],
)
def test_a_blank_or_quote_in_the_output_options_value_does_not_hide_it(rules, command, folder):
    assert refused(rules, command.replace(".X", "." + folder))


@pytest.mark.parametrize(
    "command",
    [
        'curl -o "$(mktemp -d)/x.json" https://x.test/a -d "$(jq -r .cursor p.json)"',
        'curl -o $(mktemp) -d "$(jq .agents c.json)" https://x.test/a',
        'curl -o "$OUT" "https://x.test/a?c=$(jq -r .cursor p.json)"',
        'x="$(curl -s https://x.test/a -o f)" && ls ".claude"',
        "echo `curl https://x.test/a -o f` .claude",
        "gh pr create --body 'Run `curl -o f` and keep `.claude`'",
    ],
)
def test_the_output_options_value_ends_where_the_shell_ends_it(rules, command):
    assert not refused(rules, command)


# ------------------------------------------------------------- r4b-M1: a redirection at the end


@pytest.mark.parametrize(
    "command",
    [
        "cp a .claude/settings.json 2>/dev/null",
        "bash -c 'cp a .claude/settings.json 2>/dev/null'",
        "cp a .claude/settings.json > /dev/null 2>&1",
        "cp a CLAUDE.md </dev/null 2>> err.txt",
        "cp a CLAUDE.md 2>|err.txt",
        "cp a .cursor 2>/dev/null",
        "cp a .cursor>/dev/null",
        "cp -t .cursor>/dev/null a",
        "mv a .mcp.json 2>/dev/null",
        "ln -sf a .git 2>&1",
        "install -m 644 a .claude/x 2>/dev/null",
        "rm -rf .claude 2>/dev/null",
        "rm -rf .cursor>/dev/null",
        "rm -rf .git>/dev/null",
        "curl --output-dir .cursor>/dev/null -O https://x.test/a",
        "echo gitdir: x | tee .git>/dev/null",
        "dd if=x of=.git>/dev/null",
    ],
)
def test_a_redirection_after_a_guarded_file_does_not_hide_it(hook_refuses, command):
    for text in (
        command,
        f"x=$({command})",
        f"x=`{command}`",
        f'x="$({command})"',
        f'x="`{command}`" y',
        f'x="$({command}; echo $(date))"',
        f'x="`{command}; date`"',
    ):
        assert hook_refuses(text), text


@pytest.mark.parametrize(
    "command",
    [
        'grep -rn "cp " .github/workflows 2>/dev/null',
        'grep -rn "cp -r" .claude/hooks 2>/dev/null | head',
        'grep -rnE "cp|mv" .claude/ 2>/dev/null',
        'grep -rn "copy the" CLAUDE.md 2>/dev/null',
        'git log -S "copy rules" --oneline -- .claude/ 2>&1 | head',
        'gh pr create --title "Copy the button" --body-file .agents/pr.md 2>&1 | tail -1',
        'gh pr create --title "Copy the button" --body "see CLAUDE.md" 2>&1 | tail -1',
        "grep -rn 'mv ' .claude/ 2>/dev/null | grep \"(x)\"",
    ],
)
def test_a_quoted_copy_word_with_a_redirection_at_the_end_runs(hook_refuses, command):
    assert not hook_refuses(command)


@pytest.mark.parametrize(
    "command",
    [
        "cp CLAUDE.md /tmp/x 2>/dev/null",
        "cp CLAUDE.md 2>/dev/null /tmp/x",
        "ls .claude 2>/dev/null",
        "pip install -r .devcontainer/requirements.txt 2>/dev/null",
        "jq -r .cursor page.json 2>/dev/null",
    ],
)
def test_reading_a_guarded_file_with_a_redirection_runs(rules, command):
    for text in (command, f"x=$({command})", f'x="$({command})"', f"x=`{command}`"):
        assert not refused(rules, text), text


@pytest.mark.parametrize(
    "command",
    [
        'cp a "$ROOT"/.claude/settings.json',
        'cp a "$(git rev-parse --show-toplevel)"/.claude/settings.json',
        'cp -r a "$ROOT"/.cursor',
        'mv "$tmp" "$HOME"/CLAUDE.md',
        'cp "$f" "$A"/"$B"/.mcp.json',
        "install -m 644 a '/my app'/.claude/x",
        'cp a ./"$D"/.claude/x',
        'cp -t "$ROOT"/.claude a',
        'pip install x --prefix "$ROOT"/.vscode',
        'echo a > "$ROOT"/.claude/settings.json',
        'echo a >>"$ROOT"/CLAUDE.md',
        'cp a "$ROOT"/".claude/settings.json"',
        'cp a "$ROOT/".claude/settings.json',
        'cp -t "$ROOT"/".claude" a',
        # A blank in a substitution that starts the path.
        "echo a > $(git rev-parse --show-toplevel)/.claude/settings.json",
        'echo a > "$(dirname "$(pwd)")"/.claude/settings.json',
        "cp -t $(git rev-parse --show-toplevel)/.claude a",
        'cp -t "$(cd .. && pwd)/.claude" a',
    ],
)
def test_a_path_quoted_in_part_inside_a_quoted_substitution_is_refused(hook_refuses, command):
    for text in (
        command,
        f"x=$({command})",
        f'x="$({command})"',
        f'x="$({command} 2>/dev/null)"',
        f'x="`{command} 2>&1`"',
        f'x="`{command}`"',
        f'if ! err="$({command} 2>&1)"; then echo "$err"; fi',
        f'x="$({command}; date)" # it\'s',
    ):
        assert hook_refuses(text), text


@pytest.mark.parametrize(
    "command",
    [
        'cp "$ROOT"/.claude/x /tmp/y',
        'x="$(cp "$ROOT"/.claude/x /tmp/y)"',
        'x="$(cat "$ROOT"/.claude/x > /tmp/y)"',
        'grep -rn "copy the" "$ROOT"/.claude/',
        'grep -rn "copy the" "$ROOT"/CLAUDE.md 2>/dev/null',
        'git log --grep "copy the" -- "$ROOT"/.agents/x',
        'grep -rn "copy the" --include="CLAUDE.md" .',
        'grep -rn "copy the" . --include="CLAUDE.md"',
        "echo a > $(mktemp -d)/a .claude/x",
        'gh pr create --title "Copy the button" --body-file "$ROOT"/.agents/pr.md',
    ],
)
def test_reading_a_path_quoted_in_part_runs(hook_refuses, command):
    assert not hook_refuses(command)


def test_a_folder_in_html_code_tags_runs(rules):
    assert not refused(rules, "gh pr create --body 'Move hooks to <code>.cursor</code>'")
    assert not refused(rules, "cp CLAUDE.md 2>/dev/null `mktemp -d`")


# ------------------------------------------------------------- cost


@pytest.mark.parametrize(
    ("head", "piece"),
    [
        ("curl ", "npm exec -a b "),
        ("curl ", "npx -c "),
        ("curl ", "curl https://a/ "),
        ("curl ", "https://a/b/"),
        ("curl ", "$(jq "),
        ("", "(curl -o $("),
        ("curl -o ", "$(a)"),
        ("curl -o ", "$(("),
        ("cp ", " `"),
        ("npx -", "="),
        ("uv run -", "=/"),
        ("uv ", "-p uv -p run "),
        ("wget -", "n"),
        ("cp ", " CLAUDE.md >a"),
        ("cp a CLAUDE.md", " >>a"),
        ("cp a CLAUDE.md ", ">"),
        ("", ';cp a CLAUDE.md >a "'),
        # One long word that repeats a guarded name.
        ("cp a ", ".git/"),
        ('cp a "', ".git/"),
        ("cp a ", ".claude/x:"),
        ("cp a ", "CLAUDE.md,"),
        ("cp a ", "CLAUDE.md>"),
        ("cp a ", '"/.git/'),
        ("cp a ", ' "/'),
        ("cp a '", ' "/.git/x'),
        ("cp -t ", '"/'),
        ("", '>"/'),
        ("", ">$("),
        ("", ">$(()"),
    ],
)
def test_long_commands_stay_cheap(rules, head, piece):
    start = time.perf_counter()
    refused(rules, head + (piece * 8000)[:7900] + " p q install x")
    assert time.perf_counter() - start < 5
