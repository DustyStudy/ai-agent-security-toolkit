"""Dec 27 round 1, lane J: local actions behind a checkout path, scan cost, secrets named in
other forms, agents in run blocks."""

from __future__ import annotations

import json
import tracemalloc
from pathlib import Path

import pytest

from agentsec.configscan import scan_config, scan_vector_dbs
from agentsec.configscan.loaders import _load_toml
from agentsec.inventory import scan_inventory
from agentsec.workflowscan import scan_workflows
from tests.timing import cpu_budget

ACTION = 'runs:\n  using: composite\n  steps:\n    - run: claude -p "$BODY"\n      shell: bash\n'
CLEAN = "runs:\n  using: composite\n  steps:\n    - run: make\n      shell: bash\n"
AGENT = ".github/actions/agent"


def tree(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def steps(*lines: str) -> str:
    head = "on: issue_comment\npermissions: write-all\njobs:\n  t:\n    runs-on: x\n    steps:\n"
    return head + "".join(f"      - {line}\n" for line in lines)


def checkout(**inputs: str) -> str:
    given = ", ".join(f"{k}: {json.dumps(v)}" for k, v in inputs.items())
    return "{uses: actions/checkout@v4, with: {" + given + "}}"


def flows(root: Path, files: dict[str, str], *lines: str) -> list[str]:
    tree(root, {".github/workflows/t.yml": steps(*lines), **files})
    findings = scan_workflows(root)
    assert {f.kind for f in findings} <= {"agent_untrusted_input"}
    return [f.detail for f in findings]


# ----------------------------------------------------------- J1: a checkout `path:`


@pytest.mark.parametrize(
    ("first", "uses"),
    [
        (checkout(path="src"), f"./src/{AGENT}"),
        (checkout(path="./src/"), f"./src/{AGENT}"),
        (checkout(path="src/../ext"), f"./ext/{AGENT}"),
        (checkout(path="src"), f"./x/../src/{AGENT}"),
        (checkout(path="src"), f"./src//{AGENT}/"),
        (checkout(PATH="a/b"), f"./a/b/{AGENT}"),
        (checkout(path="src").replace("actions/checkout", "Actions/Checkout"), f"./src/{AGENT}"),
        (checkout(path="src", repository="${{ github.repository }}"), f"./src/{AGENT}"),
        (checkout(submodules="true"), f"./{AGENT}"),  # there, so read
        # The runner takes a backslash too.
        (checkout(), ".\\" + AGENT),
        (checkout(), ".\\" + AGENT.replace("/", "\\")),
        (checkout(), "./" + AGENT.replace("/", "\\") + "\\"),
        (checkout(path="src"), ".\\src\\" + AGENT),
    ],
)
def test_an_action_behind_a_checkout_path_is_read(tmp_path, first, uses):
    (detail,) = flows(tmp_path, {f"{AGENT}/action.yml": ACTION}, first, f"uses: {uses}")
    assert "claude -p" in detail


@pytest.mark.parametrize(
    ("first", "uses"),
    [
        (checkout(repository="other/actions", path="ext"), "./ext/agent"),
        (checkout(repository="other/actions"), "./agent"),
        (checkout(repository="other/actions", path="."), "./agent"),
        (checkout(path="${{ inputs.dir }}"), "./ext/agent"),
        (checkout(path="${{ github.workspace }}/ext"), "./ext/agent"),
        (checkout(path="/home/runner/work/r/r/ext"), "./ext/agent"),
        (checkout(repository="${{ inputs.repo }}", path="ext"), "./ext/agent"),
        (checkout(repository="${{ inputs.repo }}"), "./agent"),
        (checkout(ref="actions"), "./agent"),
        (checkout(ref="actions", path="ext"), "./ext/agent"),
        (checkout(path="D:/a/r/r/ext"), "./ext/agent"),
        (checkout(repository="other/actions", path="ext"), ".\\ext\\agent"),
        (checkout(), ".\\..\\agent"),
        # A submodule is another repository: its folder is empty in the scanned tree.
        (checkout(submodules="true"), "./ext/agent"),
        (checkout(Submodules="Recursive"), "./ext/agent"),
        (checkout(submodules=True), "./ext/agent"),
        (checkout(submodules="${{ inputs.sub }}"), "./ext/agent"),
        (checkout(submodules="true", path="src"), "./src/ext/agent"),
        (checkout(submodules="true"), ".\\ext\\agent"),
    ],
)
def test_an_action_the_scan_cannot_see_is_not_checked(tmp_path, first, uses):
    (detail,) = flows(tmp_path, {"README.md": "x"}, first, f"uses: {uses}")
    assert "not checked" in detail


def test_a_later_checkout_leaves_the_submodules_there(tmp_path):
    files, sub = {"ext/README.md": "x", "lint/action.yml": CLEAN}, checkout(submodules="true")
    for i, lines in enumerate(([sub, checkout()], [sub, checkout(), checkout()])):
        (detail,) = flows(tmp_path / f"a{i}", files, *lines, "uses: ./ext/agent")
        assert "not checked" in detail
        assert flows(tmp_path / f"b{i}", files, *lines, "uses: ./lint") == []
    # Another repository in the folder clears it first.
    lines = [sub, checkout(repository="other/x"), checkout()]
    assert flows(tmp_path / "c", files, *lines, "uses: ./ext/agent") == []


def test_another_repository_over_a_deeper_checkout_may_replace_it(tmp_path):
    lines = checkout(path="src/x"), checkout(repository="other/x", path="src")
    (detail,) = flows(tmp_path, {"agent/action.yml": CLEAN}, *lines, "uses: ./src/x/agent")
    assert "not checked" in detail


def test_a_decoy_at_the_checkout_path_is_not_read_instead(tmp_path):
    files = {f"src/{AGENT}/action.yml": CLEAN, f"{AGENT}/action.yml": ACTION}
    (detail,) = flows(tmp_path, files, checkout(), checkout(path="src"), f"uses: ./src/{AGENT}")
    assert "claude -p" in detail
    # The root holds another repository: the harmless copy here is not what runs.
    files = {"agent/action.yml": CLEAN}
    other = checkout(repository="other/x")
    assert flows(tmp_path / "b", files, checkout(), other, "uses: ./agent")
    # A checkout that may not run leaves both copies possible.
    maybe = "{if: inputs.x, uses: actions/checkout@v4, with: {path: src}}"
    files = {f"src/{AGENT}/action.yml": ACTION, f"{AGENT}/action.yml": CLEAN}
    assert flows(tmp_path / "c", files, checkout(), maybe, f"uses: ./src/{AGENT}")


def test_the_checkout_path_holds_inside_a_composite_action(tmp_path):
    outer = f"runs:\n  using: composite\n  steps:\n    - uses: ./src/{AGENT}\n"
    files = {"outer/action.yml": outer, f"{AGENT}/action.yml": ACTION}
    assert flows(tmp_path, files, checkout(path="src"), "uses: ./src/outer")
    # The composite action does the checkout itself.
    files["outer/action.yml"] = outer.replace(
        "    - uses", f"    - {checkout(path='src')}\n    - uses"
    )
    assert flows(tmp_path / "b", files, checkout(), "uses: ./outer")


GATE = "github.actor != 'dependabot[bot]'"


def composite(*lines: str) -> str:
    return "runs:\n  using: composite\n  steps:\n" + "".join(f"    - {s}\n" for s in lines)


def gated(uses: str) -> str:
    return f'{{if: "{GATE}", uses: {uses}}}'


@pytest.mark.parametrize("setup", ["./setup", "./setup-claude"])
@pytest.mark.parametrize(
    "files",
    [
        {"action.yml": composite(checkout(path="src"))},
        # An agent before the checkout is behind the gate, and does not end the walk.
        {"action.yml": composite("run: claude -p a", checkout(path="src"))},
        {
            "action.yml": composite("uses: ./SETUP/in"),
            "in/action.yml": composite(checkout(path="src")),
        },
        {
            "action.yml": composite(gated("./SETUP/in"), "run: make"),
            "in/action.yml": composite("run: codex", checkout(path="src")),
        },
        # Still behind the outer gate once the nested call is done.
        {
            "action.yml": composite("uses: ./SETUP/in", "run: codex", checkout(path="src")),
            "in/action.yml": CLEAN,
        },
    ],
    ids=["checkout", "agent first", "nested", "nested gate", "after nested"],
)
def test_a_checkout_in_a_gated_local_action_is_recorded(tmp_path, setup, files):
    held = {f"{setup[2:]}/{n}": t.replace("./SETUP", setup) for n, t in files.items()}
    held["agent/action.yml"] = ACTION
    (detail,) = flows(tmp_path / "a", held, checkout(), gated(setup), "uses: ./src/agent")
    assert "./src/agent -> claude -p" in detail
    # Only the gated step runs an agent: clean, also with a clean action behind the checkout.
    held["agent/action.yml"] = CLEAN
    assert flows(tmp_path / "b", held, checkout(), gated(setup)) == []
    assert flows(tmp_path / "c", held, checkout(), gated(setup), "uses: ./src/agent") == []
    # The gate covers that step alone.
    held["agent/action.yml"] = ACTION
    assert flows(tmp_path / "d", held, checkout(), gated(setup), "uses: ./agent")


def test_a_gated_local_action_that_cannot_be_read_may_check_out_anything(tmp_path):
    files = {"lint/action.yml": CLEAN, "bad/action.yml": "runs: [", "setup/action.yml": CLEAN}
    other = checkout(repository="other/x", path="ext")
    files["foreign/action.yml"] = composite(other)
    for i, first in enumerate(("./bad", "./foreign")):
        lines = (checkout(), gated(first))
        (detail,) = flows(tmp_path / f"a{i}", files, *lines, "uses: ./ext/agent")
        assert "not checked" in detail
        assert flows(tmp_path / f"b{i}", files, *lines, "uses: ./lint") == []
    lines = (checkout(), gated("./setup"), gated('"./a\\0b"'), "uses: ./typo")
    assert flows(tmp_path / "c", files, *lines) == []


def test_many_gated_local_actions_are_capped(tmp_path):
    files = {
        "a/action.yml": composite(*["uses: ./b"] * 1000),
        "b/action.yml": composite(*["uses: ./c"] * 1000),
    }
    files["c/action.yml"] = composite(*[checkout(path=f"p{i}") for i in range(1000)])
    tree(tmp_path, {".github/workflows/t.yml": steps(*[gated("./a")] * 1000), **files})
    with cpu_budget(20):
        assert [f.kind for f in scan_workflows(tmp_path)] == ["unparsed"]


def test_a_long_uses_shared_by_many_gated_steps_is_capped(tmp_path):
    shared = "&s " + gated('"./' + "a/" * 100_000 + '"')
    lines = [checkout(repository="other/x"), shared, *["*s"] * 20_000]
    tree(tmp_path, {".github/workflows/t.yml": steps(*lines)})
    with cpu_budget(20):
        assert [f.kind for f in scan_workflows(tmp_path)] == ["unparsed"]


def test_a_checkout_that_may_not_run_keeps_the_copy_that_is_there(tmp_path):
    # `src/agent` in the repository runs an agent; the root's `agent`, which the checkout would
    # put in its place, does not.
    files = {"src/agent/action.yml": ACTION, "agent/action.yml": CLEAN}
    files["setup/action.yml"] = composite(checkout(path="src"))
    sure = checkout(path="src")
    assert flows(tmp_path / "a", files, checkout(), sure, "uses: ./src/agent") == []
    fails = "{continue-on-error: true, " + sure[1:]
    maybe = ("{if: inputs.x, uses: ./setup}", "uses: ./setup", gated("./setup"))
    for i, step in enumerate((fails, *maybe)):
        (detail,) = flows(tmp_path / f"b{i}", files, checkout(), step, "uses: ./src/agent")
        assert "claude -p" in detail


@pytest.mark.parametrize(
    "lines",
    [
        (checkout(path="src"), "uses: ./src/lint"),  # no agent in it
        (checkout(repository="other/x", path="ext"), "uses: ./lint"),  # nothing uses ext
        (checkout(repository="other/x", path="ext"), "uses: ./extra"),
        (checkout(path="src"), "uses: ./src/typo"),
        (checkout(**{"fetch-depth": "0"}), "uses: ./typo"),
        (checkout(repository="other/x"), checkout(path="me"), "uses: ./me/lint"),
        (checkout(ref="main"), "uses: ./lint"),
        ("uses: actions/checkout@v4", "uses: ./typo"),
        (checkout(), "uses: .\\lint"),
        (checkout(), "uses: .\\typo"),
        (checkout(submodules="true"), "uses: ./lint"),
        (checkout(submodules="false"), "uses: ./typo"),
        (checkout(submodules=False), "uses: ./typo"),
        (checkout(submodules=""), "uses: ./typo"),
        (checkout(submodules="true", path="a"), checkout(path="b"), "uses: ./b/typo"),
    ],
)
def test_checkouts_that_change_nothing_stay_clean(tmp_path, lines):
    assert flows(tmp_path, {"lint/action.yml": CLEAN, "extra/action.yml": CLEAN}, *lines) == []


DOCKER = "runs:\n  using: docker\n  image: Dockerfile\n"
NODE = "runs:\n  using: node20\n  main: dist/index.js\n"


@pytest.mark.parametrize("lines", [("uses: ./",), (checkout(path="action"), "uses: ./action")])
@pytest.mark.parametrize(
    ("action", "file"),
    [(DOCKER, "Dockerfile"), (NODE, "dist/index.js"), (None, "Dockerfile")],
    ids=["docker", "node", "dockerfile"],
)
def test_a_root_action_file_is_read(tmp_path, lines, action, file):
    files = {"action.yml": action} if action else {}
    assert flows(tmp_path / "a", {**files, file: "FROM alpine\n"}, *lines) == []
    (detail,) = flows(tmp_path / "b", {**files, file: "RUN claude -p x\n"}, *lines)
    assert "claude" in detail and "not checked" not in detail
    if action:  # the file it names is not there, or is outside the repository
        assert "not checked" in flows(tmp_path / "c", files, *lines)[0]
        files = {"action.yml": action.replace(file, "../" + file), "../" + file: "x"}
        assert "not checked" in flows(tmp_path / "d", files, *lines)[0]


# PyYAML reads each of these as something other than the text GitHub sees, or the reverse.
TYPED = ["on", "no", "2026-12-27", "010", "1_0", "0x10", "1:20", "1.10", "1e3", "0o17", "08"]


@pytest.mark.parametrize("value", TYPED)
def test_a_checkout_input_of_another_yaml_type_is_unknown(tmp_path, value):
    def step(**given):
        (key, held), *rest = given.items()
        assert not rest
        return "{uses: actions/checkout@v4, with: {" + f"{key}: {held}" + "}}"

    files = {"agent/action.yml": ACTION, "lint/action.yml": CLEAN}
    (detail,) = flows(tmp_path / "a", files, step(path=value), f"uses: ./{value}/agent")
    assert "not checked" in detail
    (detail,) = flows(tmp_path / "b", files, step(ref=value), "uses: ./other")
    assert "not checked" in detail
    # An action of this repository that is there is still read.
    assert flows(tmp_path / "c", files, checkout(), step(path=value), "uses: ./lint") == []


@pytest.mark.parametrize("value", ["1.0", "10", "v1e3"])
def test_a_quoted_checkout_path_is_read_as_written(tmp_path, value):
    files = {"agent/action.yml": ACTION, "lint/action.yml": CLEAN}
    first = checkout(path=value)
    assert "claude -p" in flows(tmp_path / "a", files, first, f"uses: ./{value}/agent")[0]
    assert flows(tmp_path / "b", files, first, f"uses: ./{value}/lint") == []


@pytest.mark.parametrize("value", ["010", "08", "0x10", "1e3", "0o17"])
def test_a_quoted_number_in_another_form_stays_unknown(tmp_path, value):
    # Documented: once parsed, it cannot be told from the unquoted one.
    lines = checkout(path=value), f"uses: ./{value}/lint"
    (detail,) = flows(tmp_path, {"lint/action.yml": CLEAN}, *lines)
    assert "not checked" in detail


@pytest.mark.parametrize("given", ["path: ", "path: ~", "ref: ", "repository: null"])
def test_an_empty_checkout_input_is_not_given(tmp_path, given):
    first = "{uses: actions/checkout@v4, with: {" + given + "}}"
    assert flows(tmp_path, {"lint/action.yml": CLEAN}, first, "uses: ./typo") == []


def test_many_checkouts_are_capped(tmp_path):
    lines = [checkout(path=f"p{i}/" + "a/" * 20) for i in range(3000)] + ["uses: ./lint"] * 3000
    tree(tmp_path, {".github/workflows/t.yml": steps(*lines), "lint/action.yml": CLEAN})
    with cpu_budget(20):
        assert [f.kind for f in scan_workflows(tmp_path)] == ["unparsed"]


# ------------------------------------------------- J6: the repository root


@pytest.mark.parametrize("cwd", [".github/workflows", ".github"])
def test_a_scan_from_inside_the_folder_reads_local_actions(tmp_path, monkeypatch, cwd):
    flows(tmp_path, {f"{AGENT}/action.yml": ACTION}, f"uses: ./{AGENT}")
    monkeypatch.chdir(tmp_path / cwd)
    for given in ("t.yml", ".") if cwd.endswith("workflows") else ("workflows", "workflows/t.yml"):
        (finding,) = scan_workflows(given)
        assert finding.item == "t.yml#t" and "claude -p" in finding.detail


def test_a_loose_workflow_file_has_its_local_action_not_checked(tmp_path):
    text = steps(f"uses: ./{AGENT}")
    (finding,) = scan_workflows(tree(tmp_path, {"copy/t.yml": text}) / "copy/t.yml")
    assert "not checked" in finding.detail
    # No local action, or a reusable workflow (never followed): clean as before.
    for i, body in enumerate(
        (steps("run: make"), "on: issues\njobs:\n  a:\n    uses: ./.github/workflows/b.yml\n")
    ):
        assert scan_workflows(tree(tmp_path, {f"c{i}/t.yml": body}) / f"c{i}/t.yml") == []


# ------------------------------------------------------- J8: secrets in other forms


@pytest.mark.parametrize(
    ("use", "want"),
    [
        ("${{ secrets.NPM_TOKEN }}", "NPM_TOKEN"),
        ("${{ secrets['NPM_TOKEN'] }}", "NPM_TOKEN"),
        ("${{ secrets[ 'NPM_TOKEN' ] }}", "NPM_TOKEN"),
        ("'${{ secrets[''NPM_TOKEN''] }}'", "NPM_TOKEN"),
        ("${{ secrets . NPM_TOKEN }}", "NPM_TOKEN"),
        ("${{ SECRETS.NPM_TOKEN }}", "NPM_TOKEN"),
        ('"${{ s\\x65crets.NPM_TOKEN }}"', "NPM_TOKEN"),
        ("${{ secrets.NPM_TOKEN || secrets.npm_token }}", "NPM_TOKEN"),
        ("${{ toJSON(secrets) }}", "all"),
        ("${{ toJSON( SECRETS ) }}", "all"),
        ("${{ secrets[matrix.name] }}", "all"),
        ("${{ secrets[format('{0}', 'X')] }}", "all"),
        ("${{ join(secrets.*, ',') }}", "all"),
        ("${{ format('}}{0}', toJSON(secrets)) }}", "all"),
        ("${{ secrets['a\\x1b[31m'] }}", "all"),
        ("${{ secrets.GITHUB_TOKEN }}", "none"),
        ("${{ secrets.github_token }}", "none"),
        ("${{ secrets['GITHUB_TOKEN'] }}", "none"),
        ("${{ inputs.secrets }}", "none"),
        ("${{ inputs['secrets'] }}", "none"),
        ("x # ${{ toJSON(secrets) }}", "none"),
        ("\"${{ inputs.mode == 'scan secrets now' }}\"", "none"),
        ("\"${{ format('no secrets: {0}', github.actor_id) }}\"", "none"),
        ("\"${{ hashFiles('**/secrets/x') }}\"", "none"),
        ("\"${{ format('it''s secrets {0}', 1) }}\"", "none"),
        ("\"${{ format('a secrets {0}', toJSON(secrets)) }}\"", "all"),
        ("\"${{ inputs.x == 'a' && secrets['K'] || 'b' }}\"", "K"),
        ("\"${{ 'a' == 'b' || secrets[inputs.x] }}\"", "all"),
        ("rotate the secrets. Then all", "none"),
    ],
)
def test_the_secrets_a_workflow_uses_are_named(tmp_path, use, want):
    text = steps('run: claude -p "$B"') + f"        env:\n          T: {use}\n"
    (finding,) = scan_workflows(tree(tmp_path, {".github/workflows/t.yml": text}))
    assert finding.detail.endswith(f"secrets in this workflow: {want}")


def test_inherited_secrets_are_all(tmp_path):
    text = steps("run: claude -p x") + "  b:\n    uses: ./.github/workflows/b.yml\n"
    text += "    secrets: inherit\n"
    (finding,) = scan_workflows(tree(tmp_path, {".github/workflows/t.yml": text}))
    assert finding.detail.endswith("secrets in this workflow: all")


# --------------------------------------------------------------- J2: TOML keys


def dotted(n: int, dot: str = ".", part: str = "a") -> str:
    return dot.join([part] * n)


# A multi-line string first in an array, holding the other kind's quotes.
ARRAYS = [
    '["""\n\'\'\'"""]',
    "['''\n\"\"\"''']",
    '[ \t"""\'\'\'"""]',
    '[["""\'\'\'"""]]',
    '[{a = ["""\'\'\'"""]}]',
    '[""""\'\'\'"""""]',
    '["", """\'\'\'"""]',
]


@pytest.mark.parametrize(
    "text",
    [
        dotted(20_000) + " = 1\n",
        dotted(5000, " . ") + " = 1\n",
        dotted(5000, "\t.\t") + "\t= 1\n",
        dotted(5000, part='"a"') + " = 1\n",
        dotted(5000, part="'a'") + " = 1\n",
        dotted(5000, part='"\\""') + " = 1\n",
        f"x = {{{dotted(5000)} = 1}}\n",
        f'x = {{y = """a"""", {dotted(5000)} = 1, z = "b"}}\n',
        f"x = {{y = '''a'''', {dotted(5000)} = 1, z = 'b'}}\n",
        f'x = "a#" # "\n{dotted(5000)} = 1\n',
        f"[{dotted(5000)}]\n",
        f"[[ {dotted(5000)} ]]\n",
        *(f"k = {item}\n{dotted(5000)} = 1\n" for item in ARRAYS),
        "".join(f"a{i}.{dotted(30)} = 1\n" for i in range(20_000)),
        f"[{dotted(30)}]\n" + "".join(f"b{i}.{dotted(20)} = 1\n" for i in range(20_000)),
    ],
    ids=range(14 + len(ARRAYS)),
)
def test_a_long_toml_key_is_refused_before_it_is_parsed(tmp_path, text):
    tracemalloc.start()
    try:
        with cpu_budget(10), pytest.raises(ValueError, match="key parts"):
            _load_toml(text)
        assert tracemalloc.get_traced_memory()[1] < 30_000_000
    finally:
        tracemalloc.stop()


def test_a_long_toml_key_is_unparsed_in_both_scans(tmp_path):
    tree(
        tmp_path,
        {".codex/config.toml": dotted(9000) + "=1\n", "pyproject.toml": dotted(9000) + "=1"},
    )
    want = {(".codex/config.toml", "unparsed"), ("pyproject.toml", "unparsed")}
    assert {(f.item, f.kind) for f in scan_inventory(tmp_path).findings} == want


@pytest.mark.parametrize(
    "text",
    [
        f'[projects."/{dotted(500)}"]\ntrust = "x"\n',
        f"x = \"{dotted(500)}\"\ny = '{dotted(500)}'\n",
        f"x = \"\"\"\n{dotted(500)} = 1\n\"\"\"\ny = '''{dotted(500)} = 1'''\n",
        f"# {dotted(500)} = 1\nx = 1 # {dotted(500)} = 1\n",
        f'args = ["""\n{dotted(500)} = 1\n"""]\n',
        f"args = ['''\n{dotted(500)} = 1\n''']\n",
        f'args = [ [ """{dotted(500)} = 1""", "" ], [""], [\'\'], [""""""] ]\n[""]\n["".a]\n',
        "x = [\n  [1.5, 2.5],\n  [1979-05-27T07:32:00.5]\n]\n",
        dotted(12) + " = 1\n[mcp_servers.x.env]\nA = 'b'\n",
        "".join(f"[t{i}]\n" + "".join(f"k{j} = {j}\n" for j in range(50)) for i in range(400)),
        "x = [" + "1.5, " * 100_000 + "]\n",
    ],
    ids=range(11),
)
def test_ordinary_toml_is_read_as_before(text):
    import tomllib

    assert _load_toml(text) == tomllib.loads(text)


@pytest.mark.parametrize(
    "unit", ['"\\"', '"""\\"', "'''", "' ", "a ", "[", "a . ", '"""a""""', "\\"]
)
def test_the_toml_key_check_is_linear(unit):
    with cpu_budget(4, unit), pytest.raises(ValueError):
        _load_toml("= " + unit * (1_000_000 // len(unit)))


# ------------------------------------------------------- J3, J4: model servers

IMAGE = "ghcr.io/ggml-org/llama.cpp:server"


def servers(root: Path, config: dict, name: str = ".mcp.json") -> list[str]:
    findings = scan_config(tree(root, {name: json.dumps(config)})).findings
    return [f.detail for f in findings if f.kind == "modelserver"]


def server(root: Path, command: str) -> list[str]:
    return servers(root, {"mcpServers": {"x": {"command": command}}})


@pytest.mark.parametrize(
    "command",
    [
        "docker" + " -x run" * 8000,
        "docker run" + " $a" * 20_000,
        "docker" + " -x run" * 3000 + " $a" * 3000,
        "docker run -p 80:80" + " $a" * 20_000 + " " + IMAGE,
        "llama-server " + " ".join(f"$a{i}" for i in range(90_000)),
        "llama-server " + " ".join(f"--zz{i} $a{i} $b{i}" for i in range(36_000)),
    ],
    ids=range(6),
)
def test_a_long_docker_or_server_line_is_linear(tmp_path, command):
    with cpu_budget(5):
        server(tmp_path, command)


def test_too_many_docker_readings_are_not_checked_not_clean(tmp_path):
    line = "docker" + " -x run" * 40 + f" -p 8080:8080 {IMAGE}"
    assert any("not checked" in d for d in server(tmp_path, line))
    # Under the cap, an unknown option is still read both ways.
    for line in (
        f"docker --config run run -p 8080:8080 {IMAGE}",
        f"docker --zz run run -p 8080:8080 {IMAGE}",
        f"docker --zz run -p 8080:8080 {IMAGE}",
        f"docker run $'-p' 8080:8080 {IMAGE}",
    ):
        assert any("llama-server" in d for d in server(tmp_path, line)), line
    assert server(tmp_path, "docker --zz run -it --rm alpine echo hi") == []


def test_the_file_env_is_read_once_for_all_entries(tmp_path):
    env = {f"A{i}": "x" for i in range(32_000)}
    with cpu_budget(10):
        servers(tmp_path, {"env": env, **{f"k{i}": 1 for i in range(990)}}, ".claude/settings.json")


@pytest.mark.parametrize("where", ["file", "entry"])
def test_many_values_of_one_name_do_not_multiply_with_the_lines(tmp_path, where):
    values = {f"e{i}": {"LLAMA_ARG_HOST": f"127.0.0.{i % 250}x{i}"} for i in range(4000)}
    hooks = {"command": "llama-server --api-key-file /k;" * 3000}
    config = {"env": values, "a": hooks} if where == "file" else {"a": {**hooks, "env": values}}
    with cpu_budget(15):
        found = servers(tmp_path, config, ".claude/settings.json")
    assert any("not checked" in d for d in found) and any("listens beyond" in d for d in found)


@pytest.mark.parametrize(
    "command",
    [
        "export LLAMA_ARG_HOST={hosts}; {lines}",
        "$env:LLAMA_ARG_HOST='{hosts}'; {lines}",
        "LLAMA_ARG_HOST={hosts} sh -c '{lines}'",
        "LLAMA_ARG_HOST={hosts} sh -c 'A=1 sh -c \"{lines}\"'",
        "env LLAMA_ARG_HOST={hosts} bash -c '{lines}'",
        "export LLAMA_API_KEY={hosts}; {lines}",
    ],
    ids=range(6),
)
def test_a_value_set_in_the_command_line_is_charged_for_each_server(tmp_path, command):
    line = command.format(hosts="a," * 20_000 + "b", lines="llama-server;" * 8000)
    with cpu_budget(10):
        found = server(tmp_path, line)
    assert any("not checked" in d for d in found)
    # A few servers that share a short list are checked as before.
    line = command.format(hosts="127.0.0.1,0.0.0.0", lines="llama-server --tools all;" * 20)
    found = server(tmp_path / "b", line)
    assert any("agent tools" in d for d in found) and not any("not checked" in d for d in found)
    assert "API_KEY" in command or any("0.0.0.0 listens beyond" in d for d in found)


def test_many_names_before_nested_launchers_are_linear(tmp_path):
    names = " ".join(f"A{i}=x" for i in range(40_000))
    line = names + " LLAMA_ARG_HOST=127.0.0.1 sh -c '" + "B=1 sh -c x;" * 40_000
    line += 'LLAMA_ARG_HOST=0.0.0.0 sh -c "llama-server"' + "'"
    with cpu_budget(5):
        found = server(tmp_path, line)
    # The inner value replaces the outer one.
    assert any("LLAMA_ARG_HOST 0.0.0.0 listens" in d for d in found)


def test_each_entry_sees_the_file_env_and_no_other_entrys(tmp_path):
    line = "llama-server --api-key-file /k"
    config = {
        "env": {"LLAMA_ARG_HOST": "0.0.0.0"},
        "a": {"command": line},
        "b": {"command": line, "env": {"LLAMA_ARG_TOOLS": "all"}},
    }
    scan = scan_config(tree(tmp_path, {".claude/settings.json": json.dumps(config)}))
    by = {}
    for f in scan.findings:
        by.setdefault(f.item.partition("#")[2], []).append(f.detail)
    assert any("listens beyond" in d for d in by["a"]) and any("listens" in d for d in by["b"])
    assert any("agent tools" in d for d in by["b"]) and not any("agent tools" in d for d in by["a"])
    # The next file does not inherit it.
    other = tmp_path / "other"
    config.pop("env")
    tree(other, {".claude/settings.json": json.dumps(config)})
    items = [f.item for f in scan_config(tmp_path).findings if "listens" in f.detail]
    assert items and not any(i.startswith("other") for i in items)


# --------------------------------------------------------------- J5: vector DBs

QDRANT = "    image: qdrant/qdrant\n"


def aliases(n: int) -> str:
    return "".join(f"  s{i}: *s\n" for i in range(n))


def rows(n: int, row: str) -> str:
    return "".join(row.format(i=i) for i in range(n))


@pytest.mark.parametrize(
    "files",
    [
        {
            ".env": "A=" + "x" * 100_000,
            "compose.yaml": "services:\n  s: &s\n"
            + QDRANT
            + "    environment:\n      QDRANT__SERVICE__API_KEY: '"
            + "${A}" * 2000
            + "'\n",
        },
        {
            ".env": "A=" + "x" * 100_000,
            "compose.yaml": "services:\n  s:\n    image: qdrant/qdrant"
            + "${A:+${A}}" * 2000
            + "\n",
        },
        {
            "compose.yaml": "services:\n  s: &s\n"
            + QDRANT
            + "    environment:\n"
            + rows(6000, "      A{i}: x\n")
            + aliases(6000)
        },
        {
            ".env": rows(6000, "A{i}=x\n"),
            "compose.yaml": "services:\n  s: &s\n"
            + QDRANT
            + "    env_file: .env\n"
            + aliases(6000),
        },
        {
            "compose.yaml": "services:\n  p:\n    image: alpine\n    environment:\n"
            + rows(6000, "      A{i}: x\n")
            + "  s: &s\n    extends: p\n    environment: {B: x}\n"
            + aliases(6000)
        },
        {
            "compose.yaml": "services:\n  s: &s\n"
            + QDRANT
            + "    volumes:\n"
            + rows(6000, "      - ./v{i}:/v{i}\n")
            + aliases(6000)
        },
        {
            "m.yaml": rows(20_000, "k{i}: 1\n"),
            "compose.yaml": "services:\n  s: &s\n"
            + QDRANT
            + "    volumes: ['./m.yaml:/qdrant/config/config.yaml']\n"
            + aliases(6000),
        },
        {
            "a.yml": "x: $A\n" + "#" * 1_000_000,
            "compose.yaml": "services: {}\ninclude:\n"
            + "".join("  - " + "./" * i + "a.yml\n" for i in range(1, 500)),
        },
    ],
    ids=["env", "image", "aliases", "env_file", "extends", "volumes", "config", "include"],
)
def test_expanding_a_compose_file_is_bounded(tmp_path, files):
    tree(tmp_path, files)
    with cpu_budget(15):
        findings = scan_vector_dbs(tmp_path)
    assert ("compose.yaml", "unparsed") in {(f.item, f.kind) for f in findings}
    tracemalloc.start()
    try:
        if ".env" in files and "A{i}" not in files["compose.yaml"]:
            scan_vector_dbs(tmp_path)
            assert tracemalloc.get_traced_memory()[1] < 60_000_000
    finally:
        tracemalloc.stop()


def test_findings_before_the_budget_ran_out_are_kept(tmp_path):
    text = "services:\n  first:\n" + QDRANT + "  s: &s\n" + QDRANT + "    environment:\n"
    tree(tmp_path, {"compose.yaml": text + rows(6000, "      A{i}: x\n") + aliases(6000)})
    items = {(f.item, f.kind) for f in scan_vector_dbs(tmp_path)}
    assert ("compose.yaml#services.first", "vectordb") in items
    assert ("compose.yaml", "unparsed") in items


def test_an_ordinary_stack_is_far_below_the_budget(tmp_path):
    milvus = "common:\n  security:\n    authorizationEnabled: true\n    defaultRootPassword: q\n"
    text = "x-env: &env\n" + rows(80, "  SETTING_{i}: '${{V{i}:-a value of some length}}'\n")
    text += "services:\n"
    for i in range(60):
        text += f"  s{i}:\n    image: milvusdb/milvus:v2.5\n    environment: *env\n"
        text += "    env_file: .env\n    volumes: ['./milvus.yaml:/milvus/configs/milvus.yaml']\n"
    files = {"compose.yaml": text, ".env": rows(100, "V{i}=value\n")}
    files["milvus.yaml"] = milvus + "# a comment line of the default config\n" * 2000
    assert scan_vector_dbs(tree(tmp_path, files)) == []


# --------------------------------------------------------- J9: base-60 integers


@pytest.mark.parametrize(
    "value",
    [
        "1" + ":00" * 330_000,
        '!!int "1' + ":00" * 330_000 + '"',
        '!!int {=: "1' + ":00" * 330_000 + '"}',
    ],
    ids=range(3),
)
def test_a_long_base_60_integer_is_unparsed(tmp_path, value):
    tree(tmp_path, {".github/workflows/x.yml": f"a: {value}\non: issues\njobs: {{}}\n"})
    tree(
        tmp_path,
        {".continue/x.yaml": f"a: {value}\n", "compose.yaml": f"services: {{a: {value}}}\n"},
    )
    with cpu_budget(12):
        flow = scan_workflows(tmp_path)
        config = scan_config(tmp_path).findings
        compose = scan_vector_dbs(tmp_path)
    assert [f.kind for f in flow] == ["unparsed"]
    # Refused before it is built, not after: that is a ConstructorError.
    (detail,) = [f.detail for f in config if (f.item, f.kind) == (".continue/x.yaml", "unparsed")]
    assert "ConstructorError" in detail
    assert ("compose.yaml", "unparsed") in {(f.item, f.kind) for f in compose}


def test_a_long_hex_checkout_input_does_not_end_the_scan(tmp_path):
    for size in (2990, 4200):
        text = steps(checkout(path="X").replace('"X"', "0x" + "f" * size), "run: claude -p x")
        assert scan_workflows(tree(tmp_path, {".github/workflows/t.yml": text}))


def test_short_integers_load_as_before():
    import yaml

    from agentsec.configscan._base import BoundedYamlLoader

    text = "[22:22, 0x1F, 017, 1_000, -5, 0b11, 190:20:30]"
    assert yaml.load(text, Loader=BoundedYamlLoader) == yaml.safe_load(text)  # noqa: S506


# ------------------------------------------------------- J7: agents in run blocks


def agents(root: Path, *lines: str) -> list[tuple[str, int | None]]:
    text = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n" + "".join(f"{s}\n" for s in lines)
    inv = scan_inventory(tree(root, {".github/workflows/ai.yml": text}))
    return [(e.name, e.line) for e in inv.entries if e.kind == "agent_workflow"]


@pytest.mark.parametrize(
    "head", ["|", ">", "|-", ">+", "|2-", "|-2", "| # a note", ">2 # claude is not here"]
)
def test_an_agent_in_a_run_block_is_listed(tmp_path, head):
    lines = (
        f"      - run: {head}",
        "          npm i",
        "",
        "          claude -p hi",
        "          claude",
    )
    assert agents(tmp_path, *lines) == [("claude -p hi", 9)]


@pytest.mark.parametrize(
    ("lines", "want"),
    [
        (("      - run:", "          claude -p hi"), [("claude -p hi", 7)]),
        (('      - "run": |', "          claude -p hi"), [("claude -p hi", 7)]),
        (("      - {run: claude -p hi}",), [("claude -p hi", 6)]),
        (("      - run: echo " + "x" * 400 + "; claude -p hi",), None),
        (("      - run: |", "          make", "        name: run claude"), []),
        (("      - run: |", "          make", "        env:", "          A: claude"), []),
        (("      - run: make # claude", "      # run: claude -p x"), []),
        (("      - name: run claude", "        run: make"), []),
        (
            ("      - run: |", "          codex", "      - run: |", "          aider"),
            [("codex", 7), ("aider", 9)],
        ),
        # The name is whole only once the YAML is read.
        (('      - run: "cl\\x61ude -p x"',), [("claude -p x", 6)]),
        (('      - run: "make\\nclaude -p x"',), None),
        (('      - run: "make; cla\\', '          ude -p x"'), [("claude -p x", 6)]),
        (("      - run: >", "          goose", "          run x"), [("goose run x", 7)]),
        (
            ("      - run: >", "          make;", "          goose", "          run x"),
            [("goose run x", 8)],
        ),
        (('      - run: "goose\\', "", '          run x"'), [("goose run x", 6)]),
        (('      - "\\x75ses": "block\\/goose@v1"',), [("block/goose@v1", 6)]),
        (('      - run: "echo \\x61\\\\"',), []),
        # Not valid YAML: the lines are still read one by one.
        (("      - run: claude -p hi", "   bad: [", "      - x"), [("claude -p hi", 6)]),
    ],
)
def test_run_steps_in_other_forms(tmp_path, lines, want):
    found = agents(tmp_path, *lines)
    assert found == want if want is not None else len(found) == 1


@pytest.mark.parametrize("pad", ["x", "c "])
def test_many_agent_steps_on_one_line_are_linear(tmp_path, pad):
    line = "    steps: ['" + pad * (400_000 // len(pad)) + "'" + ", {run: claude}" * 30_000 + "]\n"
    text = "on: push\njobs:\n  t:\n" + line
    tree(tmp_path, {".github/workflows/t.yml": text})
    with cpu_budget(15):
        inv = scan_inventory(tmp_path)
    assert [(e.name, e.line) for e in inv.entries if e.kind == "agent_workflow"] == [("claude", 4)]
