"""Regression tests for vector-DB config scan and agent-workflow scan false negatives (Dec 18
review, lane C). Each attack shape has a benign near-miss that must stay clean."""

from __future__ import annotations

import textwrap
import time
from pathlib import Path

from agentsec.configscan import MAX_FILE_BYTES, _interpolated, scan_vector_dbs
from agentsec.workflowscan import scan_workflows

# Split so the source holds no key-shaped literal (Gitleaks generic-api-key).
_KEY = "Zq81" + "-long-key"


def _tree(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body), encoding="utf-8")
    return root


def _vdb(root: Path, files: dict[str, str]) -> list[tuple[str, str]]:
    return [(f.item, f.detail) for f in scan_vector_dbs(_tree(root, files)) if f.kind == "vectordb"]


# Review 1: interpolation is one linear pass, even over unclosed ${ repeats.
def test_r1_interpolation_linear_on_1mb_values() -> None:
    project = {"A": "x"}
    for value in ("${" * 500_000, "${A:-" * 200_000, "${A}" * 250_000, "$" * 1_000_000):
        start = time.perf_counter()
        _interpolated(value, project)
        assert time.perf_counter() - start < 1.5, value[:10]


# Review 5: nested defaults resolve; Compose's other forms behave as Compose does.
def test_r5_nested_and_other_forms(tmp_path: Path) -> None:
    project = {"S": "v", "E": ""}
    cases = {
        "${A:-${B:-qdrant/qdrant}}": "qdrant/qdrant",
        "${A:-${S}}": "v",
        "${E-d}": "",
        "${E:-d}": "d",
        "${S:+on}": "on",
        "${U+on}": "",
        "$$S": "$S",
        "${A:-x": "${A:-x",  # never closes: as written
    }
    for value, want in cases.items():
        assert _interpolated(value, project) == want, value
    found = _vdb(
        tmp_path, {"docker-compose.yml": "services:\n  q:\n    image: ${A:-${B:-qdrant/qdrant}}\n"}
    )
    assert found


# Review 6: a required (:?) tag left unset is an unknown tag: worst case.
def test_r6_required_chroma_tag(tmp_path: Path) -> None:
    compose = "services:\n  c:\n    image: chromadb/chroma:${TAG:?set}\n"
    assert _vdb(tmp_path / "a", {"docker-compose.yml": compose})
    # Near-miss: TAG set to a 0.x release with a provider.
    compose += "    environment:\n      CHROMA_SERVER_AUTHN_PROVIDER: x.TokenAuthenticationServerProvider\n"
    assert _vdb(tmp_path / "b", {"docker-compose.yml": compose, ".env": "TAG=0.5.5\n"}) == []


# V1: an image name or tag built from ${VAR} is still recognised.
def test_v1_interpolated_tag_and_name(tmp_path: Path) -> None:
    found = _vdb(
        tmp_path,
        {
            "docker-compose.yml": """
            services:
              chroma:
                image: chromadb/chroma:${CHROMA_VERSION:-1.0.0}
              qdrant:
                image: ${QDRANT_IMAGE:-qdrant/qdrant}:v1.12.0
              unknown:
                image: chromadb/chroma:${UNSET_TAG}
            """
        },
    )
    items = {item for item, _ in found}
    assert items == {
        "docker-compose.yml#services.chroma",
        "docker-compose.yml#services.qdrant",
        "docker-compose.yml#services.unknown",  # unknown tag: worst case (1.x, no auth)
    }


def test_v1_interpolated_image_resolved_from_dotenv(tmp_path: Path) -> None:
    # Near-miss: the .env pins Chroma 0.x with a provider set, so no auth finding.
    found = _vdb(
        tmp_path,
        {
            ".env": "CHROMA_VERSION=0.5.5\n",
            "docker-compose.yml": """
            services:
              chroma:
                image: chromadb/chroma:${CHROMA_VERSION:-1.0.0}
                environment:
                  CHROMA_SERVER_AUTHN_PROVIDER: chromadb.auth.token_authn.TokenAuthenticationServerProvider
            """,
        },
    )
    assert found == []


# V10: a key built from two unset variables is empty at deploy time.
def test_v10_concatenated_key_unset(tmp_path: Path) -> None:
    compose = """
    services:
      qdrant:
        image: qdrant/qdrant:v1.12.0
        environment:
          QDRANT__SERVICE__API_KEY: ${KEY_PREFIX}${KEY_SUFFIX}
    """
    assert _vdb(tmp_path / "a", {"docker-compose.yml": compose})
    # Near-miss: one half set in .env gives a key.
    assert (
        _vdb(tmp_path / "b", {"docker-compose.yml": compose, ".env": "KEY_PREFIX=Zq81-long\n"})
        == []
    )


# V2: Qdrant reads config/$RUN_MODE.yaml, so production.yaml only counts in production mode.
_QDRANT_RUNMODE = """
services:
  qdrant:
    image: qdrant/qdrant:v1.12.0
    environment:
      RUN_MODE: {mode}
    volumes:
      - ./keyed.yaml:/qdrant/config/{target}
"""
_KEYED = "service:\n  api_key: Zq81-long-random-real-key\n"


def test_v2_run_mode_skips_production_yaml(tmp_path: Path) -> None:
    compose = _QDRANT_RUNMODE.format(mode="development", target="production.yaml")
    assert _vdb(tmp_path / "a", {"docker-compose.yml": compose, "keyed.yaml": _KEYED})
    # Near-misses: the file for the mode in use, or production.yaml in production mode.
    for i, (mode, target) in enumerate(
        [
            ("development", "development.yaml"),
            ("production", "production.yaml"),
            ("dev", "local.yaml"),
        ]
    ):
        compose = _QDRANT_RUNMODE.format(mode=mode, target=target)
        assert _vdb(tmp_path / f"b{i}", {"docker-compose.yml": compose, "keyed.yaml": _KEYED}) == []


# Codex 1: mounted configs layer (Qdrant config, $RUN_MODE, local; Milvus milvus, user):
# the last file that sets the key wins, an empty one included.
def test_c1_layered_mounted_configs(tmp_path: Path) -> None:
    folder = "services:\n  q:\n    image: qdrant/qdrant\n    volumes: ['./conf:/qdrant/config']\n"
    empty = 'service:\n  api_key: ""\n'
    layers = {
        "later-empty": ({"config.yaml": _KEYED, "production.yaml": empty}, True),
        "local-empty": ({"production.yaml": _KEYED, "local.yaml": empty}, True),
        "later-key": ({"config.yaml": empty, "production.yaml": _KEYED}, False),
        "other-key": ({"config.yaml": _KEYED, "local.yaml": "log_level: INFO\n"}, False),
    }
    for label, (confs, open_) in layers.items():
        files = {"docker-compose.yml": folder, **{f"conf/{n}": b for n, b in confs.items()}}
        assert bool(_vdb(tmp_path / label, files)) == open_, label
    milvus = (
        "services:\n  m:\n    image: milvusdb/milvus\n    volumes:\n"
        "      - ./m.yaml:/milvus/configs/milvus.yaml\n      - ./u.yaml:/milvus/configs/user.yaml\n"
    )
    on = "common:\n  security:\n    authorizationEnabled: true\n    defaultRootPassword: Str0ngRootPw\n"
    off = "common:\n  security:\n    authorizationEnabled: false\n"
    for label, m, u, open_ in (("user-off", on, off, True), ("user-on", off, on, False)):
        files = {"docker-compose.yml": milvus, "m.yaml": m, "u.yaml": u}
        service = [i for i, _ in _vdb(tmp_path / label, files) if "#services." in i]
        assert bool(service) == open_, label  # user-on: user.yaml wins over milvus.yaml


# V4: Weaviate's "enabled"/"on" and pydantic's "t"/"y" read as true.
def test_v4_truthy_spellings(tmp_path: Path) -> None:
    for i, word in enumerate(["enabled", "on", "ENABLED"]):
        found = _vdb(
            tmp_path / f"w{i}",
            {
                "docker-compose.yml": f"""
                services:
                  weaviate:
                    image: semitechnologies/weaviate:1.27.0
                    environment:
                      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: '{word}'
                """
            },
        )
        assert found, word
    for i, word in enumerate(["t", "y"]):
        found = _vdb(
            tmp_path / f"c{i}",
            {
                "docker-compose.yml": f"""
                services:
                  chroma:
                    image: chromadb/chroma:0.5.5
                    environment:
                      CHROMA_SERVER_AUTHN_PROVIDER: x.TokenAuthenticationServerProvider
                      CHROMA_ALLOW_RESET: '{word}'
                """
            },
        )
        assert [d for _, d in found if "ALLOW_RESET" in d], word
    # Near-miss: disabled spellings stay clean.
    found = _vdb(
        tmp_path / "off",
        {
            "docker-compose.yml": """
            services:
              weaviate:
                image: semitechnologies/weaviate:1.27.0
                environment:
                  AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: 'off'
              chroma:
                image: chromadb/chroma:0.5.5
                environment:
                  CHROMA_SERVER_AUTHN_PROVIDER: x.TokenAuthenticationServerProvider
                  CHROMA_ALLOW_RESET: 'n'
            """
        },
    )
    assert found == []


# V7: Milvus environment overrides milvus.yaml.
_MILVUS_YAML = (
    "common:\n  security:\n    authorizationEnabled: true\n    defaultRootPassword: Str0ngRootPw\n"
)


def test_v7_milvus_env_turns_auth_off(tmp_path: Path) -> None:
    compose = """
    services:
      milvus:
        image: milvusdb/milvus:v2.4.0
        environment:
          {key}: "{value}"
        volumes:
          - ./milvus.yaml:/milvus/configs/milvus.yaml
    """
    for i, key in enumerate(_ENV_KEYS):
        files = {
            "docker-compose.yml": compose.format(key=key, value="false"),
            "milvus.yaml": _MILVUS_YAML,
        }
        found = _vdb(tmp_path / f"a{i}", files)
        assert found and "overrides milvus.yaml" in found[0][1]
    # Near-miss: the environment agrees with milvus.yaml.
    files = {
        "docker-compose.yml": compose.format(key=_ENV_KEYS[0], value="true"),
        "milvus.yaml": _MILVUS_YAML,
    }
    assert _vdb(tmp_path / "b", files) == []


_ENV_KEYS = (
    "COMMON_SECURITY_AUTHORIZATIONENABLED",
    "MILVUS_CONF_COMMON_SECURITY_AUTHORIZATIONENABLED",
)


# Review 7: the environment wins both ways, so true there turns auth on over a false file.
def test_r7_milvus_env_true_overrides_file(tmp_path: Path) -> None:
    compose = (
        "services:\n  milvus:\n    image: milvusdb/milvus:v2.4.0\n    environment:\n"
        "      COMMON_SECURITY_AUTHORIZATIONENABLED: 'true'\n{extra}"
        "    volumes:\n      - ./conf/milvus.yaml:/milvus/configs/milvus.yaml\n"
    )
    off = "common:\n  security:\n    authorizationEnabled: false\n    defaultRootPassword: Str0ngRootPw\n"
    files = {"docker-compose.yml": compose.format(extra=""), "conf/milvus.yaml": off}
    service = [d for i, d in _vdb(tmp_path / "a", files) if "#services." in i]
    assert service == []
    # Still reported: auth on with the default root password, and env on with nothing mounted.
    files["conf/milvus.yaml"] = off.replace("Str0ngRootPw", "Milvus")
    service = [d for i, d in _vdb(tmp_path / "b", files) if "#services." in i]
    assert service and "default password" in service[0]
    bare = "services:\n  milvus:\n    image: milvusdb/milvus\n    environment:\n      COMMON_SECURITY_AUTHORIZATIONENABLED: 'true'\n"
    assert _vdb(tmp_path / "c", {"docker-compose.yml": bare})
    with_pw = bare + "      COMMON_SECURITY_DEFAULTROOTPASSWORD: Str0ngRootPw\n"
    assert _vdb(tmp_path / "d", {"docker-compose.yml": with_pw}) == []


# V3: Compose merges docker-compose.override.yml unasked, and resolves extends.
_KEYED_COMPOSE = """
services:
  qdrant:
    image: qdrant/qdrant:v1.12.0
    environment:
      QDRANT__SERVICE__API_KEY: Zq81-long-random-real-key
"""


def test_v3_override_blanks_key(tmp_path: Path) -> None:
    for i, (over, env) in enumerate(
        [
            ("docker-compose.override.yml", 'QDRANT__SERVICE__API_KEY: ""'),
            ("compose.override.yaml", "QDRANT__SERVICE__API_KEY:"),
        ]
    ):
        files = {
            "docker-compose.yml": _KEYED_COMPOSE,
            over: f"services:\n  qdrant:\n    environment:\n      {env}\n",
        }
        found = _vdb(tmp_path / f"a{i}", files)
        assert [item for item, _ in found] == [f"docker-compose.yml+{over}#services.qdrant"]
    # Near-miss: an override that only adds ports keeps the key.
    files = {
        "docker-compose.yml": _KEYED_COMPOSE,
        "docker-compose.override.yml": "services:\n  qdrant:\n    ports: ['6333:6333']\n",
    }
    assert _vdb(tmp_path / "b", files) == []


def test_v3_override_replaces_mount_and_list_env(tmp_path: Path) -> None:
    base = """
    services:
      qdrant:
        image: qdrant/qdrant:v1.12.0
        volumes:
          - ./keyed.yaml:/qdrant/config/production.yaml
    """
    over = """
    services:
      qdrant:
        volumes:
          - ./empty.yaml:/qdrant/config/production.yaml
    """
    files = {
        "compose.yaml": base,
        "compose.override.yml": over,
        "keyed.yaml": _KEYED,
        "empty.yaml": "service: {}\n",
    }
    assert _vdb(tmp_path / "a", files)
    # Near-miss: a list-form override environment that sets a key.
    over = "services:\n  qdrant:\n    environment:\n      - QDRANT__SERVICE__API_KEY=" + _KEY + "\n"
    files = {
        "compose.yaml": _KEYED_COMPOSE.replace("Zq81-long-random-real-key", '""'),
        "compose.override.yml": over,
    }
    assert _vdb(tmp_path / "b", files) == []


# Review 2/3: the override is scanned alone unless it was really merged into a base.
def test_r2_r3_override_scanned_when_not_merged(tmp_path: Path) -> None:
    open_q = "services:\n  q:\n    image: qdrant/qdrant\n"
    cases = {
        "no-services": (
            {"compose.yaml": "name: app\n", "compose.override.yaml": open_q},
            "compose.override.yaml",
        ),
        "invalid": (
            {"docker-compose.yml": "services: [\n", "docker-compose.override.yml": open_q},
            "docker-compose.override.yml",
        ),
        "case": (
            {"Compose.yaml": _KEYED_COMPOSE, "compose.override.yml": open_q},
            "Compose.yaml+compose.override.yml",
        ),
    }
    for label, (files, item) in cases.items():
        found = _vdb(tmp_path / label, files)
        assert [i.partition("#")[0] for i, _ in found] == [item], label
    # Near-miss: a keyed base whose override only adds ports, base name in another case.
    files = {
        "Docker-Compose.yml": _KEYED_COMPOSE,
        "docker-compose.override.yml": "services:\n  qdrant:\n    ports: ['6333:6333']\n",
    }
    assert _vdb(tmp_path / "ok", files) == []


# Review 4: Compose !reset and !override in an override file drop what the base set.
def test_r4_reset_and_override_tags(tmp_path: Path) -> None:
    mounted = (
        "services:\n  qdrant:\n    image: qdrant/qdrant\n    volumes:\n"
        "      - ./keyed.yaml:/qdrant/config/production.yaml\n"
    )
    attacks = {
        "env-reset": (_KEYED_COMPOSE, "    environment: !reset {}\n"),
        "env-override": (_KEYED_COMPOSE, "    environment: !override\n      FOO: bar\n"),
        "entry-reset": (
            _KEYED_COMPOSE,
            "    environment:\n      QDRANT__SERVICE__API_KEY: !reset null\n",
        ),
        "volumes-reset": (mounted, "    volumes: !reset []\n"),
    }
    for label, (base, over) in attacks.items():
        files = {
            "compose.yaml": base,
            "compose.override.yaml": "services:\n  qdrant:\n" + over,
            "keyed.yaml": _KEYED,
        }
        assert _vdb(tmp_path / label, files), label
    # Near-miss: !override with a key of its own keeps the service closed.
    over = (
        "services:\n  qdrant:\n    environment: !override\n      QDRANT__SERVICE__API_KEY: "
        + _KEY
        + "\n"
    )
    assert (
        _vdb(tmp_path / "ok", {"compose.yaml": _KEYED_COMPOSE, "compose.override.yaml": over}) == []
    )


def test_v3_extends_blanks_key(tmp_path: Path) -> None:
    files = {
        "docker-compose.yml": """
        services:
          base:
            image: qdrant/qdrant:v1.12.0
            environment:
              QDRANT__SERVICE__API_KEY: Zq81-long-random-real-key
          open:
            extends: base
            environment:
              QDRANT__SERVICE__API_KEY: ""
          other:
            extends: {file: common/base.yml, service: q}
            environment:
              QDRANT__SERVICE__API_KEY: ""
          kept:
            extends: base
          loop1: {extends: loop2}
          loop2: {extends: loop1}
        """,
        "common/base.yml": _KEYED_COMPOSE.replace("qdrant:\n", "q:\n", 1),
    }
    items = {item for item, _ in _vdb(tmp_path, files)}
    assert items == {"docker-compose.yml#services.open", "docker-compose.yml#services.other"}


def test_v3_extends_file_outside_root_not_read(tmp_path: Path) -> None:
    # The same extends inside the root is followed; outside it is not read, which is reported.
    open_qdrant = "services:\n  qdrant:\n    image: qdrant/qdrant:v1.12.0\n"
    child = "services:\n  q:\n    extends: {file: ../../outside.yml, service: qdrant}\n"
    _tree(tmp_path, {"outside.yml": open_qdrant, "root/app/docker-compose.yml": child})
    found = scan_vector_dbs(tmp_path / "root")
    assert [(f.item, f.kind) for f in found] == [("app/docker-compose.yml#services.q", "unparsed")]
    found = scan_vector_dbs(tmp_path)  # now inside: the extended service is reported
    assert "root/app/docker-compose.yml#services.q" in [f.item for f in found]


# V9/V12: a quoted or flow-style services key on a file not named like compose.
def test_v9_v12_quoted_and_flow_services(tmp_path: Path) -> None:
    shapes = {
        "quoted.yml": '"services":\n  qdrant:\n    image: qdrant/qdrant:v1.12.0\n',
        "single.yml": "'services':\n  qdrant:\n    image: qdrant/qdrant:v1.12.0\n",
        "flow.yml": '{"services": {"qdrant": {"image": "qdrant/qdrant:v1.12.0"}}}\n',
        "pretty.yaml": '{\n  "services": {\n    "qdrant": {"image": "qdrant/qdrant:v1.12.0"}\n  }\n}\n',
    }
    for i, (name, body) in enumerate(shapes.items()):
        assert _vdb(tmp_path / f"a{i}", {name: body}), name
    # Near-misses: other YAML with an indented services key, and a keyed flow-style file.
    keyed = (
        '{"services": {"qdrant": {"image": "qdrant/qdrant:v1.12.0", '
        '"environment": {"QDRANT__SERVICE__API_KEY": "' + _KEY + '"}}}}\n'
    )
    files = {"helm.yaml": "spec:\n  services:\n    - name: x\n", "flow.yml": keyed}
    assert scan_vector_dbs(_tree(tmp_path / "b", files)) == []


# V11: a folder only named venv or node_modules is walked; real installs are not.
def test_v11_dependency_dirs_by_content(tmp_path: Path) -> None:
    open_qdrant = "services:\n  qdrant:\n    image: qdrant/qdrant:v1.12.0\n"
    files = {
        "venv/docker-compose.yml": open_qdrant,
        ".venv/compose.yml": open_qdrant,
        "node_modules/docker-compose.yml": open_qdrant,
        "node_modules/fake/compose.yaml": open_qdrant,
    }
    items = {item.partition("#")[0] for item, _ in _vdb(tmp_path / "a", files)}
    assert items == set(files)
    # Near-misses: a real virtualenv and an installed package are not read.
    files = {
        "venv/pyvenv.cfg": "home = /usr/bin\n",
        "venv/docker-compose.yml": open_qdrant,
        "node_modules/pkg/package.json": "{}\n",
        "node_modules/pkg/docker-compose.yml": open_qdrant,
        "node_modules/@scope/pkg/package.json": "{}\n",
        "node_modules/@scope/pkg/compose.yaml": open_qdrant,
    }
    assert _vdb(tmp_path / "b", files) == []


# W1: an untrusted-trigger workflow calling a local composite action that runs an agent.
_WF = """
on: issues
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./.github/actions/{name}
"""


def _action(*steps: str) -> str:
    return "runs:\n  using: composite\n  steps:\n" + "".join(f"    - uses: {s}\n" for s in steps)


def _agent_findings(root: Path) -> list[str]:
    return [f.item for f in scan_workflows(root) if f.kind == "agent_untrusted_input"]


def test_w1_local_composite_action(tmp_path: Path) -> None:
    files = {
        ".github/workflows/t.yml": _WF.format(name="outer"),
        ".github/actions/outer/action.yml": _action("./.github/actions/inner"),
        ".github/actions/inner/action.yaml": _action("anthropics/claude-code-action@v1"),
    }
    assert _agent_findings(_tree(tmp_path / "a", files)) == [".github/workflows/t.yml#triage"]
    # Near-misses: a composite action with no agent, a looping action.
    files = {
        ".github/workflows/t.yml": _WF.format(name="lint")
        + "      - uses: ./.github/actions/loop\n",
        ".github/actions/lint/action.yml": _action("actions/setup-node@v4"),
        ".github/actions/loop/action.yml": _action("./.github/actions/loop"),
    }
    assert _agent_findings(_tree(tmp_path / "b", files)) == []
    # A path out of the repo cannot be judged: reported as not checked (pass 3), never clean.
    files[".github/workflows/t.yml"] = _WF.format(name="lint") + "      - uses: ./../outside\n"
    _tree(tmp_path, {"outside/action.yml": _action("anthropics/claude-code-action@v1")})
    assert _agent_findings(_tree(tmp_path / "c", files)) == [".github/workflows/t.yml#triage"]


# Review: a chain deeper than the scan follows is reported as not checked, never clean.
def test_w1_deep_chain_reported_unchecked(tmp_path: Path) -> None:
    chain = "abcde"
    files = {".github/workflows/t.yml": _WF.format(name="a")}
    for here, nxt in zip(chain, chain[1:], strict=False):
        files[f".github/actions/{here}/action.yml"] = _action(f"./.github/actions/{nxt}")
    files[".github/actions/e/action.yml"] = _action("anthropics/claude-code-action@v1")
    found = [f for f in scan_workflows(_tree(tmp_path, files)) if f.kind == "agent_untrusted_input"]
    assert len(found) == 1 and "not checked" in found[0].detail


# Codex 2: a local action that cannot be read is not checked, never clean.
def test_c2_unreadable_local_action_unchecked(tmp_path: Path) -> None:
    for label, raw in (
        ("latin1", "runs:\n  using: composite\n# caf\xe9\n".encode("latin-1")),
        ("big", b"#" * (MAX_FILE_BYTES + 1)),
    ):
        root = _tree(tmp_path / label, {".github/workflows/t.yml": _WF.format(name="x")})
        (root / ".github/actions/x").mkdir(parents=True)
        (root / ".github/actions/x/action.yml").write_bytes(raw)
        found = [f for f in scan_workflows(root) if f.kind == "agent_untrusted_input"]
        assert len(found) == 1 and "not checked" in found[0].detail, label
    # Near-miss: no action file there at all (a typo GitHub fails on) stays clean.
    assert (
        _agent_findings(_tree(tmp_path / "none", {".github/workflows/t.yml": _WF.format(name="x")}))
        == []
    )


# Codex 3: an inner composite step with an author gate is gated, as a workflow step is.
def test_c3_inner_step_gate(tmp_path: Path) -> None:
    gated = (
        "runs:\n  using: composite\n  steps:\n"
        "    - if: github.actor == 'trusted-user'\n      uses: anthropics/claude-code-action@v1\n"
    )
    files = {".github/workflows/t.yml": _WF.format(name="g"), ".github/actions/g/action.yml": gated}
    assert _agent_findings(_tree(tmp_path / "a", files)) == []
    # Still reported: an ungated agent step after the gated one.
    files[".github/actions/g/action.yml"] = gated + "    - run: claude -p hi\n"
    assert _agent_findings(_tree(tmp_path / "b", files)) == [".github/workflows/t.yml#triage"]
