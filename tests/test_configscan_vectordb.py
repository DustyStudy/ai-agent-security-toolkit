"""``scan-config --vector-db``: vector databases deployed with authentication off (RAG §7)."""

from __future__ import annotations

import json
from pathlib import Path

from agentsec.cli import main
from agentsec.configscan import scan_vector_dbs

OPEN_COMPOSE = """
x-common: &common
  restart: always
services:
  qdrant:
    <<: *common
    image: qdrant/qdrant:v1.15.0
    ports: ["6333:6333"]
  weaviate:
    image: cr.weaviate.io/semitechnologies/weaviate:1.32.0
    environment:
      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: 'true'
  milvus:
    image: milvusdb/milvus:v2.6.0
  chroma:
    image: chromadb/chroma:1.0.15
    environment:
      - CHROMA_SERVER_AUTHN_PROVIDER=chromadb.auth.token_authn.TokenAuthenticationServerProvider
      - CHROMA_ALLOW_RESET=TRUE
  app:
    image: python:3.12
"""

CLOSED_COMPOSE = """
services:
  qdrant:
    image: qdrant/qdrant
    env_file: [qdrant.env]
  weaviate:
    image: semitechnologies/weaviate
    environment:
      AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED: "false"
      AUTHENTICATION_APIKEY_ENABLED: "true"
  milvus:
    image: milvusdb/milvus:v2.6.0
    volumes: ["./milvus.yaml:/milvus/configs/milvus.yaml"]
  legacy-chroma:
    image: chromadb/chroma:0.5.23
    environment:
      CHROMA_SERVER_AUTHN_PROVIDER: chromadb.auth.token_authn.TokenAuthenticationServerProvider
"""


def _by_item(findings) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in findings:
        assert f.kind == "vectordb", f
        out.setdefault(f.item, []).append(f.detail)
    return out


def test_open_deployments_are_flagged(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text(OPEN_COMPOSE, encoding="utf-8")
    found = _by_item(scan_vector_dbs(tmp_path))
    assert set(found) == {
        "docker-compose.yml#services.qdrant",
        "docker-compose.yml#services.weaviate",
        "docker-compose.yml#services.milvus",
        "docker-compose.yml#services.chroma",
    }
    assert "QDRANT__SERVICE__API_KEY" in found["docker-compose.yml#services.qdrant"][0]
    chroma = " ".join(found["docker-compose.yml#services.chroma"])
    # Chroma 1.x ignores the old auth provider setting: still no authentication.
    assert "no built-in authentication" in chroma and "ALLOW_RESET" in chroma


def test_unset_weaviate_anonymous_access_defaults_to_open(tmp_path: Path) -> None:
    compose = "services:\n  w:\n    image: semitechnologies/weaviate:1.30.0\n"
    (tmp_path / "compose.yaml").write_text(compose, encoding="utf-8")
    assert list(_by_item(scan_vector_dbs(tmp_path))) == ["compose.yaml#services.w"]


def test_closed_deployments_pass(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text(CLOSED_COMPOSE, encoding="utf-8")
    (tmp_path / "qdrant.env").write_text("QDRANT__SERVICE__API_KEY=" + "q" * 32, encoding="utf-8")
    milvus = "common:\n  security:\n    authorizationEnabled: true\n    defaultRootPassword: x\n"
    (tmp_path / "milvus.yaml").write_text(milvus, encoding="utf-8")
    assert scan_vector_dbs(tmp_path) == []


def test_example_keys_and_config_files(tmp_path: Path) -> None:
    compose = (
        "services:\n  q:\n    image: qdrant/qdrant\n    environment:\n"
        "      QDRANT__SERVICE__API_KEY: my-admin-key\n"
    )
    (tmp_path / "docker-compose.prod.yml").write_text(compose, encoding="utf-8")
    (tmp_path / "weaviate.env").write_text(
        "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true\n"
        "AUTHENTICATION_APIKEY_ALLOWED_KEYS=user-a-key,user-b-key\n",
        encoding="utf-8",
    )
    (tmp_path / "milvus.yaml").write_text("common:\n  security:\n    authorizationEnabled: false\n")
    (tmp_path / "user.yaml").write_text("common:\n  security:\n    authorizationEnabled: true\n")
    (tmp_path / "config.yaml").write_text(
        "service:\n  http_port: 6333\nstorage:\n  storage_path: ./storage\n", encoding="utf-8"
    )
    (tmp_path / "unrelated.yaml").write_text("service: [1, 2]\n", encoding="utf-8")
    found = _by_item(scan_vector_dbs(tmp_path))
    assert "example key" in found["docker-compose.prod.yml#services.q"][0]
    assert len(found["weaviate.env"]) == 2
    assert "authorizationEnabled is false" in found["milvus.yaml"][0]
    assert "default password Milvus" in found["user.yaml"][0]
    assert "no service.api_key" in found["config.yaml"][0]
    assert "unrelated.yaml" not in found


def test_broken_compose_is_unparsed_not_skipped(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text("services: [\n", encoding="utf-8")
    (f,) = scan_vector_dbs(tmp_path)
    assert f.kind == "unparsed"
    # Valid YAML with a recursive alias (Codex pass 1): never a crash; the volumes are not
    # walked, so Milvus counts as having no config mounted.
    loop = "services:\n  m:\n    image: milvusdb/milvus\n    volumes: &v [*v]\n"
    (tmp_path / "docker-compose.yml").write_text(loop, encoding="utf-8")
    (f,) = scan_vector_dbs(tmp_path)
    assert f.kind == "vectordb" and "no milvus.yaml mounted" in f.detail


def _qdrant_key(tmp_path: Path, value: str, project_env: str | None = None) -> bool:
    """Whether a Qdrant service with this API key value is reported."""
    compose = f"services:\n  q:\n    image: qdrant/qdrant\n    environment:\n      QDRANT__SERVICE__API_KEY: '{value}'\n"
    (tmp_path / "compose.yaml").write_text(compose, encoding="utf-8")
    env = tmp_path / ".env"
    if project_env is None:
        env.unlink(missing_ok=True)
    else:
        env.write_text(project_env, encoding="utf-8")
    return any("compose.yaml" in f.item for f in scan_vector_dbs(tmp_path / "compose.yaml"))


def test_compose_interpolation(tmp_path: Path) -> None:
    # Codex pass 1: ${VAR} unset where Compose reads it may be empty at deploy time.
    assert _qdrant_key(tmp_path, "${QDRANT_KEY}")
    assert _qdrant_key(tmp_path, "$QDRANT_KEY")
    assert _qdrant_key(tmp_path, "${QDRANT_KEY:-}")
    assert not _qdrant_key(tmp_path, "${QDRANT_KEY}", "QDRANT_KEY=" + "z" * 32 + "\n")
    assert not _qdrant_key(tmp_path, "${QDRANT_KEY:?set the Qdrant key}")
    assert not _qdrant_key(tmp_path, "${QDRANT_KEY:-" + "d" * 32 + "}")
    assert _qdrant_key(tmp_path, "${QDRANT_KEY:-}", "QDRANT_KEY=\n")


def test_mounted_qdrant_config_and_env_variants(tmp_path: Path) -> None:
    # Pass-1 review: a mounted config may hold the key; .env.local is an env file too.
    compose = (
        "services:\n  q:\n    image: qdrant/qdrant\n"
        "    volumes: ['./qdrant.yaml:/qdrant/config/production.yaml']\n"
    )
    (tmp_path / "compose.yaml").write_text(compose, encoding="utf-8")
    (tmp_path / "qdrant.yaml").write_text("service:\n  api_key: " + "w" * 32 + "\n")
    (tmp_path / ".env.local").write_text(
        "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true\n", encoding="utf-8"
    )
    assert {f.item for f in scan_vector_dbs(tmp_path)} == {".env.local"}


QDRANT_MOUNT = (
    "services:\n  q:\n    image: qdrant/qdrant\n"
    "    volumes: ['./conf/production.yaml:/qdrant/config/production.yaml']\n"
)


def test_mounted_config_must_turn_auth_on(tmp_path: Path) -> None:
    # Pass-2 review: a mounted config that only tunes storage left Qdrant and Milvus open.
    (tmp_path / "conf").mkdir()
    conf = tmp_path / "conf" / "production.yaml"
    conf.write_text("log_level: INFO\nstorage:\n  storage_path: /s\n", encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text(QDRANT_MOUNT, encoding="utf-8")
    found = scan_vector_dbs(tmp_path / "docker-compose.yml")
    assert len(found) == 1 and "sets no service.api_key" in found[0].detail
    conf.write_text("service:\n  api_key: " + "w" * 32 + "\n", encoding="utf-8")
    assert scan_vector_dbs(tmp_path / "docker-compose.yml") == []
    # Mounted from outside the folder: cannot be checked, so reported.
    outside = QDRANT_MOUNT.replace("./conf/production.yaml", "/srv/elsewhere/q.yaml")
    (tmp_path / "docker-compose.yml").write_text(outside, encoding="utf-8")
    (f,) = scan_vector_dbs(tmp_path / "docker-compose.yml")
    assert "could not be read here" in f.detail
    milvus = (
        "services:\n  m:\n    image: milvusdb/milvus\n"
        "    volumes: ['./milvus.yaml:/milvus/configs/milvus.yaml']\n"
    )
    (tmp_path / "docker-compose.yml").write_text(milvus, encoding="utf-8")
    (tmp_path / "milvus.yaml").write_text("etcd:\n  endpoints: [etcd:2379]\n", encoding="utf-8")
    (f,) = scan_vector_dbs(tmp_path / "docker-compose.yml")
    assert "authorizationEnabled" in f.detail


def test_compose_named_otherwise_and_interpolated_image(tmp_path: Path) -> None:
    # Pass-2 review: docker-compose-dev.yml, a stack file and ${IMAGE:-...} were not read.
    for name in ("docker-compose-dev.yml", "docker-stack.yml", "qdrant-compose.yml"):
        (tmp_path / name).write_text("services:\n  q:\n    image: qdrant/qdrant\n")
    image = "services:\n  q:\n    image: ${QDRANT_IMAGE:-qdrant/qdrant:v1.12.0}\n"
    (tmp_path / "deploy.yaml").write_text(image, encoding="utf-8")
    found = {f.item.partition("#")[0] for f in scan_vector_dbs(tmp_path)}
    assert found == {
        "docker-compose-dev.yml",
        "docker-stack.yml",
        "qdrant-compose.yml",
        "deploy.yaml",
    }


def test_env_inline_comments(tmp_path: Path) -> None:
    # Pass-2 review: "KEY= # set me" is empty to Compose, and "true # dev only" is true.
    assert _qdrant_key(tmp_path, "${QDRANT_KEY}", "QDRANT_KEY= # set me before deploying\n")
    assert not _qdrant_key(tmp_path, "${QDRANT_KEY}", "QDRANT_KEY='" + "k#" * 16 + "'\n")
    (tmp_path / ".env").write_text("AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true # dev only\n")
    assert [f.item for f in scan_vector_dbs(tmp_path / ".env")] == [".env"]


def test_qdrant_config_without_storage(tmp_path: Path) -> None:
    (tmp_path / "qdrant").mkdir()
    (tmp_path / "qdrant" / "production.yaml").write_text("service:\n  http_port: 6333\n")
    (tmp_path / "grpc.yaml").write_text("service:\n  grpc_port: 6334\n")
    (tmp_path / "web.yaml").write_text("service:\n  http_port: 8080\n")  # not Qdrant's
    found = {f.item for f in scan_vector_dbs(tmp_path)}
    assert found == {"qdrant/production.yaml", "grpc.yaml"}


def test_only_config_paths_the_server_reads(tmp_path: Path) -> None:
    # Pass-3 review: a key in a file Qdrant never reads passed; a mounted folder did not.
    keyed = "service:\n  api_key: " + "w" * 32 + "\n"
    (tmp_path / "notes.yaml").write_text(keyed, encoding="utf-8")
    compose = tmp_path / "compose.yaml"
    for target in ("/qdrant/config/notes-unused.yaml", "/qdrant/config/development.yaml"):
        compose.write_text(
            QDRANT_MOUNT.replace("./conf/production.yaml", "./notes.yaml").replace(
                "/qdrant/config/production.yaml", target
            ),
            encoding="utf-8",
        )
        (f,) = scan_vector_dbs(compose)
        assert "no QDRANT__SERVICE__API_KEY" in f.detail
    # RUN_MODE=development makes development.yaml the one read.
    dev = compose.read_text(encoding="utf-8") + "    environment: [RUN_MODE=development]\n"
    compose.write_text(dev, encoding="utf-8")
    assert scan_vector_dbs(compose) == []
    (tmp_path / "qconf").mkdir()
    folder = "services:\n  q:\n    image: qdrant/qdrant\n    volumes: ['./qconf:/qdrant/config/']\n"
    compose.write_text(folder, encoding="utf-8")
    (f,) = scan_vector_dbs(compose)
    assert "sets no service.api_key" in f.detail
    (tmp_path / "qconf" / "production.yaml").write_text(keyed, encoding="utf-8")
    assert scan_vector_dbs(compose) == []
    milvus = (
        "services:\n  m:\n    image: milvusdb/milvus\n    volumes: ['./m.yaml:/tmp/milvus.yaml']\n"
    )
    compose.write_text(milvus, encoding="utf-8")
    (tmp_path / "m.yaml").write_text(
        "common:\n  security:\n    authorizationEnabled: true\n    defaultRootPassword: "
        + "p" * 20
        + "\n",
        encoding="utf-8",
    )
    (f,) = scan_vector_dbs(compose)
    assert "no milvus.yaml mounted" in f.detail


def test_tags_documents_and_alias_bombs(tmp_path: Path) -> None:
    # Pass-3 review: valid YAML must not block as unparsed, and aliases must not expand.
    (tmp_path / "compose.override.yaml").write_text(
        "services:\n  q:\n    image: qdrant/qdrant\n    ports: !reset []\n", encoding="utf-8"
    )
    (tmp_path / "serverless.yml").write_text("service: x\nrole: !Ref Role\n", encoding="utf-8")
    (tmp_path / "app.yaml").write_text("services: {}\n---\nkind: Service\n", encoding="utf-8")
    lol = "x: &l0 [a, a, a, a, a, a, a, a, a, a]\n"
    for i in range(1, 12):
        lol += f"l{i}: &l{i} [" + ", ".join([f"*l{i - 1}"] * 10) + "]\n"
    bomb = lol + "services:\n  q:\n    image: qdrant/qdrant\n    environment: [*l11]\n"
    (tmp_path / "docker-compose.yml").write_text(bomb, encoding="utf-8")
    found = {(f.item.partition("#")[0], f.kind) for f in scan_vector_dbs(tmp_path)}
    # Compose merges the override into the base file: one effective service.
    assert found == {("docker-compose.yml+compose.override.yaml", "vectordb")}


def test_cli_flag_is_opt_in_and_blocks(tmp_path: Path, capsys) -> None:
    (tmp_path / "docker-compose.yml").write_text(OPEN_COMPOSE, encoding="utf-8")
    assert main(["scan-config", str(tmp_path), "--json"]) == 0  # off by default
    capsys.readouterr()
    assert main(["scan-config", str(tmp_path), "--vector-db", "--json"]) == 1
    kinds = {f["kind"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert kinds == {"vectordb"}
    pins = tmp_path / "pins.json"
    args = ["scan-config", str(tmp_path), "--vector-db", "--pins", str(pins), "--update-pins"]
    assert main(args) == 1 and not pins.exists()
