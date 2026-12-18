"""Regression tests for vector-DB config scan and agent-workflow scan false negatives (Dec 18
review, lane C). Each attack shape has a benign near-miss that must stay clean."""

from __future__ import annotations

import textwrap
from pathlib import Path

from agentsec.configscan import scan_vector_dbs
from agentsec.workflowscan import scan_workflows


def _tree(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body), encoding="utf-8")
    return root


def _vdb(root: Path, files: dict[str, str]) -> list[tuple[str, str]]:
    return [(f.item, f.detail) for f in scan_vector_dbs(_tree(root, files)) if f.kind == "vectordb"]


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
    assert _vdb(tmp_path / "b", {"docker-compose.yml": compose, ".env": "KEY_PREFIX=Zq81-long\n"}) == []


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
        [("development", "development.yaml"), ("production", "production.yaml"), ("dev", "local.yaml")]
    ):
        compose = _QDRANT_RUNMODE.format(mode=mode, target=target)
        assert _vdb(tmp_path / f"b{i}", {"docker-compose.yml": compose, "keyed.yaml": _KEYED}) == []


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
_MILVUS_YAML = "common:\n  security:\n    authorizationEnabled: true\n    defaultRootPassword: Str0ngRootPw\n"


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
        files = {"docker-compose.yml": compose.format(key=key, value="false"), "milvus.yaml": _MILVUS_YAML}
        found = _vdb(tmp_path / f"a{i}", files)
        assert found and "overrides milvus.yaml" in found[0][1]
    # Near-miss: the environment agrees with milvus.yaml.
    files = {"docker-compose.yml": compose.format(key=_ENV_KEYS[0], value="true"), "milvus.yaml": _MILVUS_YAML}
    assert _vdb(tmp_path / "b", files) == []


_ENV_KEYS = ("COMMON_SECURITY_AUTHORIZATIONENABLED", "MILVUS_CONF_COMMON_SECURITY_AUTHORIZATIONENABLED")
