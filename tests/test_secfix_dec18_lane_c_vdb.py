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
