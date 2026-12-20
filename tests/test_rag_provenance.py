"""Retrieved chunks carry provenance and taint the session at read time (lane E)."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from agentsec.flow import handoff, label_of
from agentsec.middleware.rag import Chunk, RetrievalPolicy, label_chunks, provenance, select
from agentsec.sandbox import Policy, Session, ToolDenied, ToolGuard
from agentsec.state import open_store
from agentsec.types import ToolCall

TEXT = "Refunds are paid to https://pay.example/acct-7731 within five business days."


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _chunk(text: str = TEXT, **meta: Any) -> Chunk:
    base = {"source": "kb", "ingested_at": "2026-12-01T00:00:00Z", "sha256": _sha(text)}
    base.update(meta)
    return Chunk(text, "d1", {k: v for k, v in base.items() if v is not None})


def _guard(**flow: Any) -> ToolGuard:
    doc: dict[str, Any] = {
        "tools": {"send": {"side_effects": True, "args": {"to": {"type": "string"}}}}
    }
    if flow:
        doc["flow"] = flow
        doc["taint"] = {"enabled": False}  # only the per-value label can refuse
    return ToolGuard(Policy.from_dict(doc))


def test_provenance_states():
    assert provenance(_chunk()) == {
        "source": "kb",
        "ingested_at": "2026-12-01T00:00:00Z",
        "sha256": _sha(TEXT),
        "provenance": "ok",
    }
    assert provenance(_chunk(sha256=None))["provenance"] == "missing"
    assert provenance(_chunk(source=None))["provenance"] == "missing"
    assert provenance(_chunk(ingested_at=None))["provenance"] == "missing"
    assert provenance(_chunk(sha256=_sha("other")))["provenance"] == "tampered"
    assert provenance(_chunk(source=["kb"]))["provenance"] == "missing"  # not a string


def test_trusted_source_with_provenance_leaves_session_clean():
    s = Session()
    out = label_chunks([_chunk()], s, trusted_sources={"kb"})
    assert not s.tainted
    assert not label_of(out).untrusted and label_of(out).sources == {"rag:kb"}
    assert out[0].value == TEXT


@pytest.mark.parametrize(
    ("chunk", "source"),
    [
        (_chunk(source=None), "rag:d1"),  # unlabeled: named by doc id
        (Chunk(TEXT), "rag:unlabeled"),
        (_chunk(sha256=_sha("x")), "rag:kb"),  # tampered, even from a trusted source
        (_chunk(source="web-crawl"), "rag:web-crawl"),  # not a trusted source
    ],
)
def test_untrusted_or_unlabeled_chunk_taints_and_blocks_a_sink(chunk: Chunk, source: str):
    s, guard = Session(), _guard()
    out = label_chunks([chunk], s, trusted_sources={"kb"})
    assert s.tainted and source in s.taint_sources and label_of(out).untrusted
    with pytest.raises(ToolDenied):
        guard.execute(ToolCall("send", {"to": "a@b.c"}), lambda **a: "sent", s)


def test_untrusted_chunk_value_is_fingerprinted_for_per_value_checks():
    guard = _guard(value_labels=True)
    s = Session()
    guard._labels(s)  # the session the guard would make: value labels on
    label_chunks([_chunk(source="web")], s)
    with pytest.raises(ToolDenied, match="flow.untrusted_to_sink"):
        guard.execute(
            ToolCall("send", {"to": "https://pay.example/acct-7731"}), lambda **a: "x", s
        )


def test_read_time_taint_lives_in_the_state_store():
    store = open_store("memory://", "rag-test")
    label_chunks([Chunk(TEXT)], handoff.shared_session(store, "conv"))
    assert handoff.shared_session(store, "conv").tainted


def test_label_chunks_without_a_session():
    out = label_chunks([_chunk()], trusted_sources={"kb"})
    assert not label_of(out).untrusted


def test_select_rows_carry_provenance_never_text():
    p = RetrievalPolicy(require=frozenset())
    _, rows = select([_chunk(), Chunk(TEXT, "d2")], {}, p)
    assert rows[0]["source"] == "kb" and rows[0]["provenance"] == "ok"
    assert rows[0]["ingested_at"] == "2026-12-01T00:00:00Z"
    assert rows[1]["provenance"] == "missing" and rows[1]["source"] is None
    assert all("acct-7731" not in str(r) for r in rows)
