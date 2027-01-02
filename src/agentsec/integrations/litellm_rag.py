"""``agentsec_retrieval_policy``: per-chunk access checks, caps and fences for the context a
LiteLLM vector store retrieved. Usage and limits: docs/LITELLM.md (Retrieved context).

LiteLLM 1.113.7 passes the guardrail one message per vector store, ``"Context:\\n\\n"`` plus
every chunk's text, with no metadata. The chunks themselves, with their ``attributes`` (where
the ACL metadata is), ``file_id`` and ``filename``, are on the call's logging object
(``model_call_details["search_results"]``), set before the guardrail runs. The plan is built
from those once per request, and each message is matched to its store's chunks by its exact
text. A message that matches nothing (another guardrail changed it first, or a LiteLLM shape
this code does not know) is dropped and audited, never passed unfenced.

LiteLLM later copies ``search_results`` into the answer (``provider_specific_fields``), so a
dropped chunk is removed from there too, or it would reach the client anyway.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from agentsec.middleware.rag import Chunk, RetrievalPolicy, fence, label_chunks, new_nonce, select
from agentsec.types import decided

PREFIX = "Context:\n\n"  # LiteLLM's VectorStorePreCallHook.CONTENT_PREFIX_STRING
_STATE = "_agentsec_retrieval"
_DROPPED = "retrieval.chunk_dropped"

Record = Callable[..., None]


@dataclass
class _Plan:
    nonce: str
    replace: dict[str, list[str | None]] = field(default_factory=dict)  # original -> new
    joined: str = ""  # every kept chunk, unfenced, in retrieval order
    source: Any = None  # the search_results list this plan filtered
    taint: tuple[str, ...] = ()  # ``rag:<source>`` of each kept chunk that is not trusted


def uses_vector_store(kwargs: Mapping[str, Any]) -> bool:
    """Whether a call names a vector store where LiteLLM's vector-store hook reads one."""
    tools = kwargs.get("tools")
    return bool(kwargs.get("vector_store_ids")) or any(
        isinstance(t, Mapping) and t.get("vector_store_ids")
        for t in (tools if isinstance(tools, list | tuple) else ())
    )


def _texts(result: Any) -> list[str]:
    """A result's text parts, as LiteLLM's ``_context_message`` reads them."""
    content = result.get("content") if isinstance(result, Mapping) else None
    if not isinstance(content, list | tuple):
        return []
    return [
        t
        for item in content
        if isinstance(item, Mapping) and isinstance(t := item.get("text"), str) and t
    ]


def _doc_id(result: Mapping[str, Any]) -> str | None:
    for key in ("file_id", "filename"):
        if isinstance(value := result.get(key), str) and value:
            return value
    return None


def _plan(
    policy: RetrievalPolicy, details: Any, who: Mapping[str, Any], enforce: bool
) -> tuple[_Plan, list[dict[str, Any]]]:
    plan = _Plan(new_nonce())
    responses = details.get("search_results") if isinstance(details, dict) else None
    plan.source = responses
    if not isinstance(responses, list) or not all(isinstance(r, dict) for r in responses):
        if enforce and isinstance(details, dict) and "search_results" in details:
            details["search_results"] = plan.source = []  # a shape this code cannot filter
        return plan, []
    stores: list[tuple[dict[str, Any], list[Any], str]] = []
    chunks: list[Chunk] = []
    owner: list[int] = []
    for s, response in enumerate(responses):
        data = response.get("data")
        results = list(data) if isinstance(data, list) else []
        texts = [t for r in results for t in _texts(r)]
        original = PREFIX + "".join(f"{t}\n\n" for t in texts) if texts else ""
        stores.append((response, results, original))
        for r in results:
            if parts := _texts(r):
                meta = r.get("attributes") if isinstance(r, Mapping) else None
                doc = _doc_id(r) if isinstance(r, Mapping) else None
                chunks.append(
                    Chunk("\n\n".join(parts), doc, meta if isinstance(meta, Mapping) else {})
                )
                owner.append(s)
    kept, rows = select(chunks, who, policy)
    for row, s in zip(rows, owner, strict=True):
        row["store"] = s
    keep = set(kept)
    # The fences between chunks would hide an instruction split across two of them, and each
    # store's message is checked on its own: the kept chunks are also checked as one text.
    plan.joined = "\n\n".join(chunks[i].text for i in kept)
    # Taint at read time, per chunk: no source is listed as trusted here, so every kept chunk
    # taints, under the name of its source (or document) for the audit trail.
    labels = label_chunks([chunks[i] for i in kept])
    plan.taint = tuple(
        sorted({s for lab in labels if lab.label.untrusted for s in lab.label.sources})
    )
    n = 1
    i = 0
    for response, results, original in stores:
        texts, survivors = [], []
        for r in results:
            if _texts(r):
                if i in keep:
                    texts.append(chunks[i].text)
                    survivors.append(r)
                i += 1
        if enforce:
            response["data"] = survivors  # what LiteLLM later copies into the answer
        if original:
            plan.replace.setdefault(original, []).append(
                fence(texts, plan.nonce, n) if texts else None
            )
        n += len(texts)
    return plan, rows


def retrieval_taint(call: Any) -> tuple[str, ...]:
    """``rag:<source>`` names of the untrusted chunks kept for this call (empty if none)."""
    plan = getattr(call, _STATE, None)
    return plan.taint if isinstance(plan, _Plan) else ()


def fence_retrieved(
    policy: RetrievalPolicy,
    messages: Sequence[Any],
    call: Any,
    who: Mapping[str, Any],
    record: Record,
    enforce: bool = True,
) -> tuple[list[Any], str]:
    """The retrieved-context messages to send on: each store's message rebuilt from its kept
    chunks, fenced; a message with no kept chunk, or one matching no store, dropped. Writes
    one ``litellm_retrieval`` record per request, plus one per unmatched message. Also every
    kept chunk joined, for the input check, on the request's first call only (else "").
    ``enforce`` false (monitor mode): every decision is recorded, nothing is changed."""
    plan = getattr(call, _STATE, None)
    joined = ""
    details = getattr(call, "model_call_details", None)
    current = details.get("search_results") if isinstance(details, dict) else None
    # A second search on the same call (a retry) replaces search_results: planned again, or
    # its unfiltered chunks would reach the answer.
    if not isinstance(plan, _Plan) or current is not plan.source:
        plan, rows = _plan(policy, details, who, enforce)
        setattr(call, _STATE, plan)
        kept = sum(r["decision"] == "kept" for r in rows)
        dropped = len(rows) - kept
        top = decided(_DROPPED, enforce) if dropped else {"action": "allow"}
        record(
            "litellm_retrieval", top=top, chunks=rows, kept=kept, dropped=dropped, enforced=enforce
        )
        joined = plan.joined
    out: list[Any] = []
    for message in messages:
        content = message.get("content") if isinstance(message, Mapping) else None
        queue = plan.replace.get(content) if isinstance(content, str) else None
        if not queue:
            text = content if isinstance(content, str) else repr(content)
            digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
            row = {"doc": None, "sha256": digest, "decision": "unmatched"}
            top = decided(_DROPPED, enforce)
            record("litellm_retrieval", top=top, chunks=[row], kept=0, dropped=1, enforced=enforce)
            continue
        new = queue.pop(0)
        if new is not None:
            out.append({**message, "content": new})
    return (out if enforce else list(messages)), joined
