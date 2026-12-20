### Added
- `agentsec.flow.handoff`: `child(parent)` gives a sub-agent its own session that shares taint, write-back records and value labels with its parent both ways. `shared_session(store, conversation_id)` keeps taint in an `agentsec.state` store, so it survives restarts and is seen by every replica, Bedrock Lambda or A2A peer on the same conversation id.
- LangGraph: `GuardedToolCalls.child()` for a subgraph's `ToolNode`.
- CrewAI: `CrewAIGuard.scope(session)` binds a session per crew kickoff (a context variable), so concurrent crews no longer share one session.
- RAG: `middleware.rag.provenance(chunk)` and `label_chunks(chunks, session, trusted_sources=...)`. A chunk that is unlabeled, fails its stored hash check or comes from an untrusted source taints the session at read time.
- New page `docs/MULTI_AGENT.md`. (Note for lane H: link it from the docs index and docs/FLOW.md.)

### Changed
- `middleware.rag.select()` audit rows gain `source`, `ingested_at` and `provenance` (`ok` / `missing` / `tampered`).
- `CrewAIGuard.install()` now emits a `UserWarning` that CrewAI hooks are process-wide unless each kickoff runs inside `scope()`.

### Breaking (upgrade note)
- None.

### Deprecated
- None.

### Security
- A sub-agent that reads untrusted content can now taint the agent that later calls a side-effecting tool. Before, sub-agents with separate sessions never tainted their parent.
- Retrieved chunks are checked when they are read, not only at ingestion.
