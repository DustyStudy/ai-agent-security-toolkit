# Multi-agent flow: sub-agents, A2A handoffs and retrieved context

agentsec's taint rule ("once the agent read untrusted content, side-effecting tools are denied
or sent for approval") lives in a `Session`. With one agent and one session that is all there
is to it. With several agents it holds only if every agent that read something can taint the
agent that later acts. This page shows how.

## Sub-agents in one process: `handoff.child`

```python
from agentsec.flow.handoff import child

parent = Session()
researcher = child(parent)  # give this to the sub-agent's guarded tools
```

A child session has its own call counters, limits and plan. It shares with its parent, both
ways:

- session taint: what the child reads taints the parent, and a child spawned from a tainted
  parent starts tainted;
- write-back records (`returns_sensitive` results, DLP hits);
- per-value labels (`flow.value_labels`), so a URL the researcher read and the parent copies
  into `send_email` is refused as `flow.untrusted_to_sink`.

Children of children share the same record. Taint is never cleared through a child.

### LangGraph

```python
hooks = GuardedToolCalls(guard, session)
main_node = ToolNode(main_tools, wrap_tool_call=hooks.wrap, awrap_tool_call=hooks.awrap)
sub = hooks.child()  # the subgraph's ToolNode
sub_node = ToolNode(sub_tools, wrap_tool_call=sub.wrap, awrap_tool_call=sub.awrap)
```

### OpenAI Agents SDK

Guard the handoff target's (or `agent.as_tool()` sub-agent's) tools with a child session:

```python
session = Session()
researcher = Agent(name="researcher", tools=guard_tools([fetch], guard, child(session)))
triage = Agent(
    name="triage", tools=guard_tools([send_email], guard, session), handoffs=[researcher]
)
```

### CrewAI

CrewAI's tool hooks are process-wide. Run each kickoff inside `CrewAIGuard.scope()`, which
binds a session to the current context (a `contextvars.ContextVar`):

```python
crew_guard = CrewAIGuard(guard)
crew_guard.install()  # warns: hooks are process-wide
with crew_guard.scope(Session()):
    crew.kickoff()
```

The manager and every coworker it delegates to share that crew's session, so a coworker that
reads a web page blocks the manager's later sink call. Concurrent crews in different threads
(started with a copied context) or asyncio tasks stay apart.

Known limit: a hook that CrewAI runs in a thread it started without copying the context
(plain `threading.Thread`) sees no scope and falls back to the guard's one shared session.
That fails toward over-tainting (crews share taint), never toward losing it. If you run crews
with `async_execution` tasks, check that your CrewAI version propagates the context, or run
one crew per process.

## Across processes, replicas and A2A: `handoff.shared_session`

```python
from agentsec.flow.handoff import shared_session
from agentsec.state import open_store

store = open_store("redis://cache:6379/0", "flow")  # or sqlite:///…, memory:// for tests
session = shared_session(store, conversation_id, ttl=86400)
```

The taint lives in the state store under `agentsec:flow:taint:<conversation_id>`. A restart,
another replica, a Bedrock action-group Lambda or a remote agent called over A2A that opens the
same id on the same store sees it, and `child(session)` children write to it too.

**The conversation id must come from the server side**: derived from the authenticated caller,
or an id your server issued and stored itself. Never take it from client input (a request
field, a header, or an A2A message the peer controls). A client that can pick the id can pick
a fresh one, get a fresh, untainted session, and escape the taint rule. For A2A, the callee
maps the authenticated calling agent and its server-issued conversation to the id. It does not
trust an id named in the message body.

Only taint and its source names are shared through the store. Call counters, write-back
fingerprints and value labels stay in the process. The source list is updated read-modify-write,
so two replicas tainting one conversation at once may drop a source name from the message.
The taint itself is never lost.

## Retrieved context (RAG and agent memory)

`corpus scan` checks documents when they are ingested. `agentsec.middleware.rag` checks them
again when they are read:

```python
from agentsec.middleware.rag import Chunk, label_chunks

chunks = [Chunk(hit.text, hit.id, hit.metadata) for hit in results]
labeled = label_chunks(chunks, session, trusted_sources={"policy-handbook"})
```

Each chunk is labeled `rag:<source>`. It is trusted only when all of these hold:

- its metadata carries `source`, `ingested_at` and `sha256` (strings, written at ingestion);
- the SHA-256 of its text, computed now, matches the stored `sha256`;
- its `source` is in `trusted_sources`.

The metadata is not keyed: anyone who can write a document's metadata can claim any `source`
and recompute `sha256`. So never take `source` from the document itself. Set it from the
store or collection your retriever queried (for example `{**hit.metadata, "source": "policy-handbook"}`
only for hits from the handbook collection), and keep untrusted writers out of trusted collections.

Any other chunk (unlabeled, tampered with, or from an untrusted source) taints the session as it
is read, and is fingerprinted in the session's value labels when the policy turns them on.
`select()` audit rows now carry `source`, `ingested_at` and `provenance` (`ok`, `missing` or
`tampered`) next to the document id and hash, never the text.
