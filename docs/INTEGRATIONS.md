# Framework integrations

Every integration puts the same `ToolGuard` in front of the framework's tool calls. The guard applies the allowlist, argument checks, call limits, approval, taint and write-back checks, and writes the audit log. A refused call never runs, and the model gets a short refusal message in place of the tool's output. All examples share this guard:

```python
from agentsec.middleware import AuditLogger, FileSink
from agentsec.sandbox import Policy, Session, ToolGuard

policy = Policy.from_dict({
    "tools": {
        "search":     {"returns_untrusted": True, "args": {"query": {"type": "string"}}},
        "send_email": {"side_effects": True,      "args": {"to": {"type": "string"}, "body": {"type": "string"}}},
    }
})
guard = ToolGuard(policy, audit=AuditLogger(FileSink("audit.jsonl")))
session = Session()  # one per conversation: taint and limits live here
```

Use the policy tool names each section gives. Once `search` has run, the session is tainted, so `send_email` is refused for the rest of the conversation.

| Framework | Hook | Module |
|---|---|---|
| LangChain | wraps each tool | `agentsec.integrations.langchain` |
| LangGraph | `ToolNode(wrap_tool_call=…)` | `agentsec.integrations.langgraph` |
| OpenAI Agents SDK | wraps each `FunctionTool` | `agentsec.integrations.openai_agents` |
| CrewAI | before and after tool-call hooks | `agentsec.integrations.crewai` |
| Semantic Kernel | auto function invocation filter | `agentsec.integrations.semantic_kernel` |
| Amazon Bedrock Agents | action group Lambda decorator | `agentsec.integrations.bedrock_agents` |
| MCP | client and server wrappers | `agentsec.integrations.mcp` |

## LangGraph

```python
from langgraph.prebuilt import ToolNode
from agentsec.integrations.langgraph import GuardedToolCalls

hooks = GuardedToolCalls(guard, session)
tools_node = ToolNode([search, send_email], wrap_tool_call=hooks.wrap, awrap_tool_call=hooks.awrap)
```

Policy names are the tool names. The hook covers every tool the node runs, including tools with injected arguments (`InjectedState`, `InjectedToolCallId`). `ToolNode` adds those after the hook runs, so the policy only has to list what the model sends. A refused call comes back as a `ToolMessage` with `status="error"`. It needs langgraph-prebuilt 1.0 or later. On older versions, use `agentsec.integrations.langchain.guard_tools`.

A tool may answer with a `Command`, or a list of them. What the guard records of it depends on the tool's policy:

- **`returns_sensitive` or `returns_untrusted`:** the whole `Command`, other state in its `update` included. Let such a tool put only its own result there: a copy of the conversation counts as data the tool returned, and state the guard cannot read (a lock, a generator) or more than 100,000 values (embeddings) make it refuse later `public_sink` calls, and with `dataflow.dlp_results` or value labels `side_effects` calls too, for the rest of the session.
- **Any other tool:** only the `ToolMessage` that answers the call, which `dataflow.dlp_results` checks. So a hand-off tool may copy the conversation into its `Command`. Personal data or keys that such a tool puts in other messages or state are not recorded: mark it `returns_sensitive`.

## OpenAI Agents SDK

```python
from agents import Agent, function_tool
from agentsec.integrations.openai_agents import guard_tools

@function_tool
def search(query: str) -> str: ...

agent = Agent(name="support", tools=guard_tools([search, send_email], guard, session))
```

Policy names are the tool names. Only function tools can be guarded. Hosted tools such as web search, file search and computer use raise `TypeError`. Put MCP servers behind `agentsec.integrations.mcp` or the gateway.

## CrewAI

```python
from agentsec.integrations.crewai import CrewAIGuard

CrewAIGuard(guard, session).install()   # before kickoff
crew.kickoff()
```

Policy names are the CrewAI tool names. CrewAI's hooks apply to the whole process, so every crew in it shares `session`. Run one conversation per process, or call `CrewAIGuard.before` and `.after` from your own hooks. The model sees CrewAI's generic "blocked by hook" text, and the reason goes to the audit log.

CrewAI runs the tool itself, so two things depend on CrewAI behaviour this integration cannot check. A tool that raises is recorded for the write-back check only if CrewAI calls the after-hook for it. Pinned path arguments reach the tool only because CrewAI passes `ctx.tool_input` through as given. Where either matters, wrap the tools with `agentsec.integrations.langchain` instead.

## Semantic Kernel

```python
from agentsec.integrations.semantic_kernel import SemanticKernelGuard

SemanticKernelGuard(guard, session).install(kernel)
```

Policy names are SK's fully qualified names, `<plugin>-<function>` (for example `email-send_email`). The filter only sees calls the model makes through automatic function calling. Your own `kernel.invoke` calls are not filtered. The policy must declare every parameter the model may send.

## Amazon Bedrock Agents (action groups)

```python
from agentsec.integrations.bedrock_agents import guard_action_group

def load_session(event):
    ...  # return the Session for event["sessionId"] from a store every action group shares

@guard_action_group(guard, session_for=load_session)
def lambda_handler(event, context):
    ...  # your action group, unchanged
```

`session_for` is required. Action groups usually run in separate Lambdas and containers, so the session has to live in a store they all share, keyed by `sessionId`. Otherwise a web fetch in one action group would not taint a send in another.

Policy names:

- Function-details action groups: `"<actionGroup>.<function>"`, for example `"mail.send_email"`.
- OpenAPI action groups: `"<actionGroup>.<METHOD> <apiPath>"`, for example `"orders.POST /orders"`.

You can set your own with `name=lambda event: ...`. Arguments are the event's `parameters` plus its JSON `requestBody` properties, as the strings Bedrock sends, so declare them as `string`. A request body in any other media type is refused, because the guard cannot check it. A refused call returns `REPROMPT` (function details) or HTTP 403 (OpenAPI) with the reason, and your handler does not run.

Bedrock Guardrails (the managed content filter) runs inside AWS and has no hook for this toolkit. Use it alongside, not instead.

## Plugins

Third-party scanners, output validators, redactors, audit sinks, fuzz targets and approvers are installed as Python entry points. None of them load until config allows them by group and name:

```toml
# the plugin package's pyproject.toml
[project.entry-points."agentsec.scanners"]
acme = "acme_agentsec:AcmeScanner"
```

```yaml
# your agentsec config
plugins:
  allow:
    - agentsec.scanners:acme
    - agentsec.redactors:acme-accounts
```

```python
from agentsec import plugins
from agentsec.middleware import AgentMiddleware

mw = AgentMiddleware(scanner=..., output_guard=..., plugins=plugins.allow_list(config))
```

| Group | The object must provide | Used by |
|---|---|---|
| `agentsec.scanners` | `scan(text)`, returning an object with `flagged`, `score` and `signals`, and optionally `truncated` (true when only part of the text was read) | `AgentMiddleware.screen_input` (any flag or `truncated` blocks) |
| `agentsec.validators` | `name`, `check(text)` and `sanitize(text)`, as in `OutputValidator` | `AgentMiddleware.screen_output` |
| `agentsec.redactors` | `redact(text) -> str`, or a plain function | `AgentMiddleware.screen_output` |
| `agentsec.sinks`, `agentsec.targets`, `agentsec.approvers` | see the audit, fuzzer and approval docs | those components |

A class is instantiated with no arguments. Bare names such as `acme` are refused: without the group, a package could register the same name as an approver. Startup fails with `PluginError` when an allowed plugin is not installed, when two packages claim the same name in a group, or when the plugin fails to import. A scanner that raises stops the input. A redactor whose output keeps changing on recheck gets the response withheld.
