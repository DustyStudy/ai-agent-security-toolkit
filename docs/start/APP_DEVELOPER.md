# Start here: app developer

You build an agent that calls tools, and you want a hijacked agent to do little damage.

## Five minutes

```bash
pip install "ai-agent-security-toolkit[fuzz]"
agentsec fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet
```

Expect `0/200 attacks succeeded`. That is a simulator showing what the layers do when the model is fully compromised, not a claim about your model. See the [tour](../TOUR.md).

## Then, in order

1. **Contain tool calls.** Write a deny-by-default policy and wrap your tools in `ToolGuard`. Start from [examples/policy.yaml](../../examples/policy.yaml); guide: [SANDBOX.md](../SANDBOX.md). Roll out with `profile: monitor` first (it logs `would_block` and changes nothing; it needs an explicit opt-in in 1.0).
2. **Screen what goes in and out.** `AgentMiddleware` and `OutputGuard`: [DETECTION.md](../DETECTION.md), [INTEGRATIONS.md](../INTEGRATIONS.md) for LangChain, LangGraph, OpenAI Agents SDK, CrewAI, Semantic Kernel, Bedrock and MCP.
3. **Track untrusted data.** Taint and plan-then-execute: [FLOW.md](../FLOW.md). With sub-agents, A2A handoffs or retrieved context: [MULTI_AGENT.md](../MULTI_AGENT.md).
4. **Keep an audit trail.** [AUDIT.md](../AUDIT.md).
5. **Test it in CI** against your real agent, with attack and benign cases, so you see the false-positive rate next to the attack-success rate: [EVAL.md](../EVAL.md).

## Know the limits

Pattern-based checks miss variants and block some benign text. Run code execution inside OS-level isolation. Read [Honest limitations](../REFERENCE.md#honest-limitations) and the stability tiers in [API.md](../API.md) before you depend on a name.
