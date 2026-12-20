# Start here: coding-agent user

You use Claude Code (or a similar coding agent) on real repositories, and you want a prompt-injected agent kept away from your secrets and your shell.

## Three steps

1. **Install the hook.** `agentsec hook` is a Claude Code `PreToolUse` hook that applies a tool policy and taint tracking to the agent's shell, file, fetch and MCP tools. Setup and a ready policy: [SANDBOX.md](../SANDBOX.md) and [examples/claude-code.policy.yaml](../../examples/claude-code.policy.yaml).
2. **Check what the repo makes the agent load.** `agentsec scan-config` pins and checks the MCP servers, hooks and instruction files an agent reads from a repository; `agentsec scan-workflows` checks CI workflows that run an agent. [REFERENCE.md](../REFERENCE.md#scan-and-pin-agent-configuration)
3. **Move the policy out of the agent's reach** if you can: the hook reads the policy from your disk, so an agent with shell access can edit it. `agentsec hook-remote` asks a PDP instead ([PDP.md](../PDP.md)).

## Know the limits

The hook is a guardrail on tool calls, not a sandbox. Run the agent in a container or VM for real isolation. Start with `profile: monitor` to see what would be blocked.
