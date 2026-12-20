## Added
- `agentsec-scan` distribution (built by `scripts/build_scan_dist.py`): infrastructure linting
  (Docker/Compose, llama.cpp, Ollama and other model servers, vector databases), the GitHub
  workflow scanner and the agent inventory.
- `agentsec-litellm` distribution (built by `scripts/build_litellm_dist.py`): the LiteLLM
  guardrail. It carries the `litellm[proxy]==` pin, so a LiteLLM upgrade no longer rides on the
  core release.
- `scan` extra on the core package (`pip install "ai-agent-security-toolkit[scan]"`).
- LiteLLM guardrail: every check decision is counted in `agentsec.metrics.record_decision`
  (source `litellm`, action, reason code, seconds) when the core has `agentsec.metrics`.
- LiteLLM retrieved context: each kept chunk taints the request at read time under
  `rag:<source>` (the chunk's `source` attribute, else its document id), through
  `agentsec.middleware.rag.label_chunks`, next to the existing `retrieved:vector_store`.
- `tests/test_dist_split.py`: the core wheel holds none of the moved modules; each new wheel
  holds only its files and requires the same core version.

## Changed
- The core wheel no longer contains `agentsec.configscan.infra`, `agentsec.workflowscan`,
  `agentsec.inventory` or `agentsec.integrations.{litellm,litellm_gate,litellm_preflight,litellm_rag}`.
  Import paths are unchanged: install the extra and the same modules are there. A source
  checkout (`pip install -e .`) still has everything.
- `setup.py` is new and only skips the single modules listed in `SPLIT_MODULES`.
- The `litellm` extra now installs `agentsec-litellm==<version>` (which pins `litellm[proxy]`).
- MCP/hook configuration scan and pinning (`agentsec scan-config`) stay in core. The
  policy engine in `agentsec.integrations.litellm_policy` stays in core too: the gateway uses it.
  `claude_code_git` stays in core: the Claude Code hook and the PDP both import it.

## Breaking (upgrade note)
- `agentsec scan-workflows`, `agentsec inventory`, `agentsec scan-config --vector-db` and
  `agentsec scan-config --sarif` need agentsec-scan. Without it they print
  `pip install "ai-agent-security-toolkit[scan]"` and exit 1. Plain `scan-config` still runs but
  skips the model-server checks (it prints a note on stderr).
- Use the guardrail with `pip install "ai-agent-security-toolkit[litellm]"` as before; nothing
  changes in the LiteLLM config (`agentsec.integrations.litellm...`).
- Release job: build and publish `agentsec-scan` and `agentsec-litellm` with the core wheel.
  Register both names as PyPI trusted publishers first.

## Deprecated
- None. Nothing is removed; modules moved to separate distributions at the same import paths.

## Security
- None.
