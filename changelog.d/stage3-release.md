## Security

- `agentsec serve`, `agentsec pdp serve` and the LiteLLM guardrail stop at start-up with exit 2 (LiteLLM: `AgentsecConfigError`) when the strict profile turns the classifier on, its extra is installed and the model still cannot be built. Before, the error ended the process with a traceback, and the LiteLLM guardrail built its checker outside the start-up error guard.
