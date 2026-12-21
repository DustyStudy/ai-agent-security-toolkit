### Security

- `agentsec hook` and `agentsec hook-remote` exit 2 (block) on any failure from process start to
  the decision, `KeyboardInterrupt` and option errors included. They are dispatched before any
  other command module is imported, so a broken optional package (an `agentsec-fuzz` or
  `agentsec-scan` left over from another release) no longer makes the hook exit 1, which Claude
  Code treats as "no decision" and lets every tool call through (G-H1).
- The `agentsec` console script now starts in `_agentsec_entry`, outside the package, so a broken
  `agentsec/__init__.py` also makes `hook` and `hook-remote` exit 2 (G-H1).
- The optional fuzzer and agentsec-scan imports degrade on any `ImportError`, not only a missing
  module: other commands keep working, and `agentsec fuzz` says why the installed fuzzer did not
  load (G-H1).
- LiteLLM guardrail: a failure in its start-up warm-up or final-body gate install is an
  `AgentsecConfigError`, never a `ValueError`/`TypeError` (on those LiteLLM starts without the
  guardrail) (G-H1).
- LiteLLM guardrail: an explicit `agentsec_mode: enforce` with the monitor profile (from
  `agentsec_profile`, `$AGENTSEC_PROFILE` or a policy file's `profile: monitor`, team policies
  included) now refuses to load with `AgentsecConfigError`. Before, the monitor profile made the
  tool policy allow every call, so answers' tool calls were delivered under "enforce" (G-M4).
- `agentsec fuzz-adaptive` exits 2 when a guarded case errored or its reply was cut off: an
  unscored case could be a bypass, as `agentsec fuzz --max-asr` already treats it (G-L12).
