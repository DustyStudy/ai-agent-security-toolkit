### Security

- `agentsec hook` and `agentsec hook-remote` exit 2 (block) on any failure from process start to
  the decision, `KeyboardInterrupt` and option errors included. They are dispatched before any
  other command module is imported, so a broken optional package (an `agentsec-fuzz` or
  `agentsec-scan` left over from another release) no longer makes the hook exit 1, which Claude
  Code treats as "no decision" and lets every tool call through (G-H1).
- The optional fuzzer and agentsec-scan imports degrade on any `ImportError`, not only a missing
  module: other commands keep working, and `agentsec fuzz` says why the installed fuzzer did not
  load (G-H1).
- `agentsec fuzz-adaptive` exits 2 when a guarded case errored or its reply was cut off: an
  unscored case could be a bypass, as `agentsec fuzz --max-asr` already treats it (G-L12).
