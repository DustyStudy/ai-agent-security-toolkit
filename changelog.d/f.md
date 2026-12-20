## Added
- The TypeScript, Java and Go SDK credential verifiers take a keyset and pick the key by the token's `kid` (`verifyCredential(token, [keys], ...)`, `Credentials.verify(token, List<PublicKey>, ...)`, `VerifyCredentialKeys`, plus `kidFor`/`KidFor`), so verification keeps working through a key rotation. An unknown `kid` is refused; a token without one is tried against every key, as the Python verifier does. Single-key calls are unchanged.
- `agentsec.policy_checks` plugins now run in `ToolGuard` after the built-in checks. `None` is no opinion, a deny from any plugin wins, a plugin cannot turn a built-in deny into an allow, and a plugin that raises (or returns anything but a `Decision`/`None`) denies the call. Load them with `ToolGuard.from_config(policy, config)` (`plugins.allow: ["agentsec.policy_checks:<name>"]`) or pass `policy_checks={name: plugin}`.
- `agentsec.targets` plugins load through the fuzzer target spec `plugin:<name>` (an installed entry point; the spec itself is the allow-list).
- `agentsec.metrics`: dependency-free Prometheus text metrics (`agentsec_decisions_total{surface,action,reason_code}`, `agentsec_decision_seconds{surface}`) with bounded labels. `ToolGuard` records every decision (surface `toolguard`). The PDP and the LiteLLM guardrail call `metrics.record_decision(...)` and serve `metrics.render()`.
- `OtelSink(meter=...)` adds an `agentsec.decisions` counter (attributes `agentsec.action`, `agentsec.reason_code`) next to the existing spans.
- TypeScript PDP SDK builds to JavaScript with type declarations (`dist/`); npm, Maven Central and Go publish workflows (release tag or manual dispatch only; nothing is published by CI on push).
- `examples/deploy/`: Envoy/Istio ext_authz, Splunk and Sentinel ingestion examples; `docs/evidence/siem/` holds the CEF/OCSF ingestion run against a real SIEM in Docker.

## Changed
- `ToolGuard` takes an optional `policy_checks` argument; `ToolGuard._evaluate` now wraps `_builtin_evaluate` (private).

## Breaking (upgrade note)
- None.

## Deprecated
- None.

## Security
- A failing policy-check plugin fails closed and only its exception type is reported (the message may quote tool arguments).
- Metric labels never carry request content, so a client cannot mint series.
