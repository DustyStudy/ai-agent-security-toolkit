### Security

- `rag.label_chunks` fingerprints untrusted chunk text in the session's value labels even when
  the guard has not created them yet, so a later sink call copying that text is caught (E2).
- `rag.label_chunks` refuses a `str` for `trusted_sources` (it was a substring test) (E4).
- `rag.provenance` docs: chunk metadata is unkeyed; set `source` from the store or collection the
  retriever queried, never from the chunk's own metadata (E1, documentation only).
- `handoff.shared_session(ttl=...)`: every read of the taint renews its TTL (at most once per
  quarter TTL per process), so taint no longer expires in the middle of a conversation (E3).
- CrewAI: `before` blocks the call (and audits a `tool_decision` deny) on any guard error, not
  only `ToolDenied` (E6). Once `CrewAIGuard.scope()` has been used, a call with no active scope
  is blocked instead of running under the shared session (E5).
- Bedrock Agents docs: key `shared_session` on `sessionId` only when your server issued it (E9).
- A policy-check plugin whose Decision verdict is not a `Verdict` member is a plugin error and
  denies (it used to become "ask") (F1).
- `AgentMiddleware(plugins=)` raises `PluginError` for `agentsec.policy_checks:` entries its
  guard did not load, instead of ignoring them (F3).
- The CLI registers subcommands from an explicit module list, not every file in
  `agentsec/commands` (H1). `policy migrate -o` writes atomically (H2).

### Changed

- `scan-config --update-pins` without agentsec-scan keeps acceptances of `modelserver`
  findings while the entry is unchanged (G2).

### Breaking (upgrade note)

- LiteLLM guardrail: the `monitor` profile, `agentsec_mode: monitor` or a policy file with
  `profile: monitor` now refuses to load unless `AGENTSEC_ALLOW_MONITOR=1`; with it, one
  `profile_downgrade` record is written per worker (A5).
- `agentsec hook` (Claude Code): monitor needs `--allow-monitor` or `AGENTSEC_ALLOW_MONITOR=1`.
  Without it the hook enforces with the `balanced` profile and prints one warning to stderr
  (it does not fail, since Claude Code treats a hook crash as non-blocking) (A5).
- `scan-config` without agentsec-scan exits 2 with the install hint, where it used to skip the
  model-server checks and exit 0. Pass `--no-model-servers` to scan without them (G1).
