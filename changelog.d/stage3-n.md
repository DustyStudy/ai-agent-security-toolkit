## Security

- State: a malformed state URL (no `://`) is no longer quoted in the error; only a plain scheme is named, so a Redis password is not echoed.
- Audit: `load_chain_key()` with `AGENTSEC_AUDIT_KEY` unset now returns the first-run default key, so the documented `AuditLogger(sink, chain_key=load_chain_key())` stays keyed instead of turning the keyed default off. Upgrade note: a log that one-liner already wrote unkeyed now refuses to start; move it aside (verify it without `--key`) or set `AGENTSEC_AUDIT_KEY=none`. `load_chain_key("")` still returns None.
