# Start here: SOC and detection engineering

You receive agentsec's records and need to trust them, alert on them and investigate from them.

## What you get

- **Audit log.** JSON lines, one per decision, in a hash chain under an HMAC key, with signed checkpoints that can be anchored to S3 Object Lock, a WORM directory or Sigstore Rekor. Verify it: `agentsec audit verify audit.jsonl --key file:...`. Guide: [AUDIT.md](../AUDIT.md).
- **Export.** CEF, OCSF and OpenTelemetry GenAI, plus syslog over TLS and an HTTP SIEM sink with a backlog. Details: [REFERENCE.md](../REFERENCE.md) and [GATEWAY.md#siem-export](../GATEWAY.md#siem-export). CEF output has not been ingested by a specific SIEM product in this repo's tests.
- **Reason codes.** Every decision carries an action (`allow`, `log`, `ask`, `block`), a reason code and a risk score, so you can alert on a code rather than on message text.
- **Metrics.** The gateway and the PDP expose Prometheus `/metrics`; Grafana and alert-rule examples are in `examples/grafana`.

## Triage notes

- `would_block` records come from the `monitor` profile: nothing was blocked. A profile downgrade is itself audited.
- Honeytoken hits (`agentsec honeytoken`) are high-signal: a planted value left the agent.
- A broken chain, a missing checkpoint or an unanchored log is a finding, not a formatting problem.

## Know the limits

The audit log proves records were not altered after the fact; it cannot prove the agent host was not compromised before a record was written. Write the log where the agent cannot, or send it to a PDP.
