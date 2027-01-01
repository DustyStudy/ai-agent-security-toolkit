# Start here: SOC and detection engineering

You receive agentsec's records and need to trust them, alert on them and investigate from them.

## What you get

- **Audit log.** JSON lines, one per decision, in a hash chain under an HMAC key, with signed checkpoints that can be anchored to S3 Object Lock, a WORM directory or Sigstore Rekor. Verify it: `agentsec audit verify audit.jsonl --key file:...`. Guide: [AUDIT.md](../AUDIT.md).
- **Export.** CEF, OCSF and OpenTelemetry GenAI, plus syslog over TLS and an HTTP SIEM sink; the gateway's feeds resume after a restart, at least once (drop duplicates by `seq` and `hash`). Details: [REFERENCE.md](../REFERENCE.md) and [GATEWAY.md#siem-export](../GATEWAY.md#siem-export). CEF and OCSF files, not a live feed, were ingested into OpenSearch and queried ([evidence](../evidence/siem/README.md)); Splunk and Sentinel were not tried.
- **Reason codes.** Every decision carries an action (`allow`, `log`, `ask`, `block`), a risk score and, unless it is an allow, a reason code, so you can alert on a code rather than on message text.
- **Metrics.** The gateway and the PDP expose Prometheus `/metrics`; Grafana and alert-rule examples are in `examples/grafana`.

## Triage notes

- `would_block` records come from the `monitor` profile or from the gateway's or LiteLLM guardrail's monitor mode: nothing was blocked, and they export as `Observed`, never `Denied`. A profile downgrade is itself audited.
- One refused request can write several `Denied` records (the finding, the refusal, the tool decision). Count requests by `data.request_id` where a record has it, else by `session_id`.
- A 401, 403 or 429 is `Denied` with low severity. Alert on its rate, not on each one.
- You keep the log; agentsec only sets how long its S3 checkpoints are locked ([retention](../AUDIT.md#3a-retention-who-keeps-what)).
- What is yours to do for each NIST SP 800-53 AU control, time synchronization and log review included: [AU mapping](../threat-model/nist-800-53-au.md).
- Honeytoken hits (`agentsec honeytoken`) are high-signal: a planted value left the agent.
- A broken chain, a missing checkpoint or an unanchored log is a finding, not a formatting problem.

## Stop something

[Emergency stop](../EMERGENCY_STOP.md): stop a tool, a user or an MCP server at the gateway, and find out which calls had already run.

## Know the limits

The audit log proves records were not altered after the fact; it cannot prove the agent host was not compromised before a record was written. Write the log where the agent cannot, or send it to a PDP.
