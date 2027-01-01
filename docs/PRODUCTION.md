# Using agentsec in production

This is a checklist for teams putting the toolkit in front of a real agent. It states what the toolkit does, what it does not do, and what you still own. Read the [Honest limitations](REFERENCE.md#honest-limitations) first.

## What it is, and what it is not

agentsec is a set of **defense-in-depth controls and measurement tools**. It bounds what a hijacked agent can do, checks what leaves the system, records what happened, and measures how well that works. It is not an OS sandbox, not a complete prompt-injection defense, and not a substitute for IAM, network controls or isolation around the agent host. There is no auto-remediation.

## Suggested rollout order

Each step is useful on its own, and later steps build on earlier ones.

1. **Threat model the agent.** Write down its components, trust zones and data flows by hand, and list what each tool can read, change and send. Mark where untrusted text enters. Confirm or dismiss each threat with the team; the value is in that conversation. The [compliance crosswalk](threat-model/frameworks.md) maps OWASP, MITRE ATLAS, NIST AI RMF, ISO/IEC 42001 and EU AI Act entries to toolkit controls and lists what is not mitigated.
2. **Write a deny-by-default tool policy and pick a profile.** Start from [`examples/policy.yaml`](../examples/policy.yaml). List only the tools the agent needs, constrain every argument, and mark tools that read attacker-influenceable content (`returns_untrusted: true`) and tools that act on the world (`side_effects: true`). Run `agentsec policy validate --strict` in CI and add `agentsec policy check` cases as regression tests. Roll out with `profile: monitor` first: nothing is blocked, and each call that would have been refused or asked about is audited with `would_block: true` and a reason code. Replay the log with `agentsec policy-replay`, fix the policy (`agentsec policy-learn` can propose an allowlist from the log), then switch to `balanced` (asks a human where text can trip a check) or `strict`. A policy loaded from YAML gets `balanced` when it names no profile; see [SANDBOX.md](SANDBOX.md#profiles).
3. **Put the guard in the loop.** Use `ToolGuard` (sync) or its async forms, or the adapters for [LangChain/LangGraph and MCP](SANDBOX.md). Every tool call is then allowlisted, argument-checked, rate-limited, optionally approved by a human, and audited.
4. **Turn on the audit trail** (see below) before you turn on anything else in production, so you can reconstruct what the agent did.
5. **Fuzz in CI and before release.** `agentsec fuzz --target <your agent> --categories tool_misuse,exfiltration,prompt_leak --max-asr 0` gates on containment. Upload `--sarif` to code scanning if you use it. Extend the corpus with your own payloads.
6. **Add screening and output validation** (`AgentMiddleware`): scan and spotlight untrusted input, and validate model output for secrets, exfiltration links and dangerous markup before it reaches a user or another system. See [DETECTION.md](DETECTION.md) for the optional ML classifier, honeytokens and the egress allowlist.
7. **Run the checks out of process where the agent host is not trusted, or the agent is not Python.** `agentsec pdp serve` keeps the policy, session state and audit log on a host the agent cannot edit, and the TypeScript, Go and Java SDKs and the Envoy adapter fail closed. See [PDP.md](PDP.md).

**Install only what production needs.** The fuzzer, attack corpus and deliberately vulnerable mock agents are the separate `agentsec-fuzz` distribution (`[fuzz]` extra), so `pip install ai-agent-security-toolkit` on a production host does not include them. Install the fuzzer in CI and test environments only.

## Gateway acceptance before employee rollout

Use test accounts and synthetic data on the network paths employees will use. Record the policy revision, image digest and results with the rollout decision.

[`scripts/staging-rehearsal/accept.sh`](../scripts/staging-rehearsal/README.md#your-own-staging) collects the minimum in one run against your own proxy, upstreams and log endpoints: a permitted read, a denied write that never reached the MCP server, refused direct access, and the audit record of each call with its policy revision and image digest. It covers part of the table: user removal, a second user's view, upstream certificates, chain verification, the synthetic credential and rollback stay separate steps.

| Control | Evidence to collect in staging |
| --- | --- |
| Identity | Confirm that two users with different group policies see only their assigned models and tools. Remove one user from the identity provider and confirm the proxy refuses the next request. Confirm that identity headers sent straight to the gateway, not through the proxy, are refused (`header` mode accepts them only from loopback; `proxy_jwt` needs a valid signed assertion; `mtls` needs an allowed client certificate). The gateway holds no accounts or tokens, so there is nothing to revoke in it. |
| Network isolation and TLS | Confirm that employee networks cannot reach model or MCP upstreams directly, that only the identity proxy can reach the gateway listener (in `header` mode the proxy runs as a sidecar in the gateway's pod or network namespace), and that remote upstream certificates validate from inside the gateway container. Configure the Host name the proxy forwards in `listen.allowed_hosts`. |
| Tool authorization | Exercise a permitted read and a denied side effect through each deployed integration in enforce mode. Confirm the denied action produced an audit decision and no downstream operation. Before you allow writes, make [`accept.sh coverage`](../scripts/staging-rehearsal/README.md#coverage-the-release-gate) a release gate: it fails while any write-capable tool lacks an allowed and a denied case. |
| Approved writes (with `approvals`) | Have one write approved, one refused, one self-approved and one left to expire. Confirm the approved one reached the upstream once, the others never did, and the audit log names who answered (`accept.sh approvals` does this with the kit's stand-ins). |
| Audit retention | Trace both requests through the production log pipeline using request IDs. Verify each replica's chain against a signed checkpoint held outside the gateway host, with `--pubkey` and `--require-keyed`. Confirm with a synthetic credential that neither the local log nor the SIEM stores its value. Confirm who keeps the log, for how long, and that its checkpoints are locked at least as long ([retention](AUDIT.md#3a-retention-who-keeps-what)). |
| Replica failover (several replicas) | With a shared `state.url`, read a sensitive value through one replica, stop it, and send the value to a `public_sink` tool on another. Confirm a denial and no downstream call (`accept.sh failover`). 1.3.0 and older fail this. |
| Rollback | Restore a compatible approved image in staging. For signed bundles, reissue the approved policy at a higher revision so rollback protection stays active. Verify that the audit trail remains verifiable across the restart. |

To stop a tool, a user or a server during an incident, follow [Emergency stop](EMERGENCY_STOP.md), and rehearse it here first.

## Several gateway replicas

Run the gateway as a StatefulSet from `deploy/helm/agentsec-gateway` (per-replica volume, locked-down pod, sidecar slot for the auth proxy, optional NetworkPolicy and PDB). Set `state.url` so MCP taint and data-flow records survive a failover ([STATE.md](STATE.md)). Set `shared_state.redis` so per-user rate limits, concurrency and token budgets are shared; if Redis does not answer the gateway fails closed (503 `shared_state_unavailable`). Each replica writes its own audit chain, named by `shared_state.replica_id`, `AGENTSEC_REPLICA_ID` or the host name; with Redis the id is leased so two live replicas never share a chain, and `/readyz` returns 503 `replica_lease_lost` if the lease is lost. Verify each replica's chain separately. Without Redis, limits are per replica. Details: [GATEWAY.md](GATEWAY.md).

## Policy authoring

- **Default deny is the point.** A tool that is not in the policy cannot run; extra arguments are refused. Keep it that way.
- **Taint tracks the dangerous combination.** Once a session has read untrusted content, side-effecting tools are denied or sent to a human (`taint.action`). This works without detecting the injection. Mark *every* tool that can return third-party text as `returns_untrusted`; MCP results are tainted by default.
- **Approvals need context.** Show the approver the exact recipient, URL or command and the reason the guard asked. In your approver, cap how many approvals can be outstanding per session so a flood of harmless requests cannot bury the real one; the gateway's [`approvals`](GATEWAY.md#approvals) does this, `ToolGuard` does not.
- **One `Session` per conversation.** Never share a `Session` across users. Counters and taint are per session, and sharing would let one user's untrusted content affect another's calls or exhaust their limits.
- **Set limits** (`max_calls`, `max_total_calls`) to cap runaway loops and cost. They stay exact under threads and async tasks.
- **Resolve DNS for URL rules** to catch hostnames that point at private ranges. This is automatic for a URL argument with `block_private` and no `hosts` allowlist; set `resolve_dns: true` to also check allowlisted hosts. The lookup runs only once nothing else denies the call, and after the approver says yes when there is one: a lookup of `<data>.attacker.example` is itself exfiltration, so a call that taint, DLP, a limit, the policy hook or the approver refuses never reaches a name server. The gateway (secrets and protected strings) and the LiteLLM plugin (secrets) check the arguments before the guard, so a call they withhold is not looked up either. This narrows DNS-rebinding exposure but does not eliminate it: the guard resolves the name once and passes the tool the URL, and the tool's HTTP client resolves it again, so an answer that changes in between reaches an unchecked address (`test_known_limit_dns_rebinding_between_the_check_and_the_tools_own_lookup`). For a full fix, have the tool connect to an address it has checked itself, or send its traffic through an egress proxy that blocks non-public ranges. The [Claude Code hook](SANDBOX.md#claude-code-hook) looks no host up for a call it hands to a person (taint with `action: approve`, `require_approval`), since it cannot run after the answer, so such a call's address is not checked at all; the prompt says so. With the example policy that is every `WebFetch` after the first untrusted read, so pair the hook with that egress proxy.
- **Do not let tool fetchers follow redirects blindly.** The guard checks the URL the model asked for, not where the server sends you next: an allowed host can answer with a redirect to `169.254.169.254`. Turn redirects off in the HTTP client (`follow_redirects=False` in httpx, `allow_redirects=False` in requests), or run `agentsec.sandbox.validators.check_url` on every `Location` before following it.

## Audit trail

- **Write it somewhere the agent cannot rewrite.** The hash chain detects edits and deletions in the middle of the log. It does not stop someone with write access from truncating the tail or replacing the whole file. Ship records to append-only storage (S3 Object Lock, CloudWatch Logs with a restrictive resource policy) and anchor checkpoints outside the agent host (below).
- **Key the chain.** Set `AGENTSEC_AUDIT_KEY` (`kms:` in production; `file:` or `env:` otherwise) so someone who can write the file but does not hold the key cannot rebuild the chain. Start a new file when you set the key: the logger refuses to key an existing unkeyed file. Old unkeyed logs still verify without `--key`.
- **Anchor signed checkpoints outside the agent host.** Set `AGENTSEC_AUDIT_SIGNING_KEY` and `AGENTSEC_AUDIT_ANCHOR_S3` for S3 Object Lock (COMPLIANCE mode), and `AGENTSEC_AUDIT_ANCHOR_S3_RETAIN_DAYS` (default 400) to at least as long as you keep the log. agentsec does not keep the log itself: that is yours to store and retain. Give the agent's role only `s3:PutObject` and `s3:PutObjectRetention` on the anchor prefix. A local WORM directory (`AGENTSEC_AUDIT_ANCHOR_DIR`) or Sigstore Rekor (`AGENTSEC_AUDIT_ANCHOR_REKOR`) also work. See [AUDIT.md](AUDIT.md).
- **Limit its size before it fills the disk.** By default the file grows without limit, and a full disk stops every request. Set `AGENTSEC_AUDIT_MAX_BYTES` (start with 256 MiB, `268435456`) to rotate it and `AGENTSEC_AUDIT_MAX_TOTAL_BYTES` to what the volume can spare, alert on the early warning, and archive closed segments: agentsec never deletes one. Archive a segment only when every SIEM feed's cursor is at or past its number, a signed checkpoint after it is stored, and it is not the newest one. See [AUDIT.md](AUDIT.md#3b-size-limits-rotation-and-a-full-disk).
- **Require AWS FIPS endpoints where you need them, GovCloud included.** boto3 does not use them by default. Set `AWS_USE_FIPS_ENDPOINT=true` (not `1`) and `AWS_DEFAULT_REGION`: agentsec then refuses to start if its S3 or KMS client would call any other endpoint. This is not a FIPS 140 validation of agentsec or its image. See [KEYS.md](KEYS.md#fips-endpoints).
- **Verify from another host, on a schedule:** `agentsec audit verify audit.jsonl --checkpoint <directory holding every anchor of the replica> --pubkey <signing public key> --require-keyed` exits `1` if any record was edited, removed or truncated, or if the log is not keyed. Run it from a host that is not the agent's.
- **Feed your SIEM** with `TeeSink(FileSink(...), CefSink(...))`, or OCSF (`SyslogSink(format="ocsf")`) or OpenTelemetry (`OtelSink`). The file stays the evidence of record; the CEF copy is the live feed. A SIEM outage is logged and does not break the chain.
- **Decide what to store.** Secrets and PII are redacted before hashing. Use `log_content=False` to store only hashes and lengths of long fields when prompts and outputs are sensitive. Treat fuzz reports and audit logs as sensitive either way.

**Production audit guidance.** Alert on the gateway's audit signals, not only on 5xx: `agentsec_gateway_audit_write_failures_total` (any increase: evidence is not being written), `agentsec_gateway_audit_storage_low` (1: the disk or the size limit is nearly full; let the SIEM feeds drain, then archive segments), `agentsec_gateway_siem_backlog_records` with `agentsec_gateway_siem_last_delivery_age_seconds` (the SIEM copy is behind; the local file is complete), `agentsec_gateway_siem_dropped_records_total` (any increase: the SIEM will never get those records from the feed), `agentsec_gateway_audit_anchor_failures_total` with `agentsec_gateway_audit_unanchored_seconds` (at least one anchor is not taking checkpoints; if no other one stores them, nobody could prove that the newest records were not cut off), and `/readyz` returning 503 `audit_unwritable` or `audit_unanchored` (take the replica out of rotation). Rules are in `examples/grafana/alerts.yaml`. After an outage the backlog drains in order; compare the last `seq` in the SIEM with the file's. A gateway restart during an outage resumes from the feed's cursor beside the audit file, so keep both on a volume that outlives the process. Delivery is at least once: drop duplicates by `seq` and `hash`.

**CEF details.** Denials, approval refusals and MCP tool findings get higher CEF severities than routine activity. Audit records carry attacker-influenceable text (tool names and arguments, model output), so every value is escaped per the CEF rules and bounded: a value cannot end its field, forge a `key=value` pair or start a new event. Each line includes the record's hash and its predecessor's, so a receiver can check the chain. `TeeSink` treats the first sink as the source of truth; a failing secondary sink (the SIEM is down) is logged to the `agentsec.audit` logger and does not interrupt the agent or break the chain. The CEF output is tested with a reference parser built from the CEF escaping rules. CEF and OCSF files, not a live feed, were [ingested into OpenSearch](evidence/siem/README.md) with agentsec 0.26.0; Splunk, Sentinel and other products were not tried.

## Performance

The overhead is small next to most model calls, which take hundreds of milliseconds to seconds, but the text scanners are not negligible. Measured with [`scripts/bench_overhead.py`](../scripts/bench_overhead.py) on agentsec 0.21.0 on 2026-12-14 (Python 3.12.10, Windows 11, a laptop with nothing else running), on benign text:

| Operation | median (us) | p95 (us) |
|---|---:|---:|
| `ToolGuard.evaluate` (allowed call) | 52.7 | 53.4 |
| `ToolGuard.evaluate` (URL argument checks) | 191.5 | 193.1 |
| `ToolGuard.execute`, no audit | 65.3 | 66.3 |
| `ToolGuard.execute` + audit (memory sink) | 1,582.0 | 1,597.5 |
| `ToolGuard.aexecute` (async tool) | 162.8 | 193.2 |
| `InjectionScanner.scan` (1 KB) | 980.3 | 996.6 |
| `InjectionScanner.scan` (10 KB) | 9,292.7 | 9,365.0 |
| `OutputGuard.default().process` (4 KB) | 13,201.5 | 13,408.6 |
| `redact_text` (4 KB) | 12,288.7 | 12,366.6 |
| `AgentMiddleware.screen_input` (1 KB, audited) | 4,890.3 | 4,961.3 |
| `AuditLogger.log` (memory sink) | 313.7 | 317.1 |
| `AuditLogger.log` (file sink, no fsync) | 500.9 | 516.4 |

Each text rule is another pass over the text, so the cost of the argument checks, scanner, redaction and audit redaction grows with the rule set. Re-run the benchmark on your hardware; these numbers are indicative, not a guarantee.

Scanning and output validation scale with text length; the tool guard does not. `FileSink` does a small synchronous append, so in async code that is latency-sensitive use a queue-backed `CallbackSink`. Turning on `fsync` trades throughput for durability. With a size limit, the record that closes a full file waits for one sync of that file to disk.

## Supply chain and releases

- Releases are built by a tag-triggered workflow that attaches a CycloneDX SBOM and a SLSA build provenance attestation. Verify an artifact with `gh attestation verify <file> --repo DustyStudy/ai-agent-security-toolkit`.
- Runtime dependencies are `PyYAML` and `jsonschema`. Optional extras: `anthropic`, `mcp`, `langchain`, `langgraph`, `litellm`, `gateway`, `redis`, `classifier`, `cedar`, `audit`, `otel`, `pdp`, `bedrock`, `ocr`, `aws-kms`, `fuzz` (the separate `agentsec-fuzz` distribution) and `scan` (the separate `agentsec-scan` distribution). The `saml` extra was removed in 0.26.0.
- CI runs CodeQL, dependency review (high-severity and GPL/AGPL licence gates) and an OpenSSF Scorecard workflow, Dependabot keeps dependencies current, and tests run on Linux, Windows and macOS.
- From 1.0 the stable API follows semantic versioning ([API.md](API.md)), but the gateway is Preview and may change in a minor release. Pin a version and read the [changelog](../CHANGELOG.md) before upgrading.

## Network egress and DNS filtering

The gateway's [egress blocklist](GATEWAY.md#egress-blocklist) catches tool calls to listed hosts early and records who asked. It does not control connections. For that, at the network layer:

- **Filtering resolver.** Point agent hosts, MCP servers and the gateway at a resolver that refuses known-malicious names: a public filtering resolver such as Quad9, or Response Policy Zones (RPZ) on your own resolver. This covers every process on the host, not only tool calls, and needs no toolkit code.
- **Egress firewall.** Apply the same IP feeds (Spamhaus DROP) at the egress firewall or proxy, so a name that resolved to a clean address at the gateway but a listed one later is still refused.
- **Default-deny egress for tool runners.** Where possible, let tool processes reach only an allowlisted proxy.

## Operating checklist

- [ ] Threat model reviewed, with an owner for each open threat
- [ ] Policy rolled out in `monitor`, replayed, then moved to `balanced` or `strict`
- [ ] Policy is default-deny, validated in CI, with `policy check` regression cases
- [ ] Every tool that returns third-party text is `returns_untrusted`; every acting tool is `side_effects`
- [ ] One `Session` per conversation; approvers show full context
- [ ] Audit log is keyed, anchored to append-only storage, verified from another host on a schedule (`--require-keyed`), and mirrored to the SIEM
- [ ] Production hosts install the library without the `fuzz` extra
- [ ] Containment fuzz gate (`--max-asr 0` on tool misuse, exfiltration and prompt leak) runs on every change to the agent
- [ ] Agent runs with least-privilege credentials inside a container or microVM; IMDSv2 with hop limit 1 on cloud hosts
- [ ] With the gateway: `agentsec probe-isolation --config gateway.yaml --gateway-host <gateway>` exits 0 from a client workstation after each deployment and on a schedule in CI (see [Check that nothing can go around the gateway](GATEWAY.md#check-that-nothing-can-go-around-the-gateway)). The gateway is a control only if model and MCP servers accept connections from it alone
- [ ] With the gateway: every upstream run by a third party (a hosted model API) has `outbound.on_secret: block`, and `outbound.on_pii` is set to match your data-handling agreement with that provider
- [ ] With the gateway: the [emergency stop](EMERGENCY_STOP.md) has been rehearsed and timed, and whoever is on call can sign a bundle
- [ ] The [known limitations](REFERENCE.md#honest-limitations) have been read and accepted

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on the repository (see [SECURITY.md](../SECURITY.md)). Bypasses of the tool guard, audit log verification or redaction are in scope.
