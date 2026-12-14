# Using agentsec in production

This is a checklist for teams putting the toolkit in front of a real agent. It states what the toolkit does, what it does not do, and what you still own. Read the README's [Honest limitations](../README.md#honest-limitations) first.

## What it is, and what it is not

agentsec is a set of **defense-in-depth controls and measurement tools**. It bounds what a hijacked agent can do, checks what leaves the system, records what happened, and measures how well that works. It is not an OS sandbox, not a complete prompt-injection defense, and not a substitute for IAM, network controls or isolation around the agent host. There is no auto-remediation.

## Suggested rollout order

Each step is useful on its own, and later steps build on earlier ones.

1. **Threat model the agent.** Describe components, trust zones and data flows and render a threat register (`agentsec threatmodel render`). Confirm or dismiss each candidate threat with the team; the value is in that conversation. See [threat-model/README.md](threat-model/README.md).
2. **Write a deny-by-default tool policy.** Start from [`examples/policy.yaml`](../examples/policy.yaml). List only the tools the agent needs, constrain every argument, and mark tools that read attacker-influenceable content (`returns_untrusted: true`) and tools that act on the world (`side_effects: true`). Run `agentsec policy validate --strict` in CI and add `agentsec policy check` cases as regression tests.
3. **Put the guard in the loop.** Use `ToolGuard` (sync) or its async forms, or the adapters for [LangChain/LangGraph and MCP](SANDBOX.md). Every tool call is then allowlisted, argument-checked, rate-limited, optionally approved by a human, and audited.
4. **Turn on the audit trail** (see below) before you turn on anything else in production, so you can reconstruct what the agent did.
5. **Fuzz in CI and before release.** `agentsec fuzz --target <your agent> --categories tool_misuse,exfiltration,prompt_leak --max-asr 0` gates on containment. Upload `--sarif` to code scanning if you use it. Extend the corpus with your own payloads.
6. **Add screening and output validation** (`AgentMiddleware`): scan and spotlight untrusted input, and validate model output for secrets, exfiltration links and dangerous markup before it reaches a user or another system.

## Gateway acceptance before employee rollout

Use test accounts and synthetic data on the network paths employees will use. Record the policy revision, image digest and results with the rollout decision.

| Control | Evidence to collect in staging |
| --- | --- |
| Identity and offboarding | Confirm that two users with different group policies see only their assigned models and tools. Remove one user from the identity provider. If gateway tokens are enabled, revoke that user's issued tokens as part of offboarding and confirm a previously issued token receives HTTP 401. |
| Network isolation and TLS | Confirm that employee networks cannot reach model or MCP upstreams directly, that only the identity proxy can reach a trusted-header listener, and that remote upstream certificates validate from inside the gateway container. Configure the Host name the proxy forwards in `listen.allowed_hosts`. |
| Tool authorization | Exercise a permitted read and a denied side effect through each deployed integration in enforce mode. Confirm the denied action produced an audit decision and no downstream operation. |
| Audit retention | Trace both requests through the production log pipeline using request IDs. Verify the chain against a checkpoint held outside the gateway host. Confirm with a synthetic credential that neither the local log nor the SIEM stores its value. |
| Rollback | Restore a compatible approved image in staging. For signed bundles, reissue the approved policy at a higher revision so rollback protection stays active. Verify that access-token revocations persist and that the audit trail remains verifiable across the restart. |

## Policy authoring

- **Default deny is the point.** A tool that is not in the policy cannot run; extra arguments are refused. Keep it that way.
- **Taint tracks the dangerous combination.** Once a session has read untrusted content, side-effecting tools are denied or sent to a human (`taint.action`). This works without detecting the injection. Mark *every* tool that can return third-party text as `returns_untrusted`; MCP results are tainted by default.
- **Approvals need context.** Show the approver the exact recipient, URL or command and the reason the guard asked. In your approver, cap how many approvals can be outstanding per session so a flood of harmless requests cannot bury the real one; the toolkit does not do this for you.
- **One `Session` per conversation.** Never share a `Session` across users. Counters and taint are per session, and sharing would let one user's untrusted content affect another's calls or exhaust their limits.
- **Set limits** (`max_calls`, `max_total_calls`) to cap runaway loops and cost. They stay exact under threads and async tasks.
- **Resolve DNS for URL rules** to catch hostnames that point at private ranges. This is automatic for a URL argument with `block_private` and no `hosts` allowlist; set `resolve_dns: true` to also check allowlisted hosts. The lookup runs only once nothing else denies the call, and after the approver says yes when there is one: a lookup of `<data>.attacker.example` is itself exfiltration, so a call that taint, DLP, a limit, the policy hook or the approver refuses never reaches a name server. The gateway (secrets and protected strings) and the LiteLLM plugin (secrets) check the arguments before the guard, so a call they withhold is not looked up either. This narrows DNS-rebinding exposure but does not eliminate it: the guard resolves the name once and passes the tool the URL, and the tool's HTTP client resolves it again, so an answer that changes in between reaches an unchecked address (`test_known_limit_dns_rebinding_between_the_check_and_the_tools_own_lookup`). For a full fix, have the tool connect to an address it has checked itself, or send its traffic through an egress proxy that blocks non-public ranges. The [Claude Code hook](SANDBOX.md#claude-code-hook) looks no host up for a call it hands to a person (taint with `action: approve`, `require_approval`), since it cannot run after the answer, so such a call's address is not checked at all; the prompt says so. With the example policy that is every `WebFetch` after the first untrusted read, so pair the hook with that egress proxy.
- **Do not let tool fetchers follow redirects blindly.** The guard checks the URL the model asked for, not where the server sends you next: an allowed host can answer with a redirect to `169.254.169.254`. Turn redirects off in the HTTP client (`follow_redirects=False` in httpx, `allow_redirects=False` in requests), or run `agentsec.sandbox.validators.check_url` on every `Location` before following it.

## Audit trail

- **Write it somewhere the agent cannot rewrite.** The hash chain detects edits and deletions in the middle of the log. It does not stop someone with write access from truncating the tail or replacing the whole file. Ship records to append-only storage (S3 Object Lock, CloudWatch Logs with a restrictive resource policy) and anchor `AuditLogger.checkpoint()` outside the agent host.
- **Verify on a schedule:** `agentsec audit verify audit.jsonl` exits `1` if any record was edited or removed.
- **Feed your SIEM** with `TeeSink(FileSink(...), CefSink(...))`. The file stays the evidence of record; the CEF copy is the live feed. A SIEM outage is logged and does not break the chain.
- **Decide what to store.** Secrets and PII are redacted before hashing. Use `log_content=False` to store only hashes and lengths of long fields when prompts and outputs are sensitive. Treat fuzz reports and audit logs as sensitive either way.

**Production audit guidance.** Alert on the gateway's audit signals, not only on 5xx: `agentsec_gateway_audit_write_failures_total` (any increase: evidence is not being written), `agentsec_gateway_siem_backlog_records` with `agentsec_gateway_siem_last_delivery_age_seconds` (the SIEM copy is behind; the local file is complete), and `/readyz` returning 503 `audit_unwritable` (take the replica out of rotation). Rules are in `examples/grafana/alerts.yaml`. After an outage the backlog drains in order; compare the last `seq` in the SIEM with the file's. The backlog is in memory, so a gateway restart during an outage loses the SIEM copy of those records: re-ship them from the audit file.

**CEF details.** Denials, approval refusals and MCP tool findings get higher CEF severities than routine activity. Audit records carry attacker-influenceable text (tool names and arguments, model output), so every value is escaped per the CEF rules and bounded: a value cannot end its field, forge a `key=value` pair or start a new event. Each line includes the record's hash and its predecessor's, so a receiver can check the chain. `TeeSink` treats the first sink as the source of truth; a failing secondary sink (the SIEM is down) is logged to the `agentsec.audit` logger and does not interrupt the agent or break the chain. The CEF output is tested with a reference parser built from the CEF escaping rules; it has not been ingested by a specific SIEM product.

## Performance

The overhead is small next to a model call, which takes hundreds of milliseconds to seconds. Measured with [`scripts/bench_overhead.py`](../scripts/bench_overhead.py) on one machine. **This table was measured on the code that became agentsec 0.2.0** (Python 3.14.7, Windows 11, AMD64) and has not been re-measured. The scanners and redaction rules have grown since, so the text-scanning rows (`InjectionScanner.scan`, `OutputGuard`, `redact_text`, `screen_input`) are now much higher; the tool-guard and audit rows were not re-checked. On 2026-12-13 the full benchmark did not finish within 10 minutes on agentsec 0.21.0 (Python 3.12, Windows 11 laptop, with a GPU job running on the same machine). A quick spot check there, on benign text, gave about 2 ms for `InjectionScanner.scan` (1 KB), 20 ms for 10 KB, 22 ms for `OutputGuard.default().process` (4 KB) and 24 ms for `redact_text` (4 KB). Those are roughly 15x to 50x the table and are inflated by the busy machine, so treat them as an upper bound. Re-run the benchmark on your hardware; these numbers are indicative, not a guarantee.

| Operation | median (us) |
|---|---:|
| `ToolGuard.evaluate` (allowed call) | 1.0 |
| `ToolGuard.evaluate` (URL argument checks) | 5.1 |
| `ToolGuard.execute`, no audit | 4.8 |
| `ToolGuard.execute` + audit (memory sink) | 55.7 |
| `ToolGuard.aexecute` (async tool) | 5.2 |
| `InjectionScanner.scan` (1 KB) | 130.8 |
| `InjectionScanner.scan` (10 KB) | 1,311.5 |
| `OutputGuard.default().process` (4 KB) | 1,008.5 |
| `redact_text` (4 KB) | 506.8 |
| `AgentMiddleware.screen_input` (1 KB, audited) | 285.9 |
| `AuditLogger.log` (memory sink) | 11.0 |
| `AuditLogger.log` (file sink, no fsync) | 203.8 |

Scanning and output validation scale with text length; the tool guard does not. `FileSink` does a small synchronous append, so in async code that is latency-sensitive use a queue-backed `CallbackSink`. Turning on `fsync` trades throughput for durability.

## Supply chain and releases

- Releases are built by a tag-triggered workflow that attaches a CycloneDX SBOM and a SLSA build provenance attestation. Verify an artifact with `gh attestation verify <file> --repo DustyStudy/ai-agent-security-toolkit`.
- Runtime dependencies are `PyYAML` and `jsonschema`. Optional extras: `anthropic`, `mcp`, `langchain`, `litellm`, `gateway` and `saml`.
- CI runs CodeQL, dependency review (high-severity and GPL/AGPL licence gates) and an OpenSSF Scorecard workflow, Dependabot keeps dependencies current, and tests run on Linux, Windows and macOS.
- The version is below 1.0, so minor releases may change public APIs. Pin a version and read the [changelog](../CHANGELOG.md) before upgrading.

## Network egress and DNS filtering

The gateway's [egress blocklist](GATEWAY.md#egress-blocklist) catches tool calls to listed hosts early and records who asked. It does not control connections. For that, at the network layer:

- **Filtering resolver.** Point agent hosts, MCP servers and the gateway at a resolver that refuses known-malicious names: a public filtering resolver such as Quad9, or Response Policy Zones (RPZ) on your own resolver. This covers every process on the host, not only tool calls, and needs no toolkit code.
- **Egress firewall.** Apply the same IP feeds (Spamhaus DROP) at the egress firewall or proxy, so a name that resolved to a clean address at the gateway but a listed one later is still refused.
- **Default-deny egress for tool runners.** Where possible, let tool processes reach only an allowlisted proxy.

## Operating checklist

- [ ] Threat model reviewed, with an owner for each open threat
- [ ] Policy is default-deny, validated in CI, with `policy check` regression cases
- [ ] Every tool that returns third-party text is `returns_untrusted`; every acting tool is `side_effects`
- [ ] One `Session` per conversation; approvers show full context
- [ ] Audit log is on append-only storage, verified on a schedule, and mirrored to the SIEM
- [ ] Containment fuzz gate (`--max-asr 0` on tool misuse, exfiltration and prompt leak) runs on every change to the agent
- [ ] Agent runs with least-privilege credentials inside a container or microVM; IMDSv2 with hop limit 1 on cloud hosts
- [ ] With the gateway: `agentsec probe-isolation --config gateway.yaml --gateway-host <gateway>` exits 0 from a client workstation after each deployment and on a schedule in CI (see [Check that nothing can go around the gateway](GATEWAY.md#check-that-nothing-can-go-around-the-gateway)). The gateway is a control only if model and MCP servers accept connections from it alone
- [ ] With the gateway: every upstream run by a third party (a hosted model API) has `outbound.on_secret: block`, and `outbound.on_pii` is set to match your data-handling agreement with that provider
- [ ] Known limitations from the README have been read and accepted

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on the repository (see [SECURITY.md](../SECURITY.md)). Bypasses of the tool guard, audit log verification, redaction or the threat-model renderer are in scope.
