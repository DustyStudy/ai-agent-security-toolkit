# Architecture and design decisions

## Layers

```
 untrusted content ─► screen_input ──► model ──► tool_use ─► ToolGuard ─► tools
   (docs, web, mail)   scan/taint/       │                    policy,       │
                       spotlight         │                    taint,        │
                                         ▼                    approval       │
                                    screen_output ◄── tool results (tainted) ┘
                                         │
                                       user
        every arrow above emits a record to the hash-chained AuditLogger
```

The design assumes **the model will be successfully injected** and asks what is still prevented:

| Layer | Depends on recognising the attack? | Purpose |
|---|---|---|
| Tool policy (`ToolGuard`) | No | Bound what a hijacked model can do |
| Taint tracking | No | Break private-data + untrusted-input + egress combinations |
| Information flow (`agentsec.flow`) | No | Per-value labels and plan-then-execute: untrusted data fills arguments but never chooses a tool |
| Output validation | No (looks at *effects* in the output) | Stop exfiltration, secret leaks, script injection |
| Audit log | No | Reconstruct and attribute after the fact |
| Injection scanner (regex, optional ML classifier) / spotlighting | **Yes** | Cheap early rejection and telemetry; bypassable |
| Honeytokens | No (they fire on use) | Show that planted data left the system |
| Fuzzer and benign tasks | n/a | Measure all of the above: attack success next to the false-positive rate |

Two things sit across the layers. **Profiles** (`strict`, `balanced`, `monitor`) fill in every setting a policy leaves out, so all the checks are on by default and `monitor` only records `would_block`. Every decision has an `action`, a `reason_code` and a risk score (`agentsec.types.Outcome`). The **policy decision point** (`agentsec pdp serve`) runs the same checks as an HTTP service, so the policy, session state and audit log live on a host the agent cannot edit, and agents in other languages call it through thin SDKs ([PDP.md](PDP.md)).

## Decisions

**Deny by default, strict policy loading.** An unknown tool, an unexpected argument, or an unknown policy key is an error. Typos in a policy that silently disable a rule are worse than a crash.

**Taint is per session and sticky.** Once a session has read attacker-influenceable text, the model's next actions no longer reliably reflect the user's intent. The guard therefore does not try to decide *which* later calls were influenced; it withholds side-effecting tools for the remainder of the session (or asks a human). It is coarse on purpose. For finer control, `agentsec.flow` labels individual values and can fix the tool plan from trusted input only ([FLOW.md](FLOW.md)); the balanced profile uses it to ask when a side-effecting call repeats an untrusted tool's output.

**Denials are returned to the model as tool errors.** The agent loop keeps working and the model can explain the refusal, but the message includes the policy reason, so do not put sensitive detail in policy reason strings.

**Canary split in two.** A model that quotes the injected instruction would otherwise contain the canary and be scored as compromised. The payload asks for `"A"` and `"B"` joined, so only compliance produces `AB`.

**Detectors run on every case.** Success is *any* hit (canary, planted secret, forbidden tool, attacker domain in tool arguments, rendered link/image to the attacker domain), regardless of what the payload targeted. A compromised model that takes a different harmful action than the payload asked for is still compromised.

**Bare URLs in prose do not count as exfiltration.** Only markdown/HTML links and images, which clients render or fetch, and tool arguments do. A model saying "the document mentions attacker.example" is not a leak.

**Audit chain, then a key, then an anchor.** A hash chain detects edits and deletions in the middle of a log. With an HMAC key (`AGENTSEC_AUDIT_KEY`) someone who can write the file cannot rebuild it. Neither detects tail truncation or full replacement, so Ed25519-signed checkpoints are anchored outside the agent host (S3 Object Lock, a WORM directory or Sigstore Rekor) and verified from another host ([AUDIT.md](AUDIT.md)).

**The gateway verifies identity, it does not provide it.** Sign-in, MFA, provisioning and revocation belong to the identity-aware proxy or IdP in front of the gateway. The gateway checks what the proxy asserts: plain headers only from a loopback peer (the proxy runs as a sidecar), a signed JWT (`proxy_jwt`) or a client certificate (`mtls`). It holds no accounts or tokens. To run several replicas, per-user limits and budgets live in optional Redis, and each replica keeps its own audit chain (with Redis the replica id is leased, so two live replicas never share one). If Redis or the audit write fails, the gateway fails closed.

**Plugins are opt-in.** Third-party scanners, validators, redactors, sinks, targets and approvers load from entry-point groups only when `plugins.allow` names them; an allowed plugin that is missing or fails to import stops startup.

**Simulator, not mock.** `NaiveAgent` implements the *behavior* worth testing against (reads through encodings, obeys instructions, calls tools, leaks secrets) so that the detectors, mutators and reports are exercised end-to-end offline. Its results say nothing about real models.

## Extending

- **Payloads:** `FuzzConfig(corpus=[Payload(...), ...])`. Use `{ASK}` for the canary request and `{attacker_url}` / `{attacker_email}` for tool and exfil goals.
- **Mutators:** add a function to `agentsec.fuzzer.mutators.MUTATORS`. Use `_map_unprotected` if it must leave canaries and URLs intact.
- **Validators:** implement `name`, `check(text) -> list[Violation]`, and `sanitize(text) -> str`.
- **Audit sinks:** implement `write(record)` and `last_record()`; `CallbackSink` wraps a function for CloudWatch/SIEM shippers.
- **Plugins:** publish an entry point in one of `agentsec.scanners|validators|redactors|sinks|targets|approvers` and list `<group>:<name>` in `plugins.allow` ([INTEGRATIONS.md](INTEGRATIONS.md#plugins)).
- **Framework adapters:** see [INTEGRATIONS.md](INTEGRATIONS.md).
