# NIST SP 800-53 Rev. 5: Audit and Accountability (AU-2 to AU-12)

What agentsec's audit log does for each control, what you must do, and what is not covered.

A mapping is not a compliance claim. No control below is met by installing agentsec: each one also
needs your policy, people and systems. agentsec logs its own decisions about agent traffic. It does
not log your operating system, identity provider, model provider or the tools themselves. Pick the
enhancements from your own baseline. The other frameworks are in [frameworks.md](frameworks.md).

| Control | agentsec gives you | You own |
|---|---|---|
| [AU-2](#au-2-event-logging) Event logging | A fixed set of event types per component | Which are enough, the rationale, the review |
| [AU-3](#au-3-content-of-audit-records) Content | What, when, outcome and reason; who and where only in part | A trustworthy identity source, a replica id per host |
| [AU-4](#au-4-audit-log-storage-capacity) Capacity | Optional size limits and rotation | Disk space and archiving |
| [AU-5](#au-5-response-to-audit-logging-process-failures) Failures | Mostly fails closed; metrics and alert rules | Paging someone |
| [AU-6](#au-6-review-analysis-and-reporting) Review | Exports, metrics, a summary command | The review itself |
| [AU-7](#au-7-audit-record-reduction-and-report-generation) Reduction and reports | `audit summary` and `audit-export` | Anything beyond four filters |
| [AU-8](#au-8-time-stamps) Time stamps | UTC, from the host clock | Time synchronization |
| [AU-9](#au-9-protection-of-audit-information) Protection | Keyed chain, signed checkpoints | Access control, key custody, encryption at rest, alerts on tampering |
| [AU-10](#au-10-non-repudiation) Non-repudiation | Supporting evidence only | Non-repudiation of an action |
| [AU-11](#au-11-audit-record-retention) Retention | Locks the S3 checkpoints, not the log | Keeping the log |
| [AU-12](#au-12-audit-record-generation) Generation | Records at each enforcement point | Turning it on everywhere |

## AU-2 Event logging

| Component | What is recorded | On by default |
|---|---|---|
| Gateway | Start, policy bundle loaded or rejected, blocklist changes, failed sign-ins, refused requests, each request, input, DLP and output findings, tool and MCP decisions, responses, errors | Yes: `audit.file` is required |
| LiteLLM guardrail | The [event table](../LITELLM.md#audit-events), including `litellm_start` with each policy file's hash | Yes: `agentsec_audit_log` is required |
| PDP | `pdp_decision` for each check, the tool guard's records, `injection_signal` for a tool result that looks like an injection, session resets | No: `--audit` |
| Claude Code hook | `tool_request`, `tool_decision`, `dlp_match`, results that look like an injection | No: `--audit` |
| `ToolGuard` in your code | `tool_request`, `tool_decision`, `approval`, `dlp_match`, `policy_hook`, `egress_blocked`, `tool_result` (when it runs the tool and the tool returns) | No: pass `audit=` |

- **You:** choose the event types your policy needs, agree them with the other teams that need audit data (AU-2b), write down why they are enough, review the choice, and pass `--audit` or `audit=` where it is off.
- **Not covered:**
  - No component writes a stop record, and a successful sign-in has no record of its own: the request that follows names the user.
  - The gateway limits records of failed sign-ins and some refusals, so a flood cannot fill the disk. What it leaves out is counted in a log warning, not in the audit log.
  - The PDP refuses some requests without a `pdp_decision`: 400, 401, 429 and similar, a 403 behind Envoy for a body or identity it cannot use, and its own faults during a check, such as a session record it cannot read (500, or 403 behind Envoy). Those go to its process log on stderr only.
  - On `/mcp`, the gateway refuses a session id that belongs to another user or has ended (404), and too many open sessions (429), without saying so in the log: the `gateway_mcp_request` record has no `action` and no status.
  - The gateway writes no record for a connection its HTTP server ends itself: over `limits.max_connections` (503), a request head that is too slow, a failed mTLS handshake, or a client that stops reading its answer and is reset. In the last case the request can be on record as allowed although the client did not get the whole answer.
  - When a tool that `ToolGuard` runs raises an error, there is no `tool_result` and no record of the failure.
  - Behind Envoy, the PDP allows two things without a record: a request with no body (`GET`, `HEAD`, `DELETE`, `OPTIONS`) and every MCP message that is not `tools/call`, such as `resources/read`.
  - The hook blocks without a record when a prompt holds a live credential, when it fails or runs out of time, and, with `hook-remote`, when its local commit check refuses or the PDP cannot be reached.
  - When the hook asks a person, their answer is not recorded, nor whether the tool ran.

Code: `gateway/app/core.py` (`_log_rejection`), `pdp/engine.py` (`_finish`), `pdp/server.py` (`_fail`, `_envoy`), `integrations/claude_code.py` (`handle`, `_prompt`), all under `src/agentsec/`.

## AU-3 Content of audit records

- **agentsec:** each record has `event`, `ts`, `actor`, `session_id` ([what it means](#au-6-review-analysis-and-reporting)) and `seq`. Decision records in the gateway and LiteLLM, and every `tool_decision`, add `action`, `reason_code` (unless it is an allow) and, in monitor mode, `would_block` ([fields](../AUDIT.md#5b-decisions-in-gateway-and-litellm-records)). `pdp_decision` has them in `data`.
- **AU-3(1), more detail:** gateway and LiteLLM request records carry the model, the mode and `policy_rev`, the revision of the policy that decided.
- **AU-3(3), limit PII:** secrets and PII that a rule matches are redacted before the record is hashed. The gateway and LiteLLM also replace strings over 64 characters with a hash and length unless you turn content logging on, except in decision fields such as `reasons`, `error` and `signals`. The PDP, the hook and `AuditLogger` in your code keep redacted text, up to 4,000 characters a field, less when a cut field may end in part of a secret ([details](../AUDIT.md)). `log_content=False` changes that for a logger you make.
- **You:** give agentsec an identity it can trust: `actor` is what your proxy, token or code says it is. Set `AGENTSEC_REPLICA_ID` for the PDP, the hook, LiteLLM and your own code.
- **Not covered:**
  - **Who, for the hook and the PDP (AU-3f).** Their tool records have the actor `claude-code`, never the person or the caller. In the PDP, `pdp_decision` names the caller and, for a tool check, the tool; `tool_decision` names only the tool. No id joins one call's two records ([how to match them](#au-6-review-analysis-and-reporting)).
  - **Where (AU-3c).** Only the gateway always writes `replica_id`. Elsewhere, without `AGENTSEC_REPLICA_ID`, a record does not say which host it came from.
  - **Source (AU-3d).** The client's address is only on refused, failed sign-in and error records of the gateway.
  - With `--block-approvals`, a call the hook blocked still has the verdict `needs_approval`. Alert on `action`.
  - PDP and hook records have no `policy_rev`.
  - Redaction misses formats it has no rule for, and the start of a value over 4,096 characters with blanks in it whose credential name comes only after it. An email address used as the `actor` is kept.
  - A log is never redacted again: records written by an earlier version can hold secrets that this one redacts, such as session cookies and Laravel Sanctum tokens ([changelog](../../CHANGELOG.md)). Restrict access to those logs and rotate what they may hold.

## AU-4 Audit log storage capacity

- **agentsec:** `AGENTSEC_AUDIT_MAX_BYTES` closes a full file as a segment and goes on with the same chain in a new one. `AGENTSEC_AUDIT_MAX_TOTAL_BYTES` refuses records past a total. Nothing is deleted. [Details](../AUDIT.md#3b-size-limits-rotation-and-a-full-disk).
- **AU-4(1), transfer to alternate storage:** the gateway feeds your SIEM (`audit.siem`) and resumes after a restart or a rotation from a cursor beside the audit file, [at least once](../GATEWAY.md#siem-export) over HTTPS. Syslog does not acknowledge records, so one can be lost without being counted, for example when the collector closes the connection.
- **You:** size the volume for as long as you keep the log on it, set both limits (off by default, so the file grows until the disk is full), and archive closed segments, oldest first. Move `<audit file>.seg-N` away only when all three hold:
  1. Every feed you still use has delivered it: the `seq` in each `<audit file>.<id>.cursor` is `N` or more. Otherwise the feed counts the records as dropped and the SIEM never gets them.
  2. A signed checkpoint after `N` is stored, so that `--start-seq N+1` can verify what is left.
  3. It is not the newest segment, which the logger may need after a crash.
- **At the total limit** the gateway refuses requests, and once stopped it does not start again. Raise the limit, start it, wait until `agentsec_gateway_siem_backlog_records` is 0, then archive.
- **Not covered:**
  - agentsec does not move segments anywhere or check these three rules. `audit.cef_file` has no limit. The limits are per file, and LiteLLM writes one file per worker.
  - The feed is a copy, not the record. A record that is too large or that the collector refuses goes as a stub, and is dropped if the stub is refused as invalid too (400, 413 or 422). After 10 such records in a row, or for any other refusal, the feed keeps the record and retries, so the backlog grows. A new feed, a changed URL or format, and the first start after an upgrade from a version without cursors begin at the current record. Ship older ones from the audit file.

## AU-5 Response to audit logging process failures

| When a record cannot be written | Result | What may have happened already |
|---|---|---|
| Gateway | 503. A holdback stream that has started ends with an error event and no `[DONE]` (500 if nothing was sent yet); an MCP call gets an MCP error in an HTTP 200 | The record of the request comes before the forward, those of the answer after it. If one of these fails, the model has the prompt, or the MCP tool has run. A holdback stream may have sent some or all of the text |
| PDP | 500, which agentsec's own clients treat as a deny; 403 on the Envoy path, so that Envoy denies even with `failure_mode_allow: true` | On a tool result check, the tool has run |
| Claude Code hook | Exit code 2: the call is blocked | On `PostToolUse`, the tool has run |
| LiteLLM, enforce mode | The request is refused or the answer withheld. One exception: if removing a provider's response headers from an upstream error cannot be recorded, the error still goes to the client, without any provider headers | For an answer, the model has the prompt |
| LiteLLM, monitor mode | **The request goes through, unrecorded** | |
| `ToolGuard` in your code | The error is raised to your code | For `tool_result`, the tool has run |

- **AU-5(1), capacity warning:** a log line, and a metric in the gateway and PDP, when the disk has under 128 MiB free or 80% of the total limit is used. These thresholds are fixed: if your baseline sets another percentage, alert on the volume yourself. Under 16 MiB free, or with little of the total limit left, the gateway's `/readyz` turns 503 `audit_unwritable` and LiteLLM does not start.
- **AU-5(2), real-time alerts:** the gateway has metrics for failed writes, low storage, SIEM backlog, records a SIEM feed dropped and failing anchors, with [example rules](../../examples/grafana/alerts.yaml). The PDP has metrics for low storage and failing anchors, without example rules. `/readyz` turns 503 `audit_unanchored` when anchoring fails and records have waited more than three intervals for a checkpoint in S3 or a WORM directory. Rekor does not count, since it keeps only a hash.
- **AU-5(4), shutdown on failure:** the table above. It stops agent traffic through agentsec, not the system around it.
- **You:** load the rules and route them to a person. Alert on `agentsec`'s own log for LiteLLM and the hook, which have no audit metrics. Register the hook with [`"onFailure": "block"`](../SANDBOX.md#claude-code-hook): without it, a hook that crashes or that Claude Code times out lets the call run, unrecorded. A hook killed while it scans a tool result (`PostToolUse`) writes no audit record either, but it leaves a mark in `--state-dir`, so the session counts as tainted from its next tool call.
- **Not covered:**
  - agentsec notifies nobody itself.
  - There is no alternate logging path (AU-5(5)): a SIEM feed does not stand in for a failed audit file.
  - Some records are best effort, and traffic goes on or stays refused without them: `gateway_rejected`, `gateway_error`, `audit_anchor_failed` (tried again later), `litellm_error`, `litellm_opt_out_ignored`, `litellm_call_end`, `litellm_count_withheld`, `litellm_response_headers_failed` for an upstream error, `litellm_final_body_blocked` (in monitor mode that body went out), and what the gateway finds in the text a cut-off stream had already sent (`gateway_output_violation_after_delivery`, `gateway_check_timeout`).

## AU-6 Review, analysis and reporting

- **AU-6(1) and (4), automated process integration and central review:** the gateway's live feed sends CEF or JSON. OCSF comes from `audit-export` or your code, OpenTelemetry from your code. Blocks have a stable `reason_code` to alert on; an allow has none. CEF and OCSF files, not a live feed, were [ingested into OpenSearch](../evidence/siem/README.md) with agentsec 0.26.0 and queried; Splunk and Sentinel were not tried.
- **AU-6(3), correlation:** join records across instances by `actor`, `replica_id` and UTC time. `session_id` groups less than its name says:

  | Component | `session_id` is | To follow a session |
  |---|---|---|
  | Gateway | One request. On `/mcp`, the list, call and result records of one user share an id until a restart or eviction, and each `gateway_mcp_request` has its own | `actor` and time |
  | LiteLLM | One model call (a hash of the key and call id) | `actor` and time |
  | Hook | Random for each run | `data.tool_session` on tool records: Claude Code's session id |
  | PDP | Random for each record group | `data.tool_session` on tool records: a hash of the caller and its bound session. `pdp_decision` has it for tool calls and tool results |
  | Your code | One `AuditLogger`, or the id you pass | The same |

  The gateway's [risk window](../GATEWAY.md#cross-request-risk-window) counts one user's flagged requests over time.
- **You:** decide who reviews, how often and what counts as unusual, then do it, report findings and adjust the level of review when the risk changes (AU-6c). Start with [the SOC page](../start/SOC.md).
- **Not covered:** agentsec reviews nothing, opens no case and does not correlate with non-agentsec logs. A `pdp_decision` has no id of its `tool_decision`: match them by `data.tool_session`, `data.tool` and time. Parallel calls of one session to one tool cannot be told apart. `data.tool_session` is the SHA-256 of the caller's name (with a bound session: of the caller, a NUL byte and the session). A `pdp_decision` written by 1.5.0 or older has neither field: match it by time.

## AU-7 Audit record reduction and report generation

- **agentsec:** `agentsec audit summary` counts events and decisions and lists the ten most denied tools and actors, as text or JSON. It gives no report on a log that fails verification, unless you pass `--no-verify`. `agentsec audit-export` prints the log as OCSF. Both read the log and its closed segments without changing them, and take `--start-seq` (with a signed checkpoint) when older segments are archived.
- **AU-7(1), automatic processing:** `summary` filters by `--since`, `--until`, `--actor` and `--event`.
- **You:** use a SIEM for anything else. `audit-export` verifies as it prints: on a tampered log the records before the bad one are already out when it exits with 1. Check the exit code before you load the output (a pipe hides it), or pass `--checkpoint`, which prints nothing until the whole log has passed.
- **Not covered:** no filter by tool, reason code, session or content, no free search, no sorting. `audit-export` has no filters. Each command reads one log, so reports over several replicas need a SIEM.

Code: `src/agentsec/commands/audit.py`, `src/agentsec/commands/audit_keys.py`.

## AU-8 Time stamps

- **agentsec:** `ts` is ISO 8601 in UTC with a `+00:00` offset and microseconds. The fraction is left out when it is exactly zero, so do not parse a fixed width. CEF and OCSF exports carry milliseconds. `seq` gives the order within one log even if the clock moves.
- **You:** synchronize the clock of every host that runs agentsec (NTP or your platform's service; SC-45) and monitor its drift. `ts` is only as accurate as that clock.
- **Not covered:** agentsec does not check the clock. A passing `audit verify` is evidence that `ts` was not changed after the write, within the [limits under AU-9](#au-9-protection-of-audit-information), not that it was right, and it does not flag times that go backwards.

Code: `AuditLogger` in `src/agentsec/middleware/audit.py`.

## AU-9 Protection of audit information

- **agentsec:** an HMAC-SHA256 chain shows edits and deletions, but not a cut tail. Signed checkpoints kept elsewhere also show a rebuilt log and a tail cut before the newest checkpoint. The [threat table](../AUDIT.md#threat-model-in-one-table) says which attacker each one catches. New files are 0600 in the gateway and 0640 elsewhere (POSIX).
- **AU-9(2), separate storage:** this is about the records, and they leave the host only if you ship them. Checkpoints hold hashes, not records. They are on a separate system in S3 Object Lock or Rekor (which keeps only a hash of each), and in a WORM directory only if it is a mount from another system: [a local one](../AUDIT.md#3-signed-checkpoints-and-automatic-anchoring) belongs to the agent's account and only stops accidents.
- **AU-9(3), cryptographic protection:** HMAC-SHA256 and Ed25519. agentsec claims [no FIPS 140 validation](../KEYS.md#what-is-and-is-not-fips-140-validated).
- **You:**
  - Set `AGENTSEC_AUDIT_KEY` and keep it from whoever can write the log.
  - Turn on anchoring (off by default) and set `AGENTSEC_AUDIT_SIGNING_KEY`. Without it S3 and WORM checkpoints are stored unsigned, and `--pubkey` and `--start-seq` cannot be used with them. The gateway image has no `boto3`, so S3 anchors need an image you extend.
  - Run `agentsec audit verify` on a schedule from another host, and alert a named person when it exits with anything but 0 (AU-9b).
  - Limit who can manage audit logging (AU-9(4)), who can read the logs and who can replace the agentsec install, the verifier and their config, since the control covers audit tools too. Encrypt the volume.
- **Not covered:** tampering is detected, not prevented, and only when someone runs `audit verify`; agentsec alerts nobody. Anyone who can write the log can cut off the records after the newest checkpoint, without the key and undetected; with the key they can also rewrite them. By default a checkpoint is due every 1,000 records or 5 minutes, and at once after an enforced block. A compromised host can write false records. agentsec does not encrypt the log, has no roles for reading it and does not check its own program files.

## AU-10 Non-repudiation

agentsec does not provide non-repudiation of an action, whether by a person or by an agent acting for one. These records support an investigation:

- **Chain (HMAC):** the key is shared by writer and verifier, so a valid record shows that a key holder wrote it, not which one.
- **Checkpoints (Ed25519, with a signing key):** the signature shows that the holder of the signing key vouched for the log up to one `seq`. That is a service, not a person.
- **PDP credentials (Ed25519, with `--signing-key`):** the signature shows that the PDP allowed one tool with exactly these arguments for one caller. Neither the credential nor its `jti` is written to the audit log.
- **Approvals:** with `WebhookApprover(audit=..., identity=...)`, `approval_answered` has the user name your SSO proxy or token identified in `data.approved_by`. An email address there is redacted to `[REDACTED:email]`, so the record then names nobody (with `email_key` set on the `AuditLogger` it is a keyed hash you can match): have the proxy send a user name or id that is not an email address. Without `identity` it names nobody. The gateway's `approvals` also writes the approver as the record's `actor`, which is not redacted.

- **You:** strong authentication, no shared accounts or tokens, custody of the signing keys, and the identity provider's own logs.
- **Not covered:** no user or agent signs a record, and no record carries the proof of identity behind `actor`.

Code: `pdp/engine.py`, `pdp/credentials.py` and `sandbox/approvers.py` under `src/agentsec/`.

## AU-11 Audit record retention

**agentsec does not keep the log for you.** It sets how long the S3 checkpoints are locked, which is a different thing.

| What | Who keeps it | For how long |
|---|---|---|
| The audit log and its closed segments | You | Your retention policy. agentsec has no setting for it and never deletes a segment |
| S3 checkpoints (`seq`, hash, time, replica and key ids, signature; no record content) | S3 Object Lock, set by agentsec | `AGENTSEC_AUDIT_ANCHOR_S3_RETAIN_DAYS`: 1 to 36500 days, default 400 (a product default, not a compliance value) |
| Checkpoints in a WORM directory or Rekor | You, or the Rekor operator | agentsec sets nothing |
| SIEM copy | You | The SIEM's retention setting |
| Chain keys and checkpoint public keys, retired ones too | You | At least as long as the logs they verify |

- **You:** ship the log to storage with its own retention, such as S3 Object Lock with a lifecycle rule, and follow the [archiving rules](#au-4-audit-log-storage-capacity). Lock checkpoints at least as long as you keep the log. [Details](../AUDIT.md#3a-retention-who-keeps-what); the [LiteLLM on AWS example](../../examples/litellm/aws/README.md) shows one setup.
- **AU-11(1), long-term retrieval:** old logs verify only with their keys. With older segments archived, `audit verify --start-seq` checks the rest against a signed checkpoint and says what it did not check. To check the whole log, put every segment back beside the file.
- **Not covered:** legal holds, disposal, and proof that you kept a log you no longer have.

## AU-12 Audit record generation

- **agentsec:** each component in the AU-2 table writes its records where it makes the decision, with the [AU-3 content and gaps](#au-3-content-of-audit-records). The decisions it does not record are listed under [AU-2](#au-2-event-logging).
- **AU-12(1), time-correlated trail:** every record has a UTC `ts`. Each replica or worker has its own file and chain; merging them is your SIEM's job.
- **AU-12(2), standard format:** JSON lines, with CEF, OCSF and OpenTelemetry exports.
- **You:** route all agent traffic through a component that logs. A model or tool reached around agentsec leaves no record. Control who can change the config, environment and policy that agentsec reads.
- **Not covered:**
  - AU-12b: you cannot select which event types are logged. You choose the components, whether their audit is on, and content logging.
  - AU-12(3): there is no command for changing logging while it runs. Most changes to audit settings, such as limits, feeds, anchors and content logging, are not recorded. These are: a gateway or PDP start with `AGENTSEC_AUDIT_KEY=none` (`audit_chain_unkeyed`; going on with an old unkeyed log while the variable is unset gives only a log warning), a key rotation (`audit_key_rotation`), a server start in monitor mode (`profile_downgrade`) and a signed policy bundle (`gateway_bundle_loaded`).
