# Design: data-loss prevention for credentials, non-human identities and PII

Status: design approved 2026-11-23; implemented in #148, #149 and the follow-up PR. The admin dashboard named below was removed in 0.26.0; use `/metrics` (`agentsec_gateway_dlp_matches_total`, see [docs/GATEWAY.md](../GATEWAY.md#metrics-and-readiness)); the Grafana example has no DLP panel. Owner: TBD.

## Problem

An injected or careless model can move sensitive data out of the system in three ways: in the arguments of a tool call (`send_email`, `http_post`, an MCP tool on another server), in the text it answers with, and in what a tool returns to it that it then repeats. The toolkit already detects and redacts some of this, but the checks grew one at a time and each surface has its own fixed behaviour:

| Surface | Today (0.12.0) | Code |
|---|---|---|
| Model answer text | Secrets and PII (SSN, payment card) redacted, always | `OutputGuard.default` (`SecretLeakValidator`, `PIIValidator`) via `AgentMiddleware.screen_output`; gateway `_check_response` and `Holdback` |
| Tool-call arguments, gateway model path | Secrets: call withheld. PII: not checked | `GroupPolicy.argument_guard` in `app.py` `_check_response` |
| Tool-call arguments, gateway MCP path | **Not checked** for secrets or PII; only the tool policy runs | `mcp.py` `_call_tool` -> `GuardedMCPClient.call_tool` -> `ToolGuard` |
| Tool-call arguments, library users | **Not checked**; `ToolGuard.evaluate` knows nothing about secrets | `sandbox/guard.py` |
| MCP tool results | Secrets redacted (withheld if redaction fails). PII: not checked | `mcp.py` `_screen` |
| Request sent to a model upstream | Per upstream `outbound.on_secret: off/block/redact`, secrets only | `outbound.py`, `app.py` `_screen_outbound` |
| Audit log fields | Secrets and PII redacted, always | `AuditLogger._clean*` |

So an operator cannot say "block cloud keys in tool calls, redact card numbers in answers, and only watch email addresses", cannot see PII leaving through tool arguments at all, and the MCP and library paths miss secrets in arguments entirely.

This design replaces those fixed behaviours with one policy: each data category gets a mode (`monitor`, `redact`, `block`) per surface, with a shared detector set, an audited allowlist for false positives, and audit records that never hold the sensitive value.

## Non-goals

- **Names, addresses, free-text PII.** Detection stays pattern based. Named-entity models are slow, nondeterministic and need a model dependency; they can plug in later as a custom detector source.
- **Encoded or paraphrased data.** Base64, hex, spaced-out digits, "five five five...", or a value split across two tool calls will get past a pattern check. See "Limits".
- **Files and attachments.** Binary parts cannot be scanned. They stay governed by the existing rules (refused by `outbound.on_secret`, withheld from MCP results).
- **Data at rest or in the model provider's hands.** This guards what crosses the gateway or the middleware. It is not a classifier for stored data.

## Categories and detector sources

There is one detector set, the `_RULES` table in `middleware/redact.py`. It stays the single source of truth so the audit log, the output guard and DLP cannot drift apart. Each rule already carries a `kind`; DLP adds a mapping from kind to category in a new `middleware/dlp.py`. `Finding.category` (`secret`/`pii`) keeps its meaning, so nothing that imports it breaks.

| DLP category | Meaning | Detector kinds |
|---|---|---|
| `credentials` | A secret recognised by its context: a field name, a header, a flag, a URL position | `password_assignment`, `secret_assignment`, `cli_credential`, `url_credentials`, `authorization_header`, `basic_auth`, `bearer_token`, `cookie_header`, `jwt`, `private_key_block`, `password_hash` |
| `nhi` (non-human identities) | A machine credential recognised by its own issuer format, with no context needed | `aws_access_key_id`, `aws_secret_access_key`, `github_token`, `github_fine_grained_pat`, `gitlab_token`, `npm_token`, `huggingface_token`, `slack_token`, `slack_webhook`, `stripe_api_key`, `anthropic_api_key`, `openai_style_api_key`, `google_api_key`, `google_oauth_token`, `gateway_access_token`, `pypi_token`, `tailscale_key` |
| `pii` | Personal data with a checkable shape | `us_ssn`, `payment_card`, `email` (new) |

A kind missing from the map is a startup error (enforced by a test), so a new rule cannot land without a category.

An unquoted value that only names a credential is not one: a variable whose name ends in a credential word (`password = password`, `self.token = token`) or an upper-case constant whose name ends in `_` and one (`password=DB_PASSWORD`, `api_key=OPENAI_API_KEY`), a type (`password: str`), an attribute chain one of whose names is a credential name (`settings.SECRET_KEY`, `process.env.OPENAI_API_KEY!`; `Correct.Horse.Battery.Staple` names none, so it is a value), `None`, a variable reference (`${DB_PASSWORD}`), a placeholder (`your-api-key-here`, `<password>`), a string that only interpolates a variable (`f"Bearer {access_token}"`), or a call or subscript whose only literals are lookup keys or empty (`os.getenv("DB_PASSWORD")`, `os.environ["API_KEY"]`, `headers.get("Authorization", "")`, `getpass()`, `secrets.token_hex(32)`). A lookup key is the first literal of a `get*`, `*env`, `fetch`, `var`, `input`, `prompt` or `pop` call (after an optional `keyword=`), or of a subscript. After an environment variable (`DB_PASSWORD=`), a CLI flag (`--password=`) or a URL parameter (`?token=`), a credential-like name is a value (`DB_PASSWORD=postgres_password`). Any other literal is a value, so the fallbacks below are still caught, and a value over 256 characters is kept as found.

A number of up to 4 digits may follow a credential name (`password1`, `API_KEY_2`, `session_token2`, `credential_1`). Not after `pass`, `pw`, `sig`, `auth` or `token` alone (`token1: ok` is test output): the argument scan and the audit log, which see real keys, do read `token1`, `auth1` and `consumerKey` as credentials. Under the name `credential`, an unquoted value of letters, dots, dashes and underscores only (up to 40) is a name (`credential=azure_cred`, `credential: managed-identity`), and a table column headed `credential` holds only cells with 6 or more characters in a row and a digit. An SPDX id under `license_key` is not a value. Not read as credential names: a letter or word after the name (`password_v2`, `password_old`), a number after a blank, dot or bracket (`password[1]`), and the flags `--credential`, `--license-key` and `--password1`.

When the value after a credential field name is a call or a fallback expression rather than a literal (`os.environ.get("X", "lit")`, `getenv("X") or "lit"`, `process.env.X || "lit"`, `new String("lit")`, `ConvertTo-SecureString "lit"`), `password_assignment`/`secret_assignment` redact it up to the last quoted literal or closing bracket before the next `;` or the line end. A bracket closed on a later line (a call that black or ruff-format wraps, up to 3 brackets deep) and a backslash line continuation carry the value onto the next lines; a fallback on a new line with no open bracket or continuation is not covered. This fails closed: a later field on the same line (`, "user": "app"`) is redacted with it.

On every text surface, a credential field, `Authorization`/`Proxy-Authorization`/`Authentication-Info` or `Cookie`/`Set-Cookie` whose value is a JSON or JS list (`{"Authorization":["Basic ..."]}` from Go's `json.Marshal(http.Header)`, `'set-cookie': [ 'sid=...', 'csrf=...' ]` from Node's `res.headers`, single-line or wrapped) is redacted from the first element to the last, as `["[REDACTED:<kind>]"]`. For a header list the first element must look like the credential the single-value rule takes (a scheme and a value, a 12-character token or auth-params for `Authorization`; `name=value` for a cookie), so a role list such as `"authorization": ["read"]` stays. The header rules also accept a key and value in backslash-escaped quotes (`\"Authorization\":\"Basic ...\"`, JSON inside a JSON string), as the assignment rules do, including Digest auth-params quoted that way (`response=\"...\"`), and redaction leaves that JSON parseable. A later list element may switch quotes (`"it's"` in Node or Python repr), and Go's unquoted `map[Authorization:[Basic ...]]` is taken too.

### Detector changes

The existing rules are kept as they are: they have a long tail of regression tests and ReDoS fixes. Changes:

- **`email` (new, `pii`).** Local part 1-64 characters from the RFC 5322 atom set, `@`, a domain of dot-separated labels (each 1-63, total up to 253) ending in a 2-63 letter TLD. Bounded quantifiers and possessive groups, so it stays linear on `a@a@a@...`. Not added to the audit log's always-on redaction (see "Audit records").
- **`payment_card`: cut false positives.** Today any 13-19 digit run that passes Luhn matches, so one random order number or timestamp in ten is a "card". Add: a known issuer prefix (4; 51-55 and 2221-2720; 34, 37; 6011, 644-649, 65; 35; 30, 36, 38, 39; 62), a length valid for that issuer, and consistent separators (all spaces, all dashes, or none, in 4-digit groups or the Amex 4-6-5 shape).
- **`us_ssn`: spaced form.** Add `123 45 6789`. A bare 9-digit run matches only within 20 characters after `ssn`, `social security` or `tin` (case-insensitive), because bare 9-digit numbers are everywhere.
- **New `nhi` kinds**, each from the issuer's published token format and each with positive and negative tests: GitLab runner/deploy/feed tokens (`glrt-`, `gldt-`, `glft-`), SendGrid (`SG.<22>.<43>`), DigitalOcean (`dop_v1_`, `doo_v1_`), Shopify (`shpat_`, `shpss_`), Databricks (`dapi` + 32 hex), Azure storage connection strings (`AccountKey=` is already caught by `secret_assignment`; the new rule names it `azure_storage_key` so it maps to `nhi`). gitleaks' MIT-licensed rule set is a useful cross-check for formats; it is not vendored.

### Custom detectors

Operators can add patterns for their own token formats (an internal `acme_live_...` key, an employee ID):

```yaml
dlp:
  detectors:
    - kind: acme_service_token
      category: nhi
      pattern: 'acme_(?:live|test)_[A-Za-z0-9]{32}'
      examples: ["acme_live_<32 chars>"]       # must match at load
      counter_examples: ["acme_live_short"]     # must not match at load
```

At load, each pattern must compile, be at most 512 characters, match every `examples` entry and no `counter_examples` entry, and scan a 64 KB adversarial string (built from the pattern's own literal characters repeated) in under 50 ms. A failure is a config error. Custom kinds must not reuse a built-in kind name.

## Where the check runs

DLP is one function, `DlpPolicy.scan(text, surface) -> DlpResult`, called from the places that already scan. It runs `find_sensitive` **once** per string (with the same raw-text passes as audit-log redaction, so a zero-width or superscript character right after a key or SSN does not hide it) and applies each finding's category mode for that surface. Today the output path calls `redact_text` up to six times per answer (check, sanitise and recheck for each of two validators), so a single pass is also the main performance win.

| Surface name | What is scanned | Hook |
|---|---|---|
| `output` | Model answer text, buffered or holdback-streamed | `OutputGuard`: `SecretLeakValidator` and `PIIValidator` are replaced by one `DlpValidator` built from the policy |
| `tool_args` | Every string in a tool call's arguments, keys included, walked as the audit logger walks them; JSON numbers are scanned as their decimal text. A value under a credential key or header name (`{"password": x}`, `{"Authorization": x}`, a `[name, value]` pair in a list of pairs, for credential and SSN label names alike) is scanned with its name, as `password: x` or `Authorization: x`, so the assignment and header rules apply; under such a key every string or number in a nested list or dict (`auth=("user", "pw")`, a multi-value header) is scanned the same way, except that a number under a token or secret key is scanned bare (not as a secret, but card and SSN rules still apply), and an SSN label key nested under a credential key is also read as `ssn: x`. A value no rule takes that way (`red fox ate pie`, a bare `Authorization: none`) is scanned quoted, so any string of four or more characters under such a key blocks. A value under an SSN label key (`ssn`, `customerSSN`, `tin`, `social_security_number`, `taxpayer_id`) is scanned as `ssn: x` as well as on its own, so a bare 9-digit SSN is found as it is after the label in text and a credential key under the label keeps its own name; the audit log redacts it the same way. The value of a `{name, value}` object (HAR headers, env entries, form fields: `name`, `key`, `label`, `id`, `field` and the like beside `value`, or `type: password`) is scanned under every credential or SSN name the object gives it. An `id` or `field` that is a bare `token`, `auth` or `*_key` (`{"field": "issue_key", "operator": "eq", "value": x}`) names a column, not a secret, unless the key is an API, access, private, session or similar key. A run of two or more strings and numbers in a list (an argv array such as `["mysql", "-P", 3306, "--password", x]`; `null`, a bool, a list or an object ends the run) is also scanned as its command line, joined with spaces, so a flag's value in the next element is a `cli_credential` as it is in `mysql -u root --password x`; a match found only there has a location ending in `.(joined)`, and the audit log redacts it in the element it lies in. The `cli_credential` rules also read the same command as a JSON array in a string (`"--password", "x"`, pretty-printed too); after a `--flag` the quoted value counts only when `]` or another quoted item follows it, so code that names a flag (`@click.option("--password", "password", hide_input=True)`) is left alone. The LiteLLM keyed scan reads the command line as well | `ToolGuard.evaluate`, so the gateway model path, the gateway MCP path and library users all get it. The gateway's separate `argument_guard` keeps only the protected-string check |
| `tool_results` | MCP tool results (text, structured content, resource text) | `mcp.py` `_screen`, using the policy instead of `argument_guard` |
| `upstream` | The whole request the gateway sends to a model upstream. In the LiteLLM plugin, the whole request (tool calls sent as objects, tool and response schemas, the client's metadata) is also scanned the way `tool_args` is, the scalar values of JSON Schema words in tool and response schemas left out, JSON-string arguments decoded, a value under a credential key with its name; a match there refuses, since it cannot be redacted in place | `_screen_outbound`; `outbound.on_secret` becomes a per-upstream override of this surface (see "Configuration") |

Putting the argument check in `ToolGuard.evaluate` closes the two gaps in the table above (MCP path and library). A DLP `block` there becomes a deny reason, so the existing machinery does the rest with no new code: in gateway `enforce` mode the model-path call is stripped and the MCP call returns an error; in `monitor` mode the call goes ahead and the decision is audited.

## Mode semantics

| Mode | What happens to the data | Audit |
|---|---|---|
| `monitor` | Delivered unchanged | `dlp_match` with `action: monitor` |
| `redact` | Each matched span becomes `[REDACTED:<kind>]`; the rest is delivered | `dlp_match` with `action: redact` |
| `block` | The whole unit is withheld: the answer (replaced by `blocked_message`), the tool call (denied), the tool result (MCP error), the upstream request (HTTP 400 `outbound_blocked`) | `dlp_match` with `action: block` |

Rules:

1. **Strictest wins.** Within one unit, any `block` finding blocks the unit; otherwise any `redact` finding redacts. Monitor findings in a unit that is also redacted are still recorded.
2. **Redact in tool arguments means block.** Rewriting an argument changes the action (an email goes to `[REDACTED:email]`, a payment goes to the wrong account). This keeps the current gateway behaviour ("withheld rather than rewritten"). A `redact` setting under `tool_args` is accepted and treated as `block`, and the config loader logs that once.
3. **Group `mode: monitor` overrides.** A gateway group in monitor mode never changes traffic: every finding is recorded with `enforced: false` and the action enforce would have taken, as every other gateway check does today.
4. **Fail closed.** If a redacted unit still has a finding when rescanned (an overlap the redactor could not remove), it is blocked, as `OutputGuard` already does. If text is over the scan limit and any category is `redact` or `block` on that surface, the unit is blocked; if all are `monitor`, it is delivered and audited as a `dlp_match` with kind `scan_limit`. A detector exception blocks the unit.
5. **No `off` mode.** `monitor` is the floor. A category nobody can see is how leaks go unnoticed for months; the allowlist is how legitimate traffic is let through.

## Configuration

One `dlp` section. In the gateway it sits in each bundle group entry (next to `output` and `input`), or at the top level of `gateway.yaml` in single-policy mode. Library users build it with `DlpPolicy.from_dict()` and pass it to `OutputGuard.default(dlp=...)` and `ToolGuard(dlp=...)`. Loading is strict like the rest of the policy: unknown keys, categories, surfaces or modes are errors.

```yaml
dlp:
  categories:
    credentials: {output: redact, tool_args: block, tool_results: redact, upstream: redact}
    nhi:         {output: redact, tool_args: block, tool_results: redact, upstream: block}
    pii:
      output: redact
      tool_args: monitor
      tool_results: monitor
      upstream: monitor
      kinds:                       # optional per-kind override of the category mode
        email: {output: monitor}
  detectors: []                    # custom detectors, see above
  allow: []                        # see "False positives and the allowlist"
  fingerprint_key: env:AGENTSEC_DLP_FINGERPRINT_KEY   # see "Audit records"
```

Per upstream, `upstreams.<name>.outbound.on_secret` keeps working and means "this mode for `credentials` and `nhi` on the `upstream` surface for this upstream". A new optional `upstreams.<name>.outbound.on_pii` does the same for `pii`. That lets an operator block PII to a third-party provider while allowing it to a self-hosted model.

### Defaults

With no `dlp` section, behaviour matches 0.12.0 except where 0.12.0 had a gap:

| | output | tool_args | tool_results | upstream |
|---|---|---|---|---|
| `credentials` | redact | block | redact | as `on_secret` (default off = monitor) |
| `nhi` | redact | block | redact | as `on_secret` |
| `pii` (`us_ssn`, `payment_card`) | redact | **monitor** (new) | **monitor** (new) | monitor |
| `pii` (`email`, new) | **monitor** | monitor | monitor | monitor |

Changes a 0.12.x user will see: secrets in MCP tool arguments and library tool arguments are now denied (they were not checked), and PII in arguments and results now shows up in audit. Email is monitor-only by default because answers and tool calls legitimately contain addresses (`send_email`); switching it to `redact` in output is one line.

## False positives and the allowlist

Pattern detection will hit test data, documentation examples and legitimate business values. Three layers, in order:

1. **Better detectors** (issuer prefixes and separator rules for cards, context for bare SSNs, above).
2. **Built-in documentation values.** Published example values that are never real: `AKIAIOSFODNN7EXAMPLE` and its documented secret key, the Stripe/Visa/Mastercard test card numbers (`4242 4242 4242 4242` and friends), SSN `078-05-1120`, `example.com`/`example.org`/`example.net` and `.test`/`.invalid` email domains. They are still audited with `allowed_by: builtin`, so a model that leaks a real key next to the example one is still caught.
3. **Operator allowlist**, scoped and expiring:

```yaml
dlp:
  allow:
    - id: support-mailbox            # required, unique; appears in audit
      reason: "replies go to our shared support address"
      owner: platform-security        # required
      expires: 2027-02-28             # required, at most 180 days after the policy's issue date
      kinds: [email]                  # required, at least one
      surfaces: [output, tool_args]   # optional, default all
      tools: [send_email]             # optional, tool_args/tool_results only
      match:                          # exactly one of:
        email_domain: support.example.com
        # hmac_sha256: "<hex>"   keyed hash of the exact matched value, for a specific token or number
        # pattern: '...'                                pii kinds only, full match
```

- **No plaintext secrets in config.** A specific credential or NHI value can only be allowlisted by `hmac_sha256` of the matched span under `fingerprint_key` (`agentsec dlp hash --key <ref>` reads it from stdin and prints the digest). An unkeyed `sha256` was the first design and is refused: like the fingerprint, a plain hash of a password, SSN or card number is reversed by brute force. `pattern` is refused for `credentials` and `nhi`, because a pattern broad enough to be useful there is an off switch. A pattern gets the custom-detector load check on 1,024-character inputs, and a longer value never matches one.
- **Expiry is enforced.** An expired entry stops matching and the gateway audits `dlp_allow_expired` at start and on each bundle load, along with `dlp_allow_expiring` for entries within 14 days of expiry; `agentsec bundle verify` warns about both (the allowlist lives in the bundle, which `policy check` does not read). The limit keeps forgotten exceptions from becoming permanent holes.
- **Every allowlisted hit is audited** as a `dlp_match` with `action: allowed` and `allowed_by: <id>`. The allowlist suppresses the action, never the record.
- **Changes are reviewable.** The allowlist lives in the signed policy bundle, so every change has a revision and a signature, and `policy_rev` on each request ties a decision to the allowlist that made it.

## Audit records

The audit log must show what was found, where and what was done, without becoming a second copy of the data. One `dlp_match` event per finding (capped at 50 per unit; the rest are dropped without an overflow record), bound to the request logger so it carries `actor`, `session_id`, `policy_rev` and `token_id`:

| Field | Example | Note |
|---|---|---|
| `surface` | `tool_args` | |
| `category` | `nhi` | |
| `kind` | `aws_access_key_id` | |
| `tool` | `http_post` | null for `output` and `upstream` |
| `location` | `arguments.headers.Authorization` or `messages[3].content` | JSON path, never content. Keys that themselves match a detector are redacted in the path |
| `offset`, `length` | `112`, `20` | position in that string |
| `fingerprint` | `hmac-sha256:5be0c1d9a2f7e3b4` | see below |
| `action` | `block` | `monitor`, `redact`, `block` or `allowed` |
| `allowed_by` | `support-mailbox` | only for `allowed` |
| `enforced` | `true` | false under group `mode: monitor` |

What is never recorded: the value, any prefix or suffix of it (`Finding.preview()`, which shows four characters, is not used: four digits of an SSN or card are themselves regulated), or the surrounding text. The existing audit rules also still apply: `MODEL_OUTPUT` records the text after DLP, and the logger's own redaction runs on every field, JSON numbers included (a number that redacts as its decimal text is logged as that redacted text).

**Fingerprint.** Analysts need to tell "the same key leaked 40 times" from "40 different keys". A plain SHA-256 cannot be used: there are only about 10^9 SSNs and a similar number of plausible card numbers, so an unkeyed hash is reversed by brute force in minutes. The fingerprint is HMAC-SHA256 of the matched span with `fingerprint_key` (an `env:` or `file:` reference resolved by the existing `resolve_secret`, at least 32 bytes), truncated to 64 bits. Without a key, the `fingerprint` field is omitted and the gateway logs a startup warning; it does not invent a per-process key, because fingerprints that change on restart mislead more than they help. Rotating the key breaks correlation across the rotation, which is acceptable and documented.

**Email in the audit log.** The audit logger's always-on redaction does not gain the `email` rule, because the OIDC user (`actor`) is often an email address and redacting it would break attribution. Instead, email addresses in logged content (data values, not `actor`, `session_id` or `event`) are replaced. With `fingerprint_key` set they become `[EMAIL:hmac-sha256:<16 hex>]`, the same value as that address's DLP fingerprint, so repeats correlate. Without a key they become `[REDACTED:email]`, never an unkeyed hash, which anyone who guesses an address could confirm. Approved by Dusty on 2026-11-23.

**SIEM and metrics.** CEF severity: `dlp_match` 7 when `action` is `block`, 5 for `redact`, 3 for `monitor` and `allowed`. Metrics: `agentsec_gateway_dlp_matches_total{category,surface,action}` (no `kind` label, to keep cardinality bounded with custom detectors). The dashboard gets one row per category with block/redact/monitor counts.

## Performance limits

Measured on the cloud dev container (Python 3.13) with the current rule set: `find_sensitive` costs about 0.56 ms per KB of prose (5.6 ms for 10 KB, 114 ms at the 200,000-character cap), and about 1 ms per KB for digit-heavy text, where the card rule does the most work.

- **One pass per string** (above), instead of up to six for an answer today.
- **Per-string cap** stays at `DEFAULT_MAX_SCAN_CHARS` (200,000).
- **Per-unit cap**: 1,000,000 characters in total across all strings in one tool call, result or upstream request, and at most 10,000 strings. Tool-call arguments nested more than 64 levels deep are not walked, and JSON inside JSON strings is decoded 4 strings deep in tool-call arguments and 8 deep for SSN-label reads of an upstream request (as the gateway's escape decoding); a further level that is still valid JSON counts as past the cap, while text that only looks like JSON is scanned as text. Past any of these caps the unit is handled as over the scan limit (blocked if any category is `redact`/`block` on that surface).
- **Streaming**: DLP runs inside `OutputGuard`, so holdback streaming works unchanged. The longest match a detector can produce must fit in the holdback window, or a value could be partly released before it is complete. Config load rejects `holdback_chars` below 256 when `email` (an address can be 254 characters), any `credentials` or `nhi` kind (some rules read up to about 470 characters of context before a short value; the window keeps twice the hold to its left) or a custom detector is `redact` or `block` on `output`; the other built-in PII kinds fit in the 32-character minimum.
- **Budget (planned, not implemented)**: added p95 latency at most 2 ms for a 10 KB answer and at most 15 ms for a 100 KB tool result, to be measured by new rows in `scripts/bench_overhead.py`. As of 0.21.0 the script has no DLP rows and no workflow runs it, so nothing enforces this budget.

## Limits

- **Encoding and splitting.** A model told to base64 a key, space out a card number, or send an SSN in two tool calls defeats any pattern check. Taint gating (deny side-effecting tools after untrusted input) and egress rules remain the main controls against a determined injection. DLP stops the common accidental and naive cases and leaves an audit trail.
- **Encoded text in the library.** `DlpPolicy.scan`, `scan_args` and `redact_text` read text as written: a percent-encoded label (`password%3D...` in a URL or form body), a `\uXXXX`-escaped JSON key (`{"password": ...}`) or an HTML entity (`password&#61;...`) is not decoded first. The gateway decodes its outbound bodies before DLP; a direct library caller that passes encoded text should decode it first. Decoding inside the scanner needs an offset map for every decoder and was left out of round 32.
- **Text in a JSON string.** A quoted string that holds an escaped line break or tab and a word such as `password`, `token` or `key`, or a command that takes a password and an option (`curl -s`, `mysql -h db`, `docker login -u x`; also SQL*Plus `connect u/x@db`) or a `.pgpass` line (a file or a command's output in a tool's JSON answer, or the Python `repr` of a text or bytes) is also read as the text it stands for, up to 3 levels deep, so tables, YAML and heredocs in it are found as they are outside JSON, with the same false positives. JSON in single quotes (`curl -d '{...}'`, SQL, YAML) is read so too; JSON in a CSV cell, with its quotes doubled, is not, nor is JSON in an HTML page with its quotes as `&quot;`: a table or a later line there can keep its secret, and of two credentials on neighbouring lines the second can be delivered. This is a second read of that string: a scan of a JSON answer that is one such string takes about twice as long as without it (100 KB of source code: 0.25 s, not 0.14 s).
- **Control characters that separate fields.** A value is read with U+001C to U+001F dropped, as a client shows it, so columns separated by them can read as one value (`4111`, `1111`, `1111`, `1111` is a card, as it is with spaces between), and a secret right before one is redacted with the text after it. NUL separates fields (`find -print0`), so a secret that is already complete before a NUL ends there: when a token of variable length is split by a NUL past its shortest valid form, the first part is redacted and the rest, which reads the same as a next field, stays. Only vendor tokens, JWTs, bearer tokens, SSNs and cards are looked for across a NUL.
- **Name/value objects with many fields.** `{"name": "DB_PASSWORD", ..., "value": "x"}` text is paired across at most 32 other fields between the two keys; more fields than that hide the pairing from the text rules, as does a field nested more than 3 levels deep. In YAML (`- name: DB_PASSWORD` ... `value: x`) at most 16 lines may sit between the two keys (a nested list deeper than the entry's dash, anchors and tags on the name, and quoted keys are read; the value may be a block scalar, a plain scalar on the next lines or a quoted string across lines). An inline value also withholds up to 256 following lines indented deeper than the entry's keys: a plain scalar's continuation lines, or a quoted value's lines past the 4096-character cap. A credential key's plain value at a line's start (`password: x`, also under a parent key or a `- ` entry) withholds up to 256 following lines indented deeper than the key that each hold one token (no blank inside, not a `#` comment), so a stack trace or a comment under `Password: expired` stays; `KEY=x` lines have no continuation. Dicts passed to `scan_args` are paired structurally, with no such limit.
- **English labels only.** Credential labels are English words (`password`, `passcode`, `pin` (a 4-12 digit value only), `secret`, `token`, `credentials`, ...). A value under a label in another language (`Passwort`, `Kennwort`, `mot de passe`, `contraseña`, `пароль`) is not found unless its shape matches a token rule.
- **Values over several lines.** For a key that starts its line, a quoted value runs on for up to 16 more lines (and may start on the line after its quote, if a quote at a line end closes it). A heredoc and a PowerShell here-string (`@"`, also behind `ConvertTo-SecureString`, a parameter such as `-Password`, `Set-Variable password`, a type, a `(` or `+=`) are read for up to 256 lines to the word or quote that ends them, or for 16 lines with no such end. The shell's `read -r password <<< "x"` is cut unless it only passes on variables or a command's output (`<<< "$(echo "$CREDS" | tr : " ")"`); a command on one line that holds a literal (`<<< "$(echo "x")"`, `` <<< `echo x` ``, `<<< $(cat <<< x)`) is cut whole; one over more lines is not read. Any other quoted value, and a Rust raw string (`r#"..."#`), is read to its line end only.
- **Quoted values that go on past their line.** An answer whose quoted value goes on past its line is withheld by the output guard, except after a quoted label in code (`print('password:', password)`), which reads as a debug line: only the rest of that line is redacted, unless the value may go on. It may when one of the next 16 lines holds a closing quote or backtick, when the next line of code starts with a string (after an operator too: `"password=" +` and `"x"` below it), or when a string on the next lines stands in the same call or list. A string further down in an expression with no brackets (`"password=" + user +`, then `salt + "x"`) is seen only as the next item says.
- **A label string, then the secret as a string of its own.** `print('password:', 'x')` and `"password=" + user + salt + "x"` (on one line or more, with up to 3 names between; joined with `,`, `+`, `.`, `&`, `<<`, `%` or nothing; the label's string may end in `%s` or `{}`: `log.info("password: %s", "x")`) are redacted only when the second string is one word of 8 or more characters with a letter and a digit that does not read as a name, path or URL (`api_key2`, `col-md-12`, `Summer2024`), a date, a template, tag, pattern or format (`{{user1.pw}}`, `[A-Z0-9]{8,}`), or the constant end of a URL or connection string (`&page=1`, `;Port=5432`), or an object's next key (`"a": "password:", "field_10235": ...`). A passphrase with blanks or a word with a number at its end stays there.
- **HTML.** Tags that a browser draws as nothing (`<span>`, `<code>`, `<b>`, `<mark>`, ...) and comments up to 4096 characters (React's `<!-- -->`) are read as nothing, so a secret in highlighted code is found, also when the tags are escaped (`&lt;span&gt;` in a feed, `\u003cspan\u003e` in Go's JSON). `<a>` and unknown tags still separate a label from its value. A password field (`<input type="password" value="x">`) is read past a `<` or `>` in another attribute, but not past a `<` with a letter after it (`placeholder="<yours>"`, `ref={useRef<HTMLInputElement>(null)}`), a `>` in a Jinja tag of its own (`{% if a > b %}`) or in braces more than 3 levels deep.
- **Tables.** Under a CSV, TSV, sqlite3 or psql header that names a credential, up to 16 lines in a row that hold no whole row (blank or short ones) are read over; the table ends at a longer gap, and after a blank line a row must have the header's count of cells. A header with a cell that is no plain name (empty, `usage %`, `site:url`, `"last, first"`) counts only if it has no blank after its separators and no lone bracket, as prose has, and holds no clock time, IP address with a port, IPv6 or e-mail address, path or cell that is a number, price or share, as a row of data (`10:00:00,al,password,ok`; `1042,Can't sign in,password,open`) has. If it holds a URL, or the line right above it is a row with as many cells, it may be data too: then only values that look like a secret (6 or more characters with a digit, not a name such as `oauth2`) are redacted below it. The same goes for its first row when each separator there is followed by a blank, as in prose. A row of plain words and numbers only (`0,al,password,ok`) still reads as a header. A Markdown table ends at a blank line. A header cell may hold a line break within the first 1024 characters of the header. In a CSV dialect that escapes a quote with a backslash and does not double it, a quoted cell that has a line break right before an escaped quote ends the row early.
- **Doubled quotes.** `""` and `''` are read as one quote inside a string that opened with a single one (a JSON column in a CSV, C#'s `@"..."`, SQL's `'...'`), up to 3 levels deep. Two quotes between a separator (also `=>`, `<-`) and a blank, separator, closing bracket or one of `/>#.&` (`password: "",`, `password=""/>`) are an empty string in code, unless a key in doubled quotes stands right before them or the value that starts with the mark is closed by a pair too (`Password=""#x"";`). A value behind a bare name that starts with a blank (`Password="" x""`) is taken for an empty string. A piece cut out of such a string, without the quote that opened it, is not.
- **Separators inside an unquoted password.** A `,`, `;` or `&` is part of the value only where the format around it says so: a URL query or form body (to the `&`), a libpq string beside `host=`, `user=` or another of its fields, a StackExchange.Redis string (to the `,`), and a shell argument (`-e NAME=a,b`, `--password=a,b`, `mysql -pa,b`; not `-o`, and in `--set` only `\,`). Text of the form `name=` after the separator is read as the next field. Elsewhere the value ends there: quote it.
- **XML labels.** A Java properties `<entry key="password">`, a .resx `<data>` and an Apple plist `<string>` also hold a program's labels, so their text is redacted only when it is one word of 6 or more characters with a digit. A comment between a name and its value is read over up to 2048 characters; one inside the value, and tags with a namespace prefix (`<beans:value>`), are not read.
- **PowerShell cmdlets that set a variable.** `Set-Variable`, `New-Variable` and `Set-Item Env:` with a credential's name are read when the name stands before the value (`-Name password -Value 'x'`, `password 'x'`), also with a `:` after a parameter's name, up to 3 other parameters on either side of the name and lines that end in a backtick. Not read: `-Value` before `-Name`, an alias (`sv`, `si`), a shortened parameter (`-Va`), a cast (`([string]'x')`), `New-Item Env:\ -Name password`, `Set-Content Env:`, and a value with neither quotes, `-Value` nor a digit (`Set-Variable password abcdef`): in the output guard's reading it looks like the next line's command.
- **Commands over several lines.** A command's password option (`curl -u`, `mysql -p`, `docker login -p` ...) is also found up to 8 lines after the command's, each ended by a backslash, a caret, or a blank and a backtick. Lines that go on may be of any length; on the line it stands on, the option must come within 200 characters of the command or, after such lines, of that line's start (a longer header or body before `-u` on the same line hides it). The lines that go on are read to the command's end: a `;`, `&` or `|` after a blank or at a line's end, also one in a quoted argument (`-d 'a | b' \` hides a `-u` on a later line). A cluster (`curl -sSu`) and curl's `-U` and `--proxy-user` stop there on one line too. Not read: a line that ends between `curl -u` or a positional argument and its value (`curl -u \`, `sqlplus \`, `net use X: ^`, `rabbitmqctl add_user \`, `htpasswd -b \`). Only a client's name as a word of its own reads on (not `mysql.yml`, `a.zip`). A port map (`-p 3306:3306`, `-p 127.0.0.1:$PORT:80`, `-p localhost:3306:3306`) after a blank is never the password of `mysql`, `mongosh` or `docker login`. Another tool's `-p` behind such a word is still taken for the password (`kubectl patch deployment mysql -p '{...}'`, `docker run --name mysql -p 3306`).
- **Arguments as a YAML list.** `- --password` and the next line's `- x` are read as a flag and its value, unless that item is a flag, a variable (`$(DB_PASSWORD)`), a template or several words without quotes. Not read: a client's short option in such a list (`- redis-cli`, `- -a`, `- x`; `- curl`, `- -u`, `- user:x`).
- **Command-line flag values.** A credential flag's next token is its value unless it looks like a flag: a dash word with no digits, up to 25 characters (`--verbose`, `-v`). Such a word is still the value when it ends the command line (end of line, a closing quote, `;`, `|`, `&`) and has an uppercase letter or is one dash and 4 or more letters (`--password --Hunter-two`, `--password -abcd`, `--password -Xyz`); with more words after it, when it is one dash and 8 or more letters, or 6 or more with a capital after a small letter (`--password -abcdefgh db`, `--password -abCdef db`); and always after `mysqladmin ... password`. A flag cluster is one dash and up to 5 letters, either 1-3 small letters or small letters then 1-3 capitals (`-v`, `-abc`, `mysql --password -sBN`, `-vvvB`); after a mysql-family client (`mysql`, `mysqladmin`, `mysqldump`, `mysqlimport`, `mysqlshow`, `mariadb*`, `.exe` or a path allowed, as the command itself: after the last newline, `;`, `|` or `&` within 512 characters, past a prompt, bracket or quote, wrappers and a path, so `deploy --db mysql --api-key -sBN` is not one), whose `--password` never takes a value after a blank, it is a flag. After a `--password`-style flag of any other command (not a negated one such as `--no-password`), any one-dash word of 2 or more letters is the value (`tool --password -sBN`, `tool --password -abcdef db`, `mysql -e x; tool --password -abc`); a single letter (`-v`, `-q`) and a double-dash word (`--verbose`) stay flags. The same holds in an argv array and for a shell-quoted flag and value (`'--password' 'x'`). `mysqladmin ... password NEW` (also `mysqladmin.exe`) is read with an option before `password` (`mysqladmin -u root password NEW`) or in an argv array. With no option (`mysqladmin password NEW`) it is read when `NEW` looks like a secret (a digit, a capital after a small letter, or a symbol inside), when a mysqladmin command follows it (`status`, `flush-privileges`, `reload`, `shutdown` ...), or when it ends the command line and `mysqladmin` starts the command (line start, a `$` prompt, `;`, `&`, `|`, `(` or a quote before it, then up to 4 wrappers and a path, bare or quoted). A wrapper is `sudo`, `doas`, `env`, `nice`, `ionice`, `time`, `exec`, `command`, `xargs`, `nohup`, `timeout`, `stdbuf` or `taskset` with options, numbers or `VAR=x` as arguments (`sudo -u root --`, `nice -n 5`, `timeout 5`), a `VAR=x` assignment, `ssh [options] host`, or `kubectl`/`oc`/`docker`/`podman exec` and up to 8 words (`kubectl exec db --`): `sudo -u root mysqladmin`, `"C:\Program Files\MySQL\bin\mysqladmin.exe"`. A bare `-p` then a blank takes no value, so `mysqladmin -u root -p password NEW` reads `NEW`. A placeholder (`<new>`, `NEW_PASSWORD`) is never read, so prose such as `mysqladmin password changes require approval` or `Run mysqladmin password first` stays; a lowercase word ending a line that starts with the command (`mysqladmin password reset`) is read as a value. A quoted dash word is the next flag only when the quote closes right after it (`'-v'`); `--password "-abc def"` is a value and redacted whole. In the audit log, a getopt `('-p', value)` pair is not redacted when the value is digits, dots and colons (a port or `docker -p` mapping) or holds a `/` or `\` (`mkdir -p build/out`).
- **A flag or header named in documentation.** Outside `output`, one plain lowercase word with no quotes or backticks after a flag or `Authorization` scheme that Markdown marks close (`` the `--password` option ``) is prose, so a password that is such a word is not found there. A word with a digit or a capital, or in backticks, is a value.
- **Curly quotes.** Detectors read curly quotes (U+2018/2019, U+201C/201D) as straight ones, as they read fullwidth forms. A Python list of pairs (`[('password', 'x')]`) has no text rule in `find_sensitive` with either kind of quote.
- **Fetch request modes.** A `credentials` field holding `include`, `same-origin` or `omit` is a request mode only when the quoted string is the word alone, or when an unquoted word is followed only by closers to the line end. Otherwise the field is reported, and after an unquoted mode word followed by a blank, a tab or a comma, the next token is redacted too when it looks like a secret (a digit, a capital after a small letter, or 12 or more characters) and is not another mode word (`include, Zq7v...`, `include\tZq7v...`); ordinary words (`include, which sends cookies`, `include, headers`) are left as written.
- **Context-dependent credentials.** A password with no `password=` or flag around it looks like any other string.
- **Redaction changes meaning.** A redacted answer can be confusing ("your key is [REDACTED:aws_access_key_id]"). That is preferable to the leak, and `block` is available where it is not.
- **US-centric PII.** SSN and US card networks only at first. Other national IDs (UK NINO, IBAN, Aadhaar) can be added as built-in or custom detectors as deployments need them.

## Test plan

All hermetic. Every secret-looking test value is built at test time (concatenation or a generator), never committed as a literal, so GitHub push protection and secret scanners do not trip on the repository.

- **Detectors**: positive and negative fixtures per kind, including each new card rule (issuer prefixes, lengths, mixed separators refused), SSN spaced form and keyword context, email length bounds and IDN/punycode domains, every new NHI format. A property test generates random Luhn-valid numbers with and without issuer prefixes and checks only the prefixed ones match.
- **Category map**: every kind in `_RULES` and every custom kind has exactly one category.
- **ReDoS**: each new rule against adversarial inputs (`a@a@a@...`, long digit runs with alternating separators, `SG.SG.SG...`) under a time bound, and the custom-detector load check rejecting a known catastrophic pattern.
- **Mode matrix**: for each surface × category × mode × group mode (`enforce`/`monitor`), assert what the client, the tool or the upstream receives and what the audit says. Includes strictest-wins with mixed findings, `redact` under `tool_args` behaving as block, and per-kind overrides.
- **Fail closed**: redaction that leaves a finding is blocked; over-limit strings and units under each mode; a detector that raises.
- **Paths**: the same secret in a tool argument is denied on the gateway model path, the gateway MCP path (no upstream call is made) and through `ToolGuard` directly; holdback streaming with a card number and an email split across chunks.
- **Allowlist**: scope by kind, surface and tool; `hmac_sha256` and `email_domain` and `pattern` matching; `pattern` refused for credentials/NHI; expired entries stop matching and are audited; built-in examples audited as allowed; an allowlisted value next to a real one still catches the real one.
- **No value in audit**: run every test above with a file sink, then search the raw log bytes for each sensitive value, its first and last four characters, and its base64 and hex forms. Any hit fails.
- **Fingerprint**: stable for one key, different across keys, absent without a key, and the key itself never logged.
- **Backward compatibility**: the existing `tests/test_redact_and_validators.py`, `tests/test_audit*.py` and gateway suites pass unchanged with no `dlp` section, except the tests that assert the two closed gaps, which are updated deliberately.
- **Fuzzing** (planned, not implemented; the fuzzer has 11 payload categories, none for DLP): add a DLP category to the fuzzer payloads (secret and PII exfiltration through tool arguments and answers) so `agentsec fuzz` reports leaks against `GuardedAgent`.
- **Performance** (planned, not implemented): the benchmark rows and budget above.

## Phasing

Phase 1 shipped in #148 (detectors, `DlpPolicy`, allowlist, `output` and `tool_args`, gateway config). Phase 2 adds the `tool_results` and `upstream` surfaces, `on_pii`, metrics and per-group email keys in the audit log; the dashboard row, custom detectors and `agentsec dlp hash` followed.

1. `dlp.py` (category map, `DlpPolicy`, single-pass scan, audit events, fingerprint), detector changes, `ToolGuard(dlp=...)` and `OutputGuard.default(dlp=...)` for library users, with tests and benchmarks.
2. Gateway: `dlp` in bundle entries and single-policy config, `tool_results` and `upstream` surfaces, `on_pii`, metrics, CEF, dashboard row.
3. Allowlist (bundle schema, expiry, `agentsec dlp hash`, `policy check` warning) and custom detectors.
4. Docs: GATEWAY.md and REFERENCE.md sections, a PRODUCTION.md note on rolling out in `monitor` first, CHANGELOG entry describing the two closed gaps.

## Decisions

Approved by Dusty on 2026-11-23 (the proposed answer to each open question):

1. **Email in answers**: `monitor` by default. Operators switch it to `redact` per kind.
2. **Redact in tool arguments**: always treated as `block`. There is no per-tool opt-in.
3. **Fingerprints**: recorded only with an operator-supplied `fingerprint_key`. Without one the field is omitted and the gateway warns at startup. There is no default key.
4. **PII to model providers**: the `upstream` surface defaults to `monitor` for PII. Operators block it per upstream with `outbound.on_pii`.
5. **Allowlist expiry**: required on every entry, at most 180 days after the policy's issue date.
6. **Phase 1 scope**: the new detectors (email, card issuer prefixes, spaced SSN, new NHI formats) ship in phase 1 together with the policy wiring.
