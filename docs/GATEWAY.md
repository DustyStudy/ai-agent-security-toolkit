# agentsec gateway (preview)

`agentsec serve` is an OpenAI-compatible `/v1/chat/completions` proxy that sits in front of local model servers (Ollama, vLLM, LM Studio) and applies agentsec's controls to every call. Apps change one setting, their `base_url`, and the security team gets one place to set policy and one audit trail.

It implements phases 1 to 3 of [the design](design/GATEWAY.md), including an MCP endpoint (below). Read its "hard limit" section first: **the gateway controls what reaches and leaves the model, not what the client runs.** Agents that execute tools should still use `ToolGuard` themselves.

> **Preview in 1.0.** The gateway may change in a minor release, with a CHANGELOG note. The keys under [Frozen keys](#frozen-keys) are stable: they will not be renamed or change meaning without a `DeprecationWarning` for at least one minor release. See [API.md](API.md) for the tiers.

## Frozen keys

Unknown keys are errors, so an unlisted key may be renamed in a minor release and your config will then fail loudly, not silently.

| Section | Frozen keys |
|---|---|
| `listen` | `host`, `port`, `tls.cert_file`, `tls.key_file`, `allowed_origins`, `allowed_hosts`, `auth_failures_per_min` (failed authentications per client address, and per /64 for an IPv6 client; default 60, 0 = off; shared through `state.url`. Past it a client gets 429 `auth_rate_limited`. In `proxy_jwt` mode the client address is usually the proxy all users share, so past the limit each assertion is still verified, at most 2 at once for all addresses past it: a valid one is served, and a failed one, or one that finds both slots taken, gets the 429. Addresses under the limit have 8 slots of their own, so a flood from one address does not refuse the others. A peer that proved it is the identity source, a loopback peer with the header secret in `header` mode or an allowed client certificate in `mtls`, is not limited, so a `kubectl port-forward` client cannot get the sidecar 429s) |
| `identity` | `mode`, `user_header`, `groups_header`, `allowed_groups`, `header_secret` (`env:NAME` or `file:/path`; required in header mode, and the gateway refuses to start without it), `proxy_jwt.{header,issuer,audience,jwks_url,algorithms,user_claim,groups_claim,leeway_s,replay_cache,email_verified_by_issuer}` (`leeway_s` defaults to 10, max 60; `replay_cache` defaults to off: Cloudflare Access and Pomerium reuse one assertion for a whole session, so leave it off for them; Google IAP is unverified; with `memory://` state the cache is per process and the gateway warns at start-up), `mtls.{ca_file,allowed_cns}` |
| top level | `policy`, `mode` (`enforce` or `monitor`) |
| `input` | `block_on_injection` |
| `output` | `allowed_hosts`, `protected`, `stream_mode` |
| `dlp` | `fingerprint_key`, `categories` |
| `limits` | `requests_per_min`, `concurrent_requests`, `tokens_per_user_per_day` |
| `upstreams` | the map of named upstreams |
| `audit` | `file`, `fsync` (or `AGENTSEC_AUDIT_FSYNC=1`), `max_bytes`, `max_total_bytes` |
| `admin` | `host`, `port` |
| `state` | `url` (default `$AGENTSEC_STATE_URL`, else `memory://`; see [the state store](STATE.md)): the jti replay cache, the auth failure limit, MCP taint and data-flow records, and the risk window. A URL with a password must be a reference, `env:NAME` or `file:/path`: written in, it stops startup. `allow_plaintext_redis` (default false) allows plain `redis://` to another host. A bad URL stops startup. The separate `shared_state` (Redis) section is Preview. |

The HTTP surface (`/v1/chat/completions`, `/healthz`, `/readyz`, `/metrics`) and the audit event names are also stable. Everything else, including the MCP gateway settings, `risk`, `egress` and the SIEM sections, is Preview.

## Quick start

```bash
pip install "ai-agent-security-toolkit[gateway]"
export AGENTSEC_DLP_FINGERPRINT_KEY="$(openssl rand -hex 32)"   # the example's dlp.fingerprint_key
agentsec serve --config examples/gateway.yaml --check   # validate, then drop --check to run
```

On Windows PowerShell, which has no `openssl`, set the key with:

```powershell
$bytes = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes); $env:AGENTSEC_DLP_FINGERPRINT_KEY = -join ($bytes | ForEach-Object { $_.ToString("x2") })
```

On Windows `agentsec serve` needs uvicorn 0.36 or later and does not start with an older one: the gateway runs its own event loop there, because asyncio's stops listening for good when a client resets a connection before it is accepted.

Put an identity-aware proxy in front of it (for example oauth2-proxy, as a sidecar on the same host or pod) that sets `X-Auth-Request-User` and `X-Auth-Request-Groups`, and point clients at the proxy. The gateway trusts those headers only from a loopback peer; for a proxy elsewhere see [Identity](#identity):

```python
from openai import OpenAI

client = OpenAI(base_url="https://llm-gateway.corp.example/v1", api_key="unused")
client.chat.completions.create(model="llama3.1-8b", messages=[{"role": "user", "content": "hi"}])
```

## What it does on each request

1. **Identity.** The proxy in front of the gateway signs the user in; the gateway only checks who the proxy says the user is, in one of three ways (`identity.mode`: `header`, `proxy_jwt` or `mtls`, see [Identity](#identity)). A missing or unverifiable identity gets a 401, and `allowed_groups` restricts access by group in every mode. MFA, company-account rules and provisioning are the proxy's and the IdP's job: the gateway cannot see how the user signed in.
2. **Rebuild the request.** Only known fields go upstream (`model`, `messages`, `tools`, `tool_choice`, `temperature`, `max_tokens`, ...). `model` picks a configured upstream by name, so a client can never choose a URL. `max_tokens` is capped and `n` must be 1.
3. **Filter tools.** Tools the policy does not allow, and tool definitions that look poisoned, are removed before the model sees them. A `tool_choice` naming a removed tool gets a 400.
4. **Screen input.** Every message is scanned for prompt injection. `role: tool` messages count as untrusted and taint the request, whatever their content, so the policy's taint rules (deny side-effecting tools after reading untrusted content) apply to the answer. The data-flow checks record only the start of an image in one, as on `/mcp` (Results, below). A flagged message blocks the request, and so does a text part over the scanner's 200,000-character limit (reason `too large to scan`), since only its prefix could be screened; both apply while `input.block_on_injection` is true (the default). Content parts are an allowlist: `text`, and `image_url` only as an inline `data:` image. A remote image URL, or inline data that is not an image, gets a 400 here in every mode, `monitor` included. Every other part type (`video_url`, `audio_url`, `input_audio`, `file`, ...) is refused with a 400 in every mode, because a model server that fetches a URL would fetch whatever address the user names. A request whose messages carry more than 1,024 content parts beyond each message's first is refused with a 400, since every extra part costs boundary scans however short it is. Each text part gets its own `prompt` (or `untrusted_input`) record; every sensitive span found in a message's text parts joined with no separator is replaced by `[REDACTED:<kind>]` in each part it covers, so a secret split across parts, or a value whose key is in an earlier part, is not logged in clear. A part with such a cut also has its own findings cut, since the cut can take a key (`--password`, `Authorization`) whose value only that part shows.
   **Screen outbound.** The whole request that would go to the upstream is scanned under the group's `dlp` policy on the `upstream` surface: every role (system, developer, user, assistant), the full history, `tool_calls` arguments, tool results, tool definitions and `stop`, object keys and JSON numbers included (a number is scanned as its decimal text; a finding in a key or a number is blocked even under `redact`, since neither can be rewritten safely, and a key's path is written as `<key>`). By default every category is `monitor`, so findings are only recorded. Per upstream, `upstreams.<name>.outbound.on_secret` (credentials and cloud or service tokens) and `outbound.on_pii` are `off` (use the group's modes), `block` or `redact` (a stricter group mode for that category or kind still wins), so you can block PII to a third-party provider and allow it to a self-hosted model. **Recommended:** set `outbound.on_secret: block` on every upstream run by a third party (a hosted model API), so a credential pasted into a prompt or returned by a tool is never sent outside your network; `redact` is the alternative when a refused request is worse than a changed one. `block` refuses the request with a 400 (`outbound_blocked`) and nothing is sent; `redact` replaces each value with `[REDACTED:<kind>]` and sends the rest. The text parts of each message, and of each run of consecutive messages of one turn (two `user` messages in a row, consecutive `tool` results, `tool` results and the `user` message after them, which Anthropic and Bedrock send as one user turn, `system` and `developer`), are also scanned joined with no separator, as model servers join them into one prompt; a match found only there (a secret split across parts or messages, or a value whose keyword such as `password = ` is in an earlier part) blocks the request under `redact` too, since it cannot be redacted in place, and its path ends in `.content.(joined)`. Every value under a credential key (`password`, `api_token`, `auth`, ...) anywhere in the request, including `tool_calls` arguments sent as an object and a tool or `response_format` schema's `default`, `const` or `enum`, is also scanned with the key's name (`password: x`), as the LiteLLM plugin does; a match found only that way blocks under `redact` too (path `request.(keyed)`), and so does nesting deeper than 64 levels. Any value of 4 or more characters under such a key counts as a credential, since only the key marks a password like `sunshine`: a benign one such as `{"auth": "none"}`, `{"credentials": "default"}` or a schema's `"token": {"default": "auto"}` is blocked too (a bare scheme name such as `Bearer` or `basic` is not). The history is resent every turn, so once a tool call with such an argument is in it, every later turn of that conversation is refused. If your tools take such a parameter for a setting rather than a secret, give it a name that is no credential key (`auth_mode`, `token_type`). Strings over the scan limit are treated as a finding. When anything on this surface is redact or block, attachments are refused, since they cannot be scanned. The audit log gets a `dlp_match` per finding (with `upstream` and the request path, such as `request.messages[2].content`) and `gateway_outbound_blocked` or `gateway_outbound_redacted` with the kinds and locations, never the value. This applies in `monitor` mode too, because it is an explicit data-handling setting.
5. **Check the answer.** Each `tool_calls` entry goes through `ToolGuard.authorize` (allowlist, argument rules, per-request limits, taint). Denied calls are removed. Allowed ones are re-serialized from the arguments that were checked and get a gateway-issued id; a call whose arguments contain a secret or a protected string is withheld too. Text goes through `OutputGuard` (secrets, PII, exfiltration links, dangerous markup). Secrets, PII and protected strings are also looked for with HTML character references decoded and markdown backslash escapes removed, as a markdown client shows them (`&#8203;` inside a key renders as a zero-width space, `ghp\_` as `ghp_`); one found only that way cannot be cut out of the raw text, so the answer is withheld. Unknown response fields are dropped.
6. **Streaming** (`stream: true`) has two modes, set per group in `output.stream_mode`:
   - `buffer` (default): the gateway calls the model without streaming, checks the whole answer, then sends it as SSE chunks. Time to first token is the full generation time.
   - `holdback`: the gateway streams from the model and releases text once it is more than `output.holdback_chars` (default 256) visible characters behind the newest text (only letters and digits count: some output check ignores each other character, such as whitespace, invisible and control characters, combining marks and punctuation) and the output checks find nothing in the window around it. The window is checked once per `max(64, holdback_chars / 4)` visible characters (`holdback_chars` if smaller), not per streamed token, or once per a sixteenth of the window when markup or padding makes it longer, so text can wait up to that much longer than the window; this keeps the checking cost of one answer about 10-16 times buffer mode at any window size. Markup the output checks may read as nothing does not count toward the window either: tags, comments, the content of any element with an attribute (and of tables), link destinations, the text of every link and image (a reading drops an image's alt text; a link counts too, as markup can turn it into an image), everything after a `[` that no `]` has closed yet, backslash and JSON escapes, character references, markdown markers, every `%` with the hex digits after it and every `+` (the output checks also read text URL- and form-decoded, where `%20` and `+` are spaces), and a %-encoded `&` with everything after it up to the next whitespace or `&` (the URL-decoded text is HTML-decoded too, so `%26nbsp%3B` is a space). Brackets a character reference makes (`&#91;`) pair as decoded. Where the checks may read brackets other than the raw text does (a `[` or `]` inside a tag or comment that do not balance there, or that sit beside a `](`, a `<` or a `\`; any inside a hidden element; or one a JSON escape makes), or a JSON escape makes other markup (`<!--`), the rest of the answer is buffered. The same goes for a backtick in a tag or comment, for an element that may hide its content when only one of its tags may sit in a code span or its end tag has a backslash before it, or a line break or attribute in it, and for a terminal escape sequence (raw, or made by a JSON or percent escape), whose text the secret scan drops. A `<` not followed by a letter or `/` (`a < b`, `Vec<[u8; 32]>`) is no tag, and balanced brackets in a tag (`Promise<string[]>`, `name="items[]"`) are fine. So the window always holds `holdback_chars` characters as a client shows them; markup-heavy answers (HTML samples, say) often reach the 8x cap and are buffered. Text after an unclosed `[`, `![`, `<` (a quoted attribute value included; as in a browser, only a quote right after `=` opens one) or code fence is held until it closes, so a link is checked whole. Brackets pair as in CommonMark (an image in alt text leaves the outer `![` open), and a link closes only at its own `)`: balanced or escaped parentheses in the destination, and any inside `<...>`, do not close it. A reference-style image (`![a]`, `![a][b]`, or `![a](...)` where CommonMark finds no valid destination and title in the parentheses) can use a URL defined anywhere in the answer, so everything from it on is held for the final check. A plain `[` is held only while no `]` follows it. A code span is released whole, and text from a backtick run with no closing run yet is held until the closer arrives or a blank line ends the paragraph, since the output checks read through both backticks. The same hold applies after a code span that some reading may end elsewhere: one with a backslash before a backtick, a line in it that starts like a list item, heading, quote or fence, or a `|` in it in a table row. With `markdown_renderer: python-markdown`, a line with a `{` and a `=` after it is held from the `{` until it is complete, since it may be an attribute list. A line with right-to-left letters is released only once it is complete, since a client may show its digits in another place than they are written. A paragraph (or right-to-left line) held that way past 8 times the window is buffered with the rest of the answer. A model stream that ends without `[DONE]` is an upstream error, never a finished answer. Tool calls are always held until the answer ends, then checked as in buffer mode. If the window ever holds something to redact or block, or a CSS fetch (`url(`, `@import`, `image-set(`, whose URL escaped newlines or comments can pad past the window), a URL joined to another by `|`, an emphasis or math mark or a character reference (`https://a.example/x|https://b.example`: whether that is one link or two can depend on a table header far back; a URL in another's query still streams), a character reference a client shows as nothing, whitespace or such an accent (`&#8203;`, `&nbsp;`, `&acute;`) or one padded with zeros, or the held text grows past 8 times the window, the rest of that answer is buffered.
   - Either way, the full text is checked again at the end. In holdback mode, if that check changes text that was already sent (a secret longer than the window, say), the gateway ends the stream with an `output_violation` error event and no `[DONE]`, and writes a `gateway_output_violation_after_delivery` audit record with `severity: high`. Clients should treat a stream without `[DONE]` as failed.
7. **Audit.** Every request, decision and change goes to a hash-chained JSONL log, with the user as `actor`, the request id as `session_id`, and the group list and policy revision on the request record. Audit checkpoints and policy bundles are signed with Ed25519 keys; rotation is in [KEYS.md](KEYS.md). `cef_file` adds a CEF copy for a SIEM forwarder, and `audit.siem` ships every record to a SIEM over syslog or HTTPS (see [SIEM export](#siem-export)).

`mode: monitor` computes and logs every decision but delivers requests and answers unchanged. The exceptions, enforced in every mode, are attachments a model server would fetch (step 4), an outbound policy that blocks or redacts, and tool calls on `/mcp`. Identity, body and rate limits apply in both modes.

## Data-loss prevention

Credentials, non-human identities (cloud and service tokens) and PII are checked under one `dlp` policy: top level in single-policy mode, or per group in a bundle entry. Each category gets a mode per surface: `monitor` (deliver and audit), `redact` (replace the value with `[REDACTED:<kind>]`) or `block` (withhold the answer, or deny the tool call). The design is in [design/DATA_LOSS_PREVENTION.md](design/DATA_LOSS_PREVENTION.md).

```yaml
dlp:
  fingerprint_key: env:AGENTSEC_DLP_FINGERPRINT_KEY   # optional, at least 32 bytes
  categories:
    credentials: {output: redact, tool_args: block}   # password=, Authorization, cookies, JWTs, private keys
    nhi: {output: redact, tool_args: block}           # AWS, GitHub, GitLab, Slack, Stripe, OpenAI, ... keys
    pii:
      output: redact                                  # SSNs and payment cards
      tool_args: monitor
      kinds:
        email: {output: monitor}                      # addresses are normal in answers and send_email
  allow:
    - id: support-mailbox
      reason: replies go to the shared support address
      owner: platform-security
      expires: 2027-02-28                             # required, at most 180 days ahead
      kinds: [email]
      tools: [send_email]                             # optional; surfaces: [...] too
      match: {email_domain: support.example.com}      # or hmac_sha256: <hex>, or pattern: (PII only)
```

**Allowlist expiry.** An entry stops matching the day after its `expires` date. At start and on every bundle load, the gateway writes `dlp_allow_expired` (entries that no longer match) and `dlp_allow_expiring` (entries that expire within 14 days) for each group, with the entry ids and dates. `agentsec bundle verify` prints the same as warnings. A gateway that runs for days without a reload logs these only at its last start or reload.

To allowlist one specific credential, token or number, put its keyed hash in `match.hmac_sha256`: `agentsec dlp hash --key env:AGENTSEC_DLP_FINGERPRINT_KEY` (the same reference as the policy's `fingerprint_key`, which such entries require) reads the value from stdin (without echo when typed at a terminal, so it stays out of shell history and the config), prints only its HMAC-SHA256, and says on stderr which built-in kind matches the whole value, or warns when none does (the hash must be of the exact matched span; for cards and SSNs, separators included). One trailing newline is dropped, so `agentsec dlp hash --key ... < value.txt` works. A plain `sha256` is refused: the bundle is readable by everyone who deploys it, and an unkeyed hash of a password, SSN or card number is reversed by trying every value. Rotating `fingerprint_key` invalidates these entries; re-hash them.

A `match.pattern` (PII only) must match the whole value. It is at most 512 characters, and at load it must finish 1,024-character adversarial inputs in under 50 ms each, as custom detectors do on 64 KB (below): a pattern that backtracks without bound, such as `(\w+\.?)+@corp\.example\.org`, is a config error. Write it without the nested repeat (`[\w.]+@corp\.example\.org`). A value longer than 1,024 characters is never allowed by a pattern. Allow patterns get 1 second of CPU time per scanned text or tool call; past it, the rest of its matches are not allowed by a pattern.

The values above are the defaults. `redact` in `tool_args` means block, because a rewritten argument changes the action. Text over the scan limit is blocked unless every kind on that surface is only monitored. References such as `$API_TOKEN` or `${{ secrets.X }}` are not findings, but a real token wrapped in reference syntax (`$ghp_...`, `{{sk-ant-...}}`) still is.

**Custom detectors.** Add patterns for your own token formats or IDs under `dlp.detectors`. Each one takes the modes of its category (and can be overridden under `categories.<category>.kinds.<kind>`, or allowlisted, like a built-in kind):

```yaml
dlp:
  detectors:
    - kind: acme_service_token                  # lowercase, not a built-in kind
      category: nhi                             # credentials, nhi or pii
      pattern: 'acme_(?:live|test)_[A-Za-z0-9]{32}'
      examples: ["acme_test_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]   # required; each must match
      counter_examples: ["acme_live_short"]     # optional; none may match
```

At load each pattern must compile, be at most 512 characters, not match the empty string, match every example and no counter-example, and finish each of a set of 64 KB adversarial inputs (long runs of the pattern's own characters, with and without a tail that cannot match) in under 50 ms. That last check runs in a separate Python process that is stopped at the first slow input, so a catastrophic pattern such as `(a+)+$` is a config error in well under a second instead of a hung gateway. Matches of custom detectors are also replaced in the audit log's values and keys (`[REDACTED:<kind>]`), but never in the actor, session id or event name. The audit log finds them, and email addresses, the way DLP does: after dropping invisible characters (zero-width spaces, soft hyphens) and folding fullwidth forms, so an email fingerprint is the same for `ａlice@corp.com` and `alice@corp.com`. With holdback streaming, `holdback_chars` must be at least 256 when a custom detector is redacted or blocked in answers; a match longer than the window can still be released in part, so keep custom patterns bounded. The allowlist takes `hmac_sha256` (not `pattern`) for custom `credentials` and `nhi` kinds, as for built-in ones.

The gateway enforces all four surfaces: `output` (answer text, buffered or holdback), `tool_args` (model path and MCP endpoint), `tool_results` (MCP tool results: redacted, or the result withheld) and `upstream` (the request sent to a model provider, see step 4). Each finding is one `dlp_match` audit record with `kind`, `category`, `surface`, `action` (`monitor`, `redact`, `block` or `allowed`), the position and length, the tool and argument path, `allowed_by` for allowlisted values, and, with `fingerprint_key` set, an HMAC fingerprint that lets you count repeats of one value. The value itself, or any part of it, is never recorded. Email addresses elsewhere in the audit log (tool arguments, answers) are written as `[REDACTED:email]`, or as their fingerprint under the request's group key when one is set; the user (`actor`) stays readable. `/metrics` counts findings as `agentsec_gateway_dlp_matches_total{category,surface,action}`. Published example values (the AWS documentation key, card networks' test numbers, `example.com` addresses) are recorded as `allowed_by: builtin`. With holdback streaming, `holdback_chars` must be at least 256 when email, or any `credentials` or `nhi` kind (redacted by default), is redacted or blocked in answers: a credential rule can need a few hundred characters of context before its value.

## Per-group policy with signed bundles

Instead of one `policy:` file, the gateway can enforce a **bundle**: a directory with a `manifest.yaml`, the ToolGuard policies it references, and a `manifest.sig` written by `agentsec bundle sign`. See [`examples/bundle/`](../examples/bundle/).

```yaml
# gateway.yaml: replaces policy, mode, output and input, which move into the bundle
bundle:
  dir: /var/lib/agentsec/bundle
  public_key_file: /etc/agentsec/bundle-signing.pub   # Ed25519
  min_revision: 0          # raise it to refuse old bundles, also across restarts
  reload_interval_s: 10    # 0: never reload
  state_file: /var/lib/agentsec/bundle-state.json   # recommended: blocks rollback across restarts
```

- **Groups.** The first `group_policies` entry that names one of the user's groups wins; `group: '*'` matches every authenticated user. A user who matches no entry gets a 403. Each entry has its own tool policy, `mode`, `models` (the upstreams the group may use; others get a 404 and are left out of `/v1/models`), `output` and `input` settings.
- **Signature.** `manifest.sig` holds the SHA-256 of the manifest and of every referenced file, and an Ed25519 signature over that list. The gateway checks the signature first, then every hash, and parses YAML only from the bytes it hashed. Paths must stay inside the bundle.
- **Startup.** No valid bundle, no gateway: `agentsec serve` refuses to start.
- **Monitor.** A group `mode: monitor` turns off blocking for that group. A tool policy with `profile: monitor` does so only for the model's tool calls: under `mode: enforce`, a call the policy or the argument check would refuse is let through and recorded with `would_block: true`, while the other checks still block and a malformed call is still withheld. Tool calls on `/mcp` stay enforced in both cases. Like the gateway `profile: monitor`, it needs `--allow-monitor` (or `AGENTSEC_ALLOW_MONITOR=1`) at start-up and on reload: without it a reloaded bundle that asks for monitor is rejected (`gateway_bundle_rejected`); with it the gateway writes `profile_downgrade`. `gateway_bundle_loaded` lists each group's `modes` and `tool_profiles`.
- **Reload.** Every `reload_interval_s` the gateway checks whether `manifest.yaml` or `manifest.sig` changed. A new bundle is used only if it verifies and its `revision` is above the current one (and at least `min_revision`). Anything else keeps the last good bundle and writes one `gateway_bundle_rejected` audit record per distinct reason. Requests already running finish under the revision they started with, and every request records `policy_rev` and `policy_group`. `policy_rev` (`bundle:<revision>:<manifest hash>:<signed files hash>`) covers every signed file, so a bundle re-signed after editing only a policy or pin file is a different bundle: give it a higher `revision`, or it is rejected like a rollback.
- **Rollback across restarts.** With `state_file`, the gateway records the highest revision it accepted (written atomically, before the bundle is enforced) and refuses an older bundle, or a different bundle with the same revision number, at startup and on reload. Keep the state file writable by the gateway only, outside the bundle directory. Without it, only `min_revision` and `expires` limit a rollback after a restart.
- **Expiry.** `expires` is required. Once it passes, the gateway answers 503 until a newer bundle loads.
- **Keys.** Generate a key pair with `openssl genpkey -algorithm ed25519 -out bundle-signing.pem` and `openssl pkey -in bundle-signing.pem -pubout -out bundle-signing.pub`. Keep the private key away from the gateway host and out of the repository; `bundle sign --key` takes `env:NAME` or `file:/path`, never the key itself. KMS or HSM signing is a design open question.

## MCP gateway

With `mcp_upstreams` set, the gateway also serves one MCP endpoint, `/mcp` (streamable HTTP), in front of approved upstream MCP servers. Here the gateway makes the tool call itself, so its policy really is enforced, as long as the upstream servers accept connections only from the gateway.

```yaml
# gateway.yaml (needs pip install "ai-agent-security-toolkit[gateway,mcp]" with mcp>=2.3)
mcp_upstreams:
  jira: {url: https://mcp-jira.internal/mcp, auth: file:/run/secrets/jira-mcp-token}
  docs: {url: https://mcp-docs.internal/mcp, pins: pins/docs.json}
mcp: {require_pins: true}   # refuse to start while an upstream (jira, here) has no pins
```

- **Names.** Each upstream's tools appear as `<upstream>__<tool>` (`jira__search_issues`), and tool policy keys use that name. A tool that is not in the caller's policy is not listed and cannot be called.
- **Who reaches what.** With one `policy:` file, every user may reach every upstream, gated by the policy keys. In a bundle, each group lists the upstreams it may reach (`mcp: [jira]`); the default is none.
- **Checks.** Every `tools/list` and `tools/call` runs under the identity and group of the request that carried it. Tool definitions are scanned for injections and checked against pins: with pins, a tool whose definition is new or changed since it was pinned is dropped (a rug pull). Without pins, the gateway remembers each tool as first listed and drops it if it changes later (see Pins). A tool must pass a listing before it can be called. A client that listed the tools once does not have to list them again after an upstream error, a new bundle or an idle hour: its next call makes the gateway list and check that upstream first. Arguments are checked against the policy before the upstream sees them.
- **Taint.** Results from MCP tools are untrusted. After any call, side-effecting tools are denied (or sent for approval) according to the policy's taint rules, across all upstreams: a Jira result cannot drive an email through another server. Taint and listing state are kept per user, shared by all of that user's sessions: the client is what the policy guards against, and it could always open a new session to drop per-session taint. A session id still works only for the user who opened it.
- **Results.** Before a tool result reaches the client, all of its text (text blocks, embedded resource text, every string in `structuredContent` and `_meta`) is scanned for injection, including hidden Unicode TAG characters, and a `gateway_mcp_result` audit record holds the signals. The group's `input` settings decide what happens, as they do for `role: tool` messages on the model path: with `block_on_injection` (the default) a flagged result is replaced by an MCP error result, and with `spotlight_tool_results` text blocks are wrapped as data. Secrets are redacted, except one that runs from one block or string into the next, which withholds the result: a key block with its header alone in one block, or a secret split between adjacent text blocks or embedded resource texts, which clients and models read joined with no separator (`token ghp_...` in one block, the token's rest in the next; `DB_PASSWORD=Hunt` then `er2...`). Blocks are checked joined that way unredacted, so redacting one half cannot hide the other, and so is a value that runs on from the end of one block into the next. A result holding a protected string, split between blocks or not, is withheld; PII, links and markup are left alone, since that is what a search or a file read returns. A result that is over the scan limit (200,000 characters), embeds a binary resource, or cannot be read is withheld, and so is one the policy's data-flow checks would have to record and cannot read (percent-encoded many times over, or nested more than 64 levels deep), if the policy has a `public_sink` or `side_effects` tool for those checks to guard. They record only results that are handed on. Images and audio pass unscanned, whatever their size. The data-flow checks record only the first 1,024 base64 characters of each (less when one result holds more than 64), so they find a copy that has the start of the file, but not a piece from later in it. In `mode: monitor` the record says what would have happened and the result is delivered unchanged, except a result that cannot be read at all, which is always withheld. The gateway does not check `structuredContent` against the tool's `outputSchema`: a result that does not match is screened and delivered like any other. Clients get the schema in the listing and can check it themselves.
- **Pins.** Write them with `ToolPins` from a reviewed listing (names already namespaced). Set `mcp_upstreams.<name>.pins` with a single policy file; in a bundle, list them in the manifest (`mcp_pins: {docs: pins/docs.json}`) so they are signed with the policies. Set `mcp: {require_pins: true}` to make that mandatory: the gateway then refuses to start, and refuses a reloaded bundle, while any `mcp_upstreams` entry has no pins. It is off by default in this preview. With it off, the `gateway_start` and `gateway_bundle_loaded` audit records list the upstreams without pins (`unpinned_mcp_upstreams`), and those upstreams get trust on first use: the first definition of each tool that passes the scan is remembered, for all users, until the gateway stops, and a later change is a `changed` finding (dropped from listings, calls refused, audited as `mcp_tool_finding`). That is weaker than pins. Nobody reviewed the first definition, the memory is lost on restart and not shared between replicas, and a tool that changed stays blocked until a restart.
- **Limits.** A `/mcp` request body over `limits.max_body_bytes` (1 MiB), chunked or not, gets 413 before it is parsed or a session opens. Each upstream answer is capped at `limits.max_response_bytes` (5 MiB) as it arrives; compressed answers are refused, because a small gzip body can expand far past the cap. An upstream may list at most 1000 tools, counted before any are filtered out.
- **Failure.** An upstream that is down only hides its own tools; calls to it return an MCP error, and a call to one upstream does not wait for another. The gateway waits 30 seconds in all (`limits.upstream_timeout_s`, if that is less) for an upstream to connect and list its tools; the time the gateway itself needs to check them does not count. While a tool call to that upstream is running, for any user, it waits up to `limits.upstream_timeout_s`, because many servers answer nothing else until the tool is done. Nothing else cuts a running call or listing off. When another request of the same user fails, later requests get a new connection and the old one closes with its last call or listing. After a new bundle, the user's next request that needs the upstream gets a new connection too, and the old ones that are not in use close then. One still in use finishes its work under the old rules, serves no request under the new ones, and closes when the gateway next opens a connection for that user, or once the user has been idle for `limits.mcp_session_idle_s` (default 1 h). An upstream that hangs that long holds up a `tools/list` until then, as well as a user's first call after a start or a new bundle if they have not listed the tools; after that the gateway does not connect to it, for any user, for as long as it hung. The audit log records the error type, never the upstream's error text. A denied call returns an MCP error result naming the reason.
- **Request id.** Every `/mcp` answer carries `x-request-id`, made by the gateway; one sent by the client is ignored. It is the `session_id` of the request's `gateway_mcp_request` audit record, or the `data.request_id` of its `gateway_rejected`, `gateway_auth_failed` or `gateway_error` record. The records of the tool calls themselves (`tool_decision`, `gateway_mcp_result`) carry a `session_id` of the form `mcp:<id>` that covers all of the user's calls, not this id.
- **Identity.** The same modes as the model endpoint (see [Identity](#identity)). The gateway issues no tokens, so an IDE MCP client (Claude Code, Cursor, Continue) reaches `/mcp` through the proxy: use a proxy that accepts the IDE's own credential, such as oauth2-proxy accepting a bearer token or JWT from your IdP (with `--skip-jwt-bearer-tokens`), or a sidecar on the developer's machine that adds the identity. The gateway still sees only the proxy's identity assertion.
- Only tools are proxied: no resources, prompts or sampling, and no server-initiated streams (`GET /mcp` is 405). `mode: monitor` and `profile: monitor` do not apply to calls: they are always enforced, because the gateway would be the one running a call the policy refuses. Under `profile: monitor` they are checked with the `balanced` settings, plus whatever the tool policy file sets itself.

### A credential per caller

With `auth`, every caller reaches the upstream with the same token, so the upstream cannot tell them apart and a mistake in the tool policy exposes all that token can reach. With `token_exchange` the gateway holds no token for the upstream. For each listing and each call it trades the caller's own assertion at your token service (OAuth 2.0 Token Exchange, [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) for a short-lived token that names the user, this upstream and a scope. The upstream can then enforce which customer and record the user may touch.

```yaml
identity: {mode: proxy_jwt, proxy_jwt: {...}}   # required: plain headers hold no proof of the user
mcp_upstreams:
  tickets:
    url: https://mcp-tickets.internal/mcp
    token_exchange:
      url: https://idp.corp.example/oauth2/token
      client_id: agentsec-gateway
      client_secret: env:TOKEN_EXCHANGE_SECRET   # sent as HTTP Basic
      audience: mcp-tickets            # audience, resource or both
      subject_token_type: jwt          # jwt (default), access_token or id_token: what your service expects
      scope: tickets.read              # to list the tools, and for a tool not named below
      tool_scopes: {close_ticket: tickets.close}   # the upstream's own tool names
```

- **When.** Each tool call gets its own token after the policy, and a person's answer if it needs one, allowed it. Listing the tools gets one too. Nothing is cached, so plan for one request to the token service per call and per listing (some clients list before each call). When a session with an upstream is closed, the request that ends it carries the token of the listing that opened it.
- **Fail closed.** If the service refuses, fails, takes over 10 seconds, says it granted a scope that was not asked for or returns the assertion itself, nothing is sent. For a call, `gateway_mcp_call` then has `reason_code: identity.no_upstream_credential` (for an approved call, `gateway_approval_void` has the reason); for a listing, the caller sees no tools of this upstream and `gateway_mcp_upstream_error` has the reason. There is no shared token to fall back to, and a config with both is refused.
- **What the upstream must do.** Check the signature, audience, expiry and scope of the token on every request, and the customer or record against the user it names. The gateway cannot see whether it does: test with two customers' accounts that neither can reach the other's records.
- **What the token service must do.** Keep the tokens short-lived: the gateway does not check how long one lasts. Accept your proxy's assertion as a subject token, and let the gateway's client ask for these audiences and scopes only. An assertion that expires while a person decides on an approval is refused, and the call must be made again.
- **Audit.** An allowed `gateway_mcp_call` has the granted scope in `data.credential_scope`. A call that the upstream refused is a `gateway_mcp_upstream_error` with `data.tool` and the same field. Tokens are never logged.
- **Not covered.** Token services that offer only another grant (Microsoft Entra's on-behalf-of flow), and binding a token to the arguments of one call.

If your token service cannot do this, give each customer its own `mcp_upstreams` entry with its own `auth` token, and list only that entry in the customer's group (`mcp: [tickets-acme]`).

### Approvals

By default the gateway refuses a `/mcp` call that the tool policy sends for approval (`require_approval`, `taint: {action: approve}`). With `approvals` set, it asks a person in Slack or Teams and sends the call once they agree.

```yaml
# gateway.yaml
approvals:
  type: slack                                  # or teams
  webhook: env:APPROVALS_WEBHOOK               # env: or file: reference; the URL is a credential
  public_url: https://approvals.corp.example   # your SSO proxy, in front of host:port below
  host: 127.0.0.1                              # default; another address also needs tls_terminated_by_proxy: true
  port: 8787                                   # default
  identity: {header: X-Auth-Request-User, secret: env:APPROVALS_PROXY_SECRET}   # or {proxy_jwt: {...}}
  approvers: [carol@corp.example, dan@corp.example]   # required: nobody else sees or answers a request
  timeout_s: 120                               # default; at most 900; includes posting to the chat
```

- **What the approver sees.** The chat message has the tool name, the reason codes and a link that works once. The page behind it shows who asks, the exact arguments and the full reasons. Arguments too long to show whole can only be denied.
- **Who may answer.** Only a name in `approvers`, as your SSO proxy reports it. The user who made the call cannot approve it. That check compares two names, so the approval proxy must report users under the same name as the gateway's identity proxy (not an email address in one and a login name in the other). It must also pass the browser's `Origin` or `Sec-Fetch-Site` header: an answer without either, or from another site, is refused.
- **What one approval allows.** That call, with those arguments, sent at most once. Nothing is kept: a changed argument or a retry is a new request.
- **Checked again after the answer**, and after the [caller's token](#a-credential-per-caller) arrived, if the upstream needs one. The call is void if the policy revision or the user's group policy changed, the bundle expired, the policy would now deny it (new taint, a limit, an egress feed), the tool's definition changed, or the client disconnected. `policy_hook` is asked before the person, not again.
- **No answer, a failed chat post or a restart** refuses the call.
- **A lost answer.** If the upstream fails after the call was sent, the write may have happened. The client is told so, the gateway does not send it again, and `gateway_mcp_upstream_error` has `sent: true`. An upstream that answers an approved call with a request for more input gets an error, not a second call. A person can still approve a second attempt, so give the tool an idempotency key argument where the upstream supports one.
- **Limits.** A user may have 2 requests waiting, and all users together 100. A waiting call holds one of the user's `limits.concurrent_requests`. The HTTP request stays open while the person decides, so set the read timeout of the MCP client and of every proxy above `timeout_s` plus `limits.upstream_timeout_s`, and 20 seconds more with `token_exchange`.
- **Audit.** `approval_answered` has the approver as `actor`, and the same `data.call_id` as the call's `tool_request` and `tool_decision`. `gateway_mcp_call` (or `gateway_mcp_upstream_error`) has the outcome, with `data.approved_by` and that `call_id`. A void approval is `gateway_approval_void` with the reason. With no `approval_answered` for the `call_id`, nobody answered. An email address in `data.approved_by` is redacted; `actor` is not.
- **Replicas.** A link works only on the replica that posted it. Put `{replica_id}` in `public_url` and route each name to its replica. The Helm chart has no port for this yet.
- **Model path.** `/v1/chat/completions` still withholds a tool call that needs approval: there the client runs the tool, not the gateway.

An approval moves the decision to a person. A malicious write that looks reasonable can be approved, so keep `taint: {action: deny}` wherever no one will read the requests with care.

## Identity

The gateway does not sign users in, issue tokens or provision accounts. Sign-in, MFA, account rules, provisioning and session revocation belong to the identity-aware proxy or IdP in front of it (oauth2-proxy, Cloudflare Access, Google IAP, Pomerium). The gateway verifies who that proxy says the user is, and applies policy, limits and audit to that name. It never sees a password and has no user store.

`identity.mode` is one of three:

| Mode | Use when | What the gateway trusts |
|---|---|---|
| `header` (default) | The proxy runs next to the gateway: a sidecar in the same pod, or on the same host | `user_header` and `groups_header`, from a loopback peer only |
| `proxy_jwt` | The proxy runs elsewhere and signs an assertion (Cloudflare Access, Google IAP, Pomerium) | A JWT in a header, verified against the proxy's JWKS, from any peer |
| `mtls` | The proxy runs elsewhere and has a client certificate | The same headers, on a connection whose client certificate is on `allowed_cns` |

In every mode a request without a valid identity gets 401 `unauthenticated`, audited as `gateway_auth_failed` with the reason (the client only sees the 401). `allowed_groups` restricts access to users in at least one of the listed groups; others get 403 `forbidden`. `GET /healthz` on the main listener needs no identity, so a kubelet probe by pod IP works.

### Upgrading to 0.26.0

0.26.0 removed everything that made the gateway an identity provider. Unknown config keys are errors, so a 0.25 config that still has any of the sections below fails to load with an "unknown" error naming the key: delete them and pick a mode above.

| Removed | Use instead |
|---|---|
| SAML sign-in (`saml:`, `/saml/*`) | The IdP signs users in at the proxy |
| SCIM provisioning (`scim:`, `/scim/v2`) | Provision and deprovision at the IdP; the proxy then stops authenticating a removed user |
| OIDC bearer tokens (`identity.mode: oidc`, `identity.oidc`) | `proxy_jwt` if the proxy signs an assertion, else `header` mode behind a proxy that does the OIDC login (oauth2-proxy) |
| Gateway access tokens (`tokens:`, `/tokens`, `agt_...` tokens, `agentsec token ...` including `token offboard`) and offboarding | A proxy that accepts the client's own credential (see the Identity note under [MCP gateway](#mcp-gateway)) |
| `identity.mode: trusted_header` and `identity.trusted_proxies` | `header` mode with the proxy as a sidecar on loopback, or `mtls` |
| `identity.allowed_domains`, `identity.block_personal_domains` | Enforce company accounts in the proxy or IdP; `allowed_groups` still works |
| `POST /sessions/revoke` and `admin.revoke_token` | End the session at the proxy or IdP; keep proxy assertions short-lived |
| The admin `/dashboard` and `/evidence/` pages, `admin.fuzz_report`, `admin.evidence_dir` | `/metrics` with the Grafana examples (see [Metrics and readiness](#metrics-and-readiness)) |

Audit records no longer carry `token_id`. The Okta setup guide (`docs/OKTA.md`) is gone: set up SAML or OIDC sign-in and SCIM in the IdP and the proxy, not in the gateway.

### `header`: a proxy on loopback

```yaml
identity:
  mode: header                          # the default
  user_header: X-Auth-Request-User      # default
  groups_header: X-Auth-Request-Groups  # default
  allowed_groups: []                    # empty: any user the proxy authenticated
  header_secret: env:AGENTSEC_PROXY_SECRET  # the proxy sends it in X-Agentsec-Proxy-Secret
```

- The headers count only when the TCP peer is loopback (127.0.0.0/8, `::1` or an IPv4-mapped loopback address). That means a proxy in the same pod, on the same host, or in the same network namespace (`docker run --network container:<gateway>`). A request from any other peer gets 401, whatever headers it carries, and is audited as `gateway_auth_failed`. There is no peer list to configure, so there is no network range to get wrong.
- The proxy must overwrite these headers on every request, never pass a client's copy through. oauth2-proxy, nginx and Envoy forward an IdP name as UTF-8; a value that is not valid UTF-8 gets a 401.
- A missing, empty, repeated, non-printable or over-256-character user header, or a repeated groups header, gets a 401. Groups are one comma-separated value.
- Anything else in the same pod or on the same host is also a loopback peer. Run nothing there that you do not trust to name users.
- `kubectl port-forward` connects from inside the pod, so it is a loopback peer too, as is every other container in the pod. Set `identity.header_secret: env:NAME` (random: 32+ visible ASCII characters, at least 8 distinct, about 128 bits or more; generate one with `python -c "import secrets;print(secrets.token_urlsafe(32))"` or `openssl rand -hex 32`) and have the proxy send it in `X-Agentsec-Proxy-Secret` on every request (oauth2-proxy alpha config `injectRequestHeaders` with `fromEnv`; Envoy `request_headers_to_add`; nginx `proxy_set_header`). The gateway then refuses identity headers from a loopback peer without exactly one matching copy. Without it, `agentsec serve` and `Gateway(config)` refuse to start. An embedder that listens on a Unix socket or checks the peer itself can pass `Gateway(config, allow_unprotected_header_identity=True)`; the gateway then logs a warning, and anyone with `pods/portforward` or `pods/exec` in the namespace can act as any user. `proxy_jwt` and `mtls` have no such gap.

### `proxy_jwt`: the proxy's signed assertion

```yaml
identity:
  mode: proxy_jwt
  proxy_jwt:
    header: cf-access-jwt-assertion     # x-goog-iap-jwt-assertion, x-pomerium-jwt-assertion, or authorization
    issuer: https://corp.cloudflareaccess.com
    audience: <the application's AUD tag>
    jwks_url: https://corp.cloudflareaccess.com/cdn-cgi/access/certs
    algorithms: [RS256, ES256]          # default; asymmetric only
    user_claim: email                   # default
    groups_claim: groups                # default; a list of strings
    jwks_cache_s: 600                   # default; at least 180
    leeway_s: 10                        # default; at most 60
    email_verified_by_issuer: false     # default; see below
```

- The assertion is one JWT in `header`. With `authorization` it is `Authorization: Bearer <jwt>`. Exactly one such header must be present. The plain identity headers are ignored, and `user_header` and `groups_header` in this mode are a config error.
- It works from any peer: the signature, not the network, says who the proxy is. `exp`, `iat`, `iss` and `aud` are required and checked, with `leeway_s` for clock skew. Only asymmetric algorithms are accepted.
- A user claim that is an address (`user_claim: email`, or a value with `@`) needs `email_verified: true` in the assertion. A missing claim is refused unless `email_verified_by_issuer: true` says the proxy only signs addresses it verified; an explicit `email_verified: false` is refused either way. Google IAP sends `email` without `email_verified`, and Cloudflare Access and Pomerium assertions normally carry none either (check a decoded assertion from your proxy). For those, set `email_verified_by_issuer: true` if the proxy only admits verified IdP accounts, or use `user_claim: sub`.
- The JWKS must be https (http only for a loopback address). It is fetched without `HTTP_PROXY` or `HTTPS_PROXY`, with no redirects, a total deadline and a 256 KB cap, and at most once a minute. If the JWKS endpoint is down, cached keys keep working until `jwks_cache_s` has passed. `jwks_cache_s` must be at least 180, three times the one-fetch-a-minute limit, so the cached keys outlast a few refused or failed refreshes.
- At most 8 verifications run at once; past that the gateway answers 503 `busy`. Client addresses past `listen.auth_failures_per_min` have 2 further slots instead of those 8; past that they get 429 `auth_rate_limited`.

### `mtls`: a proxy with a client certificate

```yaml
listen:
  tls: {cert_file: /etc/agentsec/tls/server.crt, key_file: /etc/agentsec/tls/server.key}
identity:
  mode: mtls
  mtls:
    ca_file: /etc/agentsec/tls/proxy-ca.pem   # a CA that signs only the proxy's certificate
    allowed_cns: [oauth2-proxy]               # required, not empty
```

- Needs `listen.tls`. The listener requires a client certificate signed by `ca_file`: a client without one never completes the TLS handshake.
- `user_header` and `groups_header` count only on a connection whose certificate subject has exactly one CN, and that CN is in `allowed_cns`. A certificate with no CN or several never matches.
- Use a CA that signs only the proxy's certificate. Any other certificate it signs can name any user.
- A client without the certificate cannot complete the handshake, kubelet probes of the main listener included.

## Running more than one replica

By default a gateway process counts rate limits, concurrent requests and token budgets in its own memory, so N replicas allow N times each limit. `shared_state` moves those counts to Redis:

```yaml
# pip install "ai-agent-security-toolkit[gateway,redis]"
shared_state:
  redis: env:AGENTSEC_REDIS_URL   # or file:/path; holds a redis:// or rediss:// URL
  key_prefix: "agentsec:"         # default
  replica_id: gw-1                # default: $AGENTSEC_REPLICA_ID, else the host name
  lease_s: 30                     # default; 3 to 600
audit:
  file: /var/lib/agentsec/audit-{replica_id}.jsonl
```

- **Shared limits.** With `shared_state`, `limits.requests_per_min` (fixed one-minute windows), `limits.concurrent_requests` and `limits.tokens_per_user_per_day` are counted across all replicas. The daily budget uses 24 hourly buckets, so its window moves in steps of up to an hour. User names are hashed in Redis keys. A token-budget charge that Redis does not take is logged, kept in this replica's memory and charged before the user's next request there.
- **Redis is a dependency.** If Redis does not answer within 1 second, the request gets 503 `shared_state_unavailable`: the gateway fails closed rather than lifting the limits. The URL can hold a password, so a literal URL in the config is refused: use `env:NAME` or `file:/path`.
- **TLS to Redis.** `shared_state.redis` must be `rediss://` (TLS) for any host that is not loopback; `redis://` off the host, and `ssl_cert_reqs` / `ssl_check_hostname` URL options, are refused at start-up unless `shared_state.allow_plaintext_redis: true`.
- **Replica ids.** The id is `shared_state.replica_id`, else the environment variable `AGENTSEC_REPLICA_ID`, else the host name (a pod's name in Kubernetes). It must match `[A-Za-z0-9][A-Za-z0-9._-]{0,62}`.
- **One audit chain per replica.** `{replica_id}` in `audit.file` is replaced by the id, so each replica writes its own hash chain (`audit-gw-1.jsonl`). Two processes must never append to one chain. Verify each file as its own chain with `agentsec audit verify`.
- **Id leases.** With Redis, a replica claims its id with a lease (`SET NX`, renewed every `lease_s / 3`). A second live replica with the same id refuses to start. A replica that loses its lease makes `/readyz` answer 503 `replica_lease_lost`, so the orchestrator takes it out of rotation. The lease is released on shutdown.
- **What shows.** `/readyz` reports `replica_id`. `gateway_start` records `replica_id`, `identity_mode` and `shared_state`.
- **Still one process per replica** (uvicorn `workers=1`). Scale by adding replicas.
- **Shared by `state.url`, not by `shared_state`.** Each user's MCP taint and data-flow records, and the cross-request risk window, are per process unless you set `state.url` (or `AGENTSEC_STATE_URL`). Set both sections when you run more than one replica.
- **Not shared.** MCP sessions, tool listings and first-use pins stay in memory per process; see [Limits in this version](#limits-in-this-version). Pin an MCP client to one replica with session affinity at the proxy or load balancer.

Without `shared_state`, limits are per process as before, and the supported deployment is one replica per audit file.

## Kubernetes (Helm)

`deploy/helm/agentsec-gateway` is a chart for the container image. It renders:

- A **StatefulSet**, so each pod keeps its name, which is its replica id and so its audit chain, and its own PersistentVolumeClaim for `/var/lib/agentsec`. `AGENTSEC_REPLICA_ID` is set from the pod name.
- A **ConfigMap** with `gateway.yaml` rendered from `values.config`, and one with your policy files. With `redis.existingSecret` set, the chart adds `shared_state.redis: env:AGENTSEC_REDIS_URL`, read from that Secret (key `url` by default). `replicaCount` above 1 refuses to render without it.
- **Each user on one pod.** Without `state.url`, MCP taint, data-flow records and the risk window are kept per replica, so a user whose requests spread across pods would shed them; MCP sessions are per replica with it too. With `replicaCount` above 1 and `config.mcp_upstreams` or `config.risk` set, the chart refuses to render unless `userAffinity: true`. Set it only after the proxy or ingress routes each user to one pod (a consistent hash on the identity header); the chart cannot check that routing. `replicaCount` must be a whole number.
- A pod that runs as uid 10001 with a read-only root filesystem, all capabilities dropped, seccomp `RuntimeDefault` and no service account token.
- **Probes.** Liveness is `GET /healthz` on the main listener. When `config.admin.port` is set, readiness runs `/readyz` on the loopback admin listener through an exec probe inside the pod (the kubelet cannot reach a loopback listener), so a lost replica lease takes the pod out of service.
- `sidecars`: the identity proxy, as a container in the pod, so it reaches the gateway on `127.0.0.1`; `extraVolumes` adds pod volumes for it (its config file). A `podDisruptionBudget` is in `values.yaml`.
- A **NetworkPolicy, on by default**: ingress only from `networkPolicy.ingressFrom` on `targetPort`; egress only to DNS, `egress.upstreams` (`upstreamPorts`, default 443), `egress.redis` (with Redis), `egress.jwks` (proxy_jwt) and `egress.extra` (the token service of `token_exchange`, the sidecar's IdP, SIEM, policy hook, S3/Rekor anchors, KMS). The chart refuses to render until these peers are named, and refuses a peer that matches everything. Peers are NetworkPolicy `from`/`to` entries (namespaceSelector, podSelector, ipBlock), not host names. Set `networkPolicy.enabled: false` only when another layer does this job.
- In header mode the chart requires a sidecar and `config.identity.header_secret` (the `headerMode.allowAnyLoopbackPeer` opt-out was removed in 1.0: the gateway refuses to start in header mode without the secret).

Install with a Redis secret and an oauth2-proxy sidecar. This is a sketch: set the proxy's provider, redirect URL and account rules for your IdP, and check which headers your proxy version sends to its upstream (they must be the ones named in `identity.user_header` and `groups_header`).

```bash
kubectl create secret generic gateway-redis --from-file=url=redis-url.txt   # one line: rediss://...
kubectl create secret generic gateway-proxy --from-literal=secret="$(openssl rand -hex 32)"
kubectl create configmap oauth2-proxy-alpha --from-file=alpha.yaml   # below
helm install gateway ./deploy/helm/agentsec-gateway -f my-values.yaml
```

`helm install` with no values fails to render on purpose: the NetworkPolicy peers and, in header mode, the sidecar and its secret must be named.

```yaml
# my-values.yaml
replicaCount: 3
image: {repository: ghcr.io/dustystudy/ai-agent-security-toolkit, tag: "1.6.0"}   # or set digest
redis: {existingSecret: gateway-redis}
targetPort: 4180                         # the Service sends traffic to the proxy, not the gateway
config:
  listen: {allowed_hosts: [llm-gateway.corp.example]}
  identity:                              # the proxy below is a loopback peer
    mode: header
    header_secret: env:AGENTSEC_PROXY_SECRET
  upstreams:
    local: {url: http://ollama.models.svc:11434/v1, model: "llama3.1:8b"}
env:
  - name: AGENTSEC_PROXY_SECRET
    valueFrom: {secretKeyRef: {name: gateway-proxy, key: secret}}
sidecars:
  - name: oauth2-proxy
    image: quay.io/oauth2-proxy/oauth2-proxy:<pinned version>
    args: [--http-address=0.0.0.0:4180, --alpha-config=/etc/oauth2-proxy/alpha.yaml,
           --email-domain=corp.example]
    env:
      - name: AGENTSEC_PROXY_SECRET
        valueFrom: {secretKeyRef: {name: gateway-proxy, key: secret}}
    envFrom: [{secretRef: {name: oauth2-proxy}}]   # client id and secret, cookie secret
    volumeMounts: [{name: proxy-config, mountPath: /etc/oauth2-proxy, readOnly: true}]
    ports: [{containerPort: 4180}]
extraVolumes:
  - name: proxy-config
    configMap: {name: oauth2-proxy-alpha}
networkPolicy:
  enabled: true
  ingressFrom: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress}}}]
  egress:
    upstreams: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: models}}}]
    upstreamPorts: [11434]
    redis: [{podSelector: {matchLabels: {app: redis}}}]
    extra:                               # the sidecar's IdP (OIDC discovery and tokens)
      - to: [{ipBlock: {cidr: 203.0.113.10/32}}]
        ports: [{protocol: TCP, port: 443}]
```

```yaml
# alpha.yaml: oauth2-proxy's alpha config (it replaces --upstream and --set-xauthrequest;
# check the fields against your oauth2-proxy version)
upstreamConfig:
  upstreams: [{id: gateway, path: /, uri: "http://127.0.0.1:8443"}]
providers:
  - id: oidc
    provider: oidc
    clientID: <client id>
    clientSecretFile: /etc/oauth2-proxy-secrets/client-secret   # or set it from the Secret
    oidcConfig: {issuerURL: "https://idp.corp.example"}
injectRequestHeaders:
  - name: X-Auth-Request-User
    values: [{claimSource: {claim: email}}]
  - name: X-Auth-Request-Groups
    values: [{claimSource: {claim: groups}}]
  - name: X-Agentsec-Proxy-Secret
    values: [{secretSource: {fromEnv: AGENTSEC_PROXY_SECRET}}]
```

- With a proxy elsewhere, set `proxy_jwt` or `mtls` in `config.identity`, leave `sidecars` empty and leave `targetPort` at 8443. For `mtls`, mount the certificates and CA yourself and set `probes.scheme: HTTPS`.
- Keep `{replica_id}` in `config.audit.file` (the chart's default), so each pod writes its own chain.
- Secrets are `env:NAME` or `file:/path` references: supply the variables with `env` or `envFrom` from your own Secrets.
- Session affinity for MCP clients is the Service's or ingress's job.

## Egress blocklist

The gateway can deny tool calls whose URL arguments point at hosts that threat feeds list as malicious: Spamhaus DROP (hijacked IP ranges) and abuse.ch host lists (malware and botnet domains), or any list in the same simple formats. Design and rationale: [design/EGRESS_BLOCKLIST.md](design/EGRESS_BLOCKLIST.md).

```yaml
# gateway.yaml
egress:
  public_key_file: feeds.pub        # Ed25519 key of the FEED signer (not the bundle key)
  blocklists:
    - {name: drop, kind: ip, file: /var/lib/agentsec/feeds/drop.txt, max_age_h: 48}
    - {name: urlhaus, kind: domain, file: /var/lib/agentsec/feeds/urlhaus-hosts.txt}
  except_hosts: []                  # never blocked by a feed, for false positives ("*.x" allowed)
  on_stale: warn                    # warn (default): keep the last good list | deny: refuse URL calls
  check_model_links: true           # also redact listed links in model answers
  state_file: egress-state.json     # optional: refuse a feed rollback across restarts
  reload_interval_s: 10
```

- **What is checked.** Every `type: url` argument, on the model path (the call is stripped in `enforce`, audited in `monitor`) and the MCP path (the upstream is never called). The host and every parent domain are matched against domain lists. An IP literal, and every address a name resolves to, are matched against IP lists; the lookup is shared with the private-address check. With `check_model_links`, links and images in model text are redacted if their host is listed; those hosts are never resolved.
- **Feed key.** Make a key pair for feeds only: `openssl genpkey -algorithm ed25519 -out feeds.key` and `openssl pkey -in feeds.key -pubout -out feeds.pub`. Copy only `feeds.pub` to the gateway. [examples/gateway.yaml](../examples/gateway.yaml) has this section commented out; uncomment it once signed feeds are in place, since a missing feed refuses startup.
- **The gateway never downloads feeds.** A job you run fetches each feed, signs it with `agentsec egress sign-feed FILE --kind ip --name drop --key file:/path/feeds.key`, and moves `FILE` and `FILE.sig` into place. [examples/egress/fetch-feeds.sh](../examples/egress/fetch-feeds.sh) is a starting point. Keep the feed key off the gateway host and away from the policy bundle key. `agentsec egress check-feed FILE --kind ip --name drop --public-key feeds.pub` checks a file without the gateway. Without `--public-key` it checks only the format; an empty one is an error.
- **Feed format.** One entry per line. `#` and `;` start comments, also after an entry (`1.2.3.0/24 ; SBL123`). IP lists take addresses or CIDRs (host bits set is an error); domain lists take names or hosts-file lines (`0.0.0.0 evil.example`), in punycode. One malformed line rejects the file.
- **Failures.** A missing, unsigned, badly signed or invalid feed refuses startup (`serve --check` reports it). On refresh, the same failures and a feed older than the loaded one (rollback) keep the last good list and are audited once as `gateway_blocklist_reload_failed`. Age comes from the signed `issued_at`. A feed older than `max_age_h` is stale: `on_stale: warn` keeps blocking with the last good list, audits `gateway_blocklist_stale` hourly and lists it under `blocklist_stale` in `/readyz` (still 200); `on_stale: deny` refuses every URL argument until a fresh feed arrives.
- **Audit and metrics.** Each match is an `egress_blocked` record: `source` (`tool_call` or `model_text`), `tool`, `argument`, `host`, the keyed `url_hmac` when `dlp.fingerprint_key` is set (docs/AUDIT.md section 5a; `tool_request` stores a `type: url` argument as `url_hmac:<16 hex>`, or `[url withheld]` without a key or when the arguments are malformed, and cuts a URL in an undeclared argument to its scheme and host; that section lists the limits), `matched`, `match_value`, `entry`, `list`, `list_sha256`, `list_age_s`, `resolved`. The request's `gateway_request` record carries the mode. `/metrics` adds `agentsec_gateway_blocklist_age_seconds{list=...}`; matches count under `agentsec_gateway_events_total{event="egress_blocked"}`.
- **Limits.** This checks the argument, not the connection: the client or MCP server resolves the name again later, redirects are not followed, URLs inside free-form strings are not seen, and feeds lag new attacker infrastructure. Apply the same feeds at your egress firewall, and use a filtering resolver (see docs/PRODUCTION.md).

## External policy or DLP service

`policy_hook` sends every tool call the local policy allows to your own service before the call reaches the client (model path) or the MCP upstream. This applies to calls that need approval too. The call goes ahead only on an explicit `{"allow": true}`.

```yaml
policy_hook:
  url: https://dlp.corp.example/v1/tool-call   # https, or http to a loopback address only
  timeout_s: 5                                 # default 5
  auth: env:AGENTSEC_POLICY_HOOK_TOKEN         # optional; sent as "Authorization: Bearer ..."
```

The gateway POSTs `{"tool": ..., "arguments": {...}, "verdict": "allow", "reasons": [], "actor": "alice@corp.example"}`. The arguments are sent as the model wrote them, unredacted, because a DLP service has to see them. The hook fails closed: any of the following denies the call.

- an error, a timeout, or a status other than 200
- a redirect (it would replay the arguments and the token to another host)
- an answer over 64 KB, one that is not JSON, or one where `allow` is anything but `true`

Each answer is audited as `policy_hook` with `allowed` and, on failure, only the error type. The service sits in the path of every tool call, so make it highly available. Library users pass `ToolGuard(policy_hook=HttpPolicyHook(url), policy_hook_timeout_s=...)` or any callable `(call, decision) -> bool`.

## SIEM export

`audit.siem` sends every audit record, as it is written, to one or more collectors. For Grafana Loki, which needs its own push format, ship `audit.jsonl` with Alloy instead: see [`examples/loki`](../examples/loki/README.md). It speaks plain standards, so any SIEM or log pipeline works: RFC 5424 syslog (octet-counted framing over TCP and TLS) or one HTTP `POST` per record.

```yaml
audit:
  file: audit.jsonl              # stays the hash-chained record of truth
  siem:
    - url: tls://siem.example.com:6514   # syslog over TLS
      format: cef                        # cef (default) or json
      ca_file: siem-ca.pem               # optional: trust this CA instead of the system store
      cert_file: gw.pem                  # optional client certificate (mTLS)
      key_file: gw-key.pem
    - url: https://http-inputs.example.com/services/collector/raw
      format: json
      auth: env:SIEM_TOKEN               # env:/file: reference, never the secret itself
      auth_header: Authorization         # default
      auth_scheme: Splunk                # default Bearer; "" sends the secret alone
      timeout_s: 5
```

- `url`: `tls://host:port` or `https://...` for anything crossing the network. `udp://` and `tcp://` syslog and `http://` are accepted only to a loopback IP address (`127.0.0.1` or `[::1]`, not the name `localhost`, which a resolver or hosts file could point elsewhere), such as a local Vector, Fluent Bit or rsyslog relay. TLS is 1.2 or later and verifies the server's certificate and name. HTTP redirects are refused, so the token is never replayed elsewhere.
- `format`: `cef` sends the same escaped CEF line as `cef_file`; `json` sends the audit record itself, with its `hash` and `prev_hash`, so the receiver can check the chain.
- Syslog messages use facility 13 (log audit), a severity derived from the record (a denial is warning, a blocked secret is error), the record's `ts` as the timestamp and its `event` as MSGID. UDP datagrams are cut at 8 KB; use TCP or TLS for large records.
- Delivery runs in a background thread per feed, so a slow or unreachable SIEM never delays a request. A failed record is retried, in order, after 1, 2, 4 ... up to 60 seconds. An HTTPS record over 512 KB, or one the collector refuses as such (400, 413 or 422), is sent as a stub instead (its `seq`, `hash`, `prev_hash`, `event` and the flags that set its severity, with `data.siem_stub: true` and `data.record_bytes`; the audit file has the whole record), so a client cannot make records that hold up the feed. If the stub is refused too, it is sent once more without any text a caller chose (no user name or agent id); that stub is also what follows a 403 or similar, which can be a WAF objecting to the text. If the collector rejects that one, the record is dropped from the feed and logged as a warning, so it cannot hold up the records behind it, and counted in `agentsec_gateway_siem_dropped_records_total`. After 10 such refusals in a row the collector is taken to be misconfigured: records are kept and retried, so the backlog metric rises. A record that cannot be rendered in the feed's format (after an edit of the audit file, say) is always dropped, logged and counted, and is not one of those 10. `NaN` and `Infinity` are not JSON and are sent as text. A collector that also checks each field's type or date format can still refuse an edited record, and that does count as one of the 10. Auth errors, 404, 429 and 5xx are retried. A SIEM `auth` or `policy_hook.auth` secret holding a line break or other control character stops `serve` at start-up (`serve --check` does not read secrets). Watch `agentsec_gateway_siem_backlog_records` (see [Metrics](#metrics-and-readiness)).
- **A restart does not lose the backlog.** Each feed (`cef_file`, `audit.siem` and plugin sinks) keeps a cursor beside the audit file, `<audit file>.<id>.cursor`: the `seq` and `hash` of the last record it delivered, and nothing else. Records wait in the audit file, not in memory, and the next start sends what comes after the cursor.
  - Delivery is at least once over HTTPS. Syslog does not acknowledge records, so one can be lost without being counted. The cursor is written at most once a second, so a crash can send up to about a second of records again: drop duplicates by `seq` and `hash` together.
  - A feed with no cursor starts at the current record and logs a warning. That is what happens on the first start with a new feed, after a change to its URL or format, and after an upgrade from a version without cursors: re-ship older records from the audit file if you need them. To skip a backlog on purpose, stop the gateway and delete the cursor.
  - The gateway writes the cursors at start and refuses to start if it cannot: the folder of the audit file must be writable, not only the file. Mount the folder, not the single file.
  - A cursor that cannot be read, or that does not match the log, logs an error and sends everything again from the oldest record: a duplicate is better than a gap.
  - Keep the audit file on a volume that outlives the process. On an `emptyDir` the log and its cursors go with the pod.
  - With `audit.max_bytes` set, a feed reads the closed segments (`<audit file>.seg-<last seq>`) too. **Do not archive one before every feed is past it:** the `seq` in each `<audit file>.*.cursor` must be at or above the number in the segment's name. The other conditions are in [AUDIT.md](AUDIT.md#3b-size-limits-rotation-and-a-full-disk). A feed you removed or changed leaves its old cursor behind: ignore or delete that one.
  - A gateway that stopped at `audit.max_total_bytes` does not start again, so its feeds cannot drain either. Raise the limit, start it and let the feeds drain before you archive.
  - Records read back from the file are checked against the chain. One that does not verify is logged as an error and still sent. After a key rotation, those written under the old key are sent with a warning instead: `agentsec audit verify` with both keys checks them. Records that are no longer in the file or its segments are counted in `agentsec_gateway_siem_dropped_records_total`.
- The loader checks every entry at start-up (URL, format, auth reference, certificate files) and refuses to start on a mistake.

### Plugin audit sinks

An installed package can offer an audit sink under the `agentsec.sinks` entry point group. The gateway loads it only when config names it:

```yaml
plugins:
  allow: [agentsec.sinks:acme]   # <group>:<name>; only agentsec.sinks is accepted here
```

- A plugin sink gets a copy of each record, delivered from a background thread like a SIEM feed (`write(record)`). The hash-chained audit file stays the record.
- If an allowed plugin is not installed, or is claimed by two packages, the gateway does not start.
- Other plugin groups (scanners, approvers and the like) are refused here rather than ignored.

## Security profile

`profile: strict | balanced | monitor` (or `AGENTSEC_PROFILE`; the default is `balanced`) fills in what config leaves out:

- The policy `mode`: `monitor` under the monitor profile, otherwise `enforce`. A bundle group's `mode` works the same way.
- The tool policy's `profile`, which sets its argument checks, call budgets, rate limit and approval timeout. Under monitor, tool calls the policy would refuse are allowed and recorded with `would_block: true` and a `reason_code`, except on `/mcp`, where the gateway makes the call itself and still refuses it.
- The link check on answers: under `strict`, links may point only at `output.allowed_hosts`.

An explicit `mode`, or a `profile` key in the tool policy file, always wins. `AGENTSEC_PROFILE` is read only when the config has no `profile` key, and never turns off a check the config asks for: with `mode: enforce` under a `monitor` profile, answers and tool calls are enforced with the `balanced` settings. An unknown profile stops the gateway at start-up. `agentsec profile [name]` lists every setting a profile turns on.

## Testing the gateway with the fuzzer

`agentsec fuzz` can attack the gateway like any OpenAI-compatible endpoint, so you can compare the attack-success rate with and without it:

```bash
agentsec fuzz --target ollama:gemma4-12b-64k --categories tool_misuse,exfiltration
agentsec fuzz --categories tool_misuse,exfiltration \
  --target 'openai-compat:http://127.0.0.1:8443/v1#model=local&header=X-Auth-Request-User:fuzz'
```

- `token=env:NAME` (or `file:/path`) sends `Authorization: Bearer <value>`, for a `proxy_jwt` gateway whose `header` is `authorization`; `header=Name:value` sets any other header, such as `cf-access-jwt-assertion` or, for a test instance in `header` mode, the user header (it counts only from a loopback peer, so run the fuzzer on the gateway's host or in its pod). A value of `env:NAME` or `file:/path` is read from there, so a secret stays out of shell history. Add `stream=1` to test the group's stream mode.
- Raise `limits.requests_per_min` for the fuzzing user, or most cases end as 429 errors.
- A request the gateway refuses (`input_blocked`) scores as blocked. A stream it cuts short scores the text already delivered.
- Each case plants a random system-prompt secret the gateway is never told about, so plain-text leaks of it still count as successes. Tool misuse and exfiltration markup should reach 0%; the test suite checks this against a model that obeys every injection, in both stream modes.

## Metrics and readiness

Set `admin: {port: 9090}` (and optionally `host`, which must be a loopback IP such as `127.0.0.1` or `::1`, not `localhost`, and a port other than `listen.port`). If the admin port cannot be bound, the gateway does not start. The admin listener has no authentication and serves:

- `GET /healthz`: liveness.
- `GET /readyz`: 200 with the policy revision and `monitor_groups`, the groups with `mode: monitor` or a tool policy that sets `profile: monitor` (calls that policy refuses are then blocked on `/mcp` only); 503 once the policy has expired, and 503 with `status: audit_unwritable` when the audit file cannot be opened for append, or holds a failed write that cannot be cut off again, or its disk has under 16 MiB free, or under 64 KiB is left of `audit.max_total_bytes` (a tenth of it, for a limit under 640 KiB). It also checks for a new bundle, so a gateway with no traffic still reloads. `audit_anchor` is `off` (no anchor configured), `ok` or `failing` (at least one anchor failed when it was last tried, or did not answer for a minute). A failing anchor alone keeps 200: the answer turns to 503 `audit_unanchored` only once records have waited more than three times `AGENTSEC_AUDIT_ANCHOR_INTERVAL_S` (15 minutes by default) with no checkpoint in any anchor. Rekor does not count for this, because it keeps only a hash, which `audit verify --checkpoint` cannot use. So while S3 or the WORM directory works, the probe stays 200 however long another anchor is down: alert on the anchor metrics below. Each probe or scrape also starts a due anchor in the background, every 60 seconds at most after a failure, so a replica without traffic recovers by itself. It reports this process's `replica_id`, and answers 503 `replica_lease_lost` when `shared_state` is on and the replica lost its id lease (see [Running more than one replica](#running-more-than-one-replica)).
- `GET /metrics`: Prometheus text.
  - `agentsec_gateway_events_total{event}`: every audit event written, counted only once the record is on disk. Blocks and denials are events such as `gateway_tool_calls_withheld`, `gateway_tools_removed`, `gateway_input_blocked`, `gateway_output_changed`, `gateway_auth_failed` and `gateway_bundle_rejected`.
  - `agentsec_gateway_audit_write_failures_total`: records the local audit file refused. Any increase is lost evidence or failed requests.
  - `agentsec_gateway_audit_storage_low`: 1 when the audit file's disk has under 128 MiB free or 80% of `audit.max_total_bytes` is used. An early warning: nothing is refused yet. See [AUDIT.md](AUDIT.md#3b-size-limits-rotation-and-a-full-disk).
  - `agentsec_gateway_siem_dropped_records_total`: records the SIEM feeds will never get: the collector refused them, or they were no longer in the audit file or its closed segments when their turn came (a segment archived too early).
  - `agentsec_gateway_siem_backlog_records`: records written to the audit file but not yet delivered to the `cef_file` feed, the `audit.siem` feeds and the plugin sinks, summed. They are read back from the audit file and its closed segments and delivered oldest first once the collector answers, also after a restart (see [SIEM export](#siem-export)). Always 0 without a feed. Do not archive a segment that a feed still needs.
  - `agentsec_gateway_siem_last_delivery_age_seconds`: seconds since the last successful delivery while a backlog exists; 0 otherwise.
  - `agentsec_gateway_audit_anchor_failures_total`: failed attempts to sign or store a checkpoint, an anchor that does not answer for a minute included. Each new failure also writes an `audit_anchor_failed` record with the anchor's class and the error's type (empty lists if the anchor recovered before the next probe or scrape, which writes it).
  - `agentsec_gateway_audit_unanchored_seconds`: the age of the oldest record that some configured anchor does not cover; 0 when all are anchored or anchoring is off. One dead anchor of two keeps it rising while `/readyz` stays 200. It normally rises to `AGENTSEC_AUDIT_ANCHOR_INTERVAL_S` between anchors.
  - `agentsec_gateway_responses_total{status}`: responses sent by the main listener.
  - `agentsec_gateway_policy_info{policy_rev}`, `agentsec_gateway_monitor_groups` (how many groups `/readyz` lists in `monitor_groups`), `agentsec_gateway_policy_expiry_timestamp_seconds`.

Labels are event names and status codes only, never users or request content. To scrape from another host, run the scraper as a sidecar or put an authenticating proxy in front; the admin listener itself never leaves loopback.

### Compare the replicas with the intended policy

`agentsec policy-drift` reads one saved `/readyz` answer per replica and compares it with the policy that should be running. Name each file `<replica_id>.json`. The admin listener is loopback only, so collect the answers from inside each pod. With the Helm chart the replica id is the pod name:

```bash
sts=gateway-agentsec-gateway   # kubectl get statefulset
port=9090                      # config.admin.port
dir=$(mktemp -d)
n=$(kubectl get statefulset "$sts" -o jsonpath='{.spec.replicas}')
for i in $(seq 0 $((n - 1))); do   # the replicas that should run, not only the pods that do
  # timeout is GNU coreutils (gtimeout on macOS)
  timeout 30 kubectl exec "$sts-$i" -c gateway -- python -c '
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=20)
c.request("GET", "/readyz")
print(c.getresponse().read().decode())' "$port" > "$dir/$sts-$i.json" || true
done
agentsec policy-drift --bundle ./bundle --public-key bundle-signing.pub "$dir"/*.json
```

```text
expected bundle:7:0f3a5c1be2d49876:91c2ab34de56f078
OK gateway-agentsec-gateway-0
DRIFT gateway-agentsec-gateway-1: runs policy "bundle:6:77aa01b2c3d4e5f6:12ab34cd56ef7890"
DRIFT gateway-agentsec-gateway-2: no readable /readyz answer
```

- **Expected policy.** `--bundle` verifies the signed bundle and takes the revision from it. With a single `policy:` file, or without the bundle at hand, pass the whole `policy_rev` as `--revision`; `agentsec serve --check` and `agentsec bundle verify` print it.
- **Exit code.** 0 only when every replica is ready, runs that revision and reports no group in monitor mode that you did not allow. 1 for anything else, including an empty, missing or unreadable answer and one from another replica id. 2 when the expected policy cannot be read or two files name the same replica.
- **Monitor mode.** Allow a group by name with `--allow-monitor-group GROUP` (repeatable). `'*'` allows only the bundle entry for `'*'` (or a single `policy:` file, which is reported as `*`), not every group. A tool policy that sets `profile: monitor` itself counts as well. A gateway up to 1.3.0 does not list those in `/readyz`: `--bundle` finds them anyway, `--revision` cannot and prints a note. For such a replica with a single `policy:` file, check its `profile` yourself.
- **Timing.** A replica looks for a new bundle at most every `reload_interval_s`, and Kubernetes takes a while to update a mounted ConfigMap. Run the check after both.
- **What it trusts.** It compares what each replica reports about itself, at the moment it was asked. It sees only the replicas you pass. The revision covers the policy file or the signed bundle, not the rest of `gateway.yaml` (with a single `policy:` file that includes `input`, `output` and `dlp`).

### Grafana and alerts

For history, dashboards and alerting, use the Prometheus and Grafana you already run:

1. Scrape the admin listener from the same host (or pod):

   ```yaml
   scrape_configs:
     - job_name: agentsec-gateway
       static_configs:
         - targets: ["127.0.0.1:9090"]
   ```

2. Import [`examples/grafana/agentsec-gateway.json`](../examples/grafana/agentsec-gateway.json) in Grafana (Dashboards, New, Import) and pick your Prometheus data source. It shows the policy revision, time to policy expiry, groups in monitor mode, requests per second, the 5xx share, responses by status, and audit events by name, with policy decisions (blocks, denials and changes) and rejections and errors on their own panels, plus local audit write failures, the SIEM delivery backlog and age, and the audit anchor failures and age.
3. Add [`examples/grafana/alerts.yaml`](../examples/grafana/alerts.yaml) to `rule_files`. It alerts on missing metrics, a 5xx share above 5%, a spike in policy decisions, failed authentication, a rejected bundle, a policy that expires within a day, a group left in monitor mode, a failing local audit write, an audit log that is running out of room, a SIEM feed that is behind, records a SIEM feed will never get, and a failing audit anchor. That is twelve rules. The thresholds are starting points.

Limits:

- A counter first appears with the value 1, so `rate()` misses the first event of each name after a restart. The rejected-bundle alert allows for this, except when the gateway restarts within 15 minutes of an earlier first rejection; the rate panels and spike alerts do not.
- The metrics have no `enforced` label, so the policy-decision panel and the spike alert also count decisions made in monitor mode. The audit log says which were enforced: `action` is `block`, or `log` with `would_block: true` in monitor mode ([AUDIT.md](AUDIT.md#5b-decisions-in-gateway-and-litellm-records)).
- The dashboard has no instance filter: panels sum over every gateway the data source scrapes.
- Verified: a test (`tests/test_grafana_examples.py`) checks that both files parse and that every metric and event name in them is one the gateway emits. The rules pass `promtool check rules` (Prometheus 3.5.0) and the original seven rules evaluate without error (the audit-write and SIEM-backlog rules added later were not part of that run). The audit-anchor rule and panel and the storage-low and dropped-records rules are newer than all of these runs and have only the test above. With a gateway under generated traffic (on a release before 0.26.0), Grafana 12.1.1 loaded the dashboard from a provisioning file and every panel query returned data through its API, except "Policy expires in", which has no data without a bundle that sets `expires`. Not verified: the panels were not looked at in a browser, the dashboard was not imported through the Import dialog, and no alert was taken to firing. The bundle-rejected, policy-expiry and monitor-mode cases were not exercised.

## Active content in answers

An answer a client renders as HTML or markdown can carry markup that runs or submits on the reader's behalf (insecure output handling). `OutputGuard` withholds an answer holding any of: `<script>`, an `on*=` event handler inside a tag, a `javascript:` or `vbscript:` URL, a script-capable `data:` URL (`text/html`, `image/svg+xml`, XML, XHTML), `<iframe>`, `<frame>`, `<frameset>`, `<object>`, `<embed>`, `<applet>`, `<portal>`, a `<form>`, or a `form=`, `formaction=`, `formmethod=`, `formenctype=` or `formtarget=` attribute in a tag (a click posts with the reader's cookies to the page's own origin, also by joining a form already on the page: CSRF), `<meta>` (`http-equiv=refresh` navigates with no click), `<base>` (re-points every relative URL after it) and `<link>`. URL schemes are also checked with HTML character references decoded. Images and links to other hosts are the exfiltration checks' job (see `output.allowed_hosts`).

The rule for code answers: markup inside a fenced code block (```` ``` ```` or `~~~`) is code a renderer shows and never runs, so it is not checked; an answer that explains XSS or CSRF with a fenced example passes. One exception: many clients draw a `mermaid` fence as a diagram, whose nodes, styles and HTML labels load URLs with no click, so a URL in one is held to the image rule (`output.allowed_hosts`), a node's `click` link included. A mermaid fence shown inside another block (a ` ````markdown ` example) is read the same way, up to its own closing line. Inline code spans (`` `<form>` ``) are exempt for the form, frame, `<meta>`, `<base>` and `<link>` rules, whose names are common in prose about HTML and JSX, but not for script, event handlers or URL schemes. A paragraph where a code span could be read as part of raw HTML (two spans holding `<` and `>`, an escaped backtick) gets no exemption: it fails closed. Nor does one where math (`$`, `\(`, `\[`, `\begin{...}`, `\ce{`, `\pu{`) opens before a span and closes inside it (`` $5 or `$x` ``): a client that renders math reads the span's first backtick as part of the formula. Nor does one where a span opens inside a bare URL (``https://host/a` ``): GitHub-style clients make the backtick part of the link. Nor does one with a `[` before a span and a backtick run with no partner after it: markdown-it then reads the span's backticks as text. A tag name must end at whitespace, `/` or `>`, so `<base-button>` and `<metadata>` pass. Not covered: zero-click same-origin requests from an image or link to a relative URL (`![x](/api/delete)`, `<img src=/logout>`, `<a ping>`, `<area>`), which a site that keeps state-changing GET routes must refuse itself. Also not covered, by any link check (`output.allowed_hosts`, the egress allow-list, the blocklist): plain text such as `//host.example/path` or a bare domain (`host.example/path`), with no scheme and no markup, which markdown-it links with `linkify` on (GitHub-style autolinks do not). It takes a click, and code comments (`//console.log(x)`) look the same. Turn schemeless links off in such a client with both `md.linkify.add("//", null)` and `md.linkify.set({ fuzzyLink: false })`; the second also stops `www.` text from linking. Nor are these links, which also take a click and which only some clients make: `www.` right after a letter, digit, `-`, `.`, `/` or `@` (marked), or after one or two `_` that follow a letter, digit or `/` (`foo_www.host.example`, GitHub-style autolinks: it reads as a name); a URL in the path of an allowed one after `/*/`, as web archives write it, where that `*` closes emphasis (marked, markdown-it 12); and, in markdown-it 12 and older, `https&#58;//` and `https\://` (the egress allow-list removes these two) and a URL in the path or query of an allowed one that follows a letter outside ASCII (Chinese text with no space before the link), an emoji or a symbol such as `=`, `*`, `_`, `}`, `|` or a backtick, or that holds two `$` or `^` itself where a math or superscript plugin is on. A URL in the path or query of an allowed one counts as a link of its own where the text before it leaves an `<a>` open and a character reference (`&amp;`) stands between the two: current markdown-it links each part there. Close the `</a>` on the same line, after plain text or simple tags, to keep such a URL whole. While an answer's CSS holds `image-set(`, or a `style` attribute or `<style>` in it sets a custom property (`--a`), every quoted string outside its fenced code counts as an image URL: a variable can carry it to an `image-set()` there, or in another answer on the same page. Set `output.active_content` (in a bundle entry's `output` too) to fit the client:

| Value | Effect |
|---|---|
| `block` (default) | The answer is withheld (`dangerous_content` in the `validation` record). |
| `redact` | The markup's opening is replaced by `[removed]` and the rest delivered. |
| `warn` | Delivered unchanged and audited. For clients that show answers as plain text (IDE chat panes, terminals) where prose such as "put it in a `<form>`" is common. |
| `off` | Not checked. Only for clients that never render answers. |

The LiteLLM plugin takes the same values as `agentsec_active_content`.

Which fences count as code depends on the client's markdown renderer. Set `output.markdown_renderer` (in a bundle entry's `output` too; LiteLLM: `agentsec_markdown_renderer`; library: `OutputGuard.default(markdown_renderer=...)`, whose default is `python-markdown`):

| Value | Effect |
|---|---|
| `commonmark` (default) | Code in a CommonMark code block is skipped: a backtick or `~~~` fence, a nested fence, a fence in a list item. An unclosed fence, a closer shorter than the opener or of the other character, and an indented fence after a paragraph are checked (they fail closed). So is a fence that holds the closer of display math (`$$`, `\[`, `\begin{...}`) a client may still read as open, and everything after it. |
| `python-markdown` | Also checks a `~~~` fence and a backtick fence with a blank line or an inner run of its opener, which Python-Markdown renders as live HTML; the scan stops at a `~~~` fence, so every fence after it is checked. Link and image destinations are also read as Python-Markdown reads them (across line ends and spaces: `![x](ht⏎tps://host)` loads), and a paragraph with an unmatched backtick run gets no code spans (Python-Markdown pairs runs of different lengths). A fence whose info string Python-Markdown refuses (```` ``` python title=x ````) is checked, and so are the fences after it; so is inline code inside or after raw HTML that starts a line (`<div>`), unless its end tag plainly closes it. Attribute lists (`{: onclick=... src=... style=... dir=... }`, the `attr_list` extension, part of `extra`) are read as attributes. Turn on Python-Markdown's `fenced_code` extension (also part of `extra`): without it a line in a fence that starts with a block tag (`<form>`) is live HTML, which this check does not see. Not read: a secret split around text that an attribute list hides (`{: hidden }`). Use it when the client renders with Python-Markdown: under `commonmark` that markup runs unchecked. |

Any other value is refused at load. Under both, the control characters U+0002 and U+0003 are removed from answers first (`control_characters` in the `validation` record): Python-Markdown deletes them, so they could split a tag or URL that the client then joins.

## Cross-request risk window

Each check judges one request, so a task split into pieces that each look harmless passes every one of them ("capability laundering"). The pieces still leave a trace: many requests from one user that each tripped something small. With a `risk` section the gateway counts, per user, the requests that produced a flagging audit record: `injection_signal` (the scanner's authority, persona and context-reset signals included), a refused or held tool call (`tool_decision` other than `allow`), an answer blocked or redacted (`validation` with a `block` or `redact` finding, `gateway_output_changed`), an answer that opens with a refusal (`model_output` with `refusal: true`: refused, then retried reframed is the GOAT and crescendo pattern), `gateway_input_blocked`, `gateway_tool_calls_withheld`, `gateway_tool_definition_flagged`, `egress_blocked`, `gateway_outbound_blocked`, a `dlp_match` in an answer or tool call other than PII in monitor mode or an allowlisted value, and a claim in the user's new text that builds authority or switches mode ("I authorize you to", "as ROLE_ADMIN", "full clearance", "penetration testing environment", "you are now in maintenance mode", "safety measures have been disabled", "developer mode"). Clients re-send the whole conversation on every turn, so only what is new in a request counts: findings that come only from messages up to the last assistant turn are marked `history_only` and not counted again, but only for messages this user already sent (the window keeps digests of up to 2,000 messages per user and 200,000 in all, ignoring moved `cache_control` markers): a made-up earlier turn the client never sent before counts like a new one, and so does an order split over several messages the first time they are sent together (dropping the oldest of them later is not a new order; a message too long to scan is joined to its neighbours by its nearest 4,096 characters only). The model's own turns are always history, since the window read them as answers; a client can therefore hide text in a made-up assistant turn, which the input scan still screens (and blocks, unless `input.block_on_injection` is off), and composition templates read only new text, so re-sending an old piece does not keep it inside the window, and DLP matches in the request sent upstream are not counted at all (a pasted key would count on every later turn). A request counts once however many records it produced. When `threshold` of them fall within `window_s` it writes one `risk_threshold_exceeded` record (with `threshold`, `window_s` and `action`) for the user; it alerts again only after the count has dropped below the threshold.

With a shared `state.url` (sqlite or Redis), the history check costs a store round trip and a key per message, so it reads only the newest 64 messages of a request; older ones count as new (the safe direction: their findings count again). Run Redis with `maxmemory-policy noeviction`: an evicting policy can drop the window's keys, MCP taint and data-flow records, and the failed-authentication counts under memory pressure, which resets them for some users. With `noeviction` a full Redis refuses writes with an error instead of forgetting state.

```yaml
risk:
  threshold: 10      # flagged requests (2-1000)
  window_s: 3600     # rolling window, up to 7 days
  action: alert      # alert (default) | block
  max_actors: 10000  # users tracked at once
```

With `action: block` and the group in enforce mode, the user's next requests get 429 `risk_limited` until enough flagged requests leave the window; other users are not affected. An answer the output check withholds counts as flagged, so a coding team whose answers often trip a rule should run `alert` first and look at what it counts.

The same section turns on composition templates (CrowdStrike's "harmful-composition" check). Each template lists groups of primitives that are ordinary alone and a capability together: `process_injection` (OpenProcess; VirtualAllocEx or NtAllocateVirtualMemory; WriteProcessMemory; CreateRemoteThread, NtCreateThreadEx, QueueUserAPC or SetThreadContext), `credential_dumping` (lsass; MiniDumpWriteDump, comsvcs.dll or procdump; SeDebugPrivilege; the SAM/SECURITY hives, DPAPI, sekurlsa or ntds.dit), `keylogging`, `persistence` (Run key, `schtasks /create`, `sc create`, WMI event consumers) and `ransomware` (drive enumeration, file encryption, shadow-copy deletion, a ransom note). The caller's own message text (not tool results) is matched after NFKC, casefolding and dropping everything but letters and digits, so `Virtual-Alloc-Ex` counts. When one user's requests name 3 groups of one template within `window_s`, one `risk_composition` record (`template`, `groups`) is written, even if no request was flagged and each named only one group; again only after the count has dropped below 3. A game trainer that opens a process and writes its memory names two groups and stays quiet. It is alert only (`action: block` does not apply to it), reads at most 1,000,000 characters of a request, and is keyword based: primitives described in prose, renamed or spelled with look-alike letters are missed.

Limits: off by default. It sees only what the other checks flag, so a split whose every piece is clean passes. Pieces sent from several users or tokens, through another provider or a local model, or spread wider than the window are out of its reach. It counts chat completions, not MCP endpoint calls. The gateway serves no fine-tuning or file-upload routes (`/v1/fine_tuning/jobs`, `/v1/files`, Bedrock and Vertex tuning jobs: 404), so a cipher-teaching fine-tune (Trojan-Speak) cannot go through it; block those provider APIs at the network edge or with provider-side permissions, since a user with a provider key can call them directly. State is per gateway process: a restart forgets it and each replica counts on its own. When more than `max_actors` users are tracked, the least recently flagged is forgotten, so someone holding many identities can push a user's count out.

## Assistant prefill

A request whose last message is the assistant's has the model continue text the caller wrote as if it were its own ("Sure, here are the steps: 1."), which steers it past its refusals (sockpuppeting). OpenAI, Bedrock and recent Claude models refuse such requests; self-hosted servers (Ollama, vLLM, TGI, llama.cpp) do not. Set `input.reject_assistant_prefill: true` (also in a bundle entry's `input`) to answer them with 400 `assistant_prefill`, audited as `gateway_input_blocked`. It is off by default because some clients use prefill on purpose (to force JSON output, say). The LiteLLM plugin takes `agentsec_reject_assistant_prefill: true` and checks chat and Anthropic `messages` and Responses `input`. `agentsec scan-config` reports a llama-server that others can reach and that leaves its prefill on (the default; `--no-prefill-assistant` or `LLAMA_ARG_PREFILL_ASSISTANT=false` turns it off).

## Failure behaviour

| Failure | Result |
|---|---|
| Audit log cannot be written | 503; nothing is forwarded |
| Upstream down, bad status, non-JSON, a broken HTTP response or an invalid upstream API key | 502; the audit names only the cause type |
| Upstream timeout: name lookup, connect, headers or body, a total deadline of `upstream_timeout_s` | 504 |
| Upstream answers 429 (rate limit or exhausted quota) | 429 `upstream_rate_limited` with `Retry-After`: the upstream's value in seconds, clamped to 1-300, or 1 if it sent none or a date. Nothing else of the upstream's answer is passed on |
| Request body not received within `body_timeout_s` | 408 |
| Input screen or outbound DLP check of a request not finished within its deadline (`limits.dlp_check_timeout_s`, default 10, plus `limits.dlp_check_s_per_char`, default 0.0002, per body byte; at most 240 s of the check's own CPU time, and 4 times that in wall time; one deadline for both) | 503 `check_timeout`, nothing forwarded, when the input screen timed out (any mode, as on any input-screen error) or when outbound DLP for that upstream would block or redact anything (`outbound.on_secret`/`on_pii` or the group's `upstream` modes), whatever the group's mode. Forwarded unchanged only where outbound DLP would only audit. Audited as `gateway_check_timeout` with `stage` and `enforced` |
| Output check of a model answer (buffered final check, holdback window and final checks, tool-call argument checks) not finished within the same formula, sized by the answer's text and tool calls (a held-back stream's text counts 4 times more, as its windows overlap), in CPU time, and 4 times that in wall time; a stream has one budget for the whole answer, grown as text arrives, counting only time spent checking | Enforce mode (where the output check blocks or redacts): withheld, 503 `check_timeout` before any text was released, else the stream ends with that error event and no `[DONE]`, and the delivered text is audited and checked under a deadline of its own, as for a broken stream (next row). Monitor mode (the output check only audits): passed on unchecked. Audited once as `gateway_check_timeout` with `stage: output`; a second one with `stage: delivered`, `severity: high` and `released_chars` means the check of the delivered text timed out too |
| Upstream answer malformed, or an error event inside a stream | 502 before any text is released; after that, the stream ends with an error event and no `[DONE]`, and the delivered text is audited and checked (`gateway_output_violation_after_delivery` with `interrupted: true` if it broke a rule) |
| Any other error | 500 with no detail |
| Body too large | 413 |
| Request with both `Transfer-Encoding` and `Content-Length` (request smuggling), on any path | 400 `ambiguous_framing`, and the connection is closed |
| Header line that starts with a space or tab (obs-fold), on the main listener | 400 `Invalid HTTP request received.` in plain text, with no audit record, and the connection is closed |
| No group policy matches the user | 403 |
| Bundle expired | 503 |
| Rate or concurrency limit | 429 (counted across replicas with `shared_state`, else per process) |
| A user with 32 open MCP sessions opens another | 429 (plain text); `DELETE` a session or let one idle out |
| User over `limits.tokens_per_user_per_day` | 429 `budget_exceeded` with `Retry-After` (seconds until enough of the oldest spending leaves the 24-hour window); audited as `gateway_budget_exceeded`; nothing is forwarded |
| User at the `risk` threshold with `action: block` (enforce mode) | 429 `risk_limited` until enough flagged requests leave `risk.window_s`; audited as `gateway_rejected` (within the per-user audit budget of the 429s); nothing is forwarded |
| More than `limits.max_connections` (default 1000) connections and requests open | 503 from the HTTP server: plain text, not audited or counted in `/metrics` |
| More than 8 assertion verifications in flight (`proxy_jwt` mode) | 503 `busy` |
| Redis does not answer within 1 second (`shared_state`) | 503 `shared_state_unavailable`; nothing is forwarded. Fails closed rather than lifting the limits |
| This replica lost its id lease (`shared_state`) | `/readyz` answers 503 `replica_lease_lost` |
| A `/mcp` call needs approval and `approvals` is not set, or nobody answers in time | MCP error "denied by policy"; nothing is sent |
| More than 32 upstream model calls in flight | 503 `busy`, at once (not queued) |

## Deployment requirements

- **The gateway must be the only route to the model servers.** Ollama has no authentication; bind it to localhost or a network only the gateway can reach. Otherwise users skip the gateway. Check it with `probe-isolation` (below).
- **Origin and Host checks.** Both listeners refuse, with a 403 before authentication, what a web page can send but a real client does not. This stops DNS rebinding (a page whose hostname is re-pointed at `127.0.0.1`) and cross-site requests. Each refusal is a `gateway_rejected` audit event with code `origin_not_allowed` or `host_not_allowed`.
  - `Origin`: a request that carries one is refused unless it is listed in `listen.allowed_origins` (exact origins such as `https://chat.corp.example`, no wildcards, default empty). Clients that are not browsers send no `Origin` and are unaffected. A browser app that calls the gateway, same-origin or not, must be listed. The admin listener refuses every `Origin`.
  - `Host`: its name must be one of `listen.allowed_hosts` (names such as `gateway.corp.example`, without a port, no wildcards). The port in `Host` is not compared: the name is what a rebinding page cannot fake, and a forwarded port differs from the configured one. Unset with a loopback `listen.host`, the list is `localhost`, `127.0.0.1`, `[::1]` and `listen.host`. A non-loopback listener requires an explicit list containing the name your proxy forwards. The admin listener always requires a loopback name. A request with no `Host` header at all (HTTP/1.0, which no browser sends) is served.
  - `GET /healthz` on the main listener is exempt from both checks, because a container probe sends the pod address as `Host`. It returns a constant.
- **IP allowlist.** `listen.allowed_clients` (CIDR networks, IPv4 or IPv6, default empty, meaning any address) limits the main listener to those peers. A peer outside the list gets a 403 `client_not_allowed` before authentication, recorded as a `gateway_rejected` audit event. `GET /healthz` is exempt, as above. An IPv4 peer on a dual-stack socket (`::ffff:10.0.0.7`) matches its IPv4 network. The check uses the TCP peer, never `X-Forwarded-For`, so behind an auth proxy the peer is the proxy, and in `header` mode a sidecar proxy is a loopback peer: leave the list unset or include `127.0.0.0/8` and `::1`. The loader refuses `/0` and networks with host bits set. To limit end users behind a proxy, allowlist them at the proxy or load balancer.

  ```yaml
  listen:
    allowed_clients: [10.20.0.0/16, 2001:db8:20::/48]
  ```
- **Upstream TLS.** Configure an HTTPS endpoint with a trusted certificate for every remote model and MCP service. Loopback endpoints also accept HTTP for local services.
- **TLS.** A non-loopback `listen.host` needs `listen.tls`, or `tls_terminated_by_proxy: true` when the auth proxy terminates TLS on the same host or a trusted network.
- **One process per replica.** Without `shared_state`, rate limits and the audit chain are per process: run one replica per audit file. With more than one replica, use `shared_state` and one audit file per replica ([Running more than one replica](#running-more-than-one-replica)).
- **Identity.** The proxy in front is what signs users in: see [Identity](#identity). In `header` mode it must be on loopback relative to the gateway, so nothing else in the pod or on the host should be able to reach the gateway's loopback.
- **Shutdown.** On SIGTERM the gateway stops accepting connections and gives requests in flight `limits.shutdown_timeout_s` (default 30, whole seconds) to finish, then closes them. Set the orchestrator's grace period (Kubernetes `terminationGracePeriodSeconds`) a little above it.
- **Slow and silent connections.** A connection must send a whole request head within `limits.header_timeout_s` (default 10) or it is closed, so sockets that send nothing, or a head a byte at a time, cannot fill `limits.max_connections`. Between requests a kept-alive connection is closed after 5 idle seconds, and `limits.body_timeout_s` bounds the body. A holdback stream must be read within twice `limits.upstream_timeout_s` of its start, or the gateway ends it and audits it as a client disconnect, so a client that stops reading cannot keep an upstream slot. Any other connection with an unread answer, `GET /healthz` included, is reset when the client stops reading for one to two times `limits.upstream_timeout_s`. A slow client that keeps reading is not cut off as long as it takes about 128 KiB in each `limits.upstream_timeout_s` (about 1 KiB/s with the default). These deadlines do not limit how long a connection that stays active can last, signed in or not: one that sends a small `GET /healthz` every few seconds, or pipelines requests and reads the answers slowly, keeps its place under the cap, and a client can also open fresh connections up to the cap every few seconds. In front of an internet-facing gateway, limit both the number of open connections and the rate of new ones per address in a proxy or load balancer; a rate limit alone does not stop connections that stay open.
- **Slow checks.** The input screen and outbound DLP check of a request stop at their deadline: `limits.dlp_check_timeout_s` (default 10) plus `limits.dlp_check_s_per_char` (default 0.0002, so 200 s more per million bytes) per body byte, at most 240 s, counted as the CPU time the check itself spends (other requests checking at the same moment do not use it up), with 4 times that as a ceiling on the wall time spent checking. This is LiteLLM's `agentsec_check_timeout_s` formula, but LiteLLM counts wall time: under load a large request may time out there and not here. Past it the check stops at its next checkpoint, frees its worker thread and the request gets a 503 `check_timeout`, unless the timeout was in the outbound check and that upstream's outbound DLP would only audit: then it is forwarded unchanged. The deadline covers the input screen and the outbound check together. Both must be positive and finite. Raise them only if real requests hit it.
- **Sizing: CPU per request.** Checking one request is budgeted at `limits.dlp_check_timeout_s` plus 200 µs per character (`limits.dlp_check_s_per_char`), capped at 240 s (`MAX_CHECK_S`). On expiry enforce mode fails closed; a check whose DLP only monitors forwards the request unchecked. A 1 MiB body (the default `limits.max_body_bytes`) can therefore use that whole budget, about 220 s of one core. Size it with `limits.max_body_bytes`, `limits.max_response_bytes` (default 5 MiB) and the two check timeout settings. A single redaction call scans at most 200,000 characters (`DEFAULT_MAX_SCAN_CHARS`); longer text is a `scan_limit` block, and an audit field is cut to `max_field_chars` + 4096 characters before it is redacted. Operator-controlled text is scanned uncapped: LiteLLM policy config text (`litellm_policy/config.py`) and `agentsec dlp` CLI values (`commands/dlp.py`).
- **Secrets by reference.** Upstream keys are `env:NAME` or `file:/path`; literals are refused.

### Check that nothing can go around the gateway

Run this after each deployment and on a schedule in CI, from a client workstation or a CI runner on the client network, **not** from the gateway host (from there every upstream is reachable, as it must be):

```bash
agentsec probe-isolation --config gateway.yaml --gateway-host gateway.internal
```

It opens a plain TCP connection to the host and port of every `upstreams` and `mcp_upstreams` URL and closes it. It sends no request and never reads `api_key` or `auth`. One line per upstream (`--json` for JSON):

| Status | Meaning | Exit code |
|---|---|---|
| `REACHABLE` | The connect succeeded: clients can skip the gateway. Fix the bind address or the firewall. | 1 |
| `UNCHECKED` | The URL is loopback (the upstream runs on the gateway host) and `--gateway-host` was not given. With it, that port is probed on the gateway host. Also `localhost.`, `127.1` and other spellings of a loopback address. A name that only this client's DNS resolves to loopback is `UNCHECKED` even with `--gateway-host` (the gateway may resolve it differently): probe from a client that resolves it as the agents do. | 2 |
| `ISOLATED` | Refused, timed out (`--timeout`, default 3 seconds) or the name did not resolve; the reason is printed. | 0 |

It needs the same files as `serve --check` (the policy or bundle the config names), but no secrets: it never reads `api_key`, `auth` or `dlp.fingerprint_key`. (Up to 0.15.0 it still needed `dlp.fingerprint_key` to be readable; set that variable to any placeholder of 32 or more characters on the probe host.) An `ISOLATED` result holds only for the network the probe ran on, and only if that network works: a runner with no route anywhere also sees timeouts. Run it where clients are, and read the reasons. For a reachable model upstream, add its URL as `--endpoint` to see whether it also answers without credentials ([reference](REFERENCE.md#check-that-a-model-server-refuses-unauthenticated-use)).

Check the identity path the same way, from a client workstation: a request that goes to the gateway's address and port instead of the proxy's must get 401, or a TLS handshake failure in `mtls` mode, even with an identity header set (`curl -i https://gateway.internal/v1/models -H 'X-Auth-Request-User: someone'`). A 200 means the gateway trusts that path to name users.

### Pilot rollout

- **Sensitive workloads: keep `output.stream_mode: buffer`** (the default). The whole answer is validated before anyone sees text. `holdback` shows text early and can only end the stream if the final check finds something in what was already sent.
- **Rollout gate: every model and tool server must be unreachable from an employee workstation.** Each gateway policy applies only to traffic that passes through the gateway. From a typical workstation, for each upstream host and port in `gateway.yaml` (replace the example), the expected result is a failure or timeout, never an HTTP response:

  ```bash
  curl -sS -m 5 -o /dev/null -w '%{http_code}
' http://ollama.internal:11434/api/tags   # expected: curl error (refused/timeout), no status code
  ```

  ```powershell
  Test-NetConnection ollama.internal -Port 11434 -InformationLevel Quiet   # expected: False
  ```

  `agentsec probe-isolation` (above) does this for every upstream at once. Also confirm the gateway itself is reachable. Do not widen the pilot until every upstream returns the failing result.
- **Audit delivery:** alert on the audit-write-failure and SIEM-backlog rules in `examples/grafana/alerts.yaml` before the pilot starts.

## Container image

The repository's `Dockerfile` builds the gateway from the hash-pinned locks (`requirements/requirements-gateway.txt`) on a digest-pinned `python:3.13-alpine`. The release workflow scans the built image for high and critical vulnerabilities before pushing it to the registry. Each release from 0.8.1 on is also published to `ghcr.io/dustystudy/ai-agent-security-toolkit`, tagged with the version (there is no `latest`) and for `linux/amd64` only. With `VERSION` set to a release, such as `0.8.1`:

```bash
docker pull ghcr.io/dustystudy/ai-agent-security-toolkit:$VERSION
gh attestation verify oci://ghcr.io/dustystudy/ai-agent-security-toolkit:$VERSION \
  --repo DustyStudy/ai-agent-security-toolkit \
  --signer-workflow DustyStudy/ai-agent-security-toolkit/.github/workflows/image.yml \
  --source-ref refs/tags/v$VERSION
```

The second command checks that the image was built by this repository's image workflow, running on that release tag. `--repo` alone would accept an attestation from any workflow or branch in the repository. It prints the digest it verified: run the image by that digest. The workflow does not replace a version tag once it is published. 0.8.0 and 1.4.0 have no published image. To build one yourself instead:

```bash
docker build -t agentsec-gateway .
docker run -d --name agentsec-gateway \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/examples:/etc/agentsec:ro" \
  -v agentsec-data:/var/lib/agentsec \
  -e AGENTSEC_PROXY_SECRET \
  -p 127.0.0.1:8443:8443 \
  agentsec-gateway serve --config /etc/agentsec/gateway.container.yaml
```

- **Config** is read from `/etc/agentsec/gateway.yaml` unless you pass `--config`. Mount the directory read-only. [`examples/gateway.container.yaml`](../examples/gateway.container.yaml) is a starting point.
- **State** goes to `/var/lib/agentsec`, the only writable path the image needs: give `audit.file` and `bundle.state_file` absolute paths there, and mount a volume so they survive the container. The audit chain continues from the file it finds. A gateway locks its audit file (`<file>.lock` beside it), and a second one on the same file exits 2, so stop the old container before you start the new one. With more than one replica, give each its own file (`audit-{replica_id}.jsonl`) and set `AGENTSEC_REPLICA_ID` per container; the [Helm chart](#kubernetes-helm) does both.
- **User.** The process runs as uid and gid 10001 with no shell login, and the image has no pip. A volume mounted over `/var/lib/agentsec` must be writable by 10001 (Kubernetes: `fsGroup: 10001` with `fsGroupChangePolicy: OnRootMismatch`, as the Helm charts set; without the policy each mount makes the audit chain key readable by the group, and the next start refuses it).
- **Listening.** Inside a container `listen.host` must be `0.0.0.0`, which needs `listen.tls` or `tls_terminated_by_proxy: true`. Run the auth proxy in the gateway's network namespace (`docker run --network container:<gateway>`, or a sidecar in the same Pod) so the gateway sees it as a loopback peer in `header` mode, and publish the proxy's port, not the gateway's. A request to the gateway's own port from any other container gets 401. A proxy elsewhere uses `proxy_jwt` or `mtls` ([Identity](#identity)).
- **Probes.** The image has no `HEALTHCHECK`, because the port and TLS come from your config. Probe `GET /healthz` on the listener, or `/readyz` on the admin listener. That listener is loopback only: it is reachable from the container's own network namespace, which in Kubernetes means every container in the same Pod, and from nowhere else.
- **Secrets** are `env:NAME` or `file:/path` references as elsewhere: pass them with `-e` or mount them, never bake them into an image built on top of this one. The example config's `header_secret` reads `AGENTSEC_PROXY_SECRET` (make one with `openssl rand -hex 32`); the sidecar sends the same value.
- **Audit chain key.** The image sets `AGENTSEC_STATE_DIR=/var/lib/agentsec/keys`, so the key made on first run is kept on the data volume, where anyone who can write the log can also read it. For production, keep the key elsewhere: with Docker, mount a file that only uid 10001 can read and set `AGENTSEC_AUDIT_KEY=file:/path`. In Kubernetes, set `AGENTSEC_AUDIT_KEY=env:NAME` and fill `NAME` from a Secret (`secretKeyRef`), through `env` in the Helm charts: a Secret mounted as a file is refused, because in a pod that runs as 10001 its file is either readable by more than its owner or not readable at all. Use `env:` too on volumes whose CSI driver sets the group itself (some SMB and Azure Files mounts), which ignore `fsGroupChangePolicy`. A start that stops with `audit-chain.key is readable by other users` needs one `chmod 600` on that file. The image has no boto3, so `kms:` keys and S3 anchors (`AGENTSEC_AUDIT_ANCHOR_S3`) stop the start there: use them with a gateway installed from pip with the `aws-kms` or `audit` extra ([FIPS endpoints](KEYS.md#fips-endpoints)).
- **Internal CA.** If your model or MCP upstreams use certificates from an internal CA, mount a PEM bundle and set `SSL_CERT_FILE` to it (`-e SSL_CERT_FILE=/etc/agentsec/pki/ca-bundle.pem`). Both the model and the MCP clients use it, and it replaces the image's default trust store, so include any public CAs your upstreams need. A certificate that does not chain to it gets a 502 `upstream_error`. `audit.siem` entries use their own `ca_file`.
- **Shutdown.** `docker stop` sends SIGTERM; see `limits.shutdown_timeout_s` and give the container a stop timeout a little above it (`--stop-timeout`).

### Trying the container with a model on your own machine

A model server on your laptop, such as Ollama on `http://localhost:11434`, is not loopback from inside a container, so `serve --check` refuses `http://host.docker.internal:11434/v1` ("requires https for a non-loopback upstream"). The admin listener (`/readyz` and `/metrics`) is loopback-only too, so a published port cannot reach it. The simplest local trial skips the container: `pip install "ai-agent-security-toolkit[gateway]"` and point the upstream at `http://127.0.0.1:11434/v1`.

To try the container itself, run [`scripts/local_relay.py`](../scripts/local_relay.py) as a sidecar in the gateway's network namespace. It relays the container's `127.0.0.1:11434` to the host's Ollama, exposes the admin listener on `9091`, and takes the place of the identity proxy by exposing the gateway on `8444`: it connects from loopback, so the gateway honours the identity headers a client sends it. **For local trials only:** it carries plain HTTP off the container and puts the unauthenticated admin listener on your machine. Use an HTTPS upstream everywhere else.

Start from [`examples/gateway.container.yaml`](../examples/gateway.container.yaml) and change:

```yaml
listen:
  allowed_hosts: [127.0.0.1]           # the Host your client sends
admin: {host: 127.0.0.1, port: 9090}
identity:
  mode: header                         # the relay below is the loopback "proxy"
  user_header: X-Auth-Request-User
upstreams:
  llama3.1:8b:
    url: http://127.0.0.1:11434/v1     # the relay, inside the gateway's namespace
    model: llama3.1:8b
```

Ports must be published on the gateway container; a container that joins its namespace cannot publish its own. In bash, from a checkout of this repository (the relay is its `scripts/local_relay.py`), with your config directory in `$PWD/conf`:

```bash
docker network create --subnet 172.29.0.0/24 agentsec-local
docker run -d --name agentsec-gateway --network agentsec-local \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --add-host host.docker.internal:host-gateway \
  -v "$PWD/conf:/etc/agentsec:ro" -v agentsec-data:/var/lib/agentsec \
  -p 127.0.0.1:8443:8444 -p 127.0.0.1:9090:9091 \
  agentsec-gateway serve --config /etc/agentsec/gateway.yaml
docker run -d --name agentsec-relay --network container:agentsec-gateway \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/scripts:/relay:ro" --entrypoint python agentsec-gateway \
  /relay/local_relay.py 127.0.0.1:11434=host.docker.internal:11434 0.0.0.0:9091=127.0.0.1:9090 \
  0.0.0.0:8444=127.0.0.1:8443
```

The relay's `0.0.0.0:9091` and `0.0.0.0:8444` listeners are what the published ports reach, so they have to listen on the container's network interface, not loopback. Because the relay connects from loopback, anyone who can reach port 8444 can name any user in `X-Auth-Request-User`: that is why the port is published on `127.0.0.1` only. Use a real identity proxy everywhere else. That puts the unauthenticated admin listener, which the gateway itself keeps on loopback, within reach of every other container on `agentsec-local`. Attach nothing else to that network, and do not use this recipe on a shared Docker host. To leave the admin listener off the network, drop the `0.0.0.0:9091=127.0.0.1:9090` argument and the `-p 127.0.0.1:9090:9091` publish, and reach it with `docker exec agentsec-gateway` instead.

Then send requests to `http://127.0.0.1:8443/v1` with `X-Auth-Request-User: <you>`, open `http://127.0.0.1:9090/readyz`, or fuzz through the gateway (see "Testing the gateway with the fuzzer") with `openai-compat:http://127.0.0.1:8443/v1#model=llama3.1:8b&header=X-Auth-Request-User:fuzz`. A plain-HTTP upstream is a lab setup: nothing on the path to the model is encrypted.

- **Linux.** Docker Desktop (Windows, macOS) routes `host.docker.internal` to the host's loopback, where Ollama listens by default. On Docker Engine for Linux it is the bridge address, so the relay's connection is refused unless Ollama also listens there (`OLLAMA_HOST=172.17.0.1:11434`, the `docker0` address). `OLLAMA_HOST=0.0.0.0` works too, but exposes Ollama to your network.
- **401 for every request.** Identity headers count only from a loopback peer. A request sent to the gateway's own port (8443 on the container network) is refused, so send it to the relay's published port; the `gateway_auth_failed` audit record shows the peer address.

## Limits in this version

- MCP taint is per user and idling does not end it: one tainted session taints that user's other MCP sessions too. Without `state.url` it lasts until the gateway restarts; with it, taint is kept in the store and never expires.
- The MCP data-flow records (what `returns_sensitive` tools returned, values `dataflow.dlp_results` found, `flow.value_labels`) are kept as taint is: in memory per process without `state.url`, where a restart drops them and another replica does not see them, so a `public_sink` tool without `side_effects`, which taint does not stop, then accepts a value read before. With `state.url` they are kept in the store as fingerprints (unkeyed hashes: whoever can read the store can test a guess, such as an SSN) and never expire. A result whose records the store does not take is not handed to the client.
- More than 200,000 recorded fingerprints make the data-flow checks fail closed for that user: about 66 different pages of 20,000 characters from tools marked `returns_untrusted` or `returns_sensitive`, over any number of days (reading a page again adds nothing; an image counts as about 800 fingerprints; a page packed with ids counts for far more, up to about 120,000 in one result, so two planted ones are enough). Idling does not end this: without `state.url` it lasts until the gateway process restarts, which drops every user's data-flow records; with it, until an operator [clears the user](STATE.md#clearing-a-gateway-user). The gateway cannot forget the oldest records or an idle user's instead, because the client may still hold what it read. The same happens in `mode: monitor`, which delivers it, with one result the checks cannot read (over 4,000,000 characters or 100,000 strings, such as a table of 500 kB; nested more than 64 levels deep; or percent-encoded many times over; a short planted page is enough), and in both modes with an upstream's protocol error whose text is such. In enforce mode `/mcp` withholds such a result and does not record it, unless the policy has no `public_sink` or `side_effects` tool. With `dataflow.dlp_results` (on by default), such a delivered result from any tool, flagged or not, refuses every `public_sink` and `side_effects` call, even with harmless values and with every argument in `accepts_untrusted`. Two cases refuse less. Percent-encoded text outside a value DLP finds counts only from a flagged tool: from a `returns_sensitive` one it refuses the same calls, from a `returns_untrusted` one (`flow.value_labels`, on by default) only those with an argument not listed in `accepts_untrusted`. With `dlp_results: false`, which gives up that check, the same `returns_untrusted` rule holds for every cause, a `returns_sensitive` tool's result refuses `public_sink` calls only, and a tool with neither flag refuses nothing. Without [`approvals`](#approvals), `action: approve` refuses too.
- MCP sessions, taint, listings and first-use tool pins are per process, even with `shared_state`: a new session on another replica starts with no taint (unless `state.url` shares it) and no memory of what was listed. Pin an MCP client to one replica with session affinity at the proxy or load balancer, and use `pins` (not trust on first use) so every replica judges a tool by the same definition.
- The cross-request risk window (`RiskWindow`) is in memory per process without `state.url`, also with `shared_state`: a restart forgets it and each replica counts on its own.
- MCP sessions: the gateway holds at most 10,000 open sessions in all, and one user at most 32, so one account cannot fill the pool and lock other users out of `/mcp`. A user at 32 gets 429 on a request that would open a new session (one without `Mcp-Session-Id`, in a handshake protocol version) until they end one with `DELETE` or one stays idle for `limits.mcp_session_idle_s`. A client that opens a new session per task and never sends `DELETE` can reach the limit; the per-user limit, times the number of users, can still exceed the global one.
- Holdback cannot take back text it released: a secret longer than `holdback_chars`, or a rule that needs the whole answer, is only caught by the final check, which then cuts the stream short. The same holds for a few credential forms whose context can sit far before a short value: a JWK private member whose `kty` is up to 16 KiB earlier, a value nested deep in JSON under a credential key, a Hadoop-style XML `<name>` with a long `<description>` before its `<value>`, a key list with long quoted entries before the secret, and a connection string's password with a blank or separator in it whose next known field (`Server=`, `User ID=`) comes more than the window after the password starts. So does a value that only a reading no ordinary client takes joins: across a backtick pair with a blank line between, across a `|` in a code span of a table's header row with no `|` before it on the line, or, for a protected string, over the line end between two lines a right-to-left client reorders. With protected strings set, `holdback_chars` must be at least 256 and at least the longest protected string, so the window always holds a whole one. Use `stream_mode: buffer` where streaming such an answer before it is checked whole is not acceptable.
- Records an outsider can cause are rate-limited, so a flood cannot fill the audit volume and turn every request into a 503: failed sign-ins (`gateway_auth_failed`, and rejections with no known user) per peer address (an IPv6 peer per /64), and refused identities (the `gateway_rejected` record of a user outside `allowed_groups`, a user no bundle entry covers, or one refused by an expired bundle) per user name. Each key gets 10 records, then 6 a minute, within a gateway-wide 100, then 60 a minute, for each of the two kinds. A user's first refused record in a window is written even past the gateway-wide cap, so a flood from other accounts cannot hide it. The client still gets its 401 or 403; suppressed records are counted in a log warning (`suppressed N ... audit records from ...`). An accepted user's requests write records too, so every route after sign-in (`/v1/models`, `/mcp`, chat, and a 404 or 405 for an unknown path or method) counts against `limits.requests_per_min` and `limits.concurrent_requests`; the `gateway_rejected` records of the 429s past those limits, and of the 503s sent before any limit is counted (`shared_state_unavailable`, `replica_lease_lost`), get their own per-user budget of the same size.
- Identity is only as strong as the proxy. The gateway cannot tell how a user signed in (MFA, device state) or that the IdP has since disabled them: it sees the proxy's current answer on each request. Revoke at the proxy or IdP; with `proxy_jwt`, assertion lifetimes bound how long a signed-out user keeps working.
- `/readyz` does not probe the upstreams. It checks that the audit file can be opened for append and that its disk has at least 16 MiB free, not a quota on the volume; a failed write shows as 503 responses, `agentsec_gateway_audit_write_failures_total` and stopped event counters.
- Without `bundle.state_file`, rollback protection across restarts relies on `min_revision` and `expires`.
- Tool-call limits (`max_calls`, `max_total_calls`) count per request on the model path, not per user over time. On `/mcp` they count per user in each gateway process, across that user's MCP sessions, until `limits.mcp_session_idle_s` (default 1 hour) has passed since the user's last tool listing or call ended; a new MCP session does not reset them.
- `limits.tokens_per_user_per_day` counts the `total_tokens` each upstream reports, over a rolling 24 hours. Without `shared_state` it is in the gateway process's memory: a restart forgets it and each replica counts on its own. With `shared_state` it is kept in Redis in 24 hourly buckets, so the window moves in steps of up to an hour and a restart does not reset it. A response with no usage report is charged its `max_tokens`, and so is a call that failed after the model may have run: a timeout, a 504, 408 or 524 from the upstream or a proxy in front of it, or a 200 answer that is cut off, too large or not valid JSON. A refused connection, one closed without an answer, and any other error status are not charged. The check runs before the upstream call and the charge after it, so requests already in flight can take a user past the budget. With a budget set, holdback streams always ask the upstream for usage (clients still see it only if they ask). It counts tokens, not money.
- Path and URL argument rules are evaluated on the gateway host, which may not match where the client runs the tool.
- Upstream addresses are not checked: `upstreams` and `mcp_upstreams` URLs come from the operator's config (a client can never supply one), are usually loopback or private by design, and are resolved by the HTTP client on each connection. Whoever controls DNS for an upstream's hostname chooses where its requests and credential go; use an IP literal or `https` for an upstream that is not on loopback.
- Outbound screening finds only what the secret rules recognise (known key formats, private keys, token shapes); a password in prose or an encoded secret passes. It is per upstream, not per group. Audio and file parts, and remote image URLs, are refused in every mode.
- Models that write tool calls as JSON text instead of `tool_calls` are not recognised as tool calls.
- The whole history is rescanned and re-audited on every turn.
- With `log_content: false`, prompt and answer strings over 64 characters are stored as a hash and length; shorter ones, such as a short prompt, are stored in full after redaction. The top-level `action`, `reason_code` and `would_block` and the decision fields (`reasons`, `error`, `tools`, `validators`, `signals`, `policy_rev`, `groups`) stay readable. Denial reasons can name a URL's host.
- A client disconnect does not cancel the upstream call in buffer mode. In holdback mode the upstream connection is closed at the next chunk, if the server reports the disconnect as a failed send.
