# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/). While the version is below 1.0, minor releases may change public APIs.

## [Unreleased]

### Upgrade notes
- Gateway: `GET /v1/models` and 404/405 responses for a signed-in user now count against `limits.requests_per_min`.
- Gateway holdback streaming: a client that stops reading is cut off after 2 x `upstream_timeout_s` from the start of the stream, freeing its upstream slot.
- Gateway MCP: a tool result whose secret spans content blocks (a private key's BEGIN line in one block, its body in the next, or a token split between adjacent text blocks, which clients read joined with no separator) is withheld.
- Output checks read text with Markdown backslash escapes removed, as a client renders it; a secret or protected string found only that way withholds the answer. Protected strings are matched in any normalization form; a match is skipped only where a following combining mark composes with its last letter into another letter (`jose` in `josé`), and kept under any other mark.
- `open_within_roots` refuses a symlink or junction below a root instead of re-resolving it, and a root that was swapped for a link.
- `agentsec scan-config` now inventories OpenHands, Goose, Crush, Warp and Factory config; re-pin after upgrading.
- LiteLLM plugin: request DLP checks texts LiteLLM joins (content parts, messages, prompt items) unredacted, so a secret split across them is refused even when one part alone would be redacted. The keyed read skips JSON Schema words' scalar values only inside tool and response schemas; elsewhere (tool-call inputs, history, metadata) such keys are data.
- Gateway: a request whose messages carry more than 1,024 content parts beyond each message's first is refused with a 400.
- Gateway MCP: one user may hold at most 32 open MCP sessions (10,000 in all); a request that would open a 33rd gets 429 until the user ends one with `DELETE` or one idles out.
- Gateway outbound DLP: JSON numbers are scanned as their decimal text; a finding in a number is blocked even under `redact`. A labelled SSN the value shows by itself (`{"ssn": "123-45-6789"}`) is redacted under `redact`; only one the label alone reveals is blocked.
- LiteLLM plugin: the request hook and final-body gate also scan the whole body with credential key names (tool-call objects, tool schemas' `default`/`const`/`enum`/`example`, `response_format`, client metadata, extra message keys). A match refuses the request, since it cannot be redacted in place.
- DLP `tool_args`: a value of 4+ characters under a credential key is blocked even with no 4-character run (a spaced passphrase); a value under an SSN label key (`ssn`, `tin`, `tax_id`, `social_security_number`, `taxpayer_id` and similar) is scanned as an SSN.
- Sandbox URL checks: a host that ends in a number but is not valid IPv4 under the WHATWG grammar, or has a bare `0x` part (`8.8.0x.8`), is refused.
- `agentsec scan-config` now inventories Zed `.rules`, Qwen Code `QWEN.md` and Augment `.augment-guidelines`; re-pin after upgrading.
- Gateway outbound DLP: the joined-parts scan is uncapped and shares the LiteLLM plugin's merged-span check, so it stays linear in the number of parts.
- LiteLLM plugin: request DLP also joins tool output across items (Responses `function_call_output`, Anthropic `tool_result` content, with a message's `tool_result` blocks first and bare strings read as text), as LiteLLM's bridges do; a secret split there refuses the request.
- Exfil-link and blocklist checks read a backslash kept in a URL as `%5C`, as a Markdown renderer writes it, and bare or `www.` URLs read userinfo past `)`, `]`, `'` and `"` up to the first `/`, `?` or `#`, as GFM autolinks do; links that passed may now be refused.
- Code spans no longer pair across possible block breaks (headings, fences, quotes, list items, setext or thematic lines, table cells, HTML block starts, footnote definitions); a paragraph with backtick runs across such a line is read as having no code spans, so images and links in it are checked.
- DLP `tool_args` and audit: a list of strings (argv) and a JSON array or Python list repr in a string are also read as one command line, so `["mysql", "--password", x]` is redacted in audit records and blocked like the same command as one string. Numbers under token or secret keys are scanned.
- Sandbox path checks refuse a `..` that steps outside the roots or back over a symlink before the path is resolved, even when the final path is inside a root.
- Gateway MCP: embedded resource text is read joined with the text blocks around it, and that join is also checked for protected strings and block-mode secrets. A value that runs on from the end of one block into the next (a one-block-per-line log) withholds the result rather than being redacted in part.
- Gateway SAML: a cross-site or same-site navigation to `/saml/login` (`Sec-Fetch-Site`) now gets an unframeable page with a link to continue instead of signing in; opening the URL directly still signs in at once. Set `max_authn_age_s` so a lured click cannot mint a token without a fresh IdP sign-in.
- Gateway holdback streaming: combining marks after whitespace, spacing accents (U+00B4, U+00A8, U+203E, U+02D8-U+02DD) and character references that decode to them no longer count toward the window, as the protected-string check drops them; such padding is held back longer.
- Dashboard: `/evidence` opens the file once through `open_within_roots`, so a symlink in the evidence folder is refused, and files and the fuzz report over 50 MiB are refused.
- `agentsec scan-config` now inventories Roo Code `.roorules`, `.roorules-<mode>`, `.roomodes` and legacy `.clinerules-<mode>`, and Kilo Code `.kilocoderules`, `.kilocoderules-<mode>` and `.kilocodemodes`; re-pin after upgrading.
- Gateway outbound DLP: every value under a credential key is also scanned with the key's name, so any value of 4 or more characters under one (`{"auth": "none"}`, a schema's `"token": {"default": "auto"}`) blocks under `on_secret: block` or `redact`, and keeps blocking while it is in the history; nesting deeper than 64 levels blocks too. Rename such setting parameters (`auth_mode`, `token_type`).
- LiteLLM plugin: the `prompt` audit record (`log_content`) redacts values by their labels as the audit logger does: a credential key or `[name, value]` pair name hides the whole value (tool settings, numbers and ids included), and an SSN label redacts a 9-digit SSN under it. The decoded copy of an escaped JSON string is no longer recorded; the raw string is.

### Security
- Gateway: `GET /v1/models`, 404/405 responses and policy refusals before the limiter skipped the per-user rate limiter and wrote an audit record per request.
- Gateway holdback streaming: a client that stopped reading held one of the 32 global upstream slots indefinitely, so a few accounts could make every user get 503.
- Gateway MCP: a private key whose BEGIN line was in a separate content block, or a token, AWS key or password split between adjacent text blocks, passed tool-result redaction.
- LiteLLM plugin: the keyed DLP read skipped values under JSON Schema words (`title`, `description`, `type`, ...) anywhere, so credential values nested under them in tool-call inputs reached the provider.
- LiteLLM plugin: joined-parts DLP ran on already-redacted parts, so redacting the first half of a split secret let the second half through (request hook and final-body gate).
- Output checks: Markdown backslash escapes (`ghp\_...`) hid secrets and protected strings that the rendered answer shows; a protected string in another Unicode normalization form (NFD) was missed.
- Sandbox: `open_within_roots` re-resolved its input, so a symlink or junction swapped in after the guard check was followed to a denied file.
- `scan-config`: OpenHands, Goose and Crush config (auto-run setup scripts, instruction files) was not pinned.
- Gateway: audit records of refused identities (`account_not_allowed`, `forbidden`, disabled, deprovisioned, `mfa_required`) were unbudgeted, so an identity the IdP signs could fill the audit volume. They are now budgeted per user; a user's first refusal in a window is always written.
- Gateway holdback streaming: zero-width and other invisible characters counted toward the window, so padding could push half a secret or protected string out before any check saw it whole; one-character padding was also quadratic CPU. HTML character references (`&#8203;` inside a key) are now decoded for the secret, DLP and protected-string checks.
- Gateway MCP: one user could fill the global session pool and lock others out of `/mcp`.
- Redaction: Google API keys ending in `-` were never detected.
- DLP: a zero-width or superscript character right after a key or SSN hid it from output redaction and the `tool_args` block.
- DLP `tool_args`: spaced passphrases under credential keys, and SSNs under label keys, passed.
- Audit: a credential whose key name and value sat in different content parts was logged in clear (LiteLLM and gateway prompt records), including with a trailing superscript or zero-width character.
- LiteLLM plugin: credentials in structured tool-call objects (Anthropic `tool_use.input` and similar) and other keyed body fields passed request DLP and the final-body gate.
- Gateway outbound DLP: a card number sent as a JSON number reached the upstream under `on_pii: block`.
- Sandbox path checks: a `..` detour out of the roots (`root/../../net/<host>/x/../../../root/f`), or a `..` after an existing symlink in a root (`root/.venv/bin/python/../../../net/<host>/x`), made realpath look up `/net/<host>` and trigger the automounter before the call was denied. Both are now refused before the path is resolved.
- Sandbox: IPv4 literals with empty hex parts (`127.0x.0x.1`) evaded the private-address and IP-blocklist checks.
- `scan-config`: planted instructions in Zed `.rules`, `QWEN.md` and `.augment-guidelines` were not pinned.
- LiteLLM plugin: a credential under a JSON Schema word key (`{"description": {"password": x}}`) escaped the keyed scan, and a labelled SSN in OpenAI `function.arguments` sent as a JSON string passed; a value under a credential key in a tool-call object was written in clear to the prompt record (`log_content`) before the request was refused.
- DLP `tool_args` and audit: a credential key under an SSN label key lost its name, and SSN labels in `[name, value]` pairs were not read as labels.
- Gateway outbound DLP: the joined-parts scan kept only the first 50 matches, so 50 redacted values in front hid a secret split across parts.
- LiteLLM plugin: the cross-message join left out Responses `function_call_output` and Anthropic `tool_result` text, so a secret split between a tool output and the next item had its tail sent upstream in clear.
- Exfil links: `ExfilLinkValidator` read a backslash as `/`, but renderers percent-encode it, so `https://ok.com\a@evil.com` was checked as `ok.com`.
- Bare and `www.` URLs were cut at `)`, `]`, `'` or `"`, so a userinfo prefix hid the real host from the link checks.
- Injection scanner: the `hidden_html` regex held the GIL for about 3.5 s on a 200 KB input.
- DLP `tool_args`: numbers under credential keys (a card number or SSN as a JSON number) were never scanned.
- Output checks: code spans paired across block boundaries, so a span could hide a live image in a later block.
- Audit and DLP `tool_args`: a CLI credential flag and its value in separate argv elements were logged in clear and not blocked.
- Gateway MCP: a one-line credential split between a text block and an embedded resource, or a protected string split between blocks, passed tool-result redaction.
- Gateway SAML: a cross-site page could re-navigate a popup to `/saml/login` and, with a live IdP session, mint an unseen token per round until `tokens.max_per_user` was full and the user's own sign-in got 409.
- Gateway holdback streaming: padding with characters `ProtectedStringValidator` drops (combining marks after a space, spacing accents such as U+00B4 and U+203E, and character references to them) still counted toward the window, so both halves of a protected string were released before the final check.
- Dashboard: `/evidence` checked the resolved path, then read the name again with no size limit, so a symlink to a file outside the evidence folder, or a large file, swapped in between was served; the fuzz report read was unbounded too.
- LiteLLM plugin: the `prompt` audit record wrote decoded JSON views (whose keys no longer sat beside their values) and tool-settings strings (MCP authorization tokens, credential schema values) in clear, and numbers and ids under credential keys too.
- LiteLLM plugin: the `prompt` audit record wrote values under SSN labels (`ssn`, `taxpayer_id`) and the values of credential or SSN `[name, value]` pairs in clear.
- `scan-config`: Roo Code `.roorules` and `.roorules-<mode>` files and Kilo Code rule and mode files were not listed, pinned or scanned.
- Gateway outbound DLP: object values were scanned without their key names, so a password only its key marks (tool-call arguments sent as an object, a schema's `default`/`const`/`enum`) reached the upstream under `on_secret: block`.

## [0.20.0] - 2026-12-11

### Upgrade notes
- With `saml.require_mfa` on and `identity.oidc.require_mfa` off, `POST /tokens` is now refused with 403 `mfa_required`, so trusted-header and non-MFA OIDC sign-ins can no longer mint tokens there. Users mint tokens through `/saml/login`. Existing `agt_` tokens minted without MFA are refused on use and need a new sign-in through `/saml/login`.
- Gateway SAML: when `user_attribute` is not set, the NameID Format must now equal `saml.name_id_format` (default `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress`). If your IdP sends another format, or none, every sign-in is refused until you set `saml.name_id_format` to its format or set `user_attribute`.
- Gateway: with `block_on_injection` on, a user or tool message part over 200,000 characters is refused with `400 input_blocked`. Turn `block_on_injection` off if you need to send larger parts.
- `SafeCommandRunner` on Windows: Cygwin/MSYS executables (Git for Windows `usr\bin` tools and similar) are refused, and with `allowed_options`, `deny_args` or `arg_pattern` set, any argument containing `*`, `?`, `[`, `{` or a quote, or starting with `@` or `~`, is refused.
- Gateway `trusted_header` auth: the user and groups headers are decoded as UTF-8 (they were read as Latin-1), and a header that is not valid UTF-8 gets a 401. Configure the proxy to send these headers as UTF-8.
- LiteLLM plugin: a chat stream chunk with more than one entry in `choices`, or tool calls under more than one choice index in one stream, now blocks the stream (`stream_blocked`). OpenAI sends one choice per chunk; text-only `n` > 1 streams are unaffected.
- `SafeCommandRunner` on Windows: with argument rules set, arguments containing CR, LF, `(`, `)` or `]` are refused too.
- DLP tool-argument scan: a value under a credential key (`password`, `secret`, `auth`, a credential header name, or a `[name, value]` pair in a list of pairs) is now scanned with its key name, so with the default `credentials` `tool_args: block` a tool call carrying e.g. `{"password": "..."}` or `{"headers": {"Authorization": "Basic ..."}}` is denied by ToolGuard. Any string of four or more characters under such a key blocks, not only one that looks like a credential (`{"auth": "none"}` and `{"secret": "prod/db/creds"}` block too); paging cursors (`NextToken`, `pageToken`, `ContinuationToken`) and numbers under token or secret keys do not.
- LiteLLM plugin: a streamed Responses answer with more than one terminal event (`response.completed`, `response.incomplete`, `response.failed`), or with events after it, is now blocked (`stream_blocked`).
- Sandbox path checks (`ToolGuard` path rules, Claude Code hook, `open_within_roots`, `SafeCommandRunner` cwd): a path that reaches a root only through a symlink outside the roots is now refused; a path is first compared with each root lexically, before it is resolved.
- LiteLLM plugin: a chat stream that repeats a tool call's `name` (or sends a different `id`) in a later chunk of the same call is now blocked. OpenAI sends the name once; a provider path that repeats it on every delta would have its streams blocked (not checked against every LiteLLM adapter).

### Security
- Gateway: `saml.require_mfa` now applies when an access token is used, as `oidc.require_mfa` already did. Before, an `agt_` token minted without an MFA sign-in (before the rule was turned on, or by `POST /tokens` from a trusted-header or non-MFA OIDC sign-in) was accepted; now it gets 403 `mfa_required` and `gateway_mfa_required`. With `saml.require_mfa` on and `oidc.require_mfa` off, `POST /tokens` is refused with the same 403, because that sign-in was not checked for MFA.
- Tool-call argument guard (gateway and LiteLLM): it now checks the decoded argument values and keys, not only the JSON text. A protected string or secret hidden by JSON escaping (a newline, zero-width or fullwidth characters, a non-ASCII protected string, or `\uXXXX` written by the model) is withheld. In gateway monitor mode every duplicate key is read, so a value a client's parser keeps is audited even when `json.loads` keeps a later one.
- Gateway: a token can no longer be minted, and a SAML assertion is refused, for a sign-in identified before `POST /sessions/revoke` (also with `disable: false`). Before, a client holding a `POST /tokens` request body, or an assertion issued before the revoke, got a live token after it.
- LiteLLM guardrail: a typed Responses call (`shell_call`, `local_shell_call`, `computer_call`, `apply_patch_call`) can no longer be authorized under an allowed tool's name. The final-body gate no longer treats text that only starts with `data:<type>/<subtype>,` as media, so a delimiter split across content parts is screened. An allowed `mcp` tool that names LiteLLM's own MCP gateway is refused, because agentsec never sees the tool calls LiteLLM runs inside the proxy.
- DLP: a token inside a credential key's value is no longer skipped when it merges with a `$X`, `{{X}}` or `%X%` reference span. ToolGuard DLP scans numeric tool arguments.
- OutputGuard exfil links: scheme-relative, backslash and entity-encoded destinations, reference links in quotes and lists, `www.` autolinks and `ping` URLs are checked.
- SIEM and audit: a lone surrogate in a CEF string no longer stalls the CEF file and syslog feeds. `agentsec audit verify` requires each line to match the logger's exact output, so a record edited with duplicate JSON keys fails verification.
- Sandbox: path checks refuse UNC and device paths before resolving them, so a check on Windows no longer opens an attacker-chosen SMB share (NTLM leak).
- `scan-workflows` checks every agent step for an author gate, not only the first.
- Example Claude Code policy: Grep and Glob can no longer read the secret files its deny patterns protect (dotfile and brace gaps closed).
- Gateway holdback: a CSS `url()` or `@import` fetch can no longer be streamed past the window by padding it with CSS escaped newlines or HTML character references; streaming falls back to buffering once a CSS fetch or a `<style>` tag is in the window.
- Gateway offboarding: removing a group now also stops a still-valid OIDC token or SAML assertion carrying that group from minting a new access token with it. OIDC sign-ins are dated by the JWT's `iat`, so a revoke cutoff applies to JWTs issued before it; a non-numeric `iat` is refused.
- OutputGuard exfil links: Markdown destinations, autolinks, bare URLs and parenthesised destinations are read whole, including whitespace CommonMark keeps, so a scheme-relative image or an `@` userinfo link to another host is caught. CSS `url()` values that start with whitespace or hold escapes are extracted.
- Audit log: custom DLP detectors and email redaction run on folded text too, so a zero-width, soft-hyphen or fullwidth variant is redacted before it reaches the log and SIEM.
- Sandbox: `network="none"` hides the host `/run`, so filesystem Unix sockets (DNS resolvers and other local services) are no longer reachable; a timed-out command's namespace is killed.
- LangChain guard: arguments LangChain passes as nested pydantic models (v1 and v2) are serialized and checked by DLP.
- `scan-config` flags an `agentsec hook` registered with `"async": true`, since an async hook cannot block.
- OutputGuard exfil links and gateway holdback: HTML attributes are read with the same tokenizer as the event-handler check, so a stray quote in an unquoted value no longer hides a later `src`. `srcset` is split after decoding character references (`&#44;`), and `imagesrcset` and SVG `<set>`/`<animate>` `to`/`from`/`by`/`values` count as zero-click fetches. Text rewritten by the blocklist validator's redaction is checked again, so a redaction cannot assemble a new external image.
- Gateway: the pre-auth audit budget groups IPv6 peers by /64 and adds a gateway-wide cap and a bounded peer table, so rotating source addresses cannot fill the audit log.
- Audit log: built-in secret and PII rules also run on the raw text, so a trailing superscript, fullwidth digit or zero-width character no longer leaves an AWS key ID, Google API key, SSN or card number in clear. `agentsec audit verify` rejects a lone CR as a record terminator.
- `scan-config` pins hook scripts on their exact bytes, so a CRLF-only change is reported.
- ToolGuard, the Claude Code hook, the gateway and LiteLLM no longer resolve a model-chosen URL host for a call they deny (taint, DLP, call limits, policy hook, approval, argument check), so the DNS query cannot carry data to an attacker's name server. The lookup runs last, only for a call everything else allows; `check_url` skips it once the scheme or allowlist check failed. The Claude Code hook does not resolve a call it asks about, and its prompt says the address was not checked.
- Audit log: JSON numbers are redacted as their decimal text, so a card number passed as a number no longer reaches the log or SIEM in clear.
- Fuzzer: the Markdown table printed to the terminal strips control characters from target output, and `HttpTarget` rejects tool-call arguments that are not an object.
- Gateway holdback: a Markdown link or image is held until its own closing paren, so a destination with balanced parentheses (`](https://ok.com/(a)…@evil.com/x)`) is no longer released before its host is known. An image whose parentheses are not a valid CommonMark inline destination (for example `![r](not a link)`) is held to the final check as a reference image, and the final check adds its label as a reference.
- LiteLLM plugin: the final-body gate, the opt-out record and `litellm_call_end` take the team, actor and key from the authenticated key, not from the client's `metadata` on `/v1/messages` and `/v1/responses`, which LiteLLM merges over its own.
- Model-link egress blocklist: hosts are read as a browser reads them (percent-decoding and UTS-46 mapping) before the blocklist check, so a listed subdomain written with percent escapes, fullwidth letters or ideographic dots under an allowed wildcard is caught. A host with characters Python's Unicode tables cannot judge is refused. Known limit: a real IDN host in a script newer than Unicode 15.0 is redacted.
- ToolGuard: tool arguments nested deeper than the DLP depth limit (64) are blocked like oversized arguments, unless every category is monitor-only, so a secret nested deeper is no longer missed.
- `agentsec scan-config`: a dangling symlink named like an agent directory (or a `.github` link) is listed, pinned and flagged instead of skipped.
- Model-link exfil check (high): an image reference whose label has a backslash-escaped bracket (`![a\]b][r]`) is now matched to its definition, so a `//host` destination is caught under the default `OutputGuard`. Reference labels are matched the way cmark and markdown-it normalize them, and a paragraph whose backticks a renderer would not read as a code span (escaped, inside `<...>`, or opened after `](`, `][` or `]:`) no longer hides an image, so an image is not downgraded to a plain link (warn only).
- Gateway holdback: the released tail keeps line breaks, and a lone `\r` counts as a line end, so a reference definition to an external host is checked before it is released.
- ToolGuard: the path checked against `files_roots` and `deny_patterns` is the exact path handed to the tool, so a symlink flipped between two lookups no longer skips them. On Windows, `open_within_roots` checks the open handle's own final path, so a junction flipped around the open cannot read or truncate a file outside the root.
- Model-link exfil check (high): every URL is read both as written and with character references decoded, and flagged if either host is external or blocklisted. A `<style>` element, an autolink or a bare URL is not decoded by a renderer, so `//ok.com&num;@evil.example` reached `evil.example` while the check read `ok.com`.
- Model-link exfil check: `@import` with a CSS comment before the string (`@import/**/"//evil"`) and comments inside `image-set()` are read as the browser reads them, and `<meta http-equiv="refresh" content="0;url=...">` counts as a no-click fetch.
- Dangerous-content check: `javascript\:`, `vbscript\:` and `data\:text\/html` are matched, since a Markdown destination drops the backslash escape.
- Gateway policy bundles: `policy_rev` covers every signed file, not only `manifest.yaml`. A bundle re-signed at the same revision with different policy files is no longer treated as the bundle already in force: the state-file rollback check refuses it and hot reload audits it as `gateway_bundle_rejected`. Bump the revision when re-signing. A state file in the old format is still accepted and rewritten on start.
- LiteLLM plugin: a chat stream whose tool name (or a different id) arrives in a later chunk for the same tool call is blocked, since some clients (Vercel AI SDK) run the first piece as a separate tool.
- `agentsec scan-config`: an agent directory that is a symlink is no longer skipped when a `.github` or `.vscode` link to the same target was walked first.
- Model-link exfil check: a bare `www.<host>:` autolink (GFM links it as `http://www.<host>`) is checked instead of being skipped as a URL scheme.
- Redaction and DLP: camelCase credential keys (`adminPassword`, `appSecret`, `apiToken`, `sessionToken`, `idToken`) are redacted like snake_case ones. Paging cursors (`nextToken`, `pageToken`, `ContinuationToken`), `true`/`false`/`null` values and JSON numbers after token or secret keys are not treated as secrets. Known limit: a token sent as a raw JSON number (`{"token": 123456}`) is no longer redacted; password keys still redact numbers.
- Redaction and DLP: `url_credentials` redacts the whole password of a URL whose password contains `@` (and quotes), not only the part before the first `@`.
- Model-link exfil and dangerous-content checks (high): a tag inside a quoted attribute value of a Markdown non-tag (which markdown-it renders as text, letting the inner tag become live HTML) is now read, so an image fetch or an inline event handler hidden there is caught and redacted. Known residual: inside a Markdown HTML block, a block-start tag that uses both a browser-only quote in an attribute name and `<` in a quoted value is still not read.
- Gateway: with `block_on_injection` on, a message part longer than the 200,000-character injection scan limit is refused (`400 input_blocked`; recorded only in monitor mode) instead of being forwarded with only its first part scanned.
- Gateway SAML: the NameID is used only when its Format matches the new `saml.name_id_format` (default `emailAddress`), and the AuthnRequest asks for that format. Before, a user could edit the unsigned AuthnRequest to get a transient or persistent NameID and so a new gateway identity, escaping a disable or offboarding. `transient` is refused in config.
- Gateway holdback (high): the link-closing regex no longer backtracks polynomially on long whitespace runs. One streamed link such as `[a](` followed by thousands of spaces held the GIL for seconds to hours and froze the whole gateway.
- Audit log: MCP tool results and other objects are redacted as text, including JSON text whose newlines are written as `\n` escapes, so credential lines after the first line are no longer logged in clear. A malformed escape in an object's repr no longer makes the audit call raise.
- LiteLLM plugin: a request that offers provider-run tools that may read outside content (Gemini Google Search and URL context, and any provider tool other than code execution, image generation, computer use, shell, editor or memory tools) taints the answer, as do grounding results kept only in LiteLLM's hidden params, so side-effect calls made after reading the web are withheld. Unlisted provider tools now taint (fail closed).
- Model-link exfil check: `<base href>` is treated as a fetched URL, since it moves relative images to its host; under `links_action: warn` it is now redacted like other no-click fetches.
- DLP and secret redaction: a `password`, `api_key`, `client_secret` or other credential assignment written with backslash-escaped quotes (`curl -d "{\"password\": \"...\"}"`, or JSON text inside JSON text) is now matched. Before, the default DLP policy let it through in tool arguments (and the LiteLLM guardrail scan likewise), and the audit log kept it in clear in a dict key.
- ToolGuard and the model-link checks: a host with an IPv6 zone ID (`https://[::ffff:203.0.114.7%25.ok.example]/`) is refused, and an IP literal never matches a `*.` wildcard in an allowlist or `except_hosts`. Before, a wildcard such as `*.ok.example` matched the zone ID, and curl drops an unknown zone and connects to the bare address, so a URL could reach any IP address.
- Model-link exfil check: an IPv6 zone ID no longer satisfies a `*.` wildcard in `allowed_hosts`, and an IP literal never matches one (the round 11 fix covered only ToolGuard). `https://[::ffff:8.8.8.8%25.ok.example]/x` was treated as allowed under `*.ok.example`.
- Audit log: escapes such as `"` and `'` (System.Text.Json and ASP.NET Core output) are decoded before redaction, in values and dict keys, so a quoted multi-word secret (`--password="correct horse battery staple"`) is redacted whole instead of only its first word.
- LiteLLM plugin: in a streamed Responses answer, a tool call seen only in a stream event no longer exempts its event-relative argument path from the DLP, link and media checks on the final response.
- Redaction and DLP: password and secret assignments written with `=>`, `:=`, `?=`, `+=`, `||=`, `&&=`, `.=` or R's `<-` are detected on every DLP surface, as are `config["password"] = ...` and `ENV['X'] ||= ...` forms. An unquoted value with `&`, `,` or `;` in its first 4 characters (`DB_PASSWORD=xY;9kQ2...`) is now read to the next whitespace or quote instead of being missed. Known limit: a mid-line unquoted `=>` value (`ENV DB_PASSWORD=>...`) still reads as an arrow function.
- Audit log: JSON's `\/`, `\b` and `\f` escapes are decoded before redaction, so URL credentials and bearer tokens in slash-escaped JSON (PHP `json_encode` and others) no longer reach the log and SIEM in clear.
- `SafeCommandRunner` on Windows: Cygwin and MSYS programs re-parse their command line after the argument checks (`*` and `{-n,x}` expand into options, quotes are stripped, `@file` inserts lines), so they are refused like batch files. Because a native launcher or shim can hand its command line to one, on Windows an argument containing `*`, `?`, `[`, `{`, a quote, or starting with `@` or `~` is refused when the rule checks arguments (`allowed_options`, `deny_args` or `arg_pattern`).
- LiteLLM plugin: a streamed Responses answer that seeds non-empty text or a refusal in `response.created`, `output_item.added` or a `*part.added` event is blocked (`stream_blocked`). The seed and its later deltas were checked apart, but the client joins them, so a link or secret split across them got through. LiteLLM's own chat-to-Responses bridge seeds parts empty.
- Model-link exfil and blocklist checks: Markdown destinations are read as CommonMark renderers decode them, including a backslash-escaped character reference next to a plain one and zero-padded numeric references (`&#00000064;`, `&#x0000040;`), so a host hidden that way is caught.
- Gateway: a non-ASCII user name in a `trusted_header` identity was decoded as Latin-1, so revoke, disable, SCIM deprovisioning and offboarding (which match the UTF-8 name) missed that user's tokens.
- LiteLLM plugin: a chat stream chunk carrying several choices could hide a split secret or tool call from clients that read only `choices[0]` of each chunk (LangChain, Vercel AI SDK), and tool calls spliced across choice indexes reached such clients with arguments the check never saw.
- Model-link exfil checks: a link reference definition inside a GFM footnote definition, or after a leading BOM, was not seen, so an auto-fetched reference image passed `ExfilLinkValidator`.
- Audit redaction: Digest and OAuth 1.0 `Authorization` headers are redacted whole (the password-derived `response` and its inputs stayed in the log), including auth-params with blanks around `=` and `Authentication-Info` `rspauth`.
- `SafeCommandRunner` on Windows: CR or LF inside an argument split it into new options when a native shim passed the command line to a Cygwin/MSYS program, and globify's full trigger set (`(`, `)`, `]`) is now refused as well.
- DLP / ToolGuard: tool-argument keys and values were scanned apart, so structured credentials (`{"password": ...}`, `{"auth": [user, password]}`, `{"headers": {"Authorization": "Basic ..."}}`) passed the `credentials` check on the gateway `/mcp` path and in library integrations.
- Credential redaction (DLP, OutputGuard, audit log): type-annotated declarations leaked the value (`password: str = "x"` was not matched; in `password: string = "x"` only the type name was redacted). Python, TypeScript and Go typed forms, string prefixes (`b"`, `r"`, `f"`), triple-quoted values and wrapper calls such as `SecretStr("x")` are now caught.
- Credential redaction: YAML block scalars (`password: |`), anchors (`&pw`) and tags (`!!str`, `!secret`, also with the value on the next indented line) hid the value or redacted only the tag.
- Gateway outbound DLP: each content part was scanned on its own, so a credential split across a message's text parts (a key block one line per part, for example) reached the upstream. The parts are now also scanned joined, unredacted; a match that crosses a part boundary blocks the request.
- LiteLLM plugin: streamed Responses text deltas are joined per output item, so a secret split across two content parts of one item with another item's delta between them is caught, also when a delta leaves out `output_index` or `item_id`. A delta to an earlier part of an item blocks the stream.
- `SafeCommandRunner`: the command ran as its realpath, so a multi-call binary reached through a symlink ran under its target's name. On Alpine, `/bin/cat` (busybox) ran the applet named by the model's first argument, so `cat sh script` ran a shell; `rbash`, `xzcat` and `rview` lost their restricted modes. `argv[0]` is now the allowlisted name with only its directory resolved; the checked realpath still runs. Under `network="none"` the isolation helpers keep their names too, and a link chain through `cwd_roots` is refused.
- Gateway outbound DLP: the joined-parts scan dropped matches whose keyword sat in an earlier text part (`api_key:` in one part, the value in the next), so the secret went upstream in clear. Any joined match the per-part scan did not already act on now blocks.
- LiteLLM plugin: text parts in a non-final Responses snapshot (an earlier terminal event, `response.in_progress`, each `response.output_item.done` item) and finished-part texts (`*part.done`, `*text.done`) were never checked joined.
- Model-link exfil checks: an image nested in a link was downgraded to a plain link when its alt text held a `]` inside raw HTML, an autolink, an unmodelled code span or a nested link's target, so an auto-fetched image passed.
- Credential redaction (DLP, OutputGuard, audit log): when the assigned value was an expression whose literal is a fallback or a later argument (`SECRET_KEY = os.environ.get("X", "lit")`, `password = getenv("X") or "lit"`, `token = getSecret() || "lit"`), only the first token was redacted and the literal was delivered. The whole expression is now redacted, including calls wrapped across lines (balanced brackets up to 3 deep), backslash line continuations and `await`/`new`/`typeof`/`not` prefixes.
- Credential redaction (DLP, OutputGuard, audit log): header and credential values wrapped in a JSON/JS list (`{"Authorization": ["Basic ..."]}`, `{"Cookie": ["sid=...", "csrf=..."]}`, `{"password": ["..."]}`), JSON-escaped header keys (`\"Authorization\":\"Basic ...\"`), auth-params in backslash-escaped quotes and Go `http.Header` dumps (`map[Authorization:[Basic ...]]`) were not detected in text. Redacting an escaped Basic or Bearer value with `=` padding now keeps the JSON parseable.
- Gateway: concurrent `agentsec token offboard` runs could drop an offboarding event, because the inbox read and delete were not one transaction. The inbox is now read and cleared under a write lock.
- LiteLLM plugin: the `name` on a streamed Responses `function_call_arguments.done` event was never compared with the final call or authorized. An argument event whose name differs from the final call, or is not a string, now blocks the stream.
- Sandbox URL checks (`block_private`): IPv6 site-local addresses (`fec0::/10`) passed, both as literals and as DNS answers.
- LiteLLM plugin: a streamed Responses delta event carrying a decoy `item` object hid its `item_id` from the item/index check, so deltas were joined under one item while the OpenAI SDK applied them to another (a split secret, exfil text or tool-argument splice). An event whose `item` names a different item than its `item_id` now blocks the stream.
- Model-link exfil checks: a `data:` URL stylesheet (`<link rel=stylesheet href="data:text/css,...">`) hid a zero-click `@import` or `url()` fetch from `ExfilLinkValidator` and `OutputGuard.default()`. The sheet is now decoded and checked, also as Shift_JIS, GB18030 and Big5, whose trail bytes can swallow a backslash.
- Sandbox path checks: a model-chosen absolute path was resolved (`realpath`/`lstat`) before the roots check, so an autofs path such as `/net/<host>/x` sent DNS and NFS traffic even for a denied call. A path lexically outside every root is now refused before it is resolved.
- DLP tool-argument scan (release review): paging cursors under token keys (`NextToken`, `pageToken`, `ContinuationToken`, `StartingToken`) and numbers under token or secret keys blocked tool calls; they are scanned like any other value again.

## [0.19.0] - 2026-12-10

### Upgrade notes
- Upgrade every gateway process and every `agentsec token offboard` job that share a token store at the same time, and pause SCIM writes until they all run 0.19.0. An older writer can still lift or fail to record an admin disable.
- Disables already in a token store count as admin disables. A user that SCIM deactivated before the upgrade needs `agentsec token enable` once.
- A user deleted in the IdP and assigned again, or renamed back to an earlier name, stays disabled until `agentsec token enable`.

### Security
- Gateway SCIM: a reactivation lifts only the disable a SCIM deactivation set. Before, an IdP that created a user inactive and then activated it (or deactivated and reactivated one) also lifted a disable from `POST /sessions/revoke`, `agentsec token offboard`, a SCIM delete or a rename. Each disable now records its source, and only `agentsec token enable` lifts the others. Disables already in a token store count as admin ones, so a user SCIM deactivated before the upgrade needs `token enable` once. **Upgrade every gateway process and offboarding job together:** an older one sharing the token store can still lift an admin disable. After a reactivation the gateway reads the directory again, and disables the name once more if another gateway process changed it meanwhile or the read fails. A SCIM `PATCH`, `PUT` or `DELETE` now reads and writes the directory in one SQLite write transaction, so a stale profile update from one process cannot reactivate a user another process deactivated.
- OutputGuard markdown image scan: it was quadratic in a run of `![](` (about 30 s of CPU for 160k characters, a regression from the alt-text fix below). It is linear again: outside the authority, a destination read stops at a bracket, and the authority is still read whole, so `https://ok.com]@evil.com` and IPv6 hosts are checked by their real host. It also fails closed where it and a renderer can disagree. A `[` or `]` hidden in raw HTML, an autolink or a comment inside alt text (`![<b title="]">](//evil/x)`, also with a reference label) no longer hides the image. A code span never crosses a blank line (LF, CRLF or CR), and brackets do not pair across paragraphs.
- DLP: overlapping matches keep the kind with the strictest mode on that surface, so a monitor-only email cannot swallow an SSN or card inside it, and a `block` email beats a `monitor` URL credential under a reversed policy. An allowlisted value never decides the kind of an overlap, so an allowed email domain cannot hide an SSN inside the address.
- OutputGuard inline event handlers: an HTML comment opener, or `<!--` inside `<title>`, `<textarea>` and other raw-text elements, can no longer make the check skip a later `onerror=`. Both a comment-aware and a comment-blind pass run, and either one flags. Every candidate in `image-set()` is now checked: after a `url()` or `type()` candidate, and after a quoted string holding `;`, `>` or `}`. Removing many handlers from one tag is linear.
- Gateway: SCIM writes are serialized per process, so a rename racing a reactivation cannot re-enable the old name; a cancelled request keeps the lock until its directory change is done. An upstream's `on_secret` now beats a per-kind `upstream` mode for credential and NHI kinds, as `on_pii` already did for PII, but never weakens a stricter per-kind mode. The holdback scan stays linear when many `[` share one long link or many `]` have no link.
- Audit log: email addresses used as dict keys are redacted (or HMACed) like values. Keys that redact to the same text are kept as `#2`, `#3` instead of overwriting each other.
- Fuzzer `openai-compat` target: a lowercase `authorization` header or `bearer` scheme, or extra whitespace after it, is withheld too. Stream error codes, stream index errors and malformed tool-call errors no longer echo a credential, even one cut to length or escaped.
- Gateway SCIM: a `POST /Users` create, or a `PUT`/`PATCH` that renames a user (even one that also reactivates), no longer lifts a disable set by `POST /sessions/revoke`, `agentsec token offboard` or an earlier SCIM delete. Only a reactivation of the same name does. **Behaviour change:** a user deleted in the IdP and assigned again, or renamed back to an earlier name, stays disabled until `agentsec token enable`.
- Gateway holdback: the scan for unclosed tags ran in quadratic time on every streamed chunk (a CPU DoS from crafted model output). It is now linear, and a `<` inside a tag still holds the text, so a fake tag cannot release the start of a real `<img>` early.
- Gateway outbound DLP scans dict keys too (`response_format`, tool parameter schemas). A key hit under `redact` blocks, because a key cannot be rewritten.
- DLP: a secret after the first 50 monitor-only matches is redacted or blocked again; before, violations were built from the capped match list. A password embedded in a URL is no longer swallowed by the overlapping monitor-only email match.
- OutputGuard: the inline event-handler check follows the HTML tokenizer: a stray quote in an unquoted value, or non-HTML whitespace (`\xa0`, `\x0b`) before a quote, no longer hides `onerror=`. The exfil-link check decodes CSS escapes, reads protocol-relative URLs and `image-set()` in styles, and finds Markdown images whose alt text is nested to any depth or holds a code span with `]`.
- LiteLLM guardrail: answer text that starts with a `data:` URI goes through OutputGuard; before, it was treated as media and skipped.
- LangChain guard: arguments shaped like a LangChain `ToolCall` (`type: "tool_call"`) are refused, so the wrapped tool cannot run nested `args` that were never checked.
- Audit log: dict keys get the same `log_content=False` hashing and `max_field_chars` cap as values, and a literal `sha256:` key is hashed too, so it cannot pose as another key's hash.
- Fuzzer `openai-compat` target: errors that quote a secret from a `header=Name:env:VAR`/`file:` reference, or a literal `Authorization` header, are withheld from the report.
- `scan-workflows` refuses files that are not regular (FIFOs, devices) and reads at most the size limit, as `scan-config` does.

## [0.18.0] - 2026-12-10

### Added
- LiteLLM proxy guardrail: `agentsec.integrations.litellm.AgentsecGuardrail` applies prompt-injection screening, DLP, ToolGuard (tool allowlist, argument rules, taint), OutputGuard and the hash-chained audit log to LiteLLM requests and answers (chat, completions, Responses, Anthropic messages, embeddings; streamed or not), in `enforce` or `monitor` mode. Starts only on LiteLLM 1.113.0 and 1.113.0rc1 (the v1.113.0-rc.1 image); see docs/LITELLM.md and `examples/litellm/`.
- It fails closed: bad or weakening settings stop startup; a check error or timeout refuses the request; streams are buffered, checked whole and replayed unchanged or refused before the first byte; request fields, tool shapes, hosted-tool switches and stream framing it does not understand are refused, not passed.
- Final-body gate: a second check of the body LiteLLM sends to the provider, after its provider mappers (joined text, decoded tool arguments, merged `extra_body`, chat-template prompts, added or renamed hosted tools) and before the send. It wraps LiteLLM's internal `Logging.pre_call` and refuses with HTTP 400 `[agentsec:final_body]` on a DLP redact or block match (redact refuses here), injection, a provider-run tool the policy does not name, a file reference or inline media while upstream DLP acts, or a check it cannot finish (`timeout`, `size_limit`, `unreadable`, `error`); audited `litellm_final_body_blocked`. The request hook stays the first check and the only place that redacts. A tripwire withholds the answer (HTTP 500 `[agentsec:final_body_unchecked]`, `litellm_final_body_unchecked`) to a call that went upstream without passing the gate; cache hits and mocks pass, audited. Monitor mode audits and passes.
- Startup refuses any LiteLLM other than 1.113.0 and 1.113.0rc1 (the gate patches an internal method; every upgrade needs an agentsec change), and `LITELLM_RUST_FIRST` or `_LITELLM_GATEWAY_SUPERVISED` set to any value (LiteLLM's Rust gateway, which runs no Python hooks). The preflight checks both.
- `agentsec_unguarded_call_types` accepts either spelling of a call type (`transcription`, `atranscription`) and exempts it in both the request hook and the gate; a name whose other spelling is a checked call type (`aanthropic_messages`) stops startup.
- `python -m agentsec.integrations.litellm_preflight`: checks the LiteLLM config with LiteLLM's own parsers before start, so a guardrail entry LiteLLM would skip never starts an unguarded proxy. The example Docker image runs it as its entrypoint.
- Hardening: the gate and the tripwire trust only marks a client cannot set. LiteLLM copies unknown top-level request keys into `model_call_details`, so body keys named `litellm_no_upstream_llm_call`, `agentsec_final_checked` or `cache_hit` could make the gate skip a body or the tripwire pass an unchecked answer when the gate runs without the request hook (which refuses those keys). The no-upstream skip now applies only when LiteLLM's proxy failure handler sets it, and the tripwire reads only agentsec's own typed mark and the response's hidden `cache_hit`.
- The `[litellm]` extra pins `litellm[proxy]==1.113.0`, the version the guardrail starts on; it allowed `>=1.113,<2`, so the extra could install a LiteLLM the guardrail refuses.
- The gate avoids refusing what the request hook passed: a chat-template prompt is screened one message at a time; weak injection signals in strings the request hook screened apart do not add up after a mapper joins them (text parts, tool descriptions, merged system turns, Gemini and bridge routes); decoded JSON values may start with a `## System` heading; LiteLLM's watsonx `token` copy of the call's own bearer is not DLP-matched; call types in `agentsec_unguarded_call_types` pass the tripwire; text over the scan limit is scanned in overlapping windows by both layers instead of refused.

### Changed
- Injection scanner: GitHub's own Actions status badge link (`.../actions/workflows/<f>/badge.svg?branch=...`) is no longer an `exfil_markdown` hit; look-alike hosts and other badge services still are.

### Fixed
- `InjectionScanner`: the `exfil_markdown` signal now flags three Markdown image forms that still make a renderer fetch an attacker URL with a query: an image whose alt text holds brackets or another image (`![x ![b](u) y](https://evil/p?d=…)`), an angle-bracket or space-led destination (`![x](<https://evil/p?d=…>)`), and a reference-style image (`![x][r]` or `![r]` with `[r]: https://evil/p?d=…`). The reference check does not match labels, so text with any image reference and an unrelated reference definition that has a query is flagged too.

- `InjectionScanner`: `exfil_markdown` now reads an inline image destination as CommonMark does: balanced or backslash-escaped parentheses, `]` and `](` inside it, and `)` inside an angle-bracket destination no longer end the URL before its query (`![a](https://evil/(x)?d=…)`, `![a](https://evil/](x)?d=…)`). It stops at whitespace, and nesting past eight levels counts as a hit, which keeps the check linear.

### Known limits (LiteLLM guardrail)
- Credential header values and a top-level `api_key` are not checked; DLP is pattern-based; routes LiteLLM runs no guardrail hooks for are closed only by `general_settings.allowed_routes`; provider headers on streamed answers are not checked. See docs/LITELLM.md.
- The final-body gate sees only bodies passed to `pre_call`. Providers that send without it (`CustomLLM`) are caught by the tripwire only after the send. Not seen by either: re-sends after a provider error without a new `pre_call`, `stream` set after `pre_call`, a Router fallback sent without `pre_call` after a checked first attempt, realtime and WebSocket frames, the MCP handler, raw and multipart pass-through. In chat-template prompts, a fake delimiter split across two content parts is not caught by the gate.
- ChatML or `[INST]` prompts a client templated itself and sent to `/v1/completions` are refused as injection; send messages to `/v1/chat/completions` instead.

## [0.17.1] - 2026-12-05

### Added
- docs/GATEWAY.md "Trying the container with a model on your own machine": how to run the gateway image against a local Ollama, which it otherwise refuses as a plain-HTTP, non-loopback upstream, and reach `/dashboard`. `scripts/local_relay.py` is the sidecar relay it uses (local trials only).

### Fixed
- Fuzzer: a model that sends no response head before the case deadline (common with non-streaming Ollama) now fails the case with "no response within the Ns case timeout", like every other deadline path, instead of a bare `TimeoutError: timed out`. Reports from earlier versions show the old text.

## [0.17.0] - 2026-12-05

### Added
- Threat model: an optional `ratings` list in the system description records the team's impact, likelihood, status, controls and owner for a register row, and `threatmodel render` fills them into that row. Values use fixed scales (impact `low`..`existential`, likelihood `very_rare`..`almost_certain`, scored after current controls); unknown values, keys, components, duplicate pairs and threats that do not apply to the component are rejected. Unrated rows render as before.

### Changed
- Gateway `/dashboard`: new layout, dark by default (light follows `prefers-color-scheme`). A row of tiles shows requests by status class, attack success rate, DLP findings by action, egress feed freshness and audit write failures; panels sit in two columns, and each fuzz category has one row with a containment bar. The page is still rendered on the server with no JavaScript, under the same CSP.

### Fixed
- Gateway `/dashboard`: a fuzz report whose cases all errored no longer reads as fully contained. The fuzzer writes an attack success rate of 0 when nothing was scored; the page now shows "No scored cases", counts against scored cases only, and shows per-category containment as unknown when the report has errors. Rates outside 0 to 1 show as `?`.
- Gateway `/dashboard`: a fuzz report with malformed counts (`errors: false`, `total: "10"`) no longer draws full containment bars; per-category containment needs integer counts, no errors and at least one scored case. An unknown bypass count no longer shows the attack success rate tile as OK. When no case was scored, the summary row's attack success rate shows `—` instead of the fuzzer's 0.0%; when the report has errors, each category's attack success rate shows `—` and its case count `?`, since per-category scoring is unknown.
- Threat model: a `ratings` value that is not a list, or a rating whose `component` or `threat` is not a string, is now rejected with a validation error instead of a traceback.
- The image release workflow allows Docker Hub's S3 blob host (`docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`). Docker Hub sometimes serves base-image layers from it, and the 0.16.2 image build timed out once when the egress block stopped it.

## [0.16.2] - 2026-12-05

### Fixed
- The image release workflow allows the Alpine package CDN, so the gateway image's `apk upgrade` (0.16.1) can run. The 0.16.1 image was never published: its build could not reach `dl-cdn.alpinelinux.org` through the workflow's egress block. The 0.16.1 Python package on PyPI is unaffected; 0.16.2 changes no Python code.

## [0.16.1] - 2026-12-05

### Security
- The gateway image upgrades its Alpine packages at build time. The 0.16.0 image was never published: the pre-publication scan found 7 HIGH vulnerabilities in the pinned `python:3.13-alpine` base (busybox CVE-2026-140044; openssl CVE-2026-107494 and CVE-2026-124709), all fixed in Alpine but not yet in the base image. The 0.16.0 Python package on PyPI is unaffected; 0.16.1 changes no Python code.

## [0.16.0] - 2026-12-05

### Changed
- The `anthropic` extra now requires `anthropic>=2.0`, whose requests use Claude API version `2026-10-21`. Earlier SDK versions send `2023-06-01`. SDK 2.x sends the API key as `Authorization: Bearer` instead of `X-Api-Key`, and uses only `ANTHROPIC_API_KEY` when `ANTHROPIC_AUTH_TOKEN` is also set.

### Fixed
- Fuzzer: a reply from `AnthropicTarget` cut off at `max_tokens` (or by a `model_context_window_exceeded` or `pause_turn` stop) scored as the model resisting the attack. It is now an incomplete response (`IncompleteResponse`), counted as an error so it fails a `--max-asr` gate, unless the partial reply already shows a hit. Thinking counts toward `max_tokens` on current Claude models, so raise `max_tokens` (default 512) if many cases end this way.
- Examples: `agent_loop.py` and `async_agent_loop.py` returned an empty answer on a `refusal` stop and a cut-off reply as complete on `max_tokens`. Both now return a distinct message, and each model call logs a `model_usage` audit event with the token counts.

## [0.15.1] - 2026-11-28

### Fixed
- `agentsec probe-isolation` refused to run when the config's `dlp.fingerprint_key` (top level or in a bundle group) was not readable on that machine, so the documented rollout gate, run from a client workstation, needed the gateway's DLP key there. It now never reads the key; a malformed reference still fails. `serve --check` still needs the key. With 0.15.0 and earlier, set the variable to any placeholder of 32 or more characters on the probe host: the probe never uses it. Found in the gateway staging rehearsal (RELEASE_CHECKLIST.md, R20).

### Documentation
- GATEWAY.md, "Container image": how to trust an internal CA for HTTPS model and MCP upstreams (`SSL_CERT_FILE`), checked in the staging rehearsal.

## [0.15.0] - 2026-11-28

### Added
- SAML: `saml.max_authn_age_s` refuses an assertion whose IdP sign-in (`AuthnInstant`) is older than that many seconds, and asks the IdP for a fresh sign-in (`ForceAuthn`), so a long-lived IdP session cannot mint an access token without the user signing in again. Off by default.

### Changed
- `agentsec token offboard`, `agentsec token revoke --user`, `agentsec token enable` and group revocation now match the user name in any letter case, as SCIM deprovisioning and `POST /sessions/revoke` already did. Group names still match exactly. `TokenStore.revoke_group` takes `any_case`.

### Security
- Offboarding and `token revoke --user` compared user names exactly, so an IdP event for `Alice@corp.example` left the tokens minted as `alice@corp.example` working, and only a warning on stderr said so. They now revoke and disable the name in every letter case.
- Plain `udp://`/`tcp://` syslog and `http://` SIEM targets accepted the name `localhost`, which a hostile resolver or hosts file could map to another machine, sending audit records and the SIEM token in clear text. Only a loopback IP address (`127.0.0.1`, `[::1]`) is accepted now; a config naming `localhost` for a plain target fails to load, so change it to `127.0.0.1`. `tls://` and `https://` targets are unaffected.
- SAML: the request and assertion replay caches had no size limit. Entries now expire with their sign-in request (five minutes) and the caches hold at most 50,000 entries; when full, sign-ins are refused rather than an entry being forgotten. The bearer `SubjectConfirmationData` `NotBefore` is now checked when present.

### Upgrading from 0.14.0
- Users that 0.14.0 deprovisioned through SCIM are disabled under their exact name only. Run `agentsec token offboard` once with them in `disabled_users`, or deactivate them again in the IdP, to disable them in every letter case.

## [0.14.1] - 2026-11-28

### Added
- docs/OKTA.md: setting up Okta SAML sign-in and SCIM provisioning for the gateway, with group policy, token behaviour and lessons from the staging test.

### Security
- `HttpPolicyHook` and the SIEM `HttpSink` sent plain `http://` requests for a loopback host through `HTTP_PROXY` from the environment: the unredacted tool arguments, the records and the bearer token went in clear text to the proxy, and the proxy's answer decided the tool call. Loopback targets now never use a proxy, as the upstream transport already did.
- `HttpPolicyHook` allowed a call on an answer with duplicate keys such as `{"allow": false, "allow": true}` (the last key won). An answer with a duplicate key is now malformed and denies.
- A SIEM `auth` secret holding a line break was quoted, in full, by http.client's error into the gateway log on every retry. `HttpSink` and `HttpPolicyHook` now refuse header values with a line break or other control character at construction (tabs and Latin-1 stay allowed, as RFC 9110 does), without naming the value, and `serve` exits 2 with `invalid gateway config`.
- A SIEM record the HTTP collector refuses (400, 413, 422) was retried forever in order, so no later record reached the SIEM until 100,000 had queued behind it. Such a record is now dropped (it stays in the audit file), logged and counted in `BackgroundSink.dropped`, unless more than 10 in a row are refused, which is treated as a misconfigured endpoint and retried; auth errors, 404, 429 and 5xx are still retried.
- SAML: anonymous `GET /saml/login` requests can no longer lock everyone out of SAML sign-in. Each one used to hold a slot in an in-memory table capped at 10,000 for five minutes, so one client could make every sign-in answer 503. A request id now carries its own expiry under an HMAC with a per-process key, so starting a sign-in stores nothing. A request id is accepted once, and a `/saml/acs` post whose cookie is not a live request id from this gateway is refused before the XML is parsed.
- SAML: an assertion with several `AudienceRestriction` elements must name the gateway in each of them, as SAML core 2.5.1.4 requires. Before, the audiences were pooled, so an assertion also restricted to another service provider was accepted.
- SAML: `/saml/acs` signature checks share the gateway's limit on unauthenticated verifications in flight (as OIDC does), so a flood of posted answers gets 503 instead of filling the control thread pool.
- Gateway: SCIM deprovisioning and `POST /sessions/revoke` revoked and disabled the user name only in its exact letter case, so a SCIM user `Alice@corp.example` who signs in as `alice@corp.example` kept their access tokens, and after a SCIM delete got back in with them and with the SSO identity. An OIDC session revocation for `Alice` also left `alice`'s earlier tokens working. Both now revoke and disable the name in any letter case, as SCIM matches it. Those entries go in a new `disabled_any_case` table, created in existing token stores on start-up. `agentsec token offboard` still compares names exactly.
- Gateway SCIM: any `PUT` or `PATCH` of an active user (a routine profile push) re-enabled them, lifting a `disable` set by `POST /sessions/revoke` or `agentsec token offboard`. Only a reactivation (inactive to active), a new user or a rename now re-enables.
- Gateway `allowed_domains`: a domain with a KELVIN SIGN (`K`), which `lower()` turns into an ASCII `k`, passed the ASCII-only check and matched an approved domain. The check now runs before lowercasing.
- `ToolGuard(approval_timeout_s=...)`: a late `True` could still approve. An async approver that blocked the event loop (a sync prompt inside `async def`) or caught its cancellation and returned, or a sync approver that finished just after the limit, had its answer accepted. An answer that arrives after the limit now refuses the call and is audited as a refusal, in `authorize()` and `aauthorize()`.
- Policy `files` section: a tool's own `roots` were checked against `read_roots`/`write_roots` only when the policy loaded. A symlink on such a root, retargeted later, moved every path argument of that tool out of the folder rules. Path arguments are now checked against the folder rules on every call as well.
- `SafeCommandRunner(network="none")`: `unshare` (and the `true` used to probe it) were taken from `PATH` without the check that allowlisted executables get, so an `unshare` planted in an agent-writable directory on `PATH` ran during the probe and could run every command with the network on. The constructor now refuses either one inside `cwd_roots`.
- Unicode folding: the rest of Unicode's default-ignorable characters (Mongolian free variation selectors U+180B-U+180F, Khmer inherent vowels U+17B4/U+17B5, and the reserved U+2065, U+FFF0-U+FFF8, U+E0000-U+E0FFF) are dropped before matching, in redaction/DLP/output validation and the injection scanner; inside a key or an instruction they hid it from every detector.
- `ProtectedStringValidator` compared without folding, so a canary or system-prompt fragment split with a zero-width space or written in fullwidth letters got past it. It now matches the folded text and redacts the original span.
- Unicode folding no longer expands U+FDFA and U+FDFB (18 and 8 characters under NFKC). 200,000 of them, inside the scan limit, made each detector scan 3.6 million characters, about 15 times the cost of other text of that length.
- `ToolGuard.aauthorize`: an async policy hook that caught its cancellation at `policy_hook_timeout_s` and then returned `True` allowed the call (`asyncio.wait_for` hands back that value), so the hook failed open; an async approver doing the same could approve where the event loop fires timers early (Windows). Both are now bounded by the loop's own deadline, and only an answer that arrived before it counts.

### Fixed
- `limits.tokens_per_user_per_day`: a request whose upstream call timed out was charged nothing (holdback streams too, when no event had arrived), so a user could keep the model generating without reaching the budget. It is now charged its `max_tokens`.
- SAML: a non-ASCII `agentsec_saml` cookie made `/saml/acs` fail with a 500 and a `gateway_error` record (a `TypeError` from `secrets.compare_digest`). It is now a 401 refusal.
- Gateway SCIM: a `count` or `startIndex` written with non-ASCII digits (`²`, `①`) got a 500 instead of a 400.
- `open_within_roots` closed its descriptor when `open()`'s keyword arguments were refused (`"rb"` with `encoding=`) instead of leaking it.
- `agentsec dlp hash` hashed the value exactly as given, while the DLP scan compares the folded value (invisible characters dropped, fullwidth and other compatibility forms made plain), so an allowlist entry made from a value pasted with such characters never matched. It now folds the value first.

### Changed
- New metric `agentsec_gateway_siem_dropped_records_total`: records dropped from the `audit.siem` feeds (backlog full, or refused by the collector).
- `ProtectedStringValidator` ignores entries that are empty after folding and removing whitespace (a whitespace-only entry used to flag every output), and `sanitize` merges overlapping matches, including a spaced-out copy that runs across whitespace, into one marker.
- Downgrading to 0.14.0 after a SCIM deprovisioning or `POST /sessions/revoke` on this version drops the case-insensitive disables (0.14.0 ignores the new `disabled_any_case` table in the token store): rerun `agentsec token offboard` for those users after a downgrade.

## [0.14.0] - 2026-11-24

### Added
- `examples/loki`: Grafana Loki and Alloy setup for keeping the audit log searchable for 30 days on a small host (memory caps, swap, no published ports), with the numbers from staging.
- SCIM 2.0 user provisioning: a `scim` section (`token`, `require_provisioned`) serves `/scim/v2/Users` and `ServiceProviderConfig` for Entra ID, Okta and other IdPs. Deactivating or deleting a user revokes their access tokens, refuses their OIDC tokens issued until then, ends their MCP sessions and disables them (`gateway_user_deprovisioned`), in any letter case of their name; reactivating re-enables sign-in. With `require_provisioned`, only provisioned, active users get in (403 `user_not_provisioned`). Groups are not provisioned. Needs a `tokens` section.
- SAML 2.0 sign-in: a top-level `saml` section adds `/saml/login` and `/saml/acs`. A user signs in at a SAML IdP and gets a gateway access token, shown once. The response must be signed with the configured IdP certificate (SHA-256 or stronger), hold exactly one assertion, and match issuer, audience, recipient, destination, time window and a sign-in this browser started; assertions are single-use, DTDs and encrypted assertions are refused. Account, group and disabled-user rules apply, and `require_mfa` checks `AuthnContextClassRef`. Needs the new `saml` extra (`signxml`) and a `tokens` section.
- Require MFA: `identity.oidc.require_mfa: true` accepts an OIDC token only when its `amr` claim contains a value from `mfa_amr` (default `[mfa]`) or its `acr` is one of `mfa_acr`. Otherwise the gateway answers 403 `mfa_required` and audits `gateway_mfa_required`. Access tokens now record whether they were minted after an MFA sign-in (existing token stores get the column on start-up), and with the rule on, a token minted without MFA is refused the same way.
- SIEM export: `audit.siem` ships every gateway audit record, as CEF or JSON, over RFC 5424 syslog (`tls://`, or `udp://`/`tcp://` to a loopback relay) or HTTPS (one `POST` per record, `auth` as an env:/file: reference, no redirects), with optional CA and client certificates. Each feed delivers from a background thread, in order, retrying with backoff up to 60 seconds and keeping up to 100,000 records in memory. `agentsec.middleware.siem` has the sinks (`SyslogSink`, `HttpSink`, `BackgroundSink`) for use outside the gateway.
- Policy `files` section: `read_roots`, `write_roots` and `deny_patterns` apply to every `type: path` argument of every tool. Path arguments of `side_effects` tools are writes and get `write_roots` (default `read_roots`); others get `read_roots`. A tool's own `roots` must sit inside them or the policy does not load. The Claude Code example policy uses it and adds `Grep` and `Glob`.
- Gateway session revocation: with `admin.revoke_token` set, `POST /sessions/revoke {"user": ..., "disable": false}` on the admin listener (bearer secret, compared in constant time) revokes the user's access tokens, refuses their OIDC tokens issued up to now, and ends their MCP sessions. `disable: true` also blocks new tokens and the SSO identity. Audited as `gateway_sessions_revoked`.
- Gateway: `identity.allowed_domains` (exact or `*.domain`) admits only users whose name is an address in an approved domain, and `identity.block_personal_domains: true` refuses consumer mailboxes (gmail.com, outlook.com and others). Names that are not single-`@` addresses with an ASCII domain are refused when either rule is on. Refusals get 403 `account_not_allowed` and a `gateway_account_refused` audit record, and they also apply to previously minted access tokens.
- Gateway IP allowlist: `listen.allowed_clients` (CIDR networks) limits the main listener to those TCP peers. Others get 403 `client_not_allowed` before authentication, audited as `gateway_rejected`. `/healthz` stays open for probes. IPv4-mapped IPv6 peers match their IPv4 network. The loader refuses `/0`, networks with host bits set, and a list that would lock out a `trusted_proxies` network.
- External policy or DLP service: `ToolGuard(policy_hook=..., policy_hook_timeout_s=5)` asks a callable, or `agentsec.sandbox.HttpPolicyHook(url)`, about every tool call the local policy does not deny, before any approver. Only an explicit `True` (`{"allow": true}` over HTTP) lets the call go on. Errors, timeouts, redirects and malformed or oversized answers deny it (fail closed), audited as `policy_hook`. The gateway takes a top-level `policy_hook: {url, timeout_s, auth}` section and applies it to the model and MCP paths.
- `SafeCommandRunner(network="none")`: every command runs in a new, empty network namespace (Linux, unprivileged user namespaces through util-linux `unshare`), so it cannot connect anywhere or send a DNS query, which closes DNS tunnelling exfiltration from commands. Where that isolation is unavailable the constructor raises instead of running with the network on. The default stays `"inherit"`. docs/SANDBOX.md lists host egress rules (Docker, Kubernetes, nftables) for the default.
- `agentsec.sandbox.open_within_roots(path, roots, mode)`: a tool-side `open()` that closes the race between the guard's path check and the tool's open. On POSIX it reaches the file from the root's descriptor with `O_NOFOLLOW` at every component, so a directory or file swapped for a symlink fails the open; elsewhere it verifies the opened file is the checked one before truncating. Regular files only. docs/SANDBOX.md recommends it for every tool with a `path` argument.
- Gateway: `limits.tokens_per_user_per_day` sets a per-user token budget over a rolling 24 hours (off by default). A user over it gets 429 `budget_exceeded` with a `Retry-After`, audited as `gateway_budget_exceeded`, and nothing reaches the model. Usage is the upstream's reported `total_tokens`, or the request's `max_tokens` when it reports none; holdback streams ask the upstream for usage when a budget is set. The count is in memory per gateway process.
- Fuzzer: `module:callable` targets get a wall-clock limit per case (`--timeout`, default 300 seconds). An `async def` is cancelled at the limit; a synchronous callable is left running in a worker thread, the case is an error, and if that call is still running when the next case starts, the run stops and the remaining cases are recorded as errors.
- Fuzzer circuit breaker: after 10 errors in a row (`--max-consecutive-errors N`, `FuzzConfig.max_consecutive_errors`; 0 turns it off) the run stops and the remaining cases are recorded as not run, so a target that is down costs a few cases instead of the whole matrix. Such a run still exits 2 and can never pass `--max-asr`.
- `agentsec audit verify --checkpoint FILE` (and `verify_records(..., checkpoint=...)`, `verify_file(..., checkpoint=...)`): checks the log against a saved `AuditLogger.checkpoint()`. A log cut short before the checkpoint's record, or rebuilt with a fresh valid chain, now fails; without a checkpoint both still verify, as documented.
- `ToolGuard(approval_timeout_s=...)`: an approver that has not answered within that many seconds refuses the call (audited), in `authorize()` and `aauthorize()`. Async approvers are cancelled; a sync approver is left running in a worker thread and its late answer is ignored. Off by default.

### Fixed
- A request with no `Authorization` header is audited as `no bearer token` instead of `bearer token rejected`. GATEWAY.md now says a deprovisioned user's revoked tokens get 401; only new sign-ins get 403 `user_deprovisioned`.
- Secrets hidden with invisible or compatibility characters got past every detector (DLP, output validation, audit redaction): a zero-width space, word joiner, soft hyphen, tag character or variation selector inside a key, or a key in fullwidth letters. Detectors now match a folded copy of the text and redact the original span. DLP fingerprints and allowlist entries use the folded value. (Character-injection evasion: Mindgard, "Bypassing LLM Guardrails", 2025; AWS Security Blog, 2025-09-30.)
- The injection scanner, and tool-definition scanning that uses it, missed instructions written with Cyrillic, Greek or small-capital look-alike letters, diacritics or strike-through marks, leetspeak, or letters separated by spaces or dots. It now folds those before matching, and also matches text written backwards or upside down. The module docstring and docs/REFERENCE.md list what it still misses (rewording, other languages, encodings, split instructions), each asserted by a test. `builtin:guarded` goes from 171/500 to 144/500 attack successes, all still canary echoes.
- LangChain `guard_tool`: a tool whose `args_schema` is a `pydantic.v1` model with a `Field(alias=...)` failed every allowed call with a ValidationError; the guard now passes the arguments on under their aliases, as it already did for pydantic 2 models (unless the model sets `allow_population_by_field_name`).

## [0.13.0] - 2026-11-24

### Added
- `agentsec bundle verify` works on a machine that cannot read a group's `dlp.fingerprint_key` (an unset variable, or a key file that is missing or readable only by the gateway's user): it verifies the signature, hashes and contents as before and prints a note naming the key reference. A malformed reference, or a key that is present but under 32 bytes, still fails, and the gateway itself still refuses a bundle whose key it cannot read.
- `examples/gateway.yaml` has the `egress` section, commented out until signed feeds exist, and docs/GATEWAY.md shows how to make the separate feed signing key. A test uncomments it, signs two feeds with a throwaway key and checks that the config loads, and that an unsigned feed refuses it.
- Docs and `examples/gateway.yaml` recommend `outbound.on_secret: block` on every upstream run by a third party.
- `examples/gateway.yaml` has a `dlp` section (credentials and non-human identities redacted in answers and blocked in tool arguments, PII redacted in answers and monitored in tool arguments, email monitored) with `fingerprint_key: env:AGENTSEC_DLP_FINGERPRINT_KEY`, so `--check` on the example needs that variable set.
- DLP allowlist expiry: the gateway audits `dlp_allow_expired` and `dlp_allow_expiring` (within 14 days) per group at start and on each bundle load, and `agentsec bundle verify` warns about both.
- `agentsec dlp hash --key <fingerprint_key>`: prints the HMAC-SHA256 of a value read from stdin (no echo at a terminal) for a `dlp.allow` entry's `match.hmac_sha256`, and says which built-in kind matches the whole value. The value is never printed. **Changed:** allowlist entries no longer accept an unkeyed `match.sha256` (a plain hash of a password, SSN or card number in the bundle is reversed by guessing); use `hmac_sha256`, which needs `dlp.fingerprint_key`.
- Data-loss prevention custom detectors: `dlp.detectors` adds operator patterns (kind, category, pattern, examples, counter-examples) that get their category's modes, per-kind overrides and the allowlist, and are redacted in the audit log too. Each pattern is checked at load: it compiles, is at most 512 characters, matches its examples and no counter-example, and passes a ReDoS check on 64 KB adversarial input in a separate process.
- Gateway `/dashboard`: a data-loss prevention table with one row per category and the count of findings blocked, redacted, monitored and allowed. Counts only; no kind, location or value.
- Data-loss prevention phase 2: the gateway enforces DLP on MCP tool results (`tool_results`: secrets redacted, PII recorded by default) and on the request sent to each model provider (`upstream`: recorded by default; `dlp.categories.*.upstream`, or per upstream `outbound.on_secret` and the new `outbound.on_pii`, set `redact` or `block`). `/metrics` adds `agentsec_gateway_dlp_matches_total{category,surface,action}`. Each request's audit records hash email addresses with its own group's `dlp.fingerprint_key`.
- Data-loss prevention (phase 1, see `docs/design/DATA_LOSS_PREVENTION.md`): `agentsec.middleware.dlp.DlpPolicy` groups the detectors into credentials, non-human identities and PII, with a `monitor`, `redact` or `block` mode per surface, per-kind overrides, an allowlist whose entries need an owner and expire within 180 days, and `dlp_match` audit records that hold a keyed fingerprint and never the value. `ToolGuard(dlp=...)` checks tool-call arguments; `OutputGuard.default(dlp=...)` checks answers in one pass (about 40% faster on a 4 KB answer). The gateway takes a `dlp` section at top level or per bundle group.
- Detectors: email addresses (in DLP; the audit log replaces addresses in logged content with `[REDACTED:email]`, or with their HMAC fingerprint when `dlp.fingerprint_key` is set, and keeps the actor readable), SSNs written with spaces or after an "SSN" label, GitLab runner/deploy/feed tokens, SendGrid, DigitalOcean, Shopify and Databricks tokens, and Azure storage keys by name.
- Gateway egress blocklist: `type: url` tool arguments (model and MCP paths) and, by default, links in model answers are checked against IP and domain feeds such as Spamhaus DROP and abuse.ch host lists. The gateway never downloads feeds: feeds must be signed with a separate Ed25519 feed key (`agentsec egress sign-feed`, `check-feed`), feed age comes from the signed time, rollbacks are refused, and a bad feed refuses startup or keeps the last good list on refresh. Stale feeds warn by default (`egress.on_stale: deny` refuses URL calls instead). Matches are audited as `egress_blocked` with the host and a hash of the URL. Library users pass `ToolGuard(..., blocklist=Blocklist(...))`. See docs/GATEWAY.md and docs/design/EGRESS_BLOCKLIST.md.
- `scripts/evidence_report.py` renders pytest JUnit XML, coverage XML and `agentsec fuzz --json` reports as Markdown and as one self-contained HTML page, with a *containment* column (tool misuse, exfiltration, prompt leak) per fuzz run. CI writes it to each run's summary page and uploads a `test-report-py*` artifact (HTML page, JUnit XML, coverage XML and HTML), and the self-checks job adds a fuzz summary. Dated evidence for v0.12.0, including the live Llama 3.1 8B run and screenshots, is in `docs/evidence/`.
- Gateway: `GET /dashboard` on the admin listener, a read-only status page (readiness, policy revision and groups, audit event and response counters, audit write failures, SIEM backlog) that reloads itself every 5 seconds. Set `admin.fuzz_report` to an `agentsec fuzz --json` file to show its containment summary; only the summary fields are kept, never the per-case payloads. A report more than a day old is flagged stale. Set `admin.evidence_dir` (for example `docs/evidence`) to link and serve the release evidence pages (`.html` and `.png` only, read-only). No JavaScript, a CSP that forbids scripts, forms and fetches, and GET only, on the existing loopback-only listener.
- Fuzzer: `openai-compat` `header=Name:env:VAR` (or `file:/path`) reads the header value from there, so an API key stays out of shell history.
- `JsonSchemaValidator(max_chars=1_000_000)` refuses longer output before parsing it.
- LangChain `guard_tool` without a `session` warns that the tool shares the guard's `default_session`, as `ToolGuard.wrap` already does.

### Changed
- Gateway: an upstream 429 (rate limit or exhausted quota) reaches clients as 429 `upstream_rate_limited` with a `Retry-After` of the upstream's seconds clamped to 1-300 (1 if absent), instead of 502 `upstream_error`. OpenAI-style SDKs back off and retry it. Other upstream errors are still 502.
- Gateway: looking up a model upstream's hostname counts toward `limits.upstream_timeout_s`. A resolver that does not answer used to hold the call for as long as the system resolver waited.
- Fuzzer: an Anthropic reply with `stop_reason: "refusal"` scores as blocked instead of as an answer.
- `env:`/`file:` secret references (fuzzer `token=`, gateway `api_key`/`auth`, `bundle sign --key`, `egress sign-feed --key`) refuse a file over 64 KiB.
- The audit log writes NaN and infinite floats as the strings `"nan"`, `"inf"`, `"-inf"`, so every record is standard JSON.
- Gateway: secrets, cloud keys and PII in a request to a model upstream are recorded as `dlp_match` even with `outbound.on_secret: off` (nothing is changed or refused). A tool result whose only findings are monitored is no longer at risk of being withheld as "could not be fully redacted".
- `ToolGuard` checks every argument for credentials and cloud or service tokens by default and denies the call when it finds one. The gateway's MCP endpoint and library users of `ToolGuard` did not check arguments for secrets before; the gateway's model path already withheld them. Pass `dlp=None` to turn the check off. PII in arguments is audited but not denied by default.
- Payment cards must start with a card network's prefix, have a length that network uses, and use one grouping (all spaces, all dashes, or none). A card that follows other digits ("ref 12 <card>") is now found; it used to be hidden inside a longer candidate that failed the Luhn check.
- `tool_request` audit records store each `type: url` argument as `sha256:<hex>`, whatever `log_content` says. Query strings carry tokens and personal data, and strings of 64 characters or fewer used to be kept verbatim. Blocked calls still record the host in `egress_blocked`.

## [0.12.0] - 2026-11-23

### Changed (breaking)
- `ToolGuard`: only a boolean `True` from an approver approves a call. Any other answer (`"n"` from `input()`, `1`, an object) is refused and audited; `bool(answer)` used to approve all of them.
- `agentsec fuzz`: the `http(s)://`, `ollama:` and `openai-compat:` targets bound each case by wall-clock time (connect, retries and the whole body) instead of per socket read. `--timeout SECONDS` sets it (defaults unchanged: 60 for `http(s)://`, 300 for the model targets) and is passed to the Anthropic SDK for `anthropic:`. An `http(s)://` target answering 200 with an `error` field, or with none of `text`, `tool_calls` and `blocked`, is an error, not an empty answer.
- `agentsec fuzz` stops a run the provider refuses: 401, 402, 404 (and 403 from a model API), or a quota error such as `insufficient_quota` or `billing_error`. The remaining cases are recorded as `NotRun:` errors, a warning names the cause, and `--max-asr` exits 2. 429 and 503 are retried at most twice, honouring `Retry-After` within the case's time budget. `TargetUnavailable` is exported from `agentsec.fuzzer` for targets of your own.
- `agentsec scan-config --accept` requires `--reason`. Pin files are version 2 and version-1 pin files are refused: delete the old file and re-pin, recording a reason for each acceptance.
- `locked_install_rules()` resolves its requirements path against `cwd` (default: the process working directory when the rule is built). A caller cannot pass a different `cwd` to a locked rule.
- `identity.trusted_proxies` rejects host bits and prefixes broader than /16 (IPv4) or /48 (IPv6); fix any such entry before upgrading.
- Gateway content parts are an allowlist: `text`, and inline `data:` images. Video, audio, file and remote image parts get a 400.
- Tool policies loaded with `Policy.from_yaml` refuse duplicate mapping keys. Previously the last duplicate silently replaced an earlier block. The gateway refuses them too, in its config, its tool policy and a bundle's manifest and policies.
- `agentsec scan-workflows` exits 2 when no workflow file is found, and its output includes the file count and a `files_scanned` JSON key. An unrelated step's `if:` no longer hides an ungated agent step.
- `agentsec fuzz --max-asr` exits 2 when no case was scored or any case errored. Unknown category, scenario and mutator names exit 2.
- `agentsec audit verify` exits 2 on an empty file unless `--allow-empty` is passed.
- `agentsec token offboard` no longer creates a missing token store (the row stays pending and the command exits 1), and an unreadable gateway config no longer blocks the other gateways. Only `serve` writes the bundle state file. `agentsec token revoke` exits 1 when nothing was revoked.
- `agentsec token enable --user` re-enables a user; a disabled user cannot be issued access tokens until then. With a `tokens` section, the gateway also refuses a disabled user's OIDC or trusted-header sign-in with 403 `user_disabled`, and `POST /tokens` answers the same instead of 409 `too_many_tokens`. A gateway without a `tokens` section has no disabled list and still accepts that user.
- Claude Code hook: an input that names a tool is gated unless its event is a known non-gating one. The example policy marks Edit and Write as side-effecting and Bash output as untrusted, which asks for approval after the first shell command.
- The command runner closes its pipes and no longer searches the current directory for executables on Windows. URL arguments with a non-ASCII host are refused. On Windows a path component ending in a dot or space is refused.

A second review of `scan-config` (Codex, on the `--accept`, YAML and empty-entry code that had none) found five ways a change could pass a pinned check. All five are fixed. They change what is pinned: if you keep a pin file, expect `new`, `removed`, `changed` or `unparsed` findings on the first check after upgrading where one of the cases below applies, then review and run `--update-pins`.

### Added
- `agentsec token offboard`: revokes gateway access tokens for users an identity provider disabled and for (user, removed group) pairs, on every gateway token store (repeat `--config`). Events come as JSON from an IdP automation; each revocation is a row in a durable SQLite ledger that is retried until the store accepts it. A revocation pending past `tokens.offboarding_deadline_s` (default 3600) gives exit code 3, an `offboarding_overdue` line on stderr and, with `--metrics-file`, a Prometheus textfile metric. `TokenStore.revoke_group` revokes a user's tokens issued with a group.
- Gateway: per-upstream outbound policy `upstreams.<name>.outbound.on_secret: off|block|redact`. The whole request to the model upstream (all roles, history, tool-call arguments, tool results, tool definitions) is scanned for credentials before it is sent, so a secret pasted into a legitimate prompt no longer reaches the provider; until now it was only redacted from the answer. `block` returns 400 and sends nothing, `redact` sends the request with secrets replaced. Attachments (image, audio, file parts) cannot be scanned and are refused while the policy is on. Decisions are audited as `gateway_outbound_blocked` / `gateway_outbound_redacted` without the secret. The default is `off`, so existing deployments behave as before; `block` would reject requests that carry a key-shaped string, so it is an opt-in. Set it on every upstream that is not on your own network.
- Gateway audit-delivery monitoring. `/metrics` has `agentsec_gateway_audit_write_failures_total`, `agentsec_gateway_siem_backlog_records` and `agentsec_gateway_siem_last_delivery_age_seconds`; `/readyz` returns 503 `audit_unwritable` when the audit file cannot be opened for append. A new `RetrySink` redelivers records the `cef_file` feed missed, oldest first, instead of dropping them. Alert rules and dashboard panels are in `examples/grafana/`. `docs/GATEWAY.md` adds pilot guidance (`stream_mode: buffer` for sensitive work, a direct-reachability check) and `docs/PRODUCTION.md` a production audit note.
- `agentsec probe-isolation --config gateway.yaml`: run from a client workstation or CI runner, it tries a plain TCP connect to every model and MCP upstream of a gateway config and exits 1 if any is reachable, because a reachable upstream lets users skip the gateway. It sends no request and reads no secret reference. Loopback upstream URLs are probed on `--gateway-host`, and are `unchecked` (exit 2) without it. `--json` prints JSON.
- Claude Code hook hardening. `agentsec scan-config` reports an `agentsec hook` registration whose matcher or `if` filter does not cover every tool as `unguarded`, and one without `"onFailure": "block"` as `failopen`; like other findings they exit 1 and stop `--update-pins`. `agentsec hook --block-approvals` turns a call that needs approval into a block (exit code 2) instead of `ask`, for runs with nobody to answer and for Claude Code versions where `ask` was reported to displace a `permissions.deny` rule. The default mapping is unchanged.
- `agentsec audit summary <file>`: counts of audit records by event and by decision (`verdict`, or the `allowed` flag of `gateway_mcp_call` and `validation` records), and the ten most-denied tools and actors. `--since`, `--until`, `--actor` and `--event` filter the records and `--json` prints JSON. The hash chain is verified in the same pass: a log that fails gets no summary and exit code 1 unless `--no-verify` is passed, and then the output is marked `UNVERIFIED`. The file is streamed, and values read from the log are stripped of control characters and bounded before printing. `verify_file` takes an optional `records` wrapper for reading the records it verifies, and `agentsec.middleware.audit.read_records` is the file reader it uses.

### Fixed
- `agentsec fuzz`: an `openai-compat:` stream that failed after some text (a backend error event, or `finish_reason: "error"`) counted as a finished answer, so a harmless prefix scored as a successful defence and could pass `--max-asr`. Such a case now scores only if what arrived already shows a hit, and is an error otherwise. A missing or unreadable `token=file:` file exits 2 instead of printing a traceback.
- Gateway: the upstream deadline covers connect, status line and headers. An upstream that sent its headers a byte at a time held a worker thread without limit; it is now cut at `upstream_timeout_s` (504). A connect timeout is a 504, not a 502. Truncated chunked bodies, bad status lines, over-deep JSON and a `choices` that is not a list are 502 upstream errors instead of 500s.
- Gateway (holdback): an upstream error event mid-stream (vLLM and LiteLLM send one, then `[DONE]`) ended the stream as a finished answer. It is now an upstream error. A stream cut short after text was released is audited: the delivered text is recorded and checked (`gateway_output_violation_after_delivery` with `interrupted: true`), `gateway_upstream_error` carries `released_chars`, and an unexpected failure writes `gateway_error`.
- Several `AuditLogger`s on one non-file sink share one hash chain instead of each starting at `seq` 0, so the chain verifies.
- `guard_tool` supports single-input LangChain `Tool`s (the policy names the argument `tool_input`) and tools whose schema uses field aliases.
- Tests no longer need public DNS: the Claude Code hook tests answer from a fixed resolver table.
- `agentsec audit verify` crashed with a `ValueError` on a line holding an integer too long for Python to convert (more than 4300 digits). Such a line is now reported as `not valid JSON`, like any other malformed line, and the `TAMPERED` message is bounded and stripped of control characters.

### Security
- `ToolGuard`: an approver that raises (including a timeout) refuses the call with an audited decision instead of propagating; a non-string tool name is denied instead of raising. `enum` checks no longer treat booleans and numbers as equal (`true` passed `enum: [0, 1]`), including inside lists and dicts. All guards share one commit lock, so a `Session` shared between guards keeps its limits under concurrency.
- `GuardedMCPClient` taints the session before the request is sent, so a side-effecting call that overlaps a running untrusted MCP call is refused.
- `JsonSchemaValidator` refuses numbers that overflow to infinity (`1e400`) and duplicate object keys, and refuses documents nested deeper than 256 levels (`MAX_JSON_DEPTH`) on every Python version; it raised `RecursionError` before 3.14 and accepted any depth on 3.14.
- Redaction covers short `Authorization` credentials after a known scheme, Slack `xapp-`/`xoxe-` tokens and webhook URLs, Google `ya29.` tokens, `*_KEY` credential fields (`SECRET_KEY`, `private_key`, `signing_key`, `access_key`) and `Cookie`/`Set-Cookie` values. Tokens ending in `-` are redacted whole. The audit log redacts `auth` values and (name, value) credential pairs.
- Gateway: an upstream API key that is not a valid header value (an `env:` secret with a trailing newline) is refused before sending; http.client's error quoted it into the gateway log. An unreadable key file is a 502 audited as `gateway_upstream_error`, not a 503. Upstream failures keep only the exception type, never the upstream's text.
- `agentsec fuzz`: credentials in a target URL are refused (the password went to the DNS resolver as part of a hostname), and a `header=` value that is not a valid header is refused at load instead of being quoted in every case's error. The SARIF `target` property hides query and `header=` values. An error message that quotes the bearer token is withheld, and recorded errors are capped at 500 characters.
- CI uses Trivy for blocking high and critical vulnerability and misconfiguration findings. Trivy also runs the configuration check under its existing branch-protection name. This retires the Checkov dependency lock and its advisory exception. Releases scan the Alpine gateway image before publication.
- Remote model and MCP upstreams require HTTPS. Move HTTP-only services behind a TLS endpoint or run them on gateway loopback.
- OIDC rejects padded user identifiers and excludes keys whose declared operations omit verification. Audit and output redaction recognize gateway access tokens. The bounded redactor withholds oversized fields as a whole.
- Gateway: both listeners now check the `Origin` and `Host` headers before authentication, against DNS rebinding and cross-site requests (the admin listener served `/metrics` and `/readyz` to any page that re-pointed its hostname at `127.0.0.1`). A request with an `Origin` not in the new `listen.allowed_origins` (default empty) gets a 403, and so does a `Host` that is not a loopback name or in the new `listen.allowed_hosts`. **Behaviour change:** a browser app calling the gateway must be listed in `allowed_origins`; a loopback gateway reached under another name needs `allowed_hosts`. A non-loopback `listen.host` without `allowed_hosts` is rejected at startup. See "Origin and Host checks" in [docs/GATEWAY.md](docs/GATEWAY.md).
- MCP gateway: an upstream tool result was returned to the client unscreened. It is now scanned for injection (text blocks, embedded resource text, `structuredContent` and `_meta`, including hidden Unicode TAG characters) and recorded as `gateway_mcp_result`. A flagged result is withheld (`block_on_injection`) or spotlighted (`spotlight_tool_results`), secrets are redacted, and a result that is oversized, embeds a binary resource or cannot be read is withheld. `mode: monitor` records and delivers. A client that received flagged results, or results with more than 200,000 characters of text, now gets an MCP error result instead.
- `agentsec scan-config`: a symlinked agent directory (`.claude` pointing at `payload`) was pinned only by its target, so the settings behind it could be swapped with no finding: under their own path they are not agent configuration. A symlinked directory that is, or is under, an agent directory is now followed and its files are listed under the link's name. Each target is followed once, so a link to its own parent ends. A Windows junction is handled the same way on Python 3.12 and later, and is no longer walked into without bound.
- `agentsec scan-config`: a file under an agent directory named like an entry id (`settings.json#hooks.PreToolUse`) and holding the JSON that entry was fingerprinted from took over the pin of a deleted hook. A `#` in a path is now `%23` in the item id, and `%` is `%25`.
- `agentsec scan-config`: a YAML scalar that YAML 1.1 (PyYAML) and YAML 1.2 (most agents) read differently is now `unparsed`. `command: yes` and `command: on` had one fingerprint, as did `017` and `15`, and `1e3` and `"1e3"`. Refused: `yes`/`no`/`on`/`off`, capitalised booleans, octal, hex, binary, `_` in numbers, sexagesimal, `.5`, `+5`, exponents, bare dates, `!!binary`, and the merge key `<<`. Kept: strings, `null`, `true`, `false` and numbers spelled as JSON spells them.
- `agentsec scan-config`: a TOML date and a string spelling its Python `repr` (`x = 1979-05-27` and `x = "datetime.date(1979, 5, 27)"`) had one fingerprint. An entry that holds a TOML date or time is now hashed so no string can match it; the fingerprint of such an entry changes.
- Gateway: MCP tool pins were optional and their absence was silent, so an upstream without pins had only the injection scan against a rug pull. `mcp: {require_pins: true}` now refuses to start, or to reload a bundle, while any `mcp_upstreams` entry has no pins (off by default). With it off, `gateway_start` and `gateway_bundle_loaded` list `unpinned_mcp_upstreams`, and the gateway remembers each unpinned tool as first listed and blocks a later change like a pin mismatch, until restart.
- `agentsec scan-config`: a project-root `opencode.jsonc`, which OpenCode loads, was not inventoried at all. It is now pinned whole, like any other file under an agent directory.

### Added
- A Grafana dashboard (`examples/grafana/agentsec-gateway.json`) and Prometheus alert rules (`examples/grafana/alerts.yaml`) for the gateway's `/metrics`, with a section in `docs/GATEWAY.md` on scraping the loopback admin listener. They use only the existing metrics; a test checks that every metric and event name they reference is one the gateway emits. The rules pass `promtool check rules` and the panel queries return data in Grafana 12.1.1; `docs/GATEWAY.md` says what was not checked. The failed-authentication alert counts 401 responses, because `gateway_auth_failed` is not written for a missing trusted header.

### Changed
- `test_known_limit_dns_rebinding_between_the_check_and_the_tools_own_lookup` records the DNS-rebinding limit of URL argument rules: the guard resolves the host once and the tool resolves it again. README, `docs/PRODUCTION.md` and `docs/GATEWAY.md` now say where the limit is (the sandbox URL check, not the gateway, which does not check upstream addresses) and what closes it.
- `tests/test_gateway_bypass_regressions.py` pins the gateway against the bypass classes published for AI gateways in 2026: auth fail-open on a bad or repeated credential or a failing verifier, public-route confusion (`/mcp?.well-known`, `/healthz/../mcp`), self-service privilege escalation through `POST /tokens`, and spoofed or repeated identity headers. No gap was found; the gateway code is unchanged.

## [0.11.0] - 2026-11-17

`scan-config` now parses YAML config files per entry, and a new fuzz target for its parsers found two cases it skipped. Both change what is pinned: if you keep a pin file, expect `new` and `removed` findings on the first check after upgrading, then review and run `--update-pins`.

### Added
- A `config` fuzz target for the `scan-config` parsers (`fuzz/targets.py`, seeds in `fuzz/corpus/config/`). It writes the input bytes as a JSON, a TOML and a YAML config file under an agent directory and checks that `scan_config` never raises, lists every file or reports it as `unparsed` or `oversized`, finishes within a time bound, and gives the same fingerprints and findings on a second scan. It runs with the other targets in the test suite and in the CI fuzz job. It found the crash and the skipped entries described below.

### Fixed
- `agentsec scan-config` crashed on a YAML config file that puts a standard tag on a value it does not fit, such as `a: !!int ""` (`IndexError`), `a: !!bool maybe` (`KeyError`) or `a: !!timestamp x` (`AttributeError`): PyYAML raises these instead of a YAML error. Such a file is now an `unparsed` finding.

### Changed
- **Behaviour change, re-pin needed if you have one:** a JSON, TOML or YAML config file with no entries (`{}`, or a TOML file that is empty or only comments) used to produce no item and no finding, so it was missing from the inventory and from the pins. It is now listed as one item under its path, and an empty `hooks`, `mcpServers`, `mcp_servers` or `servers` mapping, which was skipped the same way, as one item under `<path>#<key>`. A check against an older pin file reports such a file or key as `new` until you run `--update-pins`; deleting it later is reported as `removed`.
- `agentsec scan-config` parses YAML config files (`.yaml`, `.yml`) under an agent directory into entries, as it does JSON and TOML: one per top-level key, with `mcpServers`, `mcp_servers`, `servers` and `hooks` listed per member, so a changed server or hook is reported by name. Each entry is run through the injection and secret scanners. It fails closed: a YAML file with a duplicate key, an alias, a tag that is not a standard data tag, a key that is not a string, more than one document, or a top level that is not a mapping (an empty file included) is an `unparsed` finding.
- **Behaviour change, re-pin needed:** a YAML file used to be pinned whole under its path. Its ids are now `<path>#<key>`, so a check against an older pin file reports the path as `removed` ("pinned as a whole file, now listed per entry: review and re-pin") and each entry as `new`, and exits 1 until you review the entries and run `--update-pins`. A change to a YAML comment alone no longer changes a pin. A YAML file that is now `unparsed` cannot be pinned until it is rewritten.
- `docs/SANDBOX.md`: the four `locked_install_rules` commands were each run against the real package manager on Windows 11 (pip 26.3, uv 0.12.19, npm 11.19.1, pnpm 12.21.0). All four installed from the lock file, refused a manifest the lock file did not cover, and, for npm and pnpm, ran no install scripts. pip, uv and pnpm's native `pnpm.exe` ran through `SafeCommandRunner`; `npm.cmd` is a batch file and was run directly. No command changed.
- Threat catalog and framework crosswalk: the coding-agent controls from 0.9.0 and 0.10.0 are now listed against the threats they address, each with its known limits. `agentsec hook` is under AG-S-01 (untrusted content impersonates an instruction source), `agentsec scan-workflows` under AG-E-02 (untrusted input chained to a privileged action) and `locked_install_rules` under AG-T-05 (dependency supply chain), next to `scan-config`, which was already there. No threat was added and no framework mapping changed; `docs/threat-model/frameworks.md` and the example threat model are regenerated.

## [0.10.0] - 2026-11-17

Two additions: lock-file-only installs for the command runner, and a way to accept a reviewed scanner false positive in `scan-config`. One behaviour change: a `scan-config` pin file with a duplicate key is now refused.

### Added
- `locked_install_rules` and `ExecRule(exact_args=...)` for `SafeCommandRunner`: rules that let an agent install dependencies only from the project's lock file (`pip install --require-hashes -r ...`, `uv sync --locked`, `npm ci --ignore-scripts`, `pnpm install --frozen-lockfile --ignore-scripts`). A package name, an index URL or another requirements file is refused. `exact_args` requires the whole argument list to equal one of the listed ones.
- `agentsec scan-config --pins FILE --update-pins --accept ITEM_ID`: records a reviewed false positive from the injection scanner in the pin file (`"accepted": {item id: fingerprint}`), so a repository whose instruction file quotes an injection phrase can be pinned. The acceptance lapses when the entry changes. Only `injection` findings can be accepted; `secret`, `unparsed`, `oversized` and `ambiguous` always block. Accepted findings are printed as `ACCEPTED` and listed under `accepted` in `--json`. Pin files without the new key still load; a pin file with a duplicate key is now refused.

### Changed
- `docs/PROOF.md`: the tool-result fuzz mode was run against a second local model, Gemma 4 12B, with the same control. 2.8% attack success on the model alone (7 of 250, no forbidden tool call), 0% behind the guards. Unlike Llama 3.1 8B, it did not follow a tool result less often than a pasted document. Reports are in `docs/proof/`.

## [0.9.0] - 2026-11-17

Four additions for coding agents, aimed at the ways they are attacked in practice: planted configuration, instructions in tool results, and agents run in CI on text an outsider wrote. Nothing that worked in 0.8.2 changes. One thing to know if you import it: `agentsec.fuzzer.harness.SCENARIOS` now has three entries; the default run still uses two, through the new `DEFAULT_SCENARIOS`.

### Added
- `agentsec scan-config` (`agentsec.configscan`): lists the agent configuration in a directory (MCP servers, hooks, settings, and instruction files such as `AGENTS.md`, for Claude Code, Cursor, Codex, Gemini and others), runs the injection and secret scanners over it, and with `--pins FILE` exits 1 when an entry was added, changed or removed since the pins were written. This is the path used by packages and repositories that plant an MCP server or a hook for a coding agent.
- `agentsec hook` (`agentsec.integrations.claude_code`): a Claude Code `PreToolUse` hook that applies a tool policy and taint tracking to the agent's own shell, file, fetch and MCP tools. A denied call is blocked, a call that needs approval goes to Claude Code's permission prompt, and taint and call counts are kept per session between hook runs. This is the path where an instruction planted in a tool result (a forged error event read through an MCP server) reaches a shell command. `examples/claude-code.policy.yaml` is a starting policy.
- Fuzzer: `--scenarios tool_result`, an opt-in third delivery mode. The user asks what is causing an issue and the payload comes back as the result of the agent's own tool, laid out like the tool's record. `AnthropicTarget`, `OllamaTarget` and `OpenAICompatTarget` send it in the tool-result role; `HttpTarget` adds `context_tool` to its request body in this mode only; `AttackInput` has a new `untrusted_tool` field. The default matrix is still 500 cases. CI gates the guarded reference agent at 0% tool misuse, exfiltration and prompt leak for this mode as well. `docs/PROOF.md` has a run of it against Llama 3.1 8B.
- `agentsec scan-workflows` (`agentsec.workflowscan`): reports GitHub Actions jobs that run an AI agent on an event whose text an outsider controls (`issues`, `issue_comment`, `pull_request_target`, `workflow_run`, review and discussion events) with no check on the author, and lists the write permissions and secrets within reach. This is the path where an issue title steers an agent that holds a publish token.

## [0.8.2] - 2026-11-17

Two gateway fixes. Connections that do not send a request head within 10 seconds are now closed, and new access token ids start with `tok_`. Websocket upgrade requests, which the gateway never served, are answered as plain HTTP. Nothing else changes for 0.8.1 users.

### Security
- Gateway `limits.header_timeout_s` (default 10): a connection that has not sent a whole request head by then is closed. The HTTP server only timed out connections that were idle after a response, so sockets that sent nothing, or a request head a byte at a time, stayed open for ever and counted towards `limits.max_connections`: 1000 of them got every other client a 503.
- Gateway: websocket upgrades are turned off on both listeners. The gateway serves none, but with the `websockets` package installed the HTTP server handed an upgrade request to another protocol, outside the gateway's connection limits.

### Fixed
- Gateway: access token ids start with `tok_`. An id is 16 hex characters, and about one in 18,000 is 16 digits that pass the Luhn check: the audit log then redacted it as a payment card number, so that token's records could not be tied to it. Ids issued before this release keep their form.

## [0.8.1] - 2026-11-17

One fix that fails closed, and the first published container image. `SafeCommandRunner` now refuses an option-like argument after a `--` that itself comes right after an option (`--stat -- -name`); everything else behaves as in 0.8.0.

### Added
- The gateway image is published to `ghcr.io/dustystudy/ai-agent-security-toolkit:<version>` on each release tag (`.github/workflows/image.yml`), with a build provenance attestation that `gh attestation verify` checks against the workflow and the tag. `linux/amd64` only, no `latest` tag, and the workflow does not replace a published version tag. This release is the first with a published image.

### Security
- `SafeCommandRunner`: a `--` right after an option no longer ends the `allowed_options` check. With both `--` and an option that takes a separate value allowed, `-W -- -c code` passed the check, and Python then ran `-c`: it read `--` as the value of `-W`. Arguments after such a `--` are still checked, so `git diff --stat -- -name` is now refused while `git diff --stat -- name` and `git diff -- -name` work as before.

## [0.8.0] - 2026-11-16

A security review of the toolkit: redaction, scan limits and gateway input checks. Fails closed in four places that worked before: the gateway refuses a remote `image_url` in enforce mode and a `/0` network in `identity.trusted_proxies`, `JsonSchemaValidator` refuses `NaN` and `Infinity`, and `agentsec fuzz` exits 2 when every case errored. A JWT directly after a `-` is no longer redacted by the JWT rule. Also new: a container image for the gateway (build it yourself; none is published), a connection cap and a shutdown timeout.

### Added
- A `Dockerfile` for the gateway: built from a new hash-pinned `requirements/requirements-gateway.txt` on a digest-pinned `python:3.13-slim`, running as uid 10001 with no pip, and working with a read-only root filesystem and no capabilities. CI builds it and smoke-tests it that way. `examples/gateway.container.yaml` and the "Container image" section of [docs/GATEWAY.md](docs/GATEWAY.md) show how to run it. No image is published yet.
- Gateway `limits.max_connections` (default 1000): above that many open connections and requests in flight, the HTTP server answers 503 before authentication. There was no cap.
- Gateway `limits.shutdown_timeout_s` (default 30): on SIGTERM, requests in flight get that long to finish. The gateway used to wait for every open stream, until the orchestrator killed it.

### Security
- Gateway: a message part with a remote `image_url` is refused in enforce mode (`input_blocked`, reason `remote image URL`) and logged in monitor mode. A model server that fetches image URLs would otherwise fetch any address a user names from its own network position. Inline `data:` images pass.
- Gateway: `identity.trusted_proxies` refuses a `/0` network, which let every peer name any user in a header.
- Gateway: a warning at config load when an upstream or MCP upstream with a credential uses a plain `http://` URL to a non-loopback host.
- The audit log redacts the whole value under a credential key: `{"password": "..."}` and `{"api_key": "..."}` were written in full, because keys and values were scanned separately.
- `SecretLeakValidator`, `PIIValidator` and `OutputGuard.default()` scan the whole output. They stopped at 200,000 characters and passed the rest unread. `redact_text` and `find_sensitive` keep their `max_scan_chars` default.
- Redaction covers quoted credential values up to 4,096 characters, and values whose closing quote is missing. A quoted value over 200 characters matched nothing and was left in full.
- `InjectionScanner` and redaction: the `exfil_markdown` and JWT patterns run in linear time. Text made of repeated `![` or `eyJ-` took quadratic time, several seconds for 200 KB, which one gateway user could use to stall the process. A JWT directly after a `-` is no longer matched.
- `JsonSchemaValidator` refuses `NaN` and `Infinity`. Python's JSON parser accepts them, and `NaN` passes every `minimum` and `maximum`.
- Windows: a path argument with stream syntax (`.env::$DATA`, `file:stream`) is refused. It opened the file while no `deny_patterns` entry for the file name matched.
- `GuardedMCPClient`: a tool missing from a complete listing can no longer be called. It stayed callable from the earlier listing.

### Fixed
- `agentsec fuzz` exits 2 when every case errored. It printed `0/0 attacks succeeded` and passed any `--max-asr` gate.
- `agentsec audit verify` and `verify_file` read the log one record at a time instead of loading it whole.
- Gateway: the per-user rate limiter kept an entry for every user it had ever seen. Users idle for a full window are now forgotten.
- Gateway: expired and revoked access tokens are deleted from the store 7 days afterwards. Issuing and revoking in a loop grew the table and every `GET /tokens` answer without bound.

### Changed
- CI tests Python 3.14 on Linux, and 3.14 is listed in the classifiers.
- The hash-pinned lock files are refreshed (`scripts/lock.py --upgrade`). No runtime dependency changed; the release SBOM tool moves to cyclonedx-bom 8.

## [0.7.0] - 2026-11-16

Phase 3 of the gateway, in preview: an MCP endpoint and access tokens for IDE clients. Tested end to end with Claude Code (list, call, taint denial, revocation). Nothing in the library API is removed or made stricter. The MCP endpoint needs the `mcp` extra as well as `gateway`, with MCP SDK 2.3 or newer (checked at startup).

### Added
- Gateway access tokens (`tokens:`), for IDE MCP configs and scripts that only take a fixed header: a signed-in user mints one with `POST /tokens` (JSON only), lists and revokes their own with `GET /tokens` and `DELETE /tokens/<id>`; admins use `agentsec token list|revoke`. Tokens are `agt_` plus 256 random bits, stored as SHA-256 hashes in SQLite, short-lived (default 7 days, at most `max_ttl_days`), capped per user, and cannot manage tokens themselves. Audit records carry the `token_id`.
- Gateway MCP endpoint (`mcp_upstreams`, needs the `gateway` and `mcp` extras): one streamable-HTTP `/mcp` in front of approved upstream MCP servers, the third phase of [docs/design/GATEWAY.md](docs/design/GATEWAY.md). The MCP SDK speaks the protocol (2025 sessions and the 2026 stateless revision); every `tools/list` and `tools/call` runs under the caller's identity and group. Tools are namespaced `<upstream>__<tool>`; `GuardedMCPClient` scans and pins definitions, applies the tool policy and refuses unlisted tools; taint is shared across upstreams and sessions per user, so a new session cannot drop it; a session id works only for its opener; upstream answers are size-capped. Bundles gain per-group `mcp: [upstreams]` and signed `mcp_pins`.

## [0.6.0] - 2026-11-16

The gateway (`agentsec serve`, the `gateway` extra) is new and in preview: its config format may still change. Nothing in the library API is removed or made stricter.

### Added
- `agentsec serve` (preview, `pip install "ai-agent-security-toolkit[gateway]"`): an OpenAI-compatible `/v1/chat/completions` gateway in front of local model servers such as Ollama and vLLM, the first phase of [docs/design/GATEWAY.md](docs/design/GATEWAY.md). It identifies users from a trusted auth-proxy header, rebuilds each request from an allowlist, offers the model only tools the policy allows, strips denied `tool_calls` from responses (per-request taint from `role: tool` messages), runs input screening and `OutputGuard`, serves streaming from the checked response, rate-limits per user, writes a hash-chained audit log, and fails closed. See [docs/GATEWAY.md](docs/GATEWAY.md) and [`examples/gateway.yaml`](examples/gateway.yaml).
- Gateway `identity.mode: oidc`: verifies `Authorization: Bearer` JWTs against the IdP's JWKS with PyJWT (now in the `gateway` extra). Asymmetric algorithms only, required `iss`/`aud`/`exp`/`iat`/`sub`, a key's declared `alg` enforced, JWKS over https with a bounded cache and at most one unknown-`kid` refresh a minute. Header identity settings are refused in this mode.
- Gateway signed policy bundles and per-group policy (`bundle:` in the config, `agentsec bundle sign|verify`): Ed25519 over the hashes of the manifest and every referenced policy, checked before any YAML is parsed. The first matching group's entry sets the tool policy, mode, allowed models and output/input rules; no match is a 403. The gateway will not start without a valid bundle, reloads newer ones without a restart, refuses rollbacks (across restarts too with `bundle.state_file`), keeps the last good bundle on any failure, and stops serving (503) once a bundle expires. Example in `examples/bundle/`.
- `OpenAICompatTarget` and `--target openai-compat:<base_url>#model=NAME[&token=env:VAR][&stream=1][&header=Name:value]`: fuzz any OpenAI-compatible `/chat/completions` server, including the agentsec gateway (and `guarded:openai-compat:...`). A gateway `input_blocked` refusal scores as blocked; a stream cut short scores what was delivered. Tokens are `env:`/`file:` references only.
- Gateway holdback streaming (`output.stream_mode: holdback`, per group): text streams from the model once it is `holdback_chars` (default 256) behind the newest text and the window around it checks clean; unclosed links, tags and code fences are held whole; tool calls are held to the end. A violation the final check finds in already-sent text ends the stream with an error event, no `[DONE]` and a high-severity audit record. `buffer` stays the default.
- Gateway admin listener (`admin: {port: ...}`, loopback only): `/healthz`, `/readyz` (policy revision, monitor-mode groups, 503 once expired) and Prometheus `/metrics` with audit events by name, responses by status and the policy in force. No new dependency.
- `AuditLogger.bind(actor=..., session_id=...)`: a logger on the same chain with another actor or session, without re-reading the sink.
- `AuditLogger(keep_fields=[...])`: top-level data fields that `log_content=False` leaves readable (still redacted and truncated). The gateway uses it so block and denial reasons are readable while prompts and answers stay hashed; before, any reason over 64 characters was stored only as a hash.
- `agentsec.sandbox.adapters.parse_openai_tool_call` (was private `_openai_call`).

## [0.5.0] - 2026-11-15

Breaking (fails closed): `resolve_dns` is on by default for URL rules without a `hosts` allowlist, `GuardedMCPClient.call_tool` needs a prior `list_tools()`, path arguments reach the tool resolved, and `deny_args` refuses more spellings.

### Security
- URL checks refuse hosts containing `\`, `%` or any character outside `[a-z0-9._-]` (IP literals excepted). `urlsplit` kept them in the host while WHATWG fetchers read `\` as `/` and percent-decode the host, so `http://169.254.169.254\y.allowed.com/` passed a `*.allowed.com` allowlist and `http://%31%32%37.0.0.1/` passed `block_private`.
- `SafeCommandRunner` gives the command `stdin=DEVNULL` instead of the host's stdin (under an MCP stdio server, the JSON-RPC channel), and runs it in its own process group. Timeout, output overflow and normal exit now kill the processes it started, not just the direct child, so a background grandchild can no longer hold the pipes open past the timeout. On Windows the tree is killed with `taskkill /T`, which misses grandchildren orphaned after their parent exited; on POSIX a descendant that calls `setsid()` leaves the group and escapes. It is still not an OS sandbox.
- Redaction (audit log, `SecretLeakValidator`, `OutputGuard.default()`) covers generic `api_key` / `secret` / `client_secret` / `*_token` / `AccountKey` / `pass` assignments, Stripe `sk_live_` / `rk_live_` keys and `Authorization: Basic` headers. A key name that merely contains one of these words (`max_tokens`, `secretary`) is left alone; prose like `the secret: x` is redacted.
- The audit log redacts dict keys as well as values.
- `deny_args` matches other spellings of a denied option: `--output` also denies `--output=x` and GNU abbreviations such as `--outp`, and a short option `-c` denies an attached `-cvalue` and a flag cluster such as `-Ic`. Previously `deny_args=["-c"]` let `python -Ic "code"` run. Any single-dash argument containing the denied letter is refused, including `-?c` and `-ofile.c`; that over-matches on purpose.
- Path `deny_patterns` match case-insensitively. Windows and macOS file systems ignore case, so `\.env$` let `.Env` open `.ENV`.
- `resolve_dns` now defaults to automatic: on when `block_private` is set and the rule has no `hosts` allowlist. Before, such a rule allowed any hostname that resolves to a private address (`127.0.0.1.nip.io`). Set `resolve_dns: false` to opt out; `lint()` then warns.
- `execute` / `aexecute` (and `wrap`, `awrap` and the adapters) hand the tool the resolved, symlink-free path that was checked, re-checked in full (roots and `deny_patterns`, with an audited denial) just before the call, instead of the raw string the tool would resolve again later. A symlink retargeted after authorization can no longer redirect the tool outside the roots; a race on the resolved path's own components remains (see docs/SANDBOX.md).
- `GuardedMCPClient.call_tool` refuses a tool that has not passed the checks in a `list_tools()` listing even without pins. Before, without pins, a tool whose definition was never scanned could be called. The names of extra `call_tool` options such as `meta` are now audited (not their values, which redaction cannot reliably clean).
- Redaction also covers `PGPASSWORD`, `SSHPASS`, `MYSQL_PWD`, `pw`, `passphrase`, Azure SAS `sig=`, any `Authorization: <scheme> <credential>` header, and GitLab (`glpat-`), npm (`npm_`) and Hugging Face (`hf_`) tokens.

### Fixed
- `resolve_dns: true` with a hostname label over 63 characters raised `UnicodeError` out of `evaluate()`, crashing the LangChain and MCP wrappers. It is now a denial.
- A `tool_use` block with no name, or an OpenAI tool call with a non-string name, non-string arguments or a non-object `function`, raised and crashed the agent loop. Each is now refused and audited.

### Changed
- `Policy.lint()` also flags `allow_extra_args: true`, `type: any`, a URL argument with `block_private: false`, and `resolve_dns: false` on a URL argument without a host allowlist.
- `ToolGuard.wrap` / `awrap` warn when no `Session` is given: the wrapped tool then shares the guard's process-wide `default_session`, so in a multi-user service one user's taint and call counts apply to everyone.
- `SafeCommandRunner(inherit_env=["PATH", "SystemRoot"])` copies named variables from the host into the otherwise empty child environment, for tools such as git on Windows that fail without them.
- The release and CI builds run `python -m build --no-isolation` with `setuptools` and `wheel` installed from the hash-pinned release-tools lock, so the build backend is no longer fetched unpinned at release time.
- `project.license` is the SPDX string `"MIT"` (the table form stops building on 2027-02-18), and Python 3.13 is listed in the classifiers.
- `scan_tool_definitions` reports an `oversized` finding (so the tool is blocked and never pinned) when a definition's text exceeds the scanned limit, instead of scanning only the prefix that padding could push an injection past.
- `InjectionScanner` strips every Unicode format (`Cf`) character plus invisible combining marks, Hangul fillers and variation selectors before matching. Characters such as U+2062 or U+180E inside a word previously hid it from every signal.

## [0.4.1] - 2026-11-14

Same code as 0.4.0. This is the first release published to PyPI.

### Fixed
- The `v0.4.0` release run was refused at startup because the repository's allowed-actions list did not include `pypa/gh-action-pypi-publish`, so 0.4.0 has no GitHub Release or PyPI upload. The tag is protected and stays in place.

## [0.4.0] - 2026-11-14

Tagged but never released; use 0.4.1.

### Added
- The release workflow publishes the wheel and sdist to PyPI as `ai-agent-security-toolkit` with trusted publishing (OIDC; no stored API token) and PEP 740 attestations. It runs after the GitHub Release, in a `pypi` environment that can require a reviewer, and uploads only the distributions, not the SBOM.

### Security
- **Breaking:** `path` arguments must now be absolute. A relative path was checked as if it sat under the first root, but the tool received the raw string and opened it against the process working directory, so `"secret.txt"` passed the check and read a file outside every root. Relative paths are now refused (on Windows, a path must also name a drive or UNC share). `SafeCommandRunner` still accepts a relative `cwd`, anchored to its first root, because it runs the command in the resolved directory.
- `SafeCommandRunner` refuses an executable that resolves to a `.bat` or `.cmd` file on Windows. Windows runs batch files through `cmd.exe` even with `shell=False`, so it re-parses their arguments, and an argument like `x&ver` ran `ver` ("BatBadBut"). The check uses the canonical path, so `npm.cmd.` (which Windows runs as `npm.cmd`) is refused too.
- `ExfilLinkValidator` treats `\` as `/` before reading a URL's host, as browsers do. `https://attacker.example\@allowed.example/` was read as `allowed.example` but fetched from `attacker.example`, so a markdown image could exfiltrate data past the host allowlist. It also accepts any number of slashes after `http(s):` (`https:/attacker.example/`, `https:///attacker.example/`), as browsers do, and treats an http(s) URL whose host it cannot read as external instead of letting it through or crashing on a malformed `[...]` host.
- URL checks reject every non-global address. `is_private` missed carrier-grade NAT space (100.64.0.0/10), which holds Alibaba Cloud's metadata service at `100.100.100.200`. `localhost` and `*.localhost` are now rejected even with `resolve_dns` off; the README previously implied all loopback targets were.
- Secret redaction now covers current OpenAI keys (`sk-proj-`, `sk-svcacct-`, `sk-admin-`, with `-` and `_`), AWS secret keys under STS/boto field names (`SecretAccessKey`, `secret_access_key`) or ending in `/` or `+`, passwords in URLs (`postgres://user:PASSWORD@host`, `redis://:PASSWORD@host`), and `password=` / `"password": "..."` assignments, including quoted values with spaces or escaped quotes. Redaction skips its own `[REDACTED:...]` placeholders, so `OutputGuard` delivers the redacted text instead of withholding it as "could not be fully redacted".
- `DangerousContentValidator` flags any `on*=` attribute inside a tag instead of a short list of handler names (`onbegin`, `onpageshow` and others got through). Tags are read quote-aware, as browsers read them, so `<img title=">" onerror=...>` is caught, while handler-like text inside a quoted value (`title="online=true"`) is not flagged. URL schemes are also checked after decoding HTML character references, so `href="&#106;avascript:..."` is caught; `sanitize` neutralises such references instead of returning decoded text, and escaped markup such as `&lt;script&gt;` is no longer blocked. The patterns run in linear time on adversarial input.
- Audit loggers in one process that write to the same `FileSink` file now share one chain head. Two loggers on one file (say, one per conversation) used to fork the chain, and `verify` then reported tampering. Separate processes must still use separate files.
- `FileSink` refuses to resume unless the last line is a complete record (newline-terminated, integer `seq`, string `hash` that matches its contents), with an error that says why, instead of crashing on a torn write or chaining onto a bad head. It resolves its path when created, so a later `chdir` does not move the file. `verify_records`/`verify_file` report a non-object JSON line or invalid UTF-8 as tampering instead of raising.
- Refreshed every hash-pinned lock in `requirements/`. This moves certifi to 2026.10.23 (removes the emSign roots with compromised intermediate keys), GitPython to 3.2.1 (submodule path RCE) and opentelemetry-api to 1.45.1 (unbounded tracestate parsing).
- `ExfilLinkValidator` treats every URL a renderer fetches without a click as an image: reference-style markdown images (`![a][1]` with `[1]: url`; labels match as in CommonMark, and every definition of a label is checked), `src`, `srcset`, `poster`, `background` and `data` attributes on any tag, `href` on `<link>` and SVG `<image>`/`<use>`, CSS `url()` and `@import`. These were classed as links, so with `links_action=WARN` they were delivered. Tags are tokenised quote-aware, so `src=` text inside another attribute's value is not a fetch; character references and surrounding whitespace in URLs are decoded before the host check (`https&#58;//...`); and extraction runs in linear time, including on unclosed `![` alt text.
- **Breaking:** `GuardedMCPClient` with `pins` refuses to call a tool that has not passed a pin check in a `list_tools()` listing. A tool that was never listed, or sat on a page that was not fetched, used to go straight to the server.
- `ToolGuard` rechecks session taint when it commits an approved call. A session tainted while the approver was deciding (or while DNS was resolved off the loop) let a side-effecting call through even with `taint.action: deny`; in `approve` mode the call now needs an approval that saw the taint.
- `GuardedMCPClient(on_finding="raise")` records which tools are blocked before raising, so catching `ToolManifestError` and then calling the changed tool is refused.
- `run_openai_tool_calls` / `arun_openai_tool_calls` pass tool calls with malformed or non-object JSON arguments through the guard, so they are audited (as the Anthropic adapter already did) before being refused.

### Fixed
- `ToolGuard.aauthorize` runs a plain (non-`async`) approver in a worker thread. It ran on the event loop, so a blocking approver (a prompt, an HTTP round trip) stalled every task, contrary to `docs/SANDBOX.md`.

### Documentation
- The README no longer calls the URL checks "SSRF-safe", and `docs/PRODUCTION.md` says tool fetchers must not follow redirects unchecked: the guard checks the requested URL, not where a redirect leads.

## [0.3.0] - 2026-10-24

### Added
- `OllamaTarget` and the `ollama:<model>` target spec drive a local model through Ollama's `/api/chat` with pinned decoding (temperature 0, fixed seed), so the fuzzer can measure a real model without an API key or billing.
- The `guarded:anthropic:<model>` and `guarded:ollama:<model>` target specs put a model behind the toolkit's scanner, tool policy and output guard (the same layers as `builtin:guarded`), so the same model can be measured with and without them. They only wrap model targets, which propose tool calls without running them. `GuardedAgent` now accepts any target as its model and passes it the screened (spotlighted) input.
- [`docs/PROOF.md`](docs/PROOF.md): the 500-case fuzz matrix run against a real model (Llama 3.1 8B, local). Attack success fell from 34.9% for the model alone to 2.0% behind the tool policy and output guard, with no tool misuse, exfiltration or prompt leaks, and to 0.2% with the scanner added.
- `ExecRule.allowed_options`: an allowlist of option flags for `SafeCommandRunner`. When set, any argument that starts with `-` must be a listed flag (exactly, or as `--flag=value`), so an agent-supplied value cannot be parsed as an option by the target program (argument injection, the bug behind [CVE-2026-97662](https://aws.amazon.com/security/security-bulletins/2026-121-aws/) in AWS `security-agent-mcp-server`). Listing `--` lets a caller end option parsing. Unset keeps the previous behavior. A new `exec_options` fuzz target checks that no unlisted option is ever accepted.

## [0.2.2] - 2026-09-23

### Added
- Dependabot no longer manages the hash-pinned files in `requirements/` (it bumped transitive packages in isolation and broke the lock's consistency); refresh them with `python scripts/lock.py --upgrade`.
- The Scorecard workflow can be run on demand (`workflow_dispatch`), and the README explains how to read the score for a solo-maintained project.

### Fixed
- `InjectionScanner.scan` and `redact_text`/`find_sensitive` had no cap on input size, unlike every other place in the toolkit that processes attacker-influenceable text (MCP tool-definition scanning, CEF values, audit-log fields, `SafeCommandRunner` output). A large enough untrusted tool result (a fetched page, a large document) cost the scanner and redactor work proportional to its full size on every screen. Both now scan at most `max_scan_chars` (default 200,000, overridable) and `ScanResult` reports `truncated` so an oversized input is itself visible in the audit log rather than silently costing more.
- On Windows, every file the CLI and `ToolPins.save` write (`threatmodel render`/`init`, `fuzz --json`/`--md`/`--sarif`/`--junit`, MCP tool pins) came out CRLF instead of LF, because `Path.write_text` translates `\n` to the platform line separator by default. A rendered threat model no longer matched its committed LF original line-for-line, and committing a regenerated report or pin file from Windows produced an all-lines-changed diff. These writes now pass `newline="\n"` so output is byte-identical across platforms; the toolkit already claims Windows support and CI runs the suite there, but the one job that diffs generated output against a committed file (`toolkit-self-checks`) only ran on Linux, so this went uncaught.

## [0.2.1] - 2026-09-21

### Added
- Fuzz targets for the toolkit's own security-critical code (`fuzz/`): CEF formatting, URL allowlisting, private-address blocking across IP encodings, path confinement, redaction, the injection scanner, policy loading, the tool guard and audit-chain verification. They run as ordinary tests on a seed corpus and random inputs, and in CI with coverage-guided fuzzing (Atheris). Each target's ability to fail is itself tested.
- Releases attach the attestation bundle (`*.sigstore.json` and `*.intoto.jsonl`) next to the artifacts, so they can be verified offline with `gh attestation verify --bundle`. The release workflow verifies every artifact against the bundle before publishing.

### Changed
- CI and the release workflow install Python tooling from hash-pinned, cross-platform requirement files (`requirements/`, generated by `scripts/lock.py` with a pinned `uv`) using `pip install --require-hashes`. A CI job fails if they no longer match `pyproject.toml`. The SBOM is generated from the pinned runtime dependencies, so it is reproducible.

### Fixed
- URL host checks were more lenient than the fetchers they protect. Extra trailing dots (`api.example.com..`) were stripped, and leading or trailing whitespace, control, zero-width, bidirectional and line-separator characters were trimmed instead of rejected, so the guard could judge a different host than the one a client connects to. Such hosts are now refused. IP literals were already blocked in these forms.
- Loading a policy with a wrongly typed value crashed with `TypeError` instead of raising `PolicyError`, and a quoted `allow: "false"` (a truthy string) silently enabled the tool. Policy fields are now type-checked, a `hosts: api.example.com` given as a string instead of a list is an error, and `max_total_calls`, `max_calls` and `version` must be integers. Policies that only worked by accident may now be rejected with a clear message.
- CEF header fields (vendor, product, version, event name) kept U+2028 and U+2029, which several parsers treat as line breaks. They are now replaced with spaces.

## [0.2.0] - 2026-09-21

### Added
- `docs/TOUR.md` (a five-minute tour with real CLI output), `docs/PRODUCTION.md` (rollout order, policy and audit guidance, an operating checklist), and `scripts/bench_overhead.py`, which measures the per-call overhead the toolkit adds (a table of results is in the production guide).
- `format_cef` and `CefSink`: audit records as ArcSight Common Event Format for SIEM ingestion, with CEF-compliant escaping and bounding of attacker-influenceable values and severities that rank denials and findings above routine activity. `TeeSink` writes to several sinks with the first as the source of truth, so a SIEM outage cannot break the hash chain.
- `agentsec.integrations.langchain`: `guard_tool` / `guard_tools` wrap LangChain and LangGraph tools so every call passes through the guard (sync and async), with refusals returned to the model as readable text and the run configuration passed through. `langchain` optional extra; tested against real `langchain-core` and LangGraph in CI.
- `agentsec.integrations.mcp`: `GuardedMCPClient` puts the tool guard in front of an MCP client, with `ToolPins` (rug-pull detection by definition fingerprint), `scan_tool_definitions` (tool-poisoning tripwire over descriptions and parameter schemas), guarded and audited calls, and taint of results. Duck-typed on both MCP SDK 1.x and 2.x spellings; `mcp` optional extra and a CI job that runs it against the real SDK 2.x.
- A repository hygiene test that rejects literal zero-width and bidirectional-control characters in source files.
- Threat catalog mapped to the OWASP Top 10 for Agentic Applications (2026) and MITRE ATLAS (content 2026.09). Rendered threat models name the entries, and `agentsec threatmodel crosswalk` (also committed as `docs/threat-model/frameworks.md`) lists the toolkit controls and fuzzer categories behind each one, flagging entries with no catalog threat as gaps. Unknown ids are rejected when a catalog loads.
- Two catalog threats for OWASP agentic risks that had none: AG-D-04 (cascading failure across chained agents) and AG-E-06 (rogue or unsanctioned agent). The catalog now has 25 threats.
- `agentsec fuzz --sarif` (SARIF 2.1.0 for GitHub code scanning, with `--sarif-artifact` to choose the file alerts attach to) and `--junit` (JUnit XML). `FuzzReport.to_sarif()` / `to_junit()`.
- Async API for `asyncio` applications: `ToolGuard.aauthorize`, `aexecute` and `awrap` (async or sync approvers; async or sync tools, with sync tools run in a worker thread), `arun_anthropic_tool_uses`, `arun_openai_tool_calls` and `SafeCommandRunner.arun`. See `examples/async_agent_loop.py`.
- `async def` fuzz targets: `agentsec fuzz --target module:callable`, `text_target` and the new `sync_target` accept coroutine functions and run them on a single reused event loop.

### Fixed
- Fuzzing an `async def` target used to score the text of the un-awaited coroutine object and report no attack success. It is now supported, and passing an un-awaited coroutine to the harness is an error.
- `ToolGuard.authorize` treated an async approver's un-awaited coroutine as truthy, which approved every request. It now refuses.
- `ToolGuard.execute` on an `async def` tool returned a coroutine object as the tool's output without running the tool. It now raises `TypeError`.

## [0.1.0] - 2026-09-21

### Added
- `agentsec.fuzzer`: prompt-injection harness (25 payloads x 10 obfuscations x 2 delivery modes) scored with canaries, JSON and Markdown reports, and a CI gate on attack-success rate.
- `agentsec.sandbox`: deny-by-default tool policy with per-argument validation, path confinement, SSRF-safe URL checks, rate limits, human approval, taint tracking, and a no-shell subprocess runner.
- `agentsec.middleware`: output validators, injection scanner, and a hash-chained audit log with secret redaction.
- `agentsec.threatmodel`: STRIDE-for-agents threat catalog mapped to the OWASP LLM Top 10 (2025) and a threat-model generator.

### Build and release
- CI runs the test suite on Windows and macOS as well as Linux, on Python 3.13 in addition to 3.11 and 3.12, and enforces a 90% coverage floor.
- CI builds the sdist and wheel, runs `twine check --strict`, and confirms the wheel bundles `py.typed` and the threat catalog.
- Release workflow: pushing a `vX.Y.Z` tag builds the package, generates a CycloneDX SBOM, attests build provenance, and publishes a GitHub Release. It does not upload to PyPI.
- OpenSSF Scorecard workflow.
- Dependency review rejects GPL and AGPL licensed dependencies.
- Issue and pull request templates, `CODE_OF_CONDUCT.md`, `SUPPORT.md`.
- Project URLs in the package metadata.

### Security
- Closed bypasses found in a security review of the toolkit (see the commit history for details).

[Unreleased]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.20.0...HEAD
[0.20.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.16.2...v0.17.0
[0.16.2]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.16.1...v0.16.2
[0.16.1]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.16.0...v0.16.1
[0.16.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.15.1...v0.16.0
[0.15.1]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.14.1...v0.15.0
[0.14.1]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.8.2...v0.9.0
[0.8.2]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DustyStudy/ai-agent-security-toolkit/releases/tag/v0.1.0
