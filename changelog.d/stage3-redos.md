## Security

- Detection rule `table_rule` (Markdown table delimiter row) no longer takes quadratic time on a long row: about 155 s to 6 ms on a 64 KB finditer worst case; fullmatch results unchanged.
- Detection rule `fence_open` no longer takes quadratic time on a long run of spaces: about 46 s to 3 ms at 64 KB; match results unchanged.
- Detection rule `no_host` no longer takes quadratic time on a long scheme-like run: about 6.6 s to 1.3 ms at 64 KB; fullmatch results unchanged.
- Detection rule `refresh` (meta refresh URL) no longer takes quadratic time on a long run of blanks: about 24 s to 2 ms at 64 KB; match and finditer results unchanged.
- MCP rule `conversation_to_argument.en.arg_name` no longer takes quadratic time on a long word: 5.3 s at 16 KB to 5 ms at 64 KB; finditer results unchanged.
- Redaction: the unquoted value-first name/value rules (`value=x name=password`) no longer reread a long run once per value key: 200 KB of `value=` went from about 60 s to about 2.3 s (linear), with the same findings over 47,000 test and random strings.
- Redaction: the `--name` secret-store CLI rule rejects a long token in one pass before trying the credential names: 200 KB of `--name=` went from about 8 s to 0.6 s.
- Gateway holdback: the open credential-element check (`<pass>` with no closing tag yet) reads openers and closers once instead of running a body regex at every opener, so N openers before one close are linear (was about 12 s per feed at `holdback_chars: 8192`).
- DLP custom detectors: the ReDoS gate also probes a 64 KB run of each repeated group's unit and of each example, so a pattern whose slow input repeats several characters (`\b(?:\d{3}-)+\d{4}\b` on `000-000-...`) is refused at load.
- Output checks (dangerous content, bidi, exfil image classification) no longer skip HTML inside a tilde fence, or inside a backtick fence with a blank line or an inner fence-length run in its body: Python-Markdown renders that HTML live (without fenced_code a tilde fence is text and a blank line ends the backtick code span), so `<img onerror>`, `<form>` and `<meta refresh>` there were delivered under `active_content: block`. `outside_fences` (the prose view used by the LiteLLM tool-call checks) is unchanged.
- Exfil, egress-allowlist and blocklist violation messages no longer carry the flagged URL's host, which is withheld output and reached the audit log; when `dlp.fingerprint_key` is set, `detail` holds a keyed `host_hmac` fingerprint instead (egress-allowlist details now keep it alongside `reason_code`).
- `JsonSchemaValidator` violation messages no longer quote the failing value or name an output key (jsonschema's message and the instance path both reached the audit log): they name the schema path and keyword (`properties/action/enum: fails 'enum'`), and `detail` holds `keyword`, plus a keyed `value_hmac` when `dlp.fingerprint_key` is set.
- Audit field renames: `egress_blocked` records (model text and tool calls) carry `url_hmac` in place of the unkeyed `url_sha256`, and `tool_request` records log a `type: url` argument as `url_hmac:<16 hex>`, or `[url withheld]` without `dlp.fingerprint_key`, in place of `sha256:<64 hex>`. Update SIEM queries that read `url_sha256` or match `sha256:` URL arguments; `agentsec policy-learn` and `policy-replay` still read older records.
- `value_hmac`, `host_hmac` and `url_hmac` are HMAC-SHA256 under a key derived from `dlp.fingerprint_key` (label `agentsec-redact-v1`), so a low-entropy value cannot be recovered from a candidate list and the fingerprint never equals the DLP match fingerprint of the same value. Without the key the field is absent; there is no plain-hash fallback. `agentsec dlp hash --purpose redact` computes them (docs/AUDIT.md section 5a).

## Changed

- HTML inside a tilde fence, or inside a backtick fence with a blank line, is now checked as rendered HTML (Python-Markdown renders it live): such blocks can now be flagged by the dangerous-content, bidi and exfil checks.
