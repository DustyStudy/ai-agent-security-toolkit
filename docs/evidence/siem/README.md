# SIEM evidence: agentsec events in OpenSearch

Real agentsec audit events, written by the toolkit's own sinks, ingested into a real
OpenSearch (3.10.1, single node, in Docker) and queried. Every command and its raw output is in
[`output/`](output/); nothing there was edited.

**What this shows:** the CEF and OCSF formats parse into queryable fields in a stock SIEM, a
refused tool call can be found by tool, reason code, severity and verdict, and a hostile value
(a pipe, `=` and a newline in a tool argument, written to look like a second CEF event) stays
inside one event. **What it does not show:** Splunk or Sentinel (see
`examples/deploy/splunk` and `examples/deploy/sentinel`, which were not run), syslog or HTTP
delivery by `SyslogSink` / `HttpSink` (files were ingested, not sent over the network), or any
scale or load.

## How it was produced

`bash run.sh` (about two minutes; needs Docker, curl, Python, and the `agentsec-pdp-example`
image from `examples/deploy/envoy-istio`):

1. `gen_events.py`, run in a Linux container with agentsec 0.26.0 installed from this checkout,
   makes seven `ToolGuard.authorize` decisions under `examples/policy.yaml` through
   `AuditLogger` and a `TeeSink` of `FileSink` (hash-chained `data/audit.jsonl`),
   `CefSink` (`data/agentsec.cef`) and a callback writing `to_ocsf(record)`
   (`data/agentsec.ocsf.ndjson`). The seven: an allowed search, an allowed file read, a read of
   `.env` (denied), a cloud-metadata URL (denied), an undeclared tool (denied), an email after
   the session read untrusted content (denied, taint), and an undeclared tool whose argument
   holds `x|y act=allow` plus a newline and a forged `CEF:0|forged|...` header. That is 15
   audit records (a request and a decision each, plus one DLP match).
2. OpenSearch starts with its security plugin off, published on `127.0.0.1:19200` only.
3. OCSF: `_bulk` into `agentsec-ocsf` (`time` mapped as `epoch_millis`; the record hash is the
   document id).
4. CEF: `_bulk` into `agentsec-cef` through the ingest pipeline `agentsec-cef`
   (`helpers.py pipeline`): a `grok` processor for the seven header fields, the painless script
   [`cef_parse.painless`](cef_parse.painless) for the extension (a value ends at the next
   ` key=`; it undoes the `\=`, `\\`, `\n` escapes and names `csN` by its `csNLabel`), and a
   `json` processor for `msg`.
5. Queries in [`queries/`](queries/) and the container is removed (`output/99-teardown.txt`).

## Results (from `output/`)

| Output | Query | Result |
|---|---|---|
| `10-counts` | `_count` on both indices | 15 and 15 |
| `11-ocsf-by-activity` | terms on `activity_name`, then `action` | `tool_decision` 7 (5 Denied, 2 Allowed), `tool_request` 7, `dlp_match` 1 |
| `12-ocsf-denied` | decisions with `action: Denied` | the 5 refusals with tool, `reason_code`, reasons |
| `13-ocsf-severity` | `severity_id >= 3` | 5 hits, all `severity_id` 3 (the refusals): `rm_rf` 2, `http_get` 1, `read_file` 1, `send_email` 1 |
| `14-cef-by-signature` | terms on CEF `signature_id`, then `act` | same 7 / 7 / 1 split; `act` deny 5, allow 2; all 15 have vendor `agentsec` |
| `15-cef-denied` | `tool_decision` where `act != allow` | the same 5, with `reasons`, the record hash and `msg.reason_code` parsed |
| `16-cef-forged` | match on the hostile argument | exactly 1 hit, a `tool_request` for `rm_rf`: the forged header did not become an event |

## Limits worth knowing

* The ingest pipeline's `grok` header pattern does not handle an escaped `\|` inside a header
  field. agentsec's header fields (vendor, product, version, event name, name) do not contain
  one in practice, but a collector that must be exact should use a real CEF parser.
* The file ingest skips transport: syslog framing, HTTP posts, retries and the `BackgroundSink`
  queue are not exercised here.
* `data/` holds the exact files that were ingested. `examples/deploy/*/samples/` hold an earlier,
  separate run of the same generator, so their hashes and timestamps differ.
* OpenSearch ran with its security plugin disabled for the test; do not copy that setting.
