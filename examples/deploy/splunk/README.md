# agentsec events in Splunk

Ingestion config, sample events and searches for the audit and SIEM events agentsec writes
(`agentsec.middleware.cef`, `.ocsf`, `.siem`).

> **Not run against Splunk.** There was no Splunk instance (no free one to run here). These
> files were only format-checked: the sample events are real output of agentsec 0.26.0, and the
> regular expressions in `default/props.conf` and `default/transforms.conf` were run against
> them with Python's `re` (`tests/test_f_siem_formats.py`). Splunk's own parsing (PCRE, the
> `KV_MODE = json` field names, `FIELDALIAS` with `{}` paths, the HEC channel handling) is
> untested. Try it on a test index first and expect to adjust.

## Layout

| Path | What |
|---|---|
| `default/inputs.conf` | HEC input `agentsec` (sourcetype `agentsec:ocsf`, index `agentsec`) and a TCP input for CEF lines, off by default |
| `default/indexes.conf` | the `agentsec` index |
| `default/props.conf`, `default/transforms.conf` | timestamps, line breaking, field extraction for OCSF JSON (`agentsec:ocsf`) and CEF (`agentsec:cef`) |
| `samples/agentsec.ocsf.ndjson`, `samples/agentsec.cef` | 15 real events each (allow, deny, taint block, a value forging a CEF event) |
| `searches.spl` | SPL for refusals, reasons, severity, and an audit-chain gap check |

## Send events

OCSF over HEC. `HttpSink` posts one record per request as the bare JSON body, so use HEC's
`/raw` endpoint (the `/event` endpoint wants a `{"event": ...}` envelope):

```python
from agentsec.middleware.siem import BackgroundSink, HttpSink

siem = BackgroundSink(
    HttpSink(
        "https://splunk.example.com:8088/services/collector/raw"
        "?sourcetype=agentsec:ocsf&channel=<a GUID you choose>",
        format="ocsf",
        headers={"Authorization": "Splunk <HEC token>"},
    )
)
# Put it behind the hash-chained file: TeeSink(FileSink("audit.jsonl"), siem)
```

CEF over syslog: `SyslogSink("tls://relay.example.com:6514", format="cef")` writes RFC 5424
with octet-counted framing. Splunk's own TCP input does not read that framing, so receive it
with syslog-ng, rsyslog or Splunk Connect for Syslog and forward lines to the `tcp://5514`
input (or to HEC) with sourcetype `agentsec:cef`. The CEF regexes also match a line behind a
syslog header.

The `tcp://5514` input is plaintext and does not check who sends, so it ships off
(`disabled = 1`) and accepts only `127.0.0.1` once you turn it on for a relay on the same host.
For a relay on another host, use HEC or a `[tcp-ssl:5514]` input with `acceptFrom` and an
`[SSL]` stanza that sets `serverCert` and `requireClientCert = true`.

Splunk's CEF app ("Splunk Add-on for CEF") is an alternative to `agentsec:cef`; the field names
there differ from the ones in `props.conf` here.

## Fields

* OCSF: `class_uid` 6003 (API Activity), `activity_name` is the agentsec event
  (`tool_request`, `tool_decision`, ...), `action` is `Allowed` / `Denied` / `Observed` / `Ask`,
  `severity_id` 1 to 5, `time` epoch milliseconds, `metadata.uid` the record hash,
  `unmapped.seq` / `unmapped.prev_hash` the chain, `unmapped.data` the redacted content.
* CEF: header `CEF:0|agentsec|ai-agent-security-toolkit|<version>|<event>|<name>|<severity 0-10>`;
  extension keys `rt`, `externalId` (seq), `cs3` (hash), `cs4` (previous hash), `suser`,
  `deviceExternalId` (session), `act`, `cs1` (tool), `cs2` (reasons), `cs5`, `cs6`, `msg` (JSON).
  Values are escaped: `\=`, `\\`, `\n`, `\r`; a header `|` is `\|`. `msg` stays escaped after
  extraction.
