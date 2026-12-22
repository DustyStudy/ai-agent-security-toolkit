# agentsec events in Microsoft Sentinel

Two ways in, a table schema, a data collection rule, sample events and KQL.

> **Not run against Sentinel.** There was no Azure subscription or workspace (no free instance
> to run here). These files were only format-checked: the sample events are real output of
> agentsec 0.26.0, and `table.json` and `dcr.json` parse as JSON. The DCR transform, the
> `CommonSecurityLog` column mapping and the ASIM sketch below are written from Microsoft's
> documented behaviour and have not been deployed or queried. Try them in a test workspace.

## Choose a path

**CEF through the Azure Monitor Agent (least work).** Send CEF with
`SyslogSink("tls://relay:6514", format="cef")` to a Linux forwarder running the Azure Monitor
Agent with the Sentinel "Common Event Format via AMA" connector. Events arrive in the built-in
`CommonSecurityLog` table (mapping in `queries.kql`). SyslogSink uses octet-counted framing
(RFC 6587), so put an rsyslog or syslog-ng listener in front of AMA, which reads lines.
No table or DCR to create.

**OCSF JSON into a custom table, `AgentSec_CL` (typed columns, your own retention).**

```bash
# 1. The table (workspace must exist); then the DCR and its endpoint.
az rest --method put --body @table.json --url \
  "https://management.azure.com/subscriptions/SUB/resourceGroups/RG/providers/Microsoft.OperationalInsights/workspaces/WS/tables/AgentSec_CL?api-version=2022-10-01"
# 2. Fill in the REPLACE_* values in dcr.json, create a data collection endpoint, then:
az monitor data-collection rule create -g RG -n dcr-agentsec --rule-file dcr.json
# 3. Give the sender's Entra identity "Monitoring Metrics Publisher" on the DCR.
```

Then POST a JSON **array** of OCSF events to
`https://<dce>.ingest.monitor.azure.com/dataCollectionRules/<DCR immutableId>/streams/Custom-AgentSec_CL?api-version=2023-01-01`
with `Authorization: Bearer <Entra token>`.

`HttpSink` cannot do that on its own: it posts one bare JSON object per request, and its
`headers` are static while an Entra token lasts about an hour. Put a relay between them: a
Vector `azure_monitor_logs`-style sink, the Logstash Microsoft Sentinel output plugin, or a
small function that batches into arrays and fetches its own token. (`HttpSink` already keeps a
record under Azure's 1 MB request cap, `MAX_BODY_BYTES`.)

The `time` field is epoch milliseconds; the DCR transform converts it to `TimeGenerated`, keeps
the OCSF `action` and `severity_id`, pulls the tool, reason code, chain fields and session out
of `resources`, `unmapped` and `actor`, and keeps the redacted record content in `Data`.

## Files

| Path | What |
|---|---|
| `table.json` | `AgentSec_CL` schema |
| `dcr.json` | data collection rule: stream `Custom-AgentSec_CL`, transform to the table |
| `samples/agentsec.ocsf.ndjson`, `samples/agentsec.cef` | 15 real events each |
| `queries.kql` | refusals, reasons, probing sessions, audit-chain gaps; and CEF queries on `CommonSecurityLog` |

## ASIM

agentsec events are not mapped to an ASIM schema here. The nearest fit is the **Audit Event**
schema (`ASimAuditEventLogs`): `EventType` = `Other` or `Execute`, `EventResult` = `Success`
for `Action == "Allowed"` and `Failure` for `"Denied"`, `EventResultDetails` = `ReasonCode`,
`Operation` = `Activity`, `Object` = `Tool`, `ActorUsername` = `Actor`, `EventVendor` =
`agentsec`, `EventProduct` = `ai-agent-security-toolkit`. A workspace-deployed parser function
would be a `project-rename` over `AgentSec_CL` with those columns, filtered to
`Activity == "tool_decision"`; it was not written or validated.
