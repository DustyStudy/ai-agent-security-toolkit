# Public API and stability

From 1.0, agentsec follows semantic versioning for its **stable** API. This page says which
names are stable, which are preview, and which are internal.

Install: `pip install ai-agent-security-toolkit` (import name `agentsec`, CLI `agentsec`).

## Tiers

| Tier | What it covers | Promise |
|---|---|---|
| **Stable** | Names in `agentsec.__all__`, and names in the `__all__` of a module listed as stable below. The policy file format (schema v2), the CLI commands and flags, the audit record format. | No breaking change in a minor or patch release. A change is announced with a `DeprecationWarning` that stays for at least one minor release before the old form is removed. |
| **Preview** | Modules and features listed as preview below. | May change in a minor release; every change gets a CHANGELOG note. |
| **Internal** | Any `_`-prefixed name, any module not listed here, `agentsec.commands.*`, `agentsec._util`. | None. Do not import these. |

agentsec's own modules follow the same rule: no module imports another module's `_private`
name. A helper shared across modules gets a public name in its home module.

## `agentsec` (stable)

`import agentsec` is light: these names load on first use.

| Name | What it is |
|---|---|
| `ToolGuard`, `Session`, `Decision`, `Verdict`, `ToolDenied` | Tool-call containment |
| `Policy`, `PolicyError`, `load_policy` | Tool policies (see below) |
| `AgentMiddleware`, `InjectionScanner`, `ScanResult`, `OutputGuard` | Input and output screening |
| `AuditLogger`, `FileSink` | The tamper-evident audit log |
| `ToolCall`, `AttackInput`, `TargetResponse` | Shared data types |
| `StateStore`, `open_store` | Shared state across restarts and replicas |
| `__version__` | The installed version |

## Stable modules

| Module | Notes |
|---|---|
| `agentsec.sandbox` | `ToolGuard`, policies, approvers, policy hooks, `SafeCommandRunner` |
| `agentsec.middleware` | Screening, output validators, redaction, DLP, audit sinks, CEF/OCSF/SIEM output |
| `agentsec.policy` | `load_policy(path_or_dict, *, profile=None)`, `migrate`, `migrate_text`, `POLICY_VERSION` |
| `agentsec.plugins`, `agentsec.protocols` | Entry-point plugins and the Protocol each group must fit |
| `agentsec.state` | `StateStore`, `open_store(url, namespace)` |
| `agentsec.types` | Shared data types |
| `agentsec.pdp` | The PDP client, `verify_credential`, and the PDP HTTP API (`pdp/openapi.yaml`) |
| `agentsec.integrations.{langchain,langgraph,openai_agents,crewai,semantic_kernel,bedrock_agents,mcp,claude_code}` | Framework adapters |
| `agentsec.rules` | The rule-file loader; rule ids are stable, patterns change with `ruleset_version` |

## Preview modules

| Module | Notes |
|---|---|
| `agentsec.gateway` | The gateway is **Preview** in 1.0. The config keys listed under "Frozen keys" in [GATEWAY.md](GATEWAY.md) are stable. |
| `agentsec.flow` | Per-value information flow and plan execution |
| `agentsec.integrations.litellm*` | `litellm`, `litellm_gate`, `litellm_preflight` and `litellm_rag` ship as the separate `agentsec-litellm` distribution; `litellm_policy` and `litellm_textcalls` stay in core |
| `agentsec.configscan`, `agentsec.workflowscan`, `agentsec.inventory` | `configscan.infra` (infra linting), `workflowscan` and `inventory` ship as the separate `agentsec-scan` distribution; MCP and hook config pinning stays in core |
| `agentsec.fuzzer` | Ships as the separate `agentsec-fuzz` distribution, versioned with core |

## Policy files

Policy files carry `version: 2`. A file with no `version`, or `version: 1` (0.26.0 and
earlier), still loads: it is migrated in memory and one `DeprecationWarning` asks you to run

```
agentsec policy migrate policy.yaml -o policy.yaml
agentsec policy migrate policy.yaml --check   # exit 1 if the file needs migrating
```

A file with a newer `version` than this agentsec reads is refused with
`policy version N needs a newer agentsec (this is X); upgrade agentsec`. An unknown key is
refused with the nearest valid key. The JSON Schema is
`agentsec/schemas/policy-v2.json` (in the installed package).

## Deprecated

| Old | New | Removed in |
|---|---|---|
| `agentsec.cli_l2` | `agentsec.commands.honeytoken` | 2.0 |
| `agentsec.cli_l3` | `agentsec.commands.audit_keys` | 2.0 |
| `agentsec.cli_l4a` | `agentsec.commands.profiles` | 2.0 |
| `agentsec.cli_l5` | `agentsec.commands.pdp` | 2.0 |
| `agentsec.cli_l8` | `agentsec.commands.evaluate` and `agentsec.commands.inventory` | 2.0 |
| Policy `version: 1` | `version: 2` (`agentsec policy migrate`) | 2.0 |
