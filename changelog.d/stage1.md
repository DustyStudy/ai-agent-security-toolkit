## Added
- Policy schema v2: tool policies carry `version: 2`. `agentsec.policy.load_policy(path_or_dict, *, profile=None)` is the one loader every entry point uses (the CLI, the gateway's policy groups and bundles, the PDP, the LiteLLM plugin, `Policy.from_yaml`).
- `agentsec policy migrate IN [-o OUT] [--check]` rewrites a v1 policy as v2, keeping comments; `--check` exits 1 when a file needs migrating.
- JSON Schemas in the package: `agentsec/schemas/policy-v2.json` and `agentsec/schemas/rules.schema.json`.
- `agentsec.protocols`: a `typing.Protocol` for each plugin group (`Scanner`, `Validator`, `Redactor`, `Sink`, `Approver`, `Target`, `PolicyCheck`), and a new `agentsec.policy_checks` entry-point group.
- `agentsec.state`: the `StateStore` interface, `open_store(url, namespace)` and the `memory://` backend (atomic `set_if_absent` and `incr`, TTLs on a monotonic clock). `AGENTSEC_STATE_URL` sets the default URL.
- Detection and DLP patterns live in versioned YAML rule files under `agentsec/rules/` (`schema_version`, `ruleset_version`), validated and compiled once at load. The patterns are byte-for-byte the 0.26.0 ones.
- `docs/API.md`: the stable, preview and internal tiers. The gateway is Preview in 1.0.

## Changed
- `agentsec.__all__` is a curated list of the stable names, loaded lazily: `import agentsec` no longer imports any submodule.
- The large modules are now packages: `agentsec.integrations.litellm_policy`, `agentsec.middleware.redact`, `agentsec.middleware.validators`, `agentsec.configscan` and `agentsec.gateway.app`. Every name importable from the old module path still is. Gateway identity and auth checks live in `agentsec.gateway.identity`, and PDP bearer-token auth in `agentsec.pdp.auth`.
- `agentsec.cli` is a thin dispatcher; each command lives in a module of `agentsec.commands`, which is internal.
- Plugins are checked against their group's Protocol when they load, so a plugin missing a required method fails at startup with a message naming the method.
- An unknown policy key now names the nearest valid key ("did you mean 'tools'?").
- Install hints and docs use the distribution name: `pip install "ai-agent-security-toolkit[<extra>]"`.

## Breaking (upgrade note)
- A policy file with a `version` above 2 is refused with `policy version N needs a newer agentsec (this is X); upgrade agentsec`. Before, any integer was accepted. **Upgrade:** nothing to do for 0.26.0 files.
- `agentsec.plugins.load` refuses an allowed plugin that does not fit its group's Protocol (for example a scanner with no `scan()` method). Before, some groups failed only on first use. **Upgrade:** make the plugin provide the methods listed in `agentsec.protocols`.

## Deprecated
- Policy files with no `version` or `version: 1` still load, with one `DeprecationWarning`. **Upgrade:** run `agentsec policy migrate policy.yaml -o policy.yaml`. Support ends in 2.0.
- `agentsec.cli_l2`, `cli_l3`, `cli_l4a`, `cli_l5` and `cli_l8` emit a `DeprecationWarning` on import. **Upgrade:** use `agentsec.commands.honeytoken`, `audit_keys`, `profiles`, `pdp`, `evaluate` and `inventory`. The modules are removed in 2.0.

## Security
- No module imports another module's private (`_`-prefixed) name any more. Shared helpers have public names in their home modules, so a refactor of one module cannot silently change another module's checks.
