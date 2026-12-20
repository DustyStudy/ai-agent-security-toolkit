## Added
- Persona pages in `docs/start/`: app developer, platform or gateway operator, coding-agent user, SOC.
- `docs/threat-model/frameworks.md` rewritten for 1.0: OWASP LLM and Agentic Top 10, MITRE ATLAS, plus NIST AI RMF, ISO/IEC 42001 and EU AI Act mappings with "not mitigated" status.
- "Frozen keys" list in `docs/GATEWAY.md`; the gateway is marked Preview.
- `SUPPORT.md`: free, best-effort support model with response targets.

## Changed
- The README quickstart now leads with containment (`0/200 attacks succeeded` for tool misuse, exfiltration and prompt leak, gated by `--max-asr 0`) instead of the 112/500 canary-echo figure.
- Removed stale references to the threat-model generator, `/dashboard` and the old gateway token commands from the docs index and checklists.

## Breaking (upgrade note)
- Helm (gateway chart): `headerMode.allowAnyLoopbackPeer` is removed. Header mode now always needs `config.identity.header_secret`, because the gateway refuses to start without it.

## Changed
- CI: the trivy config scan renders each Helm chart with its `ci/scan-values.yaml` placeholder values, so neither chart is skipped. Real installs still need their own values.
