## Security

- Files and directories agentsec creates now get their intended mode under any umask (a service run with umask 000 made them world-writable). New files only: an existing file keeps its mode, except state written by rename.
- Claude Code hook state (`hook-remote --state-dir`, the session `.jsonl`, `.lock` and `.taint` files): 0600 files in 0700 directories, parents included.
- Audit: log directories 0750; torn-write `.torn-*` files 0640; the first-run chain key directory 0700 with its parents; the gateway's own audit file is 0600 again (it had become 0640).
- `WormDirAnchor`: anchors are created read-only (0444) instead of being chmodded after the write; their directories 0755.
- Gateway: bundle rollback state and egress feed state are 0600, written to a fresh temp file and renamed; SQLite state directories 0700.
- Reports and other outputs (`fuzz`, `fuzz-adaptive`, `fuzz-injecagent` and `fuzz-agentdojo` reports; `scan-config` and `scan-workflows` SARIF; `policy-learn` and `policy-replay` output; MCP tool pins; bundle and feed signatures; `audit-keygen` public keys): 0644.
- InjecAgent download cache directory: 0700.
