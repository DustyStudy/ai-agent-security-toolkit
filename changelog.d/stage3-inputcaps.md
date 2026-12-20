## Security

- `agentsec hook` and `agentsec hook-remote` read at most 8 MiB of hook input from stdin (`MAX_EVENT_BYTES`). A larger event is never read past the cap: it blocks with exit code 2 and a one-line reason, and its session is tainted as for a tool result that could not be parsed.
- `agentsec hook` and `agentsec hook-remote` block (exit 2) once `--deadline` seconds pass (default `$AGENTSEC_HOOK_DEADLINE_S`, else 30), so Claude Code never kills a slow hook and lets the call through; keep it below the hook timeout in Claude Code's settings. A tool argument past the DLP scan limit is now denied before the pattern checks, in seconds instead of about 40 s for an 8 MiB command.
