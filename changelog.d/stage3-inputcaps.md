## Security

- `agentsec hook` and `agentsec hook-remote` read at most 8 MiB of hook input from stdin (`MAX_EVENT_BYTES`). A larger event is never read past the cap: it blocks with exit code 2 and a one-line reason, and its session is tainted as for a tool result that could not be parsed.
