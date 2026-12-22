---
name: verify
description: Check a change to agentsec by running the CLI, hook or gateway the way a user would, with one input that must be allowed and one that must be blocked. Use after changing anything under src/, examples/ or the CLI, before committing or opening a PR.
---

# Verify a change

Run the part that changed and show the real output and exit codes. Every guard needs both sides: an input it allows and an input it blocks. Then try the bypass your change is about (an encoding, a split value, a look-alike host, an oversized or malformed input) and confirm it is denied.

Everything here runs offline on test data, from the repo root, on Linux or in Git Bash. If `agentsec` isn't installed, use the install command in CLAUDE.md.

```bash
export PYTHONPATH=src   # in a worktree, the shared venv otherwise runs another checkout's code
python -c "import agentsec; print(agentsec.__file__)"   # must be inside this checkout
```

## Tool policy, validators, taint (`sandbox/`)

```bash
check() { agentsec policy check examples/policy.yaml "$@"; echo "exit $?"; }
check --tool search_docs --args '{"query":"Q3 revenue"}'                                  # ALLOW, exit 0
check --tool http_get --args '{"url":"http://169.254.169.254/latest/meta-data/"}'         # DENY, exit 1
check --tool send_email --args '{"to":"a@corp.example","body":"hi"}' --tainted            # DENY, exit 1
```

## Claude Code hook (`agentsec hook`)

```bash
s=$(mktemp -d)
hook() { AGENTSEC_AUDIT_KEY=none agentsec hook --policy examples/claude-code.policy.yaml --state-dir "$s"; echo "exit $?"; }
echo '{"session_id":"v","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' | hook   # no output, exit 0
echo '{"session_id":"v","hook_event_name":"PreToolUse","tool_name":"NotInPolicy","tool_input":{}}' | hook                  # blocked, exit 2
echo 'not json' | hook                                                                                                     # fails closed, exit 2
```

## Scanner, redaction, output guard (`middleware/`, `fuzzer/`)

```bash
agentsec fuzz --target builtin:guarded --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet   # ASR 0.0%, exit 0
agentsec fuzz --target builtin:naive --max-asr 0 --quiet                                                       # ASR 100.0%, exit 1
```

These use a fixed corpus, so also call the changed function with your own input.

## Gateway (`gateway/`)

Needs the gateway extra, which the dev lock installs.

```bash
for v in AGENTSEC_PROXY_SECRET AGENTSEC_DLP_FINGERPRINT_KEY; do export "$v=$(openssl rand -hex 32)"; done   # throwaway
agentsec serve --config examples/gateway.yaml --check; echo "exit $?"                                    # exit 0
env -u AGENTSEC_PROXY_SECRET agentsec serve --config examples/gateway.yaml --check; echo "exit $?"       # refuses, not 0
```

For request handling, the `container` job in `.github/workflows/ci.yml` shows the hardened `docker run` and its allow and deny probes. For identity, TLS, MCP or SIEM changes use `scripts/staging-rehearsal/` (needs Docker).

## Report

Finish with `bash scripts/check.sh` and the test files that cover the change. Give the commands, their output and exit codes, and name anything you couldn't run (no Docker, no Redis, no LiteLLM proxy) so CI's result gets read for it.
