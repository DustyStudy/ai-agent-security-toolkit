# Review rules

For Claude Code Review and `/code-review` on this repo. agentsec is a security library: people put it between an agent and its tools, models and shell, so a guard that quietly stops working is worse than a crash.

## Important

Report these as Important, each with the file and line that show it:

- **A guard or detector stops catching what it claims (false negative).** DLP, redaction, the injection scanner, tool policy, egress and path confinement, the sandbox runner, the Claude Code hook (`agentsec hook`), the gateway's output checks. A narrower regex, a new early return, a skipped normalization step, a size or time limit that now passes the text through unscanned instead of refusing it.
- **Fails open on error.** An exception, timeout, parse failure, missing config value or unknown input shape that ends in "allow" instead of "deny" / `scan_limit` / `?tool_markup`. That includes the hook's exit code on a crash and `onFailure` handling.
- **A way around the LiteLLM plugin.** A route, provider, call type, stream mode or error path where LiteLLM runs no agentsec hook, or the final-body gate no longer sees what the hooks skipped.
- **Unpinned or unsafe dependency and release changes.** A requirement without a hash, a lock that no longer matches `pyproject.toml` or the `.in` files, a new dependency nobody asked for, a build that no longer uses `--no-isolation` from the lock, an image or publish step that drops provenance or signing.
- **Weakened workflow hardening.** An action not pinned to a full SHA, a dropped `harden-runner` step or an `egress-policy: block` turned to `audit`, wider `permissions`, `persist-credentials` not `false`, `pull_request_target` or a secret reaching PR code, an `if:` that can skip a required job.
- **A change to the checks themselves** (`scripts/check.sh`, `.claude/`, workflows, tests, the fuzz corpus or seeds) that makes them prove less: a deleted or loosened assertion, a test marked skip, a `--max-asr` above 0, a fuzz category dropped. "CI checks it" is not a reason to skip a PR that weakens CI.

## What broke before

- LiteLLM pass-through routes (`/vllm/{path}`, `/azure`, `/nvidia_nim`) ran no guardrail hook, so tool calls and secrets went through unchecked (0.21.0).
- Joined-parts DLP ran on already-redacted parts, so redacting half of a split secret let the other half through (0.21.0).
- Provider error text reached the client unchecked because there was no failure hook (Bedrock 4xx bodies quoting a secret, 0.21.0).
- Text tool calls in spellings vLLM's parsers accept (Kimi K3, DeepSeek) slipped past the text-call check, and three parser gaps let a denied call written as text through (0.21.0, r29).
- 36 review rounds and the Dec 15-16 lanes (#255-#283) fixed many more bypasses of this kind; most came from a new input shape or encoding the scanner did not normalize.

## Skip

- Lockfiles (`requirements/*.txt`) line by line: check only that the change came from `python scripts/lock.py` and the `.in` / `pyproject.toml` change that caused it.
- Generated files: `docs/threat-model/EXAMPLE-*.md`, `docs/evidence/`, new fuzz corpus inputs, coverage and test reports (a removed corpus input or seed is under Important).
- Anything ruff, mypy or CI already checks (formatting, types, a stale lock), unless the PR weakens that check (see Important).

## Nits

At most 5 nits per review, and none if there is an Important finding. Don't open a new review round for nits alone.
