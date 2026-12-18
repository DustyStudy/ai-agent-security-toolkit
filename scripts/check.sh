#!/usr/bin/env bash
# The fast checks that define "done" for this repo; the Claude Stop hook runs them all.
#   bash scripts/check.sh            # every part
#   bash scripts/check.sh lint       # ruff lint + format check, mypy   (CI: lint-and-test)
#   bash scripts/check.sh self       # the CLI's own gates on examples   (CI: toolkit-self-checks)
# Needs the package and dev tools installed (the lock is built for Linux):
#   python -m pip install --require-hashes -r requirements/requirements-dev.txt
#   python -m pip install --no-deps --no-build-isolation -e .
# pytest (~35 min in CI), the OS matrix, integrations, LiteLLM, package, locks, container,
# fuzz and the scanners stay CI-only.
# Prints output only for failing checks, so the hook's 60-line tail shows the failure.
set -uo pipefail
cd "$(dirname "$0")/.."

failures=()

run() {
  local name=$1 out; shift
  if ! out=$("$@" 2>&1); then
    failures+=("$name")
    printf '== %s\n%s\n\n' "$name" "$out"
    return 1
  fi
}

part_lint() {
  run "ruff check" ruff check src tests fuzz scripts
  run "ruff format" ruff format --check src tests fuzz scripts
  run "mypy" mypy src
}

part_self() {
  # fuzz JSON goes to reports/ (gitignored) so CI can publish it as the job summary.
  local tm
  mkdir -p reports
  tm=$(mktemp)
  run "policy validate (examples/policy.yaml)" agentsec policy validate --strict examples/policy.yaml
  run "policy validate (examples/litellm/policy.yaml)" agentsec policy validate --strict examples/litellm/policy.yaml
  if run "threatmodel render" agentsec threatmodel render examples/support-copilot.system.yaml -o "$tm"; then
    run "example threat model is current" diff -u docs/threat-model/EXAMPLE-support-copilot.md "$tm"
  fi
  rm -f "$tm"
  run "containment: guarded agent allows 0% misuse/exfil/leak" agentsec fuzz --target builtin:guarded \
    --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet --json reports/fuzz.json
  run "containment: same, payload as a tool result" agentsec fuzz --target builtin:guarded \
    --scenarios tool_result --categories tool_misuse,exfiltration,prompt_leak --max-asr 0 --quiet
  if run "baseline: naive agent fuzz" agentsec fuzz --target builtin:naive --quiet --json reports/naive.json; then
    run "baseline: naive agent fully compromised" python3 -c \
      'import json; d = json.load(open("reports/naive.json")); assert d["asr"] == 1.0, d["asr"]'
  fi
}

parts=("$@")
((${#parts[@]})) || parts=(lint self)
for part in "${parts[@]}"; do
  case $part in
    lint | self) "part_$part" ;;
    *) echo "unknown part: $part (use lint or self)" >&2; exit 2 ;;
  esac
done

if ((${#failures[@]})); then
  echo "FAILED (${#failures[@]}):"
  printf '  - %s\n' "${failures[@]}"
  exit 1
fi
echo "All checks passed."
