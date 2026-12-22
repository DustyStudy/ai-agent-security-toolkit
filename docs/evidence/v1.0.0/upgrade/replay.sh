#!/usr/bin/env bash
# Replays 0.26.0 artifacts on an in-place upgraded venv (0.26.0 -> 1.0.0). Prints each command and its exit code.
# SCRATCH: a folder with venv `vup` (0.26.0 from PyPI, then upgraded in place to the 1.0.0 wheel; see README.md).
# FX: the output folder of gen026.py (it holds test-keys/ with the private keys this replay does not need).
S=${SCRATCH:?set SCRATCH}
A=$S/vup/Scripts/agentsec
FX=${FX:?set FX to the gen026.py output folder}
W=$S/upw
rm -rf "$W" 2>/dev/null; chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"
mkdir -p "$W" && cp -r "$FX"/. "$W"/ && chmod -R u+w "$W"
export AGENTSEC_STATE_DIR="$W/state" PYTHONWARNINGS=default
export AGENTSEC_DLP_FINGERPRINT_KEY=0123456789abcdef0123456789abcdef AGENTSEC_AUDIT_ANCHOR=none
KEYSPEC="file:$(cygpath -m "$W")/state/audit-chain.key"
unset AGENTSEC_AUDIT_KEY AGENTSEC_PROFILE AGENTSEC_ALLOW_MONITOR
cd "$W"
run() { echo "\$ $*"; "$@" 2>&1 | sed 's/^/    /' | head -20; echo "    -> exit ${PIPESTATUS[0]}"; }

echo "## agentsec $($A --version)"
echo "### Policy (0.26.0 v1 files)"
for p in policies/*.yaml; do run "$A" policy validate "$p"; run "$A" policy migrate "$p" --check; done
run "$A" policy migrate policies/policy.yaml -o policies/policy.v2.yaml
run "$A" policy validate policies/policy.v2.yaml
run "$A" policy migrate policies/policy.v2.yaml --check
printf 'version: 3\ndefault: deny\n' > policies/v3.yaml
run "$A" policy validate policies/v3.yaml

echo "### Audit (0.26.0 logs)"
run "$A" audit verify audit/keyed.jsonl --key file:test-keys/audit-chain-key-1.hex --key file:test-keys/audit-chain-key-2.hex --checkpoint audit/anchors/replica-a --pubkey test-keys/checkpoint-signing.pub --require-keyed
run "$A" audit verify audit/keyed.jsonl --key file:test-keys/audit-chain-key-1.hex --key file:test-keys/audit-chain-key-2.hex --checkpoint audit/checkpoint-final.json
run "$A" audit verify audit/keyed.jsonl --key file:test-keys/audit-chain-key-1.hex
run "$A" audit verify audit/unkeyed.jsonl
run "$A" audit summary audit/keyed.jsonl --key file:test-keys/audit-chain-key-1.hex --key file:test-keys/audit-chain-key-2.hex
echo "#### 1.0 appends to the 0.26.0 logs"
run "$S/vup/Scripts/python" -c "
import os, warnings
from agentsec.middleware.audit import AuditLogger, FileSink
os.environ['AGENTSEC_AUDIT_KEY']='file:test-keys/audit-chain-key-2.hex'
os.environ['AGENTSEC_AUDIT_ANCHOR']='none'
AuditLogger(FileSink('audit/keyed.jsonl'), session_id='s-10').log('tool_call', {'action':'allow'}, tool='after_upgrade')
del os.environ['AGENTSEC_AUDIT_KEY']
AuditLogger(FileSink('audit/unkeyed.jsonl'), session_id='s-10').log('decision', {'action':'allow'}, tool='after_upgrade')
AuditLogger(FileSink('audit/fresh.jsonl'), session_id='s-10').log('decision', {'action':'allow'}, tool='fresh')
print('appended')"
run "$A" audit verify audit/keyed.jsonl --key file:test-keys/audit-chain-key-1.hex --key file:test-keys/audit-chain-key-2.hex --checkpoint audit/anchors/replica-a --require-keyed
run "$A" audit verify audit/unkeyed.jsonl
run "$A" audit verify audit/fresh.jsonl --key "$KEYSPEC" --require-keyed
ls -la state 2>&1 | sed 's/^/    /'

echo "### Gateway configs (0.26.0)"
for g in gateway/gateway.yaml gateway/gateway.container.yaml; do run "$A" serve --config "$g" --check; done
sed 's/^identity:/identity:\n  header_secret: env:AGENTSEC_TEST_HDR/' gateway/gateway.yaml > gateway/gateway.secret.yaml
grep -q header_secret gateway/gateway.secret.yaml || printf '\nidentity:\n  mode: header\n  header_secret: env:AGENTSEC_TEST_HDR\n' >> gateway/gateway.secret.yaml
AGENTSEC_TEST_HDR=0123456789abcdef0123456789abcdef0123 run "$A" serve --config gateway/gateway.secret.yaml --check
AGENTSEC_TEST_HDR=0123456789abcdef0123456789abcdef0123 AGENTSEC_PROFILE=monitor run "$A" serve --config gateway/gateway.secret.yaml --check
AGENTSEC_TEST_HDR=0123456789abcdef0123456789abcdef0123 AGENTSEC_PROFILE=monitor run "$A" serve --config gateway/gateway.secret.yaml --check --allow-monitor
printf '\nstate:\n  url: redis://:hunter2@127.0.0.1:6379/0\n' >> gateway/gateway.secret.yaml
AGENTSEC_TEST_HDR=0123456789abcdef0123456789abcdef0123 run "$A" serve --config gateway/gateway.secret.yaml --check

echo "### Bundle (signed by 0.26.0, no kid)"
run "$A" bundle verify bundle --public-key test-keys/bundle-signing.pub

echo "### Split commands without agentsec-scan"
run "$A" scan-workflows .
run "$A" inventory .
run "$A" scan-config gateway
