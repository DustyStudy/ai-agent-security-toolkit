# Upgrade test: 0.26.0 to 1.0.0

2026-12-20, Windows 11, Python 3.12.

## Method

1. A scratch venv got `ai-agent-security-toolkit==0.26.0` from PyPI, pinned by hash
   (`sha256:01d947ce…1af0`), with its dependencies from the 0.26.0 `requirements-gateway.txt` lock.
2. [`gen026.py`](gen026.py) ran on 0.26.0 and wrote real 0.26.0 artifacts:
   - three version 1 policies (the shipped examples);
   - a keyed audit log of 20 records, rotated from key 1 to key 2 after seq 12, with four Ed25519-signed checkpoints in a WORM directory and a final checkpoint;
   - a 5-record unkeyed log;
   - both shipped gateway configs;
   - the example bundle, signed with a fresh key.

   0.26.0 checked all of them itself (`REPORT-0.26.0.json`).
3. The same venv was upgraded in place: the 1.0 lock, then the 1.0.0 wheel built from this branch, pinned by hash. `pip check` reported no broken requirements.
4. [`replay.sh`](replay.sh) ran the 1.0 CLI over a copy of the artifacts. Its full output is in [`replay.log`](replay.log).

The artifacts, without the private signing keys, are committed in `tests/fixtures/upgrade-0.26.0`, and `tests/upgrade/test_upgrade_from_0_26_0.py` asserts the same results in the test suite.

## Upgrade notes against observed behaviour

| Upgrade note (changelog.d) | Observed on the upgraded install | Match |
|---|---|---|
| v1 policies load with one DeprecationWarning naming `agentsec policy migrate` | `policy validate`: exit 0 with the warning, for all three files. `migrate --check`: exit 1. `migrate -o`: the result validates with no warning, and `--check` on it exits 0 | yes |
| `version` above 2 is refused with "needs a newer agentsec" | `policy invalid: policy version 3 needs a newer agentsec (this is 1.0.0); upgrade agentsec`, exit 2 | yes |
| Header mode without `header_secret` refuses to start | `serve --check` on both 0.26.0 gateway configs: exit 2 with the header_secret message. With `header_secret: env:…` added: `config ok` | yes |
| Monitor needs consent | `AGENTSEC_PROFILE=monitor serve --check`: exit 2. With `--allow-monitor`: ok | yes |
| `state.url` with a password in gateway.yaml stops start-up | exit 2, "a URL with a password does not belong in gateway.yaml" | yes |
| Audit `key_id` unchanged; 0.26 keyed logs verify | `audit verify` with both keys, the anchor directory and `--pubkey`: `OK: 20 record(s), chain intact (keyed)`. With key 1 only: `TAMPERED (unknown_key)` at seq 13, which is correct because the log rotated there | yes |
| 0.26 checkpoints (no kid) verify, with a deprecation | all 4 signed anchors verify, `DeprecationWarning: audit checkpoint has no kid` | yes |
| An existing unkeyed log keeps appending unkeyed, with a warning | 1.0 appended to the 0.26 unkeyed log with the "is unkeyed … Move it aside" warning; it verifies (6 records, unkeyed) | yes |
| A new log is keyed by default (key created at `$AGENTSEC_STATE_DIR/audit-chain.key`) | `audit chain key generated at …/state/audit-chain.key`; the new log verifies `--require-keyed` with it | yes |
| 1.0 continues a 0.26 keyed chain | appended under key 2; it verifies with the 4 anchors (21 records) | yes |
| 0.26 bundles (no kid) verify, with a deprecation | `bundle ok: … groups ml-platform, *`, `DeprecationWarning: bundle manifest.sig has no kid` | yes |
| scan commands need agentsec-scan | `scan-workflows` and `inventory`: the install hint, exit 1. `scan-config`: note on stderr, exit 0 (see below) | yes, as written |
| PDP state from 0.26 is not carried over | not replayed (the 0.26 per-session `*.jsonl` files are ignored by design); the stage 3 review asked for a start-up warning | n/a |
| `kms:` chain keys use an EncryptionContext | not replayed (no KMS here) | not verified |

## Findings from the upgrade test

- `scan-config` without agentsec-scan exits 0 where 0.26.0 exited 1 on model-server findings. This matches the upgrade note, but it weakens a CI gate. It was raised in the stage 3 review (G1) and is fixed there.
- `audit verify --checkpoint checkpoint-final.json` prints `anchored through seq 19 (?)`, because a checkpoint from `AuditLogger.checkpoint()` has no `ts`. This is cosmetic.
- The shipped `examples/gateway.yaml` needs `AGENTSEC_DLP_FINGERPRINT_KEY` set even for `--check`. That is unchanged from 0.26.0.
