## Added
- Key ids on every signature. Scoped credentials, per-session PDP credentials, `manifest.sig` and audit checkpoints carry `kid` (SHA-256 of the raw Ed25519 public key, first 16 hex).
- `agentsec.keys`: `KeyRing` (one signing key, any number of verify keys, picked by `kid`), `kid_for`, `load_private_key`, `load_public_keys`. A public key file may hold several PEM blocks, and every verifier treats it as a key ring, so every key rotates without downtime. Rotation runbooks are in the new page **docs/KEYS.md** (lane H: please link it from README and docs/PDP.md, docs/AUDIT.md, docs/GATEWAY.md).
- Encrypted PEM signing keys. The passphrase comes from `AGENTSEC_KEY_PASSPHRASE_FILE` or `AGENTSEC_KEY_PASSPHRASE`, never from argv. `agentsec pdp keygen --encrypt`.
- KMS-wrapped Ed25519 signing keys: `kms:PATH` specs, `agentsec pdp keygen --kms-key-id`, and the new `aws-kms` extra (`pip install "ai-agent-security-toolkit[aws-kms]"`). Unwrap passes `EncryptionContext={"agentsec:purpose": ...}`.
- PDP token expiry (`<caller> <token> expires=<ISO time>`) and hot reload. `pdp serve` re-reads the token file when it changes (every `--token-poll` seconds, default 2) and on SIGHUP, with no restart. A broken edit keeps the old tokens.
- Per-session PDP credentials, minted outside the agent: `agentsec pdp mint-session` and `pdp serve --session-key`. `agentsec.pdp.auth.authenticate()` returns an `Identity(caller, session)`.
- Shared jti replay store: `verify_credential(..., replay=open_store(url, "credentials"))` stops a credential from being replayed across hosts. A store error fails closed.
- `agentsec pdp clear-session --state-dir DIR|--state-url URL --caller NAME [--session ID] [--audit FILE]`: an operator reset of one caller's session taint and call counts. It exits 0 if a session was cleared and 1 if none matched. With `--audit`, it writes a `pdp_session_cleared` record (actor `operator`, CEF severity 3). No client request can do this.

## Changed
- `pdp serve --tokens-file` is optional when `--session-key` is given.
- `--signing-key` and `AGENTSEC_AUDIT_SIGNING_KEY` accept a path, `kms:PATH` or `env:NAME`.
- `agentsec.gateway.bundle.load_public_key` returns a `KeyRing`, which has `Ed25519PublicKey.verify`'s call shape.

## Breaking (upgrade note)
- `kms:` audit chain keys are now unwrapped with `EncryptionContext={"agentsec:purpose": "audit-chain"}`. A ciphertext made without a context still loads (see Deprecated). A key policy that *forbids* any encryption context would now refuse the decrypt. **Upgrade:** re-wrap with `aws kms encrypt --encryption-context agentsec:purpose=audit-chain` (docs/KEYS.md) and allow that context in the key policy.
- Tests or tools that compared minted JWT headers byte for byte now see a `kid` field. **Upgrade:** compare claims, or allow `kid`. The SDK test vectors are regenerated.

## Deprecated
- Credentials, bundles and checkpoints without a `kid` (signed by 0.26) verify against every key with a `DeprecationWarning`. **Upgrade:** re-sign bundles and let credentials expire. Support ends in 2.0.
- `kms:` ciphertexts without the `agentsec:purpose` encryption context load with a `DeprecationWarning`. Support ends in 2.0.
- Checkpoints still carry the old `pub_id` beside `kid`, for 0.26 verifiers. It goes in 2.0.

## Security
- The hook-remote PDP token must not be readable by the agent's user. Docs now say so, and per-session credentials are the recommended mode for agents.
- A KMS-wrapped key unwraps only under its own purpose, and CloudTrail logs the purpose on every unwrap.
