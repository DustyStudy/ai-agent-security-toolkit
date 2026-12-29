# Keys and rotation

agentsec signs four things. Each signature carries a key id (`kid`), each verifier can hold
several keys, and so each key rotates without downtime: the new key starts signing while
the old one still verifies, and the old one is retired once nothing it signed is still in use.

| What | Signs with | Verifies with | Where the kid lives |
|---|---|---|---|
| Scoped credentials (PDP → tool servers) | `pdp serve --signing-key` | `verify_credential(token, keys, ...)` in a tool server, or an SDK | JWT header `kid` |
| Per-session PDP credentials (orchestrator → PDP) | `pdp mint-session --key` | `pdp serve --session-key` | JWT header `kid` |
| Policy bundles | `agentsec bundle sign` | gateway `bundle.public_key_file` | `manifest.sig` → `kid` |
| Audit checkpoints | `AGENTSEC_AUDIT_SIGNING_KEY` | `agentsec audit verify --pubkey` | checkpoint `kid` (signed) |

PDP bearer tokens are not signatures. They rotate by editing the token file (see below).

## Key ids

`kid` is the first 16 hex characters of SHA-256 over the raw 32-byte Ed25519 public key (or
over the HMAC key bytes, for the audit chain key). `agentsec pdp keygen` prints it. In Python:
`agentsec.keys.kid_for(key)`.

## Several keys in one file

Every place that takes a public key file accepts a PEM file with several keys, one
`-----BEGIN PUBLIC KEY-----` block each. That file is the key ring. The signature's `kid`
picks the key. In Python, `agentsec.keys.KeyRing(signing=..., verify=[...])` holds the
same thing and goes anywhere a public key goes.

## Storing private keys

A signing key can be loaded from any of these:

- **A PEM file, unencrypted.** Mode 0600, owned by the service user.
- **A PEM file, encrypted.** Make it with `agentsec pdp keygen --out k.pem --encrypt`. The
  passphrase comes from `AGENTSEC_KEY_PASSPHRASE_FILE` (a file only its owner can read) or
  `AGENTSEC_KEY_PASSPHRASE`. agentsec never takes a passphrase on the command line, where
  other users can read it in the process list.
- **`env:NAME`.** The PEM text is in environment variable `NAME`.
- **`kms:PATH`.** An Ed25519 key wrapped by AWS KMS
  (`pip install "ai-agent-security-toolkit[aws-kms]"`). Make it with
  `agentsec pdp keygen --out k.kms --kms-key-id alias/agentsec-pdp`. At start-up agentsec
  calls `kms:Decrypt` with `EncryptionContext={"agentsec:purpose": "signing-key"}`, so the
  key's policy can require that context, CloudTrail records it, and a ciphertext made for
  another purpose does not unwrap. Grant the service role `kms:Decrypt` with condition
  `kms:EncryptionContext:agentsec:purpose = signing-key`, and nothing else. Use an ARN or
  alias in any partition (GovCloud included). agentsec builds no ARNs itself.

The audit chain key's `kms:PATH` (`AGENTSEC_AUDIT_KEY=kms:...`) is unwrapped with
`agentsec:purpose = audit-chain`. Make one with:

```
aws kms encrypt --key-id alias/agentsec-audit --plaintext fileb://chain.key \
  --encryption-context agentsec:purpose=audit-chain --query CiphertextBlob --output text > chain.kms
```

A ciphertext from before 1.0, made without the context, still unwraps, with a
`DeprecationWarning`. Re-wrap it before 2.0.

## FIPS endpoints

agentsec makes two kinds of AWS client: KMS, for `kms:` keys, and S3, for the
[checkpoint anchors](AUDIT.md#3-signed-checkpoints-and-automatic-anchoring). Region,
credentials and endpoint are boto3's own settings, and boto3 does not use FIPS endpoints
unless told to, in GovCloud either. To require them, set AWS's own variable; agentsec has none
of its own:

```bash
export AWS_USE_FIPS_ENDPOINT=true
export AWS_DEFAULT_REGION=us-gov-west-1   # or the profile's region; boto3 does not read AWS_REGION
```

boto3 can ignore that variable without an error, so agentsec checks the client it gets:

| `AWS_USE_FIPS_ENDPOINT` | What agentsec does when it makes an S3 or KMS client |
|---|---|
| `true` (any case) | Refuses to start unless a region is set, boto3 has FIPS on, and the endpoint is the service's FIPS endpoint in that region, over HTTPS |
| any other value, such as `1` or `yes` | Refuses to start: boto3 reads only `true` as on |
| unset or empty | Starts. In a `us-gov-*` region it logs a warning, unless the AWS config file turns FIPS endpoints on (`use_fips_endpoint = true`) |
| `false` | Starts, with no warning |

- An override (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_S3`, `endpoint_url` in the config file)
  wins over the FIPS setting in boto3, so with `true` it must name a FIPS host: a dual-stack one,
  or a FIPS interface endpoint such as `vpce-....s3-fips.us-gov-west-1.vpce.amazonaws.com`.
- The FIPS regions are the ones the installed boto3 lists. For S3 those are US, Canada and
  GovCloud regions, and some isolated ones. If AWS has added one since, upgrade boto3.
- The check reads the client's configuration. It does not connect.
- Not checked: a client you pass in yourself (`client=`, `kms_client=`), the calls boto3 makes to
  get credentials (STS, SSO), and everything that is not S3 or KMS, such as model upstreams,
  SIEM feeds and Rekor.
- The gateway image has no boto3, so `kms:` keys and S3 anchors do not work in it.

### What is and is not FIPS 140 validated

agentsec claims no FIPS 140 validation. NIST SP 800-53 SC-13 and AU-9(3) ask for cryptography
that meets your requirements; which module that is, is the deployer's choice.

- agentsec has no FIPS 140 certificate, and does not set or check a FIPS mode.
- `hashlib`, `hmac` and `ssl` (the audit chain's SHA-256 and HMAC-SHA256, and TLS) use the
  OpenSSL that Python links. They are validated only if you supply a validated module running in
  its approved mode.
- PyPI `cryptography` wheels bundle their own OpenSSL, separate from the system's. An operating
  system in FIPS mode therefore does not cover Ed25519 signing (checkpoints, bundles, credentials).
- The gateway image is built on `python:3.13-alpine`. No validation is claimed for it.
- An AWS FIPS endpoint covers AWS's end of the TLS connection, not the client's.
- An approved algorithm is not a validated module.
- BLAKE2b, which is not a FIPS-approved hash, makes cache and fingerprint keys only. The audit
  log's integrity does not depend on it.

## Rotation runbooks

### Scoped credentials (PDP signing key)

1. `agentsec pdp keygen --out pdp-2027.key` (add `--encrypt` or `--kms-key-id`).
2. Append `pdp-2027.key.pub` to every tool server's verify key file, so the file holds the
   old and new keys. Deploy the tool servers.
3. Point `pdp serve --signing-key` at the new key and restart the PDP replicas one at a
   time. Credentials live at most 300 s, and either key verifies meanwhile.
4. After the longest credential TTL plus clock leeway (about 5 minutes), remove the old
   public key from the tool servers' files.

Tool servers on several hosts should share one replay store, so a credential used on one
host cannot be replayed on another:
`verify_credential(..., replay=open_store("redis://...", "credentials"))`. A store that
cannot answer fails closed.

### Per-session PDP credentials (recommended for agents)

A static PDP token on the agent's host is readable by whatever runs as the agent's user,
the agent included. So **the hook-remote token file must not be readable by the agent's
user.** In practice the agent and its hook run as the same user, so the recommended mode is
a credential that only works for one session and a short time:

1. Keep the session signing key on the orchestrator that starts agents, never on the
   agent's host: `agentsec pdp keygen --out session.key --encrypt`.
2. Start the PDP with `--session-key session.key.pub` (with or without `--tokens-file`).
3. For each agent session, outside the agent, run
   `agentsec pdp mint-session --key session.key --caller build-agent --session <id> --ttl 3600`
   and hand the output to the hook as `AGENTSEC_PDP_TOKEN` (or `--token-file`).
4. The PDP authenticates the credential as its caller (`agentsec.pdp.auth.Identity` also
   carries the bound session). A leaked credential expires within the TTL (at most 24 h) and
   cannot reach another caller's state.

To rotate the session key, append the new public key to the `--session-key` file and
restart the PDP. Then mint with the new key, and drop the old public key after the longest
TTL.

### PDP bearer tokens (static)

Token file lines: `<caller> <token> [expires=2027-03-31T00:00:00Z]`. The PDP re-reads the
file when its contents change (checked every `--token-poll` seconds, default 2, on
every OS) and at once on `SIGHUP` (POSIX). No restart is needed:

1. Add a line with the new token for the same caller.
2. Move the client to the new token.
3. Delete the old line, or give it `expires=` from the start.

An expired token gets the same 401 as an unknown one. Revocation always wins:

- **Empty file** (or only comments): no static tokens are accepted. Logs `holds no tokens`.
- **Deleted file**: no static tokens are accepted until the file is back. Logs `is gone`.
- **File that does not parse** (a typo): logs `pdp token file ... not parsed` and keeps only the
  tokens it had whose own line is still valid. A line you deleted, commented out, let expire
  or mistyped is revoked. A token you added only takes effect once the file parses.
- **File that cannot be read** (permissions): no static tokens until a read succeeds.

Per-session credentials (`--session-key`) still work in each of these cases. To revoke
everything at once, empty the file.

The Envoy endpoint (`/envoy/ext_authz/*`, header `x-agentsec-pdp-token`) takes static tokens
only. A per-session credential gets 401 there, because on that endpoint the session comes
from the client's identity header, not from the credential.

### Policy bundles

1. Generate a new Ed25519 key pair and append the public key to the gateway's
   `bundle.public_key_file`, so it holds the old and new keys. The gateway re-reads keys at
   restart, so roll the replicas.
2. Sign new bundles with the new key: `agentsec bundle sign DIR --key ...`
   (`--key` takes `env:` or `file:`; an encrypted PEM reads `AGENTSEC_KEY_PASSPHRASE[_FILE]`).
3. Once every published bundle is signed with the new key, remove the old public key.

### Audit checkpoints

1. Generate a new key, append its public key to the PEM file you pass to
   `agentsec audit verify --pubkey`, and keep the old key in it for as long as you keep
   checkpoints the old key signed.
2. Point `AGENTSEC_AUDIT_SIGNING_KEY` at the new key (a path, `kms:PATH` or `env:NAME`) and
   restart the agent. New checkpoints carry the new `kid`. A directory of mixed checkpoints
   verifies against the combined file.

The audit chain HMAC key rotates with `agentsec audit-rotate`. See docs/AUDIT.md.

## Signatures from before 1.0

Credentials, bundles and checkpoints signed by agentsec 0.26 have no `kid`. They still
verify against every key in the ring, with a `DeprecationWarning`, until 2.0. Re-sign bundles
and let credentials expire. Old checkpoints stay verifiable while their public key is in
the file. New checkpoints still carry `pub_id`, so a 0.26 verifier can read them.

## Not covered yet

- KMS `Sign` with an asymmetric KMS key: agentsec unwraps a KMS-wrapped Ed25519 key instead,
  so the wire format and the SDKs stay the same.
- The Go, TypeScript and Java SDK verifiers take one public key. Rotating there means
  running two verifiers or restarting the tool server with the new key after step 3.
- Post-quantum signatures: everything is Ed25519.
