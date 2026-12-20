## Security

- Approvers: the self-approval check compares the requester and the approver after trimming spaces, NFKC normalisation and case folding, so ` Alice`, `ＡＬＩＣＥ` and `alice` are the same person. An empty `requester` is refused. With an `identity` and no `requester`, the approver logs a warning at start-up: the self-approval check is off. Known gap: `requester` is one name per approver, not bound per request; run one approver per requesting user if four eyes matter.
- Approvers: `identity: {proxy_jwt: {...}}` goes through the same checks as the gateway's `identity.proxy_jwt` (leeway capped at 60 s, `jwks_url` https unless loopback, asymmetric algorithms only).
- `memory://` state store drops expired keys in an amortised sweep, so failed-authentication counters and `jti` replay keys no longer grow without bound.
- First-run audit chain key: the key is written to a temp file and hard-linked into place, never replacing a key another process made first, so a concurrent first start never reads an empty key. On Windows the owner-only ACL goes on the empty file before the key is written.
- Key files (`file:` chain keys, `file:` signing keys, `AGENTSEC_KEY_PASSPHRASE_FILE`): on POSIX, refused unless owned by the current user (or root), as well as mode 0600; checked on the opened file.
- SQLite state store: an existing state file is set to mode 0600 when opened (POSIX).
- `agentsec.keys.kms.unwrap(..., key_id=...)` passes `KeyId` to KMS `Decrypt`, so KMS refuses a ciphertext made under another key. Without `key_id` it works as before.
- Recommendation (docs/KEYS.md, for its owner to add): a passphrase in `AGENTSEC_KEY_PASSPHRASE` or a PEM in an `env:` variable stays in the process environment, readable by child processes and `/proc/<pid>/environ` of the same user. agentsec does not remove it, because a key reload reads it again. On agent hosts use `AGENTSEC_KEY_PASSPHRASE_FILE`, `file:` or `kms:` keys.

## Changed

- SQLite state store: a failed purge of expired rows after a write is logged (`agentsec.state`), not raised: the write itself already succeeded.

## Breaking (upgrade note)

- **Windows first-run audit key:** if the owner-only ACL cannot be set (`icacls` missing or failing), start-up now fails instead of warning. Upgrade: set `AGENTSEC_AUDIT_KEY=file:/path` (or `env:NAME`, `kms:PATH`) to a key made with `agentsec audit-keygen` that you have restricted yourself, or `AGENTSEC_AUDIT_KEY=none` to run unkeyed.
- **Key file owner (POSIX):** a `file:` key or passphrase file owned by another user (not root) is refused. Upgrade: `chown` it to the user agentsec runs as.
- **Approver `requester`:** a blank `requester` (empty or spaces) is a `ValueError`.
