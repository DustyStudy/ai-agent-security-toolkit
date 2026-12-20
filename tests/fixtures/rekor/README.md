# Real Rekor answers

Public, read-only responses from the Sigstore public Rekor instance, fetched 2026-12-19 for
`tests/test_rekor_real_fixture.py`. Files are byte-for-byte as served.

- `publicKey.pem`: `GET https://rekor.sigstore.dev/api/v1/log/publicKey` (the log's ECDSA
  P-256 public key; a public key, not a secret).
- `entry-4497203114.json`: `GET https://rekor.sigstore.dev/api/v1/log/entries?logIndex=4497203114`
  (a third party's `dsse` entry in active shard 4550998590437189948, shard-local index
  150138328, with its signed entry timestamp, inclusion proof and checkpoint).
