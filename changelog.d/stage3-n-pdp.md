## Fixed

- PDP: `rate_limit` and the write-back data flow (`returns_sensitive` results sent to a `public_sink`, and `dataflow.dlp_results`) now fire at the PDP. The session record in the state store keeps the last hour's call times and the result fingerprints, so a later check on any replica sees them. Before, every check started with an empty window and no fingerprints, so both controls were silently off for PDP and `hook-remote` users. A rate-limited call answers `reason_code: budget.rate_limited`.
