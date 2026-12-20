## Fixed

- Audit redaction cost is bounded per field and per record. Each string (a data value, a data key, a top-level text field, each argv part) is cut to its kept length plus `REDACT_LOOKAHEAD` (4096) characters before it is redacted, so a 200 KB field costs what an 8 KB one does (adversarial `value=` input with an escape: 13.9 s to 0.44 s; as an argv part: 8.0 s to 0.31 s). A secret across `max_field_chars` is still read whole. Of a cut string the record keeps up to `REDACT_LOOKAHEAD` characters less, so a secret the cut split cannot shift into view after a long redaction before it.
- `MAX_RECORD_CHARS` (1 MiB): the characters one audit record redacts. Redaction CPU grows with characters, so a character budget bounds it where a field count would not. Past it every key, value and argv run is written as `[TRUNCATED:record_cap]`, never unredacted.

## Changed

- For a string longer than `max_field_chars` + 4096, the audit `sha256` covers the redacted first `max_field_chars` + 4096 characters only (it covered the whole redacted text). `length` is still the whole text's length (the redacted part plus the cut tail).
