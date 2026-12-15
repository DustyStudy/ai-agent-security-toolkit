"""Lane A: bytes argv parts, memoryview names and dict views are redacted like their text."""

from __future__ import annotations

import pytest

from agentsec.middleware.audit import AuditLogger, FileSink, verify_file

S = "Zq" + "8vW3kLm9" + "Tx"
PW = "pass" + "word"


@pytest.mark.parametrize(
    "argv",
    [
        ["mysql", "--" + PW, S.encode()],
        [b"mysql", b"-u", b"root", b"--" + PW.encode(), S.encode()],
        [bytearray(b"mysql"), memoryview(b"--" + PW.encode()), bytearray(S.encode())],
    ],
)
def test_bytes_argv_redacted_in_file(tmp_path, argv):
    path = tmp_path / "audit.jsonl"
    AuditLogger(FileSink(path), redact=True).log("tool_request", tool="shell", argv=argv)
    assert S not in path.read_text()
    assert verify_file(path).ok
