"""Reading one config file: the size, injection and secret scans, parsing, pinned entries."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import yaml

from agentsec.configscan._base import (
    _JSONC_SUFFIXES,
    _PINNED_WHOLE,
    _YAML_SUFFIXES,
    MAX_FILE_BYTES,
    MAX_SCANNED_CHARS,
    ConfigFinding,
    ConfigItem,
    ConfigScan,
    _load_yaml,
    _no_duplicates,
    _sha256,
    show,
)
from agentsec.configscan.hooks import MAX_ENTRIES, _check_agentsec_hook, _entries
from agentsec.configscan.loaders import (
    _load_env,
    _load_jsonc,
    _load_toml,
    _withhold_secrets,
)
from agentsec.integrations.mcp import strings as _strings
from agentsec.middleware.injection import InjectionScanner
from agentsec.middleware.redact import find_sensitive

# Checks run on each parsed config entry: (scan, item id, entry, the file's "env" table).
# Registration point for the infra linters: agentsec.configscan's __init__ adds the model
# server check here, so core never imports agentsec.configscan.infra.
ENTRY_CHECKS: list[Callable[[ConfigScan, str, Any, Any], None]] = []


def _scan_text(
    scan: ConfigScan,
    item: str,
    text: str,
    scanner: InjectionScanner,
    *,
    injection: bool = True,
    secrets: bool = True,
) -> None:
    limit = min(MAX_SCANNED_CHARS, scanner.max_scan_chars)
    if len(text) > limit:
        scan.findings.append(
            ConfigFinding(item, "oversized", f"{len(text)} chars (max {limit}); not fully scanned")
        )
    if injection:
        result = scanner.scan(text)
        if result.flagged:
            detail = f"score {result.score:.2f}: {', '.join(result.signals)}"
            scan.findings.append(ConfigFinding(item, "injection", detail))
    kinds = sorted({f.kind for f in find_sensitive(text, include_pii=False)}) if secrets else []
    if kinds:
        scan.findings.append(ConfigFinding(item, "secret", f"plaintext {', '.join(kinds)}"))


def _scan_file(scan: ConfigScan, path: Path, rel: str, kind: str, scanner: InjectionScanner) -> Any:
    """Scan one file. Returns its decoded text, or for a config file its parsed data, or None."""
    try:
        # Opened once and checked on the descriptor, so the file cannot be swapped between the
        # check and the read. O_NONBLOCK: opening a FIFO would otherwise wait for a writer.
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                # A device or FIFO has no size: a link to /dev/zero would be read forever.
                scan.findings.append(ConfigFinding(rel, "unparsed", "not a regular file"))
                return None
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        scan.findings.append(ConfigFinding(rel, "unparsed", f"cannot read: {type(exc).__name__}"))
        return None
    if len(raw) > MAX_FILE_BYTES:
        scan.findings.append(ConfigFinding(rel, "oversized", f"over {MAX_FILE_BYTES} bytes"))
        return None
    # Files are fingerprinted as bytes: two invalid UTF-8 sequences decode to the same
    # replacement. A script is pinned on its exact bytes, because to sh and the shebang loader
    # a CR is part of the last word on a line. Only text a model reads has its newlines
    # normalised, so its pin made on Linux matches a Windows checkout; so is opencode.jsonc,
    # whose parser reads a CR as whitespace.
    exact = kind == "file" and path.name.casefold() not in _PINNED_WHOLE
    whole = _sha256(raw if exact else raw.replace(b"\r\n", b"\n"))
    try:
        decoded: str | None = raw.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError:
        decoded = None
    if decoded is not None and "\0" in decoded:
        # ASCII in UTF-16 without a byte order mark is valid UTF-8 with a NUL between letters.
        decoded = None
    if kind == "file":
        scan._add(ConfigItem(rel, kind, whole, f"{len(raw)} bytes"))
        if decoded is not None:
            # A hook script or a command file is text the agent reads or runs. What does not
            # decode (an image) is pinned only.
            # A .gemini/.env is where secrets belong: only injection there is a finding.
            _scan_text(scan, rel, decoded, scanner, secrets=path.name.casefold() != ".env")
        return decoded
    if kind == "instructions":
        if decoded is None:
            # Decoded with replacement, a UTF-16 file is noise to the scanners and still
            # instructions to an agent that detects the encoding.
            scan.findings.append(ConfigFinding(rel, "unparsed", "not valid: not UTF-8 text"))
            return None
        scan._add(ConfigItem(rel, kind, whole, show(decoded.strip().partition("\n")[0])))
        _scan_text(scan, rel, decoded, scanner)
        return decoded
    text = raw.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    dotenv = kind == "env" or path.name.casefold() == ".env"
    if dotenv:
        text = ""  # only its parsed entries, without the secret ones, are scanned
    # The raw text is checked for size and for secrets the parsed entries do not hold, such as
    # one in a TOML comment.
    _scan_text(scan, rel, text, scanner, injection=False)
    try:
        strict = raw.decode("utf-8-sig")
        if dotenv:
            data = _load_env(strict, scan._digests)
        elif path.suffix.lower() == ".toml":
            data = _load_toml(strict)
        elif path.suffix.lower() in _YAML_SUFFIXES:
            data = _load_yaml(strict)
        elif path.name.casefold().endswith(_JSONC_SUFFIXES):
            data = _load_jsonc(strict)  # VS Code reads these as JSON with comments
        else:
            data = json.loads(strict, object_pairs_hook=_no_duplicates)
        _check_agentsec_hook(scan, rel, data)
        if len(_entries(rel, data)) > MAX_ENTRIES:
            detail = f"over {MAX_ENTRIES} entries: not scanned"
            scan.findings.append(ConfigFinding(rel, "oversized", detail))
            return None
        # Read before secrets are withheld: an empty API key must not read as a digest. The
        # details print host values only, never a key.
        file_env = data.get("env") if isinstance(data, Mapping) else None
        scan._servers = None
        for item_id, _, raw in _entries(rel, data):
            for check in ENTRY_CHECKS:
                check(scan, item_id, raw, file_env)
        aider = path.name.casefold() == ".aider.conf.yml"
        pinned = data if dotenv else _withhold_secrets(data, scan._digests, aider=aider)
        for item_id, item_kind, keyed in _entries(rel, pinned):
            # repr, not str, for TOML dates: the date 1979-05-27 and the string "1979-05-27"
            # must not share a fingerprint.
            encoded = json.dumps(keyed, sort_keys=True, ensure_ascii=False, default=repr)
            # The repr alone would give that date and a string spelling its repr one
            # fingerprint, so an entry holding such a value is hashed with a second form that
            # leaves it out. A raw NUL never appears in JSON, so the join is unambiguous.
            typed = json.dumps(keyed, sort_keys=True, ensure_ascii=False, default=lambda _: None)
            hashed = encoded if typed == encoded else encoded + "\0" + typed
            fingerprint = _sha256(hashed.encode("utf-8"))
            scan._add(ConfigItem(item_id, item_kind, fingerprint, show(encoded)))
            # The entry is scanned decoded and with its names: "ghp_..." is a token only
            # after decoding, and a server can be named "ignore all previous instructions".
            # A .env holding secrets is normal: its entries are scanned for injection only, and
            # show() still redacts what they hold.
            entry = encoded + "\n" + "\n".join(_strings(keyed))
            _scan_text(scan, item_id, entry, scanner, secrets=not dotenv)
        # Paths are followed as python-dotenv loads them, expanded through secret names too.
        return _load_env(strict, scan._digests, loaded=True) if dotenv else data
    except (ValueError, RecursionError, yaml.YAMLError) as exc:
        # Fails closed: a file the scanner cannot read is one nobody reviewed. That includes
        # JSON with comments, duplicate keys, invalid UTF-8, nesting too deep to walk, and YAML
        # with an alias, a custom tag or a top level that is not a mapping.
        scan.findings.append(ConfigFinding(rel, "unparsed", f"not valid: {type(exc).__name__}"))
        return None
