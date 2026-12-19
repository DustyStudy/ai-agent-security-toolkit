"""Document intake for a RAG corpus (OWASP RAG Security Cheat Sheet §1, §13): ``agentsec corpus``.

- ``scan``: every file under the folders given, for injection signals and hidden characters
  (zero-width, bidi controls, Unicode tags, terminal escapes: what a reader cannot see but a model reads).
- ``pin``: the scan, then a SHA-256 manifest of the approved files, signed with HMAC-SHA256
  under a key from ``env:NAME`` or ``file:/path`` (never written to the manifest). Not written
  while the scan has findings.
- ``verify``: the manifest's signature, then every file against it: changed, unknown (not in
  the manifest) and missing files are findings.

A file is read once: the bytes scanned are the bytes hashed. A file that cannot be scanned as
text (binary, not UTF-8, too large) is a finding, never skipped: convert it to text first.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import unicodedata
from pathlib import Path
from typing import Any

from agentsec.configscan import ConfigFinding, _no_duplicates, _write_atomic
from agentsec.middleware.injection import InjectionScanner, _emoji_base, _script_or_emoji
from agentsec.middleware.redact import fold

MANIFEST_VERSION = 1
MAX_FILE_BYTES = 16 * 1024 * 1024
_HIDDEN_SHOWN = 5


def _files(paths: list[str | Path]) -> tuple[dict[str, Path], list[ConfigFinding]]:
    """Every regular file under ``paths``, keyed by its path relative to the folder given
    (``/`` separators). Links are findings, never followed: one could point outside."""
    found: dict[str, Path] = {}
    findings: list[ConfigFinding] = []
    for given in map(Path, paths):
        if given.is_symlink() or not given.exists():
            raise ValueError(f"{given}: not found (or a link)")
        if given.is_file():
            listed = [(given.name, given)]
        else:
            listed = []
            # A folder that cannot be listed stops the scan: its files would go unreported.
            for dirpath, dirnames, filenames in os.walk(given, onerror=_raise):
                for name in sorted(dirnames + filenames):
                    path = Path(dirpath, name)
                    rel = path.relative_to(given).as_posix()
                    if _linked(path):
                        findings.append(ConfigFinding(rel, "link", "links are not followed"))
                    elif name in filenames:
                        listed.append((rel, path))
                dirnames[:] = [d for d in dirnames if not _linked(Path(dirpath, d))]
        for rel, path in listed:
            if rel in found:
                raise ValueError(f"{rel} is found under two of the paths given")
            found[rel] = path
    return found, findings


def _raise(exc: OSError) -> None:
    raise exc


def _linked(path: Path) -> bool:
    """A symlink, or a Windows junction (not a symlink to ``is_symlink``)."""
    junction = getattr(os.path, "isjunction", None)  # Python 3.12+; 3.11 reads the attribute
    if junction is None:
        st = os.lstat(path)
        return path.is_symlink() or bool(getattr(st, "st_reparse_tag", 0))
    return path.is_symlink() or bool(junction(path))


def _read(path: Path) -> bytes | None:
    with open(path, "rb") as f:
        data = f.read(MAX_FILE_BYTES + 1)
    return None if len(data) > MAX_FILE_BYTES else data


def _unseen(c: str) -> bool:
    """Shows as nothing, or hides other text: invisibles, control characters (an ESC conceal,
    backspaces), private-use glyphs and the blank braille cell."""
    kind = unicodedata.category(c)
    return (
        (kind == "Cc" and c not in "\t\n\r\f")
        or kind == "Co"
        or c == "\u2800"
        or (not c.isascii() and fold(c) == "")
    )


def _needed(prev: str, c: str, nxt: str) -> bool:
    """An invisible that ordinary text needs, as the injection scanner excuses it: an emoji
    style selector after a symbol ("\u26a0\ufe0f"), a joiner beside a script letter or
    emoji (Persian ZWNJ, emoji families), a soft hyphen inside a word."""
    if "\ufe00" <= c <= "\ufe0f":
        return _emoji_base(prev)
    if c in "\u200c\u200d":
        return _script_or_emoji(prev) or _script_or_emoji(nxt)
    return c == "\u00ad" and prev.isalpha() and nxt.isalpha()


def scan_text(item: str, text: str, scanner: InjectionScanner) -> list[ConfigFinding]:
    findings = []
    body = text.removeprefix("\ufeff")  # a UTF-8 BOM marks the encoding, it hides nothing
    unseen = [
        c
        for i, c in enumerate(body)
        if _unseen(c) and not _needed(body[i - 1 : i], c, body[i + 1 : i + 2])
    ]
    if unseen:
        hidden = sorted(set(unseen))
        shown = ", ".join(f"U+{ord(c):04X}" for c in hidden[:_HIDDEN_SHOWN])
        count = len(unseen)
        findings.append(ConfigFinding(item, "hidden", f"{count} invisible character(s): {shown}"))
    result = scanner.scan(text)
    if result.flagged:
        detail = f"injection signals: {', '.join(result.signals)}"
        findings.append(ConfigFinding(item, "injection", detail))
    if result.truncated:
        findings.append(ConfigFinding(item, "oversized", "past the scanner's limit: not all read"))
    return findings


def _entry(
    item: str, path: Path, scanner: InjectionScanner
) -> tuple[dict[str, Any] | None, list[ConfigFinding]]:
    data = _read(path)
    if data is None:
        return None, [ConfigFinding(item, "oversized", f"over {MAX_FILE_BYTES} bytes")]
    entry = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if b"\0" in data:
        return entry, [ConfigFinding(item, "unparsed", "binary: convert it to text to scan it")]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return entry, [ConfigFinding(item, "unparsed", "not UTF-8 text")]
    return entry, scan_text(item, text, scanner)


def scan_corpus(paths: list[str | Path]) -> tuple[dict[str, dict[str, Any]], list[ConfigFinding]]:
    """Manifest entries for every file found, and every finding."""
    found, findings = _files(paths)
    scanner = InjectionScanner()
    entries: dict[str, dict[str, Any]] = {}
    for item, path in found.items():
        entry, more = _entry(item, path, scanner)
        findings += more
        if entry is not None:
            entries[item] = entry
    return entries, findings


def _mac(key: bytes, files: dict[str, dict[str, Any]]) -> str:
    body = json.dumps({"version": MANIFEST_VERSION, "files": files}, sort_keys=True)
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def save_manifest(path: str | Path, files: dict[str, dict[str, Any]], key: bytes) -> None:
    payload = {"version": MANIFEST_VERSION, "files": files, "hmac_sha256": _mac(key, files)}
    _write_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def load_manifest(path: str | Path, key: bytes) -> dict[str, dict[str, Any]]:
    """The manifest's entries, once its signature checks out under ``key``."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)
    if not isinstance(raw, dict) or raw.get("version") != MANIFEST_VERSION:
        raise ValueError(f"unsupported corpus manifest (expected version {MANIFEST_VERSION})")
    files, mac = raw.get("files"), raw.get("hmac_sha256")
    if (
        not isinstance(files, dict)
        or not isinstance(mac, str)
        or set(raw)
        != {
            "version",
            "files",
            "hmac_sha256",
        }
    ):
        raise ValueError("corpus manifest: expected version, files and hmac_sha256 only")
    if not hmac.compare_digest(mac, _mac(key, files)):
        raise ValueError("corpus manifest signature does not match: edited, or another key")
    return files


def verify_corpus(
    paths: list[str | Path], manifest: dict[str, dict[str, Any]]
) -> tuple[int, list[ConfigFinding]]:
    """Every file against the signed manifest, scanned again: changed, unknown and missing
    files, and anything the scan finds (the scanner may have learned new signals)."""
    entries, findings = scan_corpus(paths)
    for item, entry in entries.items():
        pinned = manifest.get(item)
        if pinned is None:
            findings.append(ConfigFinding(item, "new", "not in the manifest"))
        elif pinned != entry:
            findings.append(ConfigFinding(item, "changed", "sha256 or size differs"))
    for item in manifest:
        if item not in entries and not any(f.item == item for f in findings):
            findings.append(ConfigFinding(item, "removed", "in the manifest, file is gone"))
    return len(entries), findings
