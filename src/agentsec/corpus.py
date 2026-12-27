"""Document intake for a RAG corpus (OWASP RAG Security Cheat Sheet §1, §13): ``agentsec corpus``.

- ``scan``: every file under the folders given, for injection signals and hidden characters
  (zero-width, bidi controls, Unicode tags, terminal escapes: what a reader cannot see but a model reads).

A file that cannot be scanned as text (binary, PDF, RTF, encoded mail, uuencoded, not UTF-8,
too large) is a finding, never skipped: convert it to text first.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from pathlib import Path
from typing import Any

from agentsec._files import read_regular
from agentsec.configscan import ConfigFinding, walk
from agentsec.middleware.injection import InjectionScanner
from agentsec.middleware.injection import emoji_base as _emoji_base
from agentsec.middleware.injection import script_or_emoji as _script_or_emoji
from agentsec.middleware.redact import fold

MAX_FILE_BYTES = 16 * 1024 * 1024
_HIDDEN_SHOWN = 5
# Mail (also MHTML and mbox): by its name, or a header as its first line. Its text is encoded by
# any transfer encoding but the three that leave it as it is, or by an encoded word (RFC 2047).
_MAIL_NAMES = (".eml", ".mht", ".mhtml", ".mbox")
_MAIL_HEAD = re.compile(r"From |[!-9;-~]+[ \t]*:")
_MAIL_ENCODED = re.compile(
    r"(?:\A|[\r\n])content-transfer-encoding[ \t]*:"
    r"(?!\s*(?:7bit|8bit|binary)[ \t]*(?:[\r\n]|\Z))"
    r"|=\?[^?\s]{1,75}\?[bq]\?",
    re.IGNORECASE,
)
# "begin 644 name", then a line of data, which has no lower-case letters: prose has.
_UUENCODED = re.compile(
    r"(?:\A|[\r\n])(?:begin-base64[ \t]+[0-7]{3,4}[ \t]"
    r"|begin[ \t]+[0-7]{3,4}[ \t][^\r\n]*(?:\r\n?|\n)[!-`][ -`]*(?:[\r\n]|\Z))"
)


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
            for folder, _, names, links in walk(given, _raise):
                for name, link in sorted([(n, False) for n in names] + [(n, True) for n in links]):
                    path = Path(folder, name)
                    rel = path.relative_to(given).as_posix()
                    if link:
                        findings.append(ConfigFinding(rel, "link", "links are not followed"))
                    else:
                        listed.append((rel, path))
        for rel, path in listed:
            if rel in found:
                raise ValueError(f"{rel} is found under two of the paths given")
            found[rel] = path
    return found, findings


def _raise(exc: OSError) -> None:
    raise exc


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


def _encoded(path: Path, data: bytes, text: str) -> str | None:
    """What a file that is itself plain text, but holds its text encoded, is (None: neither)."""
    body, kind = text.lstrip("\ufeff \t\r\n"), path.suffix.lower()
    # PDF parsers look for the header in the first 1024 bytes, and some do without it: so the
    # name counts too.
    if b"%PDF-" in data[:1024] or body.startswith("{\\rtf") or kind in (".pdf", ".rtf"):
        return "PDF or RTF"
    if (kind in _MAIL_NAMES or _MAIL_HEAD.match(body)) and _MAIL_ENCODED.search(body):
        return "mail with encoded text"
    return "uuencoded" if _UUENCODED.search(body) else None


def _entry(
    item: str, path: Path, scanner: InjectionScanner
) -> tuple[dict[str, Any] | None, list[ConfigFinding]]:
    data = read_regular(path, MAX_FILE_BYTES)
    if data is None:  # a FIFO, a device
        return None, [ConfigFinding(item, "unparsed", "not a regular file")]
    if len(data) > MAX_FILE_BYTES:
        return None, [ConfigFinding(item, "oversized", f"over {MAX_FILE_BYTES} bytes")]
    entry = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if b"\0" in data:
        return entry, [ConfigFinding(item, "unparsed", "binary: convert it to text to scan it")]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return entry, [ConfigFinding(item, "unparsed", "not UTF-8 text")]
    findings = scan_text(item, text, scanner)
    if what := _encoded(path, data, text):
        findings.append(ConfigFinding(item, "unparsed", f"{what}: convert it to text to scan it"))
    return entry, findings


def scan_corpus(paths: list[str | Path]) -> tuple[dict[str, dict[str, Any]], list[ConfigFinding]]:
    """Size and SHA-256 of every file found, and every finding."""
    found, findings = _files(paths)
    scanner = InjectionScanner()
    entries: dict[str, dict[str, Any]] = {}
    for item, path in found.items():
        entry, more = _entry(item, path, scanner)
        findings += more
        if entry is not None:
            entries[item] = entry
    return entries, findings
