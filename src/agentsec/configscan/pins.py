"""Pin files: compare a scan with the reviewed pins, accept findings, save and load them."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentsec.configscan._base import PIN_FILE_VERSION, ConfigFinding, ConfigScan, _no_duplicates

# Finding kinds a reviewer can accept: a heuristic match, or a model server set up that way on
# purpose (a LAN server behind an API key). The other kinds mean a secret or an unread entry.
ACCEPTABLE = frozenset({"injection", "modelserver"})


def check_pins(scan: ConfigScan, pins: Mapping[str, str]) -> list[ConfigFinding]:
    """Compare a scan against reviewed pins: what is new, changed or gone."""
    findings: list[ConfigFinding] = []
    for item in scan.items.values():
        pinned = pins.get(item.id)
        if pinned is None:
            findings.append(ConfigFinding(item.id, "new", f"{item.kind}, no pin: {item.summary}"))
        elif pinned != item.fingerprint:
            detail = f"{item.kind} differs from its pin: {item.summary}"
            findings.append(ConfigFinding(item.id, "changed", detail))
    # A removed entry matters too: the hook that is gone may have been a guard.
    for pinned_id in pins:
        if pinned_id in scan.items:
            continue
        detail = "pinned entry is gone"
        if any(i.startswith(pinned_id + "#") for i in scan.items):
            # A YAML config pinned whole by a release that did not parse it, or a config
            # file that had no entries when it was pinned.
            detail = "pinned as a whole file, now listed per entry: review and re-pin"
        findings.append(ConfigFinding(pinned_id, "removed", detail))
    return findings


def acceptance(
    fingerprint: str, reason: str, kinds: tuple[str, ...] = ("injection",)
) -> dict[str, str]:
    """The record of accepted findings of ``kinds`` on one entry. ``reason`` is what the
    reviewer saw that makes them acceptable: an acceptance nobody can explain later is not
    reviewable."""
    if not reason.strip():
        raise ValueError("an acceptance needs a reason")
    if not kinds or not set(kinds) <= ACCEPTABLE:
        raise ValueError(f"only {', '.join(sorted(ACCEPTABLE))} findings can be accepted")
    return {
        "fingerprint": fingerprint,
        "reason": reason.strip(),
        "accepted_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "kinds": ",".join(sorted(set(kinds))),
    }


def _accepted_kinds(record: Mapping[str, str]) -> set[str]:
    # A record from before "kinds" existed accepted an injection finding, nothing else.
    return set(record.get("kinds", "injection").split(","))


def _check_accepted(accepted: Any) -> None:
    fields = {"fingerprint", "reason", "accepted_at"}
    if not isinstance(accepted, dict) or not all(
        isinstance(k, str)
        and isinstance(v, dict)
        and v.keys() in (fields, fields | {"kinds"})
        and all(isinstance(x, str) and x.strip() for x in v.values())
        and _accepted_kinds(v) <= ACCEPTABLE
        for k, v in accepted.items()
    ):
        raise ValueError(
            'config pin file "accepted" must map item ids to a fingerprint, a reason, '
            "accepted_at and optionally kinds (injection, modelserver), all non-empty strings"
        )


def split_accepted(
    scan: ConfigScan, accepted: Mapping[str, Mapping[str, str]]
) -> tuple[list[ConfigFinding], list[ConfigFinding]]:
    """The scan's findings as (blocking, accepted).

    ``accepted`` maps an item id to the :func:`acceptance` a human gave its ``injection`` or
    ``modelserver`` findings. It waives the kinds the record names only, and only while the
    entry still has that fingerprint: a plaintext secret should be removed, and the other kinds
    mean the entry was not fully read. Take ``accepted`` from the reviewed pin file, never from
    the scanned tree.
    """
    blocking: list[ConfigFinding] = []
    waived: list[ConfigFinding] = []
    for f in scan.findings:
        item = scan.items.get(f.item)
        record = accepted.get(f.item)
        ok = (
            f.kind in ACCEPTABLE
            and item is not None
            and record is not None
            and record.get("fingerprint") == item.fingerprint
            and f.kind in _accepted_kinds(record)
        )
        (waived if ok else blocking).append(f)
    return blocking, waived


def save_pins(
    path: str | Path,
    pins: Mapping[str, str],
    accepted: Mapping[str, Mapping[str, str]] | None = None,
) -> None:
    payload: dict[str, Any] = {"version": PIN_FILE_VERSION, "items": dict(pins)}
    if accepted:
        payload["accepted"] = {k: dict(v) for k, v in accepted.items()}
        _check_accepted(payload["accepted"])  # nothing is stored without a reason
    _write_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _write_atomic(path: str | Path, text: str) -> None:
    """Write ``text`` beside ``path`` and rename it over, so a failed write leaves the old
    pins in place rather than a truncated file."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with open(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _load(path: str | Path, key: str) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)
    if isinstance(raw, dict) and raw.get("version") == 1:
        # Version 1 kept an acceptance as a bare fingerprint: nothing says who waived the
        # finding or why, so it is not carried over.
        raise ValueError(
            "config pin file is version 1, which records no reason for accepted findings: "
            "review the entries, delete the file and write it again with --update-pins, "
            "re-accepting each false positive with --accept ITEM_ID --reason TEXT"
        )
    if not isinstance(raw, dict) or raw.get("version") != PIN_FILE_VERSION:
        raise ValueError(f"unsupported config pin file (expected version {PIN_FILE_VERSION})")
    items = raw.get("items")
    if not isinstance(items, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in items.items()
    ):
        raise ValueError('config pin file "items" must map item ids to fingerprint strings')
    # "accepted" is optional. When present it is validated on every load: a malformed
    # acceptance is never silently ignored.
    _check_accepted(raw.get("accepted", {}))
    section: dict[str, Any] = raw.get(key, {})
    return section


def load_pins(path: str | Path) -> dict[str, str]:
    return _load(path, "items")


def load_accepted(path: str | Path) -> dict[str, dict[str, str]]:
    """Accepted injection false positives from a pin file: item id to :func:`acceptance`."""
    return _load(path, "accepted")
