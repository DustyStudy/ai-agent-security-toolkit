"""Pin and verify local model files by size and SHA-256.

A swapped or tampered GGUF/safetensors file reaches the model runtime's parser before
anything else sees it. ``agentsec model pin`` records what a human reviewed; ``agentsec model
verify`` fails when a file was added, changed or removed since. Files are hashed only: their
contents are never loaded or parsed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from agentsec.configscan import (
    ConfigFinding,
    _link_leaves,
    _linked,
    _no_duplicates,
    _write_atomic,
    show,
)

MODEL_PIN_VERSION = 1
MODEL_SUFFIXES = (".gguf", ".safetensors", ".bin", ".pt", ".pth", ".onnx")
# Ollama stores every layer under its own digest: ~/.ollama/models/blobs/sha256-<hex>.
_BLOB = re.compile(r"sha256-([0-9a-f]{64})")
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _is_model(path: Path, root: Path) -> bool:
    name = path.name
    return (
        name.lower().endswith(MODEL_SUFFIXES)
        or bool(_BLOB.fullmatch(name))
        or _manifest(path, root)
    )


def _manifest(path: Path, root: Path) -> bool:
    """An Ollama manifest: any file under a ``manifests`` folder that has a ``blobs`` sibling,
    both inside ``root``. It names the blobs a tag loads, so pointing it at another pinned
    blob swaps the model. Every such ancestor is tried: a model may itself be named
    "manifests" (``manifests/registry.ollama.ai/manifests/x/latest``)."""
    for parent in path.relative_to(root).parents:
        if parent.name == "manifests":
            blobs = root / parent.parent / "blobs"
            # lstat first: a "blobs" link to \\host\share is not stat-ed.
            if not _linked(blobs) and blobs.is_dir():
                return True
    return False


def find_models(paths: list[str | Path]) -> tuple[dict[str, Path], list[ConfigFinding]]:
    """Every model file under ``paths``, keyed by its POSIX path relative to the path it was
    found under (a file named directly is keyed by its name). A link, or junction, that leaves
    that path is not followed and is a finding; one that stays inside it is walked anyway.
    A path given that is itself a link or junction is a finding and is not stat-ed or opened.
    ``.git`` is walked like any folder: a model file inside it is still a model file."""
    found: dict[str, Path] = {}
    findings: list[ConfigFinding] = []
    for given in paths:
        root = Path(given)
        # Before anything that follows links: a named link to \\host\share would send the
        # user's credentials there on the first stat.
        if _linked(root):
            detail = "a link or junction named as a path: not followed; name its target"
            findings.append(ConfigFinding(str(root), "link", detail))
            continue
        if not root.exists():
            raise FileNotFoundError(f"no such file or directory: {root}")
        listed: list[tuple[str, Path]] = []
        if root.is_file():
            listed.append((root.name, root))
        else:
            real_root = os.path.realpath(root)

            def unreadable(exc: OSError, root: Path = root) -> None:
                rel = Path(os.path.relpath(exc.filename or root, root)).as_posix()
                findings.append(ConfigFinding(rel, "unreadable", "cannot list directory"))

            for directory, subdirs, names in os.walk(root, onerror=unreadable):
                for name in sorted(subdirs):
                    sub = Path(directory, name)
                    if _linked(sub):
                        subdirs.remove(name)  # os.walk would descend a junction, loop or not
                        if _link_leaves(sub, (real_root,)):
                            rel = sub.relative_to(root).as_posix()
                            detail = f"a link out of {show(str(root))}: not followed"
                            findings.append(ConfigFinding(rel, "link", detail))
                for name in sorted(names):
                    path = Path(directory, name)
                    if not _is_model(path, root):
                        continue
                    rel = path.relative_to(root).as_posix()
                    # Not stat-ed or opened: a link to \\host\share sends the user's credentials.
                    if _linked(path) and _link_leaves(path, (real_root,)):
                        detail = f"a link out of {show(str(root))}: not followed"
                        findings.append(ConfigFinding(rel, "link", detail))
                        continue
                    listed.append((rel, path))
        for rel, path in listed:
            if rel in found:
                raise ValueError(f"{show(rel)} is found under two of the paths given")
            found[rel] = path
    return found, findings


def hash_file(path: Path) -> tuple[int, str]:
    """Size and SHA-256 of one open handle, so both describe the same file. Streamed."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        return size, hashlib.file_digest(f, "sha256").hexdigest()


def _blob_finding(item: str, sha256: str) -> ConfigFinding | None:
    named = _BLOB.fullmatch(item.rsplit("/", 1)[-1])
    if named and named.group(1) != sha256:
        detail = f"content sha256 is {sha256}, not the digest its name claims"
        return ConfigFinding(item, "mismatch", detail)
    return None


def pin_models(
    paths: list[str | Path], old: dict[str, dict[str, Any]] | None = None, source: str | None = None
) -> tuple[dict[str, dict[str, Any]], list[ConfigFinding]]:
    """Entries for every model file found. ``source`` is recorded on each; without it, an
    entry whose hash is unchanged keeps the source ``old`` recorded."""
    found, findings = find_models(paths)
    entries: dict[str, dict[str, Any]] = {}
    for item, path in found.items():
        size, sha256 = hash_file(path)
        if bad := _blob_finding(item, sha256):
            findings.append(bad)
        entry: dict[str, Any] = {"size": size, "sha256": sha256}
        prior = (old or {}).get(item, {})
        kept = source or (prior.get("source") if prior.get("sha256") == sha256 else None)
        if kept:
            entry["source"] = kept
        entries[item] = entry
    return entries, findings


def verify_models(
    paths: list[str | Path], pins: dict[str, dict[str, Any]]
) -> tuple[int, list[ConfigFinding]]:
    """Compare the model files found with reviewed pins: what is new, changed or gone."""
    found, findings = find_models(paths)
    for item, path in found.items():
        pinned = pins.get(item)
        if pinned is None:
            findings.append(ConfigFinding(item, "new", "model file, no pin"))
            continue
        size, sha256 = hash_file(path)
        if size != pinned["size"]:
            detail = f"size {size}, pinned {pinned['size']}"
            findings.append(ConfigFinding(item, "changed", detail))
        elif sha256 != pinned["sha256"]:
            findings.append(ConfigFinding(item, "changed", "sha256 differs from its pin"))
        if bad := _blob_finding(item, sha256):
            findings.append(bad)
    for item in pins:
        if item not in found:
            findings.append(ConfigFinding(item, "removed", "pinned file is gone"))
    return len(found), findings


def save_model_pins(path: str | Path, entries: dict[str, dict[str, Any]]) -> None:
    payload = {"version": MODEL_PIN_VERSION, "models": entries}
    _write_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def load_model_pins(path: str | Path) -> dict[str, dict[str, Any]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)
    if not isinstance(raw, dict) or raw.get("version") != MODEL_PIN_VERSION:
        raise ValueError(f"unsupported model pin file (expected version {MODEL_PIN_VERSION})")
    models = raw.get("models")
    if not isinstance(models, dict):
        raise ValueError("model pin file: 'models' must be an object")
    for item, entry in models.items():
        ok = (
            isinstance(entry, dict)
            and set(entry) <= {"size", "sha256", "source"}
            and type(entry.get("size")) is int
            and entry["size"] >= 0
            and isinstance(entry.get("sha256"), str)
            and _HEX64.fullmatch(entry["sha256"])
            and isinstance(entry.get("source", ""), str)
        )
        if not ok:
            raise ValueError(f"model pin file: bad entry for {show(item)}")
    return models
