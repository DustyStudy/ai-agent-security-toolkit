"""Stage 3: files agentsec creates get their intended mode whatever the umask.

Under a service's umask 000, ``open(path, "w")`` and ``Path.mkdir`` made world-writable files
and directories. The POSIX tests set umask 0 and check the result; the spy tests run anywhere.
"""

from __future__ import annotations

import argparse
import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from agentsec import _files

posix = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _no_write_for_others(path: Path) -> None:
    assert not _mode(path) & 0o022, f"{path} is {oct(_mode(path))}"


def _owner_only(path: Path) -> None:
    assert not _mode(path) & 0o077, f"{path} is {oct(_mode(path))}"


@pytest.fixture
def umask0() -> Iterator[None]:
    old = os.umask(0)
    try:
        yield
    finally:
        os.umask(old)


# ------------------------------------------------------------------- the helper, any OS


def test_the_helper_passes_an_explicit_mode_to_os_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, int]] = []
    real = os.open

    def spy(path, flags, mode=0o777, *a, **k):
        seen.append((Path(path).name, mode))
        return real(path, flags, mode, *a, **k)

    monkeypatch.setattr(_files.os, "open", spy)
    _files.write_file(tmp_path / "r.txt", "x", _files.PUBLIC)
    _files.write_atomic(tmp_path / "s.json", "{}", _files.PRIVATE)
    with _files.open_write(tmp_path / "a.log", _files.LOG, append=True) as fh:
        fh.write("x\n")
    assert ("r.txt", 0o644) in seen
    assert ("a.log", 0o640) in seen
    assert any(n.startswith(".s.json.") and m == 0o600 for n, m in seen)
    assert (tmp_path / "s.json").read_text() == "{}"
    assert not list(tmp_path.glob("*.tmp"))


def test_make_dirs_passes_the_mode_to_every_directory_it_creates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, int]] = []
    real = os.mkdir

    def spy(path, mode=0o777, *a, **k):
        seen.append((Path(path).name, mode))
        return real(path, mode, *a, **k)

    monkeypatch.setattr(_files.os, "mkdir", spy)
    _files.make_dirs(tmp_path / "a" / "b")
    _files.make_dirs(tmp_path / "a" / "b")  # exists: nothing to do
    assert seen == [("a", 0o700), ("b", 0o700)]


def test_a_write_keeps_text_newlines_as_given(tmp_path: Path) -> None:
    _files.write_file(tmp_path / "r.sarif", "a\nb\n", _files.PUBLIC, newline="\n")
    assert (tmp_path / "r.sarif").read_bytes() == b"a\nb\n"


# ----------------------------------------------------------------- POSIX, umask 000


@posix
def test_the_helper_under_umask_000(tmp_path: Path, umask0: None) -> None:
    _files.make_dirs(tmp_path / "p" / "q")
    _files.write_file(tmp_path / "pub.txt", "x", _files.PUBLIC)
    _files.write_atomic(tmp_path / "state.json", "{}", _files.PRIVATE)
    with _files.open_write(tmp_path / "a.log", _files.LOG, append=True) as fh:
        fh.write("x\n")
    assert _mode(tmp_path / "p") == _mode(tmp_path / "p" / "q") == 0o700
    assert _mode(tmp_path / "pub.txt") == 0o644
    assert _mode(tmp_path / "state.json") == 0o600
    assert _mode(tmp_path / "a.log") == 0o640


@posix
def test_an_atomic_write_does_not_keep_a_wider_old_mode(tmp_path: Path, umask0: None) -> None:
    path = tmp_path / "state.json"
    path.write_text("{}")
    path.chmod(0o666)
    _files.write_atomic(path, '{"a": 1}', _files.PRIVATE)
    assert _mode(path) == 0o600


@posix
def test_hook_state_is_owner_only(tmp_path: Path, umask0: None) -> None:
    from agentsec.integrations.claude_code import mark_taint, taint_unread

    state = tmp_path / "home" / ".agentsec" / "hook"
    taint_unread(b'{"session_id": "s1", "tool_result": ', state)
    mark_taint(state, "s2", "pdp down")
    for d in (tmp_path / "home", state.parent, state):
        _owner_only(d)
    files = list(state.iterdir())
    assert {p.suffix for p in files} == {"", ".jsonl", ".taint"}  # .lock, state, marker
    for p in files:
        _owner_only(p)


@posix
def test_keygen_private_key_is_owner_only_and_public_key_not_writable(
    tmp_path: Path, umask0: None
) -> None:
    pytest.importorskip("cryptography")
    from agentsec.commands.audit_keys import cmd_keygen

    out = tmp_path / "audit.key"
    assert cmd_keygen(argparse.Namespace(kind="signing", out=str(out))) == 0
    _owner_only(out)
    assert _mode(Path(f"{out}.pub")) == 0o644


@posix
def test_reports_are_not_group_or_world_writable(tmp_path: Path, umask0: None) -> None:
    from agentsec.commands.evaluate import write

    write(str(tmp_path / "report.sarif"), "{}\n")
    assert _mode(tmp_path / "report.sarif") == 0o644


@posix
def test_audit_dirs_and_torn_aside_are_not_writable_by_others(tmp_path: Path, umask0: None) -> None:
    from agentsec.middleware.audit import AuditLogger, FileSink

    path = tmp_path / "logs" / "audit.jsonl"
    AuditLogger(FileSink(path), chain_key=None, anchoring=None).log("x")
    with path.open("ab") as fh:
        fh.write(b"{torn")
    assert FileSink(path).last_record() is not None  # the torn tail was moved aside
    _no_write_for_others(tmp_path / "logs")
    for p in (tmp_path / "logs").iterdir():
        assert not _mode(p) & 0o027, f"{p} is {oct(_mode(p))}"
    assert list((tmp_path / "logs").glob("audit.jsonl.torn-*"))


@posix
def test_worm_dir_anchor_is_read_only_and_its_dir_not_writable_by_others(
    tmp_path: Path, umask0: None
) -> None:
    from agentsec.middleware.anchor import WormDirAnchor

    root = tmp_path / "anchors" / "agent"
    WormDirAnchor(root).put({"seq": 1, "hash": "ab" * 32, "ts": "2026-12-20T00:00:00Z"})
    for d in (root.parent, root, root / "default"):
        _no_write_for_others(d)
    (anchor,) = list((root / "default").iterdir())
    assert _mode(anchor) == 0o444


@posix
def test_gateway_first_run_state_is_owner_only(tmp_path: Path, umask0: None) -> None:
    from agentsec.gateway import Gateway
    from agentsec.gateway.feeds import write_state as write_feed_state
    from agentsec.state.sqlite import SqliteStore
    from tests.test_gateway import FakeUpstream, write_config

    cfg = write_config(tmp_path, "audit:\n  file: logs/audit.jsonl\n  cef_file: logs/audit.cef\n")
    Gateway(cfg, transport=FakeUpstream(), allow_unprotected_header_identity=True)
    _owner_only(Path(cfg.audit_file))
    _owner_only(Path(cfg.cef_file))
    _no_write_for_others(Path(cfg.audit_file).parent)

    SqliteStore(tmp_path / "state" / "s.db", "ns").close()
    _owner_only(tmp_path / "state")
    _owner_only(tmp_path / "state" / "s.db")

    write_feed_state(str(tmp_path / "egress.json"), {"feed": 1})
    _owner_only(tmp_path / "egress.json")

    from agentsec.gateway.bundle import write_state as write_bundle_state

    class _Rev:
        numeric_revision, revision = 3, "bundle:3:abc"

    write_bundle_state(tmp_path / "bundle.state", _Rev())  # type: ignore[arg-type]
    _owner_only(tmp_path / "bundle.state")


# ----------------------------------------------- a parent that is a regular file


def test_make_dirs_under_a_file_says_not_a_directory(tmp_path: Path) -> None:
    (tmp_path / "f").write_text("x")
    with pytest.raises(NotADirectoryError):
        _files.make_dirs(tmp_path / "f" / "a" / "b")


def test_chain_key_dir_under_a_file_raises_the_settings_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentsec.middleware import audit

    (tmp_path / "f").write_text("x")
    monkeypatch.delenv("AGENTSEC_AUDIT_KEY", raising=False)
    monkeypatch.setenv("AGENTSEC_STATE_DIR", str(tmp_path / "f" / "agentsec"))

    def unlink(self: Path, missing_ok: bool = False) -> None:  # POSIX: ENOTDIR, not ENOENT
        raise NotADirectoryError(20, "Not a directory", str(self))

    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(ValueError, match="Not a directory") as e:
        audit.default_chain_key()
    assert "AGENTSEC_STATE_DIR" in str(e.value) and "File exists" not in str(e.value)


def test_write_atomic_cleanup_error_does_not_hide_the_write_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*a: object, **k: object) -> int:
        raise PermissionError(13, "Permission denied")

    def unlink(self: Path, missing_ok: bool = False) -> None:
        raise NotADirectoryError(20, "Not a directory", str(self))

    monkeypatch.setattr(_files.os, "open", boom)
    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(PermissionError):
        _files.write_atomic(tmp_path / "s.json", "{}", _files.PRIVATE)
